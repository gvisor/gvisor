// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ext4

import (
	"fmt"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

type opTxState struct {
	nested bool
	sbSnap SuperBlock
	opTx   *journalTx
}

// +checklocks:img.mu
func (img *Image) snapshotGroupLocked(g uint32) {
	if img.activeTx == nil {
		return
	}
	if _, ok := img.activeTxGroupSnaps[g]; ok {
		return
	}
	gd := img.groups[g]
	cp := *gd
	cp.Raw = append([]byte(nil), gd.Raw...)
	img.activeTxGroupSnaps[g] = cp
}

// lockForMutation acquires img.mu for a mutating operation. In batched mode it
// first flushes via img.Commit() (without holding img.mu) if runningTx is at
// the 2*maxBatchBlocks backpressure ceiling or if mayAlloc is true and blocks
// pinned in uncommittedFree (from runningTx or committingTx) account for most
// remaining free space.
//
// +checklocksacquire:img.mu
func (img *Image) lockForMutation(mayAlloc bool) {
	for {
		img.mu.Lock()
		if img.readOnly || img.closed || img.commitErr != nil || img.journal == nil || img.commitMode != CommitModeBatched {
			return
		}
		needCommit := false
		if img.runningTx != nil && len(img.runningTx.dirtyMeta)+len(img.runningTx.revoked) >= img.maxBatchBlocks*2 {
			needCommit = true
		} else if mayAlloc && (img.runningTx != nil || img.committingTx != nil) && len(img.uncommittedFree) > 0 && img.sb.FreeBlocksCount <= uint64(len(img.uncommittedFree))+64 {
			needCommit = true
		}
		if !needCommit {
			return
		}
		img.mu.Unlock()
		if err := img.Commit(); err != nil {
			img.mu.Lock()
			if img.commitErr == nil {
				img.commitErr = err
			}
			return
		}
	}
}

// finishOpTxAndUnlock finishes st, releases img.mu, and triggers a synchronous
// Commit if batched backpressure requested one.
//
// +checklocksrelease:img.mu
func (img *Image) finishOpTxAndUnlock(st opTxState, opErr error) error {
	needCommit, err := img.finishOpTxLocked(st, opErr)
	img.mu.Unlock()
	if err != nil {
		return err
	}
	if needCommit {
		return img.Commit()
	}
	return nil
}

// +checklocks:img.mu
func (img *Image) beginOpTxLocked() (opTxState, error) {
	if img.activeTx != nil {
		return opTxState{nested: true}, nil
	}
	if img.closed {
		return opTxState{}, linuxerr.EIO
	}
	if img.commitErr != nil {
		return opTxState{}, img.commitErr
	}
	clear(img.activeTxGroupSnaps)
	opTx := newJournalTx()
	img.activeTx = opTx
	return opTxState{
		sbSnap: *img.sb,
		opTx:   opTx,
	}, nil
}

// +checklocks:img.mu
func (img *Image) rollbackOpTxLocked(st opTxState) {
	*img.sb = st.sbSnap
	for g, snap := range img.activeTxGroupSnaps {
		rawDst := img.groups[g].Raw
		*img.groups[g] = snap
		copy(rawDst, snap.Raw)
		img.groups[g].Raw = rawDst
		img.groupBlockHint[g] = 0
		img.groupInodeHint[g] = 0
	}
	clear(img.activeTxGroupSnaps)
}

// +checklocks:img.mu
func (img *Image) finishOpTxLocked(st opTxState, opErr error) (bool, error) {
	if st.nested {
		return false, opErr
	}
	img.activeTx = nil
	if opErr != nil {
		img.rollbackOpTxLocked(st)
		return false, opErr
	}
	opTx := st.opTx
	if len(opTx.dirtyMeta) == 0 && len(opTx.revoked) == 0 {
		clear(img.activeTxGroupSnaps)
		return false, nil
	}

	if img.commitMode == CommitModePerOp || img.journal == nil {
		if err := img.commitTxLocked(opTx); err != nil {
			img.rollbackOpTxLocked(st)
			return false, err
		}
		clear(img.activeTxGroupSnaps)
		return false, nil
	}

	// Compound group-commit path (CommitModeBatched).
	clear(img.activeTxGroupSnaps)
	if img.runningTx == nil {
		img.runningTx = newJournalTx()
	}
	img.runningTx.mergeFrom(opTx)
	for blk := range opTx.freedBlocks {
		img.uncommittedFree[blk] = struct{}{}
	}

	batchSize := len(img.runningTx.dirtyMeta) + len(img.runningTx.revoked)
	if batchSize >= img.maxBatchBlocks {
		if img.commitWakeCh != nil {
			select {
			case img.commitWakeCh <- struct{}{}:
			default:
			}
			// Backpressure synchronously only if producer outruns background committer 2x.
			return batchSize >= img.maxBatchBlocks*2, nil
		}
		return true, nil
	}
	return false, nil
}

// +checklocksread:img.mu
func (img *Image) readBlockRaw(blk uint64, buf []byte) error {
	if blk >= img.sb.BlocksCount {
		return errCorrupt(fmt.Sprintf("block %d out of range (%d)", blk, img.sb.BlocksCount))
	}
	_, err := img.dev.ReadAt(buf[:img.sb.BlockSize], int64(blk)*int64(img.sb.BlockSize))
	return err
}

// +checklocks:img.mu
func (img *Image) writeBlockRaw(blk uint64, buf []byte) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	if blk >= img.sb.BlocksCount {
		return errCorrupt(fmt.Sprintf("block %d out of range (%d)", blk, img.sb.BlocksCount))
	}
	_, err := img.dev.WriteAt(buf[:img.sb.BlockSize], int64(blk)*int64(img.sb.BlockSize))
	return err
}

// readMetaBlockLocked resolves a metadata block through:
// 1. activeTx (current op scratch)
// 2. runningTx (open compound tx)
// 3. committingTx (frozen tx currently writing to JBD2 ring)
// 4. journal.latestUncheckpted (committed JBD2 txs awaiting checkpoint)
// 5. bufCache (bounded clean metadata LRU)
// 6. raw BlockDevice read (populating bufCache)
//
// +checklocksread:img.mu
func (img *Image) readMetaBlockLocked(blk uint64, buf []byte) error {
	if blk >= img.sb.BlocksCount {
		return errCorrupt(fmt.Sprintf("block %d out of range (%d)", blk, img.sb.BlocksCount))
	}
	if img.activeTx != nil {
		if staged, ok := img.activeTx.dirtyMeta[blk]; ok {
			copy(buf[:img.sb.BlockSize], staged)
			return nil
		}
	}
	if img.runningTx != nil {
		if staged, ok := img.runningTx.dirtyMeta[blk]; ok {
			copy(buf[:img.sb.BlockSize], staged)
			return nil
		}
	}
	if img.committingTx != nil {
		if staged, ok := img.committingTx.dirtyMeta[blk]; ok {
			copy(buf[:img.sb.BlockSize], staged)
			return nil
		}
	}
	if img.journal != nil {
		if staged, ok := img.journal.latestUncheckpted[blk]; ok {
			copy(buf[:img.sb.BlockSize], staged)
			return nil
		}
	}
	if img.bufCache.get(blk, buf) {
		return nil
	}
	if err := img.readBlockRaw(blk, buf); err != nil {
		return err
	}
	img.bufCache.put(blk, buf)
	return nil
}

// +checklocks:img.mu
func (img *Image) writeMetaBlockLocked(blk uint64, buf []byte) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	if blk >= img.sb.BlocksCount {
		return errCorrupt(fmt.Sprintf("block %d out of range (%d)", blk, img.sb.BlocksCount))
	}
	if img.activeTx != nil {
		cp, ok := img.activeTx.dirtyMeta[blk]
		if !ok {
			cp = make([]byte, img.sb.BlockSize)
			img.activeTx.dirtyMeta[blk] = cp
		}
		copy(cp, buf[:img.sb.BlockSize])
		delete(img.activeTx.revoked, blk)
		return nil
	}
	if err := img.writeBlockRaw(blk, buf); err != nil {
		return err
	}
	img.bufCache.put(blk, buf)
	return nil
}

// +checklocks:img.mu
func (img *Image) writeDataBlockLocked(blk uint64, buf []byte) error {
	if err := img.writeBlockRaw(blk, buf); err != nil {
		return err
	}
	if img.activeTx != nil {
		img.activeTx.wroteData = true
	}
	return nil
}

// +checklocks:img.mu
func (img *Image) revokeMetaBlockLocked(blk uint64) {
	img.bufCache.invalidate(blk)
	if img.activeTx != nil {
		delete(img.activeTx.dirtyMeta, blk)
		img.activeTx.revoked[blk] = true
	}
}

// +checklocks:img.mu
func (img *Image) superBlockLocation() (blk uint64, offInBlk int) {
	bs := uint64(img.sb.BlockSize)
	return ext4abi.SuperBlockOffset / bs, int(ext4abi.SuperBlockOffset % bs)
}

// +checklocks:img.mu
func (img *Image) writeSuperBlockRawLocked() error {
	raw := img.sb.Serialize()
	if _, err := img.dev.WriteAt(raw, ext4abi.SuperBlockOffset); err != nil {
		return err
	}
	blk, offInBlk := img.superBlockLocation()
	// Keep bufCache coherent with raw superblock write.
	buf := make([]byte, img.sb.BlockSize)
	if img.bufCache.get(blk, buf) {
		copy(buf[offInBlk:offInBlk+ext4abi.SuperBlockSize], raw)
		img.bufCache.put(blk, buf)
	}
	return nil
}

// +checklocks:img.mu
func (img *Image) writeSuperBlockLocked() error {
	if img.activeTx == nil {
		return img.writeSuperBlockRawLocked()
	}
	blk, offInBlk := img.superBlockLocation()
	buf := img.scratchBlk
	if err := img.readMetaBlockLocked(blk, buf); err != nil {
		return err
	}
	copy(buf[offInBlk:offInBlk+ext4abi.SuperBlockSize], img.sb.Serialize())
	return img.writeMetaBlockLocked(blk, buf)
}

// +checklocks:img.mu
func (img *Image) writeGroupDescLocked(g uint32) error {
	raw := img.groups[g].Serialize(img.sb)
	bs := int64(img.sb.BlockSize)
	byteOff := int64(img.sb.GDTBlock())*bs + int64(g)*int64(img.sb.DescSize)
	blk := uint64(byteOff / bs)
	offInBlk := int(byteOff % bs)
	buf := img.scratchBlk
	if err := img.readMetaBlockLocked(blk, buf); err != nil {
		return err
	}
	copy(buf[offInBlk:offInBlk+len(raw)], raw)
	return img.writeMetaBlockLocked(blk, buf)
}
