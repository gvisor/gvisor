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
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sync"
)

// ErrUUIDMismatch is returned by OpenWithOptions when ExpectedUUID is set and
// does not match the on-disk superblock UUID (before any RW writes or replay).
var ErrUUIDMismatch = errors.New("ext4 superblock UUID mismatch")

func errCorrupt(msg string) error {
	return fmt.Errorf("ext4 corrupt: %s: %w", msg, linuxerr.EUCLEAN)
}

func errInvalid(msg string) error {
	return fmt.Errorf("ext4 invalid: %s: %w", msg, linuxerr.EINVAL)
}

// OpenOptions configures JBD2 commit batching, durability barriers, and caching.
type OpenOptions struct {
	ReadOnly bool

	// CommitMode selects per-op JBD2 commits (eager sentry-crash durability)
	// vs. compound group-committed transactions (batched).
	CommitMode CommitMode

	// SyncMode selects host page-cache ordering (SyncModeNoFsync, default) vs.
	// host fsync barriers (SyncModeFsync).
	SyncMode SyncMode

	// MaxBatchBlocks sets the dirty metadata/revoke block threshold in a compound
	// runningTx that wakes the background committer (or commits synchronously if
	// CommitInterval is zero). Synchronous backpressure triggers at 2*MaxBatchBlocks.
	// Defaults to min(journalMax/4, 256) and is clamped to [1, journalMax/4].
	MaxBatchBlocks int

	// BufferCacheBlocks sets the bounded metadata buffer cache capacity in blocks.
	// Defaults to 2048 blocks (8 MiB at 4 KiB block size).
	BufferCacheBlocks int
	// CommitInterval controls background JBD2 commit frequency in CommitModeBatched.
	// Zero disables the background ticker (commits happen on MaxBatchBlocks/Commit/Sync/Close).
	CommitInterval time.Duration

	// SkipOrphanRecovery skips reclaiming s_last_orphan inodes on RW Open so
	// callers retaining live references to open-unlinked inodes can reclaim
	// them later via FreeInode.
	SkipOrphanRecovery bool

	// ExpectedUUID, if non-nil, requires the on-disk superblock UUID to match
	// before any journal replay or RW superblock mutation occurs, returning an
	// error wrapping ErrUUIDMismatch otherwise.
	ExpectedUUID *[16]byte
}

// Image represents an open ext4 filesystem image backed by a BlockDevice.
//
// Lock order:
//
//	commitMu
//	  mu
//	    bufCache.mu
type Image struct {
	dev            BlockDevice
	readOnly       bool
	commitMode     CommitMode
	syncMode       SyncMode
	maxBatchBlocks int
	commitWakeCh   chan struct{} // buffered(1), signals commitLoop when batch fills
	bufCache       *metaBufferCache
	blkPool        sync.Pool // pools *[]byte of length sb.BlockSize for concurrent readers

	// commitMu serializes shadow JBD2 commits and checkpoints so journal I/O
	// runs without holding mu.
	commitMu sync.Mutex

	// mu protects on-disk metadata state, staged transaction views, and
	// allocator updates. Read-only operations acquire RLock for concurrent
	// pread/lookup/readdir/xattr access; mutations acquire Lock.
	mu sync.RWMutex
	// +checklocks:mu
	sb *SuperBlock
	// +checklocks:mu
	groups []*GroupDesc
	// +checklocks:mu
	groupBlockHint []uint32 // per-group next-free-block scan hint
	// +checklocks:mu
	groupInodeHint []uint32 // per-group next-free-inode scan hint
	// +checklocks:mu
	scratchBlk []byte // reusable block-sized scratch for exclusive write paths only
	// +checklocks:mu
	activeTxGroupSnaps map[uint32]GroupDesc // lazy per-group snapshots for op rollback
	// +checklocks:mu
	journal *jbd2Journal
	// +checklocks:mu
	runningTx *journalTx // open compound transaction (batched mode)
	// +checklocks:mu
	committingTx *journalTx // frozen transaction currently writing to JBD2 ring
	// +checklocks:mu
	activeTx *journalTx // current single-operation scratch (for atomic rollback)
	// +checklocks:mu
	uncommittedFree map[uint64]struct{} // blocks freed in runningTx/committingTx, excluded from allocation until commit
	// +checklocks:mu
	commitErr error
	replayedTxs      int
	recoveredOrphans int
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	stopTicker chan struct{}
	// +checklocks:mu
	tickerDone chan struct{}
}

// Open opens an ext4 filesystem with default sentry-crash durability options
// (CommitModePerOp, SyncModeNoFsync, bounded metadata buffer cache).
func Open(dev BlockDevice, readOnly bool) (*Image, error) {
	return OpenWithOptions(dev, OpenOptions{
		ReadOnly:   readOnly,
		CommitMode: CommitModePerOp,
		SyncMode:   SyncModeNoFsync,
	})
}

// OpenWithOptions parses, recovers (JBD2 journal replay + orphan inode cleanup),
// and opens an ext4 filesystem on dev.
func OpenWithOptions(dev BlockDevice, opts OpenOptions) (*Image, error) {
	sb, groups, err := loadSuperAndGroups(dev, opts.ReadOnly)
	if err != nil {
		return nil, err
	}
	if opts.ExpectedUUID != nil && sb.UUID != *opts.ExpectedUUID {
		return nil, fmt.Errorf("%w: got %x, want %x", ErrUUIDMismatch, sb.UUID, *opts.ExpectedUUID)
	}

	img := &Image{
		dev:                dev,
		readOnly:           opts.ReadOnly,
		commitMode:         opts.CommitMode,
		syncMode:           opts.SyncMode,
		maxBatchBlocks:     opts.MaxBatchBlocks,
		sb:                 sb,
		groups:             groups,
		groupBlockHint:     make([]uint32, sb.GroupCount),
		groupInodeHint:     make([]uint32, sb.GroupCount),
		bufCache:           newMetaBufferCache(opts.BufferCacheBlocks, sb.BlockSize),
		scratchBlk:         make([]byte, sb.BlockSize),
		activeTxGroupSnaps: make(map[uint32]GroupDesc),
		uncommittedFree:    make(map[uint64]struct{}),
	}

	img.mu.Lock()
	defer img.mu.Unlock()

	// Handle JBD2 journal loading & crash recovery.
	if sb.FeatureCompat&CompatHasJournal != 0 {
		if opts.ReadOnly {
			if sb.FeatureIncompat&IncompatRecover != 0 {
				return nil, fmt.Errorf("dirty journal (INCOMPAT_RECOVER) requires rw mount for replay: %w", linuxerr.EROFS)
			}
		} else {
			j, err := img.loadJournalLocked()
			if err != nil {
				return nil, err
			}
			replayed, err := img.replayJournalLocked(j)
			if err != nil {
				return nil, fmt.Errorf("jbd2 replay failed: %w", err)
			}
			img.replayedTxs = replayed
			if replayed > 0 {
				img.bufCache.clear()
				sb, groups, err = loadSuperAndGroups(dev, opts.ReadOnly)
				if err != nil {
					return nil, fmt.Errorf("reloading superblock after jbd2 replay: %w", err)
				}
				img.sb = sb
				img.groups = groups
				img.groupBlockHint = make([]uint32, sb.GroupCount)
				img.groupInodeHint = make([]uint32, sb.GroupCount)
			}
			if err := img.enableJournalForRWLocked(j); err != nil {
				return nil, err
			}
			img.journal = j
			maxLog := int(j.sb.maxLen - j.sb.first)
			maxCap := max(maxLog/4, 1)
			if img.maxBatchBlocks <= 0 {
				img.maxBatchBlocks = min(maxCap, 256)
			} else if img.maxBatchBlocks > maxCap {
				img.maxBatchBlocks = maxCap
			}
		}
	} else if sb.FeatureIncompat&IncompatRecover != 0 {
		return nil, errInvalid("INCOMPAT_RECOVER set without COMPAT_HAS_JOURNAL")
	}

	if !opts.ReadOnly {
		now := uint32(time.Now().Unix())
		img.sb.MTime = now
		img.sb.WTime = now
		img.sb.MntCount++
		img.sb.State &^= StateValidFS
		if img.journal != nil {
			img.sb.FeatureIncompat |= IncompatRecover
		}
		if err := img.writeSuperBlockRawLocked(); err != nil {
			return nil, err
		}
		if err := img.syncIfNeeded(); err != nil {
			return nil, err
		}

		// Reclaim any open-unlinked inodes recorded on s_last_orphan before crash.
		if img.sb.LastOrphan != 0 && !opts.SkipOrphanRecovery {
			recovered, err := img.recoverOrphansLocked()
			if err != nil {
				return nil, fmt.Errorf("orphan recovery failed: %w", err)
			}
			img.recoveredOrphans = recovered
		}

		if img.commitMode == CommitModeBatched && img.journal != nil && opts.CommitInterval > 0 {
			stopCh := make(chan struct{})
			doneCh := make(chan struct{})
			wakeCh := make(chan struct{}, 1)
			img.commitWakeCh = wakeCh
			img.stopTicker = stopCh
			img.tickerDone = doneCh
			go img.commitLoop(opts.CommitInterval, stopCh, wakeCh, doneCh)
		}
	}

	return img, nil
}

func (img *Image) commitLoop(interval time.Duration, stopCh, wakeCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-wakeCh:
		case <-t.C:
		}
		if err := img.Commit(); err != nil {
			img.mu.Lock()
			if img.commitErr == nil {
				img.commitErr = err
			}
			img.mu.Unlock()
		}
	}
}

func loadSuperAndGroups(dev BlockDevice, readOnly bool) (*SuperBlock, []*GroupDesc, error) {
	devSize := dev.Size()
	if devSize < SuperBlockOffset+SuperBlockSize {
		return nil, nil, errCorrupt("device too small for ext4 superblock")
	}
	var rawSB [SuperBlockSize]byte
	if _, err := dev.ReadAt(rawSB[:], SuperBlockOffset); err != nil {
		return nil, nil, fmt.Errorf("reading ext4 superblock: %w", err)
	}
	sb, err := ParseSuperBlock(rawSB[:])
	if err != nil {
		return nil, nil, err
	}
	if sb.BlocksCount > uint64(devSize)/uint64(sb.BlockSize) {
		return nil, nil, errCorrupt("superblock block count exceeds device size")
	}

	if unsupported := sb.FeatureIncompat &^ SupportedIncompat; unsupported != 0 {
		return nil, nil, errInvalid(fmt.Sprintf("unsupported incompat features: 0x%x", unsupported))
	}
	if !readOnly {
		if sb.FeatureROCompat&ROCompatReadonly != 0 {
			return nil, nil, linuxerr.EROFS
		}
		if sb.FeatureROCompat&ROCompatOrphanPresent != 0 {
			return nil, nil, errInvalid("orphan file has unrecovered entries (RO_COMPAT_ORPHAN_PRESENT)")
		}
		if unsupported := sb.FeatureROCompat &^ SupportedROCompatRW; unsupported != 0 {
			return nil, nil, errInvalid(fmt.Sprintf("unsupported ro_compat features for rw mount: 0x%x", unsupported))
		}
	}

	gdtOff := int64(sb.GDTBlock()) * int64(sb.BlockSize)
	gdtLen64 := uint64(sb.GroupCount) * uint64(sb.DescSize)
	if gdtOff < 0 || gdtLen64 > uint64(devSize-gdtOff) {
		return nil, nil, errCorrupt("group descriptor table exceeds device size")
	}
	rawGDT := make([]byte, int(gdtLen64))
	if _, err := dev.ReadAt(rawGDT, gdtOff); err != nil {
		return nil, nil, fmt.Errorf("reading ext4 group descriptors: %w", err)
	}

	groups := make([]*GroupDesc, sb.GroupCount)
	for g := uint32(0); g < sb.GroupCount; g++ {
		off := int(g) * int(sb.DescSize)
		gd, err := ParseGroupDesc(sb, g, rawGDT[off:off+int(sb.DescSize)])
		if err != nil {
			return nil, nil, fmt.Errorf("group %d: %w", g, err)
		}
		groups[g] = gd
	}
	return sb, groups, nil
}

// BlockSize returns the filesystem block size in bytes.
func (img *Image) BlockSize() uint32 {
	img.mu.RLock()
	defer img.mu.RUnlock()
	return img.sb.BlockSize
}

// MaxFileSize returns the maximum supported file size in bytes (ext4 32-bit
// logical block index limit).
func (img *Image) MaxFileSize() uint64 {
	img.mu.RLock()
	defer img.mu.RUnlock()
	return uint64(^uint32(0)) * uint64(img.sb.BlockSize)
}

// SuperBlock returns a snapshot copy of the superblock.
func (img *Image) SuperBlock() SuperBlock {
	img.mu.RLock()
	defer img.mu.RUnlock()
	return *img.sb
}

// +checklocksread:img.mu
func (img *Image) getBlockBuf() *[]byte {
	if p := img.blkPool.Get(); p != nil {
		bp := p.(*[]byte)
		if uint32(len(*bp)) == img.sb.BlockSize {
			return bp
		}
	}
	b := make([]byte, img.sb.BlockSize)
	return &b
}

func (img *Image) putBlockBuf(bp *[]byte) {
	img.blkPool.Put(bp)
}

// Commit flushes any open compound running transaction into the JBD2 journal
// using shadow/frozen commit buffers so journal I/O executes without holding
// img.mu.
func (img *Image) Commit() error {
	img.commitMu.Lock()
	defer img.commitMu.Unlock()
	return img.commitRunningTxUnderCommitMu()
}

// commitRunningTxUnderCommitMu freezes img.runningTx into img.committingTx
// under img.mu, runs journal/checkpoint disk I/O without holding img.mu, and
// publishes the committed state back under img.mu.
//
// +checklocks:img.commitMu
// +checklocksexclude:img.mu
func (img *Image) commitRunningTxUnderCommitMu() error {
	img.mu.Lock()
	if img.closed || img.readOnly {
		img.mu.Unlock()
		return nil
	}
	if img.commitErr != nil {
		err := img.commitErr
		img.mu.Unlock()
		return err
	}
	if img.runningTx == nil {
		img.mu.Unlock()
		return nil
	}
	tx := img.runningTx
	plan, err := img.prepareCommitPlanLocked(tx)
	if err != nil {
		if img.commitErr == nil {
			img.commitErr = err
		}
		img.mu.Unlock()
		return err
	}
	img.runningTx = nil
	img.committingTx = tx
	img.mu.Unlock()

	// Execute all journal & checkpoint disk I/O without holding img.mu so
	// concurrent metadata operations can stage into a fresh runningTx.
	if err := img.executeCommitPlan(plan); err != nil {
		img.mu.Lock()
		if img.commitErr == nil {
			img.commitErr = err
		}
		img.mu.Unlock()
		return err
	}

	img.mu.Lock()
	img.finalizeCommitLocked(plan)
	img.committingTx = nil
	img.mu.Unlock()
	return nil
}

// +checklocks:img.mu
func (img *Image) commitRunningTxLocked() error {
	if img.runningTx == nil {
		return nil
	}
	tx := img.runningTx
	if err := img.commitTxLocked(tx); err != nil {
		return err
	}
	img.runningTx = nil
	return nil
}

// Sync commits any open compound transaction, checkpoints uncheckpointed JBD2
// transactions to home blocks, and syncs dev (if SyncModeFsync).
func (img *Image) Sync() error {
	img.commitMu.Lock()
	defer img.commitMu.Unlock()
	if err := img.commitRunningTxUnderCommitMu(); err != nil {
		return err
	}
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.closed || img.readOnly {
		return nil
	}
	if err := img.checkpointAllLocked(nil); err != nil {
		return err
	}
	return img.syncIfNeeded()
}

// Close commits and checkpoints the JBD2 journal, marks the filesystem clean,
// syncs, and closes the underlying device.
func (img *Image) Close() error {
	img.mu.Lock()
	stop := img.stopTicker
	done := img.tickerDone
	img.stopTicker = nil
	img.tickerDone = nil
	img.mu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
	img.commitMu.Lock()
	defer img.commitMu.Unlock()
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.closed {
		return nil
	}
	img.closed = true
	firstErr := img.commitErr
	if !img.readOnly && firstErr == nil {
		firstErr = img.closeCleanLocked()
	}
	if err := img.dev.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// +checklocks:img.mu
func (img *Image) closeCleanLocked() error {
	if err := img.commitRunningTxLocked(); err != nil {
		return err
	}
	if err := img.checkpointAllLocked(nil); err != nil {
		return err
	}
	img.sb.WTime = uint32(time.Now().Unix())
	img.sb.State |= StateValidFS
	img.sb.FeatureIncompat &^= IncompatRecover
	if err := img.writeSuperBlockRawLocked(); err != nil {
		return err
	}
	return img.syncIfNeeded()
}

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
	return SuperBlockOffset / bs, int(SuperBlockOffset % bs)
}

// +checklocks:img.mu
func (img *Image) writeSuperBlockRawLocked() error {
	raw := img.sb.Serialize()
	if _, err := img.dev.WriteAt(raw, SuperBlockOffset); err != nil {
		return err
	}
	blk, offInBlk := img.superBlockLocation()
	// Keep bufCache coherent with raw superblock write.
	buf := make([]byte, img.sb.BlockSize)
	if img.bufCache.get(blk, buf) {
		copy(buf[offInBlk:offInBlk+SuperBlockSize], raw)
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
	copy(buf[offInBlk:offInBlk+SuperBlockSize], img.sb.Serialize())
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

// +checklocksread:img.mu
func (img *Image) inodeLocation(ino uint32) (group uint32, idx uint32, byteOff int64, err error) {
	if ino == 0 || ino > img.sb.InodesCount {
		return 0, 0, 0, errInvalid(fmt.Sprintf("inode %d out of range", ino))
	}
	group = (ino - 1) / img.sb.InodesPerGroup
	idx = (ino - 1) % img.sb.InodesPerGroup
	if int(group) >= len(img.groups) {
		return 0, 0, 0, errCorrupt("inode group out of range")
	}
	tableByteOff := int64(img.groups[group].InodeTable) * int64(img.sb.BlockSize)
	byteOff = tableByteOff + int64(idx)*int64(img.sb.InodeSize)
	return group, idx, byteOff, nil
}

// ReadInode loads and verifies inode ino from buffer cache / staged JBD2 state.
func (img *Image) ReadInode(ino uint32) (*DiskInode, error) {
	img.mu.RLock()
	defer img.mu.RUnlock()
	return img.readInodeLocked(ino)
}

// +checklocksread:img.mu
func (img *Image) readInodeLocked(ino uint32) (*DiskInode, error) {
	_, _, byteOff, err := img.inodeLocation(ino)
	if err != nil {
		return nil, err
	}
	bs := int64(img.sb.BlockSize)
	blk := uint64(byteOff / bs)
	offInBlk := int(byteOff % bs)
	bp := img.getBlockBuf()
	defer img.putBlockBuf(bp)
	buf := *bp
	if err := img.readMetaBlockLocked(blk, buf); err != nil {
		return nil, err
	}
	return ParseInode(img.sb, ino, buf[offInBlk:offInBlk+int(img.sb.InodeSize)])
}

// WriteInode serializes and persists inode di inside a JBD2 transaction.
func (img *Image) WriteInode(di *DiskInode) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	img.lockForMutation(false /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return err
	}
	err = img.writeInodeLocked(di)
	return img.finishOpTxAndUnlock(tx, err)
}

// UpdateInode atomically reads inode ino, runs fn to mutate it, and writes it
// back inside a single img.mu and JBD2 transaction critical section.
func (img *Image) UpdateInode(ino uint32, fn func(di *DiskInode) error) (*DiskInode, error) {
	if img.readOnly {
		return nil, linuxerr.EROFS
	}
	img.lockForMutation(false /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return nil, err
	}
	di, err := img.readInodeLocked(ino)
	if err == nil {
		err = fn(di)
	}
	if err == nil {
		err = img.writeInodeLocked(di)
	}
	if err := img.finishOpTxAndUnlock(tx, err); err != nil {
		return nil, err
	}
	return di, nil
}

// +checklocks:img.mu
func (img *Image) writeInodeLocked(di *DiskInode) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	_, _, byteOff, err := img.inodeLocation(di.Ino)
	if err != nil {
		return err
	}
	bs := int64(img.sb.BlockSize)
	blk := uint64(byteOff / bs)
	offInBlk := int(byteOff % bs)
	buf := img.scratchBlk
	if err := img.readMetaBlockLocked(blk, buf); err != nil {
		return err
	}
	raw := di.Serialize(img.sb)
	copy(buf[offInBlk:offInBlk+len(raw)], raw)
	return img.writeMetaBlockLocked(blk, buf)
}

// +checklocks:img.mu
func (img *Image) blocksInGroup(g uint32) uint32 {
	start := uint64(img.sb.FirstDataBlock) + uint64(g)*uint64(img.sb.BlocksPerGroup)
	rem := img.sb.BlocksCount - start
	if rem < uint64(img.sb.BlocksPerGroup) {
		return uint32(rem)
	}
	return img.sb.BlocksPerGroup
}

func isPowerOf(n, base uint32) bool {
	if n == 0 {
		return false
	}
	for n%base == 0 {
		n /= base
	}
	return n == 1
}

// +checklocks:img.mu
func (img *Image) hasBackupSuper(g uint32) bool {
	if g == 0 {
		return true
	}
	if img.sb.FeatureROCompat&ROCompatSparseSuper == 0 {
		return true
	}
	return g == 1 || isPowerOf(g, 3) || isPowerOf(g, 5) || isPowerOf(g, 7)
}

// +checklocks:img.mu
func (img *Image) inodeTableBlocks() uint64 {
	return (uint64(img.sb.InodesPerGroup)*uint64(img.sb.InodeSize) + uint64(img.sb.BlockSize) - 1) / uint64(img.sb.BlockSize)
}

func setBit(bm []byte, bit uint32) {
	bm[bit/8] |= 1 << (bit % 8)
}

func clearBit(bm []byte, bit uint32) {
	bm[bit/8] &^= 1 << (bit % 8)
}

func testBit(bm []byte, bit uint32) bool {
	return bm[bit/8]&(1<<(bit%8)) != 0
}

// +checklocks:img.mu
func (img *Image) loadBlockBitmapLocked(g uint32) ([]byte, error) {
	gd := img.groups[g]
	bm := make([]byte, img.sb.BlockSize)
	if gd.Flags&BGBlockUninit == 0 {
		if err := img.readMetaBlockLocked(gd.BlockBitmap, bm); err != nil {
			return nil, err
		}
		return bm, nil
	}

	img.snapshotGroupLocked(g)
	groupStart := uint64(img.sb.FirstDataBlock) + uint64(g)*uint64(img.sb.BlocksPerGroup)
	groupLen := img.blocksInGroup(g)

	if img.hasBackupSuper(g) {
		gdtBlocks := (uint64(img.sb.GroupCount)*uint64(img.sb.DescSize) + uint64(img.sb.BlockSize) - 1) / uint64(img.sb.BlockSize)
		reservedGDT := uint64(binary.LittleEndian.Uint16(img.sb.Raw[0xCE:]))
		metaBlocks := 1 + gdtBlocks + reservedGDT
		for i := uint64(0); i < metaBlocks && i < uint64(groupLen); i++ {
			setBit(bm, uint32(i))
		}
	}

	markIfInGroup := func(blk uint64) {
		if blk >= groupStart && blk < groupStart+uint64(groupLen) {
			setBit(bm, uint32(blk-groupStart))
		}
	}
	// Under INCOMPAT_FLEX_BG, a group may host bitmaps and inode tables for
	// sibling groups; mark metadata blocks belonging to any group that fall
	// within this group's range.
	itBlocks := img.inodeTableBlocks()
	for _, ogd := range img.groups {
		markIfInGroup(ogd.BlockBitmap)
		markIfInGroup(ogd.InodeBitmap)
		if ogd.InodeTable+itBlocks > groupStart && ogd.InodeTable < groupStart+uint64(groupLen) {
			for i := uint64(0); i < itBlocks; i++ {
				markIfInGroup(ogd.InodeTable + i)
			}
		}
	}

	totalBits := img.sb.BlockSize * 8
	for bit := groupLen; bit < totalBits; bit++ {
		setBit(bm, bit)
	}

	gd.Flags &^= BGBlockUninit
	return bm, nil
}

// +checklocks:img.mu
func (img *Image) saveBlockBitmapLocked(g uint32, bm []byte) error {
	img.snapshotGroupLocked(g)
	gd := img.groups[g]
	if err := img.writeMetaBlockLocked(gd.BlockBitmap, bm); err != nil {
		return err
	}
	if img.sb.HasMetadataCsum() {
		nbytes := int(img.sb.ClustersPerGrp / 8)
		gd.BlockBitmapCsum = bitmapChecksum(img.sb, bm, nbytes)
	}
	return img.writeGroupDescLocked(g)
}

// +checklocks:img.mu
func (img *Image) loadInodeBitmapLocked(g uint32) ([]byte, error) {
	gd := img.groups[g]
	bm := make([]byte, img.sb.BlockSize)
	if gd.Flags&BGInodeUninit == 0 {
		if err := img.readMetaBlockLocked(gd.InodeBitmap, bm); err != nil {
			return nil, err
		}
		return bm, nil
	}

	img.snapshotGroupLocked(g)
	if gd.Flags&BGInodeZeroed == 0 {
		zeroBlk := make([]byte, img.sb.BlockSize)
		itBlocks := img.inodeTableBlocks()
		for i := uint64(0); i < itBlocks; i++ {
			if err := img.writeMetaBlockLocked(gd.InodeTable+i, zeroBlk); err != nil {
				return nil, err
			}
		}
		gd.Flags |= BGInodeZeroed
	}

	totalBits := img.sb.BlockSize * 8
	for bit := img.sb.InodesPerGroup; bit < totalBits; bit++ {
		setBit(bm, bit)
	}
	gd.Flags &^= BGInodeUninit
	return bm, nil
}

// +checklocks:img.mu
func (img *Image) saveInodeBitmapLocked(g uint32, bm []byte) error {
	img.snapshotGroupLocked(g)
	gd := img.groups[g]
	if err := img.writeMetaBlockLocked(gd.InodeBitmap, bm); err != nil {
		return err
	}
	if img.sb.HasMetadataCsum() {
		nbytes := int(img.sb.InodesPerGroup / 8)
		gd.InodeBitmapCsum = bitmapChecksum(img.sb, bm, nbytes)
	}
	return img.writeGroupDescLocked(g)
}

// +checklocks:img.mu
func (img *Image) isBlockPinnedFreeLocked(blk uint64) bool {
	if _, ok := img.uncommittedFree[blk]; ok {
		return true
	}
	if img.activeTx != nil {
		if _, ok := img.activeTx.freedBlocks[blk]; ok {
			return true
		}
	}
	return false
}

// allocContiguousBlocksLocked allocates up to maxCount contiguous free data
// blocks in a single block group, updating bitmap/GDT/SB once. If zeroBlocks is
// true, newly allocated blocks are zeroed on disk (skip when caller will
// immediately overwrite all bytes of the allocated blocks).
//
// +checklocks:img.mu
func (img *Image) allocContiguousBlocksLocked(hintBlock uint64, maxCount uint32, isMeta, zeroBlocks bool) (uint64, uint32, error) {
	if img.readOnly {
		return 0, 0, linuxerr.EROFS
	}
	if img.sb.FreeBlocksCount == 0 || maxCount == 0 {
		return 0, 0, linuxerr.ENOSPC
	}
	if maxCount > ExtentMaxInitLen {
		maxCount = ExtentMaxInitLen
	}

	startGroup := uint32(0)
	var preferredBit uint32
	hasPreferred := false
	if hintBlock >= uint64(img.sb.FirstDataBlock) && hintBlock < img.sb.BlocksCount {
		rel := hintBlock - uint64(img.sb.FirstDataBlock)
		startGroup = uint32(rel / uint64(img.sb.BlocksPerGroup))
		preferredBit = uint32(rel % uint64(img.sb.BlocksPerGroup))
		hasPreferred = true
	}

	for offset := uint32(0); offset < img.sb.GroupCount; offset++ {
		g := (startGroup + offset) % img.sb.GroupCount
		gd := img.groups[g]
		if gd.FreeBlocksCount == 0 {
			continue
		}
		bm, err := img.loadBlockBitmapLocked(g)
		if err != nil {
			return 0, 0, err
		}
		groupBase := uint64(img.sb.FirstDataBlock) + uint64(g)*uint64(img.sb.BlocksPerGroup)
		limit := img.blocksInGroup(g)
		startBit := ^uint32(0)
		if offset == 0 && hasPreferred && preferredBit < limit && !testBit(bm, preferredBit) && !img.isBlockPinnedFreeLocked(groupBase+uint64(preferredBit)) {
			startBit = preferredBit
		} else {
			hintBit := img.groupBlockHint[g]
			if hintBit >= limit {
				hintBit = 0
			}
			for b := hintBit; b < limit; b++ {
				if !testBit(bm, b) && !img.isBlockPinnedFreeLocked(groupBase+uint64(b)) {
					startBit = b
					break
				}
			}
			if startBit == ^uint32(0) && hintBit > 0 {
				for b := uint32(0); b < hintBit; b++ {
					if !testBit(bm, b) && !img.isBlockPinnedFreeLocked(groupBase+uint64(b)) {
						startBit = b
						break
					}
				}
			}
		}
		if startBit == ^uint32(0) {
			continue
		}

		// Extend contiguously up to maxCount free, unpinned bits.
		got := uint32(1)
		for got < maxCount && startBit+got < limit && !testBit(bm, startBit+got) && !img.isBlockPinnedFreeLocked(groupBase+uint64(startBit+got)) {
			got++
		}
		nextHint := startBit + got
		if nextHint >= limit {
			nextHint = 0
		}
		img.groupBlockHint[g] = nextHint

		firstBlk := groupBase + uint64(startBit)
		if zeroBlocks {
			zero := make([]byte, img.sb.BlockSize)
			for i := uint32(0); i < got; i++ {
				if isMeta {
					if err := img.writeMetaBlockLocked(firstBlk+uint64(i), zero); err != nil {
						return 0, 0, err
					}
				} else {
					if err := img.writeDataBlockLocked(firstBlk+uint64(i), zero); err != nil {
						return 0, 0, err
					}
				}
			}
		}

		img.snapshotGroupLocked(g)
		for i := uint32(0); i < got; i++ {
			setBit(bm, startBit+i)
		}
		gd.FreeBlocksCount -= got
		img.sb.FreeBlocksCount -= uint64(got)
		if err := img.saveBlockBitmapLocked(g, bm); err != nil {
			return 0, 0, err
		}
		if err := img.writeSuperBlockLocked(); err != nil {
			return 0, 0, err
		}
		return firstBlk, got, nil
	}
	return 0, 0, linuxerr.ENOSPC
}

// +checklocks:img.mu
func (img *Image) allocBlockLocked(hintBlock uint64, isMeta bool) (uint64, error) {
	blk, _, err := img.allocContiguousBlocksLocked(hintBlock, 1, isMeta, true)
	return blk, err
}

// +checklocks:img.mu
func (img *Image) freeBlockLocked(blk uint64, isMeta bool) error {
	return img.freeBlockRangeLocked(blk, 1, isMeta)
}

// freeBlockRangeLocked frees count contiguous blocks starting at startBlk,
// batching bitmap/GDT/SB writes once per affected block group.
//
// +checklocks:img.mu
func (img *Image) freeBlockRangeLocked(startBlk uint64, count uint32, isMeta bool) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	if count == 0 {
		return nil
	}
	if startBlk < uint64(img.sb.FirstDataBlock) || startBlk > img.sb.BlocksCount || uint64(count) > img.sb.BlocksCount-startBlk {
		return errCorrupt(fmt.Sprintf("freeBlockRange out of range: %d+%d", startBlk, count))
	}

	bpg := uint64(img.sb.BlocksPerGroup)
	var totalFreed uint64
	rem := uint64(count)
	cur := startBlk
	for rem > 0 {
		rel := cur - uint64(img.sb.FirstDataBlock)
		g := uint32(rel / bpg)
		bit := uint32(rel % bpg)
		inGroup := uint64(img.blocksInGroup(g) - bit)
		if inGroup > rem {
			inGroup = rem
		}

		bm, err := img.loadBlockBitmapLocked(g)
		if err != nil {
			return err
		}
		var groupFreed uint32
		var runStart uint64
		var runCount uint32
		for i := uint64(0); i < inGroup; i++ {
			blk := cur + i
			if isMeta {
				img.revokeMetaBlockLocked(blk)
			}
			if img.activeTx != nil {
				img.activeTx.freedBlocks[blk] = struct{}{}
			}
			b := bit + uint32(i)
			if testBit(bm, b) {
				clearBit(bm, b)
				groupFreed++
				if !isMeta && img.activeTx != nil {
					if runCount == 0 {
						runStart = blk
						runCount = 1
					} else if blk == runStart+uint64(runCount) {
						runCount++
					} else {
						img.activeTx.freedData = append(img.activeTx.freedData, blockRange{start: runStart, count: runCount})
						runStart = blk
						runCount = 1
					}
				}
			}
		}
		if runCount > 0 && img.activeTx != nil {
			img.activeTx.freedData = append(img.activeTx.freedData, blockRange{start: runStart, count: runCount})
		}
		if groupFreed > 0 {
			// In batched mode, freed blocks remain pinned in uncommittedFree until
			// finalizeCommitLocked; rewinding here would point scans at pinned bits.
			if (img.commitMode != CommitModeBatched || img.journal == nil) && bit < img.groupBlockHint[g] {
				img.groupBlockHint[g] = bit
			}
			img.snapshotGroupLocked(g)
			img.groups[g].FreeBlocksCount += groupFreed
			img.sb.FreeBlocksCount += uint64(groupFreed)
			totalFreed += uint64(groupFreed)
			if err := img.saveBlockBitmapLocked(g, bm); err != nil {
				return err
			}
		}
		cur += inGroup
		rem -= inGroup
	}
	if totalFreed > 0 {
		return img.writeSuperBlockLocked()
	}
	return nil
}

// +checklocks:img.mu
func (img *Image) allocInodeLocked(mode uint16, uid, gid uint32, isDir bool, now time.Time) (*DiskInode, error) {
	if img.readOnly {
		return nil, linuxerr.EROFS
	}
	if img.sb.FreeInodesCount == 0 {
		return nil, linuxerr.ENOSPC
	}

	for g := uint32(0); g < img.sb.GroupCount; g++ {
		gd := img.groups[g]
		if gd.FreeInodesCount == 0 {
			continue
		}
		bm, err := img.loadInodeBitmapLocked(g)
		if err != nil {
			return nil, err
		}
		minBit := uint32(0)
		if g == 0 && img.sb.FirstIno > 1 {
			minBit = img.sb.FirstIno - 1
		}
		hintBit := img.groupInodeHint[g]
		if hintBit < minBit || hintBit >= img.sb.InodesPerGroup {
			hintBit = minBit
		}
		bit := ^uint32(0)
		for b := hintBit; b < img.sb.InodesPerGroup; b++ {
			if !testBit(bm, b) {
				bit = b
				break
			}
		}
		if bit == ^uint32(0) && hintBit > minBit {
			for b := minBit; b < hintBit; b++ {
				if !testBit(bm, b) {
					bit = b
					break
				}
			}
		}
		if bit == ^uint32(0) {
			continue
		}
		nextHint := bit + 1
		if nextHint >= img.sb.InodesPerGroup {
			nextHint = minBit
		}
		img.groupInodeHint[g] = nextHint

		img.snapshotGroupLocked(g)
		setBit(bm, bit)
		gd.FreeInodesCount--
		if isDir {
			gd.UsedDirsCount++
		}
		maxUnused := img.sb.InodesPerGroup - (bit + 1)
		if gd.ItableUnused > maxUnused {
			gd.ItableUnused = maxUnused
		}
		img.sb.FreeInodesCount--
		if err := img.saveInodeBitmapLocked(g, bm); err != nil {
			return nil, err
		}
		if err := img.writeSuperBlockLocked(); err != nil {
			return nil, err
		}

		ino := g*img.sb.InodesPerGroup + bit + 1
		extraISize := uint16(0)
		if img.sb.InodeSize > MinInodeSize {
			extraISize = img.sb.WantExtraISize
			if extraISize == 0 {
				extraISize = 32
			}
			if int(MinInodeSize)+int(extraISize) > int(img.sb.InodeSize) {
				extraISize = img.sb.InodeSize - MinInodeSize
			}
		}

		di := &DiskInode{
			Ino:        ino,
			Raw:        make([]byte, img.sb.InodeSize),
			Mode:       mode,
			UID:        uid,
			GID:        gid,
			Atime:      now,
			Ctime:      now,
			Mtime:      now,
			Crtime:     now,
			Dtime:      0,
			LinksCount: 1,
			Generation: 1,
			ExtraISize: extraISize,
		}
		if di.IsRegular() || di.IsDir() {
			di.Flags |= InodeExtentsFl
			initEmptyExtentHeader(di.Block[:], ExtentMaxInodeItems)
		}
		if err := img.writeInodeLocked(di); err != nil {
			return nil, err
		}
		return di, nil
	}
	return nil, linuxerr.ENOSPC
}

// +checklocks:img.mu
func (img *Image) freeInodeLocked(di *DiskInode) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	if di.Ino < img.sb.FirstIno {
		return errInvalid("cannot free reserved inode")
	}
	isDir := di.IsDir()
	if err := img.freeInodeBlocksLocked(di); err != nil {
		return err
	}

	di.LinksCount = 0
	di.Size = 0
	di.Blocks = 0
	di.Dtime = uint32(time.Now().Unix())
	if err := img.writeInodeLocked(di); err != nil {
		return err
	}

	g := (di.Ino - 1) / img.sb.InodesPerGroup
	bit := (di.Ino - 1) % img.sb.InodesPerGroup
	bm, err := img.loadInodeBitmapLocked(g)
	if err != nil {
		return err
	}
	if !testBit(bm, bit) {
		return nil
	}
	img.snapshotGroupLocked(g)
	clearBit(bm, bit)
	if bit < img.groupInodeHint[g] {
		img.groupInodeHint[g] = bit
	}
	gd := img.groups[g]
	gd.FreeInodesCount++
	if isDir && gd.UsedDirsCount > 0 {
		gd.UsedDirsCount--
	}
	img.sb.FreeInodesCount++
	if err := img.saveInodeBitmapLocked(g, bm); err != nil {
		return err
	}
	return img.writeSuperBlockLocked()
}
