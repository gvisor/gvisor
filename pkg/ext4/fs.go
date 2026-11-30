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
	"fmt"
	"time"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sync"
)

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

	// MaxBatchBlocks caps the dirty metadata blocks in a compound runningTx
	// before auto-committing. Defaults to min(journalMax/4, 128).
	MaxBatchBlocks int

	// BufferCacheBlocks sets the bounded metadata buffer cache capacity in blocks.
	// Defaults to 2048 blocks (8 MiB at 4 KiB block size).
	BufferCacheBlocks int
	// CommitInterval controls background JBD2 commit frequency in CommitModeBatched.
	// Zero disables the background ticker (commits happen on MaxBatchBlocks/Commit/Sync/Close).
	CommitInterval time.Duration
}

// Image represents an open ext4 filesystem image backed by a BlockDevice.
type Image struct {
	dev            BlockDevice
	readOnly       bool
	commitMode     CommitMode
	syncMode       SyncMode
	maxBatchBlocks int

	// mu serializes on-disk metadata mutations, JBD2 transactions, buffer cache,
	// and allocator updates.
	mu               sync.Mutex
	sb               *SuperBlock
	groups           []*GroupDesc
	bufCache         *metaBufferCache
	scratchBlk       []byte // reusable block-sized scratch under mu
	groupsSnap       []GroupDesc
	journal          *jbd2Journal
	runningTx        *journalTx // open compound transaction (batched mode)
	activeTx         *journalTx // current single-operation scratch (for atomic rollback)
	replayedTxs      int
	recoveredOrphans int
	sbDirty          bool
	closed           bool
	stopTicker       chan struct{}
	tickerDone       chan struct{}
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

	img := &Image{
		dev:            dev,
		readOnly:       opts.ReadOnly,
		commitMode:     opts.CommitMode,
		syncMode:       opts.SyncMode,
		maxBatchBlocks: opts.MaxBatchBlocks,
		sb:             sb,
		groups:         groups,
		bufCache:       newMetaBufferCache(opts.BufferCacheBlocks, sb.BlockSize),
		scratchBlk:     make([]byte, sb.BlockSize),
	}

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
			}
			if err := img.enableJournalForRWLocked(j); err != nil {
				return nil, err
			}
			img.journal = j
			if img.maxBatchBlocks <= 0 {
				maxLog := int(j.sb.maxLen - j.sb.first)
				img.maxBatchBlocks = min(maxLog/4, 128)
				if img.maxBatchBlocks < 16 {
					img.maxBatchBlocks = 16
				}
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
		if img.sb.LastOrphan != 0 {
			recovered, err := img.recoverOrphansLocked()
			if err != nil {
				return nil, fmt.Errorf("orphan recovery failed: %w", err)
			}
			img.recoveredOrphans = recovered
		}

		if img.commitMode == CommitModeBatched && img.journal != nil && opts.CommitInterval > 0 {
			img.stopTicker = make(chan struct{})
			img.tickerDone = make(chan struct{})
			go img.commitLoop(opts.CommitInterval)
		}
	}

	return img, nil
}

func (img *Image) commitLoop(interval time.Duration) {
	defer close(img.tickerDone)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-img.stopTicker:
			return
		case <-t.C:
			_ = img.Commit()
		}
	}
}

func loadSuperAndGroups(dev BlockDevice, readOnly bool) (*SuperBlock, []*GroupDesc, error) {
	var rawSB [SuperBlockSize]byte
	if _, err := dev.ReadAt(rawSB[:], SuperBlockOffset); err != nil {
		return nil, nil, fmt.Errorf("reading ext4 superblock: %w", err)
	}
	sb, err := ParseSuperBlock(rawSB[:])
	if err != nil {
		return nil, nil, err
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
	gdtLen := int(sb.GroupCount) * int(sb.DescSize)
	rawGDT := make([]byte, gdtLen)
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

// ReadOnly reports whether the image was opened read-only.
func (img *Image) ReadOnly() bool { return img.readOnly }

// BlockSize returns the filesystem block size in bytes.
func (img *Image) BlockSize() uint32 { return img.sb.BlockSize }

// SuperBlock returns a snapshot copy of the superblock.
func (img *Image) SuperBlock() SuperBlock {
	img.mu.Lock()
	defer img.mu.Unlock()
	return *img.sb
}

// Commit flushes any open compound running transaction into the JBD2 journal
// (making all batched ops crash-recoverable without forcing a checkpoint).
func (img *Image) Commit() error {
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.closed || img.readOnly {
		return nil
	}
	return img.commitRunningTxLocked()
}

func (img *Image) commitRunningTxLocked() error {
	if img.runningTx == nil {
		return nil
	}
	tx := img.runningTx
	img.runningTx = nil
	return img.commitTxLocked(tx)
}

// Sync commits any open compound transaction, checkpoints uncheckpointed JBD2
// transactions to home blocks, and syncs dev (if SyncModeFsync).
func (img *Image) Sync() error {
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.closed || img.readOnly {
		return nil
	}
	if err := img.commitRunningTxLocked(); err != nil {
		return err
	}
	if err := img.checkpointAllLocked(); err != nil {
		return err
	}
	if img.sbDirty {
		img.sb.WTime = uint32(time.Now().Unix())
		if err := img.writeSuperBlockRawLocked(); err != nil {
			return err
		}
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
	img.mu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.closed {
		return nil
	}
	img.closed = true
	var firstErr error
	if !img.readOnly {
		if err := img.commitRunningTxLocked(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := img.checkpointAllLocked(); err != nil && firstErr == nil {
			firstErr = err
		}
		img.sb.WTime = uint32(time.Now().Unix())
		img.sb.State |= StateValidFS
		img.sb.FeatureIncompat &^= IncompatRecover
		if err := img.writeSuperBlockRawLocked(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := img.syncIfNeeded(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := img.dev.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// withTxLocked executes fn atomically. On error, op-level metadata and SB/GDT
// state roll back cleanly without affecting any already-staged compound tx.
// On success, opTx merges into runningTx and commits immediately (PerOp mode)
// or when runningTx reaches maxBatchBlocks (Batched mode).
func (img *Image) withTxLocked(fn func() error) error {
	if img.activeTx != nil {
		return fn()
	}

	sbSnap := *img.sb
	if len(img.groupsSnap) != len(img.groups) {
		img.groupsSnap = make([]GroupDesc, len(img.groups))
		for i, gd := range img.groups {
			img.groupsSnap[i].Raw = make([]byte, len(gd.Raw))
		}
	}
	for i, gd := range img.groups {
		rawDst := img.groupsSnap[i].Raw
		img.groupsSnap[i] = *gd
		copy(rawDst, gd.Raw)
		img.groupsSnap[i].Raw = rawDst
	}

	opTx := newJournalTx()
	img.activeTx = opTx

	if err := fn(); err != nil {
		img.activeTx = nil
		*img.sb = sbSnap
		for i := range img.groupsSnap {
			rawDst := img.groups[i].Raw
			*img.groups[i] = img.groupsSnap[i]
			copy(rawDst, img.groupsSnap[i].Raw)
			img.groups[i].Raw = rawDst
		}
		return err
	}

	img.activeTx = nil
	if len(opTx.dirtyMeta) == 0 && len(opTx.revoked) == 0 {
		return nil
	}

	if img.commitMode == CommitModePerOp || img.journal == nil {
		return img.commitTxLocked(opTx)
	}

	// Compound group-commit path (CommitModeBatched).
	if img.runningTx == nil {
		img.runningTx = newJournalTx()
	}
	img.runningTx.mergeFrom(opTx)
	if len(img.runningTx.dirtyMeta)+len(img.runningTx.revoked) >= img.maxBatchBlocks {
		return img.commitRunningTxLocked()
	}
	return nil
}

func (img *Image) readBlockRaw(blk uint64, buf []byte) error {
	if blk >= img.sb.BlocksCount {
		return errCorrupt(fmt.Sprintf("block %d out of range (%d)", blk, img.sb.BlocksCount))
	}
	_, err := img.dev.ReadAt(buf[:img.sb.BlockSize], int64(blk)*int64(img.sb.BlockSize))
	return err
}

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
// 3. journal.latestUncheckpted (committed JBD2 txs awaiting checkpoint)
// 4. bufCache (bounded clean metadata LRU)
// 5. raw BlockDevice read (populating bufCache)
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

func (img *Image) writeMetaBlockLocked(blk uint64, buf []byte) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	if blk >= img.sb.BlocksCount {
		return errCorrupt(fmt.Sprintf("block %d out of range (%d)", blk, img.sb.BlocksCount))
	}
	if img.activeTx != nil {
		cp := make([]byte, img.sb.BlockSize)
		copy(cp, buf[:img.sb.BlockSize])
		img.activeTx.dirtyMeta[blk] = cp
		delete(img.activeTx.revoked, blk)
		return nil
	}
	if err := img.writeBlockRaw(blk, buf); err != nil {
		return err
	}
	img.bufCache.put(blk, buf)
	return nil
}

func (img *Image) writeDataBlockLocked(blk uint64, buf []byte) error {
	if err := img.writeBlockRaw(blk, buf); err != nil {
		return err
	}
	if img.activeTx != nil {
		img.activeTx.wroteData = true
	}
	return nil
}

func (img *Image) revokeMetaBlockLocked(blk uint64) {
	img.bufCache.invalidate(blk)
	if img.activeTx != nil {
		delete(img.activeTx.dirtyMeta, blk)
		img.activeTx.revoked[blk] = true
	}
}

func (img *Image) superBlockLocation() (blk uint64, offInBlk int) {
	bs := uint64(img.sb.BlockSize)
	return SuperBlockOffset / bs, int(SuperBlockOffset % bs)
}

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
	img.sbDirty = false
	return nil
}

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
	img.sbDirty = false
	return img.writeMetaBlockLocked(blk, buf)
}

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
	img.mu.Lock()
	defer img.mu.Unlock()
	return img.readInodeLocked(ino)
}

func (img *Image) readInodeLocked(ino uint32) (*DiskInode, error) {
	_, _, byteOff, err := img.inodeLocation(ino)
	if err != nil {
		return nil, err
	}
	bs := int64(img.sb.BlockSize)
	blk := uint64(byteOff / bs)
	offInBlk := int(byteOff % bs)
	buf := img.scratchBlk
	if err := img.readMetaBlockLocked(blk, buf); err != nil {
		return nil, err
	}
	return ParseInode(img.sb, ino, buf[offInBlk:offInBlk+int(img.sb.InodeSize)])
}

// WriteInode serializes and persists inode di inside a JBD2 transaction.
func (img *Image) WriteInode(di *DiskInode) error {
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.readOnly {
		return linuxerr.EROFS
	}
	return img.withTxLocked(func() error {
		return img.writeInodeLocked(di)
	})
}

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

func (img *Image) hasBackupSuper(g uint32) bool {
	if g == 0 {
		return true
	}
	if img.sb.FeatureROCompat&ROCompatSparseSuper == 0 {
		return true
	}
	return g == 1 || isPowerOf(g, 3) || isPowerOf(g, 5) || isPowerOf(g, 7)
}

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

func (img *Image) loadBlockBitmapLocked(g uint32) ([]byte, error) {
	gd := img.groups[g]
	bm := make([]byte, img.sb.BlockSize)
	if gd.Flags&BGBlockUninit == 0 {
		if err := img.readMetaBlockLocked(gd.BlockBitmap, bm); err != nil {
			return nil, err
		}
		return bm, nil
	}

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
	markIfInGroup(gd.BlockBitmap)
	markIfInGroup(gd.InodeBitmap)
	itBlocks := img.inodeTableBlocks()
	for i := uint64(0); i < itBlocks; i++ {
		markIfInGroup(gd.InodeTable + i)
	}

	totalBits := img.sb.BlockSize * 8
	for bit := groupLen; bit < totalBits; bit++ {
		setBit(bm, bit)
	}

	gd.Flags &^= BGBlockUninit
	return bm, nil
}

func (img *Image) saveBlockBitmapLocked(g uint32, bm []byte) error {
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

func (img *Image) loadInodeBitmapLocked(g uint32) ([]byte, error) {
	gd := img.groups[g]
	bm := make([]byte, img.sb.BlockSize)
	if gd.Flags&BGInodeUninit == 0 {
		if err := img.readMetaBlockLocked(gd.InodeBitmap, bm); err != nil {
			return nil, err
		}
		return bm, nil
	}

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

func (img *Image) saveInodeBitmapLocked(g uint32, bm []byte) error {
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

// allocContiguousBlocksLocked allocates up to maxCount contiguous free data
// blocks in a single block group, updating bitmap/GDT/SB once. If zeroBlocks is
// true, newly allocated blocks are zeroed on disk (skip when caller will
// immediately overwrite all bytes of the allocated blocks).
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
		limit := img.blocksInGroup(g)
		startBit := ^uint32(0)
		if offset == 0 && hasPreferred && preferredBit < limit && !testBit(bm, preferredBit) {
			startBit = preferredBit
		} else {
			for b := uint32(0); b < limit; b++ {
				if !testBit(bm, b) {
					startBit = b
					break
				}
			}
		}
		if startBit == ^uint32(0) {
			continue
		}

		// Extend contiguously up to maxCount free bits.
		got := uint32(1)
		for got < maxCount && startBit+got < limit && !testBit(bm, startBit+got) {
			got++
		}

		firstBlk := uint64(img.sb.FirstDataBlock) + uint64(g)*uint64(img.sb.BlocksPerGroup) + uint64(startBit)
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

		for i := uint32(0); i < got; i++ {
			setBit(bm, startBit+i)
		}
		gd.FreeBlocksCount -= got
		img.sb.FreeBlocksCount -= uint64(got)
		img.sbDirty = true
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

func (img *Image) allocBlockLocked(hintBlock uint64, isMeta bool) (uint64, error) {
	blk, _, err := img.allocContiguousBlocksLocked(hintBlock, 1, isMeta, true)
	return blk, err
}

func (img *Image) freeBlockLocked(blk uint64, isMeta bool) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	if blk < uint64(img.sb.FirstDataBlock) || blk >= img.sb.BlocksCount {
		return errCorrupt(fmt.Sprintf("freeBlock out of range: %d", blk))
	}
	if isMeta {
		img.revokeMetaBlockLocked(blk)
	}
	rel := blk - uint64(img.sb.FirstDataBlock)
	g := uint32(rel / uint64(img.sb.BlocksPerGroup))
	bit := uint32(rel % uint64(img.sb.BlocksPerGroup))
	bm, err := img.loadBlockBitmapLocked(g)
	if err != nil {
		return err
	}
	if !testBit(bm, bit) {
		return nil
	}
	clearBit(bm, bit)
	img.groups[g].FreeBlocksCount++
	img.sb.FreeBlocksCount++
	img.sbDirty = true
	if err := img.saveBlockBitmapLocked(g, bm); err != nil {
		return err
	}
	return img.writeSuperBlockLocked()
}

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
		startBit := uint32(0)
		if g == 0 && img.sb.FirstIno > 1 {
			startBit = img.sb.FirstIno - 1
		}
		bit := ^uint32(0)
		for b := startBit; b < img.sb.InodesPerGroup; b++ {
			if !testBit(bm, b) {
				bit = b
				break
			}
		}
		if bit == ^uint32(0) {
			continue
		}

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
		img.sbDirty = true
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
	clearBit(bm, bit)
	gd := img.groups[g]
	gd.FreeInodesCount++
	if isDir && gd.UsedDirsCount > 0 {
		gd.UsedDirsCount--
	}
	img.sb.FreeInodesCount++
	img.sbDirty = true
	if err := img.saveInodeBitmapLocked(g, bm); err != nil {
		return err
	}
	return img.writeSuperBlockLocked()
}
