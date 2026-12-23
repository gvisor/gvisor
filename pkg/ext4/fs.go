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
	"errors"
	"fmt"
	"time"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sync"
)

// ErrUUIDMismatch is returned by OpenWithOptions when ExpectedUUID is set and
// does not match the on-disk superblock UUID (before any RW writes or replay).
var ErrUUIDMismatch = errors.New("ext4 superblock UUID mismatch")

// CommitMode controls how filesystem mutations are grouped into JBD2 transactions.
type CommitMode int

const (
	// CommitModePerOp commits a JBD2 transaction at the end of every filesystem
	// mutation (eager sentry-crash durability: every completed syscall is
	// immediately present in the host page cache JBD2 log).
	CommitModePerOp CommitMode = iota

	// CommitModeBatched coalesces multiple mutations into a compound running
	// transaction until MaxBatchBlocks dirty blocks accumulate or Commit/Sync/Close
	// is called (analogous to Linux ext4's periodic commit interval).
	CommitModeBatched
)

// SyncMode controls whether JBD2 issues host fsync(2) barriers.
type SyncMode int

const (
	// SyncModeNoFsync relies on ordered pwrite(2) into the host page cache for
	// sentry-crash durability (SIGKILL / OOM / panic), avoiding per-commit fsync.
	SyncModeNoFsync SyncMode = iota

	// SyncModeFsync issues host fsync(2) at every JBD2 data/commit/checkpoint
	// barrier for full host power-loss durability.
	SyncModeFsync
)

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
	commitErr        error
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
	if sb.FeatureCompat&ext4abi.CompatHasJournal != 0 {
		if opts.ReadOnly {
			if sb.FeatureIncompat&ext4abi.IncompatRecover != 0 {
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
	} else if sb.FeatureIncompat&ext4abi.IncompatRecover != 0 {
		return nil, errInvalid("INCOMPAT_RECOVER set without COMPAT_HAS_JOURNAL")
	}

	if !opts.ReadOnly {
		now := uint32(time.Now().Unix())
		img.sb.MTime = now
		img.sb.WTime = now
		img.sb.MntCount++
		img.sb.State &^= ext4abi.StateValidFS
		if img.journal != nil {
			img.sb.FeatureIncompat |= ext4abi.IncompatRecover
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
	if devSize < ext4abi.SuperBlockOffset+ext4abi.SuperBlockSize {
		return nil, nil, errCorrupt("device too small for ext4 superblock")
	}
	var rawSB [ext4abi.SuperBlockSize]byte
	if _, err := dev.ReadAt(rawSB[:], ext4abi.SuperBlockOffset); err != nil {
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
		if sb.FeatureROCompat&ext4abi.ROCompatReadonly != 0 {
			return nil, nil, linuxerr.EROFS
		}
		if sb.FeatureROCompat&ext4abi.ROCompatOrphanPresent != 0 {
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
	img.sb.State |= ext4abi.StateValidFS
	img.sb.FeatureIncompat &^= ext4abi.IncompatRecover
	if err := img.writeSuperBlockRawLocked(); err != nil {
		return err
	}
	return img.syncIfNeeded()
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
