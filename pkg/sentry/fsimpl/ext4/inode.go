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
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel/pipe"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// +stateify savable
type inode struct {
	inodeRefs

	fs    *filesystem
	ino   uint32
	ftype uint16 // immutable file type bits (mode & linux.S_IFMT)

	// Immutable special-file backing objects (non-nil only for S_IFIFO / S_IFSOCK).
	fifo     *pipe.VFSPipe
	endpoint transport.BoundEndpoint

	// writeMu serializes writes and truncates (including O_APPEND offset reads
	// and size updates) and is ordered above mm.activeMu (never acquired by Translate).
	writeMu sync.Mutex `state:"nosave"`

	// mu protects cached metadata fields (except size/diskSize/dirtyBytes which
	// are protected by dataMu). Never nested with dataMu.
	mu sync.Mutex `state:"nosave"`
	// +checklocks:mu
	mode uint16
	// +checklocks:mu
	uid uint32
	// +checklocks:mu
	gid uint32
	// +checklocks:mu
	rdevMajor uint32
	// +checklocks:mu
	rdevMinor uint32
	// +checklocks:mu
	blocks uint64 // in 512-byte sectors
	// +checklocks:mu
	nlink uint16
	// +checklocks:mu
	atime time.Time `state:".(savedTime)"`
	// +checklocks:mu
	mtime time.Time `state:".(savedTime)"`
	// +checklocks:mu
	ctime time.Time `state:".(savedTime)"`
	// +checklocks:mu
	dirtyMeta bool
	// +checklocks:mu
	dirtyAtime bool
	// +checklocks:mu
	metaSeq uint64
	// +checklocks:mu
	hasSecCap bool
	// +checklocks:mu
	unlinked bool

	// mapsMu protects mappings.
	mapsMu sync.Mutex `state:"nosave"`
	// +checklocks:mapsMu
	mappings memmap.MappingSet

	// dataMu protects size, diskSize, dirtyBytes, cache, and dirty page tracking
	// for memmap.Mappable. Never nested with mu.
	dataMu sync.RWMutex `state:"nosave"`
	// +checklocks:dataMu
	size uint64
	// +checklocks:dataMu
	diskSize uint64
	// +checklocks:dataMu
	dirtyBytes uint64 // bytes of dirty cached pages pending writeback
	// +checklocks:dataMu
	cache fsutil.FileRangeSet
	// +checklocks:dataMu
	dirty fsutil.DirtySet

	locks    vfs.FileLocks
	watches  vfs.Watches
	landlock vfs.LandlockFileSlot
}

// +checklocks:fs.mu
func (fs *filesystem) getOrLoadInodeLocked(ino uint32) (*inode, error) {
	for {
		if existing, ok := fs.inodes[ino]; ok {
			if existing.TryIncRef() {
				return existing, nil
			}
			// existing's refcount just reached 0; mark it dying and wait for its
			// destructor to finish flushing/freeing before reloading from disk.
			delete(fs.inodes, ino)
			fs.dying[ino] = struct{}{}
			fs.teardownCond.Wait()
			continue
		}
		if _, dying := fs.dying[ino]; dying {
			fs.teardownCond.Wait()
			continue
		}
		break
	}
	di, err := fs.image.ReadInode(ino)
	if err != nil {
		return nil, translateError(err)
	}
	i := fs.registerInodeLocked(di)
	// Existing on-disk inode might carry security.capability xattr.
	i.mu.Lock()
	i.hasSecCap = true
	i.mu.Unlock()
	return i, nil
}

// +checklocks:fs.mu
func (fs *filesystem) registerInodeLocked(di *ext4.DiskInode) *inode {
	ft := di.FileType()
	var rdevMaj, rdevMin uint32
	if ft == linux.S_IFCHR || ft == linux.S_IFBLK {
		rdevMaj, rdevMin = ext4.DecodeDev(di)
	}
	var fifo *pipe.VFSPipe
	if ft == linux.S_IFIFO {
		fifo = pipe.NewVFSPipe(true /* isNamed */, pipe.DefaultPipeSize)
	}
	i := &inode{
		fs:        fs,
		ino:       di.Ino,
		ftype:     ft,
		fifo:      fifo,
		mode:      di.Mode,
		uid:       di.UID,
		gid:       di.GID,
		rdevMajor: rdevMaj,
		rdevMinor: rdevMin,
		size:      di.Size,
		diskSize:  di.Size,
		blocks:    di.Sectors(fs.image.BlockSize()),
		nlink:     di.LinksCount,
		atime:     di.Atime,
		mtime:     di.Mtime,
		ctime:     di.Ctime,
	}
	i.InitRefs()
	fs.inodes[di.Ino] = i
	return i
}

// refreshNonDataFromDisk refreshes non-size metadata from disk without
// clobbering unflushed regular-file size or dirty buffered timestamps.
func (i *inode) refreshNonDataFromDisk() {
	di, err := i.fs.image.ReadInode(i.ino)
	if err != nil {
		return
	}
	i.applyDiskMeta(di)
}

// applyDiskMeta applies authoritative on-disk inode metadata to i without
// clobbering unflushed regular-file size or dirty buffered timestamps.
func (i *inode) applyDiskMeta(di *ext4.DiskInode) {
	if !i.isRegular() {
		i.dataMu.Lock()
		i.size = di.Size
		i.diskSize = di.Size
		i.dataMu.Unlock()
	}
	i.mu.Lock()
	i.mode = di.Mode
	i.uid = di.UID
	i.gid = di.GID
	if i.ftype == linux.S_IFCHR || i.ftype == linux.S_IFBLK {
		i.rdevMajor, i.rdevMinor = ext4.DecodeDev(di)
	}
	i.blocks = di.Sectors(i.fs.image.BlockSize())
	i.nlink = di.LinksCount
	if !i.dirtyMeta {
		i.atime = di.Atime
		i.mtime = di.Mtime
		i.ctime = di.Ctime
	} else if di.Ctime.After(i.ctime) {
		i.ctime = di.Ctime
	}
	i.mu.Unlock()
}

type inodeDestroyer struct {
	ctx context.Context
	ino *inode
}

func (d inodeDestroyer) destroy() {
	i := d.ino
	i.fs.mu.Lock()
	if cur, ok := i.fs.inodes[i.ino]; ok && cur == i {
		delete(i.fs.inodes, i.ino)
	}
	i.fs.dying[i.ino] = struct{}{}
	i.fs.mu.Unlock()

	i.mu.Lock()
	unlinked := i.unlinked
	i.mu.Unlock()

	frozen := i.fs.savedFrozen.Load()
	if !unlinked && i.fs.image != nil && !frozen {
		_ = i.syncDirtyPages(d.ctx)
	}
	i.dataMu.Lock()
	freed := i.cache.DropAll(i.fs.mf)
	if freed > 0 {
		i.fs.cachedPages.Add(-freed)
	}
	i.dirty.RemoveAllAndAccount()
	i.setDirtyBytesLocked(0)
	i.dataMu.Unlock()

	if unlinked && i.fs.image != nil && !frozen {
		_ = i.fs.image.FreeInode(i.ino)
	}

	i.fs.mu.Lock()
	delete(i.fs.dying, i.ino)
	i.fs.teardownCond.Broadcast()
	i.fs.mu.Unlock()
}

// DecRef drops a reference on i, freeing cached pages and (if unlinked) the
// on-disk inode when the last reference is released.
func (i *inode) DecRef(ctx context.Context) {
	destroyer := inodeDestroyer{ctx: ctx, ino: i}
	i.inodeRefs.DecRef(destroyer.destroy)
}

// +checklocks:i.dataMu
func (i *inode) setDirtyBytesLocked(newBytes uint64) {
	if newBytes != i.dirtyBytes {
		i.fs.dirtyBytes.Add(int64(newBytes) - int64(i.dirtyBytes))
		i.dirtyBytes = newBytes
	}
}

func (i *inode) fileType() uint16 { return i.ftype }
func (i *inode) isDir() bool      { return i.ftype == linux.S_IFDIR }
func (i *inode) isRegular() bool  { return i.ftype == linux.S_IFREG }
func (i *inode) isSymlink() bool  { return i.ftype == linux.S_IFLNK }
