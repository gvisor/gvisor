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
	goContext "context"
	"fmt"
	"os"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

var _ vfs.FilesystemImplSaveRestoreExtension = (*filesystem)(nil)

// PrepareSave implements vfs.FilesystemImplSaveRestoreExtension.PrepareSave.
func (fs *filesystem) PrepareSave(ctx context.Context, opts vfs.PrepareSaveOptions) error {
	if len(fs.iopts.UniqueID.Path) == 0 {
		return fmt.Errorf("ext4.filesystem with no UniqueID cannot be saved")
	}
	if err := fs.DrainDentryCache(ctx); err != nil {
		return err
	}
	if err := fs.Sync(ctx); err != nil {
		return err
	}
	// Drop clean, unmapped page-cache pages after Sync so checkpoints don't
	// duplicate data already persisted in the ext4 image.
	fs.mu.Lock()
	live := make([]*inode, 0, len(fs.inodes))
	for _, ino := range fs.inodes {
		if ino.isRegular() && ino.TryIncRef() {
			live = append(live, ino)
		}
	}
	fs.mu.Unlock()
	for _, ino := range live {
		ino.mapsMu.Lock()
		if ino.mappings.IsEmpty() {
			ino.dataMu.Lock()
			if ino.dirty.IsEmpty() {
				if freed := ino.cache.DropAll(fs.mf); freed > 0 {
					fs.cachedPages.Add(-freed)
				}
			}
			ino.dataMu.Unlock()
		}
		ino.mapsMu.Unlock()
		ino.DecRef(ctx)
	}
	return nil
}

// BeforeResume implements vfs.FilesystemImplSaveRestoreExtension.BeforeResume.
func (fs *filesystem) BeforeResume(ctx context.Context) {}

// CompleteRestore implements vfs.FilesystemImplSaveRestoreExtension.CompleteRestore.
func (fs *filesystem) CompleteRestore(ctx context.Context, opts vfs.CompleteRestoreOptions) error {
	fs.clock = ktime.RealtimeClockFromContext(ctx)

	fdmap := vfs.RestoreFilesystemFDMapFromContext(ctx)
	fd, ok := fdmap[fs.iopts.UniqueID]
	if !ok {
		return fmt.Errorf("no image FD available for ext4 filesystem with unique ID %+v", fs.iopts.UniqueID)
	}
	// Take ownership of fd so restore cleanup cannot double-close it on later errors.
	delete(fdmap, fs.iopts.UniqueID)

	f := os.NewFile(uintptr(fd), "ext4 image")
	dev, err := ext4.NewFileDevice(f)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("ext4.NewFileDevice on restore: %w", err)
	}
	image, err := ext4.OpenWithOptions(dev, ext4.OpenOptions{
		ReadOnly:           fs.readOnly,
		CommitMode:         ext4.CommitMode(fs.commitMode),
		SyncMode:           ext4.SyncMode(fs.syncMode),
		CommitInterval:     time.Duration(fs.commitIntervalNS),
		SkipOrphanRecovery: true,
	})
	if err != nil {
		_ = dev.Close()
		return fmt.Errorf("ext4.OpenWithOptions on restore: %w", err)
	}
	if got := image.SuperBlock().UUID; got != fs.sbUUID {
		_ = image.Close()
		return vfs.ErrCorruption{
			Err: fmt.Errorf("ext4 image UUID mismatch on restore: got %x, want %x", got, fs.sbUUID),
		}
	}
	fs.image = image
	return nil
}

// afterLoad is called by stateify.
func (fs *filesystem) afterLoad(ctx goContext.Context) {
	fs.mf = pgalloc.MemoryFileFromContext(ctx)
	fs.teardownCond.L = &fs.mu
	fs.mu.Lock()
	fs.dying = make(map[uint32]struct{})
	if fs.root != nil {
		fs.rebuildLRULocked(fs.root)
	}
	fs.mu.Unlock()
}

// +checklocks:fs.mu
func (fs *filesystem) rebuildLRULocked(d *dentry) {
	for _, child := range d.childMap {
		fs.lruPushFrontLocked(child)
		fs.rebuildLRULocked(child)
	}
}

func (i *inode) saveAtime() int64 {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.atime.UnixNano()
}

func (i *inode) loadAtime(_ goContext.Context, ns int64) {
	i.mu.Lock()
	i.atime = time.Unix(0, ns)
	i.mu.Unlock()
}

func (i *inode) saveMtime() int64 {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.mtime.UnixNano()
}

func (i *inode) loadMtime(_ goContext.Context, ns int64) {
	i.mu.Lock()
	i.mtime = time.Unix(0, ns)
	i.mu.Unlock()
}

func (i *inode) saveCtime() int64 {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.ctime.UnixNano()
}

func (i *inode) loadCtime(_ goContext.Context, ns int64) {
	i.mu.Lock()
	i.ctime = time.Unix(0, ns)
	i.mu.Unlock()
}

// saveParent is called by stateify.
func (d *dentry) saveParent() *dentry {
	return d.parent.Load()
}

// loadParent is called by stateify.
func (d *dentry) loadParent(_ goContext.Context, parent *dentry) {
	d.parent.Store(parent)
}

// afterLoad is called by stateify.
func (d *dentry) afterLoad(goContext.Context) {
	if d.refs.Load() > 0 {
		refs.Register(d)
	}
}
