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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// +stateify savable
type directoryFD struct {
	fileDescription
	vfs.DirectoryFileDescriptionDefaultImpl

	mu sync.Mutex `state:"nosave"`
	// +checklocks:mu
	off int64
}

// IterDirents implements vfs.FileDescriptionImpl.IterDirents.
// Keys d_off/fd.off by stable on-disk byte offset so unlinking entries between
// getdents64 calls (e.g. rm -rf) never shifts or skips remaining entries.
func (fd *directoryFD) IterDirents(ctx context.Context, cb vfs.IterDirentsCallback) error {
	d := fd.dentry()
	d.inode.mu.Lock()
	unlinked := d.inode.unlinked
	d.inode.mu.Unlock()
	if unlinked {
		return nil
	}

	entries, err := fd.filesystem().image.ReadDir(d.inode.ino)
	if err != nil {
		return err
	}

	d.inode.touchAtime(fd.vfsfd.Mount())
	d.InotifyWithParent(ctx, linux.IN_ACCESS, 0, vfs.PathEvent)

	fd.mu.Lock()
	defer fd.mu.Unlock()

	for _, e := range entries {
		if int64(e.Offset) < fd.off {
			continue
		}
		nextOff := int64(e.Offset) + 1
		dirent := vfs.Dirent{
			Name:    e.Name,
			Type:    ext4.Ext4FileTypeToDT(e.FileType),
			Ino:     uint64(e.Ino),
			NextOff: nextOff,
		}
		if err := cb.Handle(dirent); err != nil {
			return err
		}
		fd.off = nextOff
	}
	return nil
}

// Seek implements vfs.FileDescriptionImpl.Seek.
func (fd *directoryFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	switch whence {
	case linux.SEEK_SET:
		// use offset as given
	case linux.SEEK_CUR:
		offset += fd.off
	default:
		return 0, linuxerr.EINVAL
	}
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	fd.off = offset
	return offset, nil
}
