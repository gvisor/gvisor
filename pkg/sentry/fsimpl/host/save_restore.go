// Copyright 2020 The gVisor Authors.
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

package host

import (
	goContext "context"
	"fmt"
	"io"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/fdnotifier"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/hostfd"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/waiter"
)

var _ vfs.FilesystemImplSaveRestoreExtension = (*filesystem)(nil)

// MakeResourceID creates a ResourceID for a given application FD. The
// application FD remains the same between restores, e.g. stdout=2 before and
// after restore, but the host FD that is maps to can change between restores.
// This ID is used to map application FDs to their respective FD after a
// restore happens.
func MakeResourceID(containerName string, fd int) checkpoint.ResourceID {
	return checkpoint.ResourceID{
		ContainerName: containerName,
		Path:          fmt.Sprintf("host:%d", fd),
	}
}

// PrepareSave implements vfs.FilesystemImplSaveRestoreExtension.PrepareSave.
//
// +checklocksexclude:fs.drainedPipesMu
func (fs *filesystem) PrepareSave(ctx context.Context, opts vfs.PrepareSaveOptions) error {
	fs.drainedPipesMu.Lock()
	defer fs.drainedPipesMu.Unlock()
	fs.drainedPipes = nil
	return nil
}

// BeforeResume implements vfs.FilesystemImplSaveRestoreExtension.BeforeResume.
//
// +checklocksexclude:fs.drainedPipesMu
func (fs *filesystem) BeforeResume(ctx context.Context) {
	fs.drainedPipesMu.Lock()
	pipes := fs.drainedPipes
	fs.drainedPipes = nil
	fs.drainedPipesMu.Unlock()
	// inode.beforeSave can drain a pipe before fdnotifier observes that the
	// pipe is readable. The host then has no event left to report, so notify
	// the waiters here. Pipes that only contain data buffered by an earlier
	// save have no new event.
	for _, i := range pipes {
		i.queue.Notify(waiter.ReadableEvents)
	}
}

// CompleteRestore implements
// vfs.FilesystemImplSaveRestoreExtension.CompleteRestore.
func (fs *filesystem) CompleteRestore(ctx context.Context, opts vfs.CompleteRestoreOptions) error {
	return nil
}

// beforeSave is invoked by stateify.
//
// +checklocksexclude:i.bufMu
// +checklocksexclude:i.fs.drainedPipesMu
func (i *inode) beforeSave() {
	if !i.savable {
		panic("host.inode is not savable")
	}
	if i.ftype == unix.S_IFIFO {
		// If this pipe FD is readable, drain it so that bytes in the pipe can
		// be read after restore. (This is a legacy VFS1 feature.) We don't
		// know if the pipe FD is readable, so just try reading and tolerate
		// EBADF from the read.
		i.bufMu.Lock()
		defer i.bufMu.Unlock()
		buf := make([]byte, hostarch.PageSize)
		drained := false
		for {
			n, err := hostfd.Preadv2(int32(i.hostFD), safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:])), -1 /* offset */, 0 /* flags */)
			if n != 0 {
				i.buf = append(i.buf, buf[:n]...)
				i.haveBuf.Store(1)
				if !drained {
					drained = true
					// Waiters cannot be notified here, because this can
					// change state that is being saved.
					i.fs.drainedPipesMu.Lock()
					i.fs.drainedPipes = append(i.fs.drainedPipes, i)
					i.fs.drainedPipesMu.Unlock()
				}
			}
			if err != nil {
				if err == io.EOF || err == unix.EAGAIN || err == unix.EBADF {
					break
				}
				panic(fmt.Errorf("host.inode.beforeSave: buffering from pipe failed: %v", err))
			}
		}
	}
}

// afterLoad is invoked by stateify.
func (i *inode) afterLoad(ctx goContext.Context) {
	if !i.restorable {
		log.Infof("Skipping host FD (%+v) that is not restorable", i.restoreKey)
		i.invalidateHostFD()
		return
	}

	fdmap := vfs.RestoreFilesystemFDMapFromContext(ctx)
	fd, ok := fdmap[i.restoreKey]
	if !ok {
		panic(fmt.Sprintf("no host FD available for %q, map: %#v", i.restoreKey, fdmap))
	}
	log.Debugf("Remapping host FD from %d to %d", i.hostFD, fd)
	i.mmapFile.SetFD(fd)
	if i.ReadRefs() == 0 {
		// The inode was released before save. Only i.mmapFile, which can
		// still have pinned pages, may use fd.
		i.invalidateHostFD()
		return
	}
	i.hostFD = fd
	if i.hostSender != nil {
		if err := i.hostSender.SetFD(fd); err != nil {
			panic(fmt.Sprintf("host.inode.afterLoad: failed to set the endpoint of host FD %d: %v", fd, err))
		}
	}

	if i.epollable {
		if err := unix.SetNonblock(i.hostFD, true); err != nil {
			panic(fmt.Sprintf("host.inode.afterLoad: failed to set host FD %d non-blocking: %v", i.hostFD, err))
		}
		if err := fdnotifier.AddFD(int32(i.hostFD), &i.queue); err != nil {
			panic(fmt.Sprintf("host.inode.afterLoad: fdnotifier.AddFD(%d) failed: %v", i.hostFD, err))
		}
	}
}
