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

package proc

import (
	"math"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// +stateify savable
type kmsgInode struct {
	kernfs.DynamicBytesFile
	k *kernel.Kernel
}

func (fs *filesystem) newKmsgInode(ctx context.Context, creds *auth.Credentials, k *kernel.Kernel) *kmsgInode {
	i := &kmsgInode{k: k}
	i.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), nil, 0400)
	return i
}

func (i *kmsgInode) Open(_ context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if !i.k.CanReadKernelLog(rp.Credentials()) {
		return nil, linuxerr.EPERM
	}
	fd := &kmsgFD{log: i.k.KernelLog()}
	fd.LockFD.Init(i.Locks())
	if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		ReadBySegment:     true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// +stateify savable
type kmsgFD struct {
	logFD
	log *kernel.KernelLog
}

// +stateify savable
type logFD struct {
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.LockFD
	vfsfd vfs.FileDescription
	mu    sync.Mutex `state:"nosave"`
	// +checklocks:mu
	off int64
}

func (*logFD) Release(context.Context) {}

func (fd *kmsgFD) Seek(_ context.Context, offset int64, whence int32) (int64, error) {
	return fd.seek(offset, whence, linux.MAX_NON_LFS)
}

func (fd *logFD) Seek(_ context.Context, offset int64, whence int32) (int64, error) {
	return fd.seek(offset, whence, math.MaxInt64)
}

func (fd *logFD) seek(offset int64, whence int32, maxOffset int64) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	switch whence {
	case linux.SEEK_SET, linux.SEEK_END:
	case linux.SEEK_CUR:
		offset += fd.off
	case linux.SEEK_DATA, linux.SEEK_HOLE:
		return 0, linuxerr.ENXIO
	default:
		return 0, linuxerr.EINVAL
	}
	if offset < 0 || offset > maxOffset {
		return 0, linuxerr.EINVAL
	}
	fd.off = offset
	return offset, nil
}

func (*kmsgFD) Epollable() bool { return true }

func (fd *kmsgFD) EventRegister(e *waiter.Entry) error {
	return fd.log.EventRegister(e)
}

func (fd *kmsgFD) EventUnregister(e *waiter.Entry) {
	fd.log.EventUnregister(e)
}

func (fd *kmsgFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	if fd.log.SyslogReadable() {
		return mask & waiter.ReadableEvents
	}
	return 0
}

func (fd *kmsgFD) PRead(ctx context.Context, dst usermem.IOSequence, _ int64, opts vfs.ReadOptions) (int64, error) {
	return fd.Read(ctx, dst, opts)
}

func (fd *kmsgFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	return kernel.ReadKmsgSegments(ctx, dst, opts.Flags, fd.read)
}

func (fd *kmsgFD) read(ctx context.Context, dst usermem.IOSequence) (int64, error) {
	if fd.vfsfd.StatusFlags()&linux.O_NONBLOCK != 0 && !fd.log.SyslogReadable() {
		return 0, linuxerr.ErrWouldBlock
	}
	if _, guest := dst.IO.(*mm.MemoryManager); guest && !dst.Addrs.IsEmpty() && dst.Addrs.Head().Start == 0 {
		return 0, linuxerr.EINVAL
	}
	size := int(dst.NumBytes())
	if size == 0 {
		return 0, nil
	}
	n, err := fd.log.ReadSyslog(size, func(record []byte) error {
		if _, err := dst.CopyOut(ctx, record); err != nil {
			return err
		}
		dst = dst.DropFirst(len(record))
		return nil
	})
	if n == 0 && err == nil {
		return 0, linuxerr.ErrWouldBlock
	}
	return int64(n), err
}

func (*kmsgFD) Write(_ context.Context, _ usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	if opts.Flags&^linux.RWF_HIPRI != 0 {
		return 0, linuxerr.EOPNOTSUPP
	}
	return 0, linuxerr.EIO
}

func (fd *kmsgFD) PWrite(ctx context.Context, src usermem.IOSequence, _ int64, opts vfs.WriteOptions) (int64, error) {
	return fd.Write(ctx, src, opts)
}
