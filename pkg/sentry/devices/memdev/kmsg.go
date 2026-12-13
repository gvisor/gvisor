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

package memdev

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

const kmsgDevMinor = 11

// +stateify savable
type kmsgDevice struct{}

func (kmsgDevice) Open(ctx context.Context, mnt *vfs.Mount, d *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	k := kernel.KernelFromContext(ctx)
	log := k.KernelLog()
	creds := auth.CredentialsFromContext(ctx)
	if log.DevkmsgMode() == kernel.DevkmsgOff {
		return nil, linuxerr.EPERM
	}
	if opts.Flags&linux.O_ACCMODE != linux.O_WRONLY && log.DmesgRestrict() && !k.CanReadKernelLog(creds) {
		return nil, linuxerr.EPERM
	}
	fd := &kmsgFD{log: log, seq: log.FirstSeq()}
	if err := fd.vfsfd.Init(fd, opts.Flags, creds, mnt, d, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		ReadBySegment:     true,
		DenySpliceIn:      true,
		DenySpliceOut:     true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// +stateify savable
type kmsgFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	log   *kernel.KernelLog
	limit kernel.KmsgRateLimit
	mu    sync.Mutex `state:"nosave"`
	// +checklocks:mu
	seq uint64
}

func (fd *kmsgFD) Release(ctx context.Context) {
	fd.log.CloseDevkmsg(ctx, &fd.limit)
}

func (*kmsgFD) Epollable() bool {
	return true
}

func (fd *kmsgFD) EventRegister(e *waiter.Entry) error {
	return fd.log.EventRegister(e)
}

func (fd *kmsgFD) EventUnregister(e *waiter.Entry) {
	fd.log.EventUnregister(e)
}

func (fd *kmsgFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	record, ok := fd.log.Lookup(fd.seq)
	if !ok {
		return 0
	}
	ready := waiter.ReadableEvents
	if record.Seq != fd.seq {
		ready |= waiter.EventErr | waiter.EventPri
	}
	return ready & mask
}

func (fd *kmsgFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	return kernel.ReadKmsgSegments(ctx, dst, opts.Flags, fd.read)
}

func (fd *kmsgFD) read(ctx context.Context, dst usermem.IOSequence) (int64, error) {
	fd.mu.Lock()
	record, ok := fd.log.Lookup(fd.seq)
	if !ok {
		fd.mu.Unlock()
		return 0, linuxerr.ErrWouldBlock
	}
	if record.Seq != fd.seq {
		fd.seq = record.Seq
		fd.mu.Unlock()
		return 0, linuxerr.EPIPE
	}
	fd.seq++
	fd.mu.Unlock()

	var buf [kernel.KmsgRecordSize]byte
	line := record.AppendKmsg(buf[:0])
	if int64(len(line)) > dst.NumBytes() {
		return 0, linuxerr.EINVAL
	}
	n, err := dst.CopyOut(ctx, line)
	if err != nil {
		return 0, err
	}
	return int64(n), nil
}

func (fd *kmsgFD) PRead(ctx context.Context, dst usermem.IOSequence, _ int64, opts vfs.ReadOptions) (int64, error) {
	return fd.Read(ctx, dst, opts)
}

func (fd *kmsgFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	if err := kernel.CheckLogIterFlags(opts.Flags); err != nil {
		return 0, err
	}
	n, err := fd.log.WriteDevkmsg(&fd.limit, int(src.NumBytes()), func(buf []byte) error {
		_, err := src.CopyIn(ctx, buf)
		return err
	})
	return int64(n), err
}

func (fd *kmsgFD) PWrite(ctx context.Context, src usermem.IOSequence, _ int64, opts vfs.WriteOptions) (int64, error) {
	return fd.Write(ctx, src, opts)
}

func (fd *kmsgFD) Seek(_ context.Context, offset int64, whence int32) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.ESPIPE
	}
	fd.mu.Lock()
	defer fd.mu.Unlock()
	switch whence {
	case linux.SEEK_SET:
		fd.seq = fd.log.FirstSeq()
	case linux.SEEK_END:
		fd.seq = fd.log.NextSeq()
	case linux.SEEK_DATA:
		fd.seq = fd.log.ClearSeq()
	default:
		return 0, linuxerr.EINVAL
	}
	return 0, nil
}
