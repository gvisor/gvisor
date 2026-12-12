// Copyright 2025 The gVisor Authors.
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
	"bytes"
	"io"
	"strconv"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

// keyQuotaLimit identifies one of the key quota sysctls.
type keyQuotaLimit int

const (
	quotaMaxKeys keyQuotaLimit = iota
	quotaMaxBytes
	quotaRootMaxKeys
	quotaRootMaxBytes
)

func (fs *filesystem) newKeyQuotaFile(ctx context.Context, k *kernel.Kernel, creds *auth.Credentials, which keyQuotaLimit) kernfs.Inode {
	i := &keyQuotaFile{k: k, which: which}
	i.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeRegular|0644)
	return i
}

// +stateify savable
type keyQuotaFile struct {
	kernfs.InodeAttrs
	kernfs.InodeNoStatFS
	kernfs.InodeNoopRefCount
	kernfs.InodeNotAnonymous
	kernfs.InodeNotDirectory
	kernfs.InodeNotSymlink
	kernfs.InodeWatches
	kernfs.InodeFSOwned

	locks vfs.FileLocks
	k     *kernel.Kernel
	which keyQuotaLimit
}

var _ kernfs.Inode = (*keyQuotaFile)(nil)

func (i *keyQuotaFile) get() int64 {
	q := i.k.KeyQuotas
	switch i.which {
	case quotaMaxKeys:
		return q.MaxKeys()
	case quotaMaxBytes:
		return q.MaxBytes()
	case quotaRootMaxKeys:
		return q.RootMaxKeys()
	case quotaRootMaxBytes:
		return q.RootMaxBytes()
	default:
		panic("unknown key quota limit")
	}
}

func (i *keyQuotaFile) set(v int64) {
	q := i.k.KeyQuotas
	switch i.which {
	case quotaMaxKeys:
		q.SetMaxKeys(v)
	case quotaMaxBytes:
		q.SetMaxBytes(v)
	case quotaRootMaxKeys:
		q.SetRootMaxKeys(v)
	case quotaRootMaxBytes:
		q.SetRootMaxBytes(v)
	default:
		panic("unknown key quota limit")
	}
}

// CheckPermissions implements kernfs.Inode.CheckPermissions. Linux sysctls
// use the effective KUID, independently of DAC capabilities and fsuid.
func (*keyQuotaFile) CheckPermissions(_ context.Context, creds *auth.Credentials, access vfs.AccessTypes) error {
	if access.MayExec() || (access.MayWrite() && creds.EffectiveKUID != auth.RootKUID) {
		return linuxerr.EACCES
	}
	return nil
}

func (*keyQuotaFile) SetStat(context.Context, *vfs.Filesystem, *auth.Credentials, vfs.SetStatOptions) error {
	return linuxerr.EPERM
}

func (i *keyQuotaFile) Open(_ context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &keyQuotaFD{inode: i}
	fd.LockFD.Init(&i.locks)
	if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		DenySpliceIn:      true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// +stateify savable
type keyQuotaFD struct {
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.LockFD

	vfsfd vfs.FileDescription
	inode *keyQuotaFile
	mu    sync.Mutex `state:"nosave"`
	off   int64
}

var _ vfs.FileDescriptionImpl = (*keyQuotaFD)(nil)

var kmallocMaxSize = max(int64(hostarch.PageSize)<<10, int64(hostarch.HugePageSize))

func (*keyQuotaFD) Release(context.Context) {}

func (f *keyQuotaFD) Seek(_ context.Context, offset int64, whence int32) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch whence {
	case linux.SEEK_SET, linux.SEEK_END:
	case linux.SEEK_CUR:
		offset += f.off
	case linux.SEEK_DATA, linux.SEEK_HOLE:
		if offset >= 0 {
			return 0, linuxerr.ENXIO
		}
	default:
		return 0, linuxerr.EINVAL
	}
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	f.off = offset
	return offset, nil
}

func (f *keyQuotaFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.PRead(ctx, dst, f.off, opts)
	f.off += n
	return n, err
}

func (f *keyQuotaFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, _ vfs.ReadOptions) (int64, error) {
	if dst.NumBytes() >= kmallocMaxSize {
		return 0, linuxerr.ENOMEM
	}
	if offset != 0 {
		return 0, io.EOF
	}
	if dst.NumBytes() == 0 {
		return 0, nil
	}
	var buf [11]byte
	value := append(strconv.AppendInt(buf[:0], f.inode.get(), 10), '\n')
	n, err := dst.CopyOut(ctx, value)
	if err != nil {
		return 0, err
	}
	return int64(n), nil
}

func (f *keyQuotaFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.PWrite(ctx, src, f.off, opts)
	f.off += n
	return n, err
}

func (f *keyQuotaFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, _ vfs.WriteOptions) (int64, error) {
	if auth.CredentialsFromContext(ctx).EffectiveKUID != auth.RootKUID {
		return 0, linuxerr.EPERM
	}
	count := src.NumBytes()
	if count >= kmallocMaxSize {
		return 0, linuxerr.ENOMEM
	}
	if count == 0 {
		return 0, nil
	}

	// proc_sys_call_handler copies the full input before the numeric handler
	// examines the first PAGE_SIZE-1 bytes, or ignores a nonzero offset.
	var head [hostarch.MinPageSize - 1]byte
	var input []byte
	if offset == 0 {
		if n := min(count, int64(hostarch.PageSize)-1); n > int64(len(head)) {
			input = make([]byte, n)
		} else {
			input = head[:n]
		}
		n, err := src.CopyIn(ctx, input)
		if err != nil {
			return 0, err
		}
		src = src.DropFirst(n)
	}
	if src.NumBytes() != 0 {
		var discard [hostarch.MinPageSize]byte
		for src.NumBytes() != 0 {
			n, err := src.CopyIn(ctx, discard[:])
			if err != nil {
				return 0, err
			}
			src = src.DropFirst(n)
		}
	}
	if offset != 0 {
		return count, nil
	}
	value, unconsumed, err := parseKeyQuotaScalar(input)
	if err != nil {
		return 0, err
	}
	f.inode.set(value)
	// __do_proc_dointvec subtracts the parser remainder from the original count.
	return count - int64(unconsumed), nil
}

func parseKeyQuotaScalar(buf []byte) (int64, int, error) {
	const spaces = " \t\n\v\f\r"
	buf = bytes.TrimLeft(buf, spaces)
	end := bytes.IndexAny(buf, spaces)
	if end < 0 {
		end = len(buf)
	} else if trailer := buf[end]; trailer != ' ' && trailer != '\t' && trailer != '\n' {
		return 0, 0, linuxerr.EINVAL
	}
	// proc_get_long permits at most 20 bytes, including a radix prefix.
	if end == 0 || end > 20 || buf[0] < '0' || buf[0] > '9' {
		return 0, 0, linuxerr.EINVAL
	}
	digits := buf[:end]
	base := 10
	if digits[0] == '0' {
		base = 8
		if len(digits) > 2 && (digits[1] == 'x' || digits[1] == 'X') {
			base = 16
			digits = digits[2:]
		}
	}
	v, parseErr := strconv.ParseUint(string(digits), base, 31)
	if parseErr != nil || v == 0 {
		return 0, 0, linuxerr.EINVAL
	}
	return int64(v), len(bytes.TrimLeft(buf[end:], spaces)), nil
}
