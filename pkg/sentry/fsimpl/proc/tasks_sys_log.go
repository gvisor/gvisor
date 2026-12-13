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
	"bytes"
	"fmt"
	"io"
	"math"
	"strconv"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// +stateify savable
type logSetting int

const (
	logDmesgRestrict logSetting = iota
	logPrintkDevkmsg
	logPrintk
)

// +stateify savable
type logSysctl struct {
	kernfs.DynamicBytesFile
	kernel  *kernel.Kernel
	setting logSetting
}

func checkLogSysctlRange(offset, count int64) error {
	if count != 0 && (offset < 0 || offset > math.MaxInt64-count) {
		return linuxerr.EINVAL
	}
	return nil
}

func checkLogSysctlSize(count int64) error {
	maxPageOrder := 10
	switch hostarch.PageShift {
	case 14:
		maxPageOrder = 11
	case 16:
		maxPageOrder = 13
	}
	if count >= int64(hostarch.PageSize)<<maxPageOrder {
		return linuxerr.ENOMEM
	}
	return nil
}

func (*logSysctl) CheckPermissions(_ context.Context, creds *auth.Credentials, ats vfs.AccessTypes) error {
	if ats.MayExec() || (ats.MayWrite() && creds.EffectiveKUID != auth.RootKUID) {
		return linuxerr.EACCES
	}
	return nil
}

func (f *logSysctl) Open(_ context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &logSysctlFD{src: f}
	fd.LockFD.Init(f.Locks())
	if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata:       true,
		DenySpliceIn:            true,
		DeferScalarIOTruncation: true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// +stateify savable
type logSysctlFD struct {
	logFD
	src *logSysctl
}

func (fd *logSysctlFD) Seek(_ context.Context, offset int64, whence int32) (int64, error) {
	if offset < 0 {
		switch whence {
		case linux.SEEK_DATA:
			return 0, linuxerr.EINVAL
		case linux.SEEK_HOLE:
			offset, whence = 0, linux.SEEK_END
		}
	}
	return fd.seek(offset, whence, math.MaxInt64)
}

func (fd *logSysctlFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	n, err := fd.PRead(ctx, dst, fd.off, opts)
	fd.off += n
	return n, err
}

func (fd *logSysctlFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	if err := checkLogSysctlRange(offset, dst.NumBytes()); err != nil {
		return 0, err
	}
	dst = dst.TakeFirst(linux.MAX_RW_COUNT)
	if err := kernel.CheckLogIterFlags(opts.Flags); err != nil {
		return 0, err
	}
	if err := checkLogSysctlSize(dst.NumBytes()); err != nil {
		return 0, err
	}
	if dst.NumBytes() == 0 {
		return 0, nil
	}
	if offset != 0 && fd.src.setting != logPrintkDevkmsg {
		return 0, io.EOF
	}
	var buf bytes.Buffer
	if err := fd.src.Generate(ctx, &buf); err != nil {
		return 0, err
	}
	if offset >= int64(buf.Len()) {
		return 0, io.EOF
	}
	n, err := dst.CopyOut(ctx, buf.Bytes()[offset:])
	if err != nil {
		return 0, err
	}
	return int64(n), nil
}

func (fd *logSysctlFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	return fd.write(ctx, src, &fd.off, opts)
}

func (f *logSysctl) Generate(_ context.Context, buf *bytes.Buffer) error {
	log := f.kernel.KernelLog()
	switch f.setting {
	case logDmesgRestrict:
		if log.DmesgRestrict() {
			buf.WriteString("1\n")
		} else {
			buf.WriteString("0\n")
		}
	case logPrintkDevkmsg:
		buf.WriteString(log.DevkmsgSetting())
		buf.WriteByte('\n')
	case logPrintk:
		levels := log.PrintkLevels()
		fmt.Fprintf(buf, "%d\t%d\t%d\t%d\n", levels[0], levels[1], levels[2], levels[3])
	}
	return nil
}

func (fd *logSysctlFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	return fd.write(ctx, src, &offset, opts)
}

func (fd *logSysctlFD) write(ctx context.Context, src usermem.IOSequence, offset *int64, opts vfs.WriteOptions) (int64, error) {
	if err := checkLogSysctlRange(*offset, src.NumBytes()); err != nil {
		return 0, err
	}
	src = src.TakeFirst(linux.MAX_RW_COUNT)
	if err := kernel.CheckLogIterFlags(opts.Flags); err != nil {
		return 0, err
	}
	f := fd.src
	creds := auth.CredentialsFromContext(ctx)
	if creds.EffectiveKUID != auth.RootKUID {
		return 0, linuxerr.EPERM
	}
	if err := checkLogSysctlSize(src.NumBytes()); err != nil {
		return 0, err
	}
	data := make([]byte, min(src.NumBytes(), int64(hostarch.PageSize)-1))
	if _, err := src.CopyIn(ctx, data); err != nil {
		return 0, err
	}
	if src.NumBytes() > int64(len(data)) {
		if _, err := io.Copy(io.Discard, src.DropFirst(len(data)).Reader(ctx)); err != nil {
			return 0, err
		}
	}
	if f.setting == logDmesgRestrict && !creds.HasCapabilityIn(linux.CAP_SYS_ADMIN, f.kernel.RootUserNamespace()) {
		return 0, linuxerr.EPERM
	}
	log := f.kernel.KernelLog()
	if f.setting == logPrintkDevkmsg {
		next, err := log.WriteDevkmsgSetting(data, *offset)
		if err != nil {
			return 0, err
		}
		*offset = next
		return src.NumBytes(), nil
	}
	if *offset != 0 || len(data) == 0 {
		*offset += src.NumBytes()
		return src.NumBytes(), nil
	}

	const spaces = " \t\n\r\v\f"
	data = bytes.TrimLeft(data, spaces)
	if len(data) == 0 {
		return 0, linuxerr.EINVAL
	}
	for i := 0; i < 4 && len(data) != 0; i++ {
		end := bytes.IndexAny(data, " \t\n")
		if end < 0 {
			end = len(data)
		}
		v, err := parseLogInt(data[:end])
		if err != nil {
			return 0, err
		}
		data = bytes.TrimLeft(data[end:], spaces)
		if f.setting == logDmesgRestrict {
			if v < 0 || v > 1 {
				return 0, linuxerr.EINVAL
			}
			log.SetDmesgRestrict(v == 1)
			break
		}
		log.SetPrintkLevel(i, v)
	}
	*offset = src.NumBytes() - int64(len(data))
	return *offset, nil
}

func parseLogInt(field []byte) (int32, error) {
	digits := bytes.TrimPrefix(field, []byte("-"))
	if len(field) > 20 || len(digits) == 0 || digits[0] < '0' || digits[0] > '9' || bytes.IndexByte(digits, '_') >= 0 {
		return 0, linuxerr.EINVAL
	}
	if len(digits) > 1 && digits[0] == '0' {
		switch digits[1] {
		case 'b', 'B', 'o', 'O':
			return 0, linuxerr.EINVAL
		}
	}
	v, err := strconv.ParseInt(string(field), 0, 32)
	if err != nil {
		return 0, linuxerr.EINVAL
	}
	return int32(v), nil
}
