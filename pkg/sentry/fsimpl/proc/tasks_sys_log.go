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

var _ vfs.WritableDynamicBytesSource = (*logSysctl)(nil)

func (*logSysctl) CheckPermissions(_ context.Context, creds *auth.Credentials, ats vfs.AccessTypes) error {
	if ats.MayExec() || (ats.MayWrite() && creds.EffectiveKUID != auth.RootKUID) {
		return linuxerr.EACCES
	}
	return nil
}

func (f *logSysctl) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if f.setting == logPrintkDevkmsg {
		return f.DynamicBytesFile.Open(ctx, rp, d, opts)
	}
	fd := &numericLogFD{src: f}
	fd.LockFD.Init(f.Locks())
	if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		DenySpliceIn:      true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// +stateify savable
type numericLogFD struct {
	logFD
	src *logSysctl
}

func (fd *numericLogFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	n, err := fd.PRead(ctx, dst, fd.off, opts)
	fd.off += n
	return n, err
}

func (fd *numericLogFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, _ vfs.ReadOptions) (int64, error) {
	if offset != 0 {
		return 0, io.EOF
	}
	if dst.NumBytes() == 0 {
		return 0, nil
	}
	var buf bytes.Buffer
	if err := fd.src.Generate(ctx, &buf); err != nil {
		return 0, err
	}
	n, err := dst.CopyOut(ctx, buf.Bytes())
	if err != nil {
		return 0, err
	}
	return int64(n), nil
}

func (fd *numericLogFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	n, err := fd.PWrite(ctx, src, fd.off, opts)
	fd.off += n
	return n, err
}

func (fd *numericLogFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	if opts.Flags&^(linux.RWF_HIPRI|linux.RWF_DSYNC|linux.RWF_SYNC) != 0 {
		return 0, linuxerr.EOPNOTSUPP
	}
	limit, err := vfs.CheckLimit(ctx, offset, src.NumBytes())
	if err != nil {
		return 0, err
	}
	return fd.src.Write(ctx, &fd.vfsfd, src.TakeFirst64(limit), offset)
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
		buf.WriteString(log.DevkmsgMode().String())
		buf.WriteByte('\n')
	case logPrintk:
		levels := log.PrintkLevels()
		fmt.Fprintf(buf, "%d\t%d\t%d\t%d\n", levels[0], levels[1], levels[2], levels[3])
	}
	return nil
}

func (f *logSysctl) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	creds := auth.CredentialsFromContext(ctx)
	if creds.EffectiveKUID != auth.RootKUID {
		return 0, linuxerr.EPERM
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
	if offset != 0 {
		if f.setting != logPrintkDevkmsg {
			return src.NumBytes(), nil
		}
		return 0, linuxerr.EINVAL
	}
	if len(data) == 0 {
		if f.setting == logPrintkDevkmsg {
			return 0, linuxerr.EINVAL
		}
		return 0, nil
	}
	log := f.kernel.KernelLog()
	if f.setting == logPrintkDevkmsg {
		var mode kernel.DevkmsgMode
		switch string(data[:len(data)-1]) {
		case "off":
			mode = kernel.DevkmsgOff
		case "on":
			mode = kernel.DevkmsgOn
		case "ratelimit":
			mode = kernel.DevkmsgRatelimit
		default:
			return 0, linuxerr.EINVAL
		}
		log.SetDevkmsgMode(mode)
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
	return src.NumBytes() - int64(len(data)), nil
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
