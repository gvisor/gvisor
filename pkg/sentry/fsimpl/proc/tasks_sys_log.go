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
	"strconv"
	"strings"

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
	if src.NumBytes() >= int64(hostarch.PageSize) {
		return 0, linuxerr.EINVAL
	}
	data := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, data); err != nil {
		return 0, err
	}
	if f.setting == logDmesgRestrict && !creds.HasCapabilityIn(linux.CAP_SYS_ADMIN, f.kernel.RootUserNamespace()) {
		return 0, linuxerr.EPERM
	}
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	if len(data) == 0 {
		return 0, nil
	}
	text := string(data)
	log := f.kernel.KernelLog()
	switch f.setting {
	case logDmesgRestrict:
		v, err := strconv.ParseInt(strings.TrimSpace(text), 10, 32)
		if err != nil || v < 0 || v > 1 {
			return 0, linuxerr.EINVAL
		}
		log.SetDmesgRestrict(v == 1)
	case logPrintkDevkmsg:
		var mode kernel.DevkmsgMode
		switch strings.TrimSuffix(text, "\n") {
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
	case logPrintk:
		var levels [4]int32
		fields := strings.Fields(text)
		if len(fields) == 0 || len(fields) > len(levels) {
			return 0, linuxerr.EINVAL
		}
		for i, field := range fields {
			v, err := strconv.ParseInt(field, 10, 32)
			if err != nil {
				return 0, linuxerr.EINVAL
			}
			levels[i] = int32(v)
		}
		log.SetPrintkLevels(levels[:len(fields)])
	}
	return src.NumBytes(), nil
}
