// Copyright 2018 The gVisor Authors.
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

package linux

import (
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	syslogClose = iota
	syslogOpen
	syslogRead
	syslogReadAll
	syslogReadClear
	syslogClear
	syslogConsoleOff
	syslogConsoleOn
	syslogConsoleLevel
	syslogSizeUnread
	syslogSizeBuffer
)

// Syslog implements Linux syscall syslog(2).
func Syslog(t *kernel.Task, _ uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	command := args[0].Int()
	k := t.Kernel()
	log := k.KernelLog()
	if (log.DmesgRestrict() || (command != syslogReadAll && command != syslogSizeBuffer)) && !k.CanReadKernelLog(t.Credentials()) {
		return 0, nil, linuxerr.EPERM
	}

	switch command {
	case syslogClose, syslogOpen:
		return 0, nil, nil
	case syslogRead, syslogReadAll, syslogReadClear:
		addr, size := args[1].Pointer(), int(args[2].Int())
		if addr == 0 || size < 0 {
			return 0, nil, linuxerr.EINVAL
		}
		if size == 0 {
			return 0, nil, nil
		}
		mm := t.MemoryManager()
		ar, ok := mm.CheckIORange(addr, int64(size))
		if !ok {
			return 0, nil, linuxerr.EFAULT
		}
		dst := usermem.IOSequence{IO: mm, Addrs: hostarch.AddrRangeSeqOf(ar)}
		copyRecord := func(record []byte) error {
			if _, err := dst.CopyOut(t, record); err != nil {
				return err
			}
			dst = dst.DropFirst(len(record))
			return nil
		}
		var n int
		var err error
		switch command {
		case syslogRead:
			n, err = readSyslog(t, log, size, copyRecord)
		case syslogReadAll:
			n, err = log.SyslogSnapshot(size, copyRecord)
		case syslogReadClear:
			n, err = log.ClearSyslogSnapshot(size, copyRecord)
		}
		return uintptr(n), nil, err
	case syslogClear:
		log.Clear()
	case syslogConsoleOff:
		log.ConsoleOff()
	case syslogConsoleOn:
		log.ConsoleOn()
	case syslogConsoleLevel:
		if !log.SetConsoleLevel(args[2].Int()) {
			return 0, nil, linuxerr.EINVAL
		}
	case syslogSizeUnread:
		return uintptr(log.SyslogUnreadSize()), nil, nil
	case syslogSizeBuffer:
		return kernel.KernelLogBufLen, nil, nil
	default:
		return 0, nil, linuxerr.EINVAL
	}
	return 0, nil, nil
}

func readSyslog(t *kernel.Task, log *kernel.KernelLog, size int, copyRecord func([]byte) error) (int, error) {
	if n, err := log.ReadSyslog(size, copyRecord); n != 0 || err != nil {
		return n, err
	}
	e, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	if err := log.EventRegister(&e); err != nil {
		return 0, err
	}
	defer log.EventUnregister(&e)
	for {
		if n, err := log.ReadSyslog(size, copyRecord); n != 0 || err != nil {
			return n, err
		}
		if err := t.Block(ch); err != nil {
			return 0, linuxerr.ConvertIntr(err, linuxerr.ERESTARTSYS)
		}
	}
}
