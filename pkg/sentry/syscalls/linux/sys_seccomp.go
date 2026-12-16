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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/seccompnotifyfd"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// userSockFprog is equivalent to Linux's struct sock_fprog on amd64.
//
// +marshal
type userSockFprog struct {
	// Len is the length of the filter in BPF instructions.
	Len uint16

	_ [6]byte // padding for alignment

	// Filter is a user pointer to the struct sock_filter array that makes up
	// the filter program. Filter is a uint64 rather than a hostarch.Addr
	// because hostarch.Addr is actually uintptr, which is not a fixed-size
	// type.
	Filter uint64
}

const seccompSupportedFlags = linux.SECCOMP_FILTER_FLAG_NEW_LISTENER | linux.SECCOMP_FILTER_FLAG_TSYNC | linux.SECCOMP_FILTER_FLAG_TSYNC_ESRCH

// seccompSetModeFilter implements SECCOMP_SET_MODE_FILTER.
func seccompSetModeFilter(t *kernel.Task, flags uint64, addr hostarch.Addr) (uintptr, *kernel.SyscallControl, error) {
	tsync := flags&linux.SECCOMP_FILTER_FLAG_TSYNC != 0

	if flags&^seccompSupportedFlags != 0 {
		// Unsupported flag(s).
		return 0, nil, linuxerr.EINVAL
	}

	if flags&(linux.SECCOMP_FILTER_FLAG_NEW_LISTENER|linux.SECCOMP_FILTER_FLAG_TSYNC) == (linux.SECCOMP_FILTER_FLAG_NEW_LISTENER | linux.SECCOMP_FILTER_FLAG_TSYNC) {
		if flags&linux.SECCOMP_FILTER_FLAG_TSYNC_ESRCH == 0 {
			// SECCOMP_FILTER_FLAG_NEW_LISTENER and SECCOMP_FILTER_FLAG_TSYNC are not
			// valid together if SECCOMP_FILTER_FLAG_TSYNC_ESRCH is not also set.
			return 0, nil, linuxerr.EINVAL
		}
	}

	var fprog userSockFprog
	if _, err := fprog.CopyIn(t, addr); err != nil {
		return 0, nil, err
	}
	if fprog.Len == 0 || fprog.Len > bpf.MaxInstructions {
		// If the filter is already over the maximum number of instructions,
		// do not go further and attempt to optimize the bytecode to make it
		// smaller.
		return 0, nil, linuxerr.EINVAL
	}
	filter := make([]linux.BPFInstruction, int(fprog.Len))
	if _, err := linux.CopyBPFInstructionSliceIn(t, hostarch.Addr(fprog.Filter), filter); err != nil {
		return 0, nil, err
	}
	bpfFilter := make([]bpf.Instruction, len(filter))
	for i, ins := range filter {
		bpfFilter[i] = bpf.Instruction(ins)
	}
	compiledFilter, err := bpf.Compile(bpfFilter, true /* optimize */)
	if err != nil {
		t.Debugf("Invalid seccomp-bpf filter: %v", err)
		return 0, nil, linuxerr.EINVAL
	}

	// To prevent unprivileged parents from affecting privileged children
	if !t.GetNoNewPrivs() && !t.Credentials().HasSelfCapability(linux.CAP_SYS_ADMIN) {
		return 0, nil, linuxerr.EACCES
	}

	var listenerInfo *kernel.SeccompListenerInfo
	var listenerFile *vfs.FileDescription
	if flags&linux.SECCOMP_FILTER_FLAG_NEW_LISTENER != 0 {
		listenerInfo = kernel.NewSeccompListener()

		vfsObj := t.Kernel().VFS()
		fileFlags := uint32(linux.O_RDWR)
		listenerFile, err = seccompnotifyfd.New(t, vfsObj, fileFlags, listenerInfo)
		if err != nil {
			return 0, nil, err
		}
		// The FD table takes its own reference to listenerFile when the filter
		// is added. If the filter is not added, listenerFile has no other
		// reference, and the release of listenerFile releases the listener.
		defer listenerFile.DecRef(t)
	}

	if tsync {
		// The SyscallControl sets the return value when it adds the filter.
		return 0, t.AppendSyscallFilterAndTsync(compiledFilter, listenerInfo, listenerFile), nil
	}

	syscallFilter := kernel.NewSyscallFilter(compiledFilter, listenerInfo)
	if listenerFile == nil {
		return 0, nil, t.AppendSyscallFilter(syscallFilter, false)
	}
	listenFD, err := t.AppendSyscallFilterWithListenerFD(syscallFilter, listenerFile)
	return uintptr(listenFD), nil, err
}

// seccompGetNotifSizes implements SECCOMP_GET_NOTIF_SIZES.
func seccompGetNotifSizes(t *kernel.Task, flags uint64, addr hostarch.Addr) error {
	if flags != 0 {
		return linuxerr.EINVAL
	}
	sizes := linux.SeccompNotifSizes{
		Notif:      uint16((&linux.SeccompNotif{}).SizeBytes()),
		Notif_resp: uint16((&linux.SeccompNotifResp{}).SizeBytes()),
		Data:       uint16((&linux.SeccompData{}).SizeBytes()),
	}
	_, err := sizes.CopyOut(t, addr)
	return err
}

// seccompGetActionAvail implements SECCOMP_GET_ACTION_AVAIL.
func seccompGetActionAvail(t *kernel.Task, flags uint64, addr hostarch.Addr) error {
	if flags != 0 {
		return linuxerr.EINVAL
	}
	var action uint32
	if _, err := primitive.CopyUint32In(t, addr, &action); err != nil {
		return err
	}
	switch linux.BPFAction(action) {
	case linux.SECCOMP_RET_KILL_PROCESS, linux.SECCOMP_RET_KILL_THREAD,
		linux.SECCOMP_RET_TRAP, linux.SECCOMP_RET_ERRNO,
		linux.SECCOMP_RET_USER_NOTIF, linux.SECCOMP_RET_TRACE,
		linux.SECCOMP_RET_LOG, linux.SECCOMP_RET_ALLOW:
		return nil
	default:
		return linuxerr.EOPNOTSUPP
	}
}

func seccomp(t *kernel.Task, mode, flags uint64, addr hostarch.Addr) (uintptr, *kernel.SyscallControl, error) {
	switch mode {
	case linux.SECCOMP_SET_MODE_FILTER:
		return seccompSetModeFilter(t, flags, addr)
	case linux.SECCOMP_GET_NOTIF_SIZES:
		return 0, nil, seccompGetNotifSizes(t, flags, addr)
	case linux.SECCOMP_GET_ACTION_AVAIL:
		return 0, nil, seccompGetActionAvail(t, flags, addr)
	default:
		return 0, nil, linuxerr.EINVAL
	}
}

// Seccomp implements linux syscall seccomp(2).
func Seccomp(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	ret, ctrl, err := seccomp(t, args[0].Uint64(), args[1].Uint64(), args[2].Pointer())
	if err != nil {
		return 0, nil, err
	}
	return ret, ctrl, nil
}
