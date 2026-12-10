// Copyright 2021 The gVisor Authors.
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

package systrap

import (
	"fmt"
	"math"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostsyscall"
)

func (t *syscallThread) initRequestReplyAddresses(sentryStackAddr uintptr) {
	// These are safe as these addresses are mmapped and never moved/gced.
	sentryMessage := (*syscallSentryMessage)(unsafe.Pointer(sentryStackAddr))
	stubMessage := (*syscallStubMessage)(unsafe.Pointer(sentryStackAddr + syscallStubMessageOffset))
	atomic.StoreUint32(&sentryMessage.state, 0)

	t.sentryMessage = sentryMessage
	t.stubMessage = stubMessage
}

// maskAllSignals blocks all signals.
func (t *syscallThread) maskAllSignalsAttached() error {
	p := t.thread

	mask := ^uint64(0)
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, linux.PTRACE_SETSIGMASK, uintptr(p.tid), 8, uintptr(unsafe.Pointer(&mask)), 0, 0); errno != 0 {
		return fmt.Errorf("unable to setmask: %w", errno)
	}
	return nil
}

// unmaskAllSignals unblocks all signals.
func (t *syscallThread) unmaskAllSignalsAttached() error {
	p := t.thread
	mask := uint64(0)
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, linux.PTRACE_SETSIGMASK, uintptr(p.tid), 8, uintptr(unsafe.Pointer(&mask)), 0, 0); errno != 0 {
		return fmt.Errorf("unable to setmask: %w", errno)
	}
	return nil
}

func futexWakeUint32(addr *uint32) error {
	if e := hostsyscall.RawSyscallErrno(unix.SYS_FUTEX, uintptr(unsafe.Pointer(addr)), linux.FUTEX_WAKE, 1); e != 0 {
		return fmt.Errorf("failed to FUTEX_WAKE: %v", e)
	}
	return nil
}

func futexWaitForUint32(addr *uint32, targetValue uint32) error {
	for {
		val := atomic.LoadUint32(addr)
		if val == targetValue {
			break
		}

		_, _, e := unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(addr)), linux.FUTEX_WAIT, uintptr(val), 0, 0, 0)
		if e != 0 && e != unix.EAGAIN && e != unix.EINTR {
			return fmt.Errorf("failed to FUTEX_WAIT: %v", e)
		}
	}
	return nil
}

func (t *syscallThread) waitForFutexReply(futexAddr *uint32, futexValue uint32) error {
	// The timeout is a polling interval, not a live-syscall deadline, so a live syscall may legitimately take longer than one interval.
	for !t.subproc.dead.Load() {
		timeout := unix.NsecToTimespec(int64(time.Second))
		_, _, errno := unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(futexAddr)),
			linux.FUTEX_WAIT, uintptr(futexValue), uintptr(unsafe.Pointer(&timeout)), 0, 0)
		switch errno {
		case 0:
			return nil
		case unix.ETIMEDOUT:
			if !t.subproc.alive() {
				return errDeadSubprocess
			}
		case unix.EAGAIN, unix.EINTR:
		default:
			return fmt.Errorf("waiting for syscall thread futex reply: %w", errno)
		}
	}
	return errDeadSubprocess
}

func (t *syscallThread) kickSeccompNotify() unix.Errno {
	errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(t.seccompNotify.Load()),
		uintptr(linux.SECCOMP_IOCTL_NOTIF_SEND),
		uintptr(unsafe.Pointer(&t.seccompNotifyResp)))
	return errno
}

// verifySeccompNotifyFD returns an error if fd is not a seccomp listener,
// identified by virtue of returning ENOENT when no notifications are pending.
func verifySeccompNotifyFD(fd uintptr) error {
	// ioctl(2) truncates fd to 32 bits, and the Sentry seccomp filter only
	// allows non-negative FDs.
	if fd > math.MaxInt32 {
		return fmt.Errorf("invalid seccomp listener FD %d", fd)
	}
	var resp linux.SeccompNotifResp
	errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, fd,
		uintptr(linux.SECCOMP_IOCTL_NOTIF_SEND),
		uintptr(unsafe.Pointer(&resp)))
	if errno != unix.ENOENT {
		return fmt.Errorf("FD %d is not a seccomp listener: SECCOMP_IOCTL_NOTIF_SEND returned %v instead of ENOENT", fd, errno)
	}
	return nil
}

func (t *syscallThread) waitForSeccompNotify() error {
	fd := t.seccompNotify.Load()
	fds := [2]unix.PollFd{
		{Fd: int32(t.thread.pidfd - 1), Events: unix.POLLIN},
		{Fd: fd, Events: unix.POLLIN},
	}
	for !t.subproc.dead.Load() {
		// A clone may still use the filter after the leader dies. Poll the
		// pidfd as well, and periodically check cancellation by teardown.
		timeout := unix.NsecToTimespec(int64(time.Second))
		_, err := unix.Ppoll(fds[:], &timeout, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			t.kill()
			return fmt.Errorf("waiting for syscall thread notification: %w", err)
		}
		if fds[0].Revents != 0 || fds[1].Revents&(unix.POLLHUP|unix.POLLNVAL) != 0 {
			break
		}
		// The listener reports POLLERR if acquiring its notification lock
		// was interrupted, independently of whether the leader is alive.
		if fds[1].Revents&unix.POLLERR != 0 {
			continue
		}
		if fds[1].Revents&unix.POLLIN == 0 {
			continue
		}
		// We are the only receiver. Even a canceled notification leaves
		// its kernel request count available to RECV, which returns ENOENT.
		var req linux.SeccompNotif
		switch errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(fd),
			uintptr(linux.SECCOMP_IOCTL_NOTIF_RECV), uintptr(unsafe.Pointer(&req))); errno {
		case 0:
			t.seccompNotifyResp.ID = req.ID
			return nil
		case unix.EINTR, unix.ENOENT:
			continue
		default:
			t.kill()
			return fmt.Errorf("receiving syscall thread notification: %w", errno)
		}
	}
	t.kill()
	return errDeadSubprocess
}
