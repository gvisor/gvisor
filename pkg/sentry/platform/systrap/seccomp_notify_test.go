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

package systrap

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/bpf"
	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/sysmsg"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/testutil"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

func TestVerifySeccompNotifyFDListener(t *testing.T) {
	// newSystrapTest initializes seccompNotifyIsSupported.
	_, as, _, _ := newSystrapTest(t)
	if !seccompNotifyIsSupported {
		t.Skip("seccomp user notification is not supported")
	}
	notify := as.(*subprocess).syscallThread.seccompNotify.Load()
	if notify < 0 {
		t.Skip("no seccomp listener: the host filter chain already has one")
	}
	fd := uintptr(notify)
	if err := verifySeccompNotifyFD(fd); err != nil {
		t.Errorf("verifySeccompNotifyFD(listener) = %v, want nil", err)
	}
	// ioctl(2) truncates the FD to 32 bits, so this refers to the listener too.
	if err := verifySeccompNotifyFD(1<<32 | fd); err == nil {
		t.Errorf("verifySeccompNotifyFD(1<<32 | listener) = nil, want error")
	}
}

func TestVerifySeccompNotifyFDNotListener(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("cannot create pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()
	efd, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatalf("cannot create eventfd: %v", err)
	}
	defer unix.Close(efd)
	sfd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot create socket: %v", err)
	}
	defer unix.Close(sfd)
	devNull, err := os.Open("/dev/null")
	if err != nil {
		t.Fatalf("cannot open /dev/null: %v", err)
	}
	defer devNull.Close()
	urandom, err := os.Open("/dev/urandom")
	if err != nil {
		t.Fatalf("cannot open /dev/urandom: %v", err)
	}
	defer urandom.Close()
	pathFD, err := unix.Open("/", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot open / with O_PATH: %v", err)
	}
	defer unix.Close(pathFD)
	closed, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatalf("cannot create eventfd: %v", err)
	}
	unix.Close(closed)

	for _, tc := range []struct {
		name string
		fd   uintptr
	}{
		{"pipe", r.Fd()},
		{"eventfd", uintptr(efd)},
		{"unix socket", uintptr(sfd)},
		{"/dev/null", devNull.Fd()},
		{"/dev/urandom", urandom.Fd()},
		{"O_PATH", uintptr(pathFD)},
		{"closed", uintptr(closed)},
	} {
		if err := verifySeccompNotifyFD(tc.fd); err == nil {
			t.Errorf("verifySeccompNotifyFD(%s) = nil, want error", tc.name)
		}
	}
}

// TestSeccompListenerSingleOwner verifies that a seccomp listener FD has at
// most one owner, and that only this owner closes it.
func TestSeccompListenerSingleOwner(t *testing.T) {
	// newSystrapTest initializes `seccompNotifyIsSupported`.
	s, as, _, _ := newSystrapTest(t)
	if !seccompNotifyIsSupported {
		t.Skip("seccomp user notification is not supported")
	}
	notify := as.(*subprocess).syscallThread.seccompNotify.Load()
	if notify < 0 {
		t.Skip("no seccomp listener: the host filter chain already has one")
	}
	owned := uintptr(notify)
	if fd, err := ownSeccompNotifyFD(owned); err == nil {
		t.Fatalf("ownSeccompNotifyFD(%d) = %d for an FD that has an owner, want error", owned, fd)
	}
	// Check 32-bit truncation.
	if fd, err := ownSeccompNotifyFD(1<<32 | owned); err == nil {
		t.Fatalf("ownSeccompNotifyFD(1<<32 | %d) = %d, want error", owned, fd)
	}
	// The rejected calls did not close the FD.
	if err := verifySeccompNotifyFD(owned); err != nil {
		t.Errorf("verifySeccompNotifyFD(%d) after the rejected ownSeccompNotifyFD calls = %v, want nil", owned, err)
	}

	// memFD should be detected as not being a notification FD.
	memFD := s.memoryFile.FD()
	if fd, err := ownSeccompNotifyFD(uintptr(memFD)); err == nil {
		t.Fatalf("ownSeccompNotifyFD(memory file) = %d, want error", fd)
	}
	notOwner := atomicbitops.FromInt32(int32(memFD))
	closeSeccompNotifyFD(&notOwner)
	if got := notOwner.Load(); got != -1 {
		t.Errorf("non-owner of FD %d after closeSeccompNotifyFD = %d, want -1", memFD, got)
	}
	if _, err := unix.FcntlInt(uintptr(memFD), unix.F_GETFD, 0); err != nil {
		t.Errorf("memory file FD %d after the rejected ownSeccompNotifyFD call and closeSeccompNotifyFD: got error %v, want nil", memFD, err)
	}

	// The first owner is the syscall thread of a dead subprocess.
	// Its thread ID refers to nothing, so `release` reaps nothing.
	dead := &subprocess{syscallThread: &syscallThread{
		thread:        &thread{tgid: 1 << 30, tid: 1 << 30},
		seccompNotify: atomicbitops.FromInt32(-1),
	}}
	dead.dead.Store(true)
	first := &dead.syscallThread.seccompNotify
	// The second owner is an unpublished syscall thread.
	fr, err := s.memoryFile.Allocate(uint64(syscallThreadMessageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		t.Fatalf("cannot allocate a syscall message: %v", err)
	}
	second := &subprocess{
		memoryFile: s.memoryFile,
		requests:   make(chan any),
		syscallThread: &syscallThread{
			stackRange:    fr,
			seccompNotify: atomicbitops.FromInt32(-1),
		},
	}

	// A duplicate of the listener has no owner.
	dup, err := unix.FcntlInt(owned, unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot duplicate the listener: %v", err)
	}
	fd, err := ownSeccompNotifyFD(uintptr(dup))
	if err != nil {
		_ = unix.Close(dup)
		t.Fatalf("ownSeccompNotifyFD(%d) failed: %v", dup, err)
	}
	first.Store(fd)
	dead.release()
	if _, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != unix.EBADF {
		t.Errorf("FD %d after release of the first owner: got error %v, want %v", dup, err, unix.EBADF)
	}
	if got := first.Load(); got != -1 {
		t.Errorf("first owner of FD %d after release = %d, want -1", dup, got)
	}

	// The FD number is in use again, with the second owner. The second
	// release of the first owner doesn't close the FD and doesn't remove
	// the second owner.
	reused, err := unix.FcntlInt(owned, unix.F_DUPFD_CLOEXEC, dup)
	if err != nil {
		t.Fatalf("cannot reuse FD %d: %v", dup, err)
	}
	if reused != dup {
		_ = unix.Close(reused)
		t.Fatalf("cannot reuse FD %d: it is in use", dup)
	}
	fd, err = ownSeccompNotifyFD(uintptr(dup))
	if err != nil {
		_ = unix.Close(dup)
		t.Fatalf("ownSeccompNotifyFD(%d) failed after release of the first owner: %v", dup, err)
	}
	second.syscallThread.seccompNotify.Store(fd)
	dead.release()
	if _, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != nil {
		t.Errorf("FD %d after a second release of the first owner: got error %v, want nil", dup, err)
	}
	if fd, err := ownSeccompNotifyFD(uintptr(dup)); err == nil {
		t.Errorf("ownSeccompNotifyFD(%d) = %d after a second release of the first owner, want error", dup, fd)
	}

	// Retired subprocess disposal closes the listener of the syscall thread.
	second.disposeRetired()
	if _, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != unix.EBADF {
		t.Errorf("FD %d after disposal of the second owner: got error %v, want %v", dup, err, unix.EBADF)
	}
}

const seccompNotifyBusyChildEnv = "SYSTRAP_SECCOMP_NOTIFY_BUSY_CHILD"

// seccompNotifyBusyMapAddr is the guest address where the tests map and unmap a
// page. It lies below the stub region, which sits at the top of the address space.
const seccompNotifyBusyMapAddr = hostarch.Addr(1 << 28)

// installAllowAllListener installs an allow-all seccomp filter with a listener
// and returns the listener FD.
func installAllowAllListener() (uintptr, unix.Errno) {
	prog := &linux.SockFprog{
		Len: 1,
		Filter: &linux.BPFInstruction{
			OpCode: bpf.Ret | bpf.K,
			K:      uint32(linux.SECCOMP_RET_ALLOW),
		},
	}
	fd, _, errno := unix.Syscall(seccomp.SYS_SECCOMP,
		uintptr(linux.SECCOMP_SET_MODE_FILTER),
		uintptr(linux.SECCOMP_FILTER_FLAG_NEW_LISTENER),
		uintptr(unsafe.Pointer(prog)))
	return fd, errno
}

type busyStubOwner struct {
	sp            *subprocess
	leaderFD      int
	workers       []int
	reapedWorker  map[int]struct{}
	retired       bool
	leaderRetired bool
	released      bool
	pooled        bool
}

func ownBusyStub(t *testing.T, sp *subprocess) *busyStubOwner {
	t.Helper()
	o := &busyStubOwner{sp: sp, leaderFD: -1}
	t.Cleanup(func() {
		defer func() {
			for _, fd := range o.workers {
				_ = unix.Close(fd)
			}
			if o.leaderFD >= 0 {
				_ = unix.Close(o.leaderFD)
			}
		}()
		if o.pooled {
			if got := globalPool.fetchAvailable(); got != sp {
				t.Errorf("pooled recovery stub: got %p, want %p", got, sp)
				return
			}
		}
		if !o.retire(t) {
			return
		}
		switch {
		case o.pooled:
			sp.disposeRetired()
		case !o.released && sp.syscallThread.ptraceRequests:
			sp.Release()
		case !o.released:
			sp.DecRef(sp.disposeRetired)
		}
	})
	return o
}

func (o *busyStubOwner) observe(t *testing.T) {
	t.Helper()
	sp := o.sp
	sp.syscallThreadMu.Lock()
	defer sp.syscallThreadMu.Unlock()
	sp.sysmsgThreadsMu.RLock()
	defer sp.sysmsgThreadsMu.RUnlock()
	fd, err := unix.PidfdOpen(int(sp.syscallThread.thread.tid), 0)
	if err != nil {
		t.Fatalf("open test syscall leader pidfd: %v", err)
	}
	o.leaderFD = fd
	for _, worker := range sp.sysmsgThreads {
		fd, err := unix.PidfdOpen(int(worker.thread.tid), 0)
		if err != nil {
			t.Fatalf("open test sysmsg worker pidfd: %v", err)
		}
		o.workers = append(o.workers, fd)
	}
	if len(o.workers) == 0 {
		t.Fatal("no sysmsg workers to check")
	}
}

func (o *busyStubOwner) retire(t *testing.T) bool {
	t.Helper()
	if o.retired {
		return true
	}
	deadline := time.Now().Add(fallbackRetirementTimeout)
	sp := o.sp
	if sp.syscallThread.ptraceRequests {
		sp.quiesceInactiveFallback()
		o.retired = true
		return true
	}
	if !o.leaderRetired {
		if !o.retireOrdinaryLeader(t, deadline) {
			return false
		}
		o.leaderRetired = true
	}

	sp.sysmsgThreadsMu.RLock()
	defer sp.sysmsgThreadsMu.RUnlock()
	if o.reapedWorker == nil {
		o.reapedWorker = make(map[int]struct{})
	}
	allReaped := true
	for _, worker := range sp.sysmsgThreads {
		tid := int(worker.thread.tid)
		if _, done := o.reapedWorker[tid]; done {
			continue
		}
		if err := unix.Tgkill(tid, tid, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
			t.Errorf("kill test sysmsg worker %d: %v", tid, err)
		}
		if err := waitOwnedBusyStub(tid, deadline); err != nil {
			t.Errorf("reap test sysmsg worker %d: %v", tid, err)
			allReaped = false
			continue
		}
		o.reapedWorker[tid] = struct{}{}
	}
	o.retired = allReaped
	return allReaped
}

func (o *busyStubOwner) retireOrdinaryLeader(t *testing.T, deadline time.Time) bool {
	t.Helper()
	sp := o.sp
	sp.markDead()
	leader := sp.syscallThread.thread
	if o.leaderFD < 0 {
		leader.kill()
		if err := waitOwnedBusyStub(int(leader.tid), deadline); err != nil {
			t.Errorf("reap test syscall leader %d: %v", leader.tid, err)
			return false
		}
		return true
	}
	if err := unix.PidfdSendSignal(o.leaderFD, unix.SIGKILL, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
		t.Errorf("kill test syscall leader: %v", err)
		return false
	}
	if err := waitFallbackWorkerExit(o.leaderFD, deadline); err != nil {
		t.Errorf("wait for test syscall leader %d: %v", leader.tid, err)
		return false
	}
	return true
}

// checkProcessGroupRetired requires a direct createStub fixture and a reaped
// leader. setsid isolates its workers, which this test subreaper adopts.
func (o *busyStubOwner) checkProcessGroupRetired(t *testing.T) {
	t.Helper()
	pgid := o.sp.syscallThread.thread.tid
	deadline := time.Now().Add(fallbackRetirementTimeout)
	if o.reapedWorker == nil {
		o.reapedWorker = make(map[int]struct{})
	}
	for {
		var info linux.SignalInfo
		_, _, errno := unix.Syscall6(unix.SYS_WAITID, unix.P_PGID, uintptr(pgid),
			uintptr(unsafe.Pointer(&info)), unix.WEXITED|unix.WNOHANG|unix.WNOWAIT|unix.WALL, 0, 0)
		switch {
		case errno == unix.ECHILD:
			return
		case errno == unix.EINTR && time.Now().Before(deadline):
			continue
		case errno != 0:
			t.Fatalf("observe test stub group %d: %v", pgid, errno)
		}
		pid := int(info.PID())
		if pid == 0 {
			t.Fatalf("test stub group %d still has a live member", pgid)
		}
		switch info.Code {
		case linux.CLD_EXITED, linux.CLD_KILLED, linux.CLD_DUMPED:
		default:
			t.Fatalf("test stub group %d member %d has nonterminal wait code %d", pgid, pid, info.Code)
		}
		t.Errorf("retirement left a waitable worker %d in stub group %d (code %d)", pid, pgid, info.Code)
		if err := waitOwnedBusyStub(pid, deadline); err != nil {
			t.Fatalf("reap terminal test stub group %d member %d: %v", pgid, pid, err)
		}
		o.reapedWorker[pid] = struct{}{}
	}
}

func waitOwnedBusyStub(tid int, deadline time.Time) error {
	for {
		var info unix.Siginfo
		err := unix.Waitid(unix.P_PID, tid, &info, unix.WALL|unix.WEXITED|unix.WNOHANG, nil)
		switch {
		case err != nil && err != unix.EINTR:
			return err
		case info.Signo != 0:
			return nil
		case !time.Now().Before(deadline):
			return unix.ETIMEDOUT
		}
		time.Sleep(time.Millisecond)
	}
}

func waitBusyStubPidfd(fd int, options int) error {
	for {
		var info unix.Siginfo
		if err := unix.Waitid(linux.P_PIDFD, fd, &info, options, nil); err != unix.EINTR {
			return err
		}
	}
}

// checkSeccompNotifyBusyUnmap maps a page of the platform memory file into the
// stub address space and unmaps it. Both calls go through the syscall thread.
// It fails if the host unmapping isn't done once Unmap returns.
func checkSeccompNotifyBusyUnmap(t *testing.T, s *Systrap, o *busyStubOwner) {
	t.Helper()
	as := o.sp
	fr, err := s.memoryFile.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	unmapped := false
	defer func() {
		if unmapped || o.retire(t) {
			s.memoryFile.DecRef(fr)
		}
	}()
	if err := as.MapFile(seccompNotifyBusyMapAddr, s.memoryFile, fr, hostarch.ReadWrite, false); err != nil {
		t.Fatalf("MapFile: %v", err)
	}
	if got, ok := stubMappedRange(t, as, uintptr(seccompNotifyBusyMapAddr), hostarch.PageSize); !ok || got != fr {
		t.Fatalf("the stub maps %v at %#x, want %v", got, seccompNotifyBusyMapAddr, fr)
	}

	as.Unmap(seccompNotifyBusyMapAddr, uint64(hostarch.PageSize))
	if _, ok := stubMappedRange(t, as, uintptr(seccompNotifyBusyMapAddr), hostarch.PageSize); ok {
		t.Fatalf("the stub still maps %#x after Unmap returned", seccompNotifyBusyMapAddr)
	}
	unmapped = true
}

// switchToUserCode maps testutil.UserCode into the stub address space and
// switches into it once. The guest executes getpid and traps into the Sentry.
func switchToUserCode(t *testing.T, s *Systrap, owner *busyStubOwner) (retErr error) {
	t.Helper()
	as := owner.sp
	fr, err := s.memoryFile.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		return fmt.Errorf("allocate user code: %w", err)
	}
	mapAttempted := false
	defer func() {
		if mapAttempted {
			_, err := as.syscall(unix.SYS_MUNMAP,
				arch.SyscallArgument{Value: uintptr(userCodeAddr)},
				arch.SyscallArgument{Value: uintptr(fr.Length())})
			if err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("unmap user code: %w", err))
				if !owner.retire(t) {
					return
				}
			}
		}
		s.memoryFile.DecRef(fr)
	}()
	bs, err := s.memoryFile.MapInternal(fr, hostarch.Write)
	if err != nil {
		return fmt.Errorf("map user code: %w", err)
	}
	if _, err := safemem.CopySeq(bs, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(testutil.UserCode))); err != nil {
		return fmt.Errorf("write user code: %w", err)
	}
	mapAttempted = true
	if err := as.MapFile(userCodeAddr, s.memoryFile, fr, hostarch.AccessType{Read: true, Execute: true}, false); err != nil {
		return fmt.Errorf("map user code into the stub: %w", err)
	}
	ac := arch.New(arch.Host)
	ac.SetIP(uintptr(userCodeAddr))
	pctx := s.NewContext(pkgcontext.Background()).(*platformContext)
	defer pctx.Release()
	if si, _, err := pctx.Switch(pkgcontext.Background(), &testMemoryManager{as: as}, ac, 0); err != nil {
		return fmt.Errorf("Switch: %v (signal: %v)", err, si)
	}
	if got := ac.SyscallNo(); got != unix.SYS_GETPID {
		return fmt.Errorf("guest syscall %d, want %d", got, unix.SYS_GETPID)
	}
	return nil
}

// TestSeccompNotifyEBUSYFallsBackToPtrace runs
// TestSeccompNotifyEBUSYChild in a separate process, because seccomp filters
// can't be removed from a process once installed.
func TestSeccompNotifyEBUSYFallsBackToPtrace(t *testing.T) {
	if os.Getenv(seccompNotifyBusyChildEnv) != "" {
		t.Skip("running inside the seccomp-notify busy child process")
	}

	out, exitErr := runSeccompNotifyBusyChild("1")
	skipped, err := seccompNotifyBusyChildResult(out, exitErr)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if skipped {
		t.Skipf("child skipped:\n%s", out)
	}
}

func runSeccompNotifyBusyChild(mode string) ([]byte, error) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestSeccompNotifyEBUSYChild$", "-test.v", "-test.timeout=30s")
	cmd.Env = append(os.Environ(), seccompNotifyBusyChildEnv+"="+mode)
	return cmd.CombinedOutput()
}

var seccompNotifyBusyChildStatus = regexp.MustCompile(`(?m)^--- (PASS|SKIP): TestSeccompNotifyEBUSYChild \([0-9]+\.[0-9]+s\)$`)

func seccompNotifyBusyChildResult(out []byte, exitErr error) (bool, error) {
	if exitErr != nil {
		return false, fmt.Errorf("seccomp-notify busy child failed: %w", exitErr)
	}
	status := seccompNotifyBusyChildStatus.FindSubmatch(out)
	if status == nil {
		return false, errors.New("seccomp-notify busy child did not complete")
	}
	return string(status[1]) == "SKIP", nil
}

func TestSeccompNotifyBusyChildResult(t *testing.T) {
	const (
		subtestSkip  = "    --- SKIP: TestSeccompNotifyEBUSYChild/WorkerStackRollback (0.00s)\n"
		topLevelPass = "--- PASS: TestSeccompNotifyEBUSYChild (0.01s)\n"
		topLevelSkip = "--- SKIP: TestSeccompNotifyEBUSYChild (0.01s)\n"
	)
	for _, tc := range []struct {
		name        string
		out         string
		exitErr     error
		wantSkipped bool
		wantErr     bool
	}{
		{name: "FailedSibling", out: subtestSkip + "    --- FAIL: TestSeccompNotifyEBUSYChild/ExitEventIsReaped (0.00s)\n--- FAIL: TestSeccompNotifyEBUSYChild (0.01s)\nFAIL\n", exitErr: unix.EINVAL, wantErr: true},
		{name: "PassedParent", out: subtestSkip + topLevelPass + "PASS\n"},
		{name: "SkippedParent", out: topLevelSkip + "PASS\n", wantSkipped: true},
		{name: "FailedExit", out: topLevelSkip + "FAIL\n", exitErr: unix.EINVAL, wantErr: true},
		{name: "MissingTopLevelResult", out: subtestSkip + "PASS\n", wantErr: true},
		{name: "SubtestPassOnly", out: "    --- PASS: TestSeccompNotifyEBUSYChild/WorkerStackRollback (0.00s)\nPASS\n", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			skipped, err := seccompNotifyBusyChildResult([]byte(tc.out), tc.exitErr)
			if skipped != tc.wantSkipped || (err != nil) != tc.wantErr || (tc.exitErr != nil && !errors.Is(err, tc.exitErr)) {
				t.Errorf("child result = (skipped: %t, err: %v), want (skipped: %t, error present: %t, exit error: %v)\n%s", skipped, err, tc.wantSkipped, tc.wantErr, tc.exitErr, tc.out)
			}
		})
	}
}

func TestSeccompNotifyBusyChildPidfdProbe(t *testing.T) {
	t.Run("Unavailable", func(t *testing.T) {
		out, exitErr := runSeccompNotifyBusyChild("pidfd-open-enosys")
		if skipped, err := seccompNotifyBusyChildResult(out, exitErr); err != nil || !skipped {
			t.Fatalf("missing pidfd_open: got (skipped: %t, err: %v), want top-level skip\n%s", skipped, err, out)
		}
	})
	t.Run("UnexpectedError", func(t *testing.T) {
		out, exitErr := runSeccompNotifyBusyChild("pidfd-open-einval")
		skipped, err := seccompNotifyBusyChildResult(out, exitErr)
		if _, failed := errors.AsType[*exec.ExitError](err); skipped || !failed || !bytes.Contains(out, []byte("pidfd_open(self): "+unix.EINVAL.Error())) {
			t.Fatalf("unexpected pidfd_open error: got (skipped: %t, err: %v), want failed child reporting EINVAL\n%s", skipped, err, out)
		}
	})
}

// TestSeccompNotifyEBUSYChild verifies that the stub threads of guest address
// spaces get their system calls injected with ptrace when the filter chain of
// the host process already has a seccomp listener, so that the kernel refuses
// the listener of a stub thread with EBUSY. It also verifies that a stub
// process created after the last listener FD of the chain closes installs a
// seccomp-notify listener again.
func TestSeccompNotifyEBUSYChild(t *testing.T) {
	pidfdOpen := unix.PidfdOpen
	switch os.Getenv(seccompNotifyBusyChildEnv) {
	case "":
		t.Skip("runs only in a seccomp-notify busy child process")
	case "pidfd-open-enosys":
		pidfdOpen = func(int, int) (int, error) { return -1, unix.ENOSYS }
	case "pidfd-open-einval":
		pidfdOpen = func(int, int) (int, error) { return -1, unix.EINVAL }
	}

	// Probe independently of the constructor. A wait on self returns ECHILD
	// if the host recognizes P_PIDFD, and EINVAL on Linux 5.3.
	fd, err := pidfdOpen(os.Getpid(), 0)
	if errors.Is(err, unix.ENOSYS) {
		t.Skipf("host cannot open a pidfd: %v", err)
	}
	if err != nil {
		t.Fatalf("pidfd_open(self): %v", err)
	}
	waitErr := waitBusyStubPidfd(fd, unix.WALL|unix.WEXITED|unix.WNOHANG)
	if err := unix.Close(fd); err != nil {
		t.Fatalf("close self pidfd: %v", err)
	}

	// A seccomp filter belongs to the thread that installs it, and the stub
	// processes are created on the thread of this goroutine.
	runtime.LockOSThread()
	// Keep orphaned workers waitable by this test independently of pidfds.
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatalf("prctl(PR_SET_CHILD_SUBREAPER): %v", err)
	}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatalf("prctl(PR_SET_NO_NEW_PRIVS): %v", err)
	}
	listener, errno := installAllowAllListener()
	ownListener := errno == 0
	switch errno {
	case 0:
		// The kernel allows one listener per filter chain, so the chain now
		// refuses a second listener.
		t.Cleanup(func() {
			if ownListener {
				if err := unix.Close(int(listener)); err != nil {
					t.Errorf("close inherited test listener: %v", err)
				}
			}
		})
		second, secondErrno := installAllowAllListener()
		if secondErrno == 0 {
			t.Cleanup(func() { _ = unix.Close(int(second)) })
		}
		if secondErrno != unix.EBUSY {
			t.Fatalf("second seccomp listener: got %v, want %v", secondErrno, unix.EBUSY)
		}
	case unix.EBUSY:
		// The filter chain of this process already has a listener, which is
		// the condition under test. This process does not own the listener, so
		// the listener recovery check below can't run.
	case unix.EINVAL, unix.ENOSYS, unix.EPERM, unix.EACCES:
		t.Skipf("host cannot install a seccomp listener: %v", errno)
	default:
		t.Fatalf("seccomp listener: %v", errno)
	}

	s, err := New(platform.Options{DisableSyscallPatching: true, DisableFastPath: true})
	if err != nil {
		t.Fatalf("failed to create Systrap platform: %v", err)
	}
	if !seccompNotifyIsSupported {
		t.Fatal("seccompNotifyIsSupported = false, want true: the filter chain returned EBUSY for a seccomp listener")
	}
	if seccompNotifyBusyLogged.Load() {
		t.Fatal("seccompNotifyBusyLogged is set before any subprocess is created")
	}

	checkPidfdWaitRejection := func(st *testing.T) {
		st.Helper()
		var leader *thread
		sp, err := newSubprocess(func() (*thread, error) {
			var err error
			leader, err = globalPool.source.createStub()
			return leader, err
		}, s.memoryFile, true, true)
		if sp != nil {
			// Keep cleanup off the thread with the injected wait failure.
			ownBusyStub(t, sp)
		}
		if leader == nil || sp != nil || !errors.Is(err, unix.EINVAL) {
			st.Fatalf("fallback without waitid(P_PIDFD): leader %p, got (%p, %v), want a reaped leader and (nil, EINVAL)", leader, sp, err)
		}
		if !seccompNotifyBusyLogged.Load() {
			st.Fatal("stub did not encounter a busy listener")
		}
		var info unix.Siginfo
		if err := unix.Waitid(unix.P_PID, int(leader.tid), &info, unix.WALL|unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil); err != unix.ECHILD {
			st.Fatalf("waitid on rejected fallback leader %d: got %v, want ECHILD", leader.tid, err)
		}
	}

	switch waitErr {
	case unix.ECHILD:
	case unix.EINVAL:
		checkPidfdWaitRejection(t)
		return
	default:
		t.Fatalf("waitid(P_PIDFD) on self: got %v, want ECHILD or EINVAL", waitErr)
	}

	var spaces [2]*subprocess
	var owners [2]*busyStubOwner
	for i := range spaces {
		as, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
		if err != nil {
			t.Fatalf("address space %d: NewAddressSpace: %v", i, err)
		}
		sp := as.(*subprocess)
		spaces[i] = sp
		owners[i] = ownBusyStub(t, sp)
		owners[i].observe(t)
		if got := sp.syscallThread.seccompNotify.Load(); got != -1 {
			t.Fatalf("address space %d: syscallThread.seccompNotify = %d, want -1", i, got)
		}
		if !sp.syscallThread.ptraceRequests {
			t.Fatalf("address space %d: syscallThread.ptraceRequests = false, want true", i)
		}
		checkSeccompNotifyBusyUnmap(t, s, owners[i])
		if err := switchToUserCode(t, s, owners[i]); err != nil {
			t.Fatalf("address space %d: guest syscall: %v", i, err)
		}
	}
	if !seccompNotifyBusyLogged.Load() {
		t.Fatal("seccompNotifyBusyLogged = false, want true: no stub thread fell back to ptrace")
	}
	if tgid := spaces[0].syscallThread.thread.tgid; tgid == spaces[1].syscallThread.thread.tgid {
		t.Errorf("both address spaces use the stub process of TGID %d, want a new stub process per address space", tgid)
	}

	t.Run("UnsupportedPidfdWaitRejectsFallback", func(st *testing.T) {
		runtime.LockOSThread()
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			st.Fatalf("prctl(PR_SET_NO_NEW_PRIVS): %v", err)
		}
		var sd linux.SeccompData
		prog := [...]linux.BPFInstruction{
			{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: uint32(unsafe.Offsetof(sd.Nr))},
			{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: unix.SYS_WAITID, JumpIfFalse: 3},
			{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: uint32(unsafe.Offsetof(sd.Args))},
			{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: linux.P_PIDFD, JumpIfFalse: 1},
			{OpCode: bpf.Ret | bpf.K, K: uint32(linux.SECCOMP_RET_ERRNO) | uint32(unix.EINVAL)},
			{OpCode: bpf.Ret | bpf.K, K: uint32(linux.SECCOMP_RET_ALLOW)},
		}
		installBusyFaultFilter(st, "waitid(P_PIDFD)", prog[:])
		checkPidfdWaitRejection(st)
	})

	t.Run("FailedInitialResumeReapsUnpublishedLeader", func(t *testing.T) {
		runtime.LockOSThread()
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			t.Fatalf("prctl(PR_SET_NO_NEW_PRIVS): %v", err)
		}
		leaderFD := -1
		sp, err := newSubprocess(func() (*thread, error) {
			leader, err := globalPool.source.createStub()
			if err != nil {
				return nil, err
			}
			leaderFD, err = unix.PidfdOpen(int(leader.tid), 0)
			if err == nil {
				t.Cleanup(func() { _ = unix.Close(leaderFD) })
				err = installFallbackResumeDenial(leader.tid)
			}
			if err != nil {
				owner := syscallThread{subproc: &subprocess{}, thread: leader, leaderState: fallbackStopped}
				if retireErr := owner.retireFallbackLeader(time.Now().Add(fallbackRetirementTimeout)); retireErr != nil {
					terminateUnsafeFallback(errors.Join(err, retireErr))
				}
				return nil, err
			}
			return leader, nil
		}, s.memoryFile, true, true)
		if sp != nil {
			ownBusyStub(t, sp)
		}
		if leaderFD < 0 {
			t.Fatalf("did not create a leader: %v", err)
		}
		if sp != nil || !errors.Is(err, errDeadSubprocess) {
			t.Fatalf("NewAddressSpace with denied initial SIGCONT: got (%p, %v), want (nil, %v)", sp, err, errDeadSubprocess)
		}
		checkFallbackProcessesExited(t, leaderFD, nil)
		checkLeaderReaped(t, leaderFD)
	})

	t.Run("DeniedCloneResumeRetiresWithoutStartingClone", func(t *testing.T) {
		runtime.LockOSThread()
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			t.Fatalf("prctl(PR_SET_NO_NEW_PRIVS): %v", err)
		}
		as, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
		if err != nil {
			t.Fatalf("NewAddressSpace: %v", err)
		}
		sp := as.(*subprocess)
		owner := ownBusyStub(t, sp)
		owner.observe(t)
		if !sp.syscallThread.ptraceRequests {
			t.Fatal("sysmsg leader did not select the EBUSY fallback")
		}
		denyFallbackCloneContinue(t, sp.syscallThread.thread.tid)
		got := runBusyWorkerRequest(sp)
		if got.thread != nil || !errors.Is(got.err, unix.EPERM) {
			t.Fatalf("clone despite denied initial PTRACE_CONT: got (%v, %v), want (nil, %v)", got.thread, got.err, unix.EPERM)
		}
		checkFallbackProcessesExited(t, owner.leaderFD, owner.workers)
		checkFallbackLeaderReaped(t, owner)
	})

	// Fork on the thread with the busy listener chain so the stub inherits it.
	// Install the pidfd fault separately on the subtest thread.
	pidfdFailureStub, err := newSubprocess(createStub, s.memoryFile, true, true)
	if err != nil {
		t.Fatalf("create isolated fallback stub: %v", err)
	}
	pidfdFailureOwner := ownBusyStub(t, pidfdFailureStub)
	t.Run("WorkerPidfdFailureRetiresBeforeReturning", func(t *testing.T) {
		runtime.LockOSThread()
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			t.Fatalf("prctl(PR_SET_NO_NEW_PRIVS): %v", err)
		}
		sp, owner := pidfdFailureStub, pidfdFailureOwner
		owner.observe(t)
		if !sp.syscallThread.ptraceRequests {
			t.Fatal("sysmsg leader did not select the EBUSY fallback")
		}
		var sd linux.SeccompData
		prog := [...]linux.BPFInstruction{
			{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: uint32(unsafe.Offsetof(sd.Nr))},
			{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: unix.SYS_PIDFD_OPEN, JumpIfFalse: 1},
			{OpCode: bpf.Ret | bpf.K, K: uint32(linux.SECCOMP_RET_ERRNO) | uint32(unix.EMFILE)},
			{OpCode: bpf.Ret | bpf.K, K: uint32(linux.SECCOMP_RET_ALLOW)},
		}
		installBusyFaultFilter(t, "worker pidfd_open", prog[:])
		got := runBusyWorkerRequest(sp)
		if got.thread != nil || !errors.Is(got.err, unix.EMFILE) {
			t.Fatalf("worker after denied pidfd_open: got (%v, %v), want (nil, %v)", got.thread, got.err, unix.EMFILE)
		}
		checkFallbackProcessesExited(t, owner.leaderFD, owner.workers)
		checkFallbackLeaderReaped(t, owner)
		owner.checkProcessGroupRetired(t)
	})

	t.Run("InitialOrdinaryWorkerFailureRetiresSharedVM", func(t *testing.T) {
		runtime.LockOSThread()
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			t.Fatalf("prctl(PR_SET_NO_NEW_PRIVS): %v", err)
		}
		var sd linux.SeccompData
		args := uint32(unsafe.Offsetof(sd.Args))
		privateStack := uint64(stubSysmsgStack + sysmsg.PerThreadMemSize + sysmsg.PerThreadPrivateStackOffset)
		prog := [...]linux.BPFInstruction{
			{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: uint32(unsafe.Offsetof(sd.Nr))},
			{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: unix.SYS_MMAP, JumpIfFalse: 5},
			{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: args},
			{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: uint32(privateStack), JumpIfFalse: 3},
			{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: args + 4},
			{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: uint32(privateStack >> 32), JumpIfFalse: 1},
			{OpCode: bpf.Ret | bpf.K, K: uint32(linux.SECCOMP_RET_ERRNO) | uint32(unix.ENOMEM)},
			{OpCode: bpf.Ret | bpf.K, K: uint32(linux.SECCOMP_RET_ALLOW)},
		}
		installBusyFaultFilter(t, "initial ordinary worker private mmap", prog[:])
		sp, err := newSubprocess(createStub, s.memoryFile, false, true)
		if err != nil {
			t.Fatalf("create isolated ordinary stub: %v", err)
		}
		owner := ownBusyStub(t, sp)
		owner.leaderFD, err = unix.PidfdOpen(int(sp.syscallThread.thread.tid), 0)
		if err != nil {
			t.Fatalf("open ordinary leader pidfd: %v", err)
		}
		// Run the constructor's initial-worker step without its outer abort
		// defer, so only worker rollback can establish leader retirement.
		if worker, err := sp.runPtraceSyscallRequest(requestInitialThread{}); worker != nil || !errors.Is(err, unix.ENOMEM) {
			t.Fatalf("initial worker after denied private mmap: got (%v, %v), want (nil, %v)", worker, err, unix.ENOMEM)
		}
		checkLeaderReaped(t, owner.leaderFD)
		owner.leaderRetired = true
		owner.checkProcessGroupRetired(t)
	})

	t.Run("WorkerStackRollback", func(t *testing.T) {
		if maxSysmsgThreads < 2 {
			t.Skipf("maxSysmsgThreads is %d, want at least 2", maxSysmsgThreads)
		}
		for _, tc := range []struct {
			name        string
			wantErr     unix.Errno
			start       func(*testing.T, *subprocess) error
			holdContext bool
		}{
			{"PrivateStackAllocation", unix.ENOMEM, func(t *testing.T, sp *subprocess) error {
				limitStubAddressSpace(t, sp, uint64(sysmsg.PerThreadSharedStackSize))
				return sp.createSysmsgThread()
			}, true},
			{"LeaderRearmAfterWorkerSetup", unix.EPERM, func(t *testing.T, sp *subprocess) error {
				denyFallbackResume(t, sp.syscallThread.thread.tid)
				res := runBusyWorkerRequest(sp)
				if res.thread != nil {
					t.Fatal("published a worker after leader rearm was denied")
				}
				return res.err
			}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				runtime.LockOSThread()
				if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
					t.Fatalf("prctl(PR_SET_NO_NEW_PRIVS): %v", err)
				}
				checkBusyWorkerStackRollback(t, tc.start, tc.wantErr, tc.holdContext)
			})
		}
	})

	// Closing the last reference to the listener FD detaches the notifier,
	// so the kernel accepts a listener again and a fresh stub process
	// installs one instead of getting its system calls injected with ptrace.
	var recovered *subprocess
	var recoveryOwner *busyStubOwner
	if ownListener {
		ownListener = false
		if err := unix.Close(int(listener)); err != nil {
			t.Fatalf("close the seccomp listener: %v", err)
		}
		as, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
		if err != nil {
			t.Fatalf("address space after the listener release: NewAddressSpace: %v", err)
		}
		recovered = as.(*subprocess)
		recoveryOwner = ownBusyStub(t, recovered)
		recoveryOwner.observe(t)
		if got := recovered.syscallThread.seccompNotify.Load(); got < 0 {
			t.Fatalf("address space after the listener release: syscallThread.seccompNotify = %d, want >= 0", got)
		}
		if recovered.syscallThread.ptraceRequests {
			t.Fatalf("address space after the listener release: syscallThread.ptraceRequests = true, want false")
		}
		for _, sp := range spaces {
			if tgid := recovered.syscallThread.thread.tgid; tgid == sp.syscallThread.thread.tgid {
				t.Errorf("address space after the listener release reuses the stub process of TGID %d, want a new stub process", tgid)
			}
		}
		checkSeccompNotifyBusyUnmap(t, s, recoveryOwner)
		if err := switchToUserCode(t, s, recoveryOwner); err != nil {
			t.Fatalf("address space after the listener release: guest syscall: %v", err)
		}
	} else {
		t.Log("the filter chain listener is not owned by this process; listener recovery is not verified")
	}
	t.Run("ExitEventIsReaped", func(t *testing.T) {
		sp := spaces[0]
		if _, err := sp.syscall(unix.SYS_EXIT, arch.SyscallArgument{Value: 0}); !errors.Is(err, errDeadSubprocess) {
			t.Fatalf("injected exit: got %v, want %v", err, errDeadSubprocess)
		}
		checkFallbackProcessesExited(t, owners[0].leaderFD, owners[0].workers)
		checkFallbackLeaderReaped(t, owners[0])
	})

	// The seccomp filter is per OS thread, so install it on the same
	// thread that will call Unmap rather than from a subtest goroutine.
	sp := spaces[1]
	denyFallbackResume(t, sp.syscallThread.thread.tid)
	sp.Unmap(seccompNotifyBusyMapAddr, uint64(hostarch.PageSize))
	checkFallbackProcessesExited(t, owners[1].leaderFD, owners[1].workers)
	checkFallbackLeaderReaped(t, owners[1])
	wantOwned := 0
	for _, sp := range spaces {
		if sp.syscallThread.seccompNotify.Load() >= 0 {
			wantOwned++
		}
	}
	if recovered != nil && recovered.syscallThread.seccompNotify.Load() >= 0 {
		wantOwned++
	}
	for _, owner := range owners {
		if owner.retire(t) {
			owner.sp.Release()
			owner.released = true
		}
	}
	if recovered != nil {
		recovered.Release()
		recoveryOwner.released = true
		recoveryOwner.pooled = !recovered.dead.Load()
	}

	seccompNotifyFDs.mu.Lock()
	owned := len(seccompNotifyFDs.owned)
	seccompNotifyFDs.mu.Unlock()
	if owned != wantOwned {
		t.Errorf("seccomp listener FDs with an owner: got %d, want %d", owned, wantOwned)
	}
}

func runBusyWorkerRequest(sp *subprocess) sysmsgStartResult {
	req := requestThread{result: make(chan sysmsgStartResult, 1)}
	sp.aliveMu.Lock()
	defer sp.aliveMu.Unlock()
	sp.handlePtraceSyscallRequest(req)
	return <-req.result
}

func checkBusyWorkerStackRollback(t *testing.T, start func(*testing.T, *subprocess) error, wantErr error, holdContext bool) {
	t.Helper()
	mf, err := createMemoryFile()
	if err != nil {
		t.Fatalf("create memory file: %v", err)
	}
	var owner *busyStubOwner
	t.Cleanup(func() {
		if owner == nil || owner.retired {
			mf.Destroy()
		}
	})
	sp, err := newSubprocess(globalPool.source.createStub, mf, true, true)
	if err != nil {
		t.Fatalf("create fresh fallback address space: %v", err)
	}
	owner = ownBusyStub(t, sp)
	owner.observe(t)
	if !sp.syscallThread.ptraceRequests || sp.memoryFile != mf {
		t.Fatal("stack rollback requires a fresh fallback address space")
	}
	var c *platformContext
	var held []busySentryRegion
	if holdContext {
		c = &platformContext{}
		if err := sp.activateContext(c); err != nil {
			t.Fatalf("activate shared context: %v", err)
		}
		t.Cleanup(c.Release)
		held = []busySentryRegion{
			{sp.syscallThread.sentryAddr, sp.syscallThread.stackRange},
			{sp.contextQueueAddr(), sp.contextQueueRange},
			{sp.threadContextRegion, sp.threadContextRange},
		}
		sp.sysmsgThreadsMu.RLock()
		for _, worker := range sp.sysmsgThreads {
			held = append(held, busySentryRegion{worker.sentryStackAddr, worker.stackRange})
		}
		sp.sysmsgThreadsMu.RUnlock()
	}
	expected := nextBusyWorkerStack(t, sp)
	if err := start(t, sp); !errors.Is(err, wantErr) {
		t.Fatalf("start worker: got %v, want %v", err, wantErr)
	}
	checkFallbackProcessesExited(t, owner.leaderFD, owner.workers)
	checkFallbackLeaderReaped(t, owner)

	sp.sysmsgThreadsMu.RLock()
	published := len(sp.sysmsgThreads)
	sp.sysmsgThreadsMu.RUnlock()
	if published != 1 {
		t.Errorf("published workers after failed growth: got %d, want original worker only", published)
	}
	if !isFreed(mf, expected) {
		t.Errorf("failed worker still owns memory-file range %v", expected)
	}
	checkNoBusyWorkerSentryMapping(t, mf, expected)
	if c == nil {
		return
	}
	if got := c.sharedContext.Load().state(); got != sysmsg.ContextStateUnexpectedDeath {
		t.Errorf("context state after published subprocess died: got %v, want %v", got, sysmsg.ContextStateUnexpectedDeath)
	}
	sp.Release()
	owner.released = true
	checkBusySentryRegions(t, mf, held, true)
	if err := sp.PullFullState(c, arch.New(arch.Host)); err != nil {
		t.Fatalf("read shared context after address-space release: %v", err)
	}
	c.Release()
	checkBusySentryRegions(t, mf, held, false)
}

func nextBusyWorkerStack(t *testing.T, sp *subprocess) memmap.FileRange {
	t.Helper()
	mf := sp.memoryFile
	size := uint64(sysmsg.PerThreadSharedStackSize)
	anchor, err := mf.Allocate(size, pgalloc.AllocOpts{Kind: usage.System, Dir: pgalloc.TopDown})
	if err != nil {
		t.Fatalf("allocate stack boundary: %v", err)
	}
	t.Cleanup(func() { mf.DecRef(anchor) })
	var initial memmap.FileRange
	sp.sysmsgThreadsMu.RLock()
	n := len(sp.sysmsgThreads)
	for _, worker := range sp.sysmsgThreads {
		initial = worker.stackRange
	}
	sp.sysmsgThreadsMu.RUnlock()
	if n != 1 || anchor.Start < size {
		t.Fatalf("cannot bound next stack allocation: workers=%d, anchor=%v", n, anchor)
	}

	// In this fresh file, all existing allocations occupy a contiguous
	// top-down suffix. The held anchor makes the next stack fall below it.
	end := anchor.End
	for _, region := range [...]memmap.FileRange{initial, sp.threadContextRange, sp.contextQueueRange, sp.syscallThread.stackRange} {
		if region.Start != end {
			t.Fatalf("noncontiguous fresh stack fixture: next region %v, want start %#x", region, end)
		}
		end = region.End
	}
	var stat unix.Stat_t
	if err := unix.Fstat(int(mf.FD()), &stat); err != nil {
		t.Fatalf("stat fresh stack fixture: %v", err)
	}
	if end != uint64(stat.Size) {
		t.Fatalf("top of fresh stack fixture: got %#x, want file size %#x", end, stat.Size)
	}
	return memmap.FileRange{Start: anchor.Start - size, End: anchor.Start}
}

type busySentryRegion struct {
	addr uintptr
	fr   memmap.FileRange
}

func busySentryRegions(t *testing.T, mf *pgalloc.MemoryFile) []busySentryRegion {
	t.Helper()
	var stat unix.Stat_t
	if err := unix.Fstat(int(mf.FD()), &stat); err != nil {
		t.Fatalf("stat worker backing: %v", err)
	}
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatalf("read Sentry mappings: %v", err)
	}
	var regions []busySentryRegion
	for line := range strings.SplitSeq(string(maps), "\n") {
		var start, end, offset, inode uint64
		var perms, dev string
		if _, err := fmt.Sscanf(line, "%x-%x %s %x %s %d", &start, &end, &perms, &offset, &dev, &inode); err != nil {
			continue
		}
		length := end - start
		if inode == stat.Ino && strings.Contains(line, "/memfd:systrap-memory") && !(offset == 0 && length == uint64(stat.Size)) {
			regions = append(regions, busySentryRegion{uintptr(start), memmap.FileRange{Start: offset, End: offset + length}})
		}
	}
	return regions
}

func checkNoBusyWorkerSentryMapping(t *testing.T, mf *pgalloc.MemoryFile, fr memmap.FileRange) {
	t.Helper()
	for _, region := range busySentryRegions(t, mf) {
		if region.fr.Start < fr.End && fr.Start < region.fr.End {
			t.Errorf("failed worker left Sentry mapping at %#x for %v", region.addr, fr)
		}
	}
}

func checkBusySentryRegions(t *testing.T, mf *pgalloc.MemoryFile, published []busySentryRegion, retained bool) {
	t.Helper()
	regions := busySentryRegions(t, mf)
	for _, want := range published {
		mapped := false
		for _, region := range regions {
			if !retained {
				wantEnd := want.addr + uintptr(want.fr.End-want.fr.Start)
				regionEnd := region.addr + uintptr(region.fr.End-region.fr.Start)
				if region.addr < wantEnd && want.addr < regionEnd {
					mapped = true
					break
				}
				continue
			}
			if region.addr <= want.addr && region.fr.End >= want.fr.End &&
				region.fr.Start+uint64(want.addr-region.addr) == want.fr.Start {
				mapped = true
				break
			}
		}
		if mapped != retained {
			t.Fatalf("Sentry region at %#x for %v mapped: got %t, want %t", want.addr, want.fr, mapped, retained)
		}
		if held := !isFreed(mf, want.fr); held != retained {
			t.Errorf("backing reference for %v held: got %t, want %t", want.fr, held, retained)
		}
	}
}

func checkFallbackProcessesExited(t *testing.T, leaderFD int, workers []int) {
	t.Helper()
	fds := make([]unix.PollFd, 1, len(workers)+1)
	fds[0] = unix.PollFd{Fd: int32(leaderFD), Events: unix.POLLIN}
	for _, fd := range workers {
		fds = append(fds, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
	}
	var timeout unix.Timespec
	var err error
	for {
		_, err = unix.Ppoll(fds, &timeout, nil)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		t.Fatalf("poll test pidfds: %v", err)
	}
	for _, fd := range fds {
		if fd.Revents&(unix.POLLIN|unix.POLLHUP) == 0 {
			t.Errorf("stub process with pidfd %d can still use the VM: poll events %#x", fd.Fd, fd.Revents)
		}
	}
	for _, fd := range workers {
		if err := waitBusyStubPidfd(fd, unix.WALL|unix.WEXITED|unix.WNOHANG|unix.WNOWAIT); err != unix.ECHILD {
			t.Errorf("waitid on sysmsg worker pidfd %d: got %v, want ECHILD", fd, err)
		}
	}
}

func checkFallbackLeaderReaped(t *testing.T, o *busyStubOwner) {
	t.Helper()
	checkLeaderReaped(t, o.leaderFD)
	if !o.sp.dead.Load() {
		t.Fatal("address space remains alive after losing its syscall leader")
	}
}

func checkLeaderReaped(t *testing.T, fd int) {
	t.Helper()
	if err := waitBusyStubPidfd(fd, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT); err != unix.ECHILD {
		t.Fatalf("waitid on syscall leader pidfd %d: got %v, want ECHILD", fd, err)
	}
}

// denyFallbackResume lets ptrace detach complete but rejects its following
// SIGCONT. Other operations, including SIGKILL and waits, still reach Linux.
func denyFallbackResume(t *testing.T, tid int32) {
	t.Helper()
	if err := installFallbackResumeDenial(tid); err != nil {
		t.Fatalf("install syscall leader SIGCONT filter: %v", err)
	}
}

func installFallbackResumeDenial(tid int32) error {
	var sd linux.SeccompData
	args := uint32(unsafe.Offsetof(sd.Args))
	prog := [...]linux.BPFInstruction{
		{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: uint32(unsafe.Offsetof(sd.Nr))},
		{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: unix.SYS_TGKILL, JumpIfFalse: 7},
		{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: args},
		{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: uint32(tid), JumpIfFalse: 5},
		{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: args + 8},
		{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: uint32(tid), JumpIfFalse: 3},
		{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: args + 16},
		{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: uint32(unix.SIGCONT), JumpIfFalse: 1},
		{OpCode: bpf.Ret | bpf.K, K: uint32(linux.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)},
		{OpCode: bpf.Ret | bpf.K, K: uint32(linux.SECCOMP_RET_ALLOW)},
	}
	return applyBusyFaultFilter(prog[:])
}

func denyFallbackCloneContinue(t *testing.T, tid int32) {
	t.Helper()
	var sd linux.SeccompData
	args := uint32(unsafe.Offsetof(sd.Args))
	prog := [...]linux.BPFInstruction{
		{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: uint32(unsafe.Offsetof(sd.Nr))},
		{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: unix.SYS_PTRACE, JumpIfFalse: 5},
		{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: args},
		{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: unix.PTRACE_CONT, JumpIfFalse: 3},
		{OpCode: bpf.Ld | bpf.Abs | bpf.W, K: args + 8},
		{OpCode: bpf.Jmp | bpf.Jeq | bpf.K, K: uint32(tid), JumpIfFalse: 1},
		{OpCode: bpf.Ret | bpf.K, K: uint32(linux.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)},
		{OpCode: bpf.Ret | bpf.K, K: uint32(linux.SECCOMP_RET_ALLOW)},
	}
	installBusyFaultFilter(t, "sysmsg clone PTRACE_CONT", prog[:])
}

func installBusyFaultFilter(t *testing.T, operation string, prog []linux.BPFInstruction) {
	t.Helper()
	if err := applyBusyFaultFilter(prog); err != nil {
		t.Fatalf("install %s filter: %v", operation, err)
	}
}

func applyBusyFaultFilter(prog []linux.BPFInstruction) error {
	fprog := linux.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if _, _, errno := unix.Syscall(seccomp.SYS_SECCOMP, uintptr(linux.SECCOMP_SET_MODE_FILTER), 0, uintptr(unsafe.Pointer(&fprog))); errno != 0 {
		return errno
	}
	return nil
}
