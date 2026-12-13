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
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"testing"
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
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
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
	// The second owner is a syscall thread that `destroy` can clean up.
	fr, err := s.memoryFile.Allocate(uint64(syscallThreadMessageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		t.Fatalf("cannot allocate a syscall message: %v", err)
	}
	second := syscallThread{
		subproc:       &subprocess{memoryFile: s.memoryFile},
		thread:        &thread{},
		stackRange:    fr,
		seccompNotify: atomicbitops.FromInt32(-1),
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
	second.seccompNotify.Store(fd)
	dead.release()
	if _, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != nil {
		t.Errorf("FD %d after a second release of the first owner: got error %v, want nil", dup, err)
	}
	if fd, err := ownSeccompNotifyFD(uintptr(dup)); err == nil {
		t.Errorf("ownSeccompNotifyFD(%d) = %d after a second release of the first owner, want error", dup, fd)
	}

	// `destroy` closes the listener of the syscall thread.
	second.destroy()
	if _, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != unix.EBADF {
		t.Errorf("FD %d after destroy of the second owner: got error %v, want %v", dup, err, unix.EBADF)
	}
}

const seccompNotifyBusyChildEnv = "SYSTRAP_SECCOMP_NOTIFY_BUSY_CHILD"

// mapAddr is the guest address where the tests map one page. It lies below the
// stub region, which sits at the top of the address space.
const mapAddr = hostarch.Addr(1 << 28)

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

// mapAndUnmapPage maps a page of the platform memory file into the stub address
// space and unmaps it. Both calls go through the syscall thread.
func mapAndUnmapPage(s *Systrap, as platform.AddressSpace) error {
	fr, err := s.memoryFile.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		return fmt.Errorf("allocate: %w", err)
	}
	defer s.memoryFile.DecRef(fr)
	if err := as.MapFile(mapAddr, s.memoryFile, fr, hostarch.ReadWrite, false); err != nil {
		return fmt.Errorf("MapFile: %w", err)
	}
	as.Unmap(mapAddr, uint64(hostarch.PageSize))
	return nil
}

// switchToUserCode maps testutil.UserCode into the stub address space and
// switches into it once. The guest executes getpid and traps into the Sentry.
func switchToUserCode(s *Systrap, as platform.AddressSpace) error {
	fr, err := s.memoryFile.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		return fmt.Errorf("allocate user code: %w", err)
	}
	bs, err := s.memoryFile.MapInternal(fr, hostarch.Write)
	if err != nil {
		return fmt.Errorf("map user code: %w", err)
	}
	if _, err := safemem.CopySeq(bs, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(testutil.UserCode))); err != nil {
		return fmt.Errorf("write user code: %w", err)
	}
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

// TestSeccompNotifyEBUSYFallsBackToFutexLoop runs
// TestSeccompNotifyEBUSYChild in a separate process, because seccomp filters
// can't be removed from a process once installed.
func TestSeccompNotifyEBUSYFallsBackToFutexLoop(t *testing.T) {
	if os.Getenv(seccompNotifyBusyChildEnv) != "" {
		t.Skip("running inside the seccomp-notify busy child process")
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestSeccompNotifyEBUSYChild$", "-test.v")
	cmd.Env = append(os.Environ(), seccompNotifyBusyChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if bytes.Contains(out, []byte("--- SKIP: TestSeccompNotifyEBUSYChild")) {
		t.Skipf("child skipped:\n%s", out)
	}
	if err != nil {
		t.Fatalf("seccomp-notify busy child failed: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("--- PASS: TestSeccompNotifyEBUSYChild")) {
		t.Fatalf("seccomp-notify busy child did not complete:\n%s", out)
	}
}

// TestSeccompNotifyEBUSYChild verifies that systrap falls back to the futex
// loop of the stub threads when the filter chain of the host process already
// has a seccomp listener, so that the kernel refuses the listener of a stub
// thread with EBUSY. It also verifies that a stub process created after the
// last listener FD of the chain closes installs a seccomp-notify listener
// again.
func TestSeccompNotifyEBUSYChild(t *testing.T) {
	if os.Getenv(seccompNotifyBusyChildEnv) == "" {
		t.Skip("runs only as a child of TestSeccompNotifyEBUSYFallsBackToFutexLoop")
	}
	// A seccomp filter belongs to the thread that installs it, and the stub
	// processes are created on the thread of this goroutine.
	runtime.LockOSThread()

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatalf("prctl(PR_SET_NO_NEW_PRIVS): %v", err)
	}
	listener, errno := installAllowAllListener()
	ownListener := errno == 0
	switch errno {
	case 0:
		// The kernel allows one listener per filter chain, so the chain now
		// refuses a second listener.
		if _, secondErrno := installAllowAllListener(); secondErrno != unix.EBUSY {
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

	var spaces [2]*subprocess
	for i := range spaces {
		as, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
		if err != nil {
			t.Fatalf("address space %d: NewAddressSpace: %v", i, err)
		}
		sp := as.(*subprocess)
		spaces[i] = sp
		if got := sp.syscallThread.seccompNotify.Load(); got != -1 {
			t.Fatalf("address space %d: syscallThread.seccompNotify = %d, want -1", i, got)
		}
		if err := mapAndUnmapPage(s, as); err != nil {
			t.Fatalf("address space %d: map and unmap a page: %v", i, err)
		}
		if err := switchToUserCode(s, as); err != nil {
			t.Fatalf("address space %d: guest syscall: %v", i, err)
		}
	}
	if !seccompNotifyBusyLogged.Load() {
		t.Fatal("seccompNotifyBusyLogged = false, want true: no stub thread hit EBUSY")
	}
	if tgid := spaces[0].syscallThread.thread.tgid; tgid == spaces[1].syscallThread.thread.tgid {
		t.Errorf("both address spaces use the stub process of TGID %d, want a new stub process per address space", tgid)
	}

	// Closing the last reference to the listener FD detaches the notifier,
	// so the kernel accepts a listener again and a fresh stub process
	// installs one instead of falling back to the futex loop.
	var recovered *subprocess
	if ownListener {
		if err := unix.Close(int(listener)); err != nil {
			t.Fatalf("close the seccomp listener: %v", err)
		}
		as, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
		if err != nil {
			t.Fatalf("address space after the listener release: NewAddressSpace: %v", err)
		}
		recovered = as.(*subprocess)
		if got := recovered.syscallThread.seccompNotify.Load(); got < 0 {
			t.Fatalf("address space after the listener release: syscallThread.seccompNotify = %d, want >= 0", got)
		}
		for _, sp := range spaces {
			if tgid := recovered.syscallThread.thread.tgid; tgid == sp.syscallThread.thread.tgid {
				t.Errorf("address space after the listener release reuses the stub process of TGID %d, want a new stub process", tgid)
			}
		}
		if err := mapAndUnmapPage(s, as); err != nil {
			t.Fatalf("address space after the listener release: map and unmap a page: %v", err)
		}
		if err := switchToUserCode(s, as); err != nil {
			t.Fatalf("address space after the listener release: guest syscall: %v", err)
		}
	} else {
		t.Log("the filter chain listener is not owned by this process; listener recovery is not verified")
	}
	wantOwned := 0
	for _, sp := range spaces {
		if sp.syscallThread.seccompNotify.Load() >= 0 {
			wantOwned++
		}
	}
	if recovered != nil && recovered.syscallThread.seccompNotify.Load() >= 0 {
		wantOwned++
	}
	for _, sp := range spaces {
		sp.Release()
	}
	if recovered != nil {
		recovered.Release()
	}

	seccompNotifyFDs.mu.Lock()
	owned := len(seccompNotifyFDs.owned)
	seccompNotifyFDs.mu.Unlock()
	if owned != wantOwned {
		t.Errorf("seccomp listener FDs with an owner: got %d, want %d", owned, wantOwned)
	}
}
