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

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	sys "syscall"

	"github.com/google/subcommands"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/flag"
)

// ptraceProbe exercises PTRACE_MODE_ATTACH and PTRACE_MODE_READ operations
// against a target PID or a freshly spawned child PID namespace init process.
type ptraceProbe struct {
	pid           int
	expectAttach  string
	childPIDNS    bool
	pause         bool
	holdMemReady  string
	holdMemResult string
	cloneMode     string
	cloneReady    string
	cloneGo       string
	cloneDone     string
}

// Name implements subcommands.Command.Name.
func (*ptraceProbe) Name() string {
	return "ptrace-probe"
}

// Synopsis implements subcommands.Command.Synopsis.
func (*ptraceProbe) Synopsis() string {
	return "probes ptrace attach, /proc/<pid>/{mem,fd,exe,cwd,root}, process_vm_*, pidfd_getfd, and /proc/<pid>/maps."
}

// Usage implements subcommands.Command.Usage.
func (*ptraceProbe) Usage() string {
	return "ptrace-probe [--pid=<pid>] [--expect-attach=allow|deny] [--child-pidns] [--pause] [--hold-mem-ready=<path> --hold-mem-result=<path>] [--clone-mode=vfork|files|fs --clone-ready=<path> --clone-go=<fifo> --clone-done=<path>]"
}

// SetFlags implements subcommands.Command.SetFlags.
func (p *ptraceProbe) SetFlags(f *flag.FlagSet) {
	f.IntVar(&p.pid, "pid", 1, "target PID to probe")
	f.StringVar(&p.expectAttach, "expect-attach", "deny", "expected attach result: allow or deny")
	f.BoolVar(&p.childPIDNS, "child-pidns", false, "spawn a child PID namespace init and probe it instead of --pid")
	f.BoolVar(&p.pause, "pause", false, "block indefinitely instead of probing")
	f.StringVar(&p.holdMemReady, "hold-mem-ready", "", "attach to --pid and hold /proc/<pid>/mem open across SIGUSR1, signaling readiness at this path")
	f.StringVar(&p.holdMemResult, "hold-mem-result", "", "path to write post-SIGUSR1 pre-opened /proc/<pid>/mem and detach check result")
	f.StringVar(&p.cloneMode, "clone-mode", "", "spawn a child sharing resources with this process: vfork (CLONE_VM|CLONE_VFORK), files (CLONE_FILES), or fs (CLONE_FS)")
	f.StringVar(&p.cloneReady, "clone-ready", "", "path where the cloned child writes its 4-byte little-endian PID once ready")
	f.StringVar(&p.cloneGo, "clone-go", "", "FIFO path that triggers the cloned child to exec (vfork) or unshare (files/fs)")
	f.StringVar(&p.cloneDone, "clone-done", "", "path written once the cloned child has completed exec or unshare")
}

// Execute implements subcommands.Command.Execute.
func (p *ptraceProbe) Execute(_ context.Context, _ *flag.FlagSet, _ ...any) subcommands.ExitStatus {
	if p.pause {
		select {}
	}
	if p.cloneMode != "" {
		if p.cloneReady == "" || p.cloneGo == "" || p.cloneDone == "" {
			fmt.Fprintf(os.Stderr, "--clone-ready, --clone-go, and --clone-done must be set with --clone-mode\n")
			return subcommands.ExitUsageError
		}
		if err := runCloneHelper(p.cloneMode, p.cloneReady, p.cloneGo, p.cloneDone); err != nil {
			fmt.Fprintf(os.Stderr, "clone-helper(%s): %v\n", p.cloneMode, err)
			return subcommands.ExitFailure
		}
		return subcommands.ExitSuccess
	}
	if p.holdMemReady != "" || p.holdMemResult != "" {
		if p.holdMemReady == "" || p.holdMemResult == "" {
			fmt.Fprintf(os.Stderr, "both --hold-mem-ready and --hold-mem-result must be set\n")
			return subcommands.ExitUsageError
		}
		if err := holdMemAndAttachAcrossSignal(p.pid, p.holdMemReady, p.holdMemResult); err != nil {
			fmt.Fprintf(os.Stderr, "hold-mem-and-attach: %v\n", err)
			return subcommands.ExitFailure
		}
		return subcommands.ExitSuccess
	}
	wantDeny := p.expectAttach == "deny"
	if !wantDeny && p.expectAttach != "allow" {
		fmt.Fprintf(os.Stderr, "invalid --expect-attach=%q (want allow or deny)\n", p.expectAttach)
		return subcommands.ExitUsageError
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	targetPID := p.pid
	if p.childPIDNS {
		devNull, err := os.Open(os.DevNull)
		if err != nil {
			fmt.Fprintf(os.Stderr, "opening %s: %v\n", os.DevNull, err)
			return subcommands.ExitFailure
		}
		defer devNull.Close()
		cmd := exec.Command("/bin/sleep", "1000")
		cmd.Stdin = devNull
		cmd.SysProcAttr = &sys.SysProcAttr{
			Cloneflags: unix.CLONE_NEWPID,
		}
		if err := cmd.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "starting child pidns init: %v\n", err)
			return subcommands.ExitFailure
		}
		defer func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}()
		targetPID = cmd.Process.Pid
	}

	if err := checkPtraceAttach(targetPID, wantDeny); err != nil {
		fmt.Fprintf(os.Stderr, "ptrace attach: %v\n", err)
		return subcommands.ExitFailure
	}
	if err := checkPtraceSeize(targetPID, wantDeny); err != nil {
		fmt.Fprintf(os.Stderr, "ptrace seize: %v\n", err)
		return subcommands.ExitFailure
	}
	if err := checkProcMem(targetPID, wantDeny); err != nil {
		fmt.Fprintf(os.Stderr, "/proc/pid/mem: %v\n", err)
		return subcommands.ExitFailure
	}
	if err := checkProcessVM(targetPID, wantDeny); err != nil {
		fmt.Fprintf(os.Stderr, "process_vm: %v\n", err)
		return subcommands.ExitFailure
	}
	if err := checkPidfdGetfd(targetPID, wantDeny); err != nil {
		fmt.Fprintf(os.Stderr, "pidfd_getfd: %v\n", err)
		return subcommands.ExitFailure
	}
	if err := checkProcFD(targetPID, wantDeny); err != nil {
		fmt.Fprintf(os.Stderr, "/proc/pid/fd: %v\n", err)
		return subcommands.ExitFailure
	}
	for _, name := range []string{"exe", "cwd", "root"} {
		if err := checkProcLink(targetPID, name, wantDeny); err != nil {
			fmt.Fprintf(os.Stderr, "/proc/pid/%s: %v\n", name, err)
			return subcommands.ExitFailure
		}
	}
	if _, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", targetPID)); err != nil {
		fmt.Fprintf(os.Stderr, "/proc/%d/maps unexpectedly failed: %v\n", targetPID, err)
		return subcommands.ExitFailure
	}
	return subcommands.ExitSuccess
}

func waitForStop(pid int, wantSig unix.Signal) error {
	for {
		var ws unix.WaitStatus
		_, err := unix.Wait4(pid, &ws, 0, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if !ws.Stopped() {
			return fmt.Errorf("expected stopped status, got %#x", uint32(ws))
		}
		if wantSig != 0 && ws.StopSignal() != wantSig {
			if err := unix.PtraceCont(pid, int(ws.StopSignal())); err != nil {
				return fmt.Errorf("forwarding non-%v stop signal %v: %w", wantSig, ws.StopSignal(), err)
			}
			continue
		}
		return nil
	}
}

func checkPtraceAttach(pid int, wantDeny bool) error {
	err := unix.PtraceAttach(pid)
	if wantDeny {
		if !errors.Is(err, unix.EPERM) {
			if err == nil {
				_ = waitForStop(pid, unix.SIGSTOP)
				_ = unix.PtraceDetach(pid)
			}
			return fmt.Errorf("got %v, want EPERM", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("got %v, want nil", err)
	}
	waitErr := waitForStop(pid, unix.SIGSTOP)
	detachErr := unix.PtraceDetach(pid)
	if waitErr != nil {
		return fmt.Errorf("wait4 after attach: %w", waitErr)
	}
	if detachErr != nil {
		return fmt.Errorf("detach after attach: %w", detachErr)
	}
	return nil
}

func checkPtraceSeize(pid int, wantDeny bool) error {
	err := unix.PtraceSeize(pid)
	if wantDeny {
		if !errors.Is(err, unix.EPERM) {
			if err == nil {
				_ = unix.PtraceInterrupt(pid)
				_ = waitForStop(pid, 0)
				_ = unix.PtraceDetach(pid)
			}
			return fmt.Errorf("got %v, want EPERM", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("got %v, want nil", err)
	}
	intErr := unix.PtraceInterrupt(pid)
	var waitErr error
	if intErr == nil {
		waitErr = waitForStop(pid, 0)
	}
	detachErr := unix.PtraceDetach(pid)
	if intErr != nil {
		return fmt.Errorf("interrupt after seize: %w", intErr)
	}
	if waitErr != nil {
		return fmt.Errorf("wait4 after seize: %w", waitErr)
	}
	if detachErr != nil {
		return fmt.Errorf("detach after seize: %w", detachErr)
	}
	return nil
}

func checkProcMem(pid int, wantDeny bool) error {
	fd, err := unix.Open(fmt.Sprintf("/proc/%d/mem", pid), unix.O_RDONLY, 0)
	if err == nil {
		_ = unix.Close(fd)
	}
	if wantDeny {
		if !errors.Is(err, unix.EACCES) {
			return fmt.Errorf("got %v, want EACCES", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("got %v, want nil", err)
	}
	return nil
}

func checkProcessVM(pid int, wantDeny bool) error {
	var buf [1]byte
	localIov := []unix.Iovec{{Base: &buf[0], Len: 1}}
	// Address 0 is unmapped on every platform, so an allowed call reaches
	// memory copying and returns EFAULT while a denied call returns EPERM.
	remoteIov := []unix.RemoteIovec{{Base: 0, Len: 1}}

	_, readErr := unix.ProcessVMReadv(pid, localIov, remoteIov, 0)
	_, writeErr := unix.ProcessVMWritev(pid, localIov, remoteIov, 0)
	if wantDeny {
		if !errors.Is(readErr, unix.EPERM) {
			return fmt.Errorf("process_vm_readv got %v, want EPERM", readErr)
		}
		if !errors.Is(writeErr, unix.EPERM) {
			return fmt.Errorf("process_vm_writev got %v, want EPERM", writeErr)
		}
		return nil
	}
	if !errors.Is(readErr, unix.EFAULT) {
		return fmt.Errorf("process_vm_readv got %v, want EFAULT", readErr)
	}
	if !errors.Is(writeErr, unix.EFAULT) {
		return fmt.Errorf("process_vm_writev got %v, want EFAULT", writeErr)
	}
	return nil
}

func checkPidfdGetfd(pid int, wantDeny bool) error {
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fmt.Errorf("pidfd_open(%d): %w", pid, err)
	}
	defer unix.Close(pidfd)

	fd, err := unix.PidfdGetfd(pidfd, 0, 0)
	if err == nil {
		_ = unix.Close(fd)
	}
	if wantDeny {
		if !errors.Is(err, unix.EPERM) {
			return fmt.Errorf("got %v, want EPERM", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("got %v, want nil", err)
	}
	return nil
}

func checkProcFD(pid int, wantDeny bool) error {
	path := fmt.Sprintf("/proc/%d/fd/0", pid)
	if _, err := os.Readlink(path); err != nil {
		return fmt.Errorf("readlink %s: %w", path, err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY, 0)
	if err == nil {
		_ = unix.Close(fd)
	}
	if wantDeny {
		if !errors.Is(err, unix.EACCES) {
			return fmt.Errorf("open %s got %v, want EACCES", path, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("open %s got %v, want nil", path, err)
	}
	return nil
}

func checkProcLink(pid int, name string, wantDeny bool) error {
	path := fmt.Sprintf("/proc/%d/%s", pid, name)
	_, readlinkErr := os.Readlink(path)
	fd, openErr := unix.Open(path, unix.O_RDONLY, 0)
	if openErr == nil {
		_ = unix.Close(fd)
	}
	if wantDeny {
		if !errors.Is(readlinkErr, unix.EACCES) {
			return fmt.Errorf("readlink %s got %v, want EACCES", path, readlinkErr)
		}
		if !errors.Is(openErr, unix.EACCES) {
			return fmt.Errorf("open %s got %v, want EACCES", path, openErr)
		}
		return nil
	}
	if readlinkErr != nil {
		return fmt.Errorf("readlink %s got %v, want nil", path, readlinkErr)
	}
	if openErr != nil {
		return fmt.Errorf("open %s got %v, want nil", path, openErr)
	}
	return nil
}

func firstReadableMappingAddr(pid int) (int64, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || !strings.HasPrefix(fields[1], "r") {
			continue
		}
		startHex, _, ok := strings.Cut(fields[0], "-")
		if !ok {
			continue
		}
		addr, err := strconv.ParseUint(startHex, 16, 64)
		if err != nil {
			return 0, err
		}
		return int64(addr), nil
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("no readable mapping found in /proc/%d/maps", pid)
}

func writeFileAtomic(path, content string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// holdMemAndAttachAcrossSignal opens /proc/<pid>/mem, verifies Pread works,
// attaches via PTRACE_ATTACH, writes readyPath, waits for SIGUSR1 (delivered
// after checkpoint/restore switches the policy to deny-attach), and verifies
// that pre-opened /proc/<pid>/mem Pread/Pwrite fail with EACCES and the tracer
// has been detached (ESRCH).
func holdMemAndAttachAcrossSignal(pid int, readyPath, resultPath string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, unix.SIGUSR1)
	defer signal.Stop(sigCh)

	addr, err := firstReadableMappingAddr(pid)
	if err != nil {
		return fmt.Errorf("finding readable mapping: %w", err)
	}
	memFD, err := unix.Open(fmt.Sprintf("/proc/%d/mem", pid), unix.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("opening /proc/%d/mem: %w", pid, err)
	}
	defer unix.Close(memFD)

	var buf [1]byte
	if n, err := unix.Pread(memFD, buf[:], addr); err != nil || n != 1 {
		return fmt.Errorf("pre-restore pread(/proc/%d/mem, %#x) = (%d, %v), want (1, nil)", pid, addr, n, err)
	}
	if err := unix.PtraceAttach(pid); err != nil {
		return fmt.Errorf("pre-restore PtraceAttach(%d): %w", pid, err)
	}
	if err := waitForStop(pid, unix.SIGSTOP); err != nil {
		_ = unix.PtraceDetach(pid)
		return fmt.Errorf("pre-restore waitForStop(%d): %w", pid, err)
	}
	if err := writeFileAtomic(readyPath, "ready"); err != nil {
		_ = unix.PtraceDetach(pid)
		return fmt.Errorf("writing %s: %w", readyPath, err)
	}

	<-sigCh

	var errs []string
	if _, err := unix.Pread(memFD, buf[:], addr); !errors.Is(err, unix.EACCES) {
		errs = append(errs, fmt.Sprintf("post-restore pread got %v, want EACCES", err))
	}
	if _, err := unix.Pwrite(memFD, buf[:], addr); !errors.Is(err, unix.EACCES) {
		errs = append(errs, fmt.Sprintf("post-restore pwrite got %v, want EACCES", err))
	}
	var peek [8]byte
	if _, err := unix.PtracePeekData(pid, uintptr(addr), peek[:]); !errors.Is(err, unix.ESRCH) {
		errs = append(errs, fmt.Sprintf("post-restore PtracePeekData got %v, want ESRCH", err))
	}
	if len(errs) > 0 {
		msg := strings.Join(errs, "; ")
		_ = writeFileAtomic(resultPath, msg)
		return errors.New(msg)
	}
	return writeFileAtomic(resultPath, "ok")
}
