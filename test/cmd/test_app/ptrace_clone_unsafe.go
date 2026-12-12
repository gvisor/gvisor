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
	"errors"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"unsafe"

	"golang.org/x/sys/unix"
)

// cloneHelperArgs holds the parameters passed to the raw clone(2) child in
// ptrace_clone_{amd64,arm64}.s. Offsets are fixed across 64-bit architectures.
type cloneHelperArgs struct {
	readyFD      int64   // offset 0
	goFD         int64   // offset 8
	doneFD       int64   // offset 16
	exitFD       int64   // offset 24
	unshareFlags uint64  // offset 32; 0 means execve(execPath, execArgv, execEnvp)
	execPath     uintptr // offset 40
	execArgv     uintptr // offset 48
	execEnvp     uintptr // offset 56
	scratch      [8]byte // offset 64
}

func cloneHelper(flags, stack, args uintptr) int64

// runCloneHelper spawns a child process sharing this process's MemoryManager
// (vfork), FDTable (files), or FSContext (fs). The child runs purely in
// assembly without touching the Go runtime, writes its 4-byte little-endian PID
// to readyPath, waits for a byte on the goPath FIFO, then either execves
// /bin/sleep (vfork) or calls unshare(2) (files/fs) and writes to donePath.
func runCloneHelper(mode, readyPath, goPath, donePath string) error {
	var cloneFlags uintptr
	var unshareFlags uint64
	switch mode {
	case "vfork":
		cloneFlags = unix.CLONE_VM | unix.CLONE_VFORK | uintptr(unix.SIGCHLD)
	case "files":
		cloneFlags = unix.CLONE_FILES | uintptr(unix.SIGCHLD)
		unshareFlags = unix.CLONE_FILES
	case "fs":
		cloneFlags = unix.CLONE_FS | uintptr(unix.SIGCHLD)
		unshareFlags = unix.CLONE_FS
	default:
		return fmt.Errorf("unknown --clone-mode=%q (want vfork, files, or fs)", mode)
	}

	devNull, err := unix.Open(os.DevNull, unix.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	if devNull != 0 {
		if err := unix.Dup3(devNull, 0, 0); err != nil {
			_ = unix.Close(devNull)
			return fmt.Errorf("dup3 %s to fd 0: %w", os.DevNull, err)
		}
		_ = unix.Close(devNull)
	}

	_ = os.Remove(goPath)
	if err := unix.Mkfifo(goPath, 0600); err != nil {
		return fmt.Errorf("mkfifo %s: %w", goPath, err)
	}
	goFD, err := unix.Open(goPath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", goPath, err)
	}
	defer unix.Close(goFD)

	readyFD, err := unix.Open(readyPath, unix.O_CREAT|unix.O_WRONLY|unix.O_TRUNC|unix.O_CLOEXEC, 0644)
	if err != nil {
		return fmt.Errorf("open %s: %w", readyPath, err)
	}
	defer unix.Close(readyFD)

	doneFD, err := unix.Open(donePath, unix.O_CREAT|unix.O_WRONLY|unix.O_TRUNC|unix.O_CLOEXEC, 0644)
	if err != nil {
		return fmt.Errorf("open %s: %w", donePath, err)
	}
	defer unix.Close(doneFD)

	var exitPipe [2]int
	if err := unix.Pipe2(exitPipe[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	defer unix.Close(exitPipe[0])
	defer unix.Close(exitPipe[1])

	const memSize = 64 * 1024
	mem, err := unix.Mmap(-1, 0, memSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return fmt.Errorf("mmap: %w", err)
	}
	defer unix.Munmap(mem)

	copy(mem[128:], "/bin/sleep\x00")
	copy(mem[160:], "1000\x00")
	argv := (*[3]uintptr)(unsafe.Pointer(&mem[192]))
	argv[0] = uintptr(unsafe.Pointer(&mem[128]))
	argv[1] = uintptr(unsafe.Pointer(&mem[160]))
	argv[2] = 0
	envp := (*[1]uintptr)(unsafe.Pointer(&mem[224]))
	envp[0] = 0

	args := (*cloneHelperArgs)(unsafe.Pointer(&mem[0]))
	*args = cloneHelperArgs{
		readyFD:      int64(readyFD),
		goFD:         int64(goFD),
		doneFD:       int64(doneFD),
		exitFD:       int64(exitPipe[0]),
		unshareFlags: unshareFlags,
		execPath:     argv[0],
		execArgv:     uintptr(unsafe.Pointer(&mem[192])),
		execEnvp:     uintptr(unsafe.Pointer(&mem[224])),
	}
	stack := (uintptr(unsafe.Pointer(&mem[0])) + uintptr(len(mem))) &^ 15

	// Disable GC while the raw clone syscall runs (CLONE_VFORK pauses this
	// thread inside the syscall until the child execves).
	debug.SetGCPercent(-1)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	ret := cloneHelper(cloneFlags, stack, uintptr(unsafe.Pointer(args)))
	runtime.KeepAlive(mem)
	if ret < 0 {
		return fmt.Errorf("clone: %w", unix.Errno(-ret))
	}
	childPID := int(ret)

	if mode == "vfork" {
		var ws unix.WaitStatus
		if wpid, err := unix.Wait4(childPID, &ws, unix.WNOHANG, nil); err == nil && wpid == childPID {
			return fmt.Errorf("vfork child exited before exec: status=%#x", uint32(ws))
		}
		if _, err := unix.Write(doneFD, []byte("1")); err != nil {
			return fmt.Errorf("write %s: %w", donePath, err)
		}
	}

	for {
		var ws unix.WaitStatus
		_, err := unix.Wait4(childPID, &ws, 0, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err
	}
}
