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
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostsyscall"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

// idleStubLimit returns the maximum number of idle stubs that globalPool
// keeps. The value is a constant of the build (see defaultIdleStubLimit). A
// test replaces the function to force another bound, and restores it before
// it ends.
var idleStubLimit = defaultIdleStubLimit

// requestStop asks the request loop of a stub to return. The loop closes done
// just before it returns.
type requestStop struct {
	done chan struct{}
}

// failedSysmsgThread is a sysmsg thread that createSysmsgThreadLocked failed
// to start after mapping its stack. The stub may still map the stack, so the
// range stays allocated and the stack ID stays out of use until destroyIdle
// confirms the thread exited and releases the range.
type failedSysmsgThread struct {
	// thread is the orphan worker. It was detached and killed when the
	// creation failed, so destroyIdle can confirm its exit.
	thread *thread
	// stackRange is the sysmsg stack that the stub may still map.
	stackRange memmap.FileRange
}

// detachAndKillOrphan detaches the orphan sysmsg worker p from this OS thread
// and kills it, so that it exits instead of staying stopped as a tracee. The
// caller must run on the OS thread that traces p. Failures are reported and
// ignored: destroyIdle confirms the exit before it releases memory, and keeps
// the memory when the exit cannot be confirmed.
func detachAndKillOrphan(p *thread) {
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, unix.PTRACE_DETACH, uintptr(p.tid), 0, uintptr(unix.SIGSTOP), 0, 0); errno != 0 {
		p.Warningf("cannot detach orphan sysmsg worker: %v", errno)
	}
	p.kill()
}

// stubProcess is a host process of a stub that destroyIdle waits for before it
// releases the memory the process may still map.
type stubProcess struct {
	// pid is the process ID. Sysmsg workers are single-threaded processes,
	// so the thread ID is the process ID.
	pid int
	// startTime is the process start time read from /proc/pid/stat. It tells
	// a reused PID apart from the process destroyIdle waits for.
	startTime uint64
	// haveStartTime is false when the start time could not be read. The PID
	// reuse check below is skipped then: only a zombie or a gone process
	// counts as exited.
	haveStartTime bool
	// gone is set when the process had already exited before the snapshot.
	gone bool
}

// stubProcessExit reports whether destroyIdle confirmed the exit of a stub
// process.
type stubProcessExit struct {
	// exited is set when the process exited: it is a zombie or it is gone. A
	// zombie holds no mappings, so its memory may be released. It is also set
	// when the PID was reused, which proves the process exited and was reaped.
	exited bool
	// reused is set when the PID now belongs to another process.
	reused bool
}

// processExitPollInterval is the delay between exit checks of one stub process.
const processExitPollInterval = time.Millisecond

// maxProcessExitPolls bounds how long destroyIdle waits for one stub process:
// processExitPollInterval * maxProcessExitPolls. A SIGKILLed process exits
// promptly; when it does not, destroyIdle keeps its memory allocated and
// reports it, instead of releasing memory that a live process may still map.
const maxProcessExitPolls = 10000

// destroyIdle ends a live stub that globalPool refused to keep. It frees every
// host resource of the stub, so that nothing of the stub outlives the call.
//
// destroyIdle kills the stub and waits until the stub leader and every sysmsg
// worker exited before it releases the memory they may still map. A range
// whose process did not exit in time stays allocated and is reported.
//
// Preconditions:
//   - The reference count of s is zero, so no shared context uses s.
//   - s is not in globalPool.available.
//   - s is not the source stub of globalPool.
//   - The caller holds no lock of s and no lock of globalPool.
//
// Lock order: destroyIdle never holds two locks at the same time. It takes
// s.aliveMu inside killIdle, s.sysmsgThreadsMu and s.failedStacksMu inside
// snapshotStubProcesses and the free functions, and the lock of memoryFile
// inside DecRef. createSysmsgThreadLocked takes s.aliveMu before
// s.sysmsgThreadsMu and s.failedStacksMu, so no cycle exists.
func (s *subprocess) destroyIdle() {
	if s == globalPool.source {
		panic("systrap: destroyIdle called on the source stub")
	}
	s.killIdle()
	s.stopRequestLoop()
	// Snapshot the stub processes after killIdle: no sysmsg thread creation
	// is in flight or can start now, so every process that may still map the
	// stub is tracked.
	procs := s.snapshotStubProcesses()
	leaderExited := s.reapStub()
	exits := waitForStubProcessesExit(procs)
	// The context queue, the thread context region, and the syscall message
	// are shared by the whole stub, so their ranges are released only when
	// every process exited. Stacks are released per worker below.
	allExited := leaderExited
	for _, p := range procs {
		allExited = allExited && exits[p.pid].exited
	}
	s.freeSyscallThread(allExited)
	s.freeSysmsgThreads(exits)
	s.freeSharedRegions(allExited)
	s.freeFailedStacks(exits)
}

// killIdle marks s dead and sends SIGKILL to the stub process.
//
// It does what kill does, but it does not call wakeAllContexts. No context
// sleeps on an idle stub, and wakeAllContexts writes one page for each of the
// maxGuestContexts slots, which commits all of the thread context region.
func (s *subprocess) killIdle() {
	s.dead.Store(true)
	// Wait for a createSysmsgThread that is still in flight, as kill does.
	s.aliveMu.Lock()
	defer s.aliveMu.Unlock()
	s.syscallThread.thread.kill()
}

// stopRequestLoop returns when the request loop of s has returned.
//
// The loop answers each request that is in flight with a failure, because s is
// dead. No new sender exists, because every sender checks s.dead first.
func (s *subprocess) stopRequestLoop() {
	stop := requestStop{done: make(chan struct{})}
	s.requests <- stop
	<-stop.done
}

// reapStub collects the exit status of the stub process. It returns false when
// the Sentry is not the parent of the stub and the exit cannot be confirmed.
func (s *subprocess) reapStub() bool {
	return reapChild(int(s.syscallThread.thread.tgid))
}

// reapChild collects the exit status of the process pid with wait4, and waits
// until the process exits. It returns false at once when the Sentry is not the
// parent of pid, and when wait4 fails.
//
// Only the Sentry reaps its own children, so a child that wait4 reports cannot
// be gone and replaced.
func reapChild(pid int) bool {
	var status unix.WaitStatus
	options := unix.WALL | unix.WNOHANG
	for {
		reaped, err := unix.Wait4(pid, &status, options, nil)
		switch {
		case err == unix.EINTR:
		case err == unix.ECHILD:
			return false
		case err != nil:
			log.Warningf("systrap: wait4 of process %d failed: %v", pid, err)
			return false
		case reaped == 0:
			// The process is a child that has not exited yet. Wait for it.
			options = unix.WALL
		default:
			return true
		}
	}
}

// snapshotStubProcesses returns the sysmsg workers of s and the orphan workers
// of failed creations, with their start times.
//
// Call it after killIdle: no sysmsg thread creation is in flight or can start
// then, so the snapshot is complete.
func (s *subprocess) snapshotStubProcesses() []stubProcess {
	s.sysmsgThreadsMu.RLock()
	procs := make([]stubProcess, 0, len(s.sysmsgThreads))
	for _, t := range s.sysmsgThreads {
		procs = append(procs, newStubProcess(int(t.thread.tid)))
	}
	s.sysmsgThreadsMu.RUnlock()
	s.failedStacksMu.Lock()
	for _, f := range s.failedSysmsgThreads {
		procs = append(procs, newStubProcess(int(f.thread.tid)))
	}
	s.failedStacksMu.Unlock()
	return procs
}

// newStubProcess tracks the process pid for its exit.
func newStubProcess(pid int) stubProcess {
	p := stubProcess{pid: pid}
	_, startTime, exists := procState(pid)
	switch {
	case !exists:
		p.gone = true
	case startTime != 0:
		p.startTime = startTime
		p.haveStartTime = true
	}
	// A zero start time with exists set means the read or parse failed;
	// haveStartTime stays false and only a zombie or a gone process counts
	// as exited.
	return p
}

// procState returns the state and start time of the process pid from
// /proc/pid/stat. The last result is false only when the process does not
// exist. Any other read failure conservatively reports the process as
// existing, so that destroyIdle keeps its memory instead of releasing it.
func procState(pid int) (state byte, startTime uint64, exists bool) {
	contents, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, unix.ESRCH) {
			return 0, 0, false
		}
		log.Warningf("systrap: cannot read /proc/%d/stat: %v", pid, err)
		return 0, 0, true
	}
	// The comm field in parentheses may contain spaces and ')' itself, so the
	// fields are split after its end.
	end := bytes.LastIndexByte(contents, ')')
	if end < 0 {
		log.Warningf("systrap: cannot parse /proc/%d/stat", pid)
		return 0, 0, true
	}
	fields := bytes.Fields(contents[end+1:])
	// state, ppid, pgrp, session, tty_nr, tpgid, flags, minflt, cminflt,
	// majflt, cmajflt, utime, stime, cutime, cstime, priority, nice,
	// num_threads, itrealvalue, starttime.
	if len(fields) < 20 || len(fields[0]) != 1 {
		log.Warningf("systrap: cannot parse /proc/%d/stat", pid)
		return 0, 0, true
	}
	startTime, err = strconv.ParseUint(string(fields[19]), 10, 64)
	if err != nil {
		log.Warningf("systrap: cannot parse start time in /proc/%d/stat: %v", pid, err)
		return 0, 0, true
	}
	return fields[0][0], startTime, true
}

// waitForStubProcessesExit waits until every process in procs has exited and
// returns the outcome per PID.
//
// The sysmsg workers of a stub are processes without CLONE_THREAD and without
// CLONE_PARENT. They are children of the stub, and they carry
// PR_SET_PDEATHSIG with SIGKILL, so the kernel kills them when the stub exits.
// The init process of the host reaps them; only when the Sentry is the init
// process of a PID namespace, or a child subreaper, does the Sentry own them
// and wait4 collect them. A wait4 that reports ECHILD therefore cannot tell
// whether such a worker exited, so the exit is confirmed through
// /proc/pid/stat instead: a zombie or a gone process exited, and a reused PID
// proves the process exited and was reaped.
func waitForStubProcessesExit(procs []stubProcess) map[int]stubProcessExit {
	exits := make(map[int]stubProcessExit, len(procs))
	for _, p := range procs {
		if p.gone {
			exits[p.pid] = stubProcessExit{exited: true}
			continue
		}
		exited, reused := waitForProcessExit(p)
		exits[p.pid] = stubProcessExit{exited: exited, reused: reused}
	}
	return exits
}

// waitForProcessExit waits until the process p has exited and reports whether
// it did and whether its PID was reused meanwhile.
func waitForProcessExit(p stubProcess) (exited, reused bool) {
	for range maxProcessExitPolls {
		state, startTime, exists := procState(p.pid)
		if !exists {
			return true, false
		}
		if p.haveStartTime && startTime != p.startTime {
			// The PID was reused: the process exited and was reaped.
			return true, true
		}
		if state == 'Z' || state == 'X' || state == 'x' {
			return true, false
		}
		time.Sleep(processExitPollInterval)
	}
	log.Warningf("systrap: stub process %d did not exit; keeping the memory it may still map allocated", p.pid)
	return false, false
}

// freeSyscallThread closes the seccomp listener of the stub and releases the
// message area of its syscall thread. When release is false the stub leader
// did not exit, so the range stays allocated.
//
// Closing the listener closes a descriptor of the Sentry. The stubs share the
// descriptor table of the Sentry (CLONE_FILES), so the listener lives there.
func (s *subprocess) freeSyscallThread(release bool) {
	t := s.syscallThread
	closeSeccompNotifyFD(&t.seccompNotify)
	if t.sentryAddr != 0 {
		unmapFromSentry(t.sentryAddr, syscallThreadMessageSize)
		t.sentryAddr = 0
	}
	if release {
		s.memoryFile.DecRef(t.stackRange)
	} else {
		log.Warningf("systrap: stub leader of a destroyed stub did not exit; keeping its message area %v allocated", t.stackRange)
	}
}

// freeSysmsgThreads collects every exited sysmsg worker that the Sentry owns,
// then unmaps its stack from the Sentry. A stack is released only when its
// worker exited; otherwise it stays allocated, because a live worker may
// still map it.
func (s *subprocess) freeSysmsgThreads(exits map[int]stubProcessExit) {
	s.sysmsgThreadsMu.Lock()
	defer s.sysmsgThreadsMu.Unlock()
	for _, t := range s.sysmsgThreads {
		pid := int(t.thread.tid)
		ex := exits[pid]
		if ex.exited && !ex.reused {
			// The worker exited and its PID was not reused: collect it when
			// the Sentry owns it. wait4 cannot block or collect a wrong
			// process: the worker already exited.
			reapChild(pid)
		}
		t.unmapStackFromSentry()
		if ex.exited {
			s.memoryFile.DecRef(t.stackRange)
		} else {
			log.Warningf("systrap: sysmsg worker %d of a destroyed stub did not exit; keeping its stack %v allocated", pid, t.stackRange)
		}
	}
	clear(s.sysmsgThreads)
}

// freeFailedStacks releases the stacks of failed sysmsg thread creations
// whose workers exited. A stack whose worker did not exit stays allocated,
// because the worker may still map it. The list is cleared in any case: the
// stub is gone.
func (s *subprocess) freeFailedStacks(exits map[int]stubProcessExit) {
	s.failedStacksMu.Lock()
	defer s.failedStacksMu.Unlock()
	for _, f := range s.failedSysmsgThreads {
		pid := int(f.thread.tid)
		ex := exits[pid]
		if ex.exited && !ex.reused {
			// The worker exited and its PID was not reused: collect it when
			// the Sentry owns it. wait4 cannot block or collect a wrong
			// process: the worker already exited.
			reapChild(pid)
		}
		if ex.exited {
			s.memoryFile.DecRef(f.stackRange)
		} else {
			log.Warningf("systrap: orphan sysmsg worker %d of a destroyed stub did not exit; keeping its stack %v allocated", pid, f.stackRange)
		}
	}
	s.failedSysmsgThreads = nil
}

// freeSharedRegions unmaps the context queue and the thread context region
// from the Sentry and releases them. When release is false a stub process did
// not exit, so the ranges stay allocated.
func (s *subprocess) freeSharedRegions(release bool) {
	unmapFromSentry(uintptr(unsafe.Pointer(s.contextQueue)), uintptr(s.contextQueueRange.Length()))
	if release {
		s.memoryFile.DecRef(s.contextQueueRange)
	} else {
		log.Warningf("systrap: a process of a destroyed stub did not exit; keeping its context queue %v allocated", s.contextQueueRange)
	}
	s.contextQueue = nil

	unmapFromSentry(s.threadContextRegion, uintptr(s.threadContextRange.Length()))
	if release {
		s.memoryFile.DecRef(s.threadContextRange)
	} else {
		log.Warningf("systrap: a process of a destroyed stub did not exit; keeping its thread context region %v allocated", s.threadContextRange)
	}
	s.threadContextRegion = 0
}

// unmapFromSentry removes a mapping of the memory file from the Sentry address
// space. A failure means that the Sentry lost track of its own mappings, so it
// panics, as the other unmap paths of the engine do.
func unmapFromSentry(addr, length uintptr) {
	if _, _, errno := unix.Syscall(unix.SYS_MUNMAP, addr, length, 0); errno != 0 {
		panic(fmt.Sprintf("systrap: munmap(%#x, %#x) of a stub region failed: %v", addr, length, errno))
	}
}
