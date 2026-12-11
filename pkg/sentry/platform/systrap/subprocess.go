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

package systrap

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/hostsyscall"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/pool"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/sysmsg"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/usertrap"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sighandling"
)

var (
	// globalPool tracks all subprocesses in various state: active or available for
	// reuse.
	globalPool = subprocessPool{}

	// maximumUserAddress is the largest possible user address.
	maximumUserAddress = linux.TaskSize

	// stubInitAddress is the initial attempt link address for the stub.
	stubInitAddress = linux.TaskSize

	// maxRandomOffsetOfStubAddress is the maximum offset for randomizing a
	// stub address. It is set to the default value of mm.mmap_rnd_bits.
	//
	// Note: Tools like ThreadSanitizer don't like when the memory layout
	// is changed significantly.
	maxRandomOffsetOfStubAddress = (linux.TaskSize >> 7) & ^(uintptr(hostarch.PageSize) - 1)

	// maxStubUserAddress is the largest possible user address for
	// processes running inside gVisor. It is fixed because
	// * we don't want to reveal a stub address.
	// * it has to be the same across checkpoint/restore.
	maxStubUserAddress = maximumUserAddress - maxRandomOffsetOfStubAddress
)

// Linux kernel errnos which "should never be seen by user programs", but will
// be revealed to ptrace syscall exit tracing.
//
// These constants are only used in subprocess.go.
const (
	ERESTARTSYS           = unix.Errno(512)
	ERESTARTNOINTR        = unix.Errno(513)
	ERESTARTNOHAND        = unix.Errno(514)
	ERESTART_RESTARTBLOCK = unix.Errno(516)
)

// thread is a traced thread; it is a thread identifier.
//
// This is a convenience type for defining ptrace operations.
type thread struct {
	tgid int32
	tid  int32
	// pgid is the source's process group inherited by all of its descendants.
	pgid  int32
	owner *subprocess
	// pidfd is the stable process handle encoded as fd+1, where zero
	// means unpinned.
	pidfd int

	// ptraceExitStopped records a consumed PTRACE_EVENT_EXIT. Only the
	// original OS tracer may read or write it.
	ptraceExitStopped bool

	// sysmsgStackID is a stack ID in subprocess.sysmsgStackPool.
	sysmsgStackID uint64

	// initRegs are the initial registers for the first thread.
	//
	// These are used for the register set for system calls.
	initRegs arch.Registers

	logPrefix atomic.Pointer[string]
}

// requestThread is used to request a new sysmsg thread.
type requestThread struct {
	done chan error
	// reserved is true when the caller reserved worker capacity for this
	// request. The tracer converts the reservation to an active worker on
	// success and releases it on failure after the caller stopped
	// waiting. settled reports that the tracer finished; abandoned
	// reports that the caller stopped waiting. All three are guarded by
	// kickSysmsgMu.
	reserved  bool
	settled   bool
	abandoned bool
}

// requestStub is used to request a new stub process.
type requestStub struct {
	done   chan *thread
	cancel <-chan struct{}
}

// maxSysmsgThreads is the maximum number of sysmsg threads that a subprocess
// can create. It is based on base GOMAXPROCS and set once, so it must be set
// after base GOMAXPROCS has been set (see loader.go:Args.NumCPU).
var maxSysmsgThreads = 0

// maxChildThreads is the max number of all child system threads that a
// subprocess can create, including sysmsg threads.
var maxChildThreads = 0

const (
	// maxGuestContexts specifies the maximum number of task contexts that a
	// subprocess can handle.
	maxGuestContexts = 4095
	// invalidContextID specifies an invalid ID.
	invalidContextID uint32 = 0xfefefefe
	// invalidThreadID is used to indicate that a context is not being worked on by
	// any sysmsg thread.
	invalidThreadID uint32 = 0xfefefefe
)

// subprocess is a collection of threads being traced.
type subprocess struct {
	platform.NoAddressSpaceIO
	subprocessRefs

	// requests is used to signal creation of new threads.
	requests chan any

	// sysmsgInitRegs is used to reset sysemu regs.
	sysmsgInitRegs arch.Registers

	// mu protects the following fields.
	mu sync.Mutex

	// faultedContexts is the set of contexts for which it's possible that
	// platformContext.lastFaultSP == this subprocess.
	faultedContexts map[*platformContext]struct{}

	// sysmsgStackPool is a pool of available sysmsg stacks.
	sysmsgStackPool pool.Pool

	// threadContextPool is a pool of available sysmsg.ThreadContext IDs.
	threadContextPool pool.Pool

	// threadContextRegion defines the ThreadContext memory region start
	// within the sentry address space.
	threadContextRegion uintptr

	// memoryFile is used to allocate a sysmsg stack which is shared between a
	// stub process and the Sentry.
	memoryFile *pgalloc.MemoryFile

	// usertrap is the state of the usertrap table which contains syscall
	// trampolines.
	usertrap *usertrap.State

	syscallThreadMu sync.Mutex
	syscallThread   *syscallThread

	// sysmsgThreadsMu protects sysmsgThreads
	sysmsgThreadsMu sync.RWMutex
	// sysmsgThreads is a collection of all active sysmsg threads in the
	// subprocess.
	sysmsgThreads map[uint32]*sysmsgThread

	// kickSysmsgMu protects numSysmsgThreads and sentry-side write access to
	// s.contextQueue.numThreadsToWakeup
	kickSysmsgMu sync.Mutex
	// numSysmsgThreads counts the number of active sysmsg threads; we use a
	// counter instead of using len(sysmsgThreads) because we need to synchronize
	// how many threads get created _before_ the creation happens.
	numSysmsgThreads int
	// numFailedSysmsgWorkers counts all retained workers from failed
	// sysmsg thread creations.
	//
	// +checklocks:kickSysmsgMu
	numFailedSysmsgWorkers int

	// failedSysmsgMu protects failedSysmsgThreads.
	failedSysmsgMu sync.Mutex
	// failedSysmsgThreads retains each failed worker and any stack the stub may
	// still map.
	//
	// +checklocks:failedSysmsgMu
	failedSysmsgThreads []failedSysmsgThread

	// failedSysmsgTraceHeld records the request goroutine's OS-thread lock
	// for the original trace of the failed workers.
	//
	// +checklocks:failedSysmsgMu
	failedSysmsgTraceHeld bool

	// contextQueue is a queue of all contexts that are ready to switch back to
	// user mode.
	contextQueue *contextQueue

	// contextQueueRange and threadContextRange are the memory file ranges
	// behind contextQueue and threadContextRegion. destroyIdle releases them.
	contextQueueRange  memmap.FileRange
	threadContextRange memmap.FileRange

	// aliveMu synchronizes active subprocess operations with termination.
	aliveMu sync.RWMutex
	// +checklocks:aliveMu
	tearingDown bool

	// dead indicates whether the subprocess is alive or not.
	dead atomicbitops.Bool
}

// errStubSeccompRejected is returned when the stub seccomp filter rejects a
// syscall that the Sentry injects with ptrace.
var errStubSeccompRejected = errors.New("seccomp says no")

var errCloneOutcomeUnknown = errors.New("kernel clone outcome is unknown")

// errWorkerSetupTimeout reports that the caller stopped waiting for a
// worker request the tracer still owns. The tracer settles the request's
// reservation exactly once on completion.
var errWorkerSetupTimeout = errors.New("timed out waiting for sysmsg worker setup")

var seccompNotifyIsSupported = false

func initSeccompNotify() {
	errno := hostsyscall.RawSyscallErrno(seccomp.SYS_SECCOMP, linux.SECCOMP_SET_MODE_FILTER, linux.SECCOMP_FILTER_FLAG_NEW_LISTENER, 0)
	switch errno {
	case unix.EFAULT:
		// seccomp unotify is supported.
		seccompNotifyIsSupported = true
	case unix.EINVAL:
		log.Warningf("PERF: Seccomp user-space notification mechanism isn't " +
			"supported by the kernel (available since Linux 5.0).")
	default:
		panic(fmt.Sprintf("seccomp returns unexpected code: %d", errno))
	}
}

func (s *subprocess) initSyscallThread(ptraceThread *thread, seccompNotify bool) error {
	s.syscallThreadMu.Lock()
	defer s.syscallThreadMu.Unlock()

	ptraceThread.owner = s
	s.syscallThread = &syscallThread{
		subproc:       s,
		thread:        ptraceThread,
		seccompNotify: atomicbitops.FromInt32(-1),
	}

	id, ok := s.sysmsgStackPool.Get()
	if !ok {
		if ptraceThread.pidfd != 0 {
			ptraceThread.terminateTraced()
		}
		return fmt.Errorf("unable to allocate a sysmsg stub thread")
	}

	ptraceThread.sysmsgStackID = id

	if err := s.syscallThread.init(seccompNotify); err != nil {
		ptraceThread.terminateTraced()
		return fmt.Errorf("failed to create a syscall thread: %w", err)
	}

	return s.syscallThread.detach()
}

func (s *subprocess) runPtraceRequests() {
	for req := range s.requests {
		if stop, ok := req.(requestStop); ok {
			leader := s.syscallThread.thread
			leader.killPinned()
			leader.awaitPinnedExit()
			// The failed workers exit with SIGKILL, so the leader must have
			// exited first.
			s.retireFailedSysmsgWorkers()
			close(stop.done)
			return
		}
		s.handlePtraceSyscallRequest(req)
	}
	panic("unreachable")
}

// handlePtraceSyscallRequest executes system calls that can't be run via
// syscallThread without using ptrace. Look at the description of syscallThread
// to get more details about its limitations.
func (s *subprocess) handlePtraceSyscallRequest(req any) {
	s.syscallThreadMu.Lock()
	defer s.syscallThreadMu.Unlock()
	if s.dead.Load() {
		s.replyPtraceRequest(req, nil, errDeadSubprocess)
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := s.syscallThread.attach(); err != nil {
		s.syscallThread.kill()
		s.replyPtraceRequest(req, nil, err)
		return
	}
	ptraceThread := s.syscallThread.thread
	var workerErr error
	var stub *thread
	var leaderRetired bool
	switch req.(type) {
	case *requestThread:
		t, cloneErr := ptraceThread.clone()
		if t == nil {
			leaderRetired = errors.Is(cloneErr, errCloneOutcomeUnknown)
			workerErr = cloneErr
			break
		}
		t.owner = s
		workerErr = s.initializeClonedSysmsgWorker(t, ptraceThread, cloneErr)
	case requestStub:
		var err error
		stub, err = ptraceThread.createStub()
		if err != nil {
			leaderRetired = errors.Is(err, errCloneOutcomeUnknown)
			ptraceThread.Warningf("unable to create a stub process: %v", err)
		}
	}
	if leaderRetired {
		s.syscallThread.kill()
	} else if err := s.syscallThread.detach(); err != nil {
		s.syscallThread.kill()
		workerErr = errors.Join(workerErr, fmt.Errorf("cannot restore syscall thread: %w", err))
		if stub != nil {
			stub.destroy()
			stub = nil
		}
	}
	s.replyPtraceRequest(req, stub, workerErr)
}

func (s *subprocess) replyPtraceRequest(req any, stub *thread, workerErr error) {
	switch r := req.(type) {
	case *requestThread:
		s.kickSysmsgMu.Lock()
		// The waiter settles exactly once too: it drains a completed
		// request, and abandons a pending one for the tracer to settle.
		if r.abandoned && r.reserved && workerErr != nil {
			s.numSysmsgThreads--
		}
		r.settled = true
		r.done <- workerErr
		s.kickSysmsgMu.Unlock()
	case requestStub:
		select {
		case r.done <- stub:
		case <-r.cancel:
			if stub != nil {
				stub.destroy()
			}
		}
	}
}

func (s *subprocess) initializeClonedSysmsgWorker(t, parent *thread, cloneErr error) error {
	configuring := false
	defer func() {
		if !configuring {
			s.retainFailedSysmsgWorker(t, memmap.FileRange{})
		}
	}()
	pinErr := t.pin()
	sig, err := t.waitForStop()
	if err != nil || sig != unix.SIGSTOP {
		return errors.Join(cloneErr, pinErr, fmt.Errorf("waiting for cloned worker: stop=%v, error=%v", sig, err))
	}
	if cloneErr != nil || pinErr != nil {
		return errors.Join(cloneErr, pinErr)
	}
	if failSysmsgThreadBeforeHandoff != nil {
		if err := failSysmsgThreadBeforeHandoff(); err != nil {
			return err
		}
	}
	t.initRegs = parent.initRegs
	if _, err := t.syscallIgnoreInterrupt(&t.initRegs, unix.SYS_PRCTL,
		arch.SyscallArgument{Value: linux.PR_SET_PDEATHSIG},
		arch.SyscallArgument{Value: uintptr(unix.SIGKILL)},
		arch.SyscallArgument{Value: 0},
		arch.SyscallArgument{Value: 0},
		arch.SyscallArgument{Value: 0},
		arch.SyscallArgument{Value: 0}); err != nil {
		return fmt.Errorf("setting parent death signal: %w", err)
	}
	if _, err := t.syscallIgnoreInterrupt(&t.initRegs, unix.SYS_PRCTL,
		arch.SyscallArgument{Value: unix.PR_SET_SYSCALL_USER_DISPATCH},
		arch.SyscallArgument{Value: unix.PR_SYS_DISPATCH_ON},
		arch.SyscallArgument{Value: stubStart},
		arch.SyscallArgument{Value: stubROMapEnd - stubStart},
		arch.SyscallArgument{Value: 0}); err != nil {
		if !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("enabling syscall user dispatch: %w", err)
		}
		t.Debugf("PERF: PR_SET_SYSCALL_USER_DISPATCH isn't supported. User syscalls will be trapped by seccomp.")
	}
	configuring = true
	return s.configureSysmsgWorker(t)
}

// newSubprocess returns a usable subprocess.
//
// This will either be a newly created subprocess, or one from the global pool.
// The create function will be called in the former case, which is guaranteed
// to happen with the runtime thread locked.
//
// seccompNotify indicates a ways of communications with syscall threads.
// If it is false, futex-s are used. Otherwise, seccomp-unotify is used.
// seccomp-unotify can't be used for the source pool process, because it is a
// parent of all other stub processes, but only one filter can be installed
// with SECCOMP_FILTER_FLAG_NEW_LISTENER.
//
// disablePatching prevents this subprocess from patching syscall
// instructions in the application's address space.
func newSubprocess(create func() (*thread, error), memoryFile *pgalloc.MemoryFile, seccompNotify bool, disablePatching bool) (*subprocess, error) {
	if sp := globalPool.fetchAvailable(); sp != nil {
		sp.subprocessRefs.InitRefs()
		sp.usertrap = usertrap.New(disablePatching)
		return sp, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), stubExitTimeout)
	defer cancel()
	return startSubprocess(ctx, func() (*subprocess, error) {
		return newUnpublishedSubprocess(ctx, create, memoryFile, seccompNotify, disablePatching)
	}, nil)
}

func newUnpublishedSubprocess(ctx context.Context, create func() (*thread, error), memoryFile *pgalloc.MemoryFile, seccompNotify bool, disablePatching bool) (_ *subprocess, err error) {
	requests := make(chan any)
	sp := &subprocess{
		requests:          requests,
		faultedContexts:   make(map[*platformContext]struct{}),
		sysmsgStackPool:   pool.Pool{Start: 0, Limit: uint64(maxChildThreads)},
		threadContextPool: pool.Pool{Start: 0, Limit: maxGuestContexts},
		memoryFile:        memoryFile,
		sysmsgThreads:     make(map[uint32]*sysmsgThread),
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ptraceThread, err := create()
	if err != nil {
		return nil, err
	}
	sp.sysmsgInitRegs = ptraceThread.initRegs
	go sp.runPtraceRequests() // S/R-SAFE: Platform-related.
	watchDone := make(chan struct{})
	stopWatch := context.AfterFunc(ctx, func() { // S/R-SAFE: Platform-related.
		sp.dead.Store(true)
		ptraceThread.killPinned()
		close(watchDone)
	})
	defer func() {
		if !stopWatch() {
			<-watchDone
		}
		if err != nil {
			sp.destroyStub()
		}
	}()

	if err := sp.initSyscallThread(ptraceThread, seccompNotify); err != nil {
		return nil, err
	}
	if err := sp.unmapForReuse(); err != nil {
		return nil, err
	}
	sp.usertrap = usertrap.New(disablePatching)
	if err := sp.mapSharedRegions(); err != nil {
		return nil, err
	}
	if err := sp.mapPrivateRegions(); err != nil {
		return nil, err
	}
	if seccompNotify {
		atomic.AddUint32(&sp.contextQueue.numThreadsToWakeup, 1)
		if err := sp.createSysmsgThread(); err != nil {
			return nil, err
		}
		sp.numSysmsgThreads++
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return sp, nil
}

type subprocessStartupResult struct {
	stub *subprocess
	err  error
}

// startSubprocess keeps the constructor and any retirement on the same owner.
// On failure, releaseBacking runs only after the unpublished stub is gone.
func startSubprocess(ctx context.Context, create func() (*subprocess, error), releaseBacking func()) (*subprocess, error) {
	result := make(chan subprocessStartupResult)
	go func() { // S/R-SAFE: Platform-related.
		sp, err := create()
		if err != nil && releaseBacking != nil {
			releaseBacking()
		}
		select {
		case result <- subprocessStartupResult{sp, err}:
		case <-ctx.Done():
			if sp != nil {
				sp.destroyStub()
				if releaseBacking != nil {
					releaseBacking()
				}
			}
		}
	}()
	select {
	case r := <-result:
		if r.err != nil {
			return nil, r.err
		}
		r.stub.subprocessRefs.InitRefs()
		return r.stub, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("starting systrap subprocess: %w", ctx.Err())
	}
}

// mapSharedRegions maps the shared regions that are used between the subprocess
// and ALL of the subsequently created sysmsg threads into both the sentry and
// the syscall thread.
//
// Should be called before any sysmsg threads are created.
// Initializes s.contextQueue and s.threadContextRegion.
func (s *subprocess) mapSharedRegions() error {
	if s.contextQueue != nil || s.threadContextRegion != 0 {
		panic("contextQueue or threadContextRegion was already initialized")
	}
	opts := pgalloc.AllocOpts{Kind: usage.System, Dir: pgalloc.TopDown}
	s.contextQueueRange, s.contextQueue = mmapContextQueueForSentry(s.memoryFile, opts)
	s.contextQueue.init()
	if _, err := s.syscallThread.syscall(
		unix.SYS_MMAP,
		arch.SyscallArgument{Value: uintptr(stubContextQueueRegion)},
		arch.SyscallArgument{Value: uintptr(s.contextQueueRange.Length())},
		arch.SyscallArgument{Value: uintptr(unix.PROT_READ | unix.PROT_WRITE)},
		arch.SyscallArgument{Value: uintptr(unix.MAP_SHARED | unix.MAP_FILE | unix.MAP_FIXED)},
		arch.SyscallArgument{Value: uintptr(s.memoryFile.FD())},
		arch.SyscallArgument{Value: uintptr(s.contextQueueRange.Start)}); err != nil {
		return fmt.Errorf("mapping context queue into syscall thread: %w", err)
	}
	fr, err := s.memoryFile.Allocate(uint64(stubContextRegionLen), opts)
	if err != nil {
		return fmt.Errorf("allocating subprocess context region: %w", err)
	}
	addr, errno := hostsyscall.RawSyscall6(
		unix.SYS_MMAP, 0, uintptr(fr.Length()), unix.PROT_WRITE|unix.PROT_READ,
		unix.MAP_SHARED|unix.MAP_FILE, uintptr(s.memoryFile.FD()), uintptr(fr.Start))
	if errno != 0 {
		s.memoryFile.DecRef(fr)
		return fmt.Errorf("mapping context region into Sentry: %w", errno)
	}
	s.threadContextRegion = addr
	s.threadContextRange = fr
	if _, err := s.syscallThread.syscall(
		unix.SYS_MMAP,
		arch.SyscallArgument{Value: uintptr(stubContextRegion)},
		arch.SyscallArgument{Value: uintptr(fr.Length())},
		arch.SyscallArgument{Value: uintptr(unix.PROT_READ | unix.PROT_WRITE)},
		arch.SyscallArgument{Value: uintptr(unix.MAP_SHARED | unix.MAP_FILE | unix.MAP_FIXED)},
		arch.SyscallArgument{Value: uintptr(s.memoryFile.FD())},
		arch.SyscallArgument{Value: uintptr(fr.Start)}); err != nil {
		return fmt.Errorf("mapping thread contexts into syscall thread: %w", err)
	}
	return nil
}

func (s *subprocess) mapPrivateRegions() error {
	_, err := s.syscallThread.syscall(
		unix.SYS_MMAP,
		arch.SyscallArgument{Value: uintptr(stubSpinningThreadQueueAddr)},
		arch.SyscallArgument{Value: uintptr(sysmsg.SpinningQueueMemSize)},
		arch.SyscallArgument{Value: uintptr(unix.PROT_READ | unix.PROT_WRITE)},
		arch.SyscallArgument{Value: uintptr(unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_FIXED)},
		arch.SyscallArgument{Value: 0},
		arch.SyscallArgument{Value: 0})
	if err != nil {
		return fmt.Errorf("mapping spinning queue into syscall thread: %w", err)
	}
	return nil
}

func (s *subprocess) unmapForReuse() error {
	if err := s.unmapRange(0, uint64(stubStart)); err != nil {
		return err
	}
	if maximumUserAddress != stubEnd {
		return s.unmapRange(hostarch.Addr(stubEnd), uint64(maximumUserAddress-stubEnd))
	}
	return nil
}

// Release makes the subprocess available for reuse, or cleans it up if it died
// an unexpected death.
func (s *subprocess) Release() {
	if s.alive() {
		if err := s.unmapForReuse(); err != nil {
			s.kill()
		}
	}
	s.DecRef(s.release)
}

func (s *subprocess) release() {
	if s.syscallThread == nil {
		return
	}
	if s.syscallThread.thread == nil {
		closeSeccompNotifyFD(&s.syscallThread.seccompNotify)
		return
	}
	if s.alive() && globalPool.markAvailable(s) {
		return
	}
	s.destroyIdle()
}

// withAliveRLock executes fn while holding aliveMu.RLock(), ensuring the subprocess is alive.
func (s *subprocess) withAliveRLock(fn func() error) error {
	if s.dead.Load() {
		return errDeadSubprocess
	}
	s.aliveMu.RLock()
	defer s.aliveMu.RUnlock()
	if s.dead.Load() {
		return errDeadSubprocess
	}
	return fn()
}

// kill marks the subprocess dead, terminates the stub process, and unblocks
// all contexts waiting in waitOnState or sleepOnState.
//
// This is only done on expected events that indicate we can't proceed using this
// subprocess (e.g. stub threads unexpectedly die during execution). Well-behaved
// subprocesses do no call this.
func (s *subprocess) kill() {
	if s.dead.Load() {
		return
	}
	// Teardown unmaps the context slots after it takes aliveMu for writing.
	s.aliveMu.RLock()
	killed := s.dead.CompareAndSwap(false, true)
	if killed {
		// Broadcast to sleeping task goroutines that it's time to go.
		s.wakeAllContexts()
	}
	s.aliveMu.RUnlock()
	if !killed {
		return
	}

	// Ensure in-flight createSysmsgThread and syscalls (MapFile/Unmap)
	// complete before killing.
	s.aliveMu.Lock()
	defer s.aliveMu.Unlock()

	if !s.tearingDown && s.syscallThread != nil && s.syscallThread.thread != nil {
		s.syscallThread.thread.killPinned()
	}
}

// attach attaches to the thread.
func (t *thread) attach() (err error) {
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_PTRACE, unix.PTRACE_ATTACH, uintptr(t.tid), 0); errno != 0 {
		return fmt.Errorf("unable to attach: %v", errno)
	}
	defer func() {
		if err != nil {
			t.releaseFailedTrace()
		}
	}()

	// PTRACE_ATTACH sends SIGSTOP, and wakes the tracee if it was already
	// stopped from the SIGSTOP queued by CLONE_PTRACE (see inner loop of
	// newSubprocess), so we always expect to see signal-delivery-stop with
	// SIGSTOP.
	if sig, err := t.waitStopped(); err != nil {
		return fmt.Errorf("wait failed: %w", err)
	} else if sig != unix.SIGSTOP {
		return fmt.Errorf("wait failed: expected SIGSTOP, got %v", sig)
	}

	// Initialize options.
	return t.init()
}

func (t *thread) grabInitRegs() {
	// Grab registers.
	//
	// Note that we adjust the current register RIP value to be just before
	// the current system call executed. This depends on the definition of
	// the stub itself.
	if err := t.getRegs(&t.initRegs); err != nil {
		panic(fmt.Sprintf("ptrace get regs failed: %v", err))
	}
	t.adjustInitRegsRip()
	t.initRegs.SetStackPointer(0)
}

func (t *thread) detachSignal(sig unix.Signal) error {
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, unix.PTRACE_DETACH, uintptr(t.tid), 0, uintptr(sig), 0, 0); errno != 0 {
		return fmt.Errorf("cannot detach clone: %w", errno)
	}
	t.ptraceExitStopped = false
	return nil
}

func (t *thread) loadLogPrefix() *string {
	p := t.logPrefix.Load()
	if p == nil {
		prefix := fmt.Sprintf("[% 4d:% 4d] ", t.tgid, t.tid)
		t.logPrefix.Store(&prefix)
		p = &prefix
	}
	return p
}

// Debugf logs with the debugging severity.
func (t *thread) Debugf(format string, v ...any) {
	if log.IsLogging(log.Debug) {
		log.DebugfAtDepth(1, *t.loadLogPrefix()+format, v...)
	}
}

// Warningf logs with the warning severity.
func (t *thread) Warningf(format string, v ...any) {
	if log.IsLogging(log.Warning) {
		log.WarningfAtDepth(1, *t.loadLogPrefix()+format, v...)
	}
}

func (t *thread) dumpAndPanic(message string) {
	var regs arch.Registers
	message += "\n"
	if err := t.getRegs(&regs); err == nil {
		message += dumpRegs(&regs)
	} else {
		log.Warningf("unable to get registers: %v", err)
	}
	message += fmt.Sprintf("stubStart\t = %016x\n", stubStart)
	panic(message)
}

func (t *thread) dumpRegs(message string) {
	var regs arch.Registers
	message += "\n"
	if err := t.getRegs(&regs); err == nil {
		message += dumpRegs(&regs)
	} else {
		log.Warningf("unable to get registers: %v", err)
	}
	log.Infof("%s", message)
}

func (t *thread) unexpectedStubExit() error {
	msg, err := t.getEventMessage()
	status := unix.WaitStatus(msg)
	if status.Signaled() && status.Signal() == unix.SIGKILL && (t.owner == nil || !t.owner.dead.Load()) {
		log.Warningf("The ptrace stub process %v has been killed by SIGKILL.", t.tgid)
		err := sighandling.KillItself()
		if err != nil {
			return fmt.Errorf("failed to kill the process %d:%d: %w", t.tgid, t.tid, err)
		}
	}
	return fmt.Errorf("wait failed: the process %d:%d exited: %x (err %v): %w", t.tgid, t.tid, msg, err, errDeadSubprocess)
}

func (t *thread) waitStopped() (unix.Signal, error) {
	sig, err := t.waitForStop()
	if err == nil && sig == unix.SIGTRAP|unix.PTRACE_EVENT_EXIT<<8 {
		return 0, t.unexpectedStubExit()
	}
	return sig, err
}

// destroy kills and collects a process through its pidfd.
func (t *thread) destroy() {
	t.killPinned()
	if !t.waitPinned(time.Now().Add(stubExitTimeout)) {
		go func() { // S/R-SAFE: Platform-related.
			t.awaitPinnedExit()
			t.closePidfd()
		}()
		return
	}
	t.closePidfd()
}

// stubPtraceOptions configures stub tracing. TRACESYSGOOD differentiates
// real SIGTRAP stops; TRACEFORK/TRACECLONE events supply the kernel-owned
// child identity before register handling; and EXITKILL ensures the
// unexpected exit of the sentry will immediately kill the associated stubs.
const stubPtraceOptions = unix.PTRACE_O_TRACESYSGOOD | unix.PTRACE_O_TRACEEXIT | unix.PTRACE_O_EXITKILL | unix.PTRACE_O_TRACEFORK | unix.PTRACE_O_TRACECLONE

// init initializes trace options.
func (t *thread) init() error {
	errno := hostsyscall.RawSyscallErrno6(
		unix.SYS_PTRACE,
		unix.PTRACE_SETOPTIONS,
		uintptr(t.tid),
		0,
		stubPtraceOptions,
		0, 0)
	if errno != 0 {
		return fmt.Errorf("ptrace set options failed: %w", errno)
	}
	return nil
}

// syscall executes a system call cycle in the traced context.
//
// This is _not_ for use by application system calls, rather it is for use when
// a system call must be injected into the remote context (e.g. mmap, munmap).
//
// child is the process created by a fork or clone event, when reported.
func (t *thread) syscall(regs *arch.Registers) (rval uintptr, child *thread, err error) {
	return t.runTracedSyscall(regs, t.waitStopped)
}

func (t *thread) runTracedSyscall(regs *arch.Registers, waitStop func() (unix.Signal, error)) (rval uintptr, child *thread, err error) {
	// Set registers.
	if err := t.setRegs(regs); err != nil {
		return 0, child, fmt.Errorf("ptrace set regs failed: %w", err)
	}

	for {
		// Execute the syscall instruction. The task has to stop on the
		// trap instruction which is right after the syscall
		// instruction.
		if errno := hostsyscall.RawSyscallErrno(unix.SYS_PTRACE, unix.PTRACE_CONT, uintptr(t.tid), 0); errno != 0 {
			return 0, child, fmt.Errorf("ptrace syscall-enter failed: %w", errno)
		}

		sig, err := waitStop()
		if err != nil {
			return 0, child, err
		}
		if sig == unix.SIGTRAP|unix.PTRACE_EVENT_EXIT<<8 {
			return 0, child, fmt.Errorf("ptrace event exit: %w", errDeadSubprocess)
		}
		if sig == unix.SIGTRAP {
			// Reached the trap instruction after the system call.
			break
		}
		if sig == unix.SIGTRAP|unix.PTRACE_EVENT_FORK<<8 || sig == unix.SIGTRAP|unix.PTRACE_EVENT_CLONE<<8 {
			pid, err := t.getEventMessage()
			if err != nil || pid == 0 {
				return 0, child, fmt.Errorf("cannot identify new process: pid=%d, err=%v", pid, err)
			}
			child = &thread{tgid: int32(pid), tid: int32(pid), pgid: t.pgid}
			continue
		}
		if sig == unix.SIGSYS {
			var si linux.SignalInfo
			if err := t.getSignalInfo(&si); err != nil {
				return 0, child, fmt.Errorf("cannot get signal info: %w", err)
			}
			if si.Code == linux.SYS_SECCOMP {
				return 0, child, errStubSeccompRejected
			}
		}
		// Some other signal caused a thread stop. Ignore.
		if sig != unix.SIGSTOP && sig != unix.SIGCHLD {
			log.Warningf("The thread %d:%d has been interrupted by %d", t.tgid, t.tid, sig)
		}
	}

	// Grab registers.
	if err := t.getRegs(regs); err != nil {
		return 0, child, fmt.Errorf("ptrace get regs failed: %w", err)
	}
	rval, err = syscallReturnValue(regs)
	return rval, child, err
}

func (t *thread) cloneSyscall(regs *arch.Registers) (*thread, error) {
	rval, child, err := t.runTracedSyscall(regs, t.waitCloneStop)
	// A positive return value without a ptrace event may result from a
	// lost event even though the registers show success. Treat it as an
	// ambiguous outcome to recover through the original tracer, rather
	// than as a known no-clone result. The numeric value only selects
	// this recovery; it is not used as the child's identity.
	if child == nil && err == nil && rval > 0 && rval <= uintptr(math.MaxInt32) {
		err = fmt.Errorf("clone returned PID %d without a ptrace event", rval)
	}
	if child != nil || err == nil || errors.Is(err, errStubSeccompRejected) ||
		errors.Is(err, errNoForkEvent) {
		return child, err
	}
	if _, ok := err.(unix.Errno); ok {
		return nil, err
	}
	t.retireAmbiguousClone()
	return nil, errors.Join(errCloneOutcomeUnknown, err)
}

var failCloneEventForTest func(*thread) error

func (t *thread) waitCloneStop() (unix.Signal, error) {
	sig, err := t.waitForStop()
	if err == nil && sig == unix.SIGTRAP {
		var info linux.SignalInfo
		if err := t.getSignalInfo(&info); err != nil {
			return 0, fmt.Errorf("checking clone completion trap: %w", err)
		}
		// A delivered SIGTRAP can precede the syscall. Its register
		// contents are not a syscall result.
		if info.Code <= 0 {
			return 0, errNoForkEvent
		}
	}
	if err == nil && failCloneEventForTest != nil &&
		(sig == unix.SIGTRAP|unix.PTRACE_EVENT_FORK<<8 || sig == unix.SIGTRAP|unix.PTRACE_EVENT_CLONE<<8) {
		if err := failCloneEventForTest(t); err != nil {
			return 0, err
		}
	}
	return sig, err
}

// syscallIgnoreInterrupt ignores interrupts on the system call thread and
// restarts the syscall if the kernel indicates that should happen.
func (t *thread) syscallIgnoreInterrupt(
	initRegs *arch.Registers,
	sysno uintptr,
	args ...arch.SyscallArgument) (uintptr, error) {
	for {
		regs := createSyscallRegs(initRegs, sysno, args...)
		rval, _, err := t.syscall(&regs)
		switch err {
		case ERESTARTSYS:
			continue
		case ERESTARTNOINTR:
			continue
		case ERESTARTNOHAND:
			continue
		case errStubSeccompRejected:
			return rval, fmt.Errorf("cannot inject system call %d: %w", sysno, err)
		default:
			return rval, err
		}
	}
}

func (s *subprocess) incAwakeContexts() {
	nr := atomic.AddUint32(&s.contextQueue.numAwakeContexts, 1)
	if nr > uint32(maxSysmsgThreads) {
		return
	}
	fastpath.nrMaxAwakeStubThreads.Add(1)
}

func (s *subprocess) decAwakeContexts() {
	nr := atomic.AddUint32(&s.contextQueue.numAwakeContexts, ^uint32(0))
	if nr >= uint32(maxSysmsgThreads) {
		return
	}
	fastpath.nrMaxAwakeStubThreads.Add(^uint32(0))
}

// switchToApp is called from the main SwitchToApp entrypoint.
//
// This function returns true on a system call, false on a signal.
// The second return value is true if a syscall instruction can be replaced on
// a function call.
func (s *subprocess) switchToApp(c *platformContext, ac *arch.Context64) (isSyscall bool, shouldPatchSyscall bool, at hostarch.AccessType, err *platform.ContextError) {
	// Reset necessary registers.
	regs := &ac.StateData().Regs
	s.resetSysemuRegs(regs)
	ctx := c.sharedContext.Load()
	ctx.shared.Regs = regs.PtraceRegs
	s.restoreArchSpecificState(ctx.shared, ac)

	// Check for interrupts, and ensure that future interrupts signal the context.
	if !c.interrupt.Enable() {
		// Pending interrupt; simulate.
		ctx.clearInterrupt()
		c.signalInfo = linux.SignalInfo{Signo: int32(platform.SignalInterrupt)}
		return false, false, hostarch.NoAccess, nil
	}
	defer func() {
		ctx.clearInterrupt()
		c.interrupt.Disable()
	}()

	restoreFPState(ctx, c, ac)

	// Place the context onto the context queue.
	if ctx.sleeping {
		ctx.sleeping = false
		s.incAwakeContexts()
	}
	ctx.setState(sysmsg.ContextStateNone)
	if err := s.contextQueue.add(ctx); err != nil {
		return false, false, hostarch.NoAccess, err
	}

	if err := s.waitOnState(ctx); err != nil {
		if errors.Is(err, errDeadSubprocess) {
			return false, false, hostarch.NoAccess, errDeadSubprocessContext
		}
		return false, false, hostarch.NoAccess, corruptedSharedMemoryErr(err.Error())
	}

	ctxState := ctx.state()

	// Check if there's been an error.
	if ctxState == sysmsg.ContextStateUnexpectedDeath {
		threadID := ctx.threadID()
		var sysmsgErr *platform.ContextError
		s.sysmsgThreadsMu.RLock()
		if sysThread, ok := s.sysmsgThreads[threadID]; ok && sysThread.msg.Err != 0 {
			sysmsgErr = sysThread.msg.ConvertSysmsgErr()
		}
		s.sysmsgThreadsMu.RUnlock()
		if sysmsgErr != nil {
			log.BugTraceback(sysmsgErr)
			return false, false, hostarch.NoAccess, sysmsgErr
		}
		return false, false, hostarch.NoAccess, &platform.ContextError{
			Err:   fmt.Errorf("systrap unexpected death"),
			Errno: unix.ECHILD,
		}
	}

	// Copy register state locally.
	regs.PtraceRegs = ctx.shared.Regs
	s.retrieveArchSpecificState(ctx.shared, ac)
	c.needToPullFullState = true
	// We have a signal. We verify however, that the signal was
	// either delivered from the kernel or from this process. We
	// don't respect other signals.
	c.signalInfo = ctx.shared.SignalInfo
	if ctxState == sysmsg.ContextStateSyscallCanBePatched {
		ctxState = sysmsg.ContextStateSyscall
		shouldPatchSyscall = true
	}
	if ctxState == sysmsg.ContextStateSyscall || ctxState == sysmsg.ContextStateSyscallTrap {
		if maybePatchSignalInfo(regs, &c.signalInfo) {
			return false, false, hostarch.Execute, nil
		}
		updateSyscallRegs(regs, ctxState)
		return true, shouldPatchSyscall, hostarch.NoAccess, nil
	} else if ctxState != sysmsg.ContextStateFault {
		return false, false, hostarch.NoAccess, corruptedSharedMemoryErr(fmt.Sprintf("unknown context state: %v", ctxState))
	}

	// Only page faults carry an access type. Other SIGSEGVs, e.g. general
	// protection faults (SI_KERNEL), have unrelated bits in SigError.
	at = hostarch.NoAccess
	if c.signalInfo.Signo == int32(linux.SIGSEGV) &&
		(c.signalInfo.Code == linux.SEGV_MAPERR || c.signalInfo.Code == linux.SEGV_ACCERR) {
		at = sigErrorToAccessType(ctx.shared.SigError)
	}
	return false, false, at, nil
}

func (s *subprocess) waitOnState(ctx *sharedContext) error {
	if s.dead.Load() {
		return errDeadSubprocess
	}
	ctx.kicked = false
	slowPath := false
	if !s.contextQueue.fastPathEnabled() || atomic.LoadUint32(&s.contextQueue.numActiveThreads) == 0 {
		ctx.kicked = s.kickSysmsgThread()
	}
	for curState := ctx.state(); curState == sysmsg.ContextStateNone; curState = ctx.state() {
		if !slowPath {
			events := dispatcher.waitFor(ctx)
			if events&sharedContextKicked != 0 {
				if ctx.kicked {
					continue
				}
				if ctx.isAcked() {
					ctx.kicked = true
					continue
				}
				s.kickSysmsgThread()
				ctx.kicked = true
				continue
			}
			if events&sharedContextSlowPath != 0 {
				ctx.disableSentryFastPath()
				slowPath = true
				continue
			}
		} else {
			// If the context already received a handshake then it knows it's being
			// worked on.
			if !ctx.kicked && !ctx.isAcked() {
				ctx.kicked = s.kickSysmsgThread()
			}

			if err := ctx.sleepOnState(curState); err != nil {
				return err
			}
		}
	}

	ctx.recordLatency()
	ctx.resetLatencyMeasures()
	ctx.enableSentryFastPath()

	return nil
}

// canKickSysmsgThread returns true if a new thread can be kicked.
// The second return value is the expected number of threads after kicking a
// new one.
func (s *subprocess) canKickSysmsgThread() (bool, uint32) {
	if s.dead.Load() {
		return false, 0
	}
	// numActiveContexts and numActiveThreads can be changed from stub
	// threads that handles the contextQueue without any locks. The idea
	// here is that any stub thread that gets CPU time can make some
	// progress. In stub threads, we can use only spinlock-like
	// synchronizations, but they don't work well because a thread that
	// holds a lock can be preempted by another thread that is waiting for
	// the same lock.
	nrActiveThreads := atomic.LoadUint32(&s.contextQueue.numActiveThreads)
	nrThreadsToWakeup := atomic.LoadUint32(&s.contextQueue.numThreadsToWakeup)
	nrActiveContexts := atomic.LoadUint32(&s.contextQueue.numActiveContexts)

	nrActiveThreads += nrThreadsToWakeup + 1
	if nrActiveThreads > nrActiveContexts {
		// This can happen when one or more stub threads are
		// waiting for cpu time. The host probably has more
		// running tasks than a number of cpu-s.
		return false, nrActiveThreads
	}
	return true, nrActiveThreads
}

// kickSysmsgThread returns true if it was able to wake up or create a new sysmsg
// stub thread.
func (s *subprocess) kickSysmsgThread() bool {
	kick, _ := s.canKickSysmsgThread()
	if !kick {
		return false
	}

	s.kickSysmsgMu.Lock()
	kick, nrThreads := s.canKickSysmsgThread()
	if !kick {
		s.kickSysmsgMu.Unlock()
		return false
	}
	numTimesStubKicked.Increment()
	atomic.AddUint32(&s.contextQueue.numThreadsToWakeup, 1)
	if s.numSysmsgThreads+s.numFailedSysmsgWorkers < maxSysmsgThreads && s.numSysmsgThreads < int(nrThreads) {
		s.numSysmsgThreads++
		s.kickSysmsgMu.Unlock()
		if err := s.createReservedSysmsgWorker(); err != nil {
			log.Warningf("Unable to create a new stub thread: %s", err)
			if !errors.Is(err, errWorkerSetupTimeout) {
				s.kickSysmsgMu.Lock()
				s.numSysmsgThreads--
				s.kickSysmsgMu.Unlock()
			}
		}
	} else {
		s.kickSysmsgMu.Unlock()
	}
	s.contextQueue.wakeupSysmsgThread()

	return true
}

// syscall executes the given system call without handling interruptions.
func (s *subprocess) syscall(sysno uintptr, args ...arch.SyscallArgument) (uintptr, error) {
	var ret uintptr
	err := s.withAliveRLock(func() error {
		s.syscallThreadMu.Lock()
		defer s.syscallThreadMu.Unlock()
		r, err := s.syscallThread.syscall(sysno, args...)
		ret = r
		return err
	})
	return ret, err
}

// MapFile implements platform.AddressSpace.MapFile.
func (s *subprocess) MapFile(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool) error {
	fd, err := f.DataFD(fr)
	if err != nil {
		return err
	}
	var flags int
	if precommit {
		flags |= unix.MAP_POPULATE
	}
	_, err = s.syscall(
		unix.SYS_MMAP,
		arch.SyscallArgument{Value: uintptr(addr)},
		arch.SyscallArgument{Value: uintptr(fr.Length())},
		arch.SyscallArgument{Value: uintptr(at.Prot())},
		arch.SyscallArgument{Value: uintptr(flags | unix.MAP_SHARED | unix.MAP_FIXED)},
		arch.SyscallArgument{Value: uintptr(fd)},
		arch.SyscallArgument{Value: uintptr(fr.Start)})
	return err
}

// Unmap implements platform.AddressSpace.Unmap.
func (s *subprocess) Unmap(addr hostarch.Addr, length uint64) {
	err := s.unmapRange(addr, length)
	if err != nil && err != errDeadSubprocess {
		// We never expect this to happen.
		panic(fmt.Sprintf("munmap(%x, %x)) failed: %v", addr, length, err))
	}
}

func (s *subprocess) unmapRange(addr hostarch.Addr, length uint64) error {
	_, err := s.syscall(
		unix.SYS_MUNMAP,
		arch.SyscallArgument{Value: uintptr(addr)},
		arch.SyscallArgument{Value: uintptr(length)})
	return err
}

func (s *subprocess) PullFullState(c *platformContext, ac *arch.Context64) error {
	sc := c.sharedContext.Load()
	if !sc.isActiveInSubprocess(s) {
		panic("Attempted to PullFullState for context that is not used in subprocess")
	}
	saveFPState(sc, ac)
	return nil
}

var (
	sysmsgThreadPriorityOnce sync.Once
	sysmsgThreadPriority     int
)

// initSysmsgThreadPriority looks at the current priority of the process
// and updates `sysmsgThreadPriority` accordingly.
func initSysmsgThreadPriority() {
	sysmsgThreadPriorityOnce.Do(func() {
		prio, err := unix.Getpriority(unix.PRIO_PROCESS, 0)
		if err != nil {
			panic("unable to get current scheduling priority")
		}
		// Sysmsg threads are executed with a priority one lower than the Sentry.
		sysmsgThreadPriority = 20 - prio + 1
	})
}

// createSysmsgThread creates a new sysmsg thread.
// The thread starts processing any available context in the context queue.
func (s *subprocess) createSysmsgThread() error {
	return s.withAliveRLock(s.createSysmsgThreadLocked)
}

// failSysmsgThreadAfterStackMapped, when non-nil, is called by
// createSysmsgThreadLocked after the sysmsg stack is mapped into the stub.
// A non-nil return fails the creation as a real failure would. Tests use it
// to exercise the failed-stack path.
var failSysmsgThreadAfterStackMapped func() error

// failSysmsgThreadBeforeHandoff, when non-nil, injects a test failure
// before the worker sets PDEATHSIG and before request handoff.
var failSysmsgThreadBeforeHandoff func() error

// failSysmsgThreadBeforeStackMapped, when non-nil, is called by
// createSysmsgThreadLocked before the stub may map the stack.
// A non-nil return fails the creation. Tests use it to exercise the
// failed-thread path without a mapped stack.
var failSysmsgThreadBeforeStackMapped func() error

// +checklocksread:s.aliveMu
func (s *subprocess) createSysmsgThreadLocked() error {
	return s.requestSysmsgWorker(stubExitTimeout, false)
}

// createReservedSysmsgWorker requests a sysmsg worker with the caller's
// capacity reservation, which the tracer settles exactly once.
func (s *subprocess) createReservedSysmsgWorker() error {
	return s.withAliveRLock(func() error {
		return s.requestSysmsgWorker(stubExitTimeout, true)
	})
}

// requestSysmsgWorker asks the tracer to create a sysmsg worker and waits for
// its result for at most timeout. If reserved, the caller holds a worker
// capacity reservation that the tracer settles exactly once: a late success
// keeps it, a late failure releases it under kickSysmsgMu.
//
// The caller holds aliveMu for reading, as createSysmsgThreadLocked does.
func (s *subprocess) requestSysmsgWorker(timeout time.Duration, reserved bool) error {
	r := requestThread{done: make(chan error, 1), reserved: reserved}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case s.requests <- &r:
	case <-timer.C:
		return fmt.Errorf("waiting to request a sysmsg worker: %w", errDeadSubprocess)
	}
	select {
	case err := <-r.done:
		return err
	case <-timer.C:
		s.kickSysmsgMu.Lock()
		if r.settled {
			// The tracer finished first; account for its outcome.
			s.kickSysmsgMu.Unlock()
			return <-r.done
		}
		r.abandoned = true
		s.kickSysmsgMu.Unlock()
		return fmt.Errorf("waiting for sysmsg worker setup: %w", errWorkerSetupTimeout)
	}
}

func (s *subprocess) configureSysmsgWorker(p *thread) error {
	var mappedStack memmap.FileRange
	var success, haveStackID bool
	defer func() {
		if success {
			return
		}
		if haveStackID && mappedStack.Length() == 0 {
			s.sysmsgStackPool.Put(p.sysmsgStackID)
		}
		s.retainFailedSysmsgWorker(p, mappedStack)
	}()
	id, ok := s.sysmsgStackPool.Get()
	if !ok {
		return fmt.Errorf("unable to allocate a sysmsg stub thread")
	}
	p.sysmsgStackID = id
	haveStackID = true

	// Allocate a new stack for the BPF process.
	opts := pgalloc.AllocOpts{
		Kind: usage.System,
		Dir:  pgalloc.TopDown,
	}
	fr, err := s.memoryFile.Allocate(uint64(sysmsg.PerThreadSharedStackSize), opts)
	if err != nil {
		return fmt.Errorf("failed to allocate a new stack: %w", err)
	}
	defer func() {
		if success {
			return
		}
		if mappedStack.Length() != 0 {
			p.Warningf("The stub may still map the sysmsg stack, keeping %v and stack ID %d out of use", fr, p.sysmsgStackID)
			return
		}
		s.memoryFile.DecRef(fr)
	}()
	sysThread := &sysmsgThread{
		thread:     p,
		subproc:    s,
		stackRange: fr,
	}
	// Use the sysmsgStackID as a handle on this thread instead of host tid in
	// order to be able to reliably specify invalidThreadID.
	threadID := uint32(p.sysmsgStackID)

	// Map the stack into the sentry.
	sentryStackAddr, errno := hostsyscall.RawSyscall6(
		unix.SYS_MMAP,
		0,
		sysmsg.PerThreadSharedStackSize,
		unix.PROT_WRITE|unix.PROT_READ,
		unix.MAP_SHARED|unix.MAP_FILE,
		uintptr(s.memoryFile.FD()), uintptr(fr.Start))
	if errno != 0 {
		return fmt.Errorf("mmap failed: %w", errno)
	}
	defer func() {
		if !success {
			unmapFromSentry(sentryStackAddr, sysmsg.PerThreadSharedStackSize)
		}
	}()

	// Before installing the stub syscall filters, we need to call a few
	// system calls (e.g. sigaltstack, sigaction) which have in-memory
	// arguments.  We need to prevent changing these parameters by other
	// stub threads, so lets map the future BPF stack as read-only and
	// fill syscall arguments from the Sentry.
	sysmsgStackAddr := sysThread.sysmsgPerThreadMemAddr() + sysmsg.PerThreadSharedStackOffset
	if failSysmsgThreadBeforeStackMapped != nil {
		if err := failSysmsgThreadBeforeStackMapped(); err != nil {
			return err
		}
	}
	// mapStack can fail after the stub mapped the stack, for example when
	// the Sentry cannot read the result of the mmap.
	mappedStack = fr
	err = sysThread.mapStack(sysmsgStackAddr, true)
	if err != nil {
		return fmt.Errorf("mmap failed: %w", err)
	}
	if failSysmsgThreadAfterStackMapped != nil {
		if err := failSysmsgThreadAfterStackMapped(); err != nil {
			return err
		}
	}

	if err := sysThread.init(sentryStackAddr, sysmsgStackAddr); err != nil {
		return err
	}

	// Map the stack into the BPF process.
	err = sysThread.mapStack(sysmsgStackAddr, false)
	if err != nil {
		return fmt.Errorf("mmap failed: %w", err)
	}

	// Map the stack into the BPF process.
	privateStackAddr := sysThread.sysmsgPerThreadMemAddr() + sysmsg.PerThreadPrivateStackOffset
	err = sysThread.mapPrivateStack(privateStackAddr, sysmsg.PerThreadPrivateStackSize)
	if err != nil {
		return fmt.Errorf("mmap failed: %w", err)
	}

	msgSelf := uint64(sysmsgStackAddr + sysmsg.MsgOffsetFromSharedStack)
	sysThread.setMsg(sysmsg.StackAddrToMsg(sentryStackAddr))
	sysThread.msg.Init(threadID)
	sysThread.msg.Self = msgSelf
	sysThread.msg.SyshandlerStack = uint64(sysmsg.StackAddrToSyshandlerStack(sysThread.sysmsgPerThreadMemAddr()))
	sysThread.msg.Syshandler = uint64(stubSysmsgStart + uintptr(sysmsg.Sighandler_blob_offset____export_syshandler))

	sysThread.msg.State.Set(sysmsg.ThreadStateInitializing)

	if err := unix.Setpriority(unix.PRIO_PROCESS, int(p.tid), sysmsgThreadPriority); err != nil {
		log.Warningf("Unable to change priority of a stub thread: %s", err)
	}

	// Install a pre-compiled seccomp rules for the BPF process.
	_, err = p.syscallIgnoreInterrupt(&p.initRegs, seccomp.SYS_SECCOMP,
		arch.SyscallArgument{Value: uintptr(linux.SECCOMP_SET_MODE_FILTER)},
		arch.SyscallArgument{Value: uintptr(0)},
		arch.SyscallArgument{Value: stubSysmsgRules})
	if err != nil {
		return fmt.Errorf("seccomp failed: %w", err)
	}

	// Prepare to start the BPF process.
	tregs := &arch.Registers{}
	s.resetSysemuRegs(tregs)
	setArchSpecificRegs(msgSelf, tregs)
	if err := p.setRegs(tregs); err != nil {
		return fmt.Errorf("ptrace set regs failed: %w", err)
	}
	// Send a fake event to stop the BPF process so that it enters the sighandler.
	if e := hostsyscall.RawSyscallErrno(unix.SYS_TGKILL, uintptr(sysThread.thread.tgid), uintptr(sysThread.thread.tid), uintptr(unix.SIGSEGV)); e != 0 {
		return fmt.Errorf("tkill failed: %w", e)
	}
	// Skip SIGSTOP.
	if e := hostsyscall.RawSyscallErrno(unix.SYS_TGKILL, uintptr(p.tgid), uintptr(p.tid), uintptr(unix.SIGCONT)); e != 0 {
		return fmt.Errorf("tkill failed: %w", e)
	}
	s.sysmsgThreadsMu.Lock()
	s.sysmsgThreads[threadID] = sysThread
	s.sysmsgThreadsMu.Unlock()

	// Resume the BPF process.
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_PTRACE, unix.PTRACE_DETACH, uintptr(p.tid), 0); errno != 0 {
		s.sysmsgThreadsMu.Lock()
		delete(s.sysmsgThreads, threadID)
		s.sysmsgThreadsMu.Unlock()
		return fmt.Errorf("can't detach new clone: %w", errno)
	}

	success = true
	return nil
}

// PreFork implements platform.AddressSpace.PreFork.
// We need to take the usertrap lock to be sure that fork() will not be in the
// middle of applying a binary patch.
func (s *subprocess) PreFork() {
	s.usertrap.PreFork()
}

// PostFork implements platform.AddressSpace.PostFork.
func (s *subprocess) PostFork() {
	s.usertrap.PostFork() // +checklocksforce: PreFork acquires, above.
}

// PrepareForPtrace implements platform.AddressSpace.PrepareForPtrace.
func (s *subprocess) PrepareForPtrace(ctx pkgcontext.Context, mm platform.MemoryManager) error {
	if err := s.usertrap.UnpatchSyscalls(ctx, mm); err != nil {
		ctx.Warningf("Killing subprocess after failing to unpatch syscalls for ptrace: %v", err)
		s.kill()
		return err
	}
	return nil
}

// UserModifiedGS implements platform.AddressSpace.UserModifiedGS.
func (s *subprocess) UserModifiedGS(ctx pkgcontext.Context, mm platform.MemoryManager) error {
	if s.usertrap == nil || s.usertrap.Disabled() {
		return nil
	}

	if err := s.usertrap.UnpatchSyscalls(ctx, mm); err != nil {
		ctx.Warningf("Killing subprocess after failing to unpatch syscalls after GS modification: %v", err)
		s.kill()
		return err
	}

	return nil
}

// activateContext activates the context in this subprocess.
// No-op if the context is already active within the subprocess; if not,
// deactivates it from its last subprocess.
func (s *subprocess) activateContext(c *platformContext) error {
	if !c.sharedContext.Load().isActiveInSubprocess(s) {
		if sc := c.sharedContext.Swap(nil); sc != nil {
			sc.release()
		}

		shared, err := s.getSharedContext()
		if err != nil {
			return err
		}
		c.sharedContext.Store(shared)
	}
	return nil
}
