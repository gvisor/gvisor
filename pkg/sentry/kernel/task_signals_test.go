// Copyright 2024 The gVisor Authors.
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

package kernel

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/waiter"
)

// TestInitSignalDiscarded verifies the discard rule that keeps a PID namespace's
// init process alive under Linux SIGNAL_UNKILLABLE semantics
// (kernel/signal.c:sig_task_ignored(), pid_namespaces(7)).
func TestInitSignalDiscarded(t *testing.T) {
	dflAct := linux.SigAction{Handler: linux.SIG_DFL}
	ignAct := linux.SigAction{Handler: linux.SIG_IGN}
	handlerAct := linux.SigAction{Handler: 0x1000} // arbitrary user handler

	for _, tc := range []struct {
		name   string
		sig    linux.Signal
		act    linux.SigAction
		forced bool
		want   bool
	}{
		// In-sandbox (forced == false): SIGNAL_UNKILLABLE semantics.
		// SIGKILL/SIGSTOP and default-fatal signals with no handler are
		// discarded, but an installed handler receives the signal.
		{"sigkill from peer", linux.SIGKILL, dflAct, false, true},
		{"sigstop from peer", linux.SIGSTOP, dflAct, false, true},
		{"sigterm default peer", linux.SIGTERM, dflAct, false, true},
		{"sigtstp default peer (stop)", linux.SIGTSTP, dflAct, false, true},
		{"sigterm handler peer", linux.SIGTERM, handlerAct, false, false},
		{"sigquit handler peer (core)", linux.SIGQUIT, handlerAct, false, false},
		{"sigterm ignored peer", linux.SIGTERM, ignAct, false, true},
		// Non-fatal-by-default signals are still always delivered.
		{"sigchld default peer", linux.SIGCHLD, dflAct, false, false},
		{"sigwinch handler peer", linux.SIGWINCH, handlerAct, false, false},

		// Out-of-sandbox (forced == true): Linux semantics.
		// SIGKILL/SIGSTOP are delivered so the control plane can tear the
		// sandbox down.
		{"sigkill forced", linux.SIGKILL, dflAct, true, false},
		{"sigstop forced", linux.SIGSTOP, dflAct, true, false},
		// Other fatal signals are force-delivered only to an installed handler;
		// with the default disposition they are discarded (Linux force-delivers
		// only sig_kernel_only signals).
		{"sigterm handler forced", linux.SIGTERM, handlerAct, true, false},
		{"sigterm default forced", linux.SIGTERM, dflAct, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := initSignalDiscarded(tc.sig, tc.act, tc.forced); got != tc.want {
				t.Errorf("initSignalDiscarded(%d, handler=%#x, forced=%t) = %t, want %t",
					tc.sig, tc.act.Handler, tc.forced, got, tc.want)
			}
		})
	}
}

// TestSignalForcedFrom verifies that a signal is forced exactly when its sender
// has no ID in the target's PID namespace (kernel/signal.c:__send_signal_locked()).
func TestSignalForcedFrom(t *testing.T) {
	root := &PIDNamespace{}
	child := &PIDNamespace{parent: root}
	sibling := &PIDNamespace{parent: root}
	grandchild := &PIDNamespace{parent: child}
	tg := &ThreadGroup{}
	tg.pidns = child
	taskIn := func(ns *PIDNamespace) *Task {
		task := &Task{}
		task.tg = &ThreadGroup{}
		task.tg.pidns = ns
		return task
	}

	for _, tc := range []struct {
		name   string
		sender *Task
		want   bool
	}{
		{"peer in the same namespace", taskIn(child), false},
		{"descendant namespace", taskIn(grandchild), false},
		{"ancestor namespace", taskIn(root), true},
		{"sibling namespace", taskIn(sibling), true},
		{"sentry itself", nil, true},
	} {
		if got := tg.signalForcedFrom(tc.sender); got != tc.want {
			t.Errorf("%s: signalForcedFrom = %t, want %t", tc.name, got, tc.want)
		}
	}
}

// fakeCgroup2FS is a minimal Cgroup2FS double for tests that construct a bare
// *Kernel without going through Kernel.Init(). It lets
// sendSignalTimerLocked's t.k.Cgroup2FS().EverMounted() call return false
// instead of dereferencing the nil k.cgroupRegistry.v2fs that a real Init()
// would otherwise have set up. Every other embedded method is unimplemented
// (nil) and would panic if called, but EverMounted() returning false means
// sendSignalTimerLocked never calls any of them.
type fakeCgroup2FS struct {
	vfs.FilesystemImpl
	Cgroup2FS
}

func (fakeCgroup2FS) EverMounted() bool { return false }

// sharedFakeRegistry backs Kernel.cgroupRegistry for tests below that
// construct a bare *Kernel. It's read-only (EverMounted() always returns
// false), so sharing one instance across sub-tests is safe.
var sharedFakeRegistry = func() *CgroupRegistry {
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(context.Background()); err != nil {
		panic(err)
	}
	fs := &vfs.Filesystem{}
	fs.Init(vfsObj, nil /* fsType, never queried */, fakeCgroup2FS{})
	return &CgroupRegistry{v2fs: fs}
}()

// newSignalTestTask returns a task in tg that was already notified of a
// signal, so that a queued signal stays in its pending set without reaching
// the task's unset platform context.
func newSignalTestTask(k *Kernel, tg *ThreadGroup) *Task {
	task := &Task{}
	task.k = k
	task.tg = tg
	prefix := ""
	task.logPrefix.Store(&prefix)
	task.interruptChan = make(chan struct{}, 1)
	task.signalNotified = true
	return task
}

// newInitTestTask returns a task whose thread group is the init process of
// its PID namespace, under the given policy.
func newInitTestTask(policy SignalUnkillablePolicy) *Task {
	tg := &ThreadGroup{
		signalHandlers: NewSignalHandlers(),
	}
	tg.pidWithinNS.Store(int32(initTID))
	tg.signalUnkillable.Store(true)
	k := &Kernel{signalUnkillable: policy}
	k.cgroupRegistry = sharedFakeRegistry
	return newSignalTestTask(k, tg)
}

// TestSendSignalToInit verifies that sendSignalTimerLocked queues or discards
// signals sent to a PID namespace's init process as Linux does
// (kernel/signal.c:sig_ignored()).
func TestSendSignalToInit(t *testing.T) {
	handlerAct := linux.SigAction{Handler: 0x1000} // arbitrary user handler

	for _, tc := range []struct {
		name       string
		policy     SignalUnkillablePolicy
		nonInit    bool
		traced     bool
		handled    bool
		blocked    bool
		sig        linux.Signal
		code       int32
		forced     bool
		wantQueued bool
	}{
		{name: "peer SIGKILL discarded", policy: SignalUnkillableLinux, sig: linux.SIGKILL, code: linux.SI_USER},
		{name: "peer SIGSTOP discarded", policy: SignalUnkillableLinux, sig: linux.SIGSTOP, code: linux.SI_USER},
		{name: "peer unhandled SIGTERM discarded", policy: SignalUnkillableLinux, sig: linux.SIGTERM, code: linux.SI_USER},
		{name: "SI_KERNEL code does not force", policy: SignalUnkillableLinux, sig: linux.SIGKILL, code: linux.SI_KERNEL},
		{name: "SI_QUEUE with PID 0 does not force", policy: SignalUnkillableLinux, sig: linux.SIGKILL, code: linux.SI_QUEUE},
		{name: "SI_TIMER does not force", policy: SignalUnkillableLinux, sig: linux.SIGKILL, code: linux.SI_TIMER},
		{name: "forced SIGKILL queued", policy: SignalUnkillableLinux, sig: linux.SIGKILL, code: linux.SI_USER, forced: true, wantQueued: true},
		{name: "forced SIGSTOP queued", policy: SignalUnkillableLinux, sig: linux.SIGSTOP, code: linux.SI_USER, forced: true, wantQueued: true},
		{name: "forced unhandled SIGTERM discarded", policy: SignalUnkillableLinux, sig: linux.SIGTERM, code: linux.SI_USER, forced: true},
		{name: "peer handled SIGTERM queued", policy: SignalUnkillableLinux, handled: true, sig: linux.SIGTERM, code: linux.SI_USER, wantQueued: true},
		{name: "peer blocked SIGTERM queued", policy: SignalUnkillableLinux, blocked: true, sig: linux.SIGTERM, code: linux.SI_USER, wantQueued: true},
		{name: "traced init discards peer SIGKILL", policy: SignalUnkillableLinux, traced: true, sig: linux.SIGKILL, code: linux.SI_USER},
		{name: "traced init queues peer SIGTERM", policy: SignalUnkillableLinux, traced: true, sig: linux.SIGTERM, code: linux.SI_USER, wantQueued: true},
		{name: "traced init queues forced SIGSTOP", policy: SignalUnkillableLinux, traced: true, sig: linux.SIGSTOP, code: linux.SI_USER, forced: true, wantQueued: true},
		{name: "policy none queues peer SIGKILL", policy: SignalUnkillableNone, sig: linux.SIGKILL, code: linux.SI_USER, wantQueued: true},
		{name: "non-init queues peer SIGKILL", policy: SignalUnkillableLinux, nonInit: true, sig: linux.SIGKILL, code: linux.SI_USER, wantQueued: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := newInitTestTask(tc.policy)
			if tc.nonInit {
				task.tg.pidWithinNS.Store(2)
				task.tg.signalUnkillable.Store(false)
			}
			if tc.traced {
				task.ptraceTracer.Store(&Task{})
			}
			if tc.handled {
				task.tg.signalHandlers.mu.Lock()
				task.tg.signalHandlers.actions[tc.sig] = handlerAct
				task.tg.signalHandlers.mu.Unlock()
			}
			if tc.blocked {
				task.signalMask.Store(uint64(linux.SignalSetOf(tc.sig)))
			}
			info := &linux.SignalInfo{Signo: int32(tc.sig), Code: tc.code}
			if tc.code == linux.SI_USER {
				info.SetPID(2)
			}
			timer := &IntervalTimer{}
			task.tg.signalHandlers.mu.Lock()
			err := task.sendSignalTimerLocked(info, false /* group */, tc.forced, timer)
			task.tg.signalHandlers.mu.Unlock()
			if err != nil {
				t.Fatalf("sendSignalTimerLocked: %v", err)
			}
			queued := task.pendingSignals.pendingSet.Load() != 0
			if queued != tc.wantQueued {
				t.Errorf("signal queued = %t, want %t", queued, tc.wantQueued)
			}
			wantOverrun := uint64(0)
			if !tc.wantQueued {
				wantOverrun = 1
			}
			if timer.overrunCur != wantOverrun {
				t.Errorf("timer.overrunCur = %d, want %d", timer.overrunCur, wantOverrun)
			}
			if tc.sig == linux.SIGKILL && !tc.wantQueued && task.tg.exiting {
				t.Errorf("discarded SIGKILL marked the thread group as exiting")
			}
		})
	}
}

// TestInitSignalDropped verifies the dequeue-time rule that keeps a PID
// namespace's init process alive under Linux SIGNAL_UNKILLABLE semantics
// (kernel/signal.c:get_signal()).
func TestInitSignalDropped(t *testing.T) {
	dflAct := linux.SigAction{Handler: linux.SIG_DFL}
	handlerAct := linux.SigAction{Handler: 0x1000} // arbitrary user handler

	for _, tc := range []struct {
		name    string
		policy  SignalUnkillablePolicy
		nonInit bool
		sig     linux.Signal
		act     linux.SigAction
		want    bool
	}{
		{name: "unhandled SIGTERM dropped", policy: SignalUnkillableLinux, sig: linux.SIGTERM, act: dflAct, want: true},
		{name: "unhandled SIGSEGV dropped", policy: SignalUnkillableLinux, sig: linux.SIGSEGV, act: dflAct, want: true},
		{name: "unhandled SIGTSTP dropped", policy: SignalUnkillableLinux, sig: linux.SIGTSTP, act: dflAct, want: true},
		{name: "handled SIGTERM delivered", policy: SignalUnkillableLinux, sig: linux.SIGTERM, act: handlerAct, want: false},
		{name: "SIGKILL kills", policy: SignalUnkillableLinux, sig: linux.SIGKILL, act: dflAct, want: false},
		{name: "SIGSTOP stops", policy: SignalUnkillableLinux, sig: linux.SIGSTOP, act: dflAct, want: false},
		{name: "policy none delivers", policy: SignalUnkillableNone, sig: linux.SIGTERM, act: dflAct, want: false},
		{name: "non-init delivers", policy: SignalUnkillableLinux, nonInit: true, sig: linux.SIGTERM, act: dflAct, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := newInitTestTask(tc.policy)
			if tc.nonInit {
				task.tg.pidWithinNS.Store(2)
				task.tg.signalUnkillable.Store(false)
			}
			if got := task.initSignalDropped(tc.sig, tc.act); got != tc.want {
				t.Errorf("initSignalDropped(%v, %+v) = %t, want %t", tc.sig, tc.act, got, tc.want)
			}
		})
	}
}

// TestForceSignalOnInit verifies that a forced signal that will take its
// default action makes an init process killable again
// (kernel/signal.c:force_sig_info_to_task()), so that a faulting init exits.
func TestForceSignalOnInit(t *testing.T) {
	handlerAct := linux.SigAction{Handler: 0x1000} // arbitrary user handler

	for _, tc := range []struct {
		name           string
		traced         bool
		handled        bool
		blocked        bool
		unconditional  bool
		wantUnkillable bool
	}{
		{name: "default action clears", wantUnkillable: false},
		{name: "blocked default action clears", blocked: true, wantUnkillable: false},
		{name: "handler keeps", handled: true, wantUnkillable: true},
		{name: "blocked handler clears", handled: true, blocked: true, wantUnkillable: false},
		{name: "traced keeps", traced: true, wantUnkillable: true},
		{name: "traced unconditional keeps", traced: true, unconditional: true, wantUnkillable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := newInitTestTask(SignalUnkillableLinux)
			if tc.traced {
				task.ptraceTracer.Store(&Task{})
			}
			if tc.handled {
				task.tg.signalHandlers.mu.Lock()
				task.tg.signalHandlers.actions[linux.SIGSEGV] = handlerAct
				task.tg.signalHandlers.mu.Unlock()
			}
			if tc.blocked {
				task.signalMask.Store(uint64(linux.SignalSetOf(linux.SIGSEGV)))
			}
			task.tg.signalHandlers.mu.Lock()
			task.forceSignalLocked(linux.SIGSEGV, tc.unconditional)
			task.tg.signalHandlers.mu.Unlock()
			if got := task.tg.signalUnkillable.Load(); got != tc.wantUnkillable {
				t.Fatalf("signalUnkillable = %t, want %t", got, tc.wantUnkillable)
			}
			if err := task.SendSignal(SignalInfoPriv(linux.SIGSEGV)); err != nil {
				t.Fatalf("SendSignal: %v", err)
			}
			if task.pendingSignals.pendingSet.Load() == 0 {
				t.Errorf("SIGSEGV was discarded after forceSignalLocked, want queued")
			}
			task.tg.signalHandlers.mu.Lock()
			act := task.tg.signalHandlers.actions[linux.SIGSEGV]
			task.tg.signalHandlers.mu.Unlock()
			if !tc.traced && !tc.handled && tc.wantUnkillable == false && task.initSignalDropped(linux.SIGSEGV, act) {
				t.Errorf("SIGSEGV would be dropped at delivery after forceSignalLocked")
			}
		})
	}
}

func TestDumpGoroutinesSignal(t *testing.T) {
	// When DumpGoroutinesSignal is set, external signal should dump goroutines
	// and be consumed without forwarding to globalInit.
	{
		k := &Kernel{dumpGoroutinesSignal: linux.SIGUSR1}
		// If it were forwarded, with globalInit == nil it would panic.
		// Since it is consumed, sendExternalSignal returns cleanly.
		k.sendExternalSignal(&linux.SignalInfo{Signo: int32(linux.SIGUSR1)}, "test")
	}

	// When DumpGoroutinesSignal is 0 (disabled), external SIGUSR1 should be forwarded
	// to globalInit.
	{
		k := &Kernel{dumpGoroutinesSignal: 0}
		k.cgroupRegistry = sharedFakeRegistry
		taskSet := &TaskSet{}
		pidns := &PIDNamespace{owner: taskSet}
		initTG := &ThreadGroup{
			signalHandlers: NewSignalHandlers(),
		}
		initTG.pidns = pidns
		initTG.pidWithinNS.Store(int32(initTID))
		task := &Task{k: k}
		task.tg = initTG
		initTG.leader = task
		prefix := ""
		task.logPrefix.Store(&prefix)
		task.signalMask.Store(^uint64(0))
		k.globalInit = initTG

		k.sendExternalSignal(&linux.SignalInfo{Signo: int32(linux.SIGUSR1)}, "test")
		if task.pendingSignals.pendingSet.Load() == 0 && initTG.pendingSignals.pendingSet.Load() == 0 {
			t.Errorf("SIGUSR1 was not delivered to globalInit when dumpGoroutinesSignal is 0")
		}
	}
}

// countingPlatformContext is a platform.Context that counts calls to
// Interrupt.
type countingPlatformContext struct {
	platform.Context
	interrupts int
}

// Interrupt implements platform.Context.Interrupt.
func (c *countingPlatformContext) Interrupt() {
	c.interrupts++
}

// TestSendSignalReceivers tests which task receives a signal sent to a thread
// group, and whether the signal kills the thread group, for task states that
// syscall tests cannot produce reliably.
func TestSendSignalReceivers(t *testing.T) {
	const handler = 0x1000
	type taskState struct {
		// notified is true if the task was interrupted to handle another
		// signal, and has not yet handled it.
		notified         bool
		groupStopPending bool
		state            TaskGoroutineState
		stop             TaskStop
		blocked          bool
		// exiting is true if the task has entered the exit path.
		exiting bool
		traced  bool
		// sigtimedwait is true if the task waits for the signal in
		// sigtimedwait(2), and blocks it otherwise.
		sigtimedwait bool
	}
	for _, tc := range []struct {
		name    string
		sig     linux.Signal
		handler uintptr
		// init is true if the thread group is an unkillable init process.
		init bool
		// tgExiting is true if the thread group is already exiting.
		tgExiting bool
		// tasks are the tasks in the thread group. The signal is sent to
		// the first task.
		tasks []taskState
		// If signalTarget is not 0, it is the index of the task at which
		// the search for a receiver of a group signal starts.
		signalTarget int
		// If signalTargetIsSender is true, the search starts at the first
		// task.
		signalTargetIsSender bool
		// If reaped is not 0, it is the index of a task that is reaped
		// after signalTarget is set and before the signal is sent.
		reaped int
		// wantReceiver is the index of the task that is the receiver of a
		// signal that kills the thread group, or -1 if the signal does
		// not kill the thread group.
		wantReceiver int
		// wantNotified is the index of the task that is notified of a
		// signal that does not kill the thread group, or -1 if no task is
		// notified.
		wantNotified int
	}{
		{
			name:         "blocked task",
			sig:          linux.SIGTERM,
			tasks:        []taskState{{state: TaskGoroutineBlockedInterruptible}},
			wantReceiver: 0,
		},
		{
			name:         "notified running task",
			sig:          linux.SIGTERM,
			tasks:        []taskState{{notified: true, state: TaskGoroutineRunningSys}},
			wantReceiver: 0,
		},
		{
			name:         "notified blocked task",
			sig:          linux.SIGTERM,
			tasks:        []taskState{{notified: true, state: TaskGoroutineBlockedInterruptible}},
			wantReceiver: -1,
			wantNotified: -1,
		},
		{
			name: "notified blocked target, idle sibling",
			sig:  linux.SIGTERM,
			tasks: []taskState{
				{notified: true, state: TaskGoroutineBlockedInterruptible},
				{state: TaskGoroutineBlockedInterruptible},
			},
			wantReceiver: 1,
		},
		{
			name:    "handled signal, notified blocked target, idle sibling",
			sig:     linux.SIGUSR1,
			handler: handler,
			tasks: []taskState{
				{notified: true, state: TaskGoroutineBlockedInterruptible},
				{state: TaskGoroutineBlockedInterruptible},
			},
			wantReceiver: -1,
			wantNotified: 1,
		},
		{
			name:         "blocked task with group stop pending",
			sig:          linux.SIGTERM,
			tasks:        []taskState{{state: TaskGoroutineBlockedInterruptible, groupStopPending: true}},
			wantReceiver: -1,
			wantNotified: -1,
		},
		{
			name:         "group-stopped task",
			sig:          linux.SIGTERM,
			tasks:        []taskState{{state: TaskGoroutineStopped, stop: (*groupStop)(nil)}},
			wantReceiver: -1,
			wantNotified: -1,
		},
		{
			name:         "ptrace-stopped task",
			sig:          linux.SIGTERM,
			tasks:        []taskState{{state: TaskGoroutineStopped, stop: &ptraceStop{}}},
			wantReceiver: -1,
			wantNotified: -1,
		},
		{
			name:         "frozen task",
			sig:          linux.SIGTERM,
			tasks:        []taskState{{state: TaskGoroutineStopped, stop: (*frozenStop)(nil)}},
			wantReceiver: 0,
		},
		{
			name:         "vfork parent",
			sig:          linux.SIGTERM,
			tasks:        []taskState{{state: TaskGoroutineStopped, stop: (*vforkStop)(nil)}},
			wantReceiver: 0,
		},
		{
			name:         "notified vfork parent",
			sig:          linux.SIGTERM,
			tasks:        []taskState{{notified: true, state: TaskGoroutineStopped, stop: (*vforkStop)(nil)}},
			wantReceiver: -1,
			wantNotified: -1,
		},
		{
			name:         "handled signal",
			sig:          linux.SIGTERM,
			handler:      handler,
			tasks:        []taskState{{state: TaskGoroutineRunningApp}},
			wantReceiver: -1,
			wantNotified: 0,
		},
		{
			name:         "core dump signal",
			sig:          linux.SIGQUIT,
			tasks:        []taskState{{state: TaskGoroutineRunningApp}},
			wantReceiver: -1,
			wantNotified: 0,
		},
		{
			name:         "real-time signal",
			sig:          linux.Signal(linux.FirstRTSignal),
			tasks:        []taskState{{state: TaskGoroutineRunningApp}},
			wantReceiver: 0,
		},
		{
			name:         "thread group exiting",
			sig:          linux.SIGTERM,
			tgExiting:    true,
			tasks:        []taskState{{state: TaskGoroutineRunningApp}},
			wantReceiver: -1,
			wantNotified: 0,
		},
		{
			name: "unkillable init, blocked by target",
			sig:  linux.SIGTERM,
			init: true,
			tasks: []taskState{
				{state: TaskGoroutineRunningApp, blocked: true},
				{state: TaskGoroutineRunningApp},
			},
			wantReceiver: -1,
			wantNotified: 1,
		},
		{
			name:         "waiter in sigtimedwait",
			sig:          linux.SIGTERM,
			tasks:        []taskState{{state: TaskGoroutineBlockedInterruptible, sigtimedwait: true}},
			wantReceiver: -1,
			wantNotified: 0,
		},
		{
			name: "traced target",
			sig:  linux.SIGTERM,
			tasks: []taskState{
				{state: TaskGoroutineRunningApp, traced: true},
				{state: TaskGoroutineRunningApp},
			},
			wantReceiver: -1,
			wantNotified: 0,
		},
		{
			name: "group signal blocked by target, traced sibling",
			sig:  linux.SIGTERM,
			tasks: []taskState{
				{state: TaskGoroutineRunningApp, blocked: true},
				{state: TaskGoroutineRunningApp, traced: true},
			},
			wantReceiver: 1,
		},
		{
			name: "group signal blocked by target, exiting sibling",
			sig:  linux.SIGTERM,
			tasks: []taskState{
				{state: TaskGoroutineRunningApp, blocked: true},
				{state: TaskGoroutineRunningApp, exiting: true},
				{state: TaskGoroutineRunningApp},
			},
			wantReceiver: 2,
		},
		{
			name: "group signal blocked by target, search wraps around",
			sig:  linux.SIGTERM,
			tasks: []taskState{
				{state: TaskGoroutineRunningApp, blocked: true},
				{state: TaskGoroutineRunningApp},
				{state: TaskGoroutineRunningApp, blocked: true},
			},
			signalTarget: 2,
			wantReceiver: 1,
		},
		{
			name:    "handled group signal blocked by target, search starts at target",
			sig:     linux.SIGTERM,
			handler: handler,
			tasks: []taskState{
				{state: TaskGoroutineRunningApp, blocked: true},
				{state: TaskGoroutineRunningApp, blocked: true},
				{state: TaskGoroutineRunningApp},
			},
			signalTargetIsSender: true,
			wantReceiver:         -1,
			wantNotified:         2,
		},
		{
			name: "group signal blocked by target, last task reaped",
			sig:  linux.SIGTERM,
			tasks: []taskState{
				{state: TaskGoroutineRunningApp, blocked: true},
				{state: TaskGoroutineRunningApp},
				{state: TaskGoroutineRunningApp},
			},
			signalTarget: 2,
			reaped:       2,
			wantReceiver: 1,
		},
		{
			name:         "exiting task",
			sig:          linux.SIGTERM,
			tasks:        []taskState{{state: TaskGoroutineRunningSys, exiting: true}},
			wantReceiver: -1,
			wantNotified: -1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &Kernel{}
			k.cgroupRegistry = sharedFakeRegistry
			tg := &ThreadGroup{
				pidns:          &PIDNamespace{owner: &TaskSet{}},
				signalHandlers: NewSignalHandlers(),
			}
			tg.exiting = tc.tgExiting
			if tc.init {
				k.signalUnkillable = SignalUnkillableLinux
				tg.pidWithinNS.Store(int32(initTID))
				tg.signalUnkillable.Store(true)
			}
			tasks := make([]*Task, len(tc.tasks))
			contexts := make([]*countingPlatformContext, len(tc.tasks))
			for i, ts := range tc.tasks {
				task := newSignalTestTask(k, tg)
				task.tg.signalHandlers.mu.Lock()
				task.signalNotified = ts.notified
				if ts.sigtimedwait {
					task.realSignalMask = linux.SignalSetOf(tc.sig)
				}
				task.tg.signalHandlers.mu.Unlock()
				contexts[i] = &countingPlatformContext{}
				task.p = contexts[i]
				task.gostate.Store(uint64(ts.state))
				task.groupStopPending = ts.groupStopPending
				if ts.blocked {
					task.signalMask.Store(uint64(linux.SignalSetOf(tc.sig)))
				}
				if ts.exiting {
					// The exit path blocks all signals.
					task.signalMask.Store(^uint64(0))
				}
				if ts.traced {
					task.ptraceTracer.Store(&Task{})
				}
				if stop := ts.stop; stop != nil {
					task.beginInternalStop(stop)
				}
				tg.tasks.PushBack(task)
				tg.tasksCount++
				tasks[i] = task
			}
			if tc.signalTarget != 0 {
				tg.signalTarget = tasks[tc.signalTarget]
			}
			if tc.signalTargetIsSender {
				tg.signalTarget = tasks[0]
			}
			// A signalfd made by the last task is notified of every
			// signal that is queued, whichever task receives it.
			entry, signalfdCh := waiter.NewChannelEntry(waiter.EventMask(linux.MakeSignalSet(tc.sig)))
			tasks[len(tasks)-1].SignalRegister(&entry)
			sender := tasks[0]
			sender.tg.pidns.owner.mu.Lock()
			defer sender.tg.pidns.owner.mu.Unlock()
			sender.tg.signalHandlers.mu.Lock()
			defer sender.tg.signalHandlers.mu.Unlock()
			if tc.reaped != 0 {
				sender.tg.removeTaskLocked(tasks[tc.reaped])
			}
			wantSignalTarget := tg.signalTarget
			sender.tg.signalHandlers.actions[tc.sig] = linux.SigAction{Handler: uint64(tc.handler)}
			info := &linux.SignalInfo{Signo: int32(tc.sig), Code: linux.SI_USER}
			if err := sender.sendSignalTimerLocked(info, true /* group */, false /* forced */, nil /* timer */); err != nil {
				t.Fatalf("sendSignalTimerLocked: %v", err)
			}
			if len(signalfdCh) != 1 {
				t.Errorf("signalfd not notified")
			}
			wantKilled := tc.wantReceiver >= 0
			if killed := sender.tg.exiting && !tc.tgExiting; killed != wantKilled {
				t.Errorf("thread group killed = %t, want %t", killed, wantKilled)
			}
			for i, task := range tasks {
				if tc.reaped != 0 && i == tc.reaped {
					continue
				}
				if got := task.killed(); got != wantKilled {
					t.Errorf("task %d: SIGKILL pending = %t, want %t", i, got, wantKilled)
				}
				var want linux.Signal
				if i == tc.wantReceiver {
					want = tc.sig
				}
				if got := task.groupKillSignal; got != want { // +checklocksignore=must be locked when accessing groupKillSignal: task is in sender.tg, whose signal mutex is locked.
					t.Errorf("task %d: groupKillSignal = %v, want %v", i, got, want)
				}
			}
			if wantKilled {
				if got, want := sender.tg.exitStatus, linux.WaitStatusTerminationSignal(tc.sig); got != want {
					t.Errorf("thread group exit status = %v, want %v", got, want)
				}
				// A receiver other than the first task becomes the signal
				// target.
				if tc.wantReceiver > 0 {
					wantSignalTarget = tasks[tc.wantReceiver]
				}
				if tg.signalTarget != wantSignalTarget {
					t.Errorf("signal target = %p, want %p", tg.signalTarget, wantSignalTarget)
				}
				return
			}
			for i, ctx := range contexts {
				want := 0
				if i == tc.wantNotified {
					want = 1
				}
				if ctx.interrupts != want {
					t.Errorf("task %d: interrupts = %d, want %d", i, ctx.interrupts, want)
				}
				if got, want := tasks[i].signalNotified, tc.tasks[i].notified || i == tc.wantNotified; got != want { // +checklocksignore=must be locked when accessing signalNotified: tasks[i] is in sender.tg, whose signal mutex is locked.
					t.Errorf("task %d: signalNotified = %t, want %t", i, got, want)
				}
			}
			// A group signal that notifies a task other than the first
			// task moves the signal target to that task.
			if tc.wantNotified > 0 {
				wantSignalTarget = tasks[tc.wantNotified]
			}
			if tg.signalTarget != wantSignalTarget {
				t.Errorf("signal target = %p, want %p", tg.signalTarget, wantSignalTarget)
			}
		})
	}
}

// TestUncaughtSignal tests which signal each task reports when its thread
// group is killed.
func TestUncaughtSignal(t *testing.T) {
	for _, tc := range []struct {
		name string
		// kill kills the thread group of task.
		kill func(task *Task) error
		// sig is the signal that terminates the task passed to kill.
		sig linux.Signal
		// want is the signal that the task passed to kill reports.
		want linux.Signal
	}{
		{
			name: "killed when signal is sent",
			kill: func(task *Task) error {
				return task.SendSignal(&linux.SignalInfo{Signo: int32(linux.SIGTERM), Code: linux.SI_USER})
			},
			sig:  linux.SIGKILL,
			want: linux.SIGTERM,
		},
		{
			name: "killed when signal is delivered",
			kill: func(task *Task) error {
				task.PrepareGroupExit(linux.WaitStatusTerminationSignal(linux.SIGSEGV))
				return nil
			},
			sig:  linux.SIGSEGV,
			want: linux.SIGSEGV,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &Kernel{}
			k.cgroupRegistry = sharedFakeRegistry
			tg := &ThreadGroup{signalHandlers: NewSignalHandlers()}
			receiver := newSignalTestTask(k, tg)
			receiver.gostate.Store(uint64(TaskGoroutineRunningApp))
			sibling := newSignalTestTask(k, tg)
			for _, task := range []*Task{receiver, sibling} {
				task.p = nopPlatformContext{}
				tg.tasks.PushBack(task)
			}
			if err := tc.kill(receiver); err != nil {
				t.Fatalf("kill: %v", err)
			}
			if got := receiver.uncaughtSignal(tc.sig); got != tc.want {
				t.Errorf("receiver: uncaughtSignal(%v) = %v, want %v", tc.sig, got, tc.want)
			}
			// The sibling is always killed with SIGKILL, and reports it.
			if got := sibling.uncaughtSignal(linux.SIGKILL); got != linux.SIGKILL {
				t.Errorf("sibling: uncaughtSignal(SIGKILL) = %v, want SIGKILL", got)
			}
		})
	}
}

// TestKillGroupEndsStops tests that a signal that kills a thread group when it
// is sent ends its group stop and the pending stops and ptrace traps of its
// tasks.
func TestKillGroupEndsStops(t *testing.T) {
	k := &Kernel{}
	k.cgroupRegistry = sharedFakeRegistry
	tg := &ThreadGroup{
		signalHandlers:        NewSignalHandlers(),
		groupStopPendingCount: 2,
		groupStopWaitable:     true,
		groupContWaitable:     true,
	}
	receiver := newSignalTestTask(k, tg)
	receiver.gostate.Store(uint64(TaskGoroutineRunningApp))
	sibling := newSignalTestTask(k, tg)
	tasks := []*Task{receiver, sibling}
	for _, task := range tasks {
		task.p = nopPlatformContext{}
		task.groupStopPending = true
		task.trapStopPending = true
		task.trapNotifyPending = true
		tg.tasks.PushBack(task)
	}

	if err := receiver.SendSignal(&linux.SignalInfo{Signo: int32(linux.SIGTERM), Code: linux.SI_USER}); err != nil {
		t.Fatalf("SendSignal: %v", err)
	}
	tg.signalHandlers.mu.Lock()
	defer tg.signalHandlers.mu.Unlock()
	if !tg.exiting {
		t.Errorf("thread group exiting = false, want true")
	}
	if tg.groupStopPendingCount != 0 || tg.groupStopWaitable || tg.groupContWaitable {
		t.Errorf("thread group: (groupStopPendingCount, groupStopWaitable, groupContWaitable) = (%d, %t, %t), want (0, false, false)", tg.groupStopPendingCount, tg.groupStopWaitable, tg.groupContWaitable)
	}
	for i, task := range tasks {
		if task.groupStopPending || task.trapStopPending || task.trapNotifyPending {
			t.Errorf("task %d: (groupStopPending, trapStopPending, trapNotifyPending) = (%t, %t, %t), want all false", i, task.groupStopPending, task.trapStopPending, task.trapNotifyPending)
		}
	}
}
