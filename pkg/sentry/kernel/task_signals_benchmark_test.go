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

package kernel

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// nopPlatformContext is a platform.Context whose Interrupt does nothing.
type nopPlatformContext struct {
	platform.Context
}

// Interrupt implements platform.Context.Interrupt.
func (nopPlatformContext) Interrupt() {}

// BenchmarkSendSignal measures sending a signal to the first task of a thread
// group, and then dequeuing it.
func BenchmarkSendSignal(b *testing.B) {
	const handler = 0x1000
	for _, bc := range []struct {
		name    string
		sig     linux.Signal
		handler uintptr
		group   bool
		tasks   int
		// blocked is the number of tasks, from the first, that block sig.
		blocked int
	}{
		{name: "ThreadHandled", sig: linux.SIGUSR1, handler: handler, tasks: 1},
		// After the first iteration, the search for a receiver starts at
		// the receiver of the previous iteration.
		{name: "GroupHandledByLastOf64", sig: linux.SIGUSR1, handler: handler, group: true, tasks: 64, blocked: 63},
		{name: "GroupUnhandledBlockedBy64", sig: linux.SIGTERM, group: true, tasks: 64, blocked: 64},
	} {
		b.Run(bc.name, func(b *testing.B) {
			k := &Kernel{}
			k.cgroupRegistry = sharedFakeRegistry
			tg := &ThreadGroup{signalHandlers: NewSignalHandlers()}
			tasks := make([]*Task, bc.tasks)
			for i := range tasks {
				task := newSignalTestTask(k, tg)
				task.tg.signalHandlers.mu.Lock()
				task.signalNotified = false
				task.tg.signalHandlers.mu.Unlock()
				task.p = nopPlatformContext{}
				task.gostate.Store(uint64(TaskGoroutineRunningApp))
				if i < bc.blocked {
					task.signalMask.Store(uint64(linux.SignalSetOf(bc.sig)))
				}
				tg.tasks.PushBack(task)
				tg.tasksCount++
				tasks[i] = task
			}
			sender := tasks[0]
			receiver := tasks[len(tasks)-1]
			if bc.blocked < len(tasks) {
				receiver = tasks[bc.blocked]
			}
			sender.tg.signalHandlers.mu.Lock()
			defer sender.tg.signalHandlers.mu.Unlock()
			sender.tg.signalHandlers.actions[bc.sig] = linux.SigAction{Handler: uint64(bc.handler)}
			info := &linux.SignalInfo{Signo: int32(bc.sig), Code: linux.SI_USER}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := sender.sendSignalTimerLocked(info, bc.group, false /* forced */, nil /* timer */); err != nil {
					b.Fatalf("sendSignalTimerLocked: %v", err)
				}
				if receiver.dequeueSignalLocked(0) == nil { // +checklocksignore=to call dequeueSignalLocked, but not held: receiver is in sender.tg, whose signal mutex is locked.
					b.Fatalf("no signal pending")
				}
				receiver.unsetInterrupted()
			}
		})
	}
}
