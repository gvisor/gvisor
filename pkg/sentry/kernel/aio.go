// Copyright 2020 The gVisor Authors.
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
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// AIOCallback is an function that does asynchronous I/O on behalf of a task.
type AIOCallback func(context.Context)

func (ts *TaskSet) ioDrain() chan struct{} {
	if p := ts.aioDrain.Load(); p != nil {
		return *p
	}
	ch := make(chan struct{})
	ts.aioDrain.CompareAndSwap(nil, &ch)
	return *ts.aioDrain.Load()
}

// QueueAIO queues an AIOCallback which will be run asynchronously.
func (t *Task) QueueAIO(cb AIOCallback) {
	ts := t.TaskSet()
	drain := ts.ioDrain()
	ctx := &taskAsyncContext{
		fallbackTask:    fallbackTask{t},
		ioAccounting:    t.ioAccountingSnapshot(),
		hasIOAccounting: true,
	}
	wg := &ts.aioGoroutines
	wg.Add(1)
	go func() {
		defer wg.Done()
		cb(context.WithValue(ctx, CtxAIODrain, (<-chan struct{})(drain)))
	}()
}

// TaskIOAccounting attributes completed logical backing transfers to a task
// and, when present, to the cgroup of the submission.
type TaskIOAccounting struct {
	task   *Task
	Usage  *usage.IO
	Cgroup CgroupIOAccountant
}

// TaskIOAccountingFromContext captures accounting for a new transfer. An
// asynchronous request carries its submission identity, including when the
// submitting task had no cgroup accountant.
func TaskIOAccountingFromContext(ctx context.Context) TaskIOAccounting {
	if captured, ok := ctx.Value(CtxTaskIOAccounting).(*TaskIOAccounting); ok {
		return *captured
	}
	if t := TaskFromContext(ctx); t != nil {
		return t.ioAccountingSnapshot()
	}
	return TaskIOAccounting{}
}

func (t *Task) ioAccountingSnapshot() TaskIOAccounting {
	return TaskIOAccounting{task: t, Cgroup: t.cgroupIOAccountant()}
}

// AccountRead charges a completed read that transferred bytes.
func (a TaskIOAccounting) AccountRead(major, minor uint32, n uint64) {
	if n == 0 {
		return
	}
	if a.task != nil {
		a.task.ioUsageMu.Lock()
		a.task.ioUsage.BytesRead.Add(n)
		if a.task.ioUsageFolded {
			a.task.tg.ioUsage.BytesRead.Add(n)
		}
		a.task.ioUsageMu.Unlock()
	} else if a.Usage != nil {
		a.Usage.BytesRead.Add(n)
	}
	if a.Cgroup != nil {
		a.Cgroup.AccountRead(major, minor, n)
	}
}

// AccountWrite charges a completed write that transferred bytes.
func (a TaskIOAccounting) AccountWrite(major, minor uint32, n uint64) {
	if n == 0 {
		return
	}
	if a.task != nil {
		a.task.ioUsageMu.Lock()
		a.task.ioUsage.BytesWritten.Add(n)
		if a.task.ioUsageFolded {
			a.task.tg.ioUsage.BytesWritten.Add(n)
		}
		a.task.ioUsageMu.Unlock()
	} else if a.Usage != nil {
		a.Usage.BytesWritten.Add(n)
	}
	if a.Cgroup != nil {
		a.Cgroup.AccountWrite(major, minor, n)
	}
}

// +checklocks:t.tg.pidns.owner.mu
func (t *Task) foldIOUsageLocked() {
	t.ioUsageMu.Lock()
	defer t.ioUsageMu.Unlock()
	t.tg.ioUsage.Accumulate(t.ioUsage)
	t.ioUsageFolded = true
}
