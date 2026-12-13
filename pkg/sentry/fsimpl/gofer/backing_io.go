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

package gofer

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

type backingIOKey struct{}

type backingIO struct {
	account kernel.TaskIOAccounting
	minor   uint32
	op      kernel.BackingIOOperation
	stats   kernel.BackingIOStats
}

// maintenanceIO marks background eviction and supervisor save/restore. They
// are not guest transfers, even if the context has a task attached.
func maintenanceIO(ctx context.Context) context.Context {
	ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{})
	return context.WithValue(ctx, backingIOKey{}, (*backingIO)(nil))
}

func (b *backingIO) Error() string { return "backing I/O requires admission" }

func (b *backingIO) WaitForBackingIO(ctx context.Context) (context.Context, func(), error) {
	// An AIO copy may still hold the destination inode lock. Unwind to
	// the worker, which retries the transfer before publishing completion.
	if ctx.Value(memmap.UserCopyIOKey{}) != nil && ctx.Value(kernel.CtxAIODrain) != nil {
		return nil, nil, b
	}
	ctrl := b.account.Cgroup.(kernel.BackingIOController)
	complete, err := ctrl.AcquireIO(ctx, b.minor, b.op)
	if err != nil {
		return nil, nil, err
	}
	return context.WithValue(ctx, backingIOKey{}, b), func() { complete(ctx, b.stats) }, nil
}

// beginBackingIO must not block: callers may have pinned a user-memory
// mapping or selected a dirty segment. A missing permit unwinds both before
// waiting and running the original operation against fresh state.
func (i *inode) beginBackingIO(ctx context.Context, op kernel.BackingIOOperation) (kernel.TaskIOAccounting, *backingIO, error) {
	if i == nil || !i.isRegularFile() {
		return kernel.TaskIOAccounting{}, nil, nil
	}
	account := kernel.TaskIOAccountingFromContext(ctx)
	minor := i.devMinor
	if grant, ok := ctx.Value(backingIOKey{}).(*backingIO); ok {
		if grant == nil {
			return account, nil, nil
		}
		if grant.minor == minor && grant.op == op && grant.account.Cgroup == account.Cgroup {
			return account, grant, nil
		}
	}
	if ctrl, ok := account.Cgroup.(kernel.BackingIOController); ok && ctrl.ControlsIO(minor) {
		return kernel.TaskIOAccounting{}, nil, &backingIO{account: account, minor: minor, op: op}
	}
	return account, nil, nil
}

func (h *handle) finishBackingRead(account kernel.TaskIOAccounting, grant *backingIO, n uint64) {
	if n == 0 || h.storage == nil {
		return
	}
	account.AccountRead(linux.UNNAMED_MAJOR, h.storage.devMinor, n)
	if grant != nil {
		grant.stats.ReadBytes += n
		grant.stats.Reads++
	}
}

func (h *handle) finishBackingWrite(account kernel.TaskIOAccounting, grant *backingIO, n uint64) {
	if n == 0 || h.storage == nil {
		return
	}
	account.AccountWrite(linux.UNNAMED_MAJOR, h.storage.devMinor, n)
	if grant != nil {
		grant.stats.WriteBytes += n
		grant.stats.Writes++
	} else if ctrl, ok := account.Cgroup.(kernel.BackingIOController); ok {
		ctrl.ChargeIO(h.storage.devMinor, kernel.BackingIOStats{WriteBytes: n, Writes: 1})
	}
}

func readWithAdmission(ctx context.Context, attempt func(context.Context) (int64, error)) (int64, error) {
	var n int64
	err := memmap.WithBackingIO(ctx, func(ctx context.Context) error {
		var err error
		n, err = attempt(ctx)
		if _, wait := err.(memmap.BackingIOWait); wait && n != 0 {
			return nil
		}
		return err
	})
	return n, err
}

func writeWithAdmission(ctx context.Context, offset int64, attempt func(context.Context) (int64, int64, error)) (int64, int64, error) {
	var n int64
	end := offset
	err := memmap.WithBackingIO(ctx, func(ctx context.Context) error {
		var err error
		n, end, err = attempt(ctx)
		if _, wait := err.(memmap.BackingIOWait); wait && n != 0 {
			return nil
		}
		return err
	})
	if n == 0 {
		end = offset
	}
	return n, end, err
}
