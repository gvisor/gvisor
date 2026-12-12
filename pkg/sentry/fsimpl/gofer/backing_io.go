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
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

// Bound a device turn to the data in 256 4 KiB bio vectors.
const maxBackingIOBytes = 1 << 20

type backingIOKey struct{}

type backingIO struct {
	account kernel.TaskIOAccounting
	minor   uint32
	op      kernel.BackingIOOperation
	bytes   uint64
	grant   kernel.BackingIOGrant
	cursor  writebackCursor
}

// Maintenance itself has no guest identity. Dirty segments supply their own
// owner and must still obtain service before writeback.
func maintenanceIO(ctx context.Context) context.Context {
	ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{})
	return context.WithValue(ctx, backingIOKey{}, (*backingIO)(nil))
}

func (b *backingIO) Error() string { return "backing I/O requires admission" }

func (b *backingIO) WaitForBackingIO(ctx context.Context) (context.Context, func(), error) {
	ctrl := b.account.Cgroup.(kernel.BackingIOController)
	grant, err := ctrl.AcquireIO(ctx, b.minor, b.op, b.bytes)
	if err != nil {
		return nil, nil, err
	}
	b.grant = grant
	return context.WithValue(ctx, backingIOKey{}, b), grant.Release, nil
}

func (i *inode) beginBackingIO(ctx context.Context, op kernel.BackingIOOperation, bytes uint64) (kernel.TaskIOAccounting, kernel.BackingIOGrant, error) {
	if i == nil || !i.isRegularFile() {
		return kernel.TaskIOAccounting{}, nil, nil
	}
	account := kernel.TaskIOAccountingFromContext(ctx)
	minor := i.devMinor
	if retry, _ := ctx.Value(backingIOKey{}).(*backingIO); retry != nil && retry.minor == minor && retry.op == op && retry.account.Cgroup == account.Cgroup {
		return account, retry.grant, nil
	}
	if ctrl, ok := account.Cgroup.(kernel.BackingIOController); ok && ctrl.ControlsIO(minor) {
		return kernel.TaskIOAccounting{}, nil, &backingIO{account: account, minor: minor, op: op, bytes: min(bytes, maxBackingIOBytes)}
	}
	return account, nil, nil
}

func withRegularFileIO(ctx context.Context, attempt func(context.Context, *writebackCursor) (int64, error)) (int64, error) {
	return memmap.WithBackingIOTransfer(ctx, func(ctx context.Context) (int64, error) {
		var cursor writebackCursor
		if grant, _ := ctx.Value(backingIOKey{}).(*backingIO); grant != nil {
			cursor = grant.cursor
		}
		n, err := attempt(ctx, &cursor)
		if wait, ok := err.(*backingIO); ok {
			wait.cursor = cursor
		}
		return n, err
	})
}
