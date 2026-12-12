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

package memmap

import (
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// BackingIOWait requests admission outside the locks held by Translate or a
// user-memory copy. The returned context grants one synchronous attempt; the
// caller must release it even if revalidation no longer requires I/O.
type BackingIOWait interface {
	error
	WaitForBackingIO(context.Context) (context.Context, func(), error)
}

type ioBoundaryKey struct{}
type UserCopyIOKey struct{}

type BackingIOProgress struct {
	Mapped  uint64
	Written uint64
}

func RecordBackingIOProgress(ctx context.Context, advanced BackingIOProgress) {
	if p, ok := ctx.Value(ioBoundaryKey{}).(*BackingIOProgress); ok {
		p.Mapped = max(p.Mapped, advanced.Mapped)
		p.Written = max(p.Written, advanced.Written)
	}
}

// WithBackingIO retries an operation that has unwound without user-visible
// progress. Nested copies must propagate the wait through the outer operation
// since it may still hold an inode lock. No mapping or iterator survives a wait.
func WithBackingIO(ctx context.Context, attempt func(context.Context) error) error {
	if ctx.Value(ioBoundaryKey{}) != nil {
		return attempt(ctx)
	}
	err := attempt(context.WithValue(ctx, ioBoundaryKey{}, true))
	if wait, ok := err.(BackingIOWait); ok {
		return RetryBackingIO(ctx, wait, attempt)
	}
	return err
}

func WithBackingIOTransfer(ctx context.Context, attempt func(context.Context) (int64, error)) (int64, error) {
	var n int64
	err := WithBackingIO(ctx, func(ctx context.Context) error {
		var err error
		n, err = attempt(ctx)
		if _, wait := err.(BackingIOWait); wait && n != 0 {
			return nil
		}
		return err
	})
	return n, err
}

// RetryBackingIO restarts a fault or copy after the caller has released
// its locks. Only the outermost operation may wait for admission.
func RetryBackingIO(ctx context.Context, wait BackingIOWait, attempt func(context.Context) error) error {
	if ctx.Value(ioBoundaryKey{}) != nil {
		return wait
	}
	var progress BackingIOProgress
	ctx = context.WithValue(ctx, ioBoundaryKey{}, &progress)
	const maxStalledAttempts = 16
	for stalled := 0; stalled < maxStalledAttempts; {
		before := progress
		current, release, err := wait.WaitForBackingIO(ctx)
		if err != nil {
			return err
		}
		err = attempt(current)
		release()
		next, ok := err.(BackingIOWait)
		if !ok {
			return err
		}
		if progress == before {
			stalled++
		} else {
			stalled = 0
		}
		wait = next
	}
	return linuxerr.EAGAIN
}
