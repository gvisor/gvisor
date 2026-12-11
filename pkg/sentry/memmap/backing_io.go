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

import "gvisor.dev/gvisor/pkg/context"

// BackingIOWait requests admission outside the locks held by Translate or a
// user-memory copy. The returned context grants one synchronous attempt; the
// caller must release it even if revalidation no longer requires I/O.
type BackingIOWait interface {
	error
	WaitForBackingIO(context.Context) (context.Context, func(), error)
}

type ioBoundaryKey struct{}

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

// RetryBackingIO restarts a fault or copy after the caller has released
// its locks. Only the outermost operation may wait for admission.
func RetryBackingIO(ctx context.Context, wait BackingIOWait, attempt func(context.Context) error) error {
	if ctx.Value(ioBoundaryKey{}) != nil {
		return wait
	}
	ctx = context.WithValue(ctx, ioBoundaryKey{}, true)
	for {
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
		wait = next
	}
}
