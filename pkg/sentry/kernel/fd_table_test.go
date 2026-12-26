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

package kernel

import (
	"math"
	"runtime"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

const (
	// maxFD is the maximum FD to try to create in the map.
	//
	// This number of open files has been seen in the wild.
	maxFD = 2 * 1024
)

// testFD is a read-only FileDescriptionImpl representing a regular file.
type testFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

// Release implements FileDescriptionImpl.Release.
func (fd *testFD) Release(context.Context) {}

func newTestFD(ctx context.Context, vfsObj *vfs.VirtualFilesystem) *vfs.FileDescription {
	vd := vfsObj.NewAnonVirtualDentry("testFD")
	defer vd.DecRef(ctx)
	var fd testFD
	fd.vfsfd.Init(&fd, 0 /* flags */, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{})
	return &fd.vfsfd
}

func runTest(t testing.TB, fn func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet)) {
	t.Helper() // Don't show in stacks.

	// Create the limits and context.
	limitSet := limits.NewLimitSet()
	limitSet.Set(limits.NumberOfFiles, limits.Limit{maxFD, maxFD}, true)
	ctx := contexttest.WithLimitSet(contexttest.Context(t), limitSet)

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}

	fd := newTestFD(ctx, vfsObj)
	defer fd.DecRef(ctx)

	// Create the table.
	fdTable := new(FDTable)
	fdTable.k = &Kernel{}
	fdTable.k.MaxFDLimit.Store(MaxFdLimit)
	fdTable.init()

	// Run the test.
	fn(ctx, fdTable, fd, limitSet)
}

// TestFDTableMany allocates maxFD FDs, i.e. maxes out the FDTable, until there
// is no room, then makes sure that NewFDAt works and also that if we remove
// one and add one that works too.
func TestFDTableMany(t *testing.T) {
	runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
		for i := 0; i < maxFD; i++ {
			if _, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err != nil {
				t.Fatalf("Allocated %v FDs but wanted to allocate %v", i, maxFD)
			}
		}

		if _, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err == nil {
			t.Fatalf("fdTable.NewFDs(0, r) in full map: got nil, wanted error")
		}

		df, err := fdTable.NewFDAt(ctx, 1, fd, FDFlags{})
		if err != nil {
			t.Fatalf("fdTable.NewFDAt(1, r, FDFlags{}): got %v, wanted nil", err)
		}
		if got, want := df, fd; got != want {
			t.Fatalf("fdTable.NewFDAt(1, r, FDFlags{}): got %v, want %v", got, want)
		}
		df.DecRef(ctx)

		i := int32(2)
		fdTable.Remove(ctx, i)
		if fds, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err != nil || fds[0] != i {
			t.Fatalf("Allocated %v FDs but wanted to allocate %v: %v", i, maxFD, err)
		}
	})
}

func TestFDTableOverLimit(t *testing.T) {
	runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
		if _, err := fdTable.NewFDs(ctx, maxFD, []*vfs.FileDescription{fd}, FDFlags{}); err == nil {
			t.Fatalf("fdTable.NewFDs(maxFD, f): got nil, wanted error")
		}

		if _, err := fdTable.NewFDs(ctx, maxFD-2, []*vfs.FileDescription{fd, fd, fd}, FDFlags{}); err == nil {
			t.Fatalf("fdTable.NewFDs(maxFD-2, {f,f,f}): got nil, wanted error")
		}

		if fds, err := fdTable.NewFDs(ctx, maxFD-3, []*vfs.FileDescription{fd, fd, fd}, FDFlags{}); err != nil {
			t.Fatalf("fdTable.NewFDs(maxFD-3, {f,f,f}): got %v, wanted nil", err)
		} else {
			for _, fd := range fds {
				fdTable.Remove(ctx, fd)
			}
		}

		if fds, err := fdTable.NewFDs(ctx, maxFD-1, []*vfs.FileDescription{fd}, FDFlags{}); err != nil || fds[0] != maxFD-1 {
			t.Fatalf("fdTable.NewFDAt(1, r, FDFlags{}): got %v, wanted nil", err)
		}

		if fds, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err != nil {
			t.Fatalf("Adding an FD to a resized map: got %v, want nil", err)
		} else if len(fds) != 1 || fds[0] != 0 {
			t.Fatalf("Added an FD to a resized map: got %v, want {1}", fds)
		}
	})
}

// TestFDTable does a set of simple tests to make sure simple adds, removes,
// GetRefs, and DecRefs work. The ordering is just weird enough that a
// table-driven approach seemed clumsy.
func TestFDTable(t *testing.T) {
	runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet) {
		// Cap the limit at one.
		limitSet.Set(limits.NumberOfFiles, limits.Limit{1, maxFD}, true)

		if _, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err != nil {
			t.Fatalf("Adding an FD to an empty 1-size map: got %v, want nil", err)
		}

		if _, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err == nil {
			t.Fatalf("Adding an FD to a filled 1-size map: got nil, wanted an error")
		}

		// Remove the previous limit.
		limitSet.Set(limits.NumberOfFiles, limits.Limit{maxFD, maxFD}, true)

		if fds, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err != nil {
			t.Fatalf("Adding an FD to a resized map: got %v, want nil", err)
		} else if len(fds) != 1 || fds[0] != 1 {
			t.Fatalf("Added an FD to a resized map: got %v, want {1}", fds)
		}

		df, err := fdTable.NewFDAt(ctx, 1, fd, FDFlags{})
		if err != nil {
			t.Fatalf("Replacing FD 1 via fdTable.NewFDAt(1, r, FDFlags{}): got %v, wanted nil", err)
		}
		if got, want := df, fd; got != want {
			t.Fatalf("fdTable.NewFDAt(1, r, FDFlags{}): got %v, want %v", got, want)
		}
		df.DecRef(ctx)

		if _, err := fdTable.NewFDAt(ctx, maxFD+1, fd, FDFlags{}); err == nil {
			t.Fatalf("Using an FD that was too large via fdTable.NewFDAt(%v, r, FDFlags{}): got nil, wanted an error", maxFD+1)
		}

		if ref, _ := fdTable.Get(1); ref == nil {
			t.Fatalf("fdTable.Get(1): got nil, wanted %v", fd)
		}

		if ref, _ := fdTable.Get(2); ref != nil {
			t.Fatalf("fdTable.Get(2): got a %v, wanted nil", ref)
		}

		ref := fdTable.Remove(ctx, 1)
		if ref == nil {
			t.Fatalf("fdTable.Remove(1) for an existing FD: failed, want success")
		}
		ref.DecRef(ctx)

		if ref := fdTable.Remove(ctx, 1); ref != nil {
			t.Fatalf("r.Remove(1) for a removed FD: got success, want failure")
		}
	})
}

func TestFDTableRemoveDoesNotGrow(t *testing.T) {
	for _, test := range []struct {
		name     string
		openFD   int32 // -1 leaves the table empty.
		removeFD int32
	}{
		{"empty", -1, 0},
		{"empty_large_fd", -1, math.MaxInt32},
		{"missing_bucket", fdsPerBucket, 0},
		{"missing_entry", fdsPerBucket, fdsPerBucket + 1},
		{"past_table", fdsPerBucket, 2 * fdsPerBucket},
		{"large_fd", fdsPerBucket, math.MaxInt32},
	} {
		t.Run(test.name, func(t *testing.T) {
			runTest(t, func(ctx context.Context, fdTable *FDTable, file *vfs.FileDescription, _ *limits.LimitSet) {
				defer fdTable.DecRef(ctx)
				if test.openFD >= 0 {
					if _, err := fdTable.NewFDAt(ctx, test.openFD, file, FDFlags{}); err != nil {
						t.Fatalf("NewFDAt(%d): %v", test.openFD, err)
					}
				}

				maxFDs := fdTable.CurrentMaxFDs()
				// get reports whether the entry is backed by an allocated bucket.
				_, _, hadBucket := fdTable.get(test.removeFD)
				if removed := fdTable.Remove(ctx, test.removeFD); removed != nil {
					removed.DecRef(ctx)
					t.Fatalf("Remove(%d) returned a file for an absent FD", test.removeFD)
				}
				if got := fdTable.CurrentMaxFDs(); got != maxFDs {
					t.Errorf("Remove(%d) grew table capacity from %d to %d", test.removeFD, maxFDs, got)
				}
				if _, _, hasBucket := fdTable.get(test.removeFD); hasBucket != hadBucket {
					t.Errorf("Remove(%d) allocated a bucket", test.removeFD)
				}
				if test.openFD >= 0 && !fdTable.Exists(test.openFD) {
					t.Errorf("Remove(%d) removed unrelated FD %d", test.removeFD, test.openFD)
				}
			})
		})
	}
}

func TestDescriptorFlags(t *testing.T) {
	runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
		if df, err := fdTable.NewFDAt(ctx, 2, fd, FDFlags{CloseOnExec: true}); err != nil {
			t.Fatalf("fdTable.NewFDAt(2, r, FDFlags{}): got %v, wanted nil", err)
		} else if df != nil {
			t.Fatalf("fdTable.NewFDAt(2, r, FDFlags{}) displaced FD")
		}

		newFile, flags := fdTable.Get(2)
		if newFile == nil {
			t.Fatalf("fdTable.Get(2): got a %v, wanted nil", newFile)
		}

		if !flags.CloseOnExec {
			t.Fatalf("new File flags %v don't match original %d\n", flags, 0)
		}
	})
}

func BenchmarkFDLookupAndDecRef(b *testing.B) {
	b.StopTimer() // Setup.

	runTest(b, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
		fds, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd, fd, fd, fd, fd}, FDFlags{})
		if err != nil {
			b.Fatalf("fdTable.NewFDs: got %v, wanted nil", err)
		}

		b.StartTimer() // Benchmark.
		for i := 0; i < b.N; i++ {
			tf, _ := fdTable.Get(fds[i%len(fds)])
			tf.DecRef(ctx)
		}
	})
}

func BenchmarkNewFDAt(b *testing.B) {
	const maxLimit = 1 << 31
	b.StopTimer() // Setup.

	runTest(b, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet) {
		// Remove the previous limit.
		limitSet.Set(limits.NumberOfFiles, limits.Limit{maxLimit, maxLimit}, true)

		b.StartTimer() // Benchmark.
		for i := 0; i < b.N; i++ {
			_, err := fdTable.NewFDAt(ctx, int32(i%maxLimit), fd, FDFlags{})
			if err != nil {
				b.Fatalf("fdTable.NewFDAt: got %v, wanted nil", err)
			}
		}
	})
}

func BenchmarkFork(b *testing.B) {
	b.StopTimer() // Setup.

	runTest(b, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet) {
		for i := 0; i < maxFD; i++ {
			_, err := fdTable.NewFDAt(ctx, int32(i), fd, FDFlags{})
			if err != nil {
				b.Fatalf("fdTable.NewFDs: got %v, wanted nil", err)
			}
		}

		b.StartTimer() // Benchmark.
		for i := 0; i < b.N; i++ {
			t := fdTable.Fork(ctx, maxFD)
			t.DecRef(ctx)
		}
	})
}

func BenchmarkCreateWithMaxFD(b *testing.B) {
	const maxLimit = 1 << 31
	runTest(b, func(ctx context.Context, _ *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet) {
		// Remove the previous limit.
		limitSet.Set(limits.NumberOfFiles, limits.Limit{maxLimit, maxLimit}, true)

		for i := 0; i < b.N; i++ {
			fdTable := new(FDTable)
			fdTable.init()
			_, err := fdTable.NewFDAt(ctx, maxLimit-1, fd, FDFlags{})
			if err != nil {
				b.Fatalf("fdTable.NewFDs: got %v, wanted nil", err)
			}
			fdTable.DecRef(ctx)
		}
	})
}

func BenchmarkFDLookupAndDecRefConcurrent(b *testing.B) {
	b.StopTimer() // Setup.

	runTest(b, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
		fds, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd, fd, fd, fd, fd}, FDFlags{})
		if err != nil {
			b.Fatalf("fdTable.NewFDs: got %v, wanted nil", err)
		}

		concurrency := runtime.GOMAXPROCS(0)
		if concurrency < 4 {
			concurrency = 4
		}
		each := b.N / concurrency

		b.StartTimer() // Benchmark.
		var wg sync.WaitGroup
		for i := 0; i < concurrency; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < each; i++ {
					tf, _ := fdTable.Get(fds[i%len(fds)])
					tf.DecRef(ctx)
				}
			}()
		}
		wg.Wait()
	})
}

func TestSetFlagsForRange(t *testing.T) {
	type testCase struct {
		name    string
		startFd int32
		endFd   int32
		wantErr bool
	}
	testCases := []testCase{
		{"negative ranges", -100, -10, true},
		{"inverted positive ranges", 100, 10, true},
		{"good range", maxFD / 4, maxFD / 2, false},
	}

	for _, test := range testCases {
		runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
			for i := 0; i < maxFD; i++ {
				if _, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err != nil {
					t.Fatalf("testCase: %v\nfdTable.NewFDs(_, 0, %+v, FDFlags{}): %d, want: nil", test, []*vfs.FileDescription{fd}, err)
				}
			}

			newFlags := FDFlags{CloseOnExec: true}
			if err := fdTable.SetFlagsForRange(ctx, test.startFd, test.endFd, newFlags); (err == nil) == test.wantErr {
				t.Fatalf("testCase: %v\nfdTable.SetFlagsForRange(_, %d, %d, %v): %v, waf: %t", test, test.startFd, test.endFd, newFlags, err, test.wantErr)
			}

			if test.wantErr {
				return
			}

			testRangeFlags := func(start int32, end int32, expected FDFlags) {
				for i := start; i <= end; i++ {
					file, flags := fdTable.Get(i)
					if file == nil || flags != expected {
						t.Fatalf("testCase: %v\nfdTable.Get(%d): (%v, %v), wanted (non-nil, %v)", test, i, file, flags, expected)
					}
				}
			}
			testRangeFlags(0, test.startFd-1, FDFlags{})
			testRangeFlags(test.startFd, test.endFd, newFlags)
			testRangeFlags(test.endFd+1, maxFD-1, FDFlags{})
		})
	}
}

func TestNewFDBeyondInitialBitmap(t *testing.T) {
	t.Run("minFD_past_bitmap", func(t *testing.T) {
		runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet) {
			defer fdTable.DecRef(ctx)
			const highLimit = 1 << 18
			limitSet.Set(limits.NumberOfFiles, limits.Limit{highLimit, highLimit}, true)

			minFD := int32(math.MaxUint16) + 10
			got, err := fdTable.NewFD(ctx, minFD, fd, FDFlags{CloseOnExec: true})
			if err != nil || got != minFD {
				t.Fatalf("NewFD(%d) = (%d, %v), want (%d, nil)", minFD, got, err, minFD)
			}
			file, flags := fdTable.Get(got)
			if file != fd || !flags.CloseOnExec {
				t.Fatalf("Get(%d) = (%v, %+v), want (%v, CloseOnExec:true)", got, file, flags, fd)
			}
			file.DecRef(ctx)

			got2, err := fdTable.NewFD(ctx, minFD, fd, FDFlags{})
			if err != nil || got2 != minFD+1 {
				t.Fatalf("second NewFD(%d) = (%d, %v), want (%d, nil)", minFD, got2, err, minFD+1)
			}
		})
	})

	t.Run("straddle_initial_bitmap_boundary", func(t *testing.T) {
		runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet) {
			defer fdTable.DecRef(ctx)
			const highLimit = 1 << 18
			limitSet.Set(limits.NumberOfFiles, limits.Limit{highLimit, highLimit}, true)

			// Initial bitmap covers [0, 65536). Straddling 65535..65536 exercises
			// the FirstZero failure when minFD < bitmap.Size() and tail bits are set.
			fds, err := fdTable.NewFDs(ctx, 65535, []*vfs.FileDescription{fd, fd}, FDFlags{})
			if err != nil || len(fds) != 2 || fds[0] != 65535 || fds[1] != 65536 {
				t.Fatalf("NewFDs(65535, 2) = (%v, %v), want ([65535 65536], nil)", fds, err)
			}
		})
	})

	t.Run("all_tail_bits_set_fallback", func(t *testing.T) {
		runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet) {
			defer fdTable.DecRef(ctx)
			const highLimit = 1 << 18
			limitSet.Set(limits.NumberOfFiles, limits.Limit{highLimit, highLimit}, true)

			// Fill [65530, 65536) on a fresh bitmap of size 65536.
			for i := int32(65530); i < 65536; i++ {
				if _, err := fdTable.NewFDAt(ctx, i, fd, FDFlags{}); err != nil {
					t.Fatalf("NewFDAt(%d): %v", i, err)
				}
			}
			// minFD (65530) < bitmap.Size() (65536), all bits in [65530, 65536) set:
			// nextFreeFD must return 65536 (bitmap.Size()), not 65530.
			got, err := fdTable.NewFD(ctx, 65530, fd, FDFlags{})
			if err != nil || got != 65536 {
				t.Fatalf("NewFD(65530) = (%d, %v), want (65536, nil)", got, err)
			}
		})
	})
}

func TestNewFDEdgeCasesAndRefcounts(t *testing.T) {
	runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet) {
		defer fdTable.DecRef(ctx)
		limitSet.Set(limits.NumberOfFiles, limits.Limit{4, 4}, true)

		if _, err := fdTable.NewFD(ctx, -1, fd, FDFlags{}); err == nil {
			t.Fatalf("NewFD(-1) succeeded, want EINVAL")
		}
		if _, err := fdTable.NewFD(ctx, 4, fd, FDFlags{}); err == nil {
			t.Fatalf("NewFD(4) at limit 4 succeeded, want EMFILE")
		}

		// Fill [0..3], then verify post-lock EMFILE unwind does not leak a ref.
		for i := int32(0); i < 4; i++ {
			got, err := fdTable.NewFD(ctx, 0, fd, FDFlags{})
			if err != nil || got != i {
				t.Fatalf("NewFD(0) #%d = (%d, %v), want (%d, nil)", i, got, err, i)
			}
		}
		refsBefore := fd.ReadRefs()
		if _, err := fdTable.NewFD(ctx, 0, fd, FDFlags{}); err == nil {
			t.Fatalf("NewFD(0) on full table succeeded, want EMFILE")
		}
		if got := fd.ReadRefs(); got != refsBefore {
			t.Fatalf("fd refs after NewFD EMFILE = %d, want %d", got, refsBefore)
		}

		// Lowest-hole reuse.
		if rem := fdTable.Remove(ctx, 2); rem == nil {
			t.Fatalf("Remove(2) returned nil")
		} else {
			rem.DecRef(ctx)
		}
		if got, err := fdTable.NewFD(ctx, 0, fd, FDFlags{}); err != nil || got != 2 {
			t.Fatalf("NewFD(0) after Remove(2) = (%d, %v), want (2, nil)", got, err)
		}

		// NewFDs empty slice and int32 overflow boundary.
		if fds, err := fdTable.NewFDs(ctx, 0, nil, FDFlags{}); err != nil || fds != nil {
			t.Fatalf("NewFDs(0, nil) = (%v, %v), want (nil, nil)", fds, err)
		}
		if _, err := fdTable.NewFDs(ctx, math.MaxInt32, []*vfs.FileDescription{fd}, FDFlags{}); err == nil {
			t.Fatalf("NewFDs(MaxInt32, 1) succeeded, want EMFILE")
		}
		// Partial-alloc unwind refcount check (only 1 slot free, requesting 2).
		if rem := fdTable.Remove(ctx, 1); rem != nil {
			rem.DecRef(ctx)
		}
		refsBefore = fd.ReadRefs()
		if _, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd, fd}, FDFlags{}); err == nil {
			t.Fatalf("NewFDs(0, 2) with 1 slot free succeeded, want EMFILE")
		}
		if got := fd.ReadRefs(); got != refsBefore {
			t.Fatalf("fd refs after NewFDs unwind = %d, want %d", got, refsBefore)
		}
	})
}

func TestFDTableConcurrentNewFDRemove(t *testing.T) {
	runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
		defer fdTable.DecRef(ctx)
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 500; i++ {
					n, err := fdTable.NewFD(ctx, 0, fd, FDFlags{})
					if err != nil {
						t.Errorf("NewFD: %v", err)
						return
					}
					if f, _ := fdTable.Get(n); f != nil {
						f.DecRef(ctx)
					}
					if rem := fdTable.Remove(ctx, n); rem != nil {
						rem.DecRef(ctx)
					}
				}
			}()
		}
		wg.Wait()
	})
}
