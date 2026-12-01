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
	"bytes"
	"errors"
	"io"
	"os"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/state"
)

func TestAsyncMFLoaderStartupError(t *testing.T) {
	// The bubble detects a missing mainMFStartWg completion as a deadlock,
	// without a timeout. This test does not depend on virtual time.
	synctest.Test(t, func(t *testing.T) {
		// A sub-page read limit fails before metadata or mainMF is loaded.
		pages := stateio.NewIOReader(bytes.NewReader(nil), 1, 1, 1)
		metadata := io.NopCloser(bytes.NewReader(nil))
		loader := NewAsyncMFLoader(metadata, pages, nil, nil, pgalloc.AsyncPagesFileLoadOpts{Throttled: true})
		defer loader.Unthrottle()

		startErr := loader.WaitMainMFStart()
		if startErr == nil {
			t.Fatal("WaitMainMFStart() succeeded with a sub-page read limit")
		}
		if err := loader.WaitMetadata(); err != startErr {
			t.Errorf("WaitMetadata() = %v, want %v", err, startErr)
		}
		if err := loader.Wait(); err != startErr {
			t.Errorf("Wait() = %v, want %v", err, startErr)
		}
	})
}

type countingReadCloser struct {
	io.Reader
	closes atomicbitops.Int32
}

func (r *countingReadCloser) Close() error {
	r.closes.Add(1)
	return nil
}

func newRestoreTestMemoryFile(t *testing.T) *pgalloc.MemoryFile {
	t.Helper()
	memfd, err := memutil.CreateMemFD("kernel-restore-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	f := os.NewFile(uintptr(memfd), "kernel-restore-test")
	mf, err := pgalloc.NewMemoryFile(f, pgalloc.MemoryFileOpts{DisableMemoryAccounting: true})
	if err != nil {
		f.Close()
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)
	return mf
}

// TestAsyncMFLoaderClosesMetadataAfterLoad checks that the pages-metadata
// reader is closed once metadata loading finishes, while lazy page loading
// remains active.
func TestAsyncMFLoaderClosesMetadataAfterLoad(t *testing.T) {
	pageSize := uint64(hostarch.PageSize)
	src := newRestoreTestMemoryFile(t)
	fr, err := src.Allocate(pageSize, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	if _, err := unix.Pwrite(src.FD(), bytes.Repeat([]byte{1}, int(pageSize)), int64(fr.Start)); err != nil {
		t.Fatalf("Pwrite: %v", err)
	}
	var meta, pages bytes.Buffer
	saveDone := make(chan error, 1)
	apfs, err := pgalloc.StartAsyncPagesFileSave(stateio.NewIOWriter(&pages, pageSize, 1, 1), func(err error) { saveDone <- err })
	if err != nil {
		t.Fatalf("StartAsyncPagesFileSave: %v", err)
	}
	if err := src.SaveTo(context.Background(), &meta, &pgalloc.SaveOpts{PagesFile: apfs}); err != nil {
		t.Fatalf("SaveTo: %v", err)
	}
	mainMetadataLen := meta.Len()
	// Append empty private-MemoryFile metadata, as kernel saves do.
	if _, err := state.Save(context.Background(), &meta, &privateMemoryFileMetadata{}); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	apfs.MemoryFilesDone()
	if err := <-saveDone; err != nil {
		t.Fatalf("async page save: %v", err)
	}

	dst := newRestoreTestMemoryFile(t)
	metadata := &countingReadCloser{Reader: bytes.NewReader(meta.Bytes())}
	loader := NewAsyncMFLoader(metadata, stateio.NewIOReader(bytes.NewReader(pages.Bytes()), pageSize, 1, 1), dst, nil, pgalloc.AsyncPagesFileLoadOpts{Throttled: true, Lazy: true})
	loader.KickoffPrivate(context.Background(), nil)
	if err := loader.WaitMetadata(); err != nil {
		t.Fatalf("WaitMetadata: %v", err)
	}
	if got := metadata.closes.Load(); got != 1 {
		t.Errorf("metadata reader closed %d times after metadata load, want 1", got)
	}
	if !dst.IsAsyncLoading() {
		t.Error("pages loaded before any page was awaited")
	}
	if err := dst.AwaitLoadAll(); err != nil {
		t.Fatalf("AwaitLoadAll: %v", err)
	}
	if err := loader.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if got := metadata.closes.Load(); got != 1 {
		t.Errorf("metadata reader closed %d times in total, want 1", got)
	}
	buf := make([]byte, pageSize)
	if _, err := unix.Pread(dst.FD(), buf, int64(fr.Start)); err != nil {
		t.Fatalf("Pread: %v", err)
	}
	if want := bytes.Repeat([]byte{1}, int(pageSize)); !bytes.Equal(buf, want) {
		t.Error("loaded page does not match saved contents")
	}

	for _, tc := range []struct {
		name        string
		metadata    []byte
		kickPrivate bool
		abort       bool
	}{
		{"MissingPrivateMetadata", meta.Bytes()[:mainMetadataLen], true, false},
		{"AbortBeforePrivate", meta.Bytes(), false, true},
		{"AbortAfterMetadata", meta.Bytes(), true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := newRestoreTestMemoryFile(t)
			metadata := &countingReadCloser{Reader: bytes.NewReader(tc.metadata)}
			loader := NewAsyncMFLoader(metadata, stateio.NewIOReader(bytes.NewReader(pages.Bytes()), pageSize, 1, 1), dst, nil, pgalloc.AsyncPagesFileLoadOpts{Lazy: true})
			if err := loader.WaitMainMFStart(); err != nil {
				t.Fatalf("WaitMainMFStart: %v", err)
			}
			if tc.kickPrivate {
				loader.KickoffPrivate(context.Background(), nil)
				if tc.abort {
					if err := loader.WaitMetadata(); err != nil {
						t.Fatalf("WaitMetadata: %v", err)
					}
				}
			}
			if tc.abort {
				loader.Abort()
			}
			select {
			case <-loader.loadDone:
			case <-time.After(5 * time.Second):
				t.Fatal("page loader did not exit after failed restore")
			}
			if err := loader.Wait(); err == nil {
				t.Error("Wait succeeded after failed restore")
			}
			if got := metadata.closes.Load(); got != 1 {
				t.Errorf("metadata reader closed %d times, want 1", got)
			}
			if err := dst.AwaitLoadAll(); err == nil {
				t.Error("unloaded pages are available after failed restore")
			}
			dst.DecRef(fr)
		})
	}
}

func TestCheckpointRegistrationDuringNotification(t *testing.T) {
	var k Kernel
	w := &k.CheckpointWait
	w.k = &k
	gen := CheckpointGeneration{Count: 1}
	wantErr := errors.New("checkpoint failed")
	type result struct {
		gen CheckpointGeneration
		err error
	}
	results := make(chan result, 2)
	registered := make(chan any, 1)
	notified := make(chan struct{})

	// Hold the generation lock as a checkpoint producer does. Registration
	// must not hold the waiters lock while waiting to read this generation.
	k.checkpointMu.Lock()
	k.checkpointGen = gen
	go func() {
		registered <- w.Register(func(gen CheckpointGeneration, err error) {
			results <- result{gen, err}
		}, gen.Count)
	}()
	go func() {
		for {
			w.mu.Lock()
			pending := len(w.waiters) != 0
			w.mu.Unlock()
			if pending {
				break
			}
			runtime.Gosched()
		}
		w.signal(gen, wantErr)
		close(notified)
	}()

	// Mutex contention is not durably blocking in synctest, so its clock
	// cannot advance a watchdog when the original lock inversion occurs.
	// Use a real-time deadline to release both goroutines on that failure.
	var blocked bool
	select {
	case <-notified:
	case <-time.After(5 * time.Second):
		blocked = true
	}
	// Release the generation lock even on failure, so the original lock
	// inversion cannot strand either goroutine during test cleanup.
	k.checkpointMu.Unlock()
	key := <-registered
	<-notified
	w.Unregister(key)
	if blocked {
		t.Fatal("checkpoint notification blocked on registration")
	}
	if len(results) != 1 {
		t.Fatalf("got %d callbacks, want 1", len(results))
	}
	if got := <-results; got.gen != gen || got.err != wantErr {
		t.Fatalf("callback = (%+v, %v), want (%+v, %v)", got.gen, got.err, gen, wantErr)
	}
}

// WaitForCheckpoint is a next-generation API, not a completion query for a
// checkpoint that the caller may have already triggered.
func TestWaitForNextCheckpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var k Kernel
		k.CheckpointWait.k = &k
		k.OnCheckpointAttempt(nil)

		result := make(chan error, 1)
		go func() {
			result <- k.WaitForCheckpoint()
		}()
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("WaitForCheckpoint returned for an earlier generation: %v", err)
		default:
		}

		wantErr := errors.New("next checkpoint failed")
		k.OnCheckpointAttempt(wantErr)
		if got, want := <-result, wantErr; got != want {
			t.Errorf("WaitForCheckpoint() = %v, want %v", got, want)
		}
	})
}
