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

package boot

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/state/stateipc"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot/filter"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/version"
)

func TestTSCOffsetFromSnapshot(t *testing.T) {
	const (
		ghz3     = uint64(3_000_000_000)
		nsPerDay = uint64(86_400_000_000_000)
	)
	for _, tc := range []struct {
		name         string
		baseCycle    uint64
		baseFreq     uint64
		baseRealtime uint64
		curCycle     uint64
		curRealtime  uint64
		want         uint64
		wantOK       bool
	}{
		{
			name:         "NoTimeElapsed",
			baseCycle:    1000,
			baseFreq:     ghz3,
			baseRealtime: 5_000,
			curCycle:     400,
			curRealtime:  5_000,
			want:         600,
			wantOK:       true,
		},
		{
			name:         "RealtimeBehindSnapshot",
			baseCycle:    1000,
			baseFreq:     ghz3,
			baseRealtime: 10_000,
			curCycle:     400,
			curRealtime:  5_000,
			want:         600,
			wantOK:       true,
		},
		{
			name:         "OneSecond",
			baseCycle:    1000,
			baseFreq:     ghz3,
			baseRealtime: 0,
			curCycle:     1000,
			curRealtime:  1_000_000_000,
			want:         ghz3,
			wantOK:       true,
		},
		{
			// deltaNs * baseFreq overflows 64 bits here.
			name:         "OneDay",
			baseCycle:    1_000_000,
			baseFreq:     ghz3,
			baseRealtime: 1_000,
			curCycle:     1_000_000,
			curRealtime:  1_000 + nsPerDay,
			want:         86_400 * ghz3,
			wantOK:       true,
		},
		{
			name:         "NegativeOffset",
			baseCycle:    1000,
			baseFreq:     ghz3,
			baseRealtime: 0,
			curCycle:     5000,
			curRealtime:  0,
			want:         ^uint64(4000) + 1,
			wantOK:       true,
		},
		{
			name:         "ElapsedCyclesOverflow",
			baseCycle:    0,
			baseFreq:     math.MaxUint64,
			baseRealtime: 0,
			curCycle:     0,
			curRealtime:  2_000_000_000,
			wantOK:       false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tscOffsetFromSnapshot(tc.baseCycle, tc.baseFreq, tc.baseRealtime, tc.curCycle, tc.curRealtime)
			if ok != tc.wantOK {
				t.Fatalf("tscOffsetFromSnapshot() ok = %t, want %t", ok, tc.wantOK)
			}
			if ok && got != tc.want {
				t.Errorf("tscOffsetFromSnapshot() = %d, want %d", got, tc.want)
			}
		})
	}
}

func newRestoreTestSession() (*containerManager, *restorer) {
	l := &Loader{state: restoringUnstarted, containerIDs: make(map[string]string), containerSpecs: make(map[string]*specs.Spec)}
	l.restoreDone = sync.NewCond(&l.mu)
	cm := &containerManager{l: l}
	r := &restorer{cm: cm, containers: []*containerInfo{&l.root}, totalContainers: 2}
	cm.restorer = r
	return cm, r
}

func TestDeferredRestoreInterruptsCheckpointGofer(t *testing.T) {
	for _, tc := range []struct {
		name          string
		publishSocket bool
	}{
		{name: "socket_already_published", publishSocket: true},
		{name: "failure_before_socket_publication"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cm, r := newRestoreTestSession()
			r.deferred = true
			cm.l.noRootContainer.exit = make(chan struct{})
			f, err := os.CreateTemp(t.TempDir(), "restore-error")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			r.failureFile = f

			client, peer, err := unet.SocketPair(false /* packet */)
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			clientFD, err := client.Release()
			if err != nil {
				t.Fatal(err)
			}
			payload := os.NewFile(uintptr(clientFD), "checkpoint-gofer")
			defer payload.Close()
			opts := &sentryapi.RestoreOpts{UseCheckpointGofer: true}
			opts.Files = []*os.File{payload}

			entered := make(chan struct{})
			allowSocket := make(chan struct{})
			publishSocket := sync.OnceFunc(func() { close(allowSocket) })
			defer publishSocket()
			readDone := make(chan error, 1)
			allowInitReturn := make(chan struct{})
			finishInit := sync.OnceFunc(func() { close(allowInitReturn) })
			defer finishInit()
			r.checkpointInit = sync.OnceValue(func() error {
				close(entered)
				<-allowSocket
				_, _, _, err := r.getRestoreReadersForCheckpointGofer(opts)
				readDone <- err
				<-allowInitReturn
				return err
			})
			initDone := make(chan error, 1)
			go func() { initDone <- r.checkpointInit() }()
			<-entered
			failureAtShutdown := make(chan error, 1)
			if tc.publishSocket {
				publishSocket()
				request := make(chan error, 1)
				// Read part of the OpenRead request but never respond.
				go func() { _, err := peer.Read(make([]byte, 1)); request <- err }()
				if err := waitRestoreTestResult(t, request); err != nil {
					t.Fatalf("reading checkpoint Gofer request: %v", err)
				}
				cm.l.mu.Lock()
				shutdown := r.checkpointGoferShutdown
				r.checkpointGoferShutdown = func() error {
					cm.l.mu.Lock()
					failureAtShutdown <- cm.l.restoreErr
					cm.l.mu.Unlock()
					return shutdown()
				}
				cm.l.mu.Unlock()
			}

			want := errors.New("another child failed")
			failed := make(chan error, 1)
			go func() { failed <- cm.onRestoreFailed(want, false) }()
			published := make(chan error, 1)
			go func() { published <- cm.l.waitRestore() }()
			if err := waitRestoreTestResult(t, published); err != want {
				t.Fatalf("WaitRestore() = %v, want %v", err, want)
			}
			if tc.publishSocket {
				if err := waitRestoreTestResult(t, failureAtShutdown); err != want {
					t.Fatalf("published failure at socket shutdown = %v, want %v", err, want)
				}
			}
			publishSocket()
			if err := waitRestoreTestResult(t, readDone); err == nil || (!tc.publishSocket && err != want) {
				t.Fatalf("checkpoint Gofer read = %v, want cancellation (late socket: %t)", err, !tc.publishSocket)
			}
			select {
			case <-cm.l.noRootContainer.exit:
				t.Fatal("sandbox exited before checkpoint initialization returned")
			default:
			}
			finishInit()
			if err := waitRestoreTestResult(t, failed); err != want {
				t.Fatalf("failing restore: %v, want %v", err, want)
			}
			waitRestoreTestResult(t, initDone)
			if data, err := os.ReadFile(f.Name()); err != nil || string(data) != "\"another child failed\"\n" {
				t.Fatalf("recorded failure = %q, %v, want the first error", data, err)
			}
			select {
			case <-cm.l.noRootContainer.exit:
			default:
				t.Fatal("sandbox exit was not signaled after cleanup")
			}
		})
	}
}

func waitRestoreTestResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for restore")
		return nil
	}
}

type gatedCheckpointGofer struct {
	opened chan struct{}
	resume <-chan struct{}
	state  []byte
	err    error
}

func (*gatedCheckpointGofer) Destroy() {}

func (g *gatedCheckpointGofer) OpenRead(path string) (stateio.AsyncReader, error) {
	if path != checkpointfiles.StateFileName {
		return nil, os.ErrNotExist
	}
	close(g.opened)
	<-g.resume
	if g.err != nil {
		return nil, g.err
	}
	return stateio.NewIOReader(bytes.NewReader(g.state), 64<<10, 1, 1), nil
}

func (*gatedCheckpointGofer) OpenWrite(string) (stateio.AsyncWriter, error) {
	return nil, os.ErrPermission
}

func TestDeferredRestorePreflightWaitsForCheckpointGofer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		openErr error
	}{
		{name: "open_succeeds"},
		{name: "open_fails", openErr: errors.New("checkpoint gofer open failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cm, r := newRestoreTestSession()
			r.deferred = true
			cm.l.restoreProgress.Store(uint32(restoreUnbound))
			var state bytes.Buffer
			w, err := statefile.NewWriter(&state, nil, map[string]string{
				ContainerCountKey: "2", ContainerSpecsKey: "{}", VersionKey: version.Version(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			resume := make(chan struct{})
			finishOpen := sync.OnceFunc(func() { close(resume) })
			gofer := &gatedCheckpointGofer{opened: make(chan struct{}), resume: resume, state: state.Bytes(), err: tc.openErr}
			server := urpc.NewServer()
			files, err := stateipc.NewAsyncFileServer(gofer)
			if err != nil {
				t.Fatal(err)
			}
			server.Register(files)
			client, peer, err := unet.SocketPair(false /* packet */)
			if err != nil {
				t.Fatal(err)
			}
			clientFD, err := client.Release()
			if err != nil {
				t.Fatal(err)
			}
			payload := os.NewFile(uintptr(clientFD), "checkpoint-gofer")
			defer payload.Close()
			server.StartHandling(peer)
			dir := &sentryapi.CheckpointDirectory{Ino: 1}
			opts := &sentryapi.RestoreOpts{UseCheckpointGofer: true, CheckpointDir: dir}
			opts.Files = []*os.File{payload}
			cm.l.mu.Lock()
			_, err = cm.bindCheckpointLocked(opts)
			init := r.checkpointInit
			joined := make(chan struct{}, 2)
			r.checkpointInit = func() error {
				joined <- struct{}{}
				return init()
			}
			cm.l.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			donorDone := make(chan struct{})
			var donorErr error
			go func() {
				donorErr = init()
				close(donorDone)
			}()
			defer func() {
				finishOpen()
				select {
				case <-donorDone:
					if donorErr == nil {
						r.releaseCheckpoint()
					}
					server.Stop(0)
				case <-time.After(5 * time.Second):
					t.Error("donor did not finish initialization")
				}
			}()
			select {
			case <-gofer.opened:
			case <-time.After(5 * time.Second):
				t.Fatal("checkpoint Gofer never received OpenRead")
			}
			type preflightResult struct {
				status *sentryapi.RestoreStatus
				err    error
			}
			results := make(chan preflightResult, 2)
			for _, args := range []*sentryapi.RestoreStatusArgs{
				{WaitForCheckpointInit: true},
				{WaitForCheckpointInit: true, ForChildRestore: true, CheckpointDir: dir},
			} {
				go func() {
					var result preflightResult
					result.err = cm.RestoreStatus(args, &result.status)
					results <- result
				}()
			}
			for range 2 {
				select {
				case <-joined:
				case result := <-results:
					t.Fatalf("sibling preflight finished before checkpoint open: %+v", result)
				case <-time.After(5 * time.Second):
					t.Fatal("sibling preflight did not join checkpoint initialization")
				}
			}
			finishOpen()
			select {
			case <-donorDone:
			case <-time.After(5 * time.Second):
				t.Fatal("donor did not finish after checkpoint open")
			}
			if tc.openErr == nil && donorErr != nil || tc.openErr != nil && (donorErr == nil || !strings.Contains(donorErr.Error(), tc.openErr.Error())) {
				t.Fatalf("donor initialization = %v, Gofer open error = %v", donorErr, tc.openErr)
			}
			for range 2 {
				select {
				case result := <-results:
					if result.err != donorErr || (donorErr == nil && (result.status == nil || !result.status.CheckpointBound)) || (donorErr != nil && result.status != nil) {
						t.Fatalf("sibling status = (%+v, %v), want the donor's result %v", result.status, result.err, donorErr)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("sibling preflight did not finish")
				}
			}
		})
	}
}

type stalledPagesRead struct {
	started chan struct{}
	resume  chan struct{}
	closed  chan struct{}
}

func (r stalledPagesRead) ReadAt([]byte, int64) (int, error) {
	close(r.started)
	<-r.resume
	return 0, io.EOF
}

func (r stalledPagesRead) Close() error {
	close(r.closed)
	return nil
}

type unreadableKernelState struct {
	statefile.Reader
	pagesStarted <-chan struct{}
}

func (r unreadableKernelState) Read([]byte) (int, error) {
	<-r.pagesStarted
	return 0, errors.New("test kernel state read failed")
}

func (r unreadableKernelState) Close() error { return nil }

func TestOrdinaryRestoreReportsLoadFailureWithPagesInFlight(t *testing.T) {
	conf := testConfig()
	conf.RestoreSpecValidation = config.RestoreSpecValidationIgnore
	l, stopGofer, err := createLoader(conf, testSpec())
	if err != nil {
		t.Fatal(err)
	}
	defer stopGofer()
	defer l.Destroy()
	oldKernel := l.k
	cm := l.ctrl.manager

	mf, err := createMemoryFile(false, HostTHP{})
	if err != nil {
		t.Fatal(err)
	}
	defer mf.DestroyAfterLoad()
	var metadata bytes.Buffer
	if err := mf.SaveTo(context.Background(), &metadata, &pgalloc.SaveOpts{}); err != nil {
		t.Fatal(err)
	}
	stalled := stalledPagesRead{make(chan struct{}), make(chan struct{}), make(chan struct{})}
	resume := sync.OnceFunc(func() { close(stalled.resume) })
	defer resume()
	pages := stateio.NewIOReader(stalled, 64<<10, 1, 1)
	// Leave a real read pending when the loader closes the pages reader.
	// The MemoryFile is empty, so the loader submits no competing reads.
	pages.AddRead(0, 0, nil, memmap.FileRange{}, make([]byte, 1))
	r := &restorer{
		cm:              cm,
		containers:      []*containerInfo{&l.root},
		totalContainers: 2,
		checkpointInit:  func() error { return nil },
		mainMF:          mf,
		metadata:        map[string]string{hostFSKey: filter.HostFSReadWrite.String()},
		stateFile:       unreadableKernelState{pagesStarted: stalled.started},
		asyncMFLoader:   kernel.NewAsyncMFLoader(io.NopCloser(&metadata), pages, mf, nil, pgalloc.AsyncPagesFileLoadOpts{Throttled: true}),
	}
	// LoadFrom will fail before importing these FDs. The Sentry normally
	// leaves them to process exit, but the test shares its process.
	var restoreFDs []int
	l.PreSeccompCallback = func() {
		for _, info := range r.containers {
			for _, f := range info.stdioFDs {
				restoreFDs = append(restoreFDs, f.FD())
			}
			for _, f := range info.goferFDs {
				restoreFDs = append(restoreFDs, f.FD())
			}
		}
	}
	l.mu.Lock()
	l.state = restoringUnstarted
	cm.restorer = r
	l.mu.Unlock()

	client, peer, err := unet.SocketPair(false /* packet */)
	if err != nil {
		t.Fatal(err)
	}
	server := urpc.NewServer()
	server.Register(cm)
	server.StartHandling(peer)
	uc := urpc.NewClient(client)
	defer server.Stop(0)
	defer uc.Close()
	defer resume()
	spec := testSpec()
	spec.Process.Terminal = true
	gofer, err := l.root.goferFDs[0].File()
	if err != nil {
		t.Fatal(err)
	}
	defer gofer.Close()
	args := &sentryapi.StartArgs{Spec: spec, Conf: conf, CID: "child", GoferMountConfs: l.root.goferMountConfs}
	args.Files = []*os.File{gofer}
	result := make(chan error, 1)
	go func() {
		var reply sentryapi.RestoreReply
		result <- uc.Call(sentryapi.ContMgrRestoreSubcontainer, args, &reply)
	}()
	err = waitRestoreTestResult(t, result)
	if err == nil || !strings.Contains(err.Error(), "failed to load kernel") || !strings.Contains(err.Error(), "test kernel state read failed") {
		t.Fatalf("RestoreSubcontainer() = %v, want kernel read failure", err)
	}
	l.mu.Lock()
	restoreKeptOldKernel := l.k == oldKernel
	for _, restoreFD := range restoreFDs {
		t.Cleanup(func() { unix.Close(restoreFD) })
	}
	l.mu.Unlock()
	if !restoreKeptOldKernel {
		t.Error("teardown would release the replacement kernel with page reads in flight")
	}
	resume()
	select {
	case <-stalled.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("pages reader did not close after releasing the pending read")
	}
}

func TestDeferredRestoreAbandonedBeforeOnce(t *testing.T) {
	cm, r := newRestoreTestSession()
	r.deferred = true
	f, err := os.CreateTemp(t.TempDir(), "checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("corrupt checkpoint"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	opts := sentryapi.RestoreOpts{CheckpointDir: &sentryapi.CheckpointDirectory{Ino: 1}}
	opts.Files = []*os.File{f}
	cm.l.mu.Lock()
	bound, err := cm.bindCheckpointLocked(&opts)
	cm.l.mu.Unlock()
	if err != nil || bound != r {
		t.Fatalf("binding checkpoint: %v", err)
	}
	want := errors.New("restore failed before initializing the checkpoint")
	if err := cm.onRestoreFailed(want, false); err != want {
		t.Fatalf("failing restore: %v, want %v", err, want)
	}
	if err := r.checkpointInit(); err != want {
		t.Fatalf("checkpointInit() = %v, want %v", err, want)
	}
	if offset, err := f.Seek(0, 1); err != nil || offset != 0 {
		t.Fatalf("checkpoint offset = %d, %v, want no reads", offset, err)
	}
}

func TestDeferredRestoreWaitsForRootPreparation(t *testing.T) {
	cm, r := newRestoreTestSession()
	r.deferred = true
	// The root is already in r.containers, but has not finished preparing.
	f, err := os.CreateTemp(t.TempDir(), "checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	opts := &sentryapi.RestoreOpts{CheckpointDir: &sentryapi.CheckpointDirectory{Ino: 1}}
	opts.Files = []*os.File{f}
	var status *sentryapi.RestoreStatus
	if err := cm.RestoreStatus(&sentryapi.RestoreStatusArgs{ForChildRestore: true}, &status); err != errDeferredRestoreNotReady {
		t.Fatalf("RestoreStatus before root preparation = %v, want %v", err, errDeferredRestoreNotReady)
	}
	if err := cm.BindDeferredCheckpoint(opts, nil); err != errDeferredRestoreNotReady {
		t.Fatalf("BindDeferredCheckpoint before root preparation = %v, want %v", err, errDeferredRestoreNotReady)
	}
	cm.l.mu.Lock()
	changed := r.checkpointInit != nil || cm.l.restoreErr != nil
	cm.l.mu.Unlock()
	if changed {
		t.Fatal("early bind changed the session")
	}

	cm.l.restoreProgress.Store(uint32(restoreUnbound))
	if err := cm.RestoreStatus(&sentryapi.RestoreStatusArgs{ForChildRestore: true}, &status); err != nil || status == nil || status.CheckpointBound {
		t.Fatalf("RestoreStatus after root preparation = (%v, %v), want unbound", status, err)
	}
	var initialized bool
	r.checkpointInit = func() error {
		initialized = true
		return nil
	}
	r.checkpointDir = *opts.CheckpointDir
	if err := cm.BindDeferredCheckpoint(opts, nil); err != nil || !initialized {
		t.Fatalf("BindDeferredCheckpoint after root preparation = %v, initialized = %t", err, initialized)
	}
}

func TestDeferredRestoreDirectoryMismatchIsRetryable(t *testing.T) {
	cm, r := newRestoreTestSession()
	r.checkpointInit = func() error { return nil }
	r.checkpointDir = sentryapi.CheckpointDirectory{Ino: 1}
	cm.l.restoreProgress.Store(uint32(restoreCheckpointBound))
	wrongDir := &sentryapi.CheckpointDirectory{Ino: 2}

	var status *sentryapi.RestoreStatus
	for _, claimed := range []bool{false, true} {
		cm.l.mu.Lock()
		r.loading = claimed
		cm.l.mu.Unlock()
		if err := cm.RestoreStatus(&sentryapi.RestoreStatusArgs{
			ForChildRestore: true,
			CheckpointDir:   wrongDir,
		}, &status); !errors.Is(err, errCheckpointDirectoryMismatch) {
			t.Fatalf("RestoreStatus() with loading=%t = %v, want directory mismatch", claimed, err)
		}
		cm.l.mu.Lock()
		intact := cm.l.state == restoringUnstarted && cm.l.restoreErr == nil && cm.restorer == r && r.loading == claimed
		cm.l.mu.Unlock()
		if !intact {
			t.Fatalf("directory mismatch changed the session with loading=%t", claimed)
		}
	}
}

func TestDeferredRestoreStatusAfterCompletion(t *testing.T) {
	cm, _ := newRestoreTestSession()
	cm.l.mu.Lock()
	cm.l.state = restored
	cm.restorer = nil
	cm.l.restoreProgress.Store(uint32(restoreKernelStarted))
	cm.l.mu.Unlock()

	var status *sentryapi.RestoreStatus
	if err := cm.RestoreStatus(&sentryapi.RestoreStatusArgs{}, &status); err != nil || status == nil || !status.CheckpointBound || !status.KernelStarted {
		t.Fatalf("RestoreStatus() = (%v, %v), want a bound checkpoint and started kernel", status, err)
	}
	// A pathless restore still needs to pass the restore preflight.
	if err := cm.RestoreStatus(&sentryapi.RestoreStatusArgs{ForChildRestore: true}, &status); err == nil {
		t.Fatal("restore preflight succeeded after the session completed")
	}
}

func TestDeferredRestoreStatusSnapshotWithoutLoaderLock(t *testing.T) {
	for _, tc := range []struct {
		name     string
		progress restoreProgress
		want     *sentryapi.RestoreStatus
	}{
		{name: "inactive", progress: restoreInactive},
		{name: "unbound", progress: restoreUnbound, want: &sentryapi.RestoreStatus{}},
		{name: "bound", progress: restoreCheckpointBound, want: &sentryapi.RestoreStatus{CheckpointBound: true}},
		{name: "started", progress: restoreKernelStarted, want: &sentryapi.RestoreStatus{CheckpointBound: true, KernelStarted: true}},
		{name: "failed", progress: restoreProgressFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cm, r := newRestoreTestSession()
			r.deferred = true
			cm.l.mu.Lock()
			defer cm.l.mu.Unlock()
			var wantErr error
			if tc.progress == restoreProgressFailed {
				wantErr = errors.New("checkpoint initialization failed")
				cm.failRestoreLocked(wantErr)
			} else {
				cm.l.restoreProgress.Store(uint32(tc.progress))
			}
			var got *sentryapi.RestoreStatus
			result := make(chan error, 1)
			go func() { result <- cm.RestoreStatus(&sentryapi.RestoreStatusArgs{}, &got) }()
			if err := waitRestoreTestResult(t, result); err != wantErr {
				t.Fatalf("RestoreStatus() error = %v, want %v", err, wantErr)
			}
			if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
				t.Fatalf("RestoreStatus() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestDeferredRestoreRejectsInitializedChild(t *testing.T) {
	cm, r := newRestoreTestSession()
	r.checkpointInit = func() error { return nil }
	f, err := os.CreateTemp(t.TempDir(), "child-payload")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r.mainMF, err = createMemoryFile(false, HostTHP{})
	if err != nil {
		t.Fatal(err)
	}
	var metadata bytes.Buffer
	if err := r.mainMF.SaveTo(context.Background(), &metadata, &pgalloc.SaveOpts{}); err != nil {
		t.Fatal(err)
	}
	pages, err := fd.NewFromFile(f)
	if err != nil {
		t.Fatal(err)
	}
	r.asyncMFLoader = kernel.NewAsyncMFLoader(io.NopCloser(&metadata),
		stateio.NewPagesFileFDReaderDefault(int32(pages.Release()), 1), r.mainMF, nil, pgalloc.AsyncPagesFileLoadOpts{})
	if err := r.asyncMFLoader.WaitMainMFStart(); err != nil {
		t.Fatal(err)
	}
	good := sentryapi.StartArgs{Spec: &specs.Spec{Process: &specs.Process{}}, Conf: testConfig(), CID: "good",
		NumGoferFilestoreFDs: 1, IsDevIoFilePresent: true}
	good.Files = []*os.File{f, f, f, f, f, f}
	bound, files, err := cm.initCheckpointSubcontainer(&good)
	if err != nil || bound != r {
		t.Fatalf("initializing valid child: %v", err)
	}

	// The valid child holds the initialized session, but has not registered.
	wrong := good
	wrong.CID = "wrong"
	wrong.Spec = nil
	var reply sentryapi.RestoreReply
	want := cm.RestoreSubcontainer(&wrong, &reply)
	if want == nil || !strings.Contains(want.Error(), "start arguments missing spec") {
		t.Fatalf("RestoreSubcontainer(wrong) = %v, want missing spec", want)
	}
	if started, err := bound.restoreSubcontainer(&good, files); started || err != want {
		t.Fatalf("resuming valid child = (%t, %v), want (false, %v)", started, err, want)
	}
	if err := cm.l.waitRestore(); err != want || r.loading || len(r.containers) != 1 {
		t.Fatalf("WaitRestore() = %v, loading = %t, registrations = %d, want %v, false, 1", err, r.loading, len(r.containers), want)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		target, _ := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if target == f.Name() {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("found %d descriptors for child payload and pages reader, want only the original", count)
	}
}

type blockedRestoreReader struct {
	statefile.Reader
	closing    chan struct{}
	allowClose chan struct{}
}

func (r blockedRestoreReader) Close() error {
	close(r.closing)
	<-r.allowClose
	return nil
}

func TestDeferredRestorePublishesBeforeCleanup(t *testing.T) {
	cm, r := newRestoreTestSession()
	cm.l.root.conf = testConfig()
	cm.l.root.conf.Network = config.NetworkPlugin
	cm.l.root.conf.RestoreSpecValidation = config.RestoreSpecValidationIgnore
	reader := blockedRestoreReader{closing: make(chan struct{}), allowClose: make(chan struct{})}
	r.stateFile = reader
	unblock := sync.OnceFunc(func() { close(reader.allowClose) })
	defer unblock()
	result := make(chan error, 1)
	go func() {
		_, err := r.restoreContainerInfo(&containerInfo{cid: "last", spec: &specs.Spec{}}, nil)
		result <- err
	}()
	select {
	case <-reader.closing:
	case err := <-result:
		t.Fatalf("restore returned before reader cleanup: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for reader cleanup")
	}
	wait := make(chan error, 1)
	go func() { wait <- cm.l.waitRestore() }()
	var published error
	select {
	case err := <-wait:
		published = err
		if err == nil || !strings.Contains(err.Error(), "checkpoint not supported") {
			t.Fatalf("WaitRestore() = %v, want the network validation error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WaitRestore blocked behind reader cleanup")
	}
	unblock()
	select {
	case err := <-result:
		if err != published {
			t.Fatalf("restore error = %v, want %v", err, published)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("restore did not finish cleanup")
	}
}
