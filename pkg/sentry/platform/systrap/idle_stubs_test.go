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

package systrap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// These tests start real stub processes. The host kernel is the producer of
// the process tree, the descriptor table, and the mappings that they count.

// sharedPlatform is the one platform of the test binary. The source stub of
// globalPool keeps the memory file of the first platform, so all tests use it.
var sharedPlatform = sync.OnceValues(func() (*Systrap, error) {
	return New(platform.Options{})
})

// mapAddr is the guest address where the tests map one page. It lies far
// below the stub region, which sits at the top of the address space.
const mapAddr = hostarch.Addr(1 << 28)

func requirePlatform(t *testing.T) *Systrap {
	t.Helper()
	p, err := sharedPlatform()
	if err != nil {
		t.Skipf("systrap engine unavailable: %v", err)
	}
	drainIdleStubs()
	t.Cleanup(drainIdleStubs)
	return p
}

// useIdleLimit replaces the bound of the idle pool for one test.
func useIdleLimit(t *testing.T, k int) {
	t.Helper()
	old := idleStubLimit
	idleStubLimit = func() int { return k }
	t.Cleanup(func() {
		drainIdleStubs()
		idleStubLimit = old
	})
}

// drainIdleStubs destroys every stub in the idle pool.
func drainIdleStubs() {
	for sp := globalPool.fetchAvailable(); sp != nil; sp = globalPool.fetchAvailable() {
		sp.destroyIdle()
	}
}

// childPIDs returns the child processes of the test process. A zombie that
// the test process did not reap counts as a child.
func childPIDs(t testing.TB) map[int]struct{} {
	t.Helper()
	files, err := filepath.Glob("/proc/self/task/*/children")
	if err != nil {
		t.Fatalf("glob /proc/self/task/*/children: %v", err)
	}
	pids := make(map[int]struct{})
	if len(files) > 0 {
		for _, f := range files {
			b, err := os.ReadFile(f)
			if os.IsNotExist(err) {
				continue // The Go runtime ended this thread.
			}
			if err != nil {
				t.Fatalf("read %s: %v", f, err)
			}
			for _, field := range strings.Fields(string(b)) {
				pid, err := strconv.Atoi(field)
				if err != nil {
					t.Fatalf("parse child pid %q in %s: %v", field, f, err)
				}
				pids[pid] = struct{}{}
			}
		}
		return pids
	}

	selfPID := os.Getpid()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatalf("read /proc: %v", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == selfPID {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "stat"))
		if err != nil {
			continue
		}
		closeParen := strings.LastIndexByte(string(b), ')')
		if closeParen < 0 {
			continue
		}
		fields := strings.Fields(string(b[closeParen+1:]))
		if len(fields) < 2 {
			continue
		}
		ppid, err := strconv.Atoi(fields[1])
		if err == nil && ppid == selfPID {
			pids[pid] = struct{}{}
		}
	}
	return pids
}

func countChildren(t testing.TB) int {
	t.Helper()
	return len(childPIDs(t))
}

// sysmsgWorkerPIDs returns the host PIDs of the sysmsg workers of sp.
func sysmsgWorkerPIDs(sp *subprocess) []int {
	sp.sysmsgThreadsMu.RLock()
	defer sp.sysmsgThreadsMu.RUnlock()
	pids := make([]int, 0, len(sp.sysmsgThreads))
	for _, st := range sp.sysmsgThreads {
		pids = append(pids, int(st.thread.tid))
	}
	return pids
}

func requireHostProcessExited(t *testing.T, pid int) {
	t.Helper()
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatalf("reading host process %d status: %v", pid, err)
	}
	i := strings.LastIndex(string(stat), ") ")
	if i < 0 || i+2 >= len(stat) {
		t.Fatalf("host process %d still running: %q", pid, string(stat))
	}
	state := stat[i+2]
	if state != 'Z' && state != 'X' && state != 'x' {
		t.Fatalf("host process %d still running: %q", pid, string(stat[i+2:]))
	}
}

func newTestAddressSpace(p *Systrap) (*subprocess, error) {
	as, err := p.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		return nil, err
	}
	return as.(*subprocess), nil
}

// mapAndUnmapPage maps one page of the platform memory file into the address
// space and unmaps it. The call goes through the syscall thread of the stub.
func mapAndUnmapPage(p *Systrap, as platform.AddressSpace) error {
	fr, err := p.memoryFile.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		return fmt.Errorf("allocate: %w", err)
	}
	defer p.memoryFile.DecRef(fr)
	if err := as.MapFile(mapAddr, p.memoryFile, fr, hostarch.ReadWrite, false); err != nil {
		return fmt.Errorf("MapFile: %w", err)
	}
	as.Unmap(mapAddr, uint64(hostarch.PageSize))
	return nil
}

// spaceSet holds the live address spaces of one test. The cleanup of the test
// releases the address spaces that the test did not release, so a failed test
// does not leave live stubs for the next test.
type spaceSet struct {
	spaces   []*subprocess
	released map[*subprocess]bool
}

// useAddressSpaces creates n address spaces and uses each one.
func useAddressSpaces(t *testing.T, p *Systrap, n int) *spaceSet {
	t.Helper()
	set := &spaceSet{released: make(map[*subprocess]bool)}
	t.Cleanup(func() { set.release(set.spaces...) })
	for i := range n {
		sp, err := newTestAddressSpace(p)
		if err != nil {
			t.Fatalf("NewAddressSpace %d of %d: %v", i, n, err)
		}
		set.spaces = append(set.spaces, sp)
		if err := mapAndUnmapPage(p, sp); err != nil {
			t.Fatalf("address space %d of %d: %v", i, n, err)
		}
	}
	return set
}

// release releases each address space that is still live.
func (g *spaceSet) release(spaces ...*subprocess) {
	for _, sp := range spaces {
		if !g.released[sp] {
			g.released[sp] = true
			sp.Release()
		}
	}
}

func TestReleasedStubsStayWithinTheIdleBound(t *testing.T) {
	p := requirePlatform(t)
	const k = 2
	useIdleLimit(t, k)

	for round := 1; round <= 2; round++ {
		set := useAddressSpaces(t, p, 8)
		if got, want := countChildren(t), 8+1; got != want {
			t.Fatalf("round %d: %d live address spaces: %d child processes, want %d (live stubs plus the source stub)", round, len(set.spaces), got, want)
		}
		set.release(set.spaces...)
		if got, want := countChildren(t), k+1; got != want {
			t.Fatalf("round %d: after releasing 8 address spaces with bound %d: %d child processes, want %d (pooled stubs plus the source stub)", round, k, got, want)
		}
	}
}

func TestStubOutlivesAddressSpaceUntilTheLastContextReleases(t *testing.T) {
	p := requirePlatform(t)
	useIdleLimit(t, 0)

	sp, err := newTestAddressSpace(p)
	if err != nil {
		t.Fatalf("NewAddressSpace: %v", err)
	}
	spaceReleased := false
	t.Cleanup(func() {
		if !spaceReleased {
			sp.Release()
		}
	})
	sc, err := sp.getSharedContext()
	if err != nil {
		t.Fatalf("getSharedContext: %v", err)
	}
	contextReleased := false
	t.Cleanup(func() {
		if !contextReleased {
			sc.release()
		}
	})
	spaceReleased = true
	sp.Release()
	if got, want := countChildren(t), 2; got != want {
		t.Fatalf("a shared context still uses the stub: %d child processes, want %d", got, want)
	}
	contextReleased = true
	sc.release()
	if got, want := countChildren(t), 1; got != want {
		t.Fatalf("the last shared context released the stub: %d child processes, want %d (the source stub)", got, want)
	}
}

// stubMemoryRanges returns every memory-file range owned by sp.
func stubMemoryRanges(sp *subprocess) []memmap.FileRange {
	ranges := []memmap.FileRange{
		sp.syscallThread.stackRange,
		sp.contextQueueRange,
		sp.threadContextRange,
	}
	sp.sysmsgThreadsMu.Lock()
	for _, st := range sp.sysmsgThreads {
		ranges = append(ranges, st.stackRange)
	}
	sp.sysmsgThreadsMu.Unlock()
	sp.failedSysmsgMu.Lock()
	for _, f := range sp.failedSysmsgThreads {
		ranges = append(ranges, f.stackRange)
	}
	sp.failedSysmsgMu.Unlock()
	return ranges
}

func openFDs(t testing.TB) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	return len(entries)
}

func TestDestroyingEveryReleasedStubLeaksNothing(t *testing.T) {
	p := requirePlatform(t)
	useIdleLimit(t, 0)

	// Warm up, so that lazy initialization of the test process does not sit
	// between the baseline and the final counts.
	for range 8 {
		sp, err := newTestAddressSpace(p)
		if err != nil {
			t.Fatalf("NewAddressSpace: %v", err)
		}
		if err := mapAndUnmapPage(p, sp); err != nil {
			sp.Release()
			t.Fatalf("use address space: %v", err)
		}
		sp.Release()
	}
	baselineFds := openFDs(t)
	baselineChildren := countChildren(t)

	const rounds = 100
	for i := range rounds {
		sp, err := newTestAddressSpace(p)
		if err != nil {
			t.Fatalf("NewAddressSpace: %v", err)
		}
		if err := mapAndUnmapPage(p, sp); err != nil {
			sp.Release()
			t.Fatalf("use address space: %v", err)
		}
		ranges := stubMemoryRanges(sp)
		workers := sysmsgWorkerPIDs(sp)
		sp.Release()
		for _, fr := range ranges {
			if !isFreed(p.memoryFile, fr) {
				t.Fatalf("round %d: range %v of the destroyed stub was not released", i, fr)
			}
		}
		// Check the exact workers in addition to the Sentry's child count.
		for _, pid := range workers {
			requireHostProcessExited(t, pid)
		}
		if got := openFDs(t); got != baselineFds {
			t.Fatalf("round %d: %d open descriptors, want %d", i, got, baselineFds)
		}
		if got := countChildren(t); got != baselineChildren {
			t.Fatalf("round %d: %d child processes, want %d", i, got, baselineChildren)
		}
	}
}

// TestFailedSysmsgStackReclaimedOnEviction fails a sysmsg thread creation
// after its stack is mapped into the stub, then evicts the stub and checks
// that the failed stack is reclaimed and the orphan worker exited.
func TestFailedSysmsgStackReclaimedOnEviction(t *testing.T) {
	p := requirePlatform(t)
	useIdleLimit(t, 0)
	if maxSysmsgThreads < 2 {
		t.Skip("need an available sysmsg stack ID")
	}

	sp, err := newTestAddressSpace(p)
	if err != nil {
		t.Fatalf("NewAddressSpace: %v", err)
	}
	released := false
	t.Cleanup(func() {
		if !released {
			sp.Release()
		}
	})
	// Fail the next sysmsg thread creation after its stack is mapped into the
	// stub.
	failSysmsgThreadAfterStackMapped = func() error {
		return fmt.Errorf("test-induced sysmsg thread failure")
	}
	defer func() { failSysmsgThreadAfterStackMapped = nil }()
	if err := sp.createSysmsgThread(); err == nil {
		t.Fatalf("createSysmsgThread succeeded with the failure hook armed, want error")
	}

	sp.failedSysmsgMu.Lock()
	n := len(sp.failedSysmsgThreads)
	var fr memmap.FileRange
	var failedPID int
	if n == 1 {
		fr = sp.failedSysmsgThreads[0].stackRange
		failedPID = int(sp.failedSysmsgThreads[0].thread.tid)
	}
	sp.failedSysmsgMu.Unlock()
	if n != 1 {
		t.Fatalf("failed sysmsg creations: got %d, want 1", n)
	}

	// The failed stack stays allocated while the stub lives.
	if isFreed(p.memoryFile, fr) {
		t.Fatalf("failed sysmsg stack %v was released while the stub lives", fr)
	}
	workers := sysmsgWorkerPIDs(sp)

	// Evicting the stub destroys it and reclaims the failed stack.
	released = true
	sp.Release()
	if !isFreed(p.memoryFile, fr) {
		t.Fatalf("failed sysmsg stack %v was not released on eviction", fr)
	}
	requireHostProcessExited(t, failedPID)
	for _, pid := range workers {
		requireHostProcessExited(t, pid)
	}
}

func TestFailedSysmsgWorkerReapedWithoutMappedStack(t *testing.T) {
	for _, tc := range []struct {
		name string
		hook *func() error
	}{
		{"before handoff", &failSysmsgThreadBeforeHandoff},
		{"before stack mapping", &failSysmsgThreadBeforeStackMapped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := requirePlatform(t)
			useIdleLimit(t, 0)
			if maxSysmsgThreads < 2 && tc.hook == &failSysmsgThreadBeforeStackMapped {
				t.Skip("need an available sysmsg stack ID")
			}
			set := useAddressSpaces(t, p, 1)
			sp := set.spaces[0]
			*tc.hook = func() error { return fmt.Errorf("test-induced sysmsg worker failure") }
			defer func() { *tc.hook = nil }()
			if err := sp.createSysmsgThread(); err == nil {
				t.Fatal("createSysmsgThread succeeded with the failure hook armed")
			}
			sp.failedSysmsgMu.Lock()
			n := len(sp.failedSysmsgThreads)
			var failed failedSysmsgThread
			if n == 1 {
				failed = sp.failedSysmsgThreads[0]
			}
			sp.failedSysmsgMu.Unlock()
			if n != 1 || failed.stackRange.Length() != 0 {
				t.Fatalf("failed workers = %d, want one worker without a stack", n)
			}
			if err := mapAndUnmapPage(p, sp); err != nil {
				t.Fatalf("live stub stopped handling requests after worker setup failed: %v", err)
			}
			workers := sysmsgWorkerPIDs(sp)
			set.release(sp)
			requireHostProcessExited(t, int(failed.thread.tid))
			for _, pid := range workers {
				requireHostProcessExited(t, pid)
			}
		})
	}
}

func TestFirstFailedSysmsgWorkerDestroysUnpublishedStub(t *testing.T) {
	p := requirePlatform(t)
	useIdleLimit(t, 0)
	children := countChildren(t)
	fds := openFDs(t)
	failSysmsgThreadBeforeHandoff = func() error {
		return fmt.Errorf("test-induced first sysmsg worker failure")
	}
	defer func() { failSysmsgThreadBeforeHandoff = nil }()
	if sp, err := newTestAddressSpace(p); err == nil {
		sp.Release()
		t.Fatal("NewAddressSpace succeeded with the first-worker failure hook armed")
	}
	if got := countChildren(t); got != children {
		t.Errorf("child processes after failed construction = %d, want %d", got, children)
	}
	if got := openFDs(t); got != fds {
		t.Errorf("open descriptors after failed construction = %d, want %d", got, fds)
	}
	failSysmsgThreadBeforeHandoff = nil
	useAddressSpaces(t, p, 1)
}

func TestCanceledStartupRetiresStubBeforeReleasingBacking(t *testing.T) {
	requirePlatform(t)
	baseline := countChildren(t)
	mf, err := createMemoryFile()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	created := make(chan *subprocess, 1)
	finished := make(chan error, 1)
	backingReleased := make(chan struct{})
	releaseBlocked := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(releaseBlocked) })
	t.Cleanup(func() {
		cancel()
		unblock()
		select {
		case <-backingReleased:
		case <-time.After(stubExitTimeout):
			t.Error("startup retirement did not release backing")
		}
	})
	go func() {
		_, err := startSubprocess(ctx, func() (*subprocess, error) {
			sp, err := newUnpublishedSubprocess(ctx, globalPool.source.createStub, mf, true, false)
			created <- sp
			<-releaseBlocked
			return sp, err
		}, func() {
			mf.Destroy()
			close(backingReleased)
		})
		finished <- err
	}()
	select {
	case sp := <-created:
		if sp == nil {
			t.Fatal("could not create the unpublished stub")
		}
	case <-time.After(stubExitTimeout):
		t.Fatal("stub creation did not finish")
	}
	cancel()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("startSubprocess returned %v, want context.Canceled", err)
		}
	case <-time.After(stubExitTimeout):
		t.Fatal("startup waited for blocked constructor after cancellation")
	}
	select {
	case <-backingReleased:
		t.Fatal("startup released backing while its constructor still owned a live stub")
	default:
	}
	unblock()
	select {
	case <-backingReleased:
	case <-time.After(stubExitTimeout):
		t.Fatal("retirement did not release backing")
	}
	if got := countChildren(t); got != baseline {
		t.Fatalf("child processes after cancelled startup = %d, want %d", got, baseline)
	}
}

func TestSeccompNotifyReturnsAfterLeaderExitWithRetainedWorker(t *testing.T) {
	p := requirePlatform(t)
	useIdleLimit(t, 0)
	set := useAddressSpaces(t, p, 1)
	sp := set.spaces[0]
	if sp.syscallThread.seccompNotify.Load() < 0 {
		t.Skip("seccomp user notification unavailable")
	}
	failSysmsgThreadBeforeHandoff = func() error { return errors.New("test-induced worker failure before PDEATHSIG") }
	defer func() { failSysmsgThreadBeforeHandoff = nil }()
	if err := sp.createSysmsgThread(); err == nil {
		t.Fatal("createSysmsgThread succeeded with the failure hook armed")
	}
	leader := sp.syscallThread.thread
	leader.killPinned()
	if !leader.waitPinned(time.Now().Add(stubExitTimeout)) {
		t.Fatal("leader did not exit")
	}
	if err := sp.syscallThread.waitForSeccompNotify(); !errors.Is(err, errDeadSubprocess) {
		t.Fatalf("waitForSeccompNotify after leader exit = %v, want %v", err, errDeadSubprocess)
	}
}

func TestFirstWorkerDoesNotPublishStubIfLeaderCannotResume(t *testing.T) {
	p := requirePlatform(t)
	useIdleLimit(t, 0)
	if !seccompNotifyIsSupported {
		t.Skip("seccomp user notification unavailable: test requires the initial notification to prove restoration; pidfd SIGCONT alone can succeed during exit")
	}
	children := countChildren(t)
	fds := openFDs(t)
	workerMapped := false
	failSysmsgThreadAfterStackMapped = func() error {
		workerMapped = true
		return nil
	}
	onSyscallThreadDetached = func(leader *thread) {
		if workerMapped {
			leader.killPinned()
		}
	}
	defer func() {
		failSysmsgThreadAfterStackMapped = nil
		onSyscallThreadDetached = nil
	}()
	if sp, err := newTestAddressSpace(p); err == nil {
		sp.Release()
		t.Fatal("NewAddressSpace published a stub whose leader could not resume")
	}
	if !workerMapped {
		t.Fatal("the address-space constructor stopped before first worker setup")
	}
	if got := countChildren(t); got != children {
		t.Errorf("child processes after failed leader resume = %d, want %d", got, children)
	}
	if got := openFDs(t); got != fds {
		t.Errorf("open descriptors after failed leader resume = %d, want %d", got, fds)
	}
}

func TestIdleBoundHoldsUnderConcurrentReleaseAndMapFile(t *testing.T) {
	p := requirePlatform(t)
	const k = 2
	useIdleLimit(t, k)

	const (
		churners = 4
		rounds   = 15
		steady   = 3
	)
	steadySet := useAddressSpaces(t, p, steady)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		failures []error
	)
	fail := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		failures = append(failures, err)
	}
	stop := make(chan struct{})

	// Steady address spaces call MapFile while churners destroy other stubs.
	var steadyWG sync.WaitGroup
	for i, sp := range steadySet.spaces {
		steadyWG.Add(1)
		go func() {
			defer steadyWG.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := mapAndUnmapPage(p, sp); err != nil {
					fail(fmt.Errorf("steady address space %d: %w", i, err))
					return
				}
			}
		}()
	}

	for i := range churners {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range rounds {
				sp, err := newTestAddressSpace(p)
				if err != nil {
					fail(fmt.Errorf("churner %d round %d: NewAddressSpace: %w", i, r, err))
					return
				}
				if err := mapAndUnmapPage(p, sp); err != nil {
					sp.Release()
					fail(fmt.Errorf("churner %d round %d: %w", i, r, err))
					return
				}
				sp.Release()
			}
		}()
	}
	wg.Wait()
	close(stop)
	steadyWG.Wait()
	steadySet.release(steadySet.spaces...)

	for _, err := range failures {
		t.Error(err)
	}
	if got, limit := countChildren(t), k+1; got > limit {
		t.Errorf("after the churn and releasing all address spaces: %d child processes, want at most %d", got, limit)
	}
}

func TestDefaultIdleBoundLimitsStubsToLivePlusBound(t *testing.T) {
	p := requirePlatform(t)
	k := idleStubLimit()

	atMost := func(stage string, live int) {
		t.Helper()
		if got, limit := countChildren(t), live+k+1; got > limit {
			t.Fatalf("%s: %d live address spaces and bound %d: %d child processes, want at most %d", stage, live, k, got, limit)
		}
	}

	set := useAddressSpaces(t, p, k+4)
	atMost("all live", len(set.spaces))
	half := len(set.spaces) / 2
	set.release(set.spaces[:half]...)
	atMost("half released", len(set.spaces)-half)
	set.release(set.spaces...)
	atMost("all released", 0)
	if got, want := countChildren(t), k+1; got != want {
		t.Fatalf("after releasing %d address spaces with bound %d: %d child processes, want %d (the bound plus the source stub)", len(set.spaces), k, got, want)
	}

	// A new round reuses the pooled stubs and stays within the bound.
	set = useAddressSpaces(t, p, k+4)
	atMost("second round, all live", len(set.spaces))
	set.release(set.spaces...)
	atMost("second round, all released", 0)
}
