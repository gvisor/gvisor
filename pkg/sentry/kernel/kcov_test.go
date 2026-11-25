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
	"context"
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/state"
)

func TestKcovSaveRestore(t *testing.T) {
	original := &Kcov{mf: new(pgalloc.MemoryFile)}
	size := uint64(hostarch.PageSize / 8)
	if err := original.InitTrace(size); err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	if _, err := state.Save(t.Context(), &data, &original); err != nil {
		t.Fatal(err)
	}

	mf := new(pgalloc.MemoryFile)
	ctx := context.WithValue(t.Context(), pgalloc.CtxMemoryFile, mf)
	var restored *Kcov
	if _, err := state.Load(ctx, &data, &restored); err != nil {
		t.Fatal(err)
	}
	if got, want := restored.mf, mf; got != want {
		t.Errorf("restored memory file = %p, want %p", got, want)
	}
	restored.mu.Lock()
	defer restored.mu.Unlock()
	if got, want := restored.mode, uint8(linux.KCOV_MODE_INIT); got != want {
		t.Errorf("restored mode = %d, want %d", got, want)
	}
	if got, want := restored.size, size; got != want {
		t.Errorf("restored size = %d, want %d", got, want)
	}
}

// TestKcovTaskWorkSkipsNonOwner checks that kcov task work still queued on a
// task that no longer owns kcov, on its next return to user space or at exit,
// does not use the kcov area of the task that owns it now.
func TestKcovTaskWorkSkipsNonOwner(t *testing.T) {
	const name = "kcov-test-memory"
	memfd, err := memutil.CreateMemFD(name, 0)
	if err != nil {
		t.Fatalf("CreateMemFD failed: %v", err)
	}
	memfile := os.NewFile(uintptr(memfd), name)
	mf, err := pgalloc.NewMemoryFile(memfile, pgalloc.MemoryFileOpts{
		DisableMemoryAccounting: true,
	})
	if err != nil {
		memfile.Close()
		t.Fatalf("NewMemoryFile failed: %v", err)
	}
	t.Cleanup(mf.Destroy)

	size := uint64(hostarch.PageSize / 8)
	fr, err := mf.Allocate(size*8, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate failed: %v", err)
	}
	kcov := &Kcov{mf: mf}
	if err := kcov.InitTrace(size); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { kcov.Clear(pkgcontext.Background()) })

	// The owner's session has recorded some PCs.
	const ownerCount = 3
	bs, err := mf.MapInternal(memmap.FileRange{fr.Start, fr.Start + 8}, hostarch.Write)
	if err != nil {
		t.Fatalf("MapInternal failed: %v", err)
	}
	var buf [8]byte
	hostarch.ByteOrder.PutUint64(buf[:], ownerCount)
	if _, err := safemem.CopySeq(bs, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:]))); err != nil {
		t.Fatalf("writing the kcov count failed: %v", err)
	}

	owner := &Task{}
	kcov.mu.Lock()
	kcov.mode = linux.KCOV_MODE_TRACE_PC
	kcov.owningTask = owner
	kcov.mappable = mm.NewSpecialMappable("[kcov]", mf, fr)
	kcov.mu.Unlock()

	countRead := func() uint64 {
		kcov.mu.Lock()
		defer kcov.mu.Unlock()
		return kcov.count
	}

	exiting := &Task{}
	exiting.RegisterWork(kcov)
	exiting.runTaskWork(true /* exiting */)
	if got := countRead(); got != 0 {
		t.Errorf("kcov count after exiting non-owner's task work = %d, want 0 (area not read)", got)
	}

	former := &Task{}
	former.RegisterWork(kcov)
	former.runTaskWork(false /* exiting */)
	if got := countRead(); got != 0 {
		t.Errorf("kcov count after former owner's task work = %d, want 0 (area not read)", got)
	}
	if got := former.taskWorkCount.Load(); got != 0 {
		t.Errorf("former owner's task work count = %d, want 0", got)
	}

	owner.RegisterWork(kcov)
	owner.runTaskWork(false /* exiting */)
	if got := owner.taskWorkCount.Load(); got != 1 {
		t.Errorf("owner's task work count = %d, want 1", got)
	}
	if got := countRead(); got != ownerCount {
		t.Errorf("kcov count after owner task work = %d, want %d", got, ownerCount)
	}
}
