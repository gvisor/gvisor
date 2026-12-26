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

package pgalloc

import (
	"bytes"
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
)

// waitExternalRelease waits for decommit, not just DecRef's bookkeeping.
func waitExternalRelease(t *testing.T, f *MemoryFile) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		done := !f.haveWaste
		f.mu.Unlock()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for memory release")
		}
		runtime.Gosched()
	}
}

func TestFilestoreSnapshotSurvivesRelease(t *testing.T) {
	for _, huge := range []bool{false, true} {
		t.Run(map[bool]string{false: "small", true: "huge"}[huge], func(t *testing.T) {
			dir := t.TempDir()
			file := openSaveTestFile(t, dir)
			opts := MemoryFileOpts{DiskBackedFile: true, DisableMemoryAccounting: true, DecommitOnDestroy: true, ExpectHugepages: huge}
			f, err := NewMemoryFile(file, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Destroy()
			snapshot := openSaveTestFile(t, dir)
			defer snapshot.Close()
			// Probe before allocating to distinguish an unsupported test filesystem.
			if _, _, errno := unix.Syscall(unix.SYS_IOCTL, snapshot.Fd(), unix.FICLONE, file.Fd()); errno != 0 {
				if errno == unix.EOPNOTSUPP || errno == unix.ENOTTY || errno == unix.EINVAL {
					t.Skipf("reflink unsupported: %v", errno)
				}
				t.Fatal(errno)
			}
			size := uint64(hostarch.PageSize)
			if huge {
				size = uint64(hostarch.HugePageSize)
			}
			fr, err := f.Allocate(size, AllocOpts{Mode: AllocateUncommitted, Huge: huge})
			if err != nil {
				t.Fatal(err)
			}
			writeMappedPage(f, fr, 0, 0x5a)
			waste, err := f.Allocate(uint64(hostarch.PageSize), AllocOpts{Mode: AllocateUncommitted})
			if err != nil {
				t.Fatal(err)
			}
			writeMappedPage(f, waste, 0, 0xff)
			// Model file growth followed by a failed mmap in extendChunksLocked.
			sizeBeforeGrowth := int64(len(f.chunksLoad())) * chunkSize
			if err := file.Truncate(sizeBeforeGrowth + chunkSize); err != nil {
				t.Fatal(err)
			}
			f.DecRef(waste)
			var metadata bytes.Buffer
			if err := f.SaveTo(context.Background(), &metadata, &SaveOpts{FilestoreSnapshots: []*os.File{snapshot}}); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, hostarch.PageSize)
			if _, err := snapshot.ReadAt(data, int64(waste.Start)); err != nil || data[17] != 0 {
				t.Fatalf("waste was not drained before capture: got %#x, err %v", data[17], err)
			}
			if st, err := file.Stat(); err != nil || st.Size() != sizeBeforeGrowth+chunkSize {
				t.Fatalf("snapshot changed source length: %v, %v", st, err)
			}
			f.DecRef(fr)
			waitExternalRelease(t, f)
			if _, err := file.ReadAt(data, int64(fr.Start)); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, make([]byte, len(data))) {
				t.Fatal("source released range was not cleared")
			}
			if _, err := snapshot.ReadAt(data, int64(fr.Start)); err != nil {
				t.Fatal(err)
			}
			if data[17] != 0x5a {
				t.Fatal("source release modified snapshot")
			}
			clone := openSaveTestFile(t, dir)
			if _, _, errno := unix.Syscall(unix.SYS_IOCTL, clone.Fd(), unix.FICLONE, snapshot.Fd()); errno != 0 {
				clone.Close()
				t.Fatal(errno)
			}
			opts.RestoreExternal = true
			restored, err := NewMemoryFile(clone, opts)
			if err != nil {
				clone.Close()
				t.Fatal(err)
			}
			defer restored.Destroy()
			if err := restored.LoadFrom(context.Background(), &metadata, &LoadOpts{}); err != nil {
				t.Fatal(err)
			}
			restored.forEachMappingSlice(fr, func(data []byte) {
				if data[17] != 0x5a {
					t.Error("restored contents differ")
				}
			})
			restored.DecRef(fr)
			waitExternalRelease(t, restored)
			if _, err := snapshot.ReadAt(data, int64(fr.Start)); err != nil || data[17] != 0x5a {
				t.Fatalf("clone release modified template: %v", err)
			}
		})
	}
}

func TestFilestoreSnapshotRequiresMatchingClone(t *testing.T) {
	dir := t.TempDir()
	source := newSaveTestMemoryFile(t, dir, true)
	allocateSaveTestPages(t, source)
	var metadata bytes.Buffer
	source.mu.Lock()
	err := source.writeMetadata(&metadata, true /* external */)
	source.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		adopt   bool
		wantErr string
	}{
		{"missing", false, "requires a private snapshot clone"},
		{"truncated", true, "does not match chunk table size"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSaveTestMemoryFileWithOpts(t, dir, MemoryFileOpts{DiskBackedFile: true, RestoreExternal: tc.adopt})
			err := f.LoadFrom(context.Background(), bytes.NewReader(metadata.Bytes()), &LoadOpts{})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("LoadFrom: got %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestOrdinaryCheckpointClearsRestoreClone(t *testing.T) {
	dir := t.TempDir()
	f := newSaveTestMemoryFile(t, dir, true)
	fr := allocateSaveTestPages(t, f)
	pwritePage(t, f, fr, 2, 0x6b)
	var checkpoint bytes.Buffer
	if err := f.SaveTo(context.Background(), &checkpoint, &SaveOpts{}); err != nil {
		t.Fatal(err)
	}
	clone := openSaveTestFile(t, dir)
	// Old contents in an uncommitted page must not survive an ordinary load.
	if _, err := clone.WriteAt(bytes.Repeat([]byte{0xff}, int(hostarch.PageSize)), int64(fr.Start)); err != nil {
		t.Fatal(err)
	}
	restored, err := NewMemoryFile(clone, MemoryFileOpts{DiskBackedFile: true, DisableMemoryAccounting: true, RestoreExternal: true})
	if err != nil {
		clone.Close()
		t.Fatal(err)
	}
	defer restored.Destroy()
	if err := restored.LoadFrom(context.Background(), &checkpoint, &LoadOpts{}); err != nil {
		t.Fatal(err)
	}
	want := make([]byte, fr.Length())
	want[2*hostarch.PageSize+17] = 0x6b
	restored.forEachMappingSlice(fr, func(got []byte) {
		if !bytes.Equal(got, want) {
			t.Error("old clone data survived ordinary restore")
		}
	})
	restored.DecRef(fr)
}

func TestFilestoreMetadataVersion(t *testing.T) {
	f := newSaveTestMemoryFile(t, "", false)
	f.mu.Lock()
	defer f.mu.Unlock()
	pb := f.exportMetadataProto()
	if pb.Version != 1 || pb.ContentExternal {
		t.Fatalf("ordinary save changed the metadata format: %v", pb)
	}
	pb.ContentExternal = true
	if err := f.importMetadataProto(pb); err == nil {
		t.Fatal("version 1 accepted external content")
	}
	pb.Version = 2
	pb.ContentExternal = false
	if err := f.importMetadataProto(pb); err == nil {
		t.Fatal("version 2 accepted inline content")
	}
}
