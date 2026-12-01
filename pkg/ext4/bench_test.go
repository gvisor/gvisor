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

package ext4

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func makeBenchImage(b *testing.B, sizeBytes uint64) string {
	b.Helper()
	imgPath := filepath.Join(b.TempDir(), "bench.ext4")
	f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		b.Fatalf("create bench image: %v", err)
	}
	defer f.Close()
	if err := FormatFile(f, FormatOptions{SizeBytes: sizeBytes}); err != nil {
		b.Fatalf("FormatFile: %v", err)
	}
	return imgPath
}

func openBenchImage(b *testing.B, imgPath string, opts OpenOptions) *Image {
	b.Helper()
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		b.Fatalf("NewFileDevice: %v", err)
	}
	img, err := OpenWithOptions(dev, opts)
	if err != nil {
		dev.Close()
		b.Fatalf("OpenWithOptions: %v", err)
	}
	return img
}

// BenchmarkDiskBackedWrite measures ext4 WriteData across JBD2 commit and sync
// modes for 64B, 4KiB, and 32KiB writes.
func BenchmarkDiskBackedWrite(b *testing.B) {
	modes := []struct {
		name string
		opts OpenOptions
	}{
		{"PerOp_NoFsync", OpenOptions{CommitMode: CommitModePerOp, SyncMode: SyncModeNoFsync}},
		{"Batched_NoFsync", OpenOptions{CommitMode: CommitModeBatched, SyncMode: SyncModeNoFsync}},
		{"PerOp_Fsync", OpenOptions{CommitMode: CommitModePerOp, SyncMode: SyncModeFsync}},
	}
	sizes := []int{64, 4096, 32768}

	for _, mode := range modes {
		for _, sz := range sizes {
			b.Run(fmt.Sprintf("%s/size=%d", mode.name, sz), func(b *testing.B) {
				imgPath := makeBenchImage(b, 64*1024*1024)
				img := openBenchImage(b, imgPath, mode.opts)
				defer img.Close()

				now := time.Now()
				di, _, err := img.CreateRegularFile(RootIno, "data.bin", 0644, 0, 0, now)
				if err != nil {
					b.Fatalf("CreateRegularFile: %v", err)
				}
				payload := bytes.Repeat([]byte{0xAB}, sz)
				const maxOff = 32 * 1024 * 1024

				b.SetBytes(int64(sz))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					off := uint64((i * sz) % maxOff)
					if _, err := img.WriteData(di.Ino, off, payload, now); err != nil {
						b.Fatalf("WriteData: %v", err)
					}
				}
				if mode.opts.CommitMode == CommitModeBatched {
					if err := img.Commit(); err != nil {
						b.Fatalf("Commit: %v", err)
					}
				}
				b.StopTimer()
				st := img.Stats()
				b.ReportMetric(float64(st.CommitsTotal)/float64(max(b.N, 1)), "commits/op")
				b.ReportMetric(float64(st.JournalBlocksW)/float64(max(b.N, 1)), "jblks/op")
			})
		}
	}
}

// BenchmarkOverlayUpperBurst measures a container upper-layer workload:
// creating + writing 4 KiB + setting an inline xattr + unlinking files.
func BenchmarkOverlayUpperBurst(b *testing.B) {
	modes := []struct {
		name string
		opts OpenOptions
	}{
		{"PerOp_NoFsync", OpenOptions{CommitMode: CommitModePerOp, SyncMode: SyncModeNoFsync}},
		{"Batched_NoFsync", OpenOptions{CommitMode: CommitModeBatched, SyncMode: SyncModeNoFsync}},
	}
	for _, mode := range modes {
		b.Run(mode.name, func(b *testing.B) {
			imgPath := makeBenchImage(b, 64*1024*1024)
			img := openBenchImage(b, imgPath, mode.opts)
			defer img.Close()

			now := time.Now()
			dir, _, err := img.CreateDir(RootIno, "upper", 0755, 0, 0, now)
			if err != nil {
				b.Fatalf("CreateDir: %v", err)
			}
			payload := bytes.Repeat([]byte{0x5A}, 4096)

			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				name := fmt.Sprintf("f-%d", i)
				f, _, err := img.CreateRegularFile(dir.Ino, name, 0644, 0, 0, now)
				if err != nil {
					b.Fatalf("Create: %v", err)
				}
				if _, err := img.WriteData(f.Ino, 0, payload, now); err != nil {
					b.Fatalf("WriteData: %v", err)
				}
				if err := img.SetXattr(f.Ino, "user.overlay.origin", "test", 0, now); err != nil {
					b.Fatalf("SetXattr: %v", err)
				}
				if _, _, _, err := img.Unlink(dir.Ino, name, true, now); err != nil {
					b.Fatalf("Unlink: %v", err)
				}
			}
			if mode.opts.CommitMode == CommitModeBatched {
				if err := img.Commit(); err != nil {
					b.Fatalf("Commit: %v", err)
				}
			}
			b.StopTimer()
			st := img.Stats()
			b.ReportMetric(float64(st.CommitsTotal)/float64(max(b.N, 1)), "commits/cycle")
			b.ReportMetric(float64(st.JournalBlocksW)/float64(max(b.N, 1)), "jblks/cycle")
		})
	}
}

// BenchmarkJBD2Recovery measures mount-time JBD2 replay latency against a
// FileDevice after a crash with 200 committed-but-uncheckpointed files.
func BenchmarkJBD2Recovery(b *testing.B) {
	imgPath := makeBenchImage(b, 32*1024*1024)
	rawInit, err := os.ReadFile(imgPath)
	if err != nil {
		b.Fatalf("ReadFile: %v", err)
	}
	dev := newCrashRecordingDevice(rawInit)
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode: CommitModeBatched,
		SyncMode:   SyncModeNoFsync,
	})
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	now := time.Now()
	dir, _, err := img.CreateDir(RootIno, "rec", 0755, 0, 0, now)
	if err != nil {
		b.Fatalf("CreateDir: %v", err)
	}
	payload := bytes.Repeat([]byte("R"), 4096)
	for i := 0; i < 200; i++ {
		f, _, err := img.CreateRegularFile(dir.Ino, fmt.Sprintf("f-%03d", i), 0644, 0, 0, now)
		if err != nil {
			b.Fatalf("Create: %v", err)
		}
		if _, err := img.WriteData(f.Ino, 0, payload, now); err != nil {
			b.Fatalf("WriteData: %v", err)
		}
	}
	if err := img.Commit(); err != nil {
		b.Fatalf("Commit: %v", err)
	}
	crashed := append([]byte(nil), dev.data...)
	replayPath := filepath.Join(b.TempDir(), "replay.ext4")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		if err := os.WriteFile(replayPath, crashed, 0600); err != nil {
			b.Fatalf("WriteFile: %v", err)
		}
		f, err := os.OpenFile(replayPath, os.O_RDWR, 0)
		if err != nil {
			b.Fatalf("OpenFile: %v", err)
		}
		fdev, err := NewFileDevice(f)
		if err != nil {
			f.Close()
			b.Fatalf("NewFileDevice: %v", err)
		}
		b.StartTimer()
		rec, err := OpenWithOptions(fdev, OpenOptions{CommitMode: CommitModeBatched, SyncMode: SyncModeNoFsync})
		if err != nil {
			fdev.Close()
			b.Fatalf("Open(replay): %v", err)
		}
		b.StopTimer()
		_ = rec.Close()
	}
}

// BenchmarkConcurrentShadowCommits measures concurrent file creation + 4 KiB
// writes with shadow/frozen JBD2 background commits.
func BenchmarkConcurrentShadowCommits(b *testing.B) {
	imgPath := makeBenchImage(b, 64*1024*1024)
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		b.Fatalf("OpenFile: %v", err)
	}
	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		b.Fatalf("NewFileDevice: %v", err)
	}
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode:     CommitModeBatched,
		SyncMode:       SyncModeNoFsync,
		CommitInterval: 10 * time.Millisecond,
	})
	if err != nil {
		dev.Close()
		b.Fatalf("OpenWithOptions: %v", err)
	}
	defer img.Close()

	now := time.Now()
	dir, _, err := img.CreateDir(RootIno, "bench_conc", 0755, 0, 0, now)
	if err != nil {
		b.Fatalf("CreateDir: %v", err)
	}
	payload := bytes.Repeat([]byte("S"), 4096)
	var seq atomic.Int64

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			id := seq.Add(1)
			name := fmt.Sprintf("f-%d", id)
			fi, _, err := img.CreateRegularFile(dir.Ino, name, 0644, 0, 0, now)
			if err != nil {
				b.Errorf("CreateRegularFile: %v", err)
				return
			}
			if _, err := img.WriteData(fi.Ino, 0, payload, now); err != nil {
				b.Errorf("WriteData: %v", err)
				return
			}
			if _, _, _, err := img.Unlink(dir.Ino, name, true, now); err != nil {
				b.Errorf("Unlink: %v", err)
				return
			}
		}
	})
	b.StopTimer()
}

// BenchmarkHTreeLookupAndInsert measures HTree directory lookup latency on a
// 2,000-entry directory.
func BenchmarkHTreeLookupAndInsert(b *testing.B) {
	imgPath := makeBenchImage(b, 64*1024*1024)
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		b.Fatalf("OpenFile: %v", err)
	}
	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		b.Fatalf("NewFileDevice: %v", err)
	}
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode: CommitModeBatched,
		SyncMode:   SyncModeNoFsync,
	})
	if err != nil {
		dev.Close()
		b.Fatalf("OpenWithOptions: %v", err)
	}
	defer img.Close()

	now := time.Now()
	dir, _, err := img.CreateDir(RootIno, "htree_bench", 0755, 0, 0, now)
	if err != nil {
		b.Fatalf("CreateDir: %v", err)
	}
	target, _, err := img.CreateRegularFile(RootIno, "t", 0644, 0, 0, now)
	if err != nil {
		b.Fatalf("CreateRegularFile: %v", err)
	}
	const numEntries = 2000
	names := make([]string, numEntries)
	for i := 0; i < numEntries; i++ {
		names[i] = fmt.Sprintf("bench-entry-%05d", i)
		if _, _, err := img.Link(dir.Ino, names[i], target.Ino, now); err != nil {
			b.Fatalf("Link(%d): %v", i, err)
		}
	}
	if err := img.Commit(); err != nil {
		b.Fatalf("Commit: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := img.Lookup(dir.Ino, names[i%numEntries]); err != nil {
			b.Fatalf("Lookup: %v", err)
		}
	}
	b.StopTimer()
}

// BenchmarkConcurrentReadDataAndLookup measures parallel RLock Lookup + ReadData
// scaling across sharded metaBufferCache and pooled scratch buffers.
func BenchmarkConcurrentReadDataAndLookup(b *testing.B) {
	imgPath := makeBenchImage(b, 64*1024*1024)
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		b.Fatalf("OpenFile: %v", err)
	}
	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		b.Fatalf("NewFileDevice: %v", err)
	}
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode: CommitModeBatched,
		SyncMode:   SyncModeNoFsync,
	})
	if err != nil {
		dev.Close()
		b.Fatalf("OpenWithOptions: %v", err)
	}
	defer img.Close()

	now := time.Now()
	dir, _, err := img.CreateDir(RootIno, "par_reads", 0755, 0, 0, now)
	if err != nil {
		b.Fatalf("CreateDir: %v", err)
	}
	const numFiles = 256
	names := make([]string, numFiles)
	inos := make([]uint32, numFiles)
	payload := make([]byte, 4096)
	for i := 0; i < numFiles; i++ {
		names[i] = fmt.Sprintf("f-%04d", i)
		fi, _, err := img.CreateRegularFile(dir.Ino, names[i], 0644, 0, 0, now)
		if err != nil {
			b.Fatalf("CreateRegularFile(%d): %v", i, err)
		}
		if _, err := img.WriteData(fi.Ino, 0, payload, now); err != nil {
			b.Fatalf("WriteData(%d): %v", i, err)
		}
		inos[i] = fi.Ino
	}
	if err := img.Sync(); err != nil {
		b.Fatalf("Sync: %v", err)
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		buf := make([]byte, 4096)
		i := 0
		for pb.Next() {
			idx := i % numFiles
			if _, err := img.Lookup(dir.Ino, names[idx]); err != nil {
				b.Errorf("Lookup(%d): %v", idx, err)
				return
			}
			if _, err := img.ReadData(inos[idx], 0, buf); err != nil {
				b.Errorf("ReadData(%d): %v", idx, err)
				return
			}
			i++
		}
	})
	b.StopTimer()
}
