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
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func makeBenchImage(b *testing.B, sizeStr string) string {
	b.Helper()
	var mkfs string
	for _, c := range []string{"/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4", "mkfs.ext4"} {
		if p, err := exec.LookPath(c); err == nil {
			mkfs = p
			break
		}
	}
	if mkfs == "" {
		b.Skip("mkfs.ext4 not found")
	}
	imgPath := filepath.Join(b.TempDir(), "bench.ext4")
	if out, err := exec.Command(mkfs, "-q", "-b", "4096", imgPath, sizeStr).CombinedOutput(); err != nil {
		b.Fatalf("mkfs.ext4 failed: %v\n%s", err, out)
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

// BenchmarkDiskBackedWrite mirrors RFC #17922's DiskBackedWrite (64B, 4KiB, 32KiB)
// across JBD2 commit and sync modes.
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
				imgPath := makeBenchImage(b, "64M")
				img := openBenchImage(b, imgPath, mode.opts)
				defer img.Close()

				now := time.Now()
				di, err := img.CreateRegularFile(RootIno, "data.bin", 0644, 0, 0, now)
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

// BenchmarkOverlayUpperBurst measures a realistic container upper-layer workload:
// creating + writing 4 KiB + setting xattr + unlinking files.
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
			imgPath := makeBenchImage(b, "64M")
			img := openBenchImage(b, imgPath, mode.opts)
			defer img.Close()

			now := time.Now()
			dir, err := img.CreateDir(RootIno, "upper", 0755, 0, 0, now)
			if err != nil {
				b.Fatalf("CreateDir: %v", err)
			}
			payload := bytes.Repeat([]byte("layer-data-"), 370) // ~4 KiB

			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				name := fmt.Sprintf("f-%d", i)
				f, err := img.CreateRegularFile(dir.Ino, name, 0644, 0, 0, now)
				if err != nil {
					b.Fatalf("Create: %v", err)
				}
				if _, err := img.WriteData(f.Ino, 0, payload, now); err != nil {
					b.Fatalf("WriteData: %v", err)
				}
				if _, _, err := img.Unlink(dir.Ino, name, true, now); err != nil {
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

// BenchmarkJBD2Recovery measures mount-time JBD2 replay latency after a crash
// with 200 committed-but-uncheckpointed files in the journal.
func BenchmarkJBD2Recovery(b *testing.B) {
	imgPath := makeBenchImage(b, "32M")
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
	dir, err := img.CreateDir(RootIno, "rec", 0755, 0, 0, now)
	if err != nil {
		b.Fatalf("CreateDir: %v", err)
	}
	payload := bytes.Repeat([]byte("R"), 4096)
	for i := 0; i < 200; i++ {
		f, err := img.CreateRegularFile(dir.Ino, fmt.Sprintf("f-%03d", i), 0644, 0, 0, now)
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

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		d := newCrashRecordingDevice(crashed)
		b.StartTimer()
		rec, err := OpenWithOptions(d, OpenOptions{CommitMode: CommitModeBatched, SyncMode: SyncModeNoFsync})
		if err != nil {
			b.Fatalf("Open(replay): %v", err)
		}
		b.StopTimer()
		_ = rec.Close()
	}
}
