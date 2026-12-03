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

package fs_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/docker/docker/api/types/mount"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/dockerutil"
	"gvisor.dev/gvisor/test/benchmarks/harness"
)

type measurement struct {
	FirstNS  int64
	SecondNS int64
}

// workload measures filesystem operations inside the sandbox.
func workload() error {
	if len(os.Args) != 5 {
		return fmt.Errorf("expected workload directory, count, operation")
	}
	count, err := strconv.Atoi(os.Args[3])
	if err != nil {
		return err
	}
	operation := strings.TrimSuffix(os.Args[4], "+origins")
	if operation == "readdir-dirs" {
		// Copy up the directory so that its upper and lower layers are merged.
		marker := filepath.Join(os.Args[2], "marker")
		if err := os.WriteFile(marker, nil, 0644); err != nil {
			return err
		}
		if err := os.Remove(marker); err != nil {
			return err
		}
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(os.Args[2], &fs); err != nil {
		return err
	}
	if fs.Type != 0x794c7630 {
		return fmt.Errorf("workload requires an overlaid bind mount; configure the runtime with --overlay2=all:memory")
	}
	if operation != os.Args[4] {
		for i := 0; i < 1000; i++ {
			if err := os.Chmod(filepath.Join(os.Args[2], "..", "origins", strconv.Itoa(i)), 0600); err != nil {
				return err
			}
		}
	}
	var result measurement
	for iteration := 0; iteration < 2; iteration++ {
		start := time.Now()
		switch operation {
		case "readdir", "readdir-dirs":
			f, err := os.Open(os.Args[2])
			if err != nil {
				return err
			}
			names, err := f.Readdirnames(-1)
			closeErr := f.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return closeErr
			}
			if len(names) != count {
				return fmt.Errorf("listed %d entries, want %d", len(names), count)
			}
		case "stat":
			for i := 0; i < count; i++ {
				if _, err := os.Stat(filepath.Join(os.Args[2], strconv.Itoa(i))); err != nil {
					return err
				}
			}
		case "stat-parallel":
			const workers = 8
			errors := make(chan error, workers)
			var wg sync.WaitGroup
			for worker := 0; worker < workers; worker++ {
				wg.Add(1)
				go func(worker int) {
					defer wg.Done()
					for i := worker; i < count; i += workers {
						if _, err := os.Stat(filepath.Join(os.Args[2], strconv.Itoa(i))); err != nil {
							errors <- err
							return
						}
					}
				}(worker)
			}
			wg.Wait()
			close(errors)
			for err := range errors {
				return err
			}
		case "copyup":
			for i := 0; i < count; i++ {
				if err := os.Chmod(filepath.Join(os.Args[2], strconv.Itoa(i)), 0600); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("unknown operation %q", os.Args[4])
		}
		elapsed := time.Since(start).Nanoseconds()
		if iteration == 0 {
			result.FirstNS = elapsed
		} else {
			result.SecondNS = elapsed
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		return err
	}
	return nil
}

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "overlay-identity-workload" {
		if err := workload(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if err := harness.Init(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func benchmarkIdentity(b *testing.B, operation string, counts []int) {
	for _, populated := range []bool{false, true} {
		b.Run(fmt.Sprintf("origins=%t", populated), func(b *testing.B) {
			benchmarkIdentityWithOrigins(b, operation, counts, populated)
		})
	}
}

func benchmarkIdentityWithOrigins(b *testing.B, operation string, counts []int, populated bool) {
	machine, err := harness.GetMachine()
	if err != nil {
		b.Fatal(err)
	}
	defer machine.CleanUp()
	// Copy the workload binary into a bind mount with executable permissions.
	base, err := os.MkdirTemp("/tmp", "overlay-identity-benchmark-")
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(base)
	self, err := os.Executable()
	if err != nil {
		b.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		b.Fatal(err)
	}
	app := filepath.Join(base, "workload")
	if err := os.WriteFile(app, binary, 0755); err != nil {
		b.Fatal(err)
	}
	for _, count := range counts {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			dir, err := os.MkdirTemp(base, strconv.Itoa(count)+"-")
			if err != nil {
				b.Fatal(err)
			}
			defer os.RemoveAll(dir)
			entries := filepath.Join(dir, "entries")
			if err := os.Mkdir(entries, 0755); err != nil {
				b.Fatal(err)
			}
			if populated {
				origins := filepath.Join(dir, "origins")
				if err := os.Mkdir(origins, 0755); err != nil {
					b.Fatal(err)
				}
				for i := 0; i < 1000; i++ {
					if err := os.WriteFile(filepath.Join(origins, strconv.Itoa(i)), nil, 0644); err != nil {
						b.Fatal(err)
					}
				}
			}
			for i := 0; i < count; i++ {
				name := filepath.Join(entries, strconv.Itoa(i))
				if operation == "readdir-dirs" {
					err = os.Mkdir(name, 0755)
				} else {
					err = os.WriteFile(name, nil, 0644)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
			var first, second int64
			var memory, rss uint64
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				container := machine.GetContainer(ctx, b)
				opts := dockerutil.RunOpts{
					Image:  "basic/alpine",
					Mounts: []mount.Mount{{Type: mount.TypeBind, Source: dir, Target: "/data"}},
				}
				if err := container.CopyFiles(&opts, "/workload", app); err != nil {
					container.CleanUp(ctx)
					cancel()
					b.Fatal(err)
				}
				workloadOperation := operation
				if populated {
					workloadOperation += "+origins"
				}
				if err := container.Spawn(ctx, opts, "sleep", "120"); err != nil {
					container.CleanUp(ctx)
					cancel()
					b.Fatal(err)
				}
				out, err := container.Exec(ctx, dockerutil.ExecOpts{}, "/workload/workload", "overlay-identity-workload", "/data/entries", strconv.Itoa(count), workloadOperation)
				if err == nil {
					stats, statsErr := container.Stats(ctx)
					if statsErr != nil {
						err = statsErr
					} else {
						memory += stats.MemoryStats.Usage
						if anon, ok := stats.MemoryStats.Stats["anon"]; ok {
							rss += anon
						} else {
							rss += stats.MemoryStats.Stats["rss"]
						}
					}
				}
				container.CleanUp(ctx)
				cancel()
				if err != nil {
					b.Fatalf("workload failed: %v: %s", err, out)
				}
				var result measurement
				if err := json.Unmarshal([]byte(out), &result); err != nil {
					b.Fatalf("invalid workload output: %v: %s", err, out)
				}
				first += result.FirstNS
				second += result.SecondNS
			}
			b.ReportMetric(float64(first)/float64(b.N), "ns/op")
			b.ReportMetric(float64(second)/float64(b.N), "second-ns/op")
			b.ReportMetric(float64(memory)/float64(b.N), "cgroup-memory-bytes")
			b.ReportMetric(float64(rss)/float64(b.N), "cgroup-rss-bytes")
		})
	}
}

func BenchmarkOverlayReaddir(b *testing.B) {
	benchmarkIdentity(b, "readdir", []int{1000, 10000, 100000})
}

// BenchmarkOverlayReaddirDirs lists lower layer subdirectories of a copied-up
// directory.
func BenchmarkOverlayReaddirDirs(b *testing.B) {
	benchmarkIdentity(b, "readdir-dirs", []int{1000, 10000})
}

func BenchmarkOverlayStat(b *testing.B) {
	benchmarkIdentity(b, "stat", []int{20000, 100000, 200000})
}

func BenchmarkOverlayStatParallel(b *testing.B) {
	benchmarkIdentity(b, "stat-parallel", []int{20000, 100000, 200000})
}

// BenchmarkOverlayCopyUp measures the first metadata copy-up and a subsequent
// metadata update of the same files.
func BenchmarkOverlayCopyUp(b *testing.B) {
	benchmarkIdentity(b, "copyup", []int{1000, 10000})
}
