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

package gofer

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

const dispatchProbeBytes = 4 << 10

type backingCall func(context.Context, safemem.BlockSeq, uint64) (uint64, error)

type dispatchWorkload struct {
	write, probe bool
}

type dispatchCase struct {
	backend   string
	workload  dispatchWorkload
	depth     int
	callBytes int
	sizeName  string
}

func BenchmarkGoferBackingDispatch(b *testing.B) {
	workloads := []struct {
		name string
		load dispatchWorkload
	}{
		{"read", dispatchWorkload{}},
		{"write", dispatchWorkload{write: true}},
		{"probe-read", dispatchWorkload{probe: true}},
		{"probe-write", dispatchWorkload{write: true, probe: true}},
	}
	type dispatchSize struct {
		name  string
		bytes int
	}
	sizes := []dispatchSize{
		{"4KiB", 4 << 10},
		{"64KiB", 64 << 10},
		{"256KiB", 256 << 10},
		{"1MiB", 1 << 20},
		{"4MiB", 4 << 20},
	}
	rpcBytes := int(lisafs.MaxMessageSize()) - max((&lisafs.PReadResp{}).SizeBytes(), (&lisafs.PWriteReq{}).SizeBytes())
	if 1<<20 < rpcBytes && rpcBytes < 4<<20 {
		sizes = append(sizes, dispatchSize{"RPCMax", rpcBytes})
	}
	dispatchCases := make([]dispatchCase, 0, len(sizes)*4)
	for _, depth := range []int{1, 2, 4, 8} {
		for _, size := range sizes {
			dispatchCases = append(dispatchCases, dispatchCase{depth: depth, callBytes: size.bytes, sizeName: size.name})
		}
	}
	for _, backend := range []string{"directfs", "lisafs"} {
		b.Run(backend, func(b *testing.B) {
			b.Run("probe-idle", func(b *testing.B) {
				benchmarkDispatchWaves(b, dispatchCase{backend: backend, workload: dispatchWorkload{probe: true}})
			})
			for _, workload := range workloads {
				for _, param := range dispatchCases {
					param.backend, param.workload = backend, workload.load
					name := fmt.Sprintf("%s/K=%d/Call=%s", workload.name, param.depth, param.sizeName)
					b.Run(name, func(b *testing.B) {
						benchmarkDispatchWaves(b, param)
					})
				}
			}
		})
	}
}

func openDispatchBacking(b *testing.B, tc dispatchCase) (context.Context, *handle) {
	b.Helper()
	dir := filepath.Join(b.TempDir(), "root")
	if err := os.Mkdir(dir, 0755); err != nil {
		b.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		b.Fatal(err)
	}
	file, err := os.Create(filepath.Join(dir, "target"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := file.Close(); err != nil {
			b.Error(err)
		}
	})
	if err := file.Chmod(0666); err != nil {
		b.Fatal(err)
	}

	stride := max(tc.callBytes, dispatchProbeBytes)
	data := make([]byte, stride)
	data[0] = 0x5a
	for i := range tc.depth + 1 {
		if _, err := file.WriteAt(data, int64(i*stride)); err != nil {
			b.Fatal(err)
		}
	}
	conn := &recycledInoConnImpl{
		backingFile: file,
		targetStat: lisafs.Statx{
			Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
			Mode:     linux.S_IFREG | 0666,
			DevMinor: 1,
			Ino:      2,
			Size:     uint64((tc.depth + 1) * stride),
		},
	}
	options := moptDisableFileHandleSharing
	if tc.backend == "directfs" {
		procFD, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			b.Fatal(err)
		}
		oldProcFD := procSelfFD
		SetProcSelfFD(procFD)
		b.Cleanup(func() {
			SetProcSelfFD(oldProcFD)
			if err := unix.Close(procFD); err != nil {
				b.Error(err)
			}
		})
		conn.donateRootPath = dir
		options += "," + moptDirectfs
	}
	ctx, creds, vfsObj, root := mountTestGoferFS(b, conn, options)
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		b.Fatalf("OpenAt(target): %v", err)
	}
	b.Cleanup(func() { fd.DecRef(ctx) })
	perFD, ok := fd.Impl().(*specialFileFD)
	if !ok || !perFD.isRegularFile {
		b.Fatalf("OpenAt(target) = %T, want a per-FD regular-file backing handle", fd.Impl())
	}
	h := &perFD.handle
	if (h.fd >= 0) != (tc.backend == "directfs") || (h.fdLisa.Ok() != (tc.backend == "lisafs")) {
		b.Fatalf("%s opened host FD %d, LISAFS FD present: %t", tc.backend, h.fd, h.fdLisa.Ok())
	}
	var warmup [1]byte
	if n, err := h.readToBlocksAt(ctx, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(warmup[:])), 0); n != 1 || err != nil || warmup[0] != data[0] {
		b.Fatalf("warmup at offset 0 = (%d, %v, %#x), want (1, nil, %#x)", n, err, warmup[0], data[0])
	}
	return ctx, h
}

func requireFullBackingCall(ctx context.Context, call backingCall, blocks safemem.BlockSeq, offset uint64) error {
	n, err := call(ctx, blocks, offset)
	if err != nil {
		return fmt.Errorf("backing call at %d completed %d/%d bytes: %w", offset, n, blocks.NumBytes(), err)
	}
	if n != blocks.NumBytes() {
		return fmt.Errorf("backing call at %d completed %d/%d bytes", offset, n, blocks.NumBytes())
	}
	return nil
}

// Each wave admits up to K logical calls from A. The benchmark makes B ready
// after every A worker signals it is about to call the backing handle. B takes
// the first free logical slot. Notifications can precede actual issue or lag
// actual completion; they do not establish concurrent RPCs or syscalls.
func benchmarkDispatchWaves(b *testing.B, tc dispatchCase) {
	ctx, h := openDispatchBacking(b, tc)
	call := h.readToBlocksAt
	if tc.workload.write {
		call = h.writeFromBlocksAt
	}
	launches := make([]chan struct{}, tc.depth)
	readyToCall := make(chan struct{}, tc.depth)
	returned := make(chan error, tc.depth)
	var workers sync.WaitGroup
	stride := max(tc.callBytes, dispatchProbeBytes)
	for i := range launches {
		launch := make(chan struct{}, 1)
		launches[i] = launch
		blocks := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(make([]byte, tc.callBytes)))
		offset := uint64((i + 1) * stride)
		workers.Go(func() {
			for range launch {
				if tc.workload.probe {
					readyToCall <- struct{}{}
				}
				returned <- requireFullBackingCall(ctx, call, blocks, offset)
			}
		})
	}
	defer func() {
		for _, launch := range launches {
			close(launch)
		}
		workers.Wait()
	}()

	bytesPerWave := tc.depth * tc.callBytes
	probe := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(make([]byte, dispatchProbeBytes)))
	var samples [3][1024]time.Duration
	var waves, outstandingLogicalTotal, arrivalsWithOutstandingLogical int
	if tc.workload.probe {
		bytesPerWave += dispatchProbeBytes
	}
	b.SetBytes(int64(bytesPerWave))
	b.ReportAllocs()
	for b.Loop() {
		for _, launch := range launches {
			launch <- struct{}{}
		}
		remaining := tc.depth
		if tc.workload.probe {
			for range launches {
				<-readyToCall
			}
			ready := time.Now()
			outstandingLogical := tc.depth - len(returned)
			outstandingLogicalTotal += outstandingLogical
			if outstandingLogical > 0 {
				arrivalsWithOutstandingLogical++
			}
			if remaining > 0 {
				if err := <-returned; err != nil {
					b.Fatal(err)
				}
				remaining--
			}
			issued := time.Now()
			if err := requireFullBackingCall(ctx, h.readToBlocksAt, probe, 0); err != nil {
				b.Fatal(err)
			}
			finished := time.Now()
			i := waves % len(samples[0])
			samples[0][i] = issued.Sub(ready)
			samples[1][i] = finished.Sub(issued)
			samples[2][i] = finished.Sub(ready)
		}
		for range remaining {
			if err := <-returned; err != nil {
				b.Fatal(err)
			}
		}
		waves++
	}
	if tc.workload.probe {
		b.ReportMetric(float64(outstandingLogicalTotal)/float64(waves), "outstanding-logical-A/arrival")
		b.ReportMetric(100*float64(arrivalsWithOutstandingLogical)/float64(waves), "arrivals-with-outstanding-logical-A-%")
		for i, label := range []string{"B-wait", "B-call", "B-total"} {
			ordered := samples[i][:min(waves, len(samples[i]))]
			slices.Sort(ordered)
			for _, percentile := range []int{50, 95, 99} {
				index := (len(ordered)*percentile+99)/100 - 1
				b.ReportMetric(float64(ordered[index].Nanoseconds()), fmt.Sprintf("%s-p%d-ns", label, percentile))
			}
		}
	}
}
