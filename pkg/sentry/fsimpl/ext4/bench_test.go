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
	"testing"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/abi/linux"
	ext4pkg "gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

func mountBenchVFS(b *testing.B, moptExtra string) *mountedExt4 {
	b.Helper()
	imgPath := filepath.Join(b.TempDir(), "vfs_bench.ext4")
	cf, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		b.Fatalf("create bench image: %v", err)
	}
	if err := ext4pkg.FormatFile(cf, ext4pkg.FormatOptions{SizeBytes: 64 * 1024 * 1024}); err != nil {
		cf.Close()
		b.Fatalf("FormatFile: %v", err)
	}
	cf.Close()
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	ifd, err := unix.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		b.Fatalf("dup: %v", err)
	}

	ctx := contexttest.Context(b)
	mf := pgalloc.MemoryFileFromContext(ctx)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		b.Fatalf("vfs.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	data := fmt.Sprintf("ifd=%d", ifd)
	if moptExtra != "" {
		data += "," + moptExtra
	}
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data:          data,
			InternalMount: true,
		},
	}, nil)
	if err != nil {
		b.Fatalf("NewMountNamespace: %v", err)
	}
	rootVD := mntns.Root(ctx)
	return &mountedExt4{
		ctx:    ctx,
		creds:  creds,
		vfsObj: vfsObj,
		mntns:  mntns,
		rootVD: rootVD,
		mf:     mf,
	}
}

type vfsWriteBench struct {
	name  string
	mopts string
	size  int
}

func (bw vfsWriteBench) run(b *testing.B) {
	m := mountBenchVFS(b, bw.mopts)
	defer m.close()
	ctx := vfs.WithMountNamespace(m.ctx, m.mntns)

	fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop("bench.bin"), &vfs.OpenOptions{
		Flags: linux.O_CREAT | linux.O_RDWR,
		Mode:  0644,
	})
	if err != nil {
		b.Fatalf("OpenAt: %v", err)
	}
	defer fd.DecRef(ctx)

	buf := bytes.Repeat([]byte{0x5A}, bw.size)
	const maxOff = 32 * 1024 * 1024
	b.SetBytes(int64(bw.size))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		off := int64((i * bw.size) % maxOff)
		if _, err := fd.PWrite(ctx, usermem.BytesIOSequence(buf), off, vfs.WriteOptions{}); err != nil {
			b.Fatalf("PWrite: %v", err)
		}
	}
	if bw.name != "PerOp_NoFsync" {
		if err := fd.Sync(ctx); err != nil {
			b.Fatalf("Sync: %v", err)
		}
	}
	b.StopTimer()
}

// BenchmarkVFSExt4Write measures VFS2 PWrite throughput in PerOp write-through
// mode vs. Batched buffered + Sync writeback mode.
func BenchmarkVFSExt4Write(b *testing.B) {
	modes := []struct {
		name  string
		mopts string
	}{
		{"PerOp_NoFsync", "commit=perop,sync=nofsync"},
		{"Batched_NoFsync_PageCache", "commit=batched,sync=nofsync"},
		{"Batched_NoFsync_Writeback", "commit=batched,sync=nofsync,page_cache_pages=256"},
	}
	sizes := []int{64, 4096, 32768}

	for _, mode := range modes {
		for _, sz := range sizes {
			bw := vfsWriteBench{name: mode.name, mopts: mode.mopts, size: sz}
			b.Run(fmt.Sprintf("%s/size=%d", mode.name, sz), bw.run)
		}
	}
}

type vfsStatBench struct {
	depth int
}

func (bs vfsStatBench) run(b *testing.B) {
	m := mountBenchVFS(b, "commit=batched,sync=nofsync")
	defer m.close()
	ctx := vfs.WithMountNamespace(m.ctx, m.mntns)

	cur := ""
	for d := 0; d < bs.depth; d++ {
		if cur == "" {
			cur = fmt.Sprintf("d%d", d)
		} else {
			cur = fmt.Sprintf("%s/d%d", cur, d)
		}
		if err := m.vfsObj.MkdirAt(ctx, m.creds, m.pop(cur), &vfs.MkdirOptions{Mode: 0755}); err != nil {
			b.Fatalf("MkdirAt(%s): %v", cur, err)
		}
	}
	target := cur + "/leaf.txt"
	fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop(target), &vfs.OpenOptions{
		Flags: linux.O_CREAT | linux.O_RDWR,
		Mode:  0644,
	})
	if err != nil {
		b.Fatalf("OpenAt: %v", err)
	}
	fd.DecRef(ctx)

	pop := &vfs.PathOperation{Root: m.rootVD, Start: m.rootVD, Path: fspath.Parse(target)}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := m.vfsObj.StatAt(ctx, m.creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
			b.Fatalf("StatAt: %v", err)
		}
	}
	b.StopTimer()
}

// BenchmarkVFSExt4Stat measures VFS2 StatAt latency at directory depth 1 and 8.
func BenchmarkVFSExt4Stat(b *testing.B) {
	for _, depth := range []int{1, 8} {
		bs := vfsStatBench{depth: depth}
		b.Run(fmt.Sprintf("depth=%d", depth), bs.run)
	}
}

type vfsReadBench struct {
	size int
}

func (br vfsReadBench) run(b *testing.B) {
	m := mountBenchVFS(b, "commit=batched,sync=nofsync")
	defer m.close()
	ctx := vfs.WithMountNamespace(m.ctx, m.mntns)

	fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop("read.bin"), &vfs.OpenOptions{
		Flags: linux.O_CREAT | linux.O_RDWR,
		Mode:  0644,
	})
	if err != nil {
		b.Fatalf("OpenAt: %v", err)
	}
	defer fd.DecRef(ctx)

	data := bytes.Repeat([]byte{0x3C}, 1024*1024)
	if _, err := fd.PWrite(ctx, usermem.BytesIOSequence(data), 0, vfs.WriteOptions{}); err != nil {
		b.Fatalf("PWrite: %v", err)
	}
	buf := make([]byte, br.size)
	b.SetBytes(int64(br.size))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		off := int64((i * br.size) % (1024 * 1024))
		if _, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), off, vfs.ReadOptions{}); err != nil {
			b.Fatalf("PRead: %v", err)
		}
	}
	b.StopTimer()
}

// BenchmarkVFSExt4Read measures cached PRead throughput out of the unified MemoryFile page cache.
func BenchmarkVFSExt4Read(b *testing.B) {
	for _, sz := range []int{64, 4096, 32768} {
		br := vfsReadBench{size: sz}
		b.Run(fmt.Sprintf("size=%d", sz), br.run)
	}
}

// BenchmarkVFSExt4CreateWriteCloseUnlink measures end-to-end close-time writeback
// (create + 4x4KiB writes + close flush + unlink) in batched mode.
func BenchmarkVFSExt4CreateWriteCloseUnlink(b *testing.B) {
	m := mountBenchVFS(b, "commit=batched,sync=nofsync")
	defer m.close()
	ctx := vfs.WithMountNamespace(m.ctx, m.mntns)

	chunk := bytes.Repeat([]byte("A"), 4096)
	b.SetBytes(16 * 1024)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		name := fmt.Sprintf("f-%d", i)
		fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop(name), &vfs.OpenOptions{
			Flags: linux.O_CREAT | linux.O_RDWR,
			Mode:  0644,
		})
		if err != nil {
			b.Fatalf("OpenAt: %v", err)
		}
		for c := 0; c < 4; c++ {
			if _, err := fd.Write(ctx, usermem.BytesIOSequence(chunk), vfs.WriteOptions{}); err != nil {
				b.Fatalf("Write: %v", err)
			}
		}
		fd.DecRef(ctx) // triggers close-time flush!
		if err := m.vfsObj.UnlinkAt(ctx, m.creds, m.pop(name)); err != nil {
			b.Fatalf("UnlinkAt: %v", err)
		}
	}
	b.StopTimer()
}
