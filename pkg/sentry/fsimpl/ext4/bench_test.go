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

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

func mountBenchVFS(b *testing.B, moptExtra string) *mountedExt4 {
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
	imgPath := filepath.Join(b.TempDir(), "vfs_bench.ext4")
	if out, err := exec.Command(mkfs, "-q", "-b", "4096", imgPath, "64M").CombinedOutput(); err != nil {
		b.Fatalf("mkfs.ext4: %v\n%s", err, out)
	}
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
		GetFilesystemOptions: vfs.GetFilesystemOptions{Data: data},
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

// BenchmarkVFSExt4Write mirrors RFC #17922's DiskBackedWrite at VFS2 level.
func BenchmarkVFSExt4Write(b *testing.B) {
	modes := []struct {
		name  string
		mopts string
	}{
		{"PerOp_NoFsync", "commit=perop,sync=nofsync"},
		{"Batched_NoFsync", "commit=batched,sync=nofsync"},
	}
	sizes := []int{64, 4096, 32768}

	for _, mode := range modes {
		for _, sz := range sizes {
			b.Run(fmt.Sprintf("%s/size=%d", mode.name, sz), func(b *testing.B) {
				m := mountBenchVFS(b, mode.mopts)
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

				buf := bytes.Repeat([]byte{0x5A}, sz)
				const maxOff = 32 * 1024 * 1024
				b.SetBytes(int64(sz))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					off := int64((i * sz) % maxOff)
					if _, err := fd.PWrite(ctx, usermem.BytesIOSequence(buf), off, vfs.WriteOptions{}); err != nil {
						b.Fatalf("PWrite: %v", err)
					}
				}
				if mode.name == "Batched_NoFsync" {
					if err := fd.Sync(ctx); err != nil {
						b.Fatalf("Sync: %v", err)
					}
				}
			})
		}
	}
}

// BenchmarkVFSExt4Stat mirrors RFC #17922's TmpfsStat (depth 1 and 8).
func BenchmarkVFSExt4Stat(b *testing.B) {
	for _, depth := range []int{1, 8} {
		b.Run(fmt.Sprintf("depth=%d", depth), func(b *testing.B) {
			m := mountBenchVFS(b, "commit=batched,sync=nofsync")
			defer m.close()
			ctx := vfs.WithMountNamespace(m.ctx, m.mntns)

			cur := ""
			for d := 0; d < depth; d++ {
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
		})
	}
}

// BenchmarkVFSExt4Read measures cached PRead throughput out of the unified MemoryFile page cache.
func BenchmarkVFSExt4Read(b *testing.B) {
	for _, sz := range []int{64, 4096, 32768} {
		b.Run(fmt.Sprintf("size=%d", sz), func(b *testing.B) {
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
			buf := make([]byte, sz)
			b.SetBytes(int64(sz))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				off := int64((i * sz) % (1024 * 1024))
				if _, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), off, vfs.ReadOptions{}); err != nil {
					b.Fatalf("PRead: %v", err)
				}
			}
		})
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
}
