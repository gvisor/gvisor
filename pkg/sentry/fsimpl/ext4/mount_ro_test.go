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
)

func TestVFSMountAndStatRoot(t *testing.T) {
	imgPath := filepath.Join(t.TempDir(), "vfs_ro.ext4")
	f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatalf("create image: %v", err)
	}
	if err := ext4pkg.FormatFile(f, ext4pkg.FormatOptions{SizeBytes: 16 << 20}); err != nil {
		f.Close()
		t.Fatalf("FormatFile: %v", err)
	}
	ifd, err := unix.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		t.Fatalf("dup: %v", err)
	}

	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data:          fmt.Sprintf("ifd=%d,ro", ifd),
			InternalMount: true,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	rootVD := mntns.Root(ctx)
	mctx := vfs.WithMountNamespace(ctx, mntns)

	pop := &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("/")}
	stat, err := vfsObj.StatAt(mctx, creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		t.Fatalf("StatAt(/): %v", err)
	}
	if stat.Mode&linux.S_IFMT != linux.S_IFDIR {
		t.Fatalf("root mode = 0x%x, want S_IFDIR", stat.Mode)
	}
	statfs, err := vfsObj.StatFSAt(mctx, creds, pop)
	if err != nil {
		t.Fatalf("StatFSAt(/): %v", err)
	}
	if statfs.Type != linux.EXT_SUPER_MAGIC {
		t.Fatalf("StatFS Type = 0x%x, want 0x%x", statfs.Type, linux.EXT_SUPER_MAGIC)
	}

	rootVD.DecRef(ctx)
	mntns.DecRef(ctx)
	vfsObj.Release(ctx)
	mf.Destroy()
}
