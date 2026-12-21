// Copyright 2020 The gVisor Authors.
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

package tmpfs

import (
	"fmt"
	"reflect"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func TestResolvedDentryStatMatchesStatAt(t *testing.T) {
	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	defer mf.Destroy()
	creds := auth.CredentialsFromContext(ctx)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS.Init: %v", err)
	}
	defer vfsObj.Release(ctx)
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mnt, err := vfsObj.MountDisconnected(ctx, creds, "", Name, &vfs.MountOptions{})
	if err != nil {
		t.Fatalf("MountDisconnected: %v", err)
	}
	defer mnt.DecRef(ctx)
	rootVD := vfs.MakeVirtualDentry(mnt, mnt.Root())

	pop := func(name string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse(name)}
	}
	fd, err := vfsObj.OpenAt(ctx, creds, pop("file"), &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL, Mode: 0644})
	if err != nil {
		t.Fatalf("OpenAt(file): %v", err)
	}
	fd.DecRef(ctx)
	if err := vfsObj.MkdirAt(ctx, creds, pop("dir"), &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(dir): %v", err)
	}
	if err := vfsObj.MknodAt(ctx, creds, pop("pipe"), &vfs.MknodOptions{Mode: linux.S_IFIFO | 0644}); err != nil {
		t.Fatalf("MknodAt(pipe): %v", err)
	}
	if err := vfsObj.SymlinkAt(ctx, creds, pop("link"), "target-path"); err != nil {
		t.Fatalf("SymlinkAt(link): %v", err)
	}
	if err := vfsObj.MknodAt(ctx, creds, pop("chrdev"), &vfs.MknodOptions{Mode: linux.S_IFCHR | 0600, DevMajor: 1, DevMinor: 3}); err != nil {
		t.Fatalf("MknodAt(chrdev): %v", err)
	}
	if err := vfsObj.MknodAt(ctx, creds, pop("sock"), &vfs.MknodOptions{Mode: linux.S_IFSOCK | 0600}); err != nil {
		t.Fatalf("MknodAt(sock): %v", err)
	}

	opts := vfs.StatOptions{Mask: linux.STATX_ALL}
	for _, name := range []string{"", "file", "dir", "pipe", "link", "chrdev", "sock"} {
		label := name
		if label == "" {
			label = "root"
		}
		t.Run(label, func(t *testing.T) {
			vd := rootVD
			if name != "" {
				var err error
				vd, err = vfsObj.GetDentryAt(ctx, creds, pop(name), &vfs.GetDentryOptions{})
				if err != nil {
					t.Fatalf("GetDentryAt(%q): %v", name, err)
				}
				defer vd.DecRef(ctx)
			}
			want, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{Root: vd, Start: vd}, &opts)
			if err != nil {
				t.Fatalf("StatAt(%q): %v", label, err)
			}
			want.Attributes &^= linux.STATX_ATTR_MOUNT_ROOT
			want.AttributesMask &^= linux.STATX_ATTR_MOUNT_ROOT
			want.Mask &^= linux.STATX_MNT_ID
			want.MntID = 0

			stater, ok := vd.Dentry().Impl().(vfs.ResolvedDentryStater)
			if !ok {
				t.Fatal("tmpfs dentry does not implement vfs.ResolvedDentryStater")
			}
			got, err := stater.StatDentry(ctx, opts)
			if err != nil {
				t.Fatalf("StatDentry(%q): %v", label, err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("StatDentry(%q) = %+v, want %+v", label, got, want)
			}
		})
	}
}

func TestStatAfterCreate(t *testing.T) {
	ctx := contexttest.Context(t)
	mode := linux.FileMode(0644)

	// Run with different file types.
	for _, typ := range []string{"file", "dir", "pipe"} {
		t.Run(fmt.Sprintf("type=%q", typ), func(t *testing.T) {
			var (
				fd      *vfs.FileDescription
				cleanup func()
				err     error
			)
			switch typ {
			case "file":
				fd, cleanup, err = newFileFD(ctx, mode)
			case "dir":
				fd, cleanup, err = newDirFD(ctx, mode)
			case "pipe":
				fd, cleanup, err = newPipeFD(ctx, mode)
			default:
				panic(fmt.Sprintf("unknown typ %q", typ))
			}
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()

			got, err := fd.Stat(ctx, vfs.StatOptions{})
			if err != nil {
				t.Fatalf("Stat failed: %v", err)
			}

			// Atime, Ctime, Mtime should all be current time (non-zero).
			atime, ctime, mtime := got.Atime.ToNsec(), got.Ctime.ToNsec(), got.Mtime.ToNsec()
			if atime != ctime || ctime != mtime {
				t.Errorf("got atime=%d ctime=%d mtime=%d, wanted equal values", atime, ctime, mtime)
			}
			if atime == 0 {
				t.Errorf("got atime=%d, want non-zero", atime)
			}

			// Btime should equal ctime at creation time.
			if btime := got.Btime.ToNsec(); btime != ctime {
				t.Errorf("got btime %d, want %d (same as ctime)", btime, ctime)
			}

			// Size should be 0 (except for directories, which make up a size
			// of 20 per entry, including the "." and ".." entries present in
			// otherwise-empty directories).
			wantSize := uint64(0)
			if typ == "dir" {
				wantSize = 40
			}
			if got.Size != wantSize {
				t.Errorf("got size %d, want %d", got.Size, wantSize)
			}

			// Nlink should be 1 for files, 2 for dirs.
			wantNlink := uint32(1)
			if typ == "dir" {
				wantNlink = 2
			}
			if got.Nlink != wantNlink {
				t.Errorf("got nlink %d, want %d", got.Nlink, wantNlink)
			}

			// UID and GID are set from context creds.
			creds := auth.CredentialsFromContext(ctx)
			if got.UID != uint32(creds.FilesystemKUID) {
				t.Errorf("got uid %d, want %d", got.UID, uint32(creds.FilesystemKUID))
			}
			if got.GID != uint32(creds.FilesystemKGID) {
				t.Errorf("got gid %d, want %d", got.GID, uint32(creds.FilesystemKGID))
			}

			// Mode.
			wantMode := uint16(mode)
			switch typ {
			case "file":
				wantMode |= linux.S_IFREG
			case "dir":
				wantMode |= linux.S_IFDIR
			case "pipe":
				wantMode |= linux.S_IFIFO
			default:
				panic(fmt.Sprintf("unknown typ %q", typ))
			}

			if got.Mode != wantMode {
				t.Errorf("got mode %x, want %x", got.Mode, wantMode)
			}

			// Ino.
			if got.Ino == 0 {
				t.Errorf("got ino %d, want not 0", got.Ino)
			}
		})
	}
}

func TestSetStatAtime(t *testing.T) {
	ctx := contexttest.Context(t)
	fd, cleanup, err := newFileFD(ctx, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	allStatOptions := vfs.StatOptions{Mask: linux.STATX_ALL}

	// Get initial stat.
	initialStat, err := fd.Stat(ctx, allStatOptions)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}

	// Set atime, but without the mask.
	if err := fd.SetStat(ctx, vfs.SetStatOptions{Stat: linux.Statx{
		Mask:  0,
		Atime: linux.NsecToStatxTimestamp(100),
	}}); err != nil {
		t.Errorf("SetStat atime without mask failed: %v", err)
	}
	// Atime should be unchanged.
	if gotStat, err := fd.Stat(ctx, allStatOptions); err != nil {
		t.Errorf("Stat got error: %v", err)
	} else if gotStat.Atime != initialStat.Atime {
		t.Errorf("Stat got atime %d, want %d", gotStat.Atime, initialStat.Atime)
	}

	// Set atime, this time included in the mask.
	setStat := linux.Statx{
		Mask:  linux.STATX_ATIME,
		Atime: linux.NsecToStatxTimestamp(100),
	}
	if err := fd.SetStat(ctx, vfs.SetStatOptions{Stat: setStat}); err != nil {
		t.Errorf("SetStat atime with mask failed: %v", err)
	}
	if gotStat, err := fd.Stat(ctx, allStatOptions); err != nil {
		t.Errorf("Stat got error: %v", err)
	} else if gotStat.Atime != setStat.Atime {
		t.Errorf("Stat got atime %d, want %d", gotStat.Atime, setStat.Atime)
	}
}

func TestSetStat(t *testing.T) {
	ctx := contexttest.Context(t)
	mode := linux.FileMode(0644)

	// Run with different file types.
	for _, typ := range []string{"file", "dir", "pipe"} {
		t.Run(fmt.Sprintf("type=%q", typ), func(t *testing.T) {
			var (
				fd      *vfs.FileDescription
				cleanup func()
				err     error
			)
			switch typ {
			case "file":
				fd, cleanup, err = newFileFD(ctx, mode)
			case "dir":
				fd, cleanup, err = newDirFD(ctx, mode)
			case "pipe":
				fd, cleanup, err = newPipeFD(ctx, mode)
			default:
				panic(fmt.Sprintf("unknown typ %q", typ))
			}
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()

			allStatOptions := vfs.StatOptions{Mask: linux.STATX_ALL}

			// Get initial stat.
			initialStat, err := fd.Stat(ctx, allStatOptions)
			if err != nil {
				t.Fatalf("Stat failed: %v", err)
			}

			// Set atime, but without the mask.
			if err := fd.SetStat(ctx, vfs.SetStatOptions{Stat: linux.Statx{
				Mask:  0,
				Atime: linux.NsecToStatxTimestamp(100),
			}}); err != nil {
				t.Errorf("SetStat atime without mask failed: %v", err)
			}
			// Atime should be unchanged.
			if gotStat, err := fd.Stat(ctx, allStatOptions); err != nil {
				t.Errorf("Stat got error: %v", err)
			} else if gotStat.Atime != initialStat.Atime {
				t.Errorf("Stat got atime %d, want %d", gotStat.Atime, initialStat.Atime)
			}

			// Set atime, this time included in the mask.
			setStat := linux.Statx{
				Mask:  linux.STATX_ATIME,
				Atime: linux.NsecToStatxTimestamp(100),
			}
			if err := fd.SetStat(ctx, vfs.SetStatOptions{Stat: setStat}); err != nil {
				t.Errorf("SetStat atime with mask failed: %v", err)
			}
			if gotStat, err := fd.Stat(ctx, allStatOptions); err != nil {
				t.Errorf("Stat got error: %v", err)
			} else if gotStat.Atime != setStat.Atime {
				t.Errorf("Stat got atime %d, want %d", gotStat.Atime, setStat.Atime)
			}
		})
	}
}
