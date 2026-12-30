// Copyright 2021 The gVisor Authors.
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

package lisafs_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/lisafs/testsuite"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/gofer/fs"
)

// Note that these are not supposed to be extensive or robust tests. These unit
// tests provide a sanity check that all RPCs at least work in obvious ways.

func init() {
	log.SetLevel(log.Debug)
	if err := fs.OpenProcSelfFD("/proc/self/fd"); err != nil {
		panic(err)
	}
}

// tester implements testsuite.Tester.
type tester struct {
	inodeNumbers config.InodeNumbers
}

// NewConnImpl implements testsuite.Tester.NewServer.
func (tr tester) NewConnImpl(t *testing.T) lisafs.ConnectionImpl {
	return fs.NewConnectionImpl(&fs.Config{
		HostUDS:      config.HostUDSAll,
		InodeNumbers: tr.inodeNumbers,
	})
}

// LinkSupported implements testsuite.Tester.LinkSupported.
func (tester) LinkSupported() bool {
	return true
}

// SetUserGroupIDSupported implements testsuite.Tester.SetUserGroupIDSupported.
func (tester) SetUserGroupIDSupported() bool {
	return true
}

// BindSupported implements testsuite.Tester.BindSupported.
func (tester) BindSupported() bool {
	return true
}

func TestFSGofer(t *testing.T) {
	for _, mode := range []config.InodeNumbers{config.InodeNumbersPassthrough, config.InodeNumbersVirtual} {
		t.Run(mode.String(), func(t *testing.T) {
			testsuite.RunAllLocalFSTests(t, tester{inodeNumbers: mode})
		})
	}
}

func TestMountRejectDirOrSymlinkRoot(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("hello"), 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", file, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatalf("os.Symlink(%q, %q) failed: %v", file, link, err)
	}
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "missing"), dangling); err != nil {
		t.Fatalf("os.Symlink(missing, %q) failed: %v", dangling, err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0644); err != nil {
		t.Fatalf("unix.Mkfifo(%q) failed: %v", fifo, err)
	}

	for _, tc := range []struct {
		name    string
		path    string
		reject  bool
		donate  bool
		wantErr error
	}{
		{name: "reject dir", path: dir, reject: true, donate: true, wantErr: unix.EPERM},
		{name: "reject symlink", path: link, reject: true, donate: true, wantErr: unix.EPERM},
		{name: "reject dangling symlink", path: dangling, reject: true, donate: true, wantErr: unix.EPERM},
		{name: "allow regular file", path: file, reject: true, donate: true},
		{name: "allow fifo", path: fifo, reject: true},
		{name: "dir when not rejecting", path: dir, reject: false},
		{name: "symlink when not rejecting", path: link, reject: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serverSock, clientSock, err := unet.SocketPair(false)
			if err != nil {
				t.Fatalf("unet.SocketPair() failed: %v", err)
			}
			server := lisafs.NewServer()
			impl := fs.NewConnectionImpl(&fs.Config{
				DonateMountPointFD:     tc.donate,
				RejectDirOrSymlinkRoot: tc.reject,
			})
			conn, err := server.CreateConnection(serverSock, tc.path, fs.ConnectionOpts(false), impl)
			if err != nil {
				clientSock.Close()
				serverSock.Close()
				t.Fatalf("CreateConnection() failed: %v", err)
			}
			server.StartConnection(conn)

			client, _, hostFD, err := lisafs.NewClient(clientSock)
			if hostFD >= 0 {
				_ = unix.Close(hostFD)
			}
			if client != nil {
				client.Close()
			}
			server.Wait()
			server.Destroy()

			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("NewClient(%q) err = %v, want %v", tc.path, err, tc.wantErr)
				}
				if hostFD >= 0 {
					t.Errorf("NewClient(%q) donated hostFD=%d on error, want -1", tc.path, hostFD)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewClient(%q) failed: %v", tc.path, err)
			}
			if tc.donate && hostFD < 0 {
				t.Errorf("NewClient(%q) hostFD=%d with DonateMountPointFD=true, want >= 0", tc.path, hostFD)
			}
		})
	}
}

func TestLinkPreservesInodeIdentity(t *testing.T) {
	dir := t.TempDir()
	origPath := filepath.Join(dir, "orig")
	siblingPath := filepath.Join(dir, "sibling")
	if err := os.WriteFile(origPath, []byte("original"), 0644); err != nil {
		t.Fatalf("os.WriteFile(%q): %v", origPath, err)
	}
	if err := os.Link(origPath, siblingPath); err != nil {
		t.Fatalf("os.Link(%q, %q): %v", origPath, siblingPath, err)
	}
	danglingPath := filepath.Join(dir, "dangling_sym")
	if err := os.Symlink("nonexistent_target", danglingPath); err != nil {
		t.Fatalf("os.Symlink: %v", err)
	}

	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("unet.SocketPair(): %v", err)
	}
	server := lisafs.NewServer()
	impl := fs.NewConnectionImpl(&fs.Config{InodeNumbers: config.InodeNumbersPassthrough})
	conn, err := server.CreateConnection(serverSock, dir, fs.ConnectionOpts(false), impl)
	if err != nil {
		clientSock.Close()
		serverSock.Close()
		t.Fatalf("CreateConnection(): %v", err)
	}
	server.StartConnection(conn)
	t.Cleanup(func() {
		server.Wait()
		server.Destroy()
	})

	client, rootIno, hostFD, err := lisafs.NewClient(clientSock)
	if hostFD >= 0 {
		_ = unix.Close(hostFD)
	}
	if err != nil {
		t.Fatalf("NewClient(): %v", err)
	}
	t.Cleanup(func() { client.Close() })
	if !client.IsSupported(lisafs.FLinkAt) {
		t.Fatalf("fsgofer client.IsSupported(lisafs.FLinkAt) = false, want true")
	}

	ctx := context.Background()
	rootFD := client.NewFD(rootIno.ControlFD)
	defer rootFD.Close(ctx, true)

	origIno, err := rootFD.Walk(ctx, "orig")
	if err != nil {
		t.Fatalf("Walk(orig): %v", err)
	}
	origFD := client.NewFD(origIno.ControlFD)
	defer origFD.Close(ctx, true)

	// Replace orig on the host while sibling still holds a link to the original
	// inode. LinkAt on origFD must link the original inode, not the replacement.
	tmpPath := filepath.Join(dir, "replacement_tmp")
	if err := os.WriteFile(tmpPath, []byte("replacement"), 0644); err != nil {
		t.Fatalf("os.WriteFile(%q): %v", tmpPath, err)
	}
	if err := os.Rename(tmpPath, origPath); err != nil {
		t.Fatalf("os.Rename(%q, %q): %v", tmpPath, origPath, err)
	}
	linkedIno, err := rootFD.LinkAt(ctx, origFD.ID(), "linked_orig")
	if err != nil {
		t.Fatalf("LinkAt(origFD -> linked_orig) after host replace: %v", err)
	}
	client.CloseFD(ctx, linkedIno.ControlFD, true)
	if linkedIno.Stat.Ino != origIno.Stat.Ino {
		t.Fatalf("linked_orig ino = %d, want original ino %d", linkedIno.Stat.Ino, origIno.Stat.Ino)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "linked_orig")); err != nil || string(got) != "original" {
		t.Fatalf("ReadFile(linked_orig) = (%q, %v), want (\"original\", nil)", got, err)
	}

	// Unlink the remaining host links to the original inode. LinkAt on origFD
	// must now fail with ENOENT rather than linking the replacement at origPath.
	if err := os.Remove(siblingPath); err != nil {
		t.Fatalf("os.Remove(%q): %v", siblingPath, err)
	}
	if err := os.Remove(filepath.Join(dir, "linked_orig")); err != nil {
		t.Fatalf("os.Remove(linked_orig): %v", err)
	}
	if badIno, err := rootFD.LinkAt(ctx, origFD.ID(), "must_fail"); !errors.Is(err, unix.ENOENT) {
		if err == nil {
			client.CloseFD(ctx, badIno.ControlFD, true)
		}
		t.Fatalf("LinkAt(origFD -> must_fail) with nlink=0 = %v, want ENOENT", err)
	}

	// LinkOnDeleted: walk a file, hard-link it, unlink the original path through
	// LISAFS (marking its server Node deleted), and link from the deleted
	// ControlFD while the sibling link still exists.
	delPath := filepath.Join(dir, "del_a")
	if err := os.WriteFile(delPath, []byte("survive-delete"), 0644); err != nil {
		t.Fatalf("os.WriteFile(%q): %v", delPath, err)
	}
	delAIno, err := rootFD.Walk(ctx, "del_a")
	if err != nil {
		t.Fatalf("Walk(del_a): %v", err)
	}
	delAFD := client.NewFD(delAIno.ControlFD)
	defer delAFD.Close(ctx, true)
	delBIno, err := rootFD.LinkAt(ctx, delAFD.ID(), "del_b")
	if err != nil {
		t.Fatalf("LinkAt(del_a -> del_b): %v", err)
	}
	client.CloseFD(ctx, delBIno.ControlFD, true)
	if err := rootFD.UnlinkAt(ctx, "del_a", 0); err != nil {
		t.Fatalf("UnlinkAt(del_a): %v", err)
	}
	delCIno, err := rootFD.LinkAt(ctx, delAFD.ID(), "del_c")
	if err != nil {
		t.Fatalf("LinkAt(deleted del_a -> del_c) while del_b exists: %v", err)
	}
	client.CloseFD(ctx, delCIno.ControlFD, true)
	if delCIno.Stat.Ino != delAIno.Stat.Ino {
		t.Fatalf("del_c ino = %d, want %d", delCIno.Stat.Ino, delAIno.Stat.Ino)
	}

	// Dangling symlink hard link via procSelfFD must link the symlink itself.
	symIno, err := rootFD.Walk(ctx, "dangling_sym")
	if err != nil {
		t.Fatalf("Walk(dangling_sym): %v", err)
	}
	symFD := client.NewFD(symIno.ControlFD)
	defer symFD.Close(ctx, true)
	symLinkIno, err := rootFD.LinkAt(ctx, symFD.ID(), "dangling_sym_link")
	if err != nil {
		t.Fatalf("LinkAt(dangling_sym -> dangling_sym_link): %v", err)
	}
	client.CloseFD(ctx, symLinkIno.ControlFD, true)
	if symLinkIno.Stat.Ino != symIno.Stat.Ino {
		t.Fatalf("dangling_sym_link ino = %d, want %d", symLinkIno.Stat.Ino, symIno.Stat.Ino)
	}
	if gotTarget, err := os.Readlink(filepath.Join(dir, "dangling_sym_link")); err != nil || gotTarget != "nonexistent_target" {
		t.Fatalf("Readlink(dangling_sym_link) = (%q, %v), want (\"nonexistent_target\", nil)", gotTarget, err)
	}

	// SetStat (utimensat) on a symlink whose original path was replaced on the
	// host must update the original symlink inode and leave the replacement
	// untouched.
	replSymPath := filepath.Join(dir, "repl_sym_tmp")
	if err := os.WriteFile(replSymPath, []byte("replacement-file"), 0644); err != nil {
		t.Fatalf("os.WriteFile(%q): %v", replSymPath, err)
	}
	if err := os.Rename(replSymPath, danglingPath); err != nil {
		t.Fatalf("os.Rename(%q, %q): %v", replSymPath, danglingPath, err)
	}
	replBefore, err := os.Lstat(danglingPath)
	if err != nil {
		t.Fatalf("os.Lstat(%q): %v", danglingPath, err)
	}
	setStat := linux.Statx{
		Mask:  linux.STATX_ATIME | linux.STATX_MTIME,
		Atime: linux.StatxTimestamp{Sec: 1000},
		Mtime: linux.StatxTimestamp{Sec: 2000},
	}
	if mask, ferr, err := symFD.SetStat(ctx, &setStat); err != nil || ferr != nil || mask != 0 {
		t.Fatalf("symFD.SetStat() = (mask=%#x, ferr=%v, err=%v), want (0, nil, nil)", mask, ferr, err)
	}
	symAfter, err := os.Lstat(filepath.Join(dir, "dangling_sym_link"))
	if err != nil {
		t.Fatalf("os.Lstat(dangling_sym_link): %v", err)
	}
	if got := symAfter.ModTime().Unix(); got != 2000 {
		t.Errorf("dangling_sym_link mtime = %d, want 2000", got)
	}
	replAfter, err := os.Lstat(danglingPath)
	if err != nil {
		t.Fatalf("os.Lstat(%q) after SetStat: %v", danglingPath, err)
	}
	if !replAfter.ModTime().Equal(replBefore.ModTime()) {
		t.Errorf("replacement file mtime changed from %v to %v", replBefore.ModTime(), replAfter.ModTime())
	}

	// SetStat (utimensat) on a non-dangling symlink must update the symlink's
	// timestamps without following the symlink to its target.
	realTarget := filepath.Join(dir, "sym_real_target")
	if err := os.WriteFile(realTarget, []byte("target-data"), 0644); err != nil {
		t.Fatalf("os.WriteFile(%q): %v", realTarget, err)
	}
	realBefore, err := os.Stat(realTarget)
	if err != nil {
		t.Fatalf("os.Stat(%q): %v", realTarget, err)
	}
	liveSymPath := filepath.Join(dir, "live_sym")
	if err := os.Symlink(realTarget, liveSymPath); err != nil {
		t.Fatalf("os.Symlink: %v", err)
	}
	liveSymIno, err := rootFD.Walk(ctx, "live_sym")
	if err != nil {
		t.Fatalf("Walk(live_sym): %v", err)
	}
	liveSymFD := client.NewFD(liveSymIno.ControlFD)
	defer liveSymFD.Close(ctx, true)
	if mask, ferr, err := liveSymFD.SetStat(ctx, &setStat); err != nil || ferr != nil || mask != 0 {
		t.Fatalf("liveSymFD.SetStat() = (mask=%#x, ferr=%v, err=%v), want (0, nil, nil)", mask, ferr, err)
	}
	liveSymAfter, err := os.Lstat(liveSymPath)
	if err != nil {
		t.Fatalf("os.Lstat(%q): %v", liveSymPath, err)
	}
	if got := liveSymAfter.ModTime().Unix(); got != 2000 {
		t.Errorf("live_sym mtime = %d, want 2000", got)
	}
	realAfter, err := os.Stat(realTarget)
	if err != nil {
		t.Fatalf("os.Stat(%q) after SetStat: %v", realTarget, err)
	}
	if !realAfter.ModTime().Equal(realBefore.ModTime()) {
		t.Errorf("symlink target mtime changed from %v to %v", realBefore.ModTime(), realAfter.ModTime())
	}
}
