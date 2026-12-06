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
	"slices"
	"testing"

	"golang.org/x/sys/unix"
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
	return fs.NewConnectionImpl(&fs.Config{InodeNumbers: tr.inodeNumbers})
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
	// In some test environments, the mount path is really large and bind(2)
	// fails with EINVAL if the path length >= 108.
	return false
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
				if tc.name == "allow regular file" && fs.ConnectionOpts(false).XattrOnDeleted {
					flags, flagsErr := unix.FcntlInt(uintptr(hostFD), unix.F_GETFL, 0)
					if flagsErr != nil || flags&unix.O_PATH == 0 {
						t.Errorf("regular mount point F_GETFL = %#x, %v, want O_PATH", flags, flagsErr)
					}
				}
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

func TestRegularControlFDXattrsAfterUnlink(t *testing.T) {
	opts := fs.ConnectionOpts(false)
	if !opts.XattrOnDeleted {
		t.Skip("proc FD xattr syscalls are unavailable")
	}
	ctx := context.Background()
	dir := t.TempDir()
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatal(err)
	}
	server := lisafs.NewServer()
	defer server.Destroy()
	conn, err := server.CreateConnection(serverSock, dir, opts, fs.NewConnectionImpl(&fs.Config{}))
	if err != nil {
		clientSock.Close()
		serverSock.Close()
		t.Fatal(err)
	}
	server.StartConnection(conn)
	defer server.Wait()
	defer clientSock.Close()
	client, root, _, err := lisafs.NewClient(clientSock)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	parent := client.NewFD(root.ControlFD)
	defer parent.Close(ctx, true)

	const childName, attr = "file", "user.gvisor"
	child, openFD, hostFD, err := parent.OpenCreateAt(ctx, childName, unix.O_WRONLY, 0000, lisafs.NoUID, lisafs.NoGID)
	if err != nil {
		t.Fatalf("OpenCreateAt(O_WRONLY, 0000): %v", err)
	}
	control := client.NewFD(child.ControlFD)
	defer control.Close(ctx, true)
	defer client.CloseFD(ctx, openFD, true)
	if hostFD >= 0 {
		defer unix.Close(hostFD)
	}
	if got := child.Stat.Mode & 0777; got != 0 {
		t.Errorf("creation mode = %#o, want 0000", got)
	}
	if err := os.Chmod(filepath.Join(dir, childName), 0600); err != nil {
		t.Fatal(err)
	}
	if err := parent.UnlinkAt(ctx, childName, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, childName), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := control.SetXattr(ctx, attr, "value", 0); err != nil {
		t.Fatal(err)
	}
	if got, err := control.GetXattr(ctx, attr, 0); err != nil || got != "value" {
		t.Errorf("GetXattr = %q, %v, want value", got, err)
	}
	if got, err := control.ListXattr(ctx, 0); err != nil || !slices.Contains(got, attr) {
		t.Errorf("ListXattr = %v, %v, want it to contain %s", got, err, attr)
	}
	if _, err := unix.Getxattr(filepath.Join(dir, childName), attr, nil); err != unix.ENODATA {
		t.Errorf("attribute on replacement file = %v, want ENODATA", err)
	}
	if err := control.RemoveXattr(ctx, attr); err != nil {
		t.Fatal(err)
	}
	if _, err := control.GetXattr(ctx, attr, 0); !errors.Is(err, unix.ENODATA) {
		t.Errorf("GetXattr after removal = %v, want ENODATA", err)
	}

	// Verify directory O_PATH control FDs also support xattrs after rmdir
	// without touching a replacement directory at the same path.
	const dirName, dirAttr = "dir", "user.gvisor_dir"
	subInode, err := parent.MkdirAt(ctx, dirName, 0700, lisafs.NoUID, lisafs.NoGID)
	if err != nil {
		t.Fatalf("MkdirAt: %v", err)
	}
	sub := client.NewFD(subInode.ControlFD)
	defer sub.Close(ctx, true)
	if err := parent.UnlinkAt(ctx, dirName, unix.AT_REMOVEDIR); err != nil {
		t.Fatalf("UnlinkAt(AT_REMOVEDIR): %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, dirName), 0700); err != nil {
		t.Fatal(err)
	}
	if err := sub.SetXattr(ctx, dirAttr, "dval", 0); err != nil {
		t.Fatalf("removed dir SetXattr: %v", err)
	}
	if got, err := sub.GetXattr(ctx, dirAttr, 0); err != nil || got != "dval" {
		t.Errorf("removed dir GetXattr = %q, %v, want dval", got, err)
	}
	if got, err := sub.ListXattr(ctx, 0); err != nil || !slices.Contains(got, dirAttr) {
		t.Errorf("removed dir ListXattr = %v, %v, want %s", got, err, dirAttr)
	}
	if _, err := unix.Getxattr(filepath.Join(dir, dirName), dirAttr, nil); err != unix.ENODATA {
		t.Errorf("attribute on replacement dir = %v, want ENODATA", err)
	}
	if err := sub.RemoveXattr(ctx, dirAttr); err != nil {
		t.Fatalf("removed dir RemoveXattr: %v", err)
	}
}
