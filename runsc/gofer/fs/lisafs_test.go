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

func TestMain(m *testing.M) {
	// The gofer serves with this working directory. The test harness changes
	// the working directory during initialization, so do not do this in init.
	if err := unix.Fchdir(fs.ProcSelfFD()); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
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

// newUDSTestDir creates a directory below a new root directory that any UID can
// search, and serves the root directory with host UDS enabled. It returns the
// host path of the directory, a client and an FD for the directory.
func newUDSTestDir(t *testing.T) (string, *lisafs.Client, lisafs.ClientFD) {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "lisafs-uds-")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatalf("os.Chmod() failed: %v", err)
	}
	dir := filepath.Join(root, "dir")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatalf("os.Mkdir() failed: %v", err)
	}

	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("unet.SocketPair() failed: %v", err)
	}
	server := lisafs.NewServer()
	conn, err := server.CreateConnection(serverSock, root, fs.ConnectionOpts(false), fs.NewConnectionImpl(&fs.Config{
		HostUDS: config.HostUDSAll,
		RUID:    os.Getuid(),
		EUID:    os.Geteuid(),
		RGID:    os.Getgid(),
		EGID:    os.Getegid(),
	}))
	if err != nil {
		t.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	client, rootInode, _, err := lisafs.NewClient(clientSock)
	if err != nil {
		t.Fatalf("NewClient() failed: %v", err)
	}
	t.Cleanup(func() {
		client.Close()
		server.Wait()
		server.Destroy()
	})

	rootFD := client.NewFD(rootInode.ControlFD)
	status, inodes, err := rootFD.WalkMultiple(context.Background(), []string{"dir"})
	if err != nil || status != lisafs.WalkSuccess || len(inodes) != 1 {
		t.Fatalf("WalkMultiple(dir) = (%v, %v, %v)", status, inodes, err)
	}
	return dir, client, client.NewFD(inodes[0].ControlFD)
}

// bindAndListen binds a socket to name in dirFD and returns an FD for it.
func bindAndListen(t *testing.T, client *lisafs.Client, dirFD lisafs.ClientFD, name string) lisafs.ClientFD {
	t.Helper()
	ctx := context.Background()
	inode, sock, err := dirFD.BindAt(ctx, unix.SOCK_STREAM, name, 0777, lisafs.NoUID, lisafs.NoGID)
	if err != nil {
		t.Fatalf("BindAt(%q) failed: %v", name, err)
	}
	t.Cleanup(func() { sock.Close(ctx) })
	if err := sock.Listen(ctx, 8); err != nil {
		t.Fatalf("Listen() failed: %v", err)
	}
	return client.NewFD(inode.ControlFD)
}

// connect connects to sockFD with uid and gid, and returns the error.
func connect(sockFD lisafs.ClientFD, uid, gid int) error {
	conn, err := sockFD.Connect(context.Background(), unix.SOCK_STREAM, lisafs.UID(uid), lisafs.GID(gid), nil)
	if err == nil {
		unix.Close(conn)
	}
	return err
}

// TestUDSReplacedDir checks that bind and connect do not follow a symlink that
// replaces the directory of the socket.
func TestUDSReplacedDir(t *testing.T) {
	dir, client, dirFD := newUDSTestDir(t)
	sockFD := bindAndListen(t, client, dirFD, "sock")
	if err := connect(sockFD, os.Geteuid(), os.Getegid()); err != nil {
		t.Fatalf("Connect() failed: %v", err)
	}

	moved, target := dir+"-moved", dir+"-target"
	if err := os.Mkdir(target, 0755); err != nil {
		t.Fatalf("os.Mkdir() failed: %v", err)
	}
	if err := os.Rename(dir, moved); err != nil {
		t.Fatalf("os.Rename() failed: %v", err)
	}
	if err := os.Symlink(target, dir); err != nil {
		t.Fatalf("os.Symlink() failed: %v", err)
	}

	bindAndListen(t, client, dirFD, "new")
	if _, err := os.Lstat(filepath.Join(moved, "new")); err != nil {
		t.Errorf("the socket is not in the original directory: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(target, "new")); !os.IsNotExist(err) {
		t.Errorf("the socket is in the symlink target: err = %v", err)
	}

	// Put another listener at the path of the first socket.
	other, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("unix.Socket() failed: %v", err)
	}
	defer unix.Close(other)
	if err := unix.Bind(other, &unix.SockaddrUnix{Name: filepath.Join(target, "sock")}); err != nil {
		t.Fatalf("unix.Bind() failed: %v", err)
	}
	if err := unix.Listen(other, 8); err != nil {
		t.Fatalf("unix.Listen() failed: %v", err)
	}
	if err := connect(sockFD, os.Geteuid(), os.Getegid()); !errors.Is(err, unix.ECONNREFUSED) {
		t.Errorf("Connect() after the replacement: err = %v, want ECONNREFUSED", err)
	}
}

// TestConnectNeedsSearchPermission checks that connect fails if the
// credentials do not allow a search of the directory of the socket.
func TestConnectNeedsSearchPermission(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		// Root can ignore the mode of the directory.
		uid, gid = 65534, 65534
	}
	dir, client, dirFD := newUDSTestDir(t)
	sockFD := bindAndListen(t, client, dirFD, "sock")
	if err := connect(sockFD, uid, gid); err != nil {
		t.Fatalf("Connect() failed: %v", err)
	}
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatalf("os.Chmod() failed: %v", err)
	}
	defer os.Chmod(dir, 0755)
	if err := connect(sockFD, uid, gid); !errors.Is(err, unix.EACCES) {
		t.Errorf("Connect() without search permission: err = %v, want EACCES", err)
	}
}
