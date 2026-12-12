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

// TestXattrSocketAndSymlinkMoved verifies that xattr RPCs on sockets and
// symlinks do not resolve their walked paths after an external rename/symlink
// swap, and that SetXattr rejects invalid flags.
func TestXattrSocketAndSymlinkMoved(t *testing.T) {
	const (
		xattr  = "user.test"
		secret = "secret"
	)
	mountPath := t.TempDir()
	dir := filepath.Join(mountPath, "dir")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatalf("os.Mkdir(%q) failed: %v", dir, err)
	}
	unsupportedNames := []string{"link", "sock"}
	if err := os.Symlink("target", filepath.Join(dir, "link")); err != nil {
		t.Fatalf("os.Symlink() failed: %v", err)
	}
	// mknod(2) makes a socket file without a limit on the length of its path.
	if err := unix.Mknod(filepath.Join(dir, "sock"), unix.S_IFSOCK|0644, 0); err != nil {
		t.Fatalf("unix.Mknod() failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "reg"), nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(reg) failed: %v", err)
	}

	testsuite.RunTest(t, tester{}, "XattrSocketAndSymlinkMoved", func(ctx context.Context, t *testing.T, _ testsuite.Tester, rootFD lisafs.ClientFD) {
		client := rootFD.Client()
		dirInode, err := rootFD.Walk(ctx, "dir")
		if err != nil {
			t.Fatalf("Walk(dir) failed: %v", err)
		}
		dirFD := client.NewFD(dirInode.ControlFD)
		fds := make(map[string]lisafs.ClientFD)
		for _, name := range append([]string{"reg"}, unsupportedNames...) {
			inode, err := dirFD.Walk(ctx, name)
			if err != nil {
				dirFD.Close(ctx, true /* flush */)
				t.Fatalf("Walk(dir/%s) failed: %v", name, err)
			}
			fd := client.NewFD(inode.ControlFD)
			t.Cleanup(func() {
				fd.Close(ctx, true /* flush */)
			})
			fds[name] = fd
		}
		dirFD.Close(ctx, true /* flush */)

		// Rename dir away and replace it with a symlink to another directory
		// containing regular files at the same relative paths.
		if err := os.Rename(dir, filepath.Join(mountPath, "moved")); err != nil {
			t.Fatalf("os.Rename(%q) failed: %v", dir, err)
		}
		other := filepath.Join(mountPath, "other")
		if err := os.Mkdir(other, 0755); err != nil {
			t.Fatalf("os.Mkdir(%q) failed: %v", other, err)
		}
		hasSecret := false
		for _, name := range unsupportedNames {
			file := filepath.Join(other, name)
			if err := os.WriteFile(file, nil, 0644); err != nil {
				t.Fatalf("os.WriteFile(%q) failed: %v", file, err)
			}
			switch err := unix.Setxattr(file, xattr, []byte(secret), 0); {
			case err == nil:
				hasSecret = true
			case errors.Is(err, unix.EOPNOTSUPP):
				t.Logf("the filesystem of %q has no user xattrs", file)
			default:
				t.Fatalf("unix.Setxattr(%q) failed: %v", file, err)
			}
		}
		if err := os.Symlink("other", dir); err != nil {
			t.Fatalf("os.Symlink(%q) failed: %v", dir, err)
		}

		for _, name := range unsupportedNames {
			fd := fds[name]
			for _, tc := range []struct {
				attr string
				want error
			}{
				{xattr, unix.EOPNOTSUPP},
				{"security.test", unix.ENODATA},
				{"security.", unix.EINVAL},
				{"test", unix.EOPNOTSUPP},
			} {
				if got, err := fd.GetXattr(ctx, tc.attr, 64); !errors.Is(err, tc.want) {
					t.Errorf("GetXattr(%s, %s) = (%q, %v), want %v", name, tc.attr, got, err, tc.want)
				}
			}
			if got, err := fd.ListXattr(ctx, 64); err != nil || len(got) != 0 {
				t.Errorf("ListXattr(%s) = (%q, %v), want empty", name, got, err)
			}
			if err := fd.SetXattr(ctx, xattr, "value", 0); !errors.Is(err, unix.EOPNOTSUPP) {
				t.Errorf("SetXattr(%s) = %v, want EOPNOTSUPP", name, err)
			}
			if err := fd.RemoveXattr(ctx, xattr); !errors.Is(err, unix.EOPNOTSUPP) {
				t.Errorf("RemoveXattr(%s) = %v, want EOPNOTSUPP", name, err)
			}
		}

		if hasSecret {
			for _, name := range unsupportedNames {
				file := filepath.Join(other, name)
				buf := make([]byte, 64)
				n, err := unix.Getxattr(file, xattr, buf)
				if err != nil || string(buf[:n]) != secret {
					t.Errorf("unix.Getxattr(%q) = (%q, %v), want %q", file, buf[:max(n, 0)], err, secret)
				}
			}
		}

		regFD := fds["reg"]
		if err := regFD.SetXattr(ctx, xattr, "ok", 0x4); !errors.Is(err, unix.EINVAL) {
			t.Errorf("SetXattr(reg, invalid flags) = %v, want EINVAL", err)
		}
	}, mountPath)
}
