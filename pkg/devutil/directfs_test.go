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

package devutil

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/unet"
	fsgofer "gvisor.dev/gvisor/runsc/gofer/fs"
)

// TestDirectFSOpenMatchingIdentityAvoidsWalkAndClose checks that DirectFS
// validates a matching RPC identity without a live-walk descriptor or close.
func TestDirectFSOpenMatchingIdentityAvoidsWalkAndClose(t *testing.T) {
	for _, deferred := range []bool{false, true} {
		name := "OpenAt"
		if deferred {
			name = "OpenAtWithDeferredClose"
		}
		t.Run(name, func(t *testing.T) {
			devClient, walkCalls, walkStatCalls, closeCalls := newDirectFSTestClient(t, true)
			ctx := context.Background()
			var fd int
			var err error
			if deferred {
				fd, err = devClient.OpenAtWithDeferredClose(ctx, "nvidiactl", unix.O_RDWR)
			} else {
				fd, err = devClient.OpenAt(ctx, "nvidiactl", unix.O_RDWR)
			}
			if err != nil {
				t.Fatalf("open failed: %v", err)
			}
			if got := readDirectFSTestFD(t, fd); got != "ordinary" {
				t.Errorf("Read() = %q, want ordinary", got)
			}
			if deferred {
				if err := devClient.FlushCloses(ctx); err != nil {
					t.Fatalf("FlushCloses() failed: %v", err)
				}
			}
			gotWalkCalls := walkCalls.Load()
			gotWalkStatCalls := walkStatCalls.Load()
			gotCloseCalls := closeCalls.Load()
			t.Logf("DirectFS identity lookup Walk=%d WalkStat=%d Close=%d", gotWalkCalls, gotWalkStatCalls, gotCloseCalls)
			if gotWalkCalls != 0 || gotWalkStatCalls != 1 || gotCloseCalls != 0 {
				t.Fatalf("identity lookup Walk=%d WalkStat=%d Close=%d, want 0/1/0", gotWalkCalls, gotWalkStatCalls, gotCloseCalls)
			}
		})
	}
}

// TestDirectFSOpenMismatchUsesPrivateRoot checks that an identity mismatch
// retains the authoritative private gofer open.
func TestDirectFSOpenMismatchUsesPrivateRoot(t *testing.T) {
	devClient, walkCalls, walkStatCalls, _ := newDirectFSTestClient(t, false)
	fd, err := devClient.OpenAt(context.Background(), "nvidiactl", unix.O_RDWR)
	if err != nil {
		t.Fatalf("OpenAt() failed: %v", err)
	}
	if got := readDirectFSTestFD(t, fd); got != "private" {
		t.Errorf("Read() = %q, want private", got)
	}
	if got := walkStatCalls.Load(); got != 1 {
		t.Errorf("WalkStat calls = %d, want 1", got)
	}
	if got := walkCalls.Load(); got != 1 {
		t.Errorf("Walk calls = %d, want 1", got)
	}
}

// BenchmarkDirectFSOpenMatchingIdentity measures an ordinary proxy open with
// verified private RPC backing and a distinct ordinary DirectFS donation.
func BenchmarkDirectFSOpenMatchingIdentity(b *testing.B) {
	devClient, _, _, _ := newDirectFSTestClient(b, true)
	ctx := context.Background()
	if err := devClient.startChannels(ctx); err != nil {
		b.Fatalf("startChannels() failed: %v", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		fd, err := devClient.OpenAt(ctx, "nvidiactl", unix.O_RDWR)
		if err != nil {
			b.Fatalf("OpenAt() failed: %v", err)
		}
		if err := unix.Close(fd); err != nil {
			b.Fatalf("Close() failed: %v", err)
		}
	}
}

// newDirectFSTestClient serves a private root and donates a distinct ordinary
// root. Matching files are hard links while mismatching files are independent.
func newDirectFSTestClient(tb testing.TB, matching bool) (*GoferClient, *atomicbitops.Int32, *atomicbitops.Int32, *atomicbitops.Int32) {
	tb.Helper()
	ordinaryRoot := tb.TempDir()
	privateRoot := tb.TempDir()
	ordinaryPath := filepath.Join(ordinaryRoot, "nvidiactl")
	if err := os.WriteFile(ordinaryPath, []byte("ordinary"), 0600); err != nil {
		tb.Fatalf("WriteFile(ordinary nvidiactl) failed: %v", err)
	}
	privatePath := filepath.Join(privateRoot, "nvidiactl")
	if matching {
		if err := os.Link(ordinaryPath, privatePath); err != nil {
			tb.Fatalf("Link(private nvidiactl) failed: %v", err)
		}
	} else if err := os.WriteFile(privatePath, []byte("private"), 0600); err != nil {
		tb.Fatalf("WriteFile(private nvidiactl) failed: %v", err)
	}
	privateRootFD, err := unix.Open(privateRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		tb.Fatalf("Open(private root) failed: %v", err)
	}
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			unix.Close(privateRootFD)
			tb.Fatalf("OpenProcSelfFD() failed: %v", err)
		}
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		unix.Close(privateRootFD)
		tb.Fatalf("Socketpair() failed: %v", err)
	}
	socket, err := unet.NewSocket(fds[1])
	if err != nil {
		unix.Close(fds[0])
		unix.Close(fds[1])
		unix.Close(privateRootFD)
		tb.Fatalf("NewSocket() failed: %v", err)
	}
	server := lisafs.NewServer()
	var walkCalls, walkStatCalls, closeCalls atomicbitops.Int32
	handlers := make([]lisafs.RPCHandler, int(lisafs.ConnectWithGroups)+1)
	handlers[lisafs.Error] = lisafs.ErrorHandler
	handlers[lisafs.Mount] = lisafs.MountHandler
	handlers[lisafs.Channel] = lisafs.ChannelHandler
	handlers[lisafs.Close] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		closeCalls.Add(1)
		return lisafs.CloseHandler(c, comm, payloadLen)
	}
	handlers[lisafs.Walk] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		walkCalls.Add(1)
		return lisafs.WalkHandler(c, comm, payloadLen)
	}
	handlers[lisafs.WalkStat] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
		walkStatCalls.Add(1)
		return lisafs.WalkStatHandler(c, comm, payloadLen)
	}
	handlers[lisafs.OpenAt] = lisafs.OpenAtHandler
	server.SetHandlers(handlers)
	connImpl := fsgofer.NewConnectionImplWithRootFD(&fsgofer.Config{DonateMountPointFD: true}, privateRootFD)
	conn, err := server.CreateConnection(socket, ordinaryRoot, fsgofer.ConnectionOpts(false), connImpl)
	if err != nil {
		socket.Close()
		server.Destroy()
		unix.Close(fds[0])
		unix.Close(privateRootFD)
		tb.Fatalf("CreateConnection() failed: %v", err)
	}
	server.StartConnection(conn)
	ctx := context.Background()
	devClient, err := NewGoferClient(ctx, "directfs-identity-test", fds[0])
	if err != nil {
		server.Destroy()
		unix.Close(privateRootFD)
		tb.Fatalf("NewGoferClient() failed: %v", err)
	}
	tb.Cleanup(func() {
		devClient.Close()
		server.Wait()
		server.Destroy()
		if err := unix.Close(privateRootFD); err != nil {
			tb.Errorf("Close(private root) failed: %v", err)
		}
	})
	if devClient.hostFD < 0 {
		tb.Fatal("NewGoferClient() did not donate the ordinary root")
	}
	if devClient.direntFD >= 0 {
		tb.Fatal("NewGoferClient() confused the private and ordinary roots")
	}
	return devClient, &walkCalls, &walkStatCalls, &closeCalls
}

// readDirectFSTestFD returns the contents of fd and closes it.
func readDirectFSTestFD(tb testing.TB, fd int) string {
	tb.Helper()
	data := make([]byte, len("ordinary"))
	n, err := unix.Read(fd, data)
	if err != nil {
		unix.Close(fd)
		tb.Fatalf("Read() failed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		tb.Fatalf("Close() failed: %v", err)
	}
	return string(data[:n])
}
