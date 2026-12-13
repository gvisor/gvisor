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
	"errors"
	"fmt"
	"io"
	"math"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/unet"
)

type rejectingMountConn struct {
	recycledInoConnImpl
}

func (*rejectingMountConn) Mount(*lisafs.Connection, *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
	return nil, lisafs.Statx{}, -1, unix.EACCES
}

func TestGoferMountTransportFDRange(t *testing.T) {
	ctx := context.Background()
	for _, number := range []int64{-1, 0, math.MaxInt32, math.MaxInt32 + 1, 1 << 32, math.MaxInt64} {
		t.Run(fmt.Sprint(number), func(t *testing.T) {
			data := fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d", number, number)
			got, err := getFDFromMountOptionsMap(ctx, vfs.GenericParseMountOptions(data))
			if number < 0 || number > math.MaxInt32 {
				if got != -1 || !errors.Is(err, linuxerr.EINVAL) {
					t.Fatalf("parse %d = (%d, %v), want (-1, EINVAL)", number, got, err)
				}
				return
			}
			if got != int(number) || err != nil {
				t.Fatalf("parse %d = (%d, %v), want (%d, nil)", number, got, err, number)
			}
		})
	}
}

func TestGoferMountTransportLifetime(t *testing.T) {
	for _, tc := range []struct {
		name        string
		fsType      string
		cache       string
		server      lisafs.ConnectionImpl
		wantErr     error
		raw         bool
		invalidPair bool
	}{
		{name: "before_dispatch", fsType: "unregistered-gofer", wantErr: linuxerr.ENODEV},
		{name: "invalid_pair", fsType: Name, wantErr: linuxerr.EINVAL, invalidPair: true},
		{name: "invalid_managed_options", fsType: Name, cache: "invalid", wantErr: linuxerr.EINVAL},
		{name: "invalid_raw_options", fsType: Name, cache: "invalid", wantErr: linuxerr.EINVAL, raw: true},
		{name: "rejected_rpc", fsType: Name, server: &rejectingMountConn{}, wantErr: unix.EACCES},
		{name: "unmount", fsType: Name, cache: cacheRemoteRevalidating, server: mountTransportServer(0644)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, vfsObj := newMountTransportVFS(t)
			peer, owner := newMountTransportPair(t)
			var serverDone <-chan struct{}
			if tc.server != nil {
				serverDone = startMountTransportPeer(t, peer, tc.server)
			}

			raw := owner.FD()
			identity := mountTransportIdentity(t, raw)
			writeFD := raw
			if tc.invalidPair {
				writeFD = -1
			}
			data := fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d", raw, writeFD)
			if tc.cache != "" {
				data += ",cache=" + tc.cache
			}
			opts := vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{Data: data}}
			if tc.raw {
				owner.Release()
			} else {
				opts.GetFilesystemOptions.InternalData = InternalFilesystemOptions{TransportFD: owner}
			}

			mntns, err := vfsObj.NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", tc.fsType, &opts, nil)
			if mntns != nil {
				func() {
					defer mntns.DecRef(ctx)
					if tc.wantErr != nil {
						t.Fatal("unexpected successful mount")
					}
					if err := owner.Close(); !errors.Is(err, unix.EBADF) {
						t.Fatalf("closing released caller transport: got %v, want EBADF", err)
					}
					root := mntns.Root(ctx)
					defer root.DecRef(ctx)
					requireMountedTargetMode(t, ctx, vfsObj, root, 0644)
				}()
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("NewMountNamespace: got %v, want %v", err, tc.wantErr)
			}
			if tc.fsType != Name || tc.invalidPair {
				if err := owner.Close(); err != nil {
					t.Fatalf("closing caller-owned transport: %v", err)
				}
			}
			if serverDone == nil {
				requireMountTransportEOF(t, peer)
			} else {
				waitMountTransportPeer(t, serverDone)
			}
			requireMountTransportReleased(t, raw, identity)
		})
	}
}

func TestGoferMountTransportTokenMismatch(t *testing.T) {
	ctx, vfsObj := newMountTransportVFS(t)
	numericPeer, numeric := newMountTransportPair(t)
	tokenPeer, token := newMountTransportPair(t)
	opts := vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{
		Data:         fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d", numeric.FD(), numeric.FD()),
		InternalData: InternalFilesystemOptions{TransportFD: token},
	}}
	mntns, err := vfsObj.NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", Name, &opts, nil)
	if mntns != nil {
		mntns.DecRef(ctx)
	}
	if !errors.Is(err, linuxerr.EINVAL) {
		t.Fatalf("NewMountNamespace: got %v, want EINVAL", err)
	}
	for _, peer := range []*unet.Socket{numericPeer, tokenPeer} {
		reader := peer.Reader(false)
		if n, err := reader.ReadVec([][]byte{{0}}); n != 0 || !errors.Is(err, unix.EAGAIN) {
			t.Fatalf("caller-owned transport peer read = (%d, %v), want (0, EAGAIN)", n, err)
		}
	}
	for _, owner := range []*fd.FD{numeric, token} {
		if err := owner.Close(); err != nil {
			t.Fatalf("closing retained caller transport: %v", err)
		}
	}
	requireMountTransportEOF(t, numericPeer)
	requireMountTransportEOF(t, tokenPeer)
}

func TestGoferMountTransportSocketInitializationFailure(t *testing.T) {
	ctx, vfsObj := newMountTransportVFS(t)
	owner := openMountTransportPathFD(t)
	raw := owner.FD()
	identity := mountTransportIdentity(t, raw)
	opts := vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{
		Data:         fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d", raw, raw),
		InternalData: InternalFilesystemOptions{TransportFD: owner},
	}}
	mntns, err := vfsObj.NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", Name, &opts, nil)
	if mntns != nil {
		mntns.DecRef(ctx)
	}
	if !errors.Is(err, unix.EBADF) {
		t.Fatalf("NewMountNamespace with O_PATH FD: got %v, want EBADF", err)
	}
	requireMountTransportReleased(t, raw, identity)
}

func TestGoferRestoreTransportMapHandoff(t *testing.T) {
	key := checkpoint.ResourceID{ContainerName: "transport-test", Path: "/"}
	stale := openMountTransportPathFD(t)
	staleIdentity := mountTransportIdentity(t, stale.FD())
	fs := filesystem{opts: filesystemOptions{fd: stale.FD()}, iopts: InternalFilesystemOptions{UniqueID: key}}
	ctx := context.Background()
	for _, fdmap := range []map[checkpoint.ResourceID]int{nil, {}} {
		restoreCtx := context.WithValue(ctx, vfs.CtxRestoreFilesystemFDMap, fdmap)
		if err := fs.CompleteRestore(restoreCtx, vfs.CompleteRestoreOptions{}); err == nil {
			t.Fatal("CompleteRestore accepted a missing transport mapping")
		}
		if got := mountTransportIdentity(t, stale.FD()); got != staleIdentity {
			t.Fatal("CompleteRestore touched the old descriptor without a mapping")
		}
	}

	mapped := openMountTransportPathFD(t)
	raw := mapped.FD()
	identity := mountTransportIdentity(t, raw)
	restoreCtx := context.WithValue(ctx, vfs.CtxRestoreFilesystemFDMap, map[checkpoint.ResourceID]int{key: mapped.Release()})
	if err := fs.CompleteRestore(restoreCtx, vfs.CompleteRestoreOptions{}); !errors.Is(err, unix.EBADF) {
		t.Fatalf("CompleteRestore with O_PATH FD: got %v, want EBADF", err)
	}
	requireMountTransportReleased(t, raw, identity)
	if got := mountTransportIdentity(t, stale.FD()); got != staleIdentity {
		t.Fatal("CompleteRestore touched the old descriptor after remapping")
	}
}

func TestGoferRestoreTransportUsesMappedServer(t *testing.T) {
	ctx, _, _, vfsObj, root := mountTestLisafsFS(t, mountTransportServer(0600).targetStat)
	fs := root.Mount().Filesystem().Impl().(*filesystem)
	peer, mapped := newMountTransportPair(t)
	oldFD, raw := fs.opts.fd, mapped.FD()
	oldIdentity := mountTransportIdentity(t, oldFD)
	identity := mountTransportIdentity(t, raw)
	serverDone := startMountTransportPeer(t, peer, mountTransportServer(0644))

	fs.client.Close()
	fs.client = nil
	requireMountTransportReleased(t, oldFD, oldIdentity)
	restoreCtx := context.WithValue(ctx, vfs.CtxRestoreFilesystemFDMap, map[checkpoint.ResourceID]int{fs.iopts.UniqueID: mapped.Release()})
	if err := fs.CompleteRestore(restoreCtx, vfs.CompleteRestoreOptions{}); err != nil {
		t.Fatalf("CompleteRestore: %v", err)
	}
	requireMountedTargetMode(t, ctx, vfsObj, root, 0644)
	fs.client.Close()
	waitMountTransportPeer(t, serverDone)
	requireMountTransportReleased(t, raw, identity)
}

type pinnedDeviceTestCase struct {
	name              string
	resumeMinor       uint32
	restoreMinor      uint32
	lookupAfterResume bool
}

func TestRestorePinnedDeviceWithoutLiveInodes(t *testing.T) {
	for _, tc := range []pinnedDeviceTestCase{
		{name: "unchanged", resumeMinor: 2, restoreMinor: 2},
		{name: "renumbered", resumeMinor: 2, restoreMinor: 3},
		{name: "mergedWithRoot", resumeMinor: 2, restoreMinor: 1},
		{name: "replacedBeforeSecondSave", resumeMinor: 3, restoreMinor: 3},
		{name: "lookupThenUnchanged", resumeMinor: 2, restoreMinor: 2, lookupAfterResume: true},
		{name: "lookupThenMergedWithRoot", resumeMinor: 1, restoreMinor: 1, lookupAfterResume: true},
		{name: "lookupThenReplaced", resumeMinor: 3, restoreMinor: 3, lookupAfterResume: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testRestorePinnedDevice(t, tc)
		})
	}
}

func testRestorePinnedDevice(t *testing.T, tc pinnedDeviceTestCase) {
	server := mountTransportServer(0644)
	server.targetStat.DevMinor = 2
	ctx, creds, source, vfsObj, root := mountTestLisafsFS(t, server.targetStat)
	fs := root.Mount().Filesystem().Impl().(*filesystem)
	fs.iopts.UniqueID = checkpoint.ResourceID{ContainerName: "pinned-device", Path: "/"}
	statMinor := func() uint32 {
		t.Helper()
		pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
		st, err := vfsObj.StatAt(ctx, creds, &pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			t.Fatal(err)
		}
		return st.DevMinor
	}
	minor := statMinor()
	if !vfsObj.TryIncBackingDevMinor(minor) {
		t.Fatalf("cannot pin backing minor %d", minor)
	}
	defer vfsObj.PutAnonBlockDevMinor(minor)
	if err := fs.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatal(err)
	}
	fs.BeforeResume(ctx)
	if tc.lookupAfterResume {
		if got := statMinor(); got != minor {
			t.Fatalf("lookup after resume returned minor %d, want %d", got, minor)
		}
	}
	st := source.getTargetStat()
	st.DevMinor = tc.resumeMinor
	source.setTargetStat(st)
	saveErr := fs.PrepareSave(ctx, vfs.PrepareSaveOptions{})
	if tc.resumeMinor != server.targetStat.DevMinor {
		if saveErr == nil {
			t.Fatal("second checkpoint accepted a path on a different device")
		}
		return
	}
	if saveErr != nil {
		t.Fatalf("second checkpoint: %v", saveErr)
	}
	peer, mapped := newMountTransportPair(t)
	server.targetStat.DevMinor = tc.restoreMinor
	serverDone := startMountTransportPeer(t, peer, server)
	fs.client.Close()
	fs.client = nil
	restoreCtx := context.WithValue(ctx, vfs.CtxRestoreFilesystemFDMap, map[checkpoint.ResourceID]int{fs.iopts.UniqueID: mapped.Release()})
	err := fs.CompleteRestore(restoreCtx, vfs.CompleteRestoreOptions{})
	if tc.restoreMinor == server.rootStat.DevMinor {
		if err == nil {
			t.Fatal("restore merged the pinned device with the root device")
		}
		fs.client.Close()
		waitMountTransportPeer(t, serverDone)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if got := statMinor(); got != minor {
		t.Fatalf("reopened device has minor %d, want pinned minor %d", got, minor)
	}
	if !vfsObj.TryIncBackingDevMinor(minor) {
		t.Fatalf("restored minor %d is no longer a backing device", minor)
	}
	vfsObj.PutAnonBlockDevMinor(minor)
	fs.client.Close()
	waitMountTransportPeer(t, serverDone)
}

func mountTransportServer(permissions uint16) *recycledInoConnImpl {
	return &recycledInoConnImpl{
		rootStat: lisafs.Statx{
			Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO,
			Mode:     linux.S_IFDIR | 0755,
			DevMinor: 1,
			Ino:      1,
		},
		targetStat: lisafs.Statx{
			Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
			Mode:     linux.S_IFREG | permissions,
			DevMinor: 1,
			Ino:      2,
		},
	}
}

func newMountTransportVFS(t *testing.T) (context.Context, *vfs.VirtualFilesystem) {
	t.Helper()
	ctx := contexttest.Context(t)
	t.Cleanup(pgalloc.MemoryFileFromContext(ctx).Destroy)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})
	return ctx, vfsObj
}

func newMountTransportPair(t *testing.T) (*unet.Socket, *fd.FD) {
	t.Helper()
	peer, client, err := unet.SocketPair(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	t.Cleanup(func() { client.Close() })
	raw, err := client.Release()
	if err != nil {
		t.Fatal(err)
	}
	owner := fd.New(raw)
	t.Cleanup(func() { owner.Close() })
	return peer, owner
}

func openMountTransportPathFD(t *testing.T) *fd.FD {
	t.Helper()
	raw, err := unix.Open(t.TempDir(), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	owner := fd.New(raw)
	t.Cleanup(func() { owner.Close() })
	return owner
}

type mountTransportFileID struct {
	dev uint64
	ino uint64
}

func mountTransportIdentity(t *testing.T, rawFD int) mountTransportFileID {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Fstat(rawFD, &st); err != nil {
		t.Fatalf("fstat transport %d: %v", rawFD, err)
	}
	return mountTransportFileID{st.Dev, st.Ino}
}

func requireMountTransportReleased(t *testing.T, rawFD int, original mountTransportFileID) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Fstat(rawFD, &st); err != nil {
		if !errors.Is(err, unix.EBADF) {
			t.Fatalf("fstat after transport release: %v", err)
		}
		return
	}
	if (mountTransportFileID{st.Dev, st.Ino}) == original {
		t.Fatalf("descriptor %d still refers to the original transport %v", rawFD, original)
	}
}

func requireMountTransportEOF(t *testing.T, peer *unet.Socket) {
	t.Helper()
	reader := peer.Reader(false)
	if n, err := reader.ReadVec([][]byte{{0}}); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("transport peer read = (%d, %v), want (0, EOF)", n, err)
	}
}

func requireMountedTargetMode(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem, root vfs.VirtualDentry, mode uint16) {
	t.Helper()
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	stat, err := vfsObj.StatAt(ctx, auth.CredentialsFromContext(ctx), &pop, &vfs.StatOptions{Mask: linux.STATX_MODE})
	if err != nil || stat.Mode != linux.S_IFREG|mode {
		t.Fatalf("StatAt(target) = (mode %#o, %v), want (%#o, nil)", stat.Mode, err, linux.S_IFREG|mode)
	}
}

func startMountTransportPeer(t *testing.T, peer *unet.Socket, impl lisafs.ConnectionImpl) <-chan struct{} {
	t.Helper()
	srv := lisafs.NewServer()
	t.Cleanup(srv.Destroy)
	conn, err := srv.CreateConnection(peer, "/", lisafs.ConnectionOpts{}, impl)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn.Run()
	}()
	t.Cleanup(func() {
		peer.Shutdown()
		<-done
	})
	return done
}

func waitMountTransportPeer(t *testing.T, done <-chan struct{}) {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		t.Fatal("LISAFS peer did not see the transport close")
	}
}
