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

package host

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/fdnotifier"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// newTestPipe imports the read end of a new host pipe. It returns the imported
// file description and the write end of the host pipe.
func newTestPipe(t *testing.T) (context.Context, *vfs.VirtualFilesystem, *vfs.FileDescription, int) {
	t.Helper()
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	hostFS, err := NewFilesystem(vfsObj)
	if err != nil {
		t.Fatalf("NewFilesystem: %v", err)
	}
	defer hostFS.DecRef(ctx)
	mnt := vfsObj.NewDisconnectedMount(hostFS, nil, &vfs.MountOptions{})
	t.Cleanup(func() { mnt.DecRef(ctx) })

	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		t.Fatalf("pipe2: %v", err)
	}
	t.Cleanup(func() { unix.Close(p[1]) })
	file, err := NewFD(ctx, mnt, p[0], &NewFDOptions{Savable: true, Restorable: true})
	if err != nil {
		unix.Close(p[0])
		t.Fatalf("NewFD: %v", err)
	}
	t.Cleanup(func() { file.DecRef(ctx) })
	return ctx, vfsObj, file, p[1]
}

func writeHostPipe(t *testing.T, fd int, data string) {
	t.Helper()
	if n, err := unix.Write(fd, []byte(data)); err != nil || n != len(data) {
		t.Fatalf("write(%q) = (%d, %v), want (%d, nil)", data, n, err, len(data))
	}
}

// TestBeforeResumeNotifiesDrainedPipe verifies that on resume, an existing
// edge-triggered epoll interest becomes ready if and only if the save drained
// data from the pipe, regardless of data that an earlier save buffered.
func TestBeforeResumeNotifiesDrainedPipe(t *testing.T) {
	for _, tc := range []struct {
		name string
		// writes contains the data that the host writes before each save.
		writes []string
	}{
		{name: "FirstSave", writes: []string{"a"}},
		{name: "IdleSecondSave", writes: []string{"a", ""}},
		{name: "SecondSaveAppends", writes: []string{"a", "b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, vfsObj, file, writeFD := newTestPipe(t)
			i := file.Impl().(*fileDescription).inode
			epFile, err := vfsObj.NewEpollInstanceFD(ctx)
			if err != nil {
				t.Fatalf("NewEpollInstanceFD: %v", err)
			}
			defer epFile.DecRef(ctx)
			ep := epFile.Impl().(*vfs.EpollInstance)
			if err := ep.AddInterest(file, 0, linux.EpollEvent{Events: linux.EPOLLIN | linux.EPOLLET}); err != nil {
				t.Fatalf("AddInterest: %v", err)
			}
			if events := ep.ReadEvents(nil, 1); len(events) != 0 {
				t.Fatalf("ReadEvents on an empty pipe = %+v, want no events", events)
			}

			// fdnotifier cannot notify the epoll instance until Resume, so
			// events can only come from BeforeResume.
			fdnotifier.Pause()
			defer fdnotifier.Resume()
			for save, data := range tc.writes {
				writeHostPipe(t, writeFD, data)
				if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
					t.Fatalf("PrepareSave %d: %v", save, err)
				}
				i.beforeSave()
				vfsObj.BeforeResume(ctx)

				events := ep.ReadEvents(nil, 1)
				if data == "" {
					if len(events) != 0 {
						t.Errorf("ReadEvents after idle save %d = %+v, want no events", save, events)
					}
				} else if len(events) != 1 || events[0].Events != linux.EPOLLIN {
					t.Errorf("ReadEvents after save %d = %+v, want one EPOLLIN event", save, events)
				}
			}
			i.bufMu.Lock()
			defer i.bufMu.Unlock()
			if got, want := string(i.buf), strings.Join(tc.writes, ""); got != want {
				t.Errorf("buffered data = %q, want %q", got, want)
			}
		})
	}
}

// TestFionreadConcurrentRead verifies that a read of the buffered bytes cannot
// occur between the host query of FIONREAD and its count of buffered bytes.
func TestFionreadConcurrentRead(t *testing.T) {
	ctx, _, file, writeFD := newTestPipe(t)
	i := file.Impl().(*fileDescription).inode
	writeHostPipe(t, writeFD, "a")
	i.beforeSave()

	// The pipe contains at least one byte at all times from here on: another
	// byte arrives before the buffered byte is consumed.
	i.bufMu.Lock()
	type result struct {
		n   uint32
		err error
	}
	done := make(chan result, 1)
	go func() {
		var out [4]byte
		_, err := file.Ioctl(ctx, &usermem.BytesIO{Bytes: out[:]}, 0, arch.SyscallArguments{
			{}, {Value: linux.FIONREAD}, {},
		})
		done <- result{hostarch.ByteOrder.Uint32(out[:]), err}
	}()
	// Let the ioctl reach bufMu. The result is correct even if it does not.
	time.Sleep(100 * time.Millisecond)
	writeHostPipe(t, writeFD, "b")
	i.buf = nil
	i.haveBuf.Store(0)
	i.bufMu.Unlock()

	if got := <-done; got.err != nil || got.n != 1 {
		t.Errorf("FIONREAD = (%d, %v), want (1, nil)", got.n, got.err)
	}
}
