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

package kernel_test

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// newReleaseTestTask returns a kernel and a task in it. The task never runs,
// so it starts no AIO callbacks other than the ones that the test queues.
func newReleaseTestTask(t *testing.T) (*kernel.Kernel, *kernel.Task) {
	t.Helper()
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("Boot: %v", err)
	}
	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)
	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)
	// Kernel.Release releases the host mount.
	root.Mount().IncRef()
	k.SetHostMount(root.Mount())
	task, err := testutil.CreateTask(ctx, "release-test", k.GlobalInit(), mntns, root, root)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	return k, task
}

// allocatePage returns the error from an allocation of one page in mf.
func allocatePage(mf *pgalloc.MemoryFile) error {
	fr, err := mf.Allocate(hostarch.PageSize, pgalloc.AllocOpts{Mode: pgalloc.AllocateUncommitted})
	if err == nil {
		mf.DecRef(fr)
	}
	return err
}

func TestReleaseWaitsForAIO(t *testing.T) {
	k, task := newReleaseTestTask(t)
	proceed := make(chan struct{})
	task.QueueAIO(func(context.Context) {
		<-proceed
	})

	released := make(chan struct{})
	go func() {
		k.Release()
		close(released)
	}()
	// Release waits for the callback for up to aioReleaseTimeout.
	select {
	case <-released:
		close(proceed)
		t.Fatalf("Release returned while an AIO callback was running")
	case <-time.After(200 * time.Millisecond):
	}
	close(proceed)
	<-released
	// After the callback completes, Release releases the MemoryFile.
	if err := allocatePage(k.MemoryFile()); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Errorf("Allocate after Release: got %v, want ENOMEM", err)
	}
}

func TestReleaseTimeoutReleasesNothing(t *testing.T) {
	k, task := newReleaseTestTask(t)
	proceed := make(chan struct{})
	t.Cleanup(func() { close(proceed) })
	task.QueueAIO(func(context.Context) {
		<-proceed
	})

	start := time.Now()
	released := make(chan struct{})
	go func() {
		k.Release()
		close(released)
	}()
	select {
	case <-released:
	case <-time.After(30 * time.Second):
		t.Fatalf("Release did not return while an AIO callback was blocked")
	}
	// Release waits for the callback for aioReleaseTimeout before it returns.
	if d := time.Since(start); d < 500*time.Millisecond {
		t.Errorf("Release returned after %v, want a wait for the AIO callback", d)
	}
	if err := allocatePage(k.MemoryFile()); err != nil {
		t.Errorf("Allocate after Release timed out: %v", err)
	}
}
