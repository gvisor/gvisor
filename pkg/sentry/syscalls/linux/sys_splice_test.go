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

package linux

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/pipe"
	"gvisor.dev/gvisor/pkg/sentry/kernel/sched"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// TestCopyChecksInterruptBetweenBuffers checks that sendfile() and
// copy_file_range() between regular files call Task.Interrupted after each
// buffered copy, which also refreshes the watchdog timestamp. A pending
// interrupt stops the copy after the first buffer.
func TestCopyChecksInterruptBetweenBuffers(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("Boot failed: %v", err)
	}
	defer func() {
		// The timekeeper writes to the memory file.
		k.Timekeeper().Destroy()
		k.MemoryFile().Destroy()
	}()
	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)
	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace failed: %v", err)
	}
	defer mntns.DecRef(ctx)
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)
	// The task has no MemoryManager, since the calls below pass no offset
	// pointers and so do not use application memory.
	tg := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	userns := creds.UserNamespace
	userns.IncRef()
	netns := k.RootNetworkNamespace()
	netns.IncRef()
	cgroupns := k.RootCgroupNamespace()
	cgroupns.IncRef()
	mntns.IncRef()
	task, err := k.TaskSet().NewTask(ctx, &kernel.TaskConfig{
		Kernel:           k,
		ThreadGroup:      tg,
		TaskImage:        &kernel.TaskImage{Name: "sendfile"},
		Credentials:      creds,
		NetworkNamespace: netns,
		AllowedCPUMask:   sched.NewFullCPUSet(k.ApplicationCores()),
		UTSNamespace:     kernel.UTSNamespaceFromContext(ctx),
		IPCNamespace:     kernel.IPCNamespaceFromContext(ctx),
		CgroupNamespace:  cgroupns,
		MountNamespace:   mntns,
		FSContext:        kernel.NewFSContext(root, root, 0022),
		FDTable:          k.NewFDTable(),
		UserCounters:     k.GetUserCounters(creds.RealKUID),
	})
	if err != nil {
		t.Fatalf("NewTask failed: %v", err)
	}

	for _, test := range []struct {
		name string
		call func(inFD, outFD int32, count uintptr) (uintptr, error)
		want uintptr
	}{
		{
			name: "sendfile",
			call: func(inFD, outFD int32, count uintptr) (uintptr, error) {
				n, _, err := Sendfile(task, 0, arch.SyscallArguments{
					{Value: uintptr(outFD)},
					{Value: uintptr(inFD)},
					{Value: 0},
					{Value: count},
				})
				return n, err
			},
			want: pipe.MaximumPipeSize,
		},
		{
			name: "copy_file_range",
			call: func(inFD, outFD int32, count uintptr) (uintptr, error) {
				n, _, err := CopyFileRange(task, 0, arch.SyscallArguments{
					{Value: uintptr(inFD)},
					{Value: 0},
					{Value: uintptr(outFD)},
					{Value: 0},
					{Value: count},
					{Value: 0},
				})
				return n, err
			},
			want: copyFileRangeBufSize,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The task goroutine never starts; the test goroutine acts as the
			// task goroutine for operations that use task as a context.
			task.TestOnlyRunAsTaskGoroutine(func() {
				// The task never exits, so it does not release its files.
				defer task.FDTable().RemoveIf(task, func(*vfs.FileDescription, kernel.FDFlags) bool { return true })
				newFD := func(name string) int32 {
					t.Helper()
					file, err := tmpfs.NewMemfd(task, creds, root.Mount(), false /* allowSeals */, name)
					if err != nil {
						t.Fatalf("NewMemfd(%q) failed: %v", name, err)
					}
					defer file.DecRef(task)
					fd, err := task.NewFDFrom(0, file, kernel.FDFlags{})
					if err != nil {
						t.Fatalf("NewFDFrom(%q) failed: %v", name, err)
					}
					return fd
				}
				inFD := newFD("in")
				outFD := newFD("out")

				// Two or more buffers.
				count := test.want + 1
				inFile := task.GetFile(inFD)
				_, err := inFile.PWrite(task, usermem.BytesIOSequence(make([]byte, count)), 0, vfs.WriteOptions{})
				inFile.DecRef(task)
				if err != nil {
					t.Fatalf("PWrite failed: %v", err)
				}

				task.Interrupt()
				if n, err := test.call(inFD, outFD, count); n != test.want || err != nil {
					t.Errorf("%s with a pending interrupt = (%d, %v), want (%d, nil)", test.name, n, err, test.want)
				}
			})
		})
	}
}
