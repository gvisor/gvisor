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

package control

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/sched"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sentry/watchdog"
	pkgstate "gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/state/wire"
	"gvisor.dev/gvisor/pkg/urpc"
)

func TestSaveGraphEngineOverride(t *testing.T) {
	prevEngine := pkgstate.GraphEngineEnabled()
	defer pkgstate.EnableGraphEngine(prevEngine)

	for _, tc := range []struct {
		name           string
		processDefault bool
		override       bool
	}{
		{
			name:           "override_wire_with_graph",
			processDefault: false,
			override:       true,
		},
		{
			name:           "override_graph_with_wire",
			processDefault: true,
			override:       false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkgstate.EnableGraphEngine(tc.processDefault)
			defer pkgstate.EnableGraphEngine(prevEngine)

			k, err := testutil.Boot()
			if err != nil {
				t.Fatalf("testutil.Boot() failed: %v", err)
			}
			defer k.Timekeeper().Destroy()
			k.GlobalInit().Release(k.SupervisorContext())
			k.TestOnlySetGlobalInit(nil)
			w := watchdog.New(k, watchdog.Opts{TaskTimeout: time.Minute})
			defer w.Stop()

			statePath := filepath.Join(t.TempDir(), "checkpoint.img")
			outFile, err := os.Create(statePath)
			if err != nil {
				t.Fatalf("os.Create(%s) failed: %v", statePath, err)
			}
			defer outFile.Close()

			override := tc.override
			opts := &controlapi.SaveOpts{
				FilePayload: urpc.FilePayload{
					Files: []*os.File{outFile},
				},
				Metadata:    statefile.CompressionLevelFlateBestSpeed.ToMetadata(),
				Resume:      true,
				GraphEngine: &override,
			}

			saveOpts, err := ConvertToStateSaveOpts(opts)
			if err != nil {
				t.Fatalf("ConvertToStateSaveOpts() failed: %v", err)
			}
			defer saveOpts.Close()
			if err := Save(k, w, saveOpts, &opts.ExecOpts); err != nil {
				t.Fatalf("Save() failed: %v", err)
			}
			if err := PostResume(k, nil /* timeline */); err != nil {
				t.Fatalf("PostResume() failed: %v", err)
			}

			if got := pkgstate.GraphEngineEnabled(); got != tc.processDefault {
				t.Errorf("GraphEngineEnabled() after Save = %v, want preserved process default %v", got, tc.processDefault)
			}

			inFile, err := os.Open(statePath)
			if err != nil {
				t.Fatalf("os.Open(%s) failed: %v", statePath, err)
			}
			defer inFile.Close()
			rc, _, err := statefile.NewReader(inFile, nil)
			if err != nil {
				t.Fatalf("statefile.NewReader failed: %v", err)
			}
			defer rc.Close()

			hdr, err := pkgstate.ReadHeaderMode(&wire.Reader{Reader: rc})
			if err != nil {
				t.Fatalf("ReadHeaderMode failed: %v", err)
			}
			if !hdr.Object || hdr.Graph != tc.override {
				t.Errorf("saved header = %+v, want Object=true Graph=%v", hdr, tc.override)
			}
		})
	}
}

func TestThreadGroupHasFDLocked(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	defer k.Timekeeper().Destroy()
	ctx := k.SupervisorContext()

	creds := auth.NewRootCredentials(k.RootUserNamespace())
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("limits.NewLinuxLimitSet() failed: %v", err)
	}
	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", "tmpfs", &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace failed: %v", err)
	}
	defer mntns.DecRef(ctx)
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)

	addTask := func(tg *kernel.ThreadGroup, name string, fdt *kernel.FDTable) *kernel.Task {
		t.Helper()
		mntns.IncRef()
		k.RootNetworkNamespace().IncRef()
		k.RootCgroupNamespace().IncRef()
		creds.UserNamespace.IncRef()
		uts := k.RootUTSNamespace()
		uts.IncRef()
		ipc := k.RootIPCNamespace()
		ipc.IncRef()
		task, err := k.TaskSet().NewTask(ctx, &kernel.TaskConfig{
			Kernel:           k,
			ThreadGroup:      tg,
			TaskImage:        &kernel.TaskImage{Name: name},
			Credentials:      creds,
			NetworkNamespace: k.RootNetworkNamespace(),
			AllowedCPUMask:   sched.NewFullCPUSet(k.ApplicationCores()),
			UTSNamespace:     uts,
			IPCNamespace:     ipc,
			CgroupNamespace:  k.RootCgroupNamespace(),
			MountNamespace:   mntns,
			FSContext:        kernel.NewFSContext(root, root, 0022),
			FDTable:          fdt,
			UserCounters:     k.GetUserCounters(creds.RealKUID),
		})
		if err != nil {
			t.Fatalf("NewTask(%q) failed: %v", name, err)
		}
		return task
	}

	matchFD := &vfs.FileDescription{}
	matchFD.Init(&mockFDImpl{}, linux.O_RDONLY, creds, root.Mount(), root.Dentry(), &vfs.FileDescriptionOptions{})
	defer matchFD.DecRef(ctx)
	otherFD := &vfs.FileDescription{}
	otherFD.Init(&mockFDImpl{}, linux.O_RDONLY, creds, root.Mount(), root.Dentry(), &vfs.FileDescriptionOptions{})
	defer otherFD.DecRef(ctx)

	isMatch := func(file *vfs.FileDescription) bool {
		return file == matchFD
	}

	newFDTWith := func(fd *vfs.FileDescription) *kernel.FDTable {
		fdt := k.NewFDTable()
		if _, err := fdt.NewFD(ctx, 0, fd, kernel.FDFlags{}); err != nil {
			t.Fatalf("NewFD failed: %v", err)
		}
		return fdt
	}

	// 1. Exited leader (nil FDTable, e.g. pthread_exit) with live sibling holding matchFD.
	exitedLeaderTG := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, ls)
	addTask(exitedLeaderTG, "exited-leader", nil)
	addTask(exitedLeaderTG, "live-worker", newFDTWith(matchFD))

	// 2. Exited leader with live sibling holding only a non-matching FD.
	exitedLeaderNoMatchTG := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, ls)
	addTask(exitedLeaderNoMatchTG, "exited-leader", nil)
	addTask(exitedLeaderNoMatchTG, "live-worker", newFDTWith(otherFD))

	// 3. Wholly exited zombie thread group (nil FDTable only).
	zombieTG := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, ls)
	addTask(zombieTG, "zombie-leader", nil)

	// 4. Live leader holding matchFD directly.
	liveLeaderTG := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, ls)
	addTask(liveLeaderTG, "live-leader", newFDTWith(matchFD))

	want := map[*kernel.ThreadGroup]bool{
		exitedLeaderTG:        true,
		exitedLeaderNoMatchTG: false,
		zombieTG:              false,
		liveLeaderTG:          true,
	}
	seen := make(map[*kernel.ThreadGroup]bool, len(want))
	k.TaskSet().ForEachThreadGroup(func(tg *kernel.ThreadGroup, tgLeader *kernel.Task) {
		expected, ok := want[tg]
		if !ok {
			return
		}
		seen[tg] = true
		if got := threadGroupHasFDLocked(ctx, tg, tgLeader, isMatch); got != expected {
			t.Errorf("threadGroupHasFDLocked(tg=%q) = %t, want %t", tgLeader.Name(), got, expected)
		}
	})
	if len(seen) != len(want) {
		t.Fatalf("visited %d test thread groups, want %d", len(seen), len(want))
	}
}
