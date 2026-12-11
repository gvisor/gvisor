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
	"encoding/binary"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/cgroup2fs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

func TestGetContainerInitRootPIDErrors(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	defer k.Timekeeper().Destroy()

	l := &Lifecycle{Kernel: k}

	// Freshly booted kernel has a GlobalInit thread group with no leader task yet.
	var pid int32
	if err := l.GetContainerInitRootPID(&ContainerArgs{}, &pid); err == nil || !strings.Contains(err.Error(), "global init process has exited") {
		t.Errorf("GetContainerInitRootPID(empty, nil leader) = %v, want global init exited error", err)
	}

	if err := l.GetContainerInitRootPID(&ContainerArgs{ContainerID: "nonexistent"}, &pid); err == nil || !strings.Contains(err.Error(), "failed to find process associated with container") {
		t.Errorf("GetContainerInitRootPID(nonexistent) = %v, want container not found error", err)
	}

	k.GlobalInit().Release(k.SupervisorContext())
	k.TestOnlySetGlobalInit(nil)
	if err := l.GetContainerInitRootPID(&ContainerArgs{}, &pid); err == nil || !strings.Contains(err.Error(), "sandbox has no global init process") {
		t.Errorf("GetContainerInitRootPID(empty, nil global init) = %v, want no global init error", err)
	}
}

func TestGetContainerInitRootPIDRegisteredContainer(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	defer k.Timekeeper().Destroy()

	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)
	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", "tmpfs", &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace() failed: %v", err)
	}
	defer mntns.DecRef(ctx)
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)

	mntns.IncRef()
	if _, err := testutil.CreateTask(ctx, "init", k.GlobalInit(), mntns, root, root); err != nil {
		t.Fatalf("CreateTask(global init) failed: %v", err)
	}

	// Place the registered container's init in a child PID namespace so its
	// child PID is 1 while its root PID namespace ID is 2.
	childPIDNS := k.RootPIDNamespace().NewChild(ctx, k, k.RootUserNamespace())
	defer childPIDNS.DecRef(ctx)
	tgRegistered := k.NewThreadGroup(childPIDNS, kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	mntns.IncRef()
	if _, err := testutil.CreateTask(ctx, "registered", tgRegistered, mntns, root, root); err != nil {
		t.Fatalf("CreateTask(registered) failed: %v", err)
	}
	wantRegisteredPID := int32(k.RootPIDNamespace().IDOfThreadGroup(tgRegistered))
	if wantRegisteredPID <= 1 {
		t.Fatalf("registered container root PID = %d, want > 1", wantRegisteredPID)
	}

	// Create an additional thread group in the root PID namespace to ensure
	// registered containers resolve to their containerMap entry, while an empty
	// ContainerID always resolves to GlobalInit.
	tgOther := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	mntns.IncRef()
	if _, err := testutil.CreateTask(ctx, "other", tgOther, mntns, root, root); err != nil {
		t.Fatalf("CreateTask(other) failed: %v", err)
	}

	tgExited := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	defer tgExited.Release(ctx)

	l := &Lifecycle{
		Kernel: k,
		containerMap: map[string]*Container{
			"cid":    {containerID: "cid", tg: tgRegistered, state: stateRunning},
			"":       {containerID: "", tg: tgOther, state: stateRunning},
			"exited": {containerID: "exited", tg: tgExited, state: stateStopped},
		},
	}

	var gotPID int32
	if err := l.GetContainerInitRootPID(&ContainerArgs{ContainerID: "cid"}, &gotPID); err != nil {
		t.Fatalf("GetContainerInitRootPID(cid) failed: %v", err)
	}
	if gotPID != wantRegisteredPID {
		t.Errorf("GetContainerInitRootPID(cid) = %d, want %d", gotPID, wantRegisteredPID)
	}

	gotPID = 0
	if err := l.GetContainerInitRootPID(&ContainerArgs{}, &gotPID); err != nil {
		t.Fatalf("GetContainerInitRootPID(empty) failed: %v", err)
	}
	if gotPID != 1 {
		t.Errorf("GetContainerInitRootPID(empty) = %d, want 1 (global init)", gotPID)
	}

	if err := l.GetContainerInitRootPID(&ContainerArgs{ContainerID: "exited"}, &gotPID); err == nil || !strings.Contains(err.Error(), "init process has exited") {
		t.Errorf("GetContainerInitRootPID(exited) = %v, want exited error", err)
	}

	if err := l.GetContainerInitRootPID(&ContainerArgs{ContainerID: "unknown"}, &gotPID); err == nil || !strings.Contains(err.Error(), "failed to find process associated with container") {
		t.Errorf("GetContainerInitRootPID(unknown) = %v, want container not found error", err)
	}
}

// minimalExitELF returns a minimal static ELF64 executable that invokes
// exit_group(0) on the current host architecture.
func minimalExitELF(t *testing.T) []byte {
	t.Helper()
	var (
		machine uint16
		code    []byte
	)
	switch runtime.GOARCH {
	case "amd64":
		machine = 62 // EM_X86_64
		code = []byte{
			0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_exit_group)
			0x31, 0xff, // xor edi, edi
			0x0f, 0x05, // syscall
		}
	case "arm64":
		machine = 183 // EM_AARCH64
		code = []byte{
			0xc8, 0x0b, 0x80, 0xd2, // mov x8, #94 (SYS_exit_group)
			0x00, 0x00, 0x80, 0xd2, // mov x0, #0
			0x01, 0x00, 0x00, 0xd4, // svc #0
		}
	default:
		t.Skipf("unsupported GOARCH %q for minimal ELF test", runtime.GOARCH)
	}

	const (
		ehdrSize = 64
		phdrSize = 56
		baseAddr = 0x400000
		codeOff  = ehdrSize + phdrSize
	)
	buf := make([]byte, codeOff+len(code))
	copy(buf[0:4], "\x7fELF")
	buf[4] = 2                                                  // ELFCLASS64
	buf[5] = 1                                                  // ELFDATA2LSB
	buf[6] = 1                                                  // EV_CURRENT
	binary.LittleEndian.PutUint16(buf[16:18], 2)                // e_type = ET_EXEC
	binary.LittleEndian.PutUint16(buf[18:20], machine)          // e_machine
	binary.LittleEndian.PutUint32(buf[20:24], 1)                // e_version = EV_CURRENT
	binary.LittleEndian.PutUint64(buf[24:32], baseAddr+codeOff) // e_entry
	binary.LittleEndian.PutUint64(buf[32:40], ehdrSize)         // e_phoff
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)         // e_ehsize
	binary.LittleEndian.PutUint16(buf[54:56], phdrSize)         // e_phentsize
	binary.LittleEndian.PutUint16(buf[56:58], 1)                // e_phnum

	// Single PT_LOAD segment mapping the entire file as RX.
	ph := buf[ehdrSize : ehdrSize+phdrSize]
	binary.LittleEndian.PutUint32(ph[0:4], 1)                  // p_type = PT_LOAD
	binary.LittleEndian.PutUint32(ph[4:8], 5)                  // p_flags = PF_R | PF_X
	binary.LittleEndian.PutUint64(ph[8:16], 0)                 // p_offset
	binary.LittleEndian.PutUint64(ph[16:24], baseAddr)         // p_vaddr
	binary.LittleEndian.PutUint64(ph[24:32], baseAddr)         // p_paddr
	binary.LittleEndian.PutUint64(ph[32:40], uint64(len(buf))) // p_filesz
	binary.LittleEndian.PutUint64(ph[40:48], uint64(len(buf))) // p_memsz
	binary.LittleEndian.PutUint64(ph[48:56], 0x10000)          // p_align

	copy(buf[codeOff:], code)
	return buf
}

func createChildCgroup2(t *testing.T, ctx context.Context, k *kernel.Kernel, cg2Mount *vfs.Mount, name string) kernel.Cgroup2 {
	t.Helper()
	creds := auth.NewRootCredentials(k.RootUserNamespace())
	root := vfs.MakeVirtualDentry(cg2Mount, cg2Mount.Root())
	pop := &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(name),
	}
	if err := k.VFS().MkdirAt(ctx, creds, pop, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(%q) failed: %v", name, err)
	}
	vd, err := k.VFS().GetDentryAt(ctx, creds, pop, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(%q) failed: %v", name, err)
	}
	defer vd.DecRef(ctx)
	cg, ok := cgroup2fs.CgroupFromDentry(vd.Dentry())
	if !ok {
		t.Fatalf("%q is not a cgroup2 dentry", name)
	}
	return cg
}

func removeChildCgroup2(t *testing.T, ctx context.Context, k *kernel.Kernel, cg2Mount *vfs.Mount, name string) {
	t.Helper()
	creds := auth.NewRootCredentials(k.RootUserNamespace())
	root := vfs.MakeVirtualDentry(cg2Mount, cg2Mount.Root())
	pop := &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(name),
	}
	if err := k.VFS().RmdirAt(ctx, creds, pop); err != nil {
		t.Fatalf("RmdirAt(%q) failed: %v", name, err)
	}
}

func TestStartContainerInitialCgroupV2(t *testing.T) {
	elfBytes := minimalExitELF(t)

	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	defer k.Timekeeper().Destroy()
	if err := k.Start(); err != nil {
		t.Fatalf("k.Start() failed: %v", err)
	}
	defer k.Pause()

	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)

	cg2Mount, err := cgroup2fs.InitHierarchy(ctx, k)
	if err != nil {
		t.Fatalf("cgroup2fs.InitHierarchy() failed: %v", err)
	}
	defer cg2Mount.DecRef(ctx)

	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", "tmpfs", &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace() failed: %v", err)
	}
	defer mntns.DecRef(ctx)
	ctx = vfs.WithMountNamespace(ctx, mntns)
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)

	// Write a minimal executable /init into the container root tmpfs.
	fd, err := k.VFS().OpenAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse("/init"),
	}, &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0755,
	})
	if err != nil {
		t.Fatalf("OpenAt(/init) failed: %v", err)
	}
	if _, err := fd.Write(ctx, usermem.BytesIOSequence(elfBytes), vfs.WriteOptions{}); err != nil {
		fd.DecRef(ctx)
		t.Fatalf("Write(/init) failed: %v", err)
	}
	fd.DecRef(ctx)

	l := &Lifecycle{
		Kernel:                 k,
		ContainerNamespacesMap: make(map[string]ContainerNamespaces),
	}

	register := func(cid string, cgns *kernel.CgroupNamespace, initCG kernel.Cgroup2) {
		pidns := k.RootPIDNamespace().NewChild(ctx, k, k.RootUserNamespace())
		t.Cleanup(func() { pidns.DecRef(ctx) })
		l.mu.Lock()
		l.ContainerNamespacesMap[cid] = ContainerNamespaces{
			MountNamespace:  mntns,
			PIDNamespace:    pidns,
			CgroupNamespace: cgns,
			InitialCgroupV2: initCG,
		}
		l.mu.Unlock()
	}

	assertNotRegistered := func(cid string) {
		t.Helper()
		l.mu.RLock()
		_, ok := l.containerMap[cid]
		l.mu.RUnlock()
		if ok {
			t.Errorf("container %q unexpectedly registered in containerMap", cid)
		}
	}

	waitExitZero := func(cid string) {
		t.Helper()
		l.mu.RLock()
		c, ok := l.containerMap[cid]
		l.mu.RUnlock()
		if !ok {
			t.Fatalf("container %q not registered in containerMap", cid)
		}
		c.tg.WaitExited()
		deadline := time.Now().Add(5 * time.Second)
		var status uint32
		for {
			if err := l.GetExitStatus(&ContainerArgs{ContainerID: cid}, &status); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for container %q reap", cid)
			}
			time.Sleep(time.Millisecond)
		}
		if status != 0 {
			t.Errorf("container %q exit status = %d, want 0", cid, status)
		}
	}

	// 1. Deleted explicit InitialCgroupV2 must be rejected with ENOENT even
	// after recreating the same path with pids.max=0, and starting against the
	// replacement must return EAGAIN.
	staleCG := createChildCgroup2(t, ctx, k, cg2Mount, "stale-target")
	register("stale", nil, staleCG)

	removeChildCgroup2(t, ctx, k, cg2Mount, "stale-target")
	replacementCG := createChildCgroup2(t, ctx, k, cg2Mount, "stale-target")
	if err := replacementCG.WriteControl(ctx, "pids.max", "0"); err != nil {
		t.Fatalf("WriteControl(pids.max=0) failed: %v", err)
	}

	if err := l.StartContainer(&StartContainerArgs{
		ContainerID: "stale",
		Argv:        []string{"/init"},
	}, nil); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("StartContainer(deleted InitialCgroupV2) = %v, want ENOENT", err)
	}
	assertNotRegistered("stale")
	if got, err := replacementCG.ReadControl(ctx, "pids.current"); err != nil || got != "0\n" {
		t.Errorf("replacement pids.current = (%q, %v), want (\"0\\n\", nil)", got, err)
	}

	register("replacement", nil, replacementCG)
	if err := l.StartContainer(&StartContainerArgs{
		ContainerID: "replacement",
		Argv:        []string{"/init"},
	}, nil); !linuxerr.Equals(linuxerr.EAGAIN, err) {
		t.Fatalf("StartContainer(pids.max=0 InitialCgroupV2) = %v, want EAGAIN", err)
	}
	assertNotRegistered("replacement")

	// 2. Non-root InitialCgroupV2 with a subtree controller enabled after
	// configuration must be rejected with EBUSY.
	subtreeCG := createChildCgroup2(t, ctx, k, cg2Mount, "subtree-target")
	register("subtree", nil, subtreeCG)
	if err := subtreeCG.WriteControl(ctx, "cgroup.subtree_control", "+memory"); err != nil {
		t.Fatalf("WriteControl(cgroup.subtree_control=+memory) failed: %v", err)
	}
	if err := l.StartContainer(&StartContainerArgs{
		ContainerID: "subtree",
		Argv:        []string{"/init"},
	}, nil); !linuxerr.Equals(linuxerr.EBUSY, err) {
		t.Fatalf("StartContainer(non-root InitialCgroupV2 with +memory) = %v, want EBUSY", err)
	}
	assertNotRegistered("subtree")

	// 3. Dedicated CgroupNamespace without InitialCgroupV2 must enforce the
	// same structural checks against deleted and subtree-control roots, and
	// enroll into a live root when eligible.
	cgnsDeletedCG := createChildCgroup2(t, ctx, k, cg2Mount, "cgns-deleted")
	cgnsDeletedNS := k.NewCgroupNamespace(ctx, cgnsDeletedCG, k.RootUserNamespace())
	defer cgnsDeletedNS.DecRef(ctx)
	register("cgns-deleted", cgnsDeletedNS, nil)
	removeChildCgroup2(t, ctx, k, cg2Mount, "cgns-deleted")
	if err := l.StartContainer(&StartContainerArgs{
		ContainerID: "cgns-deleted",
		Argv:        []string{"/init"},
	}, nil); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("StartContainer(deleted CgroupNamespace root) = %v, want ENOENT", err)
	}
	assertNotRegistered("cgns-deleted")

	cgnsSubtreeCG := createChildCgroup2(t, ctx, k, cg2Mount, "cgns-subtree")
	cgnsSubtreeNS := k.NewCgroupNamespace(ctx, cgnsSubtreeCG, k.RootUserNamespace())
	defer cgnsSubtreeNS.DecRef(ctx)
	register("cgns-subtree", cgnsSubtreeNS, nil)
	if err := cgnsSubtreeCG.WriteControl(ctx, "cgroup.subtree_control", "+memory"); err != nil {
		t.Fatalf("WriteControl(cgroup.subtree_control=+memory) failed: %v", err)
	}
	if err := l.StartContainer(&StartContainerArgs{
		ContainerID: "cgns-subtree",
		Argv:        []string{"/init"},
	}, nil); !linuxerr.Equals(linuxerr.EBUSY, err) {
		t.Fatalf("StartContainer(non-root CgroupNamespace root with +memory) = %v, want EBUSY", err)
	}
	assertNotRegistered("cgns-subtree")

	cgnsLiveCG := createChildCgroup2(t, ctx, k, cg2Mount, "cgns-live")
	cgnsLiveNS := k.NewCgroupNamespace(ctx, cgnsLiveCG, k.RootUserNamespace())
	defer cgnsLiveNS.DecRef(ctx)
	register("cgns-live", cgnsLiveNS, nil)
	if err := l.StartContainer(&StartContainerArgs{
		ContainerID: "cgns-live",
		Argv:        []string{"/init"},
	}, nil); err != nil {
		t.Fatalf("StartContainer(live CgroupNamespace root) failed: %v", err)
	}
	waitExitZero("cgns-live")
	if got, err := cgnsLiveCG.ReadControl(ctx, "pids.peak"); err != nil || got != "1\n" {
		t.Errorf("cgns-live pids.peak = (%q, %v), want (\"1\\n\", nil)", got, err)
	}

	// 4. Explicit InitialCgroupV2 takes precedence over CgroupNamespace.Root(),
	// allowing a container whose CgroupNamespace root has subtree controllers
	// enabled to start in an eligible leaf child cgroup.
	parentCG := createChildCgroup2(t, ctx, k, cg2Mount, "ns-parent")
	if err := parentCG.WriteControl(ctx, "cgroup.subtree_control", "+pids +memory"); err != nil {
		t.Fatalf("WriteControl(ns-parent subtree_control) failed: %v", err)
	}
	leafCG := createChildCgroup2(t, ctx, k, cg2Mount, "ns-parent/leaf")
	parentNS := k.NewCgroupNamespace(ctx, parentCG, k.RootUserNamespace())
	defer parentNS.DecRef(ctx)
	register("precedence", parentNS, leafCG)
	if err := l.StartContainer(&StartContainerArgs{
		ContainerID: "precedence",
		Argv:        []string{"/init"},
	}, nil); err != nil {
		t.Fatalf("StartContainer(leaf InitialCgroupV2 under subtree-controlled CgroupNamespace) failed: %v", err)
	}
	waitExitZero("precedence")
	if got, err := leafCG.ReadControl(ctx, "pids.peak"); err != nil || got != "1\n" {
		t.Errorf("precedence leaf pids.peak = (%q, %v), want (\"1\\n\", nil)", got, err)
	}

	// 5. Valid live leaf InitialCgroupV2 succeeds (including non-root UID) and
	// enrolls the init process into that cgroup.
	liveCG := createChildCgroup2(t, ctx, k, cg2Mount, "live-target")
	register("live", nil, liveCG)
	if err := l.StartContainer(&StartContainerArgs{
		ContainerID: "live",
		Argv:        []string{"/init"},
		KUID:        1000,
		KGID:        1000,
	}, nil); err != nil {
		t.Fatalf("StartContainer(live InitialCgroupV2) failed: %v", err)
	}
	waitExitZero("live")
	if got, err := liveCG.ReadControl(ctx, "pids.peak"); err != nil || got != "1\n" {
		t.Errorf("live target pids.peak = (%q, %v), want (\"1\\n\", nil)", got, err)
	}

	// 6. Root cgroup remains eligible even when controllers are enabled in its
	// cgroup.subtree_control (as configured by InitHierarchy).
	rootCG := k.Cgroup2FS().RootCgroup()
	if got, err := rootCG.ReadControl(ctx, "cgroup.subtree_control"); err != nil || strings.TrimSpace(got) == "" {
		t.Fatalf("root cgroup.subtree_control = (%q, %v), want non-empty", got, err)
	}
	register("root-cg", nil, rootCG)
	if err := l.StartContainer(&StartContainerArgs{
		ContainerID: "root-cg",
		Argv:        []string{"/init"},
	}, nil); err != nil {
		t.Fatalf("StartContainer(root InitialCgroupV2) failed: %v", err)
	}
	waitExitZero("root-cg")

	// 7. Concurrent races between StartContainer and cgroup removal /
	// subtree_control enablement must serialize cleanly: either StartContainer
	// fails with ENOENT/EBUSY, or the mutation fails with EBUSY / runs only
	// after the init task exits cleanly.
	for i := range 8 {
		name := fmt.Sprintf("race-rm-%d", i)
		cg := createChildCgroup2(t, ctx, k, cg2Mount, name)
		register(name, nil, cg)

		var (
			wg       sync.WaitGroup
			startErr error
			rmErr    error
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			startErr = l.StartContainer(&StartContainerArgs{
				ContainerID: name,
				Argv:        []string{"/init"},
			}, nil)
		}()
		go func() {
			defer wg.Done()
			pop := &vfs.PathOperation{
				Root:  vfs.MakeVirtualDentry(cg2Mount, cg2Mount.Root()),
				Start: vfs.MakeVirtualDentry(cg2Mount, cg2Mount.Root()),
				Path:  fspath.Parse(name),
			}
			rmErr = k.VFS().RmdirAt(ctx, creds, pop)
		}()
		wg.Wait()

		if startErr != nil {
			if !linuxerr.Equals(linuxerr.ENOENT, startErr) {
				t.Errorf("%s: StartContainer err = %v, want nil or ENOENT", name, startErr)
			}
			if rmErr != nil {
				t.Errorf("%s: RmdirAt err = %v when StartContainer failed with ENOENT", name, rmErr)
			}
		} else {
			waitExitZero(name)
			if rmErr != nil && !linuxerr.Equals(linuxerr.EBUSY, rmErr) {
				t.Errorf("%s: RmdirAt err = %v, want nil or EBUSY", name, rmErr)
			}
		}
	}

	for i := range 8 {
		name := fmt.Sprintf("race-ctrl-%d", i)
		cg := createChildCgroup2(t, ctx, k, cg2Mount, name)
		register(name, nil, cg)

		var (
			wg       sync.WaitGroup
			startErr error
			ctrlErr  error
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			startErr = l.StartContainer(&StartContainerArgs{
				ContainerID: name,
				Argv:        []string{"/init"},
			}, nil)
		}()
		go func() {
			defer wg.Done()
			ctrlErr = cg.WriteControl(ctx, "cgroup.subtree_control", "+memory")
		}()
		wg.Wait()

		if startErr != nil {
			if !linuxerr.Equals(linuxerr.EBUSY, startErr) {
				t.Errorf("%s: StartContainer err = %v, want nil or EBUSY", name, startErr)
			}
			if ctrlErr != nil {
				t.Errorf("%s: WriteControl err = %v when StartContainer failed with EBUSY", name, ctrlErr)
			}
		} else {
			waitExitZero(name)
			if ctrlErr != nil && !linuxerr.Equals(linuxerr.EBUSY, ctrlErr) {
				t.Errorf("%s: WriteControl err = %v, want nil or EBUSY", name, ctrlErr)
			}
		}
	}
}
