// Copyright 2022 The gVisor Authors.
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
	"fmt"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/shm"
	"gvisor.dev/gvisor/pkg/sentry/seccheck"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

func TestAIOReadUsesSubmittingCredentials(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatal(err)
	}
	ctx := k.SupervisorContext()
	mntns, err := k.VFS().NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", tmpfs.Name, &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatal(err)
	}
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)
	tg := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	task, err := testutil.CreateTask(ctx, "aio", tg, mntns, root, root)
	if err != nil {
		t.Fatal(err)
	}
	async := task.AsyncContext()
	m := task.MemoryManager()
	defer m.DecUsers(async)
	if _, err := m.SetMmapLayout(&arch.Context64{}, tg.Limits()); err != nil {
		t.Fatal(err)
	}
	id, err := m.NewAIOContext(async, 1)
	if err != nil {
		t.Fatal(err)
	}
	aio, ok := m.LookupAIOContext(async, id)
	if !ok {
		t.Fatal("failed to look up new AIO context")
	}
	fd, err := tmpfs.NewMemfd(async, task.Credentials(), k.ShmMount(), false, "aio")
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(async)
	if n, err := fd.PWrite(async, usermem.BytesIOSequence([]byte{42}), 0, vfs.WriteOptions{}); n != 1 || err != nil {
		t.Fatalf("PWrite: got %d, %v, want 1, nil", n, err)
	}

	policy := k.VMPolicy
	policy.OvercommitMemory.Store(1)
	page := uint64(hostarch.PageSize)
	s, err := k.RootIPCNamespace().ShmRegistry().FindOrCreate(async, 1, linux.IPC_PRIVATE, page, 0600|linux.SHM_NORESERVE)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DecRef(async)
	opts, err := s.ConfigureAttach(async, 0, shm.AttachOpts{})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := m.MMap(async, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkDestroyed(async); err != nil {
		t.Fatal(err)
	}
	total := usage.TotalMemory(k.MemoryFile().TotalSize(), usage.MemoryAccounting.Total())
	reserved := policy.CommitLimit(total) - (4 << 20)
	if !policy.Reserve(async, k.MemoryFile(), reserved) {
		t.Fatal("could not reserve all but 4 MiB of the commit limit")
	}
	defer policy.Unreserve(reserved)
	policy.OvercommitMemory.Store(2)
	cb := &linux.IOCallback{OpCode: linux.IOCB_CMD_PREAD, Buf: uint64(addr), Bytes: 1}
	dst, err := memoryFor(task, cb)
	if err != nil {
		t.Fatal(err)
	}
	if err := aio.Prepare(); err != nil {
		t.Fatal(err)
	}
	callback := getAIOCallback(task, fd, nil, 0, cb, dst, aio)
	creds := task.Credentials()
	if err := task.SetCapabilitySets(creds.PermittedCaps, creds.InheritableCaps, creds.EffectiveCaps&^auth.CapabilitySetOf(linux.CAP_SYS_ADMIN)); err != nil {
		t.Fatal(err)
	}
	if n, err := fd.PRead(async, dst, 0, vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Fatalf("read after dropping CAP_SYS_ADMIN: got %d, %v, want 0, EFAULT", n, err)
	}
	fd.IncRef()
	callback(async)
	result, ok := aio.PopRequest()
	if !ok {
		t.Fatal("missing AIO completion")
	}
	if got := result.(*linux.IOEvent).Result; got != 1 {
		t.Fatalf("AIO read submitted with CAP_SYS_ADMIN: got %d, want 1", got)
	}
	if got := policy.CommittedBytes(); got != reserved+page {
		t.Errorf("commitment after AIO read: got %d, want %d", got, reserved+page)
	}
}

func findPoint(name string) (seccheck.PointDesc, bool) {
	for _, pt := range seccheck.Points {
		if pt.Name == name {
			return pt, true
		}
	}
	return seccheck.PointDesc{}, false
}

// TestSeccheckMax catches cases that a new syscall was added but seccheck raw
// syscall numbers (e.g. syscall/sysno/123) have not been updated.
func TestSeccheckMax(t *testing.T) {
	max := uintptr(0)
	for sysno := range archToTest.Table {
		if sysno > max {
			max = sysno
		}
	}

	want := fmt.Sprintf("syscall/sysno/%d/enter", max)
	if _, ok := findPoint(want); !ok {
		t.Errorf("seccheck.PointDesc for syscall %d not found. Update pkg/sentry/seccheck/metadata_amd64.go", max)
	}
}

// TestSeccheckSyscalls verifies that all syscalls registered with a point
// callback have the corresponding seccheck metadata created.
func TestSeccheckSyscalls(t *testing.T) {
	for sysno, syscall := range archToTest.Table {
		if syscall.PointCallback == nil {
			continue
		}

		// For every syscall with a PointCallback, there must be a corresponding
		// seccheck.PointDesc created.
		funcName := runtime.FuncForPC(reflect.ValueOf(syscall.PointCallback).Pointer()).Name()
		if idx := strings.LastIndex(funcName, "."); idx > -1 {
			funcName = funcName[idx+1:]
		}
		t.Run(funcName, func(t *testing.T) {
			if !strings.HasPrefix(funcName, "Point") {
				t.Errorf("PointCallback function name must start with Point: %q", funcName)
			}
			funcName = strings.TrimPrefix(funcName, "Point")
			if len(funcName) == 0 {
				t.Errorf("PointCallback function name invalid: %q", funcName)
			}

			pointName := strings.ToLower(string(funcName[0]))
			for _, c := range funcName[1:] {
				if unicode.IsUpper(c) {
					pointName += "_"
				}
				pointName += string(unicode.ToLower(c))
			}

			for _, flavor := range []struct {
				suffix string
				typ    seccheck.SyscallType
			}{
				{suffix: "enter", typ: seccheck.SyscallEnter},
				{suffix: "exit", typ: seccheck.SyscallExit},
			} {
				fullName := fmt.Sprintf("syscall/%s/%s", pointName, flavor.suffix)
				pt, ok := findPoint(fullName)
				if !ok {
					t.Fatalf("seccheck.PointDesc %q not found.", fullName)
				}
				if want := seccheck.GetPointForSyscall(flavor.typ, sysno); want != pt.ID {
					t.Errorf("seccheck.Point for syscall %q is wrong, want: %v, got: %v", pointName, want, pt.ID)
				}
			}
		})
	}
}

func TestMain(m *testing.M) {
	seccheck.Initialize()
	os.Exit(m.Run())
}

// TestSyscallTablesMatchLinux checks that each syscall table has an entry for
// each Linux syscall.
func TestSyscallTablesMatchLinux(t *testing.T) {
	for _, tc := range []struct {
		arch  string
		table *kernel.SyscallTable
		linux map[uintptr]string
		// notSyscalls are consts from golang.org/x/sys that are not syscalls.
		notSyscalls map[uintptr]bool
	}{
		{arch: "amd64", table: AMD64, linux: linuxSyscallsAMD64},
		{arch: "arm64", table: ARM64, linux: linuxSyscallsARM64, notSyscalls: map[uintptr]bool{244: true}},
	} {
		t.Run(tc.arch, func(t *testing.T) {
			for sysno, name := range tc.linux {
				if tc.notSyscalls[sysno] {
					continue
				}
				sc, ok := tc.table.Table[sysno]
				if !ok {
					t.Errorf("Linux syscall %d (%s) has no entry", sysno, name)
					continue
				}
				if sc.Name != name {
					t.Errorf("syscall %d: got name %q, want %q", sysno, sc.Name, name)
				}
			}
			for sysno, sc := range tc.table.Table {
				if _, ok := tc.linux[sysno]; !ok || tc.notSyscalls[sysno] {
					t.Errorf("syscall %d (%s) is not a Linux syscall", sysno, sc.Name)
				}
			}
		})
	}
}
