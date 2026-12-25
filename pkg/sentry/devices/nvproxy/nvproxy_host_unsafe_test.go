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

package nvproxy

import (
	"errors"
	"slices"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fdnotifier"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sync"
)

// testHostRequest is a request that the code under test sent to the
// host driver.
type testHostRequest struct {
	fd int32
	nr uint32
}

// testHost stands in for the host driver.
type testHost struct {
	requests []testHostRequest
}

// newTestHost sends the requests for the host driver to answer until the
// end of the test. answer changes the parameters at arg as the host driver
// does. If answer is nil, each request succeeds and changes nothing.
func newTestHost(t *testing.T, answer func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno) *testHost {
	host := &testHost{}
	prev := hostIoctlFn
	hostIoctlFn = func(fd int32, cmd uintptr, arg unsafe.Pointer) (uintptr, unix.Errno) {
		nr := uint32(cmd) & 0xff // _IOC_NR
		host.requests = append(host.requests, testHostRequest{fd: fd, nr: nr})
		if answer == nil {
			return 0, 0
		}
		return 0, answer(fd, nr, arg)
	}
	t.Cleanup(func() { hostIoctlFn = prev })
	return host
}

// newTestClock makes the time for the copy of the list of GPUs stand still
// until the end of the test. The test moves the time through the result.
func newTestClock(t *testing.T) *time.Time {
	now := time.Unix(1000, 0)
	prev := hostGPUsNow
	hostGPUsNow = func() time.Time { return now }
	t.Cleanup(func() { hostGPUsNow = prev })
	return &now
}

// count returns the number of requests with the number nr.
func (host *testHost) count(nr uint32) int {
	n := 0
	for _, r := range host.requests {
		if r.nr == nr {
			n++
		}
	}
	return n
}

// hostPtr returns the pointer to sentry memory that the code under test
// stored in p for the host driver.
func hostPtr(p *nvgpu.P64) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(p))
}

// allocClient allocates a client with the handle h from p on the file fd.
func allocClient(t *testing.T, p *testProc, fd *frontendFD, h nvgpu.Handle) uint32 {
	t.Helper()
	params := nvgpu.NVOS64_PARAMETERS{HObjectNew: h, HClass: nvgpu.NV01_ROOT_CLIENT}
	if _, err := params.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := rmAllocRootClient(p.request(fd, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &params, true /* isNVOS64 */); err != nil {
		t.Fatalf("rmAllocRootClient(): %v", err)
	}
	return params.Status
}

func newTestFile(nvp *nvproxy) *frontendFD {
	fd := &frontendFD{dev: &frontendDevice{nvp: nvp}, hostFD: -1}
	// A close of the file must not close the FD 0 of the test.
	fd.memmapFile.hostFD = -1
	return fd
}

// TestAllocRootClient checks that a new client records the process that
// allocated it and the file that the host driver gives it to.
func TestAllocRootClient(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	nvp := newTestClients().nvp
	newTestHost(t, nil)
	var (
		h1 = nvgpu.Handle{Val: 0xc1d00001}
		h2 = nvgpu.Handle{Val: 0xc1d00002}
		h3 = nvgpu.Handle{Val: 0xc1d00003}
	)
	ctl := newTestFile(nvp)
	if status := allocClient(t, p, ctl, h1); status != nvgpu.NV_OK {
		t.Fatalf("allocation of a client: got the status %#x, want NV_OK", status)
	}
	// The host driver gives a client that is allocated on a registered
	// file to the file that it is registered to.
	registered := newTestFile(nvp)
	registered.memmapFile.ctlFD = ctl
	if status := allocClient(t, p, registered, h2); status != nvgpu.NV_OK {
		t.Fatalf("allocation of a client on a registered file: got the status %#x, want NV_OK", status)
	}
	for _, h := range []nvgpu.Handle{h1, h2} {
		client := nvp.knownClient(h)
		if client == nil {
			t.Fatalf("the client %v is not recorded", h)
		}
		if client.owner != p.identity() {
			t.Errorf("the client %v has the owner %+v, want %+v", h, client.owner, p.identity())
		}
		if client.params.fd != ctl {
			t.Errorf("the client %v is not of the control file", h)
		}
		if _, ok := ctl.clients[client]; !ok {
			t.Errorf("the control file does not have the client %v", h)
		}
	}
	if len(registered.clients) != 0 {
		t.Errorf("the registered file has %d clients, want 0", len(registered.clients))
	}
	third := newTestFile(nvp)
	third.memmapFile.ctlFD = registered
	if status := allocClient(t, p, third, h3); status != nvgpu.NV_ERR_NOT_SUPPORTED {
		t.Errorf("allocation of a client on a file that is registered to a registered file: got the status %#x, want NV_ERR_NOT_SUPPORTED", status)
	}
	if nvp.knownClient(h3) != nil {
		t.Errorf("the client %v is recorded", h3)
	}
}

// TestShareAndDupWithHost checks that a client can duplicate an object of
// another process only after the owner of the object shared it, and that a
// process cannot share an object of another process.
func TestShareAndDupWithHost(t *testing.T) {
	procs := newTestSiteProcs(t)
	clients := newTestClients()
	nvp := clients.nvp
	host := newTestHost(t, nil)
	var (
		hA      = nvgpu.Handle{Val: 0xc1d00001}
		hB      = nvgpu.Handle{Val: 0xc1d00002}
		hObject = nvgpu.Handle{Val: 0x5c000001}
		hDup    = nvgpu.Handle{Val: 0x5c000002}
	)
	a, b := procs.owner, procs.otherContainer
	fileA, fileB := newTestFile(nvp), newTestFile(nvp)
	allocClient(t, a, fileA, hA)
	allocClient(t, b, fileB, hB)
	clientA, clientB := nvp.knownClient(hA), nvp.knownClient(hB)
	if clientA == nil || clientB == nil {
		t.Fatalf("the clients are not recorded")
	}
	clients.addObject(clientA, hObject, hA)

	dup := func() uint32 {
		t.Helper()
		params := nvgpu.NVOS55_PARAMETERS{HClient: hB, HParent: hB, HObject: hDup, HClientSrc: hA, HObjectSrc: hObject}
		if _, err := params.CopyOut(b.task, b.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := rmDupObject(b.request(fileB, nvgpu.NV_ESC_RM_DUP_OBJECT, nvgpu.SizeofNVOS55Parameters)); err != nil {
			t.Fatalf("rmDupObject(): %v", err)
		}
		if _, err := params.CopyIn(b.task, b.addr); err != nil {
			t.Fatalf("copying in the ioctl parameters: %v", err)
		}
		return params.Status
	}
	share := func(p *testProc, fd *frontendFD, policy *nvgpu.RS_SHARE_POLICY) uint32 {
		t.Helper()
		params := nvgpu.NVOS57_PARAMETERS{HClient: hA, HObject: hObject, SharePolicy: *policy}
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := rmShare(p.request(fd, nvgpu.NV_ESC_RM_SHARE, nvgpu.SizeofNVOS57Parameters)); err != nil {
			t.Fatalf("rmShare(): %v", err)
		}
		if _, err := params.CopyIn(p.task, p.addr); err != nil {
			t.Fatalf("copying in the ioctl parameters: %v", err)
		}
		return params.Status
	}
	toB := testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, nvgpu.RS_SHARE_ACTION_FLAG_COMPOSE, testRightDup, hB)
	toAll := testPolicy(nvgpu.RS_SHARE_TYPE_ALL, nvgpu.RS_SHARE_ACTION_FLAG_COMPOSE, testRightDup, nvgpu.Handle{})

	if status := dup(); status != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
		t.Errorf("duplicate before the share: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", status)
	}
	// The other process cannot give itself the right.
	for _, policy := range []*nvgpu.RS_SHARE_POLICY{toB, toAll} {
		if status := share(b, fileB, policy); status != nvgpu.NV_ERR_INVALID_CLIENT {
			t.Errorf("share by another process, type %d: got the status %#x, want NV_ERR_INVALID_CLIENT", policy.Type, status)
		}
	}
	if status := dup(); status != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
		t.Errorf("duplicate after the share by another process: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", status)
	}
	if n := host.count(nvgpu.NV_ESC_RM_SHARE) + host.count(nvgpu.NV_ESC_RM_DUP_OBJECT); n != 0 {
		t.Errorf("the host driver got %d requests that nvproxy must refuse", n)
	}
	// The owner shares the object with the client of the other process.
	if status := share(a, fileA, toB); status != nvgpu.NV_OK {
		t.Fatalf("share by the owner: got the status %#x, want NV_OK", status)
	}
	if status := dup(); status != nvgpu.NV_OK {
		t.Errorf("duplicate after the share by the owner: got the status %#x, want NV_OK", status)
	}
	if got := host.count(nvgpu.NV_ESC_RM_DUP_OBJECT); got != 1 {
		t.Errorf("the host driver got %d requests to duplicate, want 1", got)
	}
	clientB.objsMu.Lock()
	_, ok := clientB.resources[hDup]
	clientB.objsMu.Unlock()
	if !ok {
		t.Errorf("the duplicate is not recorded")
	}
}

// TestShareWithOwnClientWithHost checks NV_ESC_RM_SHARE with a policy that
// shares an object with its own client. The host driver changes the share
// policy list of the object as for each other client. See
// _serverShareResourceAccessClient() in
// src/nvidia/src/libraries/resserv/src/rs_server.c, which calls
// clientShareResource() after clientShareResourceTargetClient().
func TestShareWithOwnClientWithHost(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	clients := newTestClients()
	nvp := clients.nvp
	newTestHost(t, nil)
	var (
		hClient = nvgpu.Handle{Val: 0xc1d00001}
		hObject = nvgpu.Handle{Val: 0x5c000001}
	)
	file := newTestFile(nvp)
	allocClient(t, p, file, hClient)
	client := nvp.knownClient(hClient)
	if client == nil {
		t.Fatalf("the client is not recorded")
	}
	clients.addObject(client, hObject, hClient)
	self := sharePolicy{typ: nvgpu.RS_SHARE_TYPE_CLIENT, rights: testRightDup, target: hClient, targetID: client.id}
	for _, tc := range []struct {
		name   string
		action uint8
		want   []sharePolicy
	}{
		{"with compose", nvgpu.RS_SHARE_ACTION_FLAG_COMPOSE, append(slices.Clone(defaultSharePolicies), self)},
		{"without compose", 0, []sharePolicy{self}},
	} {
		params := nvgpu.NVOS57_PARAMETERS{HClient: hClient, HObject: hObject, SharePolicy: *testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, tc.action, testRightDup, hClient)}
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := rmShare(p.request(file, nvgpu.NV_ESC_RM_SHARE, nvgpu.SizeofNVOS57Parameters)); err != nil {
			t.Fatalf("rmShare(): %v", err)
		}
		if _, err := params.CopyIn(p.task, p.addr); err != nil {
			t.Fatalf("copying in the ioctl parameters: %v", err)
		}
		if params.Status != nvgpu.NV_OK {
			t.Fatalf("%s: got the status %#x, want NV_OK", tc.name, params.Status)
		}
		client.objsMu.Lock()
		share := client.resources[hObject].share
		client.objsMu.Unlock()
		if !share.modified || !slices.Equal(share.policies, tc.want) {
			t.Errorf("%s: got the list %+v, modified: %t; want %+v, modified", tc.name, share.policies, share.modified, tc.want)
		}
	}
}

// TestFreeClientWithHost checks that a client that the host driver freed
// cannot be named again, and that the close of a file frees its clients.
func TestFreeClientWithHost(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	nvp := newTestClients().nvp
	var freed []nvgpu.Handle
	host := newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		if nr == nvgpu.NV_ESC_RM_FREE {
			params := (*nvgpu.NVOS00_PARAMETERS)(arg)
			if params.HRoot == params.HObjectOld {
				freed = append(freed, params.HRoot)
			}
		}
		return 0
	})
	var (
		h1 = nvgpu.Handle{Val: 0xc1d00001}
		h2 = nvgpu.Handle{Val: 0xc1d00002}
	)
	// Close closes the host file.
	hostFD, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("open(/dev/null): %v", err)
	}
	fd := newTestFile(nvp)
	fd.hostFD = int32(hostFD)
	fd.memmapFile.SetFD(hostFD)
	t.Cleanup(func() {
		if fd.memmapFile.hostFD >= 0 {
			unix.Close(hostFD)
		}
	})
	allocClient(t, p, fd, h1)
	allocClient(t, p, fd, h2)
	client1, client2 := nvp.knownClient(h1), nvp.knownClient(h2)

	// A request passes its check before the free of the client.
	racing := p.request(fd, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters)
	if !racing.checkClients(clientKnown, h1) {
		t.Fatalf("the client %v is refused before it is freed", h1)
	}

	freeParams := nvgpu.NVOS00_PARAMETERS{HRoot: h1, HObjectOld: h1}
	if _, err := freeParams.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := rmFree(p.request(fd, nvgpu.NV_ESC_RM_FREE, nvgpu.SizeofNVOS00Parameters)); err != nil {
		t.Fatalf("rmFree(): %v", err)
	}
	client1.freeMu.RLock()
	wasFreed := client1.freed
	client1.freeMu.RUnlock()
	if !wasFreed {
		t.Errorf("the client %v is not marked as freed", h1)
	}
	if nvp.knownClient(h1) != nil {
		t.Errorf("the client %v is known after it is freed", h1)
	}
	if !slices.Equal(freed, []nvgpu.Handle{h1}) {
		t.Errorf("the host driver freed the clients %v, want %v", freed, []nvgpu.Handle{h1})
	}

	// The request fails with the status for a client that does not
	// exist, and the host driver does not get it.
	ctrlParams := nvgpu.NVOS54_PARAMETERS{HClient: h1, HObject: h1}
	if _, err := frontendIoctlInvoke(racing, &ctrlParams); err != nil || ctrlParams.Status != nvgpu.NV_ERR_INVALID_CLIENT {
		t.Errorf("request for a client that was freed after the check: got the error %v and the status %#x, want nil and NV_ERR_INVALID_CLIENT", err, ctrlParams.Status)
	}
	if got := host.count(nvgpu.NV_ESC_RM_CONTROL); got != 0 {
		t.Errorf("the host driver got %d control requests, want 0", got)
	}

	// The host driver freed a third client without a request, and gave its
	// handle to a client of another file.
	h3 := nvgpu.Handle{Val: 0xc1d00003}
	allocClient(t, p, fd, h3)
	newer := &rootClient{nvp: nvp, handle: h3}
	nvp.clientsMu.Lock()
	nvp.clients[h3] = newer
	nvp.clientsMu.Unlock()

	// The close of the file frees the client that is left, and not the
	// client of the other file.
	nvp.clientsMu.Lock()
	fd.memmapFile.clients = fd.clients
	fd.clients = nil
	nvp.clientsMu.Unlock()
	fd.memmapFile.nvp = nvp
	if err := fd.memmapFile.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	if !slices.Equal(freed, []nvgpu.Handle{h1, h2}) {
		t.Errorf("the host driver freed the clients %v, want %v", freed, []nvgpu.Handle{h1, h2})
	}
	if nvp.knownClient(h2) != nil {
		t.Errorf("the client %v is known after the close of its file", h2)
	}
	if nvp.knownClient(h3) != newer {
		t.Errorf("the client %v of another file is gone after the close", h3)
	}
	client2.freeMu.RLock()
	wasFreed = client2.freed
	client2.freeMu.RUnlock()
	if !wasFreed {
		t.Errorf("the client %v is not marked as freed", h2)
	}
}

// TestFreeClientOfReleasedFile checks that a client that is freed after
// the release of its file leaves the clients of the file, so that the
// close of the file does not keep it.
func TestFreeClientOfReleasedFile(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	nvp := newTestClients().nvp
	newTestHost(t, nil)
	var (
		h1 = nvgpu.Handle{Val: 0xc1d00001}
		h2 = nvgpu.Handle{Val: 0xc1d00002}
	)
	fd, other := newTestFile(nvp), newTestFile(nvp)
	allocClient(t, p, fd, h1)
	allocClient(t, p, fd, h2)
	client1, client2 := nvp.knownClient(h1), nvp.knownClient(h2)
	// These are the steps of frontendFD.Release for the clients.
	fd.memmapFile.nvp = nvp
	nvp.clientsMu.Lock()
	fd.memmapFile.clients = fd.clients
	fd.clients = nil
	nvp.clientsMu.Unlock()

	// The process frees the first client with a request on another file.
	freeParams := nvgpu.NVOS00_PARAMETERS{HRoot: h1, HObjectOld: h1}
	if _, err := freeParams.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := rmFree(p.request(other, nvgpu.NV_ESC_RM_FREE, nvgpu.SizeofNVOS00Parameters)); err != nil {
		t.Fatalf("rmFree(): %v", err)
	}
	if nvp.knownClient(h1) != nil {
		t.Fatalf("the client %v is known after it is freed", h1)
	}
	nvp.clientsMu.Lock()
	_, has1 := fd.memmapFile.clients[client1]
	_, has2 := fd.memmapFile.clients[client2]
	n := len(fd.memmapFile.clients)
	nvp.clientsMu.Unlock()
	if has1 || !has2 || n != 1 {
		t.Errorf("the released file has %d clients, the freed one: %t, the other one: %t; want only the other one", n, has1, has2)
	}
	if err := fd.memmapFile.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	if nvp.knownClient(h2) != nil {
		t.Errorf("the client %v is known after the close of its file", h2)
	}
	if fd.memmapFile.clients != nil {
		t.Errorf("the closed file has clients")
	}
}

// TestFrontendFDRelease checks frontendFD.Release: the file leaves the
// files of nvproxy, its clients are freed and its host file is closed. A
// registered file gives up its reference to the control file.
func TestFrontendFDRelease(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	nvp := newTestClients().nvp
	var freed []nvgpu.Handle
	newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		if nr == nvgpu.NV_ESC_RM_FREE {
			freed = append(freed, (*nvgpu.NVOS00_PARAMETERS)(arg).HObjectOld)
		}
		return 0
	})
	// newFile returns a file with a host file that Release can close.
	newFile := func(minor uint32) *frontendFD {
		fd := tk.newFrontendFile(nvp, minor, nil)
		hostFD, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
		if err != nil {
			t.Fatalf("eventfd(): %v", err)
		}
		fd.hostFD = int32(hostFD)
		fd.memmapFile.SetFD(hostFD)
		if err := fdnotifier.AddFD(fd.hostFD, &fd.internalQueue); err != nil {
			t.Fatalf("fdnotifier.AddFD(): %v", err)
		}
		t.Cleanup(func() {
			if fd.memmapFile.hostFD >= 0 {
				fdnotifier.RemoveFD(fd.hostFD)
				unix.Close(hostFD)
			}
		})
		nvp.fdsMu.Lock()
		if nvp.frontendFDs == nil {
			nvp.frontendFDs = make(map[*frontendFD]struct{})
		}
		nvp.frontendFDs[fd] = struct{}{}
		nvp.fdsMu.Unlock()
		return fd
	}
	const ctlMinor = nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE
	ctl, registered, plain := newFile(ctlMinor), newFile(0), newFile(ctlMinor)
	h := nvgpu.Handle{Val: 0xc1d00001}
	allocClient(t, p, plain, h)
	ctlNum, err := p.task.FDTable().NewFD(p.task, 0, &ctl.vfsfd, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(): %v", err)
	}
	refs := ctl.vfsfd.ReadRefs()
	params := nvgpu.IoctlRegisterFD{CtlFD: ctlNum}
	if _, err := params.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := frontendRegisterFD(p.request(registered, nvgpu.NV_ESC_REGISTER_FD, nvgpu.SizeofIoctlRegisterFD)); err != nil {
		t.Fatalf("frontendRegisterFD(): %v", err)
	}
	if got := ctl.vfsfd.ReadRefs(); got != refs+1 {
		t.Fatalf("the control file has %d references after the registration, want %d", got, refs+1)
	}

	registered.Release(p.task)
	if got := ctl.vfsfd.ReadRefs(); got != refs {
		t.Errorf("the control file has %d references after the release of the registered file, want %d", got, refs)
	}
	plain.Release(p.task)
	if nvp.knownClient(h) != nil {
		t.Errorf("the client %v is known after the release of its file", h)
	}
	if !slices.Equal(freed, []nvgpu.Handle{h}) {
		t.Errorf("the host driver was asked to free %v, want %v", freed, []nvgpu.Handle{h})
	}
	nvp.clientsMu.Lock()
	if plain.clients != nil || plain.memmapFile.clients != nil {
		t.Errorf("the released file has clients")
	}
	nvp.clientsMu.Unlock()
	nvp.fdsMu.Lock()
	_, hasCtl := nvp.frontendFDs[ctl]
	n := len(nvp.frontendFDs)
	nvp.fdsMu.Unlock()
	if !hasCtl || n != 1 {
		t.Errorf("nvproxy has %d files, the control file: %t; want only the control file", n, hasCtl)
	}
	for _, fd := range []*frontendFD{registered, plain} {
		if fd.memmapFile.hostFD >= 0 {
			t.Errorf("a released file has the open host file %d", fd.memmapFile.hostFD)
		}
	}
}

// TestRegisterFDWithHost checks NV_ESC_REGISTER_FD: the host driver gets
// the host file of the control file, the registration is recorded, and the
// requests that the host driver or nvproxy cannot undo are refused.
func TestRegisterFDWithHost(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	q := tk.newProc("b", 1000)
	nvp := newTestClients().nvp
	var gotCtlFDs []int32
	host := newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		if nr == nvgpu.NV_ESC_REGISTER_FD {
			gotCtlFDs = append(gotCtlFDs, fd, (*nvgpu.IoctlRegisterFD)(arg).CtlFD)
		}
		return 0
	})
	const ctlMinor = nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE
	ctl := tk.newFrontendFile(nvp, ctlMinor, nil)
	ctl.hostFD = 100
	dev := tk.newFrontendFile(nvp, 0, nil)
	dev.hostFD = 101
	withClient := tk.newFrontendFile(nvp, 0, nil)
	ctlNum, err := p.task.FDTable().NewFD(p.task, 0, &ctl.vfsfd, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(): %v", err)
	}
	register := func(fd *frontendFD) error {
		params := nvgpu.IoctlRegisterFD{CtlFD: ctlNum}
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		_, err := frontendRegisterFD(p.request(fd, nvgpu.NV_ESC_REGISTER_FD, nvgpu.SizeofIoctlRegisterFD))
		return err
	}
	if err := register(dev); err != nil {
		t.Fatalf("registration: %v", err)
	}
	if want := []int32{101, 100}; !slices.Equal(gotCtlFDs, want) {
		t.Errorf("the host driver got the files %v, want %v", gotCtlFDs, want)
	}
	if dev.memmapFile.ctlFD != ctl {
		t.Errorf("the registration is not recorded")
	}
	if err := register(dev); !errors.Is(err, linuxerr.EINVAL) {
		t.Errorf("second registration: got the error %v, want EINVAL", err)
	}
	hClient := nvgpu.Handle{Val: 0xc1d00001}
	allocClient(t, p, withClient, hClient)
	if err := register(withClient); !errors.Is(err, linuxerr.EINVAL) {
		t.Errorf("registration of a file that has clients: got the error %v, want EINVAL", err)
	}
	// nvproxy has a client for a reserved handle on the host file of
	// this file.
	holder := tk.newFrontendFile(nvp, 0, nil)
	nvp.clientsMu.Lock()
	nvp.reservedClients = map[nvgpu.Handle]*clientReservation{{Val: 0xc1d000aa}: {holder: holder}}
	nvp.clientsMu.Unlock()
	if err := register(holder); !errors.Is(err, linuxerr.EINVAL) {
		t.Errorf("registration of a file that holds a reserved handle: got the error %v, want EINVAL", err)
	}
	nvp.clientsMu.Lock()
	nvp.reservedClients = nil
	nvp.clientsMu.Unlock()
	if got := host.count(nvgpu.NV_ESC_REGISTER_FD); got != 1 {
		t.Errorf("the host driver got %d registrations, want 1", got)
	}

	// A request on the registered file can name a client of the control
	// file, also from another process.
	hCtlClient := nvgpu.Handle{Val: 0xc1d00002}
	allocClient(t, p, ctl, hCtlClient)
	if fi := q.request(dev, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters); !fi.checkClients(clientOwned, hCtlClient) {
		t.Errorf("a request on the registered file cannot name a client of the control file")
	}
	if fi := q.request(dev, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters); fi.checkClients(clientOwned, hClient) {
		t.Errorf("a request on the registered file can name a client of another file and process")
	}
}

// testGPUUser is a process with a client that has a subdevice on the GPU
// with the device instance 1.
type testGPUUser struct {
	proc    *testProc
	hClient nvgpu.Handle
	client  *rootClient
}

const (
	testHDevice    = 0x5c000001
	testHSubdevice = 0x5c000002
)

func newTestGPUUser(tk *testKernel, tc *testClients, hClient uint32) *testGPUUser {
	u := &testGPUUser{proc: tk.newProc("a", 0), hClient: nvgpu.Handle{Val: hClient}}
	u.client = tc.add(u.hClient, u.proc.identity())
	tc.addDevice(u.client, nvgpu.Handle{Val: testHDevice}, 1, false)
	tc.addClass(u.client, nvgpu.Handle{Val: testHSubdevice}, nvgpu.NV20_SUBDEVICE_0, nvgpu.Handle{Val: testHDevice})
	return u
}

// TestGPUGetPIDsWithHost checks that NV2080_CTRL_CMD_GPU_GET_PIDS replaces
// the list of the host driver with the processes of the sandbox.
func TestGPUGetPIDsWithHost(t *testing.T) {
	tk := newTestKernel(t)
	tc := newTestClients()
	a := newTestGPUUser(tk, tc, 0xc1d00001)
	b := newTestGPUUser(tk, tc, 0xc1d00002)
	newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
		ctrlParams := (*nvgpu.NV2080_CTRL_GPU_GET_PIDS_PARAMS)(hostPtr(&ioctlParams.Params))
		// The host driver has the sentry for each client, and for a
		// client outside the sandbox.
		ctrlParams.PIDTblCount = 3
		for i := range 3 {
			ctrlParams.PIDTbl[i] = uint32(unix.Getpid())
		}
		return 0
	})
	p := a.proc
	ctrlParams := nvgpu.NV2080_CTRL_GPU_GET_PIDS_PARAMS{IDType: nvgpu.NV2080_CTRL_GPU_GET_PIDS_ID_TYPE_CLASS, ID: nvgpu.NV20_SUBDEVICE_0}
	ctrlAddr := p.mmap(t, uint64(hostarch.Addr(ctrlParams.SizeBytes()).MustRoundUp()))
	if _, err := ctrlParams.CopyOut(p.task, ctrlAddr); err != nil {
		t.Fatalf("copying out the control parameters: %v", err)
	}
	ioctlParams := nvgpu.NVOS54_PARAMETERS{HClient: a.hClient, HObject: nvgpu.Handle{Val: testHSubdevice}, Cmd: nvgpu.NV2080_CTRL_CMD_GPU_GET_PIDS, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(ctrlParams.SizeBytes())}
	if _, err := ioctlParams.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := ctrlSubdevGPUGetPIDs(p.frontendState(tc.nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &ioctlParams); err != nil {
		t.Fatalf("ctrlSubdevGPUGetPIDs(): %v", err)
	}
	var out nvgpu.NV2080_CTRL_GPU_GET_PIDS_PARAMS
	if _, err := out.CopyIn(p.task, ctrlAddr); err != nil {
		t.Fatalf("copying in the control parameters: %v", err)
	}
	ns := p.task.PIDNamespace()
	want := []uint32{a.proc.pidIn(ns), b.proc.pidIn(ns)}
	if got := out.PIDTbl[:min(out.PIDTblCount, 8)]; !slices.Equal(got, want) {
		t.Errorf("got the processes %v, want %v", got, want)
	}
	if out.PIDTbl[2] != 0 {
		t.Errorf("the list keeps the entry %d of the host driver after its end", out.PIDTbl[2])
	}
}

// TestGPUGetPIDInfoWithHost checks that NV2080_CTRL_CMD_GPU_GET_PID_INFO
// asks the host driver only for the sentry, and takes the answer of the
// host driver only if no other process has a device on the GPU.
func TestGPUGetPIDInfoWithHost(t *testing.T) {
	hostData := [6]uint64{500, 0, 0, 7, 8, 9}
	const hMemory = 0x5c000010
	const (
		bNoDevice = iota
		bDevice
		bMemory
	)
	for _, test := range []struct {
		name    string
		version nvconf.DriverVersion
		// b is what a second process has on the GPU.
		b     int
		wantA [6]uint64
	}{
		{"one process, host driver records processes", nvconf.NewDriverVersion(590, 48, 1), bNoDevice, hostData},
		// The host driver compared the process ID of the sentry with the
		// IDs of threads, so its sizes of protected memory are not used.
		{"one process, host driver records threads", nvconf.NewDriverVersion(570, 133, 20), bNoDevice, [6]uint64{100, 0, 0, 0, 0, 0}},
		{"a second process with a device", nvconf.NewDriverVersion(590, 48, 1), bDevice, [6]uint64{100, 0, 0, 7, 8, 9}},
		{"a second process with memory", nvconf.NewDriverVersion(590, 48, 1), bMemory, [6]uint64{100, 0, 0, 7, 8, 9}},
	} {
		t.Run(test.name, func(t *testing.T) {
			tk := newTestKernel(t)
			tc := newTestClients()
			tc.nvp.version = test.version
			a := newTestGPUUser(tk, tc, 0xc1d00001)
			b := newTestGPUUser(tk, tc, 0xc1d00002)
			tc.addVideoMemory(a.client, nvgpu.Handle{Val: hMemory}, nvgpu.Handle{Val: testHDevice}, 100)
			switch test.b {
			case bNoDevice:
				b.client.objsMu.Lock()
				tc.nvp.objFree(context.Background(), b.client, nvgpu.Handle{Val: testHDevice})
				b.client.objsMu.Unlock()
			case bMemory:
				tc.addVideoMemory(b.client, nvgpu.Handle{Val: hMemory}, nvgpu.Handle{Val: testHDevice}, 200)
			}
			var hostPIDs []uint32
			newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
				ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
				ctrlParams := (*nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_PARAMS)(hostPtr(&ioctlParams.Params))
				for i := range ctrlParams.PIDInfoList[:ctrlParams.PIDInfoListCount] {
					info := &ctrlParams.PIDInfoList[i]
					hostPIDs = append(hostPIDs, info.PID)
					info.Data = hostData
				}
				ctrlParams.PIDInfoList[3].Result = nvgpu.NV_ERR_INVALID_ARGUMENT
				return 0
			})
			p := a.proc
			ns := p.task.PIDNamespace()
			const noProcess = 9999
			var ctrlParams nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_PARAMS
			ctrlParams.PIDInfoListCount = 4
			ctrlParams.PIDInfoList[0].PID = a.proc.pidIn(ns)
			ctrlParams.PIDInfoList[1].PID = b.proc.pidIn(ns)
			ctrlParams.PIDInfoList[2].PID = noProcess
			// The host driver fails this entry.
			ctrlParams.PIDInfoList[3].PID = noProcess
			ctrlAddr := p.mmap(t, uint64(hostarch.Addr(ctrlParams.SizeBytes()).MustRoundUp()))
			if _, err := ctrlParams.CopyOut(p.task, ctrlAddr); err != nil {
				t.Fatalf("copying out the control parameters: %v", err)
			}
			ioctlParams := nvgpu.NVOS54_PARAMETERS{HClient: a.hClient, HObject: nvgpu.Handle{Val: testHSubdevice}, Cmd: nvgpu.NV2080_CTRL_CMD_GPU_GET_PID_INFO, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(ctrlParams.SizeBytes())}
			if _, err := ioctlParams.CopyOut(p.task, p.addr); err != nil {
				t.Fatalf("copying out the ioctl parameters: %v", err)
			}
			if _, err := ctrlSubdevGPUGetPIDInfo(p.frontendState(tc.nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &ioctlParams); err != nil {
				t.Fatalf("ctrlSubdevGPUGetPIDInfo(): %v", err)
			}
			if want := []uint32{uint32(unix.Getpid()), uint32(unix.Getpid()), uint32(unix.Getpid()), uint32(unix.Getpid())}; !slices.Equal(hostPIDs, want) {
				t.Errorf("the host driver got the process IDs %v, want %v", hostPIDs, want)
			}
			var out nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_PARAMS
			if _, err := out.CopyIn(p.task, ctrlAddr); err != nil {
				t.Fatalf("copying in the control parameters: %v", err)
			}
			list := out.PIDInfoList[:3]
			if got, want := []uint32{list[0].PID, list[1].PID, list[2].PID}, []uint32{a.proc.pidIn(ns), b.proc.pidIn(ns), noProcess}; !slices.Equal(got, want) {
				t.Errorf("the answer has the process IDs %v, want %v", got, want)
			}
			if list[0].Data != test.wantA {
				t.Errorf("first process: got the data %v, want %v", list[0].Data, test.wantA)
			}
			wantB := map[int][6]uint64{bDevice: {0, 0, 0, 7, 8, 9}, bMemory: {200, 0, 0, 7, 8, 9}}[test.b]
			if list[1].Data != wantB {
				t.Errorf("second process: got the data %v, want %v", list[1].Data, wantB)
			}
			// nvproxy does not change an entry that the host driver failed.
			if failed := out.PIDInfoList[3]; failed.Data != hostData {
				t.Errorf("an entry that the host driver failed: got the data %v, want %v", failed.Data, hostData)
			}
			// A process without a client on the GPU holds nothing.
			wantNone := nvgpu.NV2080_CTRL_SMC_SUBSCRIPTION_INFO{ComputeInstanceID: partitionIDInvalid, GPUInstanceID: partitionIDInvalid}
			if list[2].Data != ([6]uint64{}) || list[2].SMCSubscription != wantNone {
				t.Errorf("a process that does not exist: got the data %v and the subscription %+v, want zeros and %+v", list[2].Data, list[2].SMCSubscription, wantNone)
			}
		})
	}
}

// TestVideoMemoryWithHost checks that the allocations of video memory
// record the size that the host driver allocated.
func TestVideoMemoryWithHost(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	tc := newTestClients()
	nvp := tc.nvp
	hClient := nvgpu.Handle{Val: 0xc1d00001}
	hDevice := nvgpu.Handle{Val: testHDevice}
	client := tc.add(hClient, p.identity())
	tc.addDevice(client, hDevice, 1, false)
	const (
		rounded = 1 << 20
		limit   = 2<<20 - 1
	)
	newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		switch nr {
		case nvgpu.NV_ESC_RM_ALLOC:
			// The host driver rounds the size up.
			ioctlParams := (*nvgpu.NVOS64_PARAMETERS)(arg)
			(*nvgpu.NV_MEMORY_ALLOCATION_PARAMS)(hostPtr(&ioctlParams.PAllocParms)).Size = rounded
		case nvgpu.NV_ESC_RM_VID_HEAP_CONTROL:
			ioctlParams := (*nvgpu.NVOS32_PARAMETERS)(arg)
			(*nvgpu.NVOS32AllocSize)(unsafe.Pointer(&ioctlParams.Data)).Size = rounded
		}
		return 0
	})
	size := func(h nvgpu.Handle) uint64 {
		client.objsMu.Lock()
		defer client.objsMu.Unlock()
		o := client.resources[h]
		if o == nil || o.vidmem == nil {
			return 0
		}
		return o.vidmem.size
	}

	// NV_ESC_RM_ALLOC.
	hAlloc := nvgpu.Handle{Val: 0x5c000010}
	allocParams := nvgpu.NV_MEMORY_ALLOCATION_PARAMS{Size: 1}
	allocAddr := p.addr + 0x100
	if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
		t.Fatalf("copying out the allocation parameters: %v", err)
	}
	allocIoctl := nvgpu.NVOS64_PARAMETERS{HRoot: hClient, HObjectParent: hDevice, HObjectNew: hAlloc, HClass: nvgpu.NV01_MEMORY_LOCAL_USER, PAllocParms: nvgpu.P64(allocAddr)}
	if _, err := rmAllocSimple[nvgpu.NV_MEMORY_ALLOCATION_PARAMS](p.frontendState(nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &allocIoctl, true /* isNVOS64 */); err != nil {
		t.Fatalf("rmAllocSimple(): %v", err)
	}
	if got := size(hAlloc); got != rounded {
		t.Errorf("NV_ESC_RM_ALLOC: got %d bytes of video memory, want %d", got, rounded)
	}

	// NV_ESC_RM_ALLOC with the parameters of later driver versions.
	hAlloc545 := nvgpu.Handle{Val: 0x5c000013}
	allocParams545 := nvgpu.NV_MEMORY_ALLOCATION_PARAMS_V545{NV_MEMORY_ALLOCATION_PARAMS: nvgpu.NV_MEMORY_ALLOCATION_PARAMS{Size: 1}}
	if _, err := allocParams545.CopyOut(p.task, allocAddr); err != nil {
		t.Fatalf("copying out the allocation parameters: %v", err)
	}
	allocIoctl.HObjectNew = hAlloc545
	if _, err := rmAllocSimple[nvgpu.NV_MEMORY_ALLOCATION_PARAMS_V545](p.frontendState(nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &allocIoctl, true /* isNVOS64 */); err != nil {
		t.Fatalf("rmAllocSimple(): %v", err)
	}
	if got := size(hAlloc545); got != rounded {
		t.Errorf("NV_ESC_RM_ALLOC, later parameters: got %d bytes of video memory, want %d", got, rounded)
	}

	// NV_ESC_RM_VID_HEAP_CONTROL.
	hHeap := nvgpu.Handle{Val: 0x5c000011}
	heapIoctl := nvgpu.NVOS32_PARAMETERS{HRoot: hClient, HObjectParent: hDevice, Function: nvgpu.NVOS32_FUNCTION_ALLOC_SIZE}
	*(*nvgpu.NVOS32AllocSize)(unsafe.Pointer(&heapIoctl.Data)) = nvgpu.NVOS32AllocSize{
		HMemory: hHeap,
		Size:    1,
		Attr:    nvgpu.NVOS32_ATTR_LOCATION_VIDMEM << nvgpu.NVOS32_ATTR_LOCATION_SHIFT,
	}
	if _, err := rmVidHeapControlAllocSize(p.frontendState(nvp, nvgpu.NV_ESC_RM_VID_HEAP_CONTROL, nvgpu.SizeofNVOS32Parameters), &heapIoctl); err != nil {
		t.Fatalf("rmVidHeapControlAllocSize(): %v", err)
	}
	if got := size(hHeap); got != rounded {
		t.Errorf("NV_ESC_RM_VID_HEAP_CONTROL: got %d bytes of video memory, want %d", got, rounded)
	}

	// NV_ESC_RM_ALLOC_MEMORY.
	hLegacy := nvgpu.Handle{Val: 0x5c000012}
	var legacyIoctl nvgpu.IoctlNVOS02ParametersWithFD
	legacyIoctl.Params = nvgpu.NVOS02_PARAMETERS{HRoot: hClient, HObjectParent: hDevice, HObjectNew: hLegacy, HClass: nvgpu.NV01_MEMORY_LOCAL_USER, Limit: limit}
	if _, err := rmAllocMemorySimple(p.frontendState(nvp, nvgpu.NV_ESC_RM_ALLOC_MEMORY, uint32(legacyIoctl.SizeBytes())), &legacyIoctl); err != nil {
		t.Fatalf("rmAllocMemorySimple(): %v", err)
	}
	if got := size(hLegacy); got != limit+1 {
		t.Errorf("NV_ESC_RM_ALLOC_MEMORY: got %d bytes of video memory, want %d", got, limit+1)
	}

	// Memory of another class is not video memory.
	hSystem := nvgpu.Handle{Val: 0x5c000014}
	if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
		t.Fatalf("copying out the allocation parameters: %v", err)
	}
	allocIoctl.HObjectNew, allocIoctl.HClass = hSystem, nvgpu.NV01_MEMORY_SYSTEM
	if _, err := rmAllocSimple[nvgpu.NV_MEMORY_ALLOCATION_PARAMS](p.frontendState(nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &allocIoctl, true /* isNVOS64 */); err != nil {
		t.Fatalf("rmAllocSimple(): %v", err)
	}
	hLegacySystem := nvgpu.Handle{Val: 0x5c000015}
	legacyIoctl.Params = nvgpu.NVOS02_PARAMETERS{HRoot: hClient, HObjectParent: hDevice, HObjectNew: hLegacySystem, HClass: nvgpu.NV01_MEMORY_SYSTEM, Limit: limit}
	if _, err := rmAllocMemorySimple(p.frontendState(nvp, nvgpu.NV_ESC_RM_ALLOC_MEMORY, uint32(legacyIoctl.SizeBytes())), &legacyIoctl); err != nil {
		t.Fatalf("rmAllocMemorySimple(): %v", err)
	}
	client.objsMu.Lock()
	for _, h := range []nvgpu.Handle{hSystem, hLegacySystem} {
		if o := client.resources[h]; o == nil {
			t.Errorf("the memory %v of the class NV01_MEMORY_SYSTEM is not recorded", h)
		} else if o.vidmem != nil {
			t.Errorf("the memory %v of the class NV01_MEMORY_SYSTEM has %d bytes of video memory, want none", h, o.vidmem.size)
		}
	}
	client.objsMu.Unlock()

	// The memory counts for the process.
	if got, want := nvp.gpuMemoryUsers(1)[p.task.ThreadGroup()], (videoMemoryUsage{private: 3*rounded + limit + 1}); got != want {
		t.Errorf("got the video memory %+v, want %+v", got, want)
	}
}

// TestAllocDeviceTargetWithHost checks that the host driver gets the target
// client of NV01_DEVICE_0 only if the process can use that client, and that
// the application keeps its handles.
func TestAllocDeviceTargetWithHost(t *testing.T) {
	procs := newTestGPUProcs(t)
	p := procs.holder
	var (
		hClient = nvgpu.Handle{Val: 0xc1d00001}
		hOwn    = nvgpu.Handle{Val: 0xc1d00002}
		hOther  = nvgpu.Handle{Val: 0xc1d000f0}
		hUser   = nvgpu.Handle{Val: 0xc1d000f1}
		hHeld   = nvgpu.Handle{Val: 0xc1d000f2}
		unknown = nvgpu.Handle{Val: 0xc1d000ff}
		hTarget = nvgpu.Handle{Val: 0x5c0000aa}
	)
	clients := &testClients{nvp: procs.nvp}
	clients.add(hClient, p.identity())
	own := clients.add(hOwn, p.identity())
	other := clients.add(hOther, procs.other.identity())
	tk := newTestKernel(t)
	otherUser := clients.add(hUser, tk.newProc("a", 2000).identity())
	// The process has the file of a client of another process.
	heldFile := tk.newFrontendFile(procs.nvp, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE, nil)
	p.install(t, heldFile)
	held := clients.add(hHeld, procs.other.identity())
	held.params.fd = heldFile
	var got []nvgpu.Handle
	// target is the client that the request names, if nvproxy knows it.
	// canFree is true if that client could be freed during the request to
	// the host driver.
	var (
		target  *rootClient
		canFree bool
	)
	newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		if nr != nvgpu.NV_ESC_RM_ALLOC {
			return 0
		}
		ioctlParams := (*nvgpu.NVOS64_PARAMETERS)(arg)
		if ioctlParams.HClass == nvgpu.NV01_DEVICE_0 && ioctlParams.HRoot == hClient {
			allocParams := (*nvgpu.NV0080_ALLOC_PARAMETERS)(hostPtr(&ioctlParams.PAllocParms))
			got = append(got, allocParams.HTargetClient, allocParams.HTargetDevice)
			// The request is of this goroutine, so another one tries
			// the lock.
			done := make(chan struct{})
			go func() {
				defer close(done)
				if canFree = target == nil || target.freeMu.TryLock(); canFree && target != nil {
					target.freeMu.Unlock()
				}
			}()
			<-done
		}
		return 0
	})
	for i, tc := range []struct {
		name   string
		target nvgpu.Handle
		client *rootClient
		want   []nvgpu.Handle
		// wantSaved are the target handles that a restore sends.
		wantSaved []nvgpu.Handle
		// wantLocked is true if the host driver must not free the target
		// client during the request.
		wantLocked bool
	}{
		{"a client of another process of the user", hOther, other, []nvgpu.Handle{{}, {}}, []nvgpu.Handle{{}, {}}, false},
		{"a client of another user", hUser, otherUser, []nvgpu.Handle{{}, {}}, []nvgpu.Handle{{}, {}}, false},
		{"a client that nvproxy does not know", unknown, nil, []nvgpu.Handle{{}, {}}, []nvgpu.Handle{{}, {}}, false},
		{"another client of the process", hOwn, own, []nvgpu.Handle{hOwn, hTarget}, []nvgpu.Handle{{}, {}}, true},
		{"a client whose file the process holds", hHeld, held, []nvgpu.Handle{hHeld, hTarget}, []nvgpu.Handle{{}, {}}, true},
		{"the client of the request", hClient, nil, []nvgpu.Handle{hClient, hTarget}, []nvgpu.Handle{hClient, hTarget}, false},
	} {
		got, target = nil, tc.client
		allocParams := nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: testGPUA.deviceInstance, HTargetClient: tc.target, HTargetDevice: hTarget}
		allocAddr := p.addr + 0x100
		if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
			t.Fatalf("copying out the allocation parameters: %v", err)
		}
		ioctlParams := nvgpu.NVOS64_PARAMETERS{HRoot: hClient, HObjectParent: hClient, HObjectNew: nvgpu.Handle{Val: 0x5c000001 + uint32(i)}, HClass: nvgpu.NV01_DEVICE_0, PAllocParms: nvgpu.P64(allocAddr)}
		if _, err := ioctlParams.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := rmAllocDevice(p.ctlState(procs.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &ioctlParams, true /* isNVOS64 */); err != nil {
			t.Fatalf("%s: rmAllocDevice(): %v", tc.name, err)
		}
		if ioctlParams.Status != nvgpu.NV_OK {
			t.Errorf("%s: got the status %#x, want NV_OK", tc.name, ioctlParams.Status)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: the host driver got the target handles %v, want %v", tc.name, got, tc.want)
		}
		// The host driver must not free a target client that it gets.
		if canFree == tc.wantLocked {
			t.Errorf("%s: the client %v can be freed during the request: %t, want %t", tc.name, tc.target, canFree, !tc.wantLocked)
		}
		var out nvgpu.NV0080_ALLOC_PARAMETERS
		if _, err := out.CopyIn(p.task, allocAddr); err != nil {
			t.Fatalf("copying in the allocation parameters: %v", err)
		}
		if out.HTargetClient != tc.target || out.HTargetDevice != hTarget {
			t.Errorf("%s: the application got the target handles %v and %v, want %v and %v", tc.name, out.HTargetClient, out.HTargetDevice, tc.target, hTarget)
		}
		// The target client can be gone at a restore.
		dev, ok := procs.nvp.knownClient(hClient).resources[ioctlParams.HObjectNew].impl.(*rmAllocObject)
		if !ok {
			t.Fatalf("%s: the device is not recorded", tc.name)
		}
		var saved nvgpu.NV0080_ALLOC_PARAMETERS
		saved.UnmarshalBytes(dev.params.allocParams)
		if got := []nvgpu.Handle{saved.HTargetClient, saved.HTargetDevice}; !slices.Equal(got, tc.wantSaved) {
			t.Errorf("%s: the record of the device has the target handles %v, want %v", tc.name, got, tc.wantSaved)
		}
		if saved.DeviceID != allocParams.DeviceID {
			t.Errorf("%s: the record of the device has the device instance %d, want %d", tc.name, saved.DeviceID, allocParams.DeviceID)
		}
	}
}

// TestDeviceShareClientWithHost checks NV01_DEVICE_0 with a share client:
// the client must be one that the process can use, and its handle is
// reserved while the device lives, so that no new client gets it.
func TestDeviceShareClientWithHost(t *testing.T) {
	procs := newTestGPUProcs(t)
	p, nvp := procs.holder, procs.nvp
	var (
		hClient = nvgpu.Handle{Val: 0xc1d00001}
		hShare  = nvgpu.Handle{Val: 0xc1d00002}
		hOther  = nvgpu.Handle{Val: 0xc1d000f0}
		hFree   = nvgpu.Handle{Val: 0xc1d00010}
		hDevice = nvgpu.Handle{Val: 0x5c000001}
		hFailed = nvgpu.Handle{Val: 0x5c000002}
	)
	// given are the handles that the host driver gives to new clients
	// that name no handle.
	var given []nvgpu.Handle
	var gotShare []nvgpu.Handle
	failDevice := false
	// failRoot makes the host driver refuse a new client when given is
	// empty.
	failRoot := false
	// freed are the clients that the host driver was asked to free.
	var freed []nvgpu.Handle
	// reserveNext is a handle that becomes reserved while the host driver
	// allocates the next client, or the null handle.
	var reserveNext nvgpu.Handle
	// lastRootAlloc is the handle of the last client that nvproxy
	// allocated for itself.
	var lastRootAlloc nvgpu.Handle
	host := newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		if nr == nvgpu.NV_ESC_RM_FREE {
			if freeParams := (*nvgpu.NVOS00_PARAMETERS)(arg); freeParams.HObjectOld == freeParams.HRoot {
				freed = append(freed, freeParams.HRoot)
			}
		}
		if nr != nvgpu.NV_ESC_RM_ALLOC {
			return 0
		}
		ioctlParams := (*nvgpu.NVOS64_PARAMETERS)(arg)
		switch ioctlParams.HClass {
		case nvgpu.NV01_ROOT:
			// A client of nvproxy with a chosen handle.
			ioctlParams.HObjectNew = ioctlParams.HRoot
			lastRootAlloc = ioctlParams.HRoot
		case nvgpu.NV01_ROOT_CLIENT:
			if reserveNext.Val != nvgpu.NV01_NULL_OBJECT {
				nvp.reserveClient(reserveNext, nvp.knownClient(hClient).params.fd)
				reserveNext = nvgpu.Handle{}
			}
			if ioctlParams.HRoot.Val != nvgpu.NV01_NULL_OBJECT {
				ioctlParams.HObjectNew = ioctlParams.HRoot
			} else if len(given) != 0 {
				ioctlParams.HObjectNew = given[0]
				given = given[1:]
			} else if failRoot {
				ioctlParams.Status = nvgpu.NV_ERR_INSUFFICIENT_RESOURCES
			}
		case nvgpu.NV01_DEVICE_0:
			allocParams := (*nvgpu.NV0080_ALLOC_PARAMETERS)(hostPtr(&ioctlParams.PAllocParms))
			gotShare = append(gotShare, allocParams.HClientShare)
			if failDevice {
				ioctlParams.Status = nvgpu.NV_ERR_INVALID_ARGUMENT
			}
		}
		return 0
	})
	file := newTestFile(nvp)
	// allocRoot allocates a client and returns its handle and the status.
	// If chosen is not null, the application chose the handle.
	allocRoot := func(chosen nvgpu.Handle) (nvgpu.Handle, uint32) {
		t.Helper()
		params := nvgpu.NVOS64_PARAMETERS{HRoot: chosen, HObjectNew: chosen, HClass: nvgpu.NV01_ROOT_CLIENT}
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := rmAllocRootClient(p.request(file, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &params, true /* isNVOS64 */); err != nil {
			t.Fatalf("rmAllocRootClient(): %v", err)
		}
		var out nvgpu.NVOS64_PARAMETERS
		if _, err := out.CopyIn(p.task, p.addr); err != nil {
			t.Fatalf("copying in the ioctl parameters: %v", err)
		}
		return out.HObjectNew, out.Status
	}
	allocDevice := func(h, share nvgpu.Handle) uint32 {
		t.Helper()
		allocParams := nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: testGPUA.deviceInstance, HClientShare: share}
		allocAddr := p.addr + 0x100
		if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
			t.Fatalf("copying out the allocation parameters: %v", err)
		}
		ioctlParams := nvgpu.NVOS64_PARAMETERS{HRoot: hClient, HObjectParent: hClient, HObjectNew: h, HClass: nvgpu.NV01_DEVICE_0, PAllocParms: nvgpu.P64(allocAddr)}
		if _, err := ioctlParams.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := rmAllocDevice(p.ctlState(nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &ioctlParams, true /* isNVOS64 */); err != nil {
			t.Fatalf("rmAllocDevice(): %v", err)
		}
		var out nvgpu.NVOS64_PARAMETERS
		if _, err := out.CopyIn(p.task, p.addr); err != nil {
			t.Fatalf("copying in the ioctl parameters: %v", err)
		}
		return out.Status
	}
	free := func(clientH, h nvgpu.Handle) {
		t.Helper()
		freeParams := nvgpu.NVOS00_PARAMETERS{HRoot: clientH, HObjectOld: h}
		if _, err := freeParams.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := rmFree(p.request(file, nvgpu.NV_ESC_RM_FREE, nvgpu.SizeofNVOS00Parameters)); err != nil {
			t.Fatalf("rmFree(): %v", err)
		}
	}
	// only is false when more handles than hShare can be reserved.
	only := true
	reserved := func() int {
		counts := reservedCounts(nvp)
		if only && len(counts) > 1 {
			t.Errorf("the reserved client handles are %v, want at most %v", counts, hShare)
		}
		return counts[hShare]
	}
	for _, h := range []nvgpu.Handle{hClient, hShare} {
		if got, status := allocRoot(h); got != h || status != nvgpu.NV_OK {
			t.Fatalf("allocation of the client %v: got the handle %v and the status %#x", h, got, status)
		}
	}
	(&testClients{nvp: nvp}).add(hOther, procs.other.identity())

	// The share client of another process is refused.
	if status := allocDevice(hDevice, hOther); status != nvgpu.NV_ERR_INVALID_CLIENT || len(gotShare) != 0 {
		t.Errorf("a share client of another process: got the status %#x and %d requests to the host driver, want NV_ERR_INVALID_CLIENT and 0", status, len(gotShare))
	}
	// A device that the host driver refuses reserves nothing.
	failDevice = true
	if status := allocDevice(hFailed, hShare); status != nvgpu.NV_ERR_INVALID_ARGUMENT {
		t.Errorf("a device that the host driver refuses: got the status %#x, want NV_ERR_INVALID_ARGUMENT", status)
	}
	failDevice = false
	if got := reserved(); got != 0 {
		t.Errorf("the handle %v is reserved %d times after no device was allocated, want 0", hShare, got)
	}
	// A device that the host driver gives no handle is not recorded, and
	// reserves nothing.
	if status := allocDevice(nvgpu.Handle{}, hShare); status != nvgpu.NV_OK {
		t.Errorf("a device without a handle: got the status %#x, want NV_OK", status)
	}
	if got := reserved(); got != 0 {
		t.Errorf("the handle %v is reserved %d times after a device without a handle, want 0", hShare, got)
	}
	// The client of the request as the share client reserves nothing.
	if status := allocDevice(hFailed, hClient); status != nvgpu.NV_OK || reserved() != 0 {
		t.Errorf("the client of the request as the share client: got the status %#x and %d reservations, want NV_OK and 0", status, reserved())
	}
	free(hClient, hFailed)

	// A second client of the process is accepted and recorded.
	gotShare = nil
	if status := allocDevice(hDevice, hShare); status != nvgpu.NV_OK {
		t.Fatalf("a share client of the same process: got the status %#x, want NV_OK", status)
	}
	if !slices.Equal(gotShare, []nvgpu.Handle{hShare}) {
		t.Errorf("the host driver got the share clients %v, want %v", gotShare, []nvgpu.Handle{hShare})
	}
	dev, ok := nvp.knownClient(hClient).resources[hDevice].impl.(*rmAllocObject)
	if !ok {
		t.Fatalf("the device is not recorded")
	}
	if want := []clientRef{{handle: hShare, id: nvp.knownClient(hShare).id}}; !slices.Equal(dev.otherClients, want) || !dev.reservesClients {
		t.Errorf("the device records the clients %+v and reservesClients = %t, want %+v and true", dev.otherClients, dev.reservesClients, want)
	}
	var saved nvgpu.NV0080_ALLOC_PARAMETERS
	saved.UnmarshalBytes(dev.params.allocParams)
	if saved.HClientShare != hShare {
		t.Errorf("the record of the device has the share client %v, want %v", saved.HClientShare, hShare)
	}
	if got := reserved(); got != 1 {
		t.Errorf("the handle %v is reserved %d times, want 1", hShare, got)
	}

	// The handle stays reserved after the share client is freed.
	free(hShare, hShare)
	if nvp.knownClient(hShare) != nil {
		t.Fatalf("the share client is known after its free")
	}
	if got := reserved(); got != 1 {
		t.Errorf("the handle %v is reserved %d times after the free of its client, want 1", hShare, got)
	}
	count := func() (allocs, frees int) {
		return host.count(nvgpu.NV_ESC_RM_ALLOC), host.count(nvgpu.NV_ESC_RM_FREE)
	}
	// The host driver gives the reserved handle to a new client. nvproxy
	// asks again, and frees that client after the host driver gave another
	// handle.
	allocs, frees := count()
	given = []nvgpu.Handle{hShare, hFree}
	got, status := allocRoot(nvgpu.Handle{})
	if got != hFree || status != nvgpu.NV_OK {
		t.Errorf("a new client after the host driver gave a reserved handle: got the handle %v and the status %#x, want %v and NV_OK", got, status, hFree)
	}
	if a, f := count(); a-allocs != 2 || f-frees != 1 {
		t.Errorf("a new client after the host driver gave a reserved handle: the host driver got %d allocations and %d frees, want 2 and 1", a-allocs, f-frees)
	}
	if nvp.knownClient(hShare) != nil || nvp.knownClient(hFree) == nil {
		t.Errorf("the clients after the retry: %v is known = %t, %v is known = %t, want false and true", hShare, nvp.knownClient(hShare) != nil, hFree, nvp.knownClient(hFree) != nil)
	}
	// The application chose the reserved handle. The host driver gets no
	// request.
	allocs, frees = count()
	if got, status := allocRoot(hShare); status != nvgpu.NV_ERR_INSERT_DUPLICATE_NAME {
		t.Errorf("a new client with a reserved handle that the application chose: got the handle %v and the status %#x, want NV_ERR_INSERT_DUPLICATE_NAME", got, status)
	}
	if a, f := count(); a-allocs != 0 || f-frees != 0 {
		t.Errorf("a new client with a reserved handle that the application chose: the host driver got %d allocations and %d frees, want 0 of each", a-allocs, f-frees)
	}

	// With more reserved handles, nvproxy holds each client that got one
	// until the host driver gives a handle that is not reserved. It frees
	// them only then, so the host driver cannot give a handle twice.
	only = false
	shares := []nvgpu.Handle{hShare}
	for i := uint32(1); i <= 3; i++ {
		h := nvgpu.Handle{Val: hShare.Val + 0x100*i}
		if got, status := allocRoot(h); got != h || status != nvgpu.NV_OK {
			t.Fatalf("allocation of the client %v: got the handle %v and the status %#x", h, got, status)
		}
		if status := allocDevice(nvgpu.Handle{Val: hDevice.Val + 0x100*i}, h); status != nvgpu.NV_OK {
			t.Fatalf("a device with the share client %v: got the status %#x, want NV_OK", h, status)
		}
		free(h, h)
		shares = append(shares, h)
	}
	hNext := nvgpu.Handle{Val: 0xc1d00020}
	// lastAllocBeforeFrees returns true if, in the requests after from,
	// no allocation comes after a free.
	lastAllocBeforeFrees := func(from int) bool {
		sawFree := false
		for _, r := range host.requests[from:] {
			switch r.nr {
			case nvgpu.NV_ESC_RM_FREE:
				sawFree = true
			case nvgpu.NV_ESC_RM_ALLOC:
				if sawFree {
					return false
				}
			}
		}
		return true
	}
	allocs, frees = count()
	from := len(host.requests)
	freed = nil
	given = append(slices.Clone(shares), hNext)
	if got, status := allocRoot(nvgpu.Handle{}); got != hNext || status != nvgpu.NV_OK {
		t.Errorf("a new client after %d reserved handles: got the handle %v and the status %#x, want %v and NV_OK", len(shares), got, status, hNext)
	}
	if a, f := count(); a-allocs != len(shares)+1 || f-frees != len(shares) || !sameHandles(freed, shares) {
		t.Errorf("a new client after %d reserved handles: the host driver got %d allocations and the frees of %v, want %d allocations and the frees of %v", len(shares), a-allocs, freed, len(shares)+1, shares)
	}
	if !lastAllocBeforeFrees(from) {
		t.Errorf("a new client after %d reserved handles: the host driver got a free before the last allocation", len(shares))
	}
	for _, h := range shares {
		if nvp.knownClient(h) != nil {
			t.Errorf("a client with the reserved handle %v is known", h)
		}
	}
	// The host driver gives a handle again only after the free of its
	// client.
	free(hNext, hNext)
	// The host driver refuses a request after two reserved handles.
	// nvproxy frees the two clients and gives the status of the host
	// driver.
	allocs, frees = count()
	freed = nil
	given = slices.Clone(shares[:2])
	failRoot = true
	if got, status := allocRoot(nvgpu.Handle{}); status != nvgpu.NV_ERR_INSUFFICIENT_RESOURCES {
		t.Errorf("a new client that the host driver refuses after reserved handles: got the handle %v and the status %#x, want NV_ERR_INSUFFICIENT_RESOURCES", got, status)
	}
	failRoot = false
	if a, f := count(); a-allocs != 3 || f-frees != 2 || !sameHandles(freed, shares[:2]) {
		t.Errorf("a new client that the host driver refuses after reserved handles: the host driver got %d allocations and the frees of %v, want 3 allocations and the frees of %v", a-allocs, freed, shares[:2])
	}
	// Another handle becomes reserved while the request is in progress.
	// nvproxy asks again for it too. After the free of the client that
	// got it, nvproxy allocates the client that holds the handle.
	hLate := nvgpu.Handle{Val: 0xc1d00030}
	allocs, frees = count()
	freed = nil
	given = append(slices.Clone(shares), hLate, hNext)
	reserveNext = hLate
	if got, status := allocRoot(nvgpu.Handle{}); got != hNext || status != nvgpu.NV_OK {
		t.Errorf("a new client when a handle becomes reserved during the request: got the handle %v and the status %#x, want %v and NV_OK", got, status, hNext)
	}
	if a, f := count(); a-allocs != len(shares)+3 || !sameHandles(freed, append(slices.Clone(shares), hLate)) {
		t.Errorf("a new client when a handle becomes reserved during the request: the host driver got %d allocations and the frees of %v (%d frees), want %d allocations and the frees of %v and %v", a-allocs, freed, f-frees, len(shares)+3, shares, hLate)
	}
	if got := lastRootAlloc; got != hLate {
		t.Errorf("a new client when a handle becomes reserved during the request: the last client of nvproxy has the handle %v, want %v", got, hLate)
	}
	if nvp.knownClient(hLate) != nil {
		t.Errorf("a client with the reserved handle %v is known", hLate)
	}
	free(hNext, hNext)
	nvp.unreserveClients([]clientRef{{handle: hLate}}, file)
	// The handle that the application chose becomes reserved after the
	// first check. nvproxy frees the client and gives the status of the
	// host driver for a handle that is in use.
	allocs, _ = count()
	freed = nil
	reserveNext = hLate
	if got, status := allocRoot(hLate); status != nvgpu.NV_ERR_INSERT_DUPLICATE_NAME {
		t.Errorf("a new client with a chosen handle that becomes reserved during the request: got the handle %v and the status %#x, want NV_ERR_INSERT_DUPLICATE_NAME", got, status)
	}
	if a, _ := count(); a-allocs != 2 || !slices.Equal(freed, []nvgpu.Handle{hLate}) || nvp.knownClient(hLate) != nil {
		t.Errorf("a new client with a chosen handle that becomes reserved during the request: the host driver got %d allocations and the frees of %v, and the client is known = %t, want 2 allocations, the free of %v and false", a-allocs, freed, nvp.knownClient(hLate) != nil, hLate)
	}
	nvp.unreserveClients([]clientRef{{handle: hLate}}, file)
	// If the host driver gives a handle again that nvproxy holds for the
	// request, the request ends.
	allocs, frees = count()
	given = append(slices.Clone(shares), hShare, hNext)
	if got, status := allocRoot(nvgpu.Handle{}); status != nvgpu.NV_ERR_INSUFFICIENT_RESOURCES {
		t.Errorf("a new client when the host driver gives a reserved handle twice: got the handle %v and the status %#x, want NV_ERR_INSUFFICIENT_RESOURCES", got, status)
	}
	if a, f := count(); a-allocs != len(shares)+1 || f-frees != len(shares) {
		t.Errorf("a new client when the host driver gives a reserved handle twice: the host driver got %d allocations and %d frees, want %d and %d", a-allocs, f-frees, len(shares)+1, len(shares))
	}
	given = nil
	for i := uint32(1); i <= 3; i++ {
		free(hClient, nvgpu.Handle{Val: hDevice.Val + 0x100*i})
	}
	only = true

	// The free of the device ends the reservation.
	free(hClient, hDevice)
	if got := reserved(); got != 0 {
		t.Errorf("the handle %v is reserved %d times after the free of the device, want 0", hShare, got)
	}
	given = []nvgpu.Handle{hShare}
	if got, status := allocRoot(nvgpu.Handle{}); got != hShare || status != nvgpu.NV_OK {
		t.Errorf("a new client after the free of the device: got the handle %v and the status %#x, want %v and NV_OK", got, status, hShare)
	}

	// The host driver gives one reserved handle more than a request
	// holds. The request fails, and nvproxy frees the clients.
	given = nil
	for i := uint32(0); i <= maxHeldClients; i++ {
		h := nvgpu.Handle{Val: 0xc1d10000 + i}
		given = append(given, h)
		nvp.reserveClient(h, file)
	}
	many := slices.Clone(given)
	allocs, _ = count()
	freed = nil
	if got, status := allocRoot(nvgpu.Handle{}); status != nvgpu.NV_ERR_INSUFFICIENT_RESOURCES {
		t.Errorf("a new client after %d reserved handles: got the handle %v and the status %#x, want NV_ERR_INSUFFICIENT_RESOURCES", maxHeldClients, got, status)
	}
	// Each freed client is followed by the client that holds its handle.
	if a, _ := count(); a-allocs != 2*maxHeldClients || len(given) != 1 || !sameHandles(freed, many[:maxHeldClients]) {
		t.Errorf("a new client after %d reserved handles: the host driver got %d allocations and %d frees, and %d handles are left, want %d allocations, %d frees and 1 handle", maxHeldClients, a-allocs, len(freed), len(given), 2*maxHeldClients, maxHeldClients)
	}
	for _, h := range many {
		nvp.unreserveClients([]clientRef{{handle: h}}, file)
	}
	if got := reservedCounts(nvp); len(got) != 0 {
		t.Errorf("the reserved client handles at the end are %v, want none", got)
	}
}

// TestReservedClientHolderWithHost checks the client that nvproxy keeps on
// the host for a reserved handle after the free of the client that had the
// handle: it is on a file of a device that names the handle, no request
// can name it, and it is freed with the last such device.
func TestReservedClientHolderWithHost(t *testing.T) {
	procs := newTestGPUProcs(t)
	p, nvp := procs.holder, procs.nvp
	// hostClients has the host file of each client of the host driver.
	hostClients := make(map[nvgpu.Handle]int32)
	// refuse makes the host driver refuse a client of nvproxy.
	refuse := false
	// otherHandle makes the host driver give a client of nvproxy a handle
	// that nvproxy did not ask for.
	otherHandle := false
	host := newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		switch nr {
		case nvgpu.NV_ESC_RM_FREE:
			freeParams := (*nvgpu.NVOS00_PARAMETERS)(arg)
			if freeParams.HObjectOld != freeParams.HRoot {
				return 0
			}
			if got, ok := hostClients[freeParams.HRoot]; !ok || got != fd {
				t.Errorf("free of the client %v on the host file %d: the client is on the host file %d (exists: %t)", freeParams.HRoot, fd, got, ok)
			}
			delete(hostClients, freeParams.HRoot)
		case nvgpu.NV_ESC_RM_ALLOC:
			ioctlParams := (*nvgpu.NVOS64_PARAMETERS)(arg)
			if !ioctlParams.HClass.IsRootClient() {
				return 0
			}
			h := ioctlParams.HRoot
			if h.Val == nvgpu.NV01_NULL_OBJECT {
				// The test names the handle that the host driver gives.
				h = ioctlParams.HObjectNew
			}
			if otherHandle && ioctlParams.HClass == nvgpu.NV01_ROOT {
				h.Val += 0x100
			}
			if _, ok := hostClients[h]; ok || (refuse && ioctlParams.HClass == nvgpu.NV01_ROOT) {
				ioctlParams.Status = nvgpu.NV_ERR_INSERT_DUPLICATE_NAME
				return 0
			}
			hostClients[h] = fd
			ioctlParams.HObjectNew = h
		}
		return 0
	})
	newFile := func() *frontendFD {
		t.Helper()
		hostFD, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("open of /dev/null: %v", err)
		}
		fd := newTestFile(nvp)
		fd.hostFD, fd.memmapFile.hostFD = int32(hostFD), int32(hostFD)
		t.Cleanup(func() {
			if fd.memmapFile.hostFD >= 0 {
				unix.Close(int(fd.memmapFile.hostFD))
			}
		})
		return fd
	}
	allocDevice := func(clientH, h, share nvgpu.Handle) uint32 {
		t.Helper()
		allocParams := nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: testGPUA.deviceInstance, HClientShare: share}
		allocAddr := p.addr + 0x100
		if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
			t.Fatalf("copying out the allocation parameters: %v", err)
		}
		ioctlParams := nvgpu.NVOS64_PARAMETERS{HRoot: clientH, HObjectParent: clientH, HObjectNew: h, HClass: nvgpu.NV01_DEVICE_0, PAllocParms: nvgpu.P64(allocAddr)}
		if _, err := ioctlParams.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := rmAllocDevice(p.ctlState(nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &ioctlParams, true /* isNVOS64 */); err != nil {
			t.Fatalf("rmAllocDevice(): %v", err)
		}
		var out nvgpu.NVOS64_PARAMETERS
		if _, err := out.CopyIn(p.task, p.addr); err != nil {
			t.Fatalf("copying in the ioctl parameters: %v", err)
		}
		return out.Status
	}
	free := func(file *frontendFD, clientH, h nvgpu.Handle) uint32 {
		t.Helper()
		freeParams := nvgpu.NVOS00_PARAMETERS{HRoot: clientH, HObjectOld: h}
		if _, err := freeParams.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := rmFree(p.request(file, nvgpu.NV_ESC_RM_FREE, nvgpu.SizeofNVOS00Parameters)); err != nil {
			t.Fatalf("rmFree(): %v", err)
		}
		if _, err := freeParams.CopyIn(p.task, p.addr); err != nil {
			t.Fatalf("copying in the ioctl parameters: %v", err)
		}
		return freeParams.Status
	}
	// closeFile does the steps of frontendFD.Release for the clients, and
	// the close of the file.
	closeFile := func(fd *frontendFD) {
		t.Helper()
		fd.memmapFile.nvp = nvp
		nvp.clientsMu.Lock()
		fd.memmapFile.clients = fd.clients
		fd.clients = nil
		nvp.clientsMu.Unlock()
		if err := fd.memmapFile.Close(); err != nil {
			t.Fatalf("Close(): %v", err)
		}
	}
	// checkHolder checks that the host driver has a client with the
	// handle h on the host file of want and that want is the holder, or,
	// if want is nil, that there is no such client and no holder.
	checkHolder := func(when string, h nvgpu.Handle, want *frontendFD) {
		t.Helper()
		var holder *frontendFD
		nvp.clientsMu.Lock()
		if r := nvp.reservedClients[h]; r != nil {
			holder = r.holder
		}
		nvp.clientsMu.Unlock()
		hostFD, onHost := hostClients[h]
		if want == nil {
			if holder != nil || onHost {
				t.Errorf("%s: the handle %v has a holder: %t, and a client on the host: %t, want neither", when, h, holder != nil, onHost)
			}
			return
		}
		if holder != want || !onHost || hostFD != want.hostFD {
			t.Errorf("%s: the holder of the handle %v is the wanted file: %t, and its client is on the host file %d (exists: %t), want true and the host file %d", when, h, holder == want, hostFD, onHost, want.hostFD)
		}
	}
	var (
		hA      = nvgpu.Handle{Val: 0xc1d00001}
		hB      = nvgpu.Handle{Val: 0xc1d00002}
		hShare  = nvgpu.Handle{Val: 0xc1d00010}
		hShare2 = nvgpu.Handle{Val: 0xc1d00011}
		hShare3 = nvgpu.Handle{Val: 0xc1d00012}
		hShare4 = nvgpu.Handle{Val: 0xc1d00013}
		hShare5 = nvgpu.Handle{Val: 0xc1d00014}
		hDevA   = nvgpu.Handle{Val: 0x5c000001}
		hDevB   = nvgpu.Handle{Val: 0x5c000002}
		hDevB2  = nvgpu.Handle{Val: 0x5c000003}
	)
	fileA, fileB, fileShare := newFile(), newFile(), newFile()
	allocClient(t, p, fileA, hA)
	allocClient(t, p, fileB, hB)
	allocClient(t, p, fileShare, hShare)
	if status := allocDevice(hA, hDevA, hShare); status != nvgpu.NV_OK {
		t.Fatalf("a device with a share client: got the status %#x, want NV_OK", status)
	}
	// While the share client lives, nvproxy has no other client.
	nvp.clientsMu.Lock()
	r := nvp.reservedClients[hShare]
	hasHolder := r != nil && r.holder != nil
	nvp.clientsMu.Unlock()
	if got := len(hostClients); r == nil || hasHolder || got != 3 || hostClients[hShare] != fileShare.hostFD {
		t.Errorf("while the share client lives: the handle %v is reserved: %t, it has a holder: %t, the host driver has %d clients, and that client is on the host file %d, want true, false, 3 and %d", hShare, r != nil, hasHolder, got, hostClients[hShare], fileShare.hostFD)
	}

	// The free of the share client: the host driver gets a client with
	// the same handle on the file of the device.
	if status := free(fileShare, hShare, hShare); status != nvgpu.NV_OK {
		t.Fatalf("free of the share client: got the status %#x, want NV_OK", status)
	}
	checkHolder("after the free of the share client", hShare, fileA)

	// No request can name the client of nvproxy.
	if nvp.knownClient(hShare) != nil {
		t.Errorf("the client of nvproxy with the handle %v is known", hShare)
	}
	requests := len(host.requests)
	if status := free(fileA, hShare, hShare); status == nvgpu.NV_OK {
		t.Errorf("free of the client of nvproxy: got NV_OK")
	}
	if status := allocDevice(hB, hDevB, hShare); status != nvgpu.NV_ERR_INVALID_CLIENT {
		t.Errorf("a device that names the client of nvproxy: got the status %#x, want NV_ERR_INVALID_CLIENT", status)
	}
	chosen := nvgpu.NVOS64_PARAMETERS{HRoot: hShare, HObjectNew: hShare, HClass: nvgpu.NV01_ROOT_CLIENT}
	if _, err := chosen.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := rmAllocRootClient(p.request(fileA, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &chosen, true /* isNVOS64 */); err != nil || chosen.Status != nvgpu.NV_ERR_INSERT_DUPLICATE_NAME {
		t.Errorf("a new client with the handle of the client of nvproxy: got the error %v and the status %#x, want nil and NV_ERR_INSERT_DUPLICATE_NAME", err, chosen.Status)
	}
	if got := len(host.requests); got != requests {
		t.Errorf("the host driver got %d requests that name the client of nvproxy, want 0", got-requests)
	}
	checkHolder("after the requests that name the client of nvproxy", hShare, fileA)

	// The free of the last device frees the client of nvproxy.
	if status := free(fileA, hA, hDevA); status != nvgpu.NV_OK {
		t.Fatalf("free of the device: got the status %#x, want NV_OK", status)
	}
	checkHolder("after the free of the last device", hShare, nil)
	if got := reservedCounts(nvp); len(got) != 0 {
		t.Errorf("the reserved client handles after the free of the last device are %v, want none", got)
	}

	// Two files have devices that name a share client. When the holder
	// has no device more, the other file becomes the holder. The holder
	// loses its device first by a free, then by the close of its file.
	// setHolder makes file the holder, because nvproxy can choose either.
	setHolder := func(h nvgpu.Handle, file *frontendFD) {
		t.Helper()
		nvp.clientsMu.Lock()
		defer nvp.clientsMu.Unlock()
		r := nvp.reservedClients[h]
		if r == nil || r.holder == nil {
			t.Fatalf("the handle %v has no holder", h)
		}
		if r.holder == file {
			return
		}
		hostClient{hostFD: r.holder.memmapFile.hostFD, handle: h}.free()
		if _, err := newHostClient(file.memmapFile.hostFD, h); err != nil {
			t.Fatalf("newHostClient(): %v", err)
		}
		r.holder = file
	}
	for _, tc := range []struct {
		name          string
		hShare        nvgpu.Handle
		first, second *frontendFD
		// lose makes the first holder have no device.
		lose func()
	}{
		{"free of the device of the holder", hShare2, fileB, fileA, func() {
			if status := free(fileB, hB, hDevB); status != nvgpu.NV_OK {
				t.Fatalf("free of the device: got the status %#x, want NV_OK", status)
			}
		}},
		{"close of the file of the holder", hShare4, fileA, fileB, func() {
			closeFile(fileA)
			if nvp.knownClient(hA) != nil {
				t.Errorf("the client %v is known after the close of its file", hA)
			}
		}},
	} {
		allocClient(t, p, fileShare, tc.hShare)
		if a, b := allocDevice(hA, hDevA, tc.hShare), allocDevice(hB, hDevB, tc.hShare); a != nvgpu.NV_OK || b != nvgpu.NV_OK {
			t.Fatalf("%s: two devices with a share client: got the statuses %#x and %#x, want NV_OK", tc.name, a, b)
		}
		if status := free(fileShare, tc.hShare, tc.hShare); status != nvgpu.NV_OK {
			t.Fatalf("%s: free of the share client: got the status %#x, want NV_OK", tc.name, status)
		}
		setHolder(tc.hShare, tc.first)
		checkHolder(tc.name+": before the holder lost its device", tc.hShare, tc.first)
		tc.lose()
		checkHolder(tc.name+": after the holder lost its device", tc.hShare, tc.second)
		// The free of the last device frees the client of nvproxy.
		hClient, hDev := hA, hDevA
		if tc.second == fileB {
			hClient, hDev = hB, hDevB
		}
		if status := free(tc.second, hClient, hDev); status != nvgpu.NV_OK {
			t.Fatalf("%s: free of the device: got the status %#x, want NV_OK", tc.name, status)
		}
		checkHolder(tc.name+": after the free of the last device", tc.hShare, nil)
	}

	// A share client of the file that closes.
	allocClient(t, p, fileShare, hShare3)
	if status := allocDevice(hB, hDevB2, hShare3); status != nvgpu.NV_OK {
		t.Fatalf("a device with a share client: got the status %#x, want NV_OK", status)
	}

	// The close of the file of a share client: the host driver gets a
	// client with the same handle on the file of the device.
	closeFile(fileShare)
	if nvp.knownClient(hShare3) != nil {
		t.Errorf("the client %v is known after the close of its file", hShare3)
	}
	checkHolder("after the close of the file of the share client", hShare3, fileB)

	// The host driver refuses the client of nvproxy. The handle stays
	// reserved, so a new client of the sandbox does not get it. After
	// the free of the client that the host driver gave the handle,
	// nvproxy asks again.
	if status := free(fileB, hB, hDevB2); status != nvgpu.NV_OK {
		t.Fatalf("free of the device: got the status %#x, want NV_OK", status)
	}
	checkHolder("after the free of the last device", hShare3, nil)
	fileC := newFile()
	allocClient(t, p, fileC, hShare)
	if status := allocDevice(hB, hDevB, hShare); status != nvgpu.NV_OK {
		t.Fatalf("a device with a share client: got the status %#x, want NV_OK", status)
	}
	refuse = true
	if status := free(fileC, hShare, hShare); status != nvgpu.NV_OK {
		t.Fatalf("free of the share client: got the status %#x, want NV_OK", status)
	}
	checkHolder("after the host driver refused the client of nvproxy", hShare, nil)
	if got := reservedCounts(nvp); got[hShare] != 1 {
		t.Errorf("the handle %v is reserved %d times after the host driver refused the client of nvproxy, want 1", hShare, got[hShare])
	}
	refuse = false
	if status := allocClient(t, p, fileC, hShare); status == nvgpu.NV_OK || nvp.knownClient(hShare) != nil {
		t.Errorf("a new client that the host driver gives the reserved handle: got the status %#x, and the client is known: %t, want a failure and false", status, nvp.knownClient(hShare) != nil)
	}
	checkHolder("after the free of the client that got the reserved handle", hShare, fileB)

	// The host driver gives the client of nvproxy another handle. nvproxy
	// frees that client, and the handle stays reserved without a holder.
	allocClient(t, p, fileC, hShare5)
	if status := allocDevice(hB, hDevB2, hShare5); status != nvgpu.NV_OK {
		t.Fatalf("a device with a share client: got the status %#x, want NV_OK", status)
	}
	before := len(hostClients)
	otherHandle = true
	if status := free(fileC, hShare5, hShare5); status != nvgpu.NV_OK {
		t.Fatalf("free of the share client: got the status %#x, want NV_OK", status)
	}
	otherHandle = false
	checkHolder("after the host driver gave another handle", hShare5, nil)
	if got := reservedCounts(nvp); got[hShare5] != 1 {
		t.Errorf("the handle %v is reserved %d times after the host driver gave another handle, want 1", hShare5, got[hShare5])
	}
	if got := len(hostClients); got != before-1 {
		t.Errorf("the host driver has %d clients after it gave another handle, want %d", got, before-1)
	}

	closeFile(fileB)
	checkHolder("after the close of the last file", hShare, nil)
	checkHolder("after the close of the last file", hShare5, nil)
	if got := len(hostClients); got != 0 {
		t.Errorf("the host driver has %d clients at the end, want 0", got)
	}
}

// TestUUIDAccessStatusWithHost checks the status of UVM_REGISTER_GPU for a
// process that has no file of the GPU: the host driver first looks for a
// GPU with the UUID.
func TestUUIDAccessStatusWithHost(t *testing.T) {
	procs := newTestGPUProcs(t)
	now := newTestClock(t)
	host := newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		switch nr {
		case nvgpu.NV_ESC_CARD_INFO:
			cardInfos := (*[nvgpu.NV_MAX_DEVICES]nvgpu.IoctlCardInfo)(arg)
			cardInfos[0].Valid = 1
			cardInfos[0].GPUID = 0x100
		case nvgpu.NV_ESC_RM_ALLOC:
			(*nvgpu.NVOS64_PARAMETERS)(arg).HObjectNew = nvgpu.Handle{Val: 0xc1d0aaaa}
		case nvgpu.NV_ESC_RM_CONTROL:
			ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
			if ioctlParams.Cmd == nvgpu.NV0000_CTRL_CMD_GPU_GET_UUID_FROM_GPU_ID {
				uuidParams := (*nvgpu.NV0000_CTRL_GPU_GET_UUID_FROM_GPU_ID_PARAMS)(hostPtr(&ioctlParams.Params))
				uuidParams.UUIDStrLen = uint32(copy(uuidParams.GPUUUID[:], testGPUA.uuid[:]))
			}
		}
		return 0
	})
	p := procs.ctlOnly
	if got := procs.nvp.uuidAccessStatus(p.task, p.task.FDTable(), testGPUA.uuid); got != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
		t.Errorf("a GPU of the host driver: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", got)
	}
	if got := procs.nvp.uuidAccessStatus(p.task, p.task.FDTable(), nvgpu.NvUUID{0xc}); got != nvgpu.NV_ERR_GPU_UUID_NOT_FOUND {
		t.Errorf("a UUID that the host driver does not have: got the status %#x, want NV_ERR_GPU_UUID_NOT_FOUND", got)
	}
	// Requests that nvproxy refuses use its copy of the list of GPUs.
	for range 8 {
		procs.nvp.uuidAccessStatus(p.task, p.task.FDTable(), testGPUA.uuid)
	}
	if got := host.count(nvgpu.NV_ESC_CARD_INFO); got != 1 {
		t.Errorf("nvproxy asked the host driver %d times for the GPUs, want 1", got)
	}
	if got := host.count(nvgpu.NV_ESC_RM_ALLOC); got != 1 {
		t.Errorf("nvproxy allocated %d clients on the host file, want 1", got)
	}
	// A process without a control file gets the answer from the copy. It
	// does not use the control file of another process, which is locked
	// here.
	q := procs.devOnly
	files := gpuFilesOf(p.task, p.task.FDTable())
	defer files.release(p.task)
	procs.nvp.frontendFDs = map[*frontendFD]struct{}{files.ctl: {}}
	requests := len(host.requests)
	files.ctl.registerMu.Lock()
	answer := make(chan uint32, 1)
	go func() {
		answer <- procs.nvp.uuidAccessStatus(q.task, q.task.FDTable(), nvgpu.NvUUID{0xc})
	}()
	select {
	case got := <-answer:
		if got != nvgpu.NV_ERR_GPU_UUID_NOT_FOUND {
			t.Errorf("a process without a control file: got the status %#x, want NV_ERR_GPU_UUID_NOT_FOUND", got)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("a process without a control file waits for the control file of another process")
	}
	files.ctl.registerMu.Unlock()
	if got := len(host.requests); got != requests {
		t.Errorf("the host driver got %d requests, want %d", got, requests)
	}
	// nvproxy does not use a copy that is too old.
	*now = now.Add(hostGPUsLifetime)
	if got := procs.nvp.uuidAccessStatus(p.task, p.task.FDTable(), nvgpu.NvUUID{0xc}); got != nvgpu.NV_ERR_GPU_UUID_NOT_FOUND {
		t.Errorf("after the lifetime of the copy: got the status %#x, want NV_ERR_GPU_UUID_NOT_FOUND", got)
	}
	if got := host.count(nvgpu.NV_ESC_CARD_INFO); got != 2 {
		t.Errorf("nvproxy asked the host driver %d times for the GPUs, want 2", got)
	}
	// Without a current copy, the process without a control file gets the
	// answer through the control file of another process.
	*now = now.Add(hostGPUsLifetime)
	if got := procs.nvp.uuidAccessStatus(q.task, q.task.FDTable(), nvgpu.NvUUID{0xc}); got != nvgpu.NV_ERR_GPU_UUID_NOT_FOUND {
		t.Errorf("no current copy and no control file: got the status %#x, want NV_ERR_GPU_UUID_NOT_FOUND", got)
	}
	if got := host.count(nvgpu.NV_ESC_CARD_INFO); got != 3 {
		t.Errorf("nvproxy asked the host driver %d times for the GPUs, want 3", got)
	}
	// Without any control file, nvproxy cannot tell that no GPU has the UUID.
	procs.nvp.frontendFDs = nil
	*now = now.Add(hostGPUsLifetime)
	if got := procs.nvp.uuidAccessStatus(q.task, q.task.FDTable(), nvgpu.NvUUID{0xc}); got != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
		t.Errorf("no current copy and no control file in the sandbox: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", got)
	}
}

// TestUUIDAccessStatusNoUUID checks the status of UVM_REGISTER_GPU for a
// UUID that nvproxy does not find, if the host driver has a GPU whose UUID
// nvproxy does not know. That GPU can have the UUID.
func TestUUIDAccessStatusNoUUID(t *testing.T) {
	procs := newTestGPUProcs(t)
	newTestClock(t)
	uuidLen := uint32(0)
	newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		switch nr {
		case nvgpu.NV_ESC_CARD_INFO:
			cardInfos := (*[nvgpu.NV_MAX_DEVICES]nvgpu.IoctlCardInfo)(arg)
			cardInfos[0].Valid = 1
			cardInfos[0].GPUID = 0x100
		case nvgpu.NV_ESC_RM_ALLOC:
			(*nvgpu.NVOS64_PARAMETERS)(arg).HObjectNew = nvgpu.Handle{Val: 0xc1d0aaaa}
		case nvgpu.NV_ESC_RM_CONTROL:
			ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
			if ioctlParams.Cmd == nvgpu.NV0000_CTRL_CMD_GPU_GET_UUID_FROM_GPU_ID {
				(*nvgpu.NV0000_CTRL_GPU_GET_UUID_FROM_GPU_ID_PARAMS)(hostPtr(&ioctlParams.Params)).UUIDStrLen = uuidLen
			}
		}
		return 0
	})
	p := procs.ctlOnly
	if got := procs.nvp.uuidAccessStatus(p.task, p.task.FDTable(), nvgpu.NvUUID{0xc}); got != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
		t.Errorf("a GPU without UUID: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", got)
	}
}

// TestGPUIdentityUUIDLater checks that a file of a GPU that the host driver
// gave no UUID for gets the UUID from a later list of the host driver.
func TestGPUIdentityUUIDLater(t *testing.T) {
	tk := newTestKernel(t)
	nvp := newTestClients().nvp
	now := newTestClock(t)
	hostFD, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("open(/dev/null): %v", err)
	}
	t.Cleanup(func() { unix.Close(hostFD) })
	var stat unix.Stat_t
	if err := unix.Fstat(hostFD, &stat); err != nil {
		t.Fatalf("fstat(/dev/null): %v", err)
	}
	uuid := nvgpu.NvUUID{1}
	uuidFails := true
	host := newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		switch nr {
		case nvgpu.NV_ESC_CARD_INFO:
			cardInfos := (*[nvgpu.NV_MAX_DEVICES]nvgpu.IoctlCardInfo)(arg)
			cardInfos[0].Valid = 1
			cardInfos[0].MinorNumber = unix.Minor(uint64(stat.Rdev))
			cardInfos[0].GPUID = 0x100
		case nvgpu.NV_ESC_RM_ALLOC:
			(*nvgpu.NVOS64_PARAMETERS)(arg).HObjectNew = nvgpu.Handle{Val: 0xc1d0aaaa}
		case nvgpu.NV_ESC_RM_CONTROL:
			ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
			switch ioctlParams.Cmd {
			case nvgpu.NV0000_CTRL_CMD_GPU_GET_ID_INFO:
				(*nvgpu.NV0000_CTRL_GPU_GET_ID_INFO_PARAMS)(hostPtr(&ioctlParams.Params)).DeviceInstance = 6
			case nvgpu.NV0000_CTRL_CMD_GPU_GET_UUID_FROM_GPU_ID:
				if uuidFails {
					ioctlParams.Status = nvgpu.NV_ERR_NOT_SUPPORTED
					break
				}
				uuidParams := (*nvgpu.NV0000_CTRL_GPU_GET_UUID_FROM_GPU_ID_PARAMS)(hostPtr(&ioctlParams.Params))
				uuidParams.UUIDStrLen = uint32(copy(uuidParams.GPUUUID[:], uuid[:]))
			}
		}
		return 0
	})
	gpuFile := tk.newFrontendFile(nvp, 0, nil)
	gpuFile.hostFD = int32(hostFD)
	gpuFile.gpuOpened = *now
	p := tk.newProc("a", 1000)
	p.install(t, gpuFile)
	p.install(t, tk.newFrontendFile(nvp, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE, nil))
	const noAccess = nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
	// The list of the host driver answers until it is too old.
	for _, step := range []struct {
		name      string
		uuidFails bool
		wait      time.Duration
		want      uint32
		wantAsked int
	}{
		{"the host driver gives no UUID", true, 0, noAccess, 1},
		{"the same list", false, hostGPUsLifetime / 2, noAccess, 1},
		{"a later list with the UUID", false, hostGPUsLifetime / 2, nvgpu.NV_OK, 2},
		{"the identity of the file", true, hostGPUsLifetime, nvgpu.NV_OK, 2},
	} {
		uuidFails = step.uuidFails
		*now = now.Add(step.wait)
		if got := nvp.uuidAccessStatus(p.task, p.task.FDTable(), uuid); got != step.want {
			t.Errorf("%s: got the status %#x, want %#x", step.name, got, step.want)
		}
		if got := host.count(nvgpu.NV_ESC_CARD_INFO); got != step.wantAsked {
			t.Errorf("%s: nvproxy asked the host driver %d times for the GPUs, want %d", step.name, got, step.wantAsked)
		}
		// The device instance is known in each step.
		fi := p.ctlState(nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
		if got := fi.deviceAccessStatus(&nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: 6}); got != nvgpu.NV_OK {
			t.Errorf("%s: got the status %#x for the device, want NV_OK", step.name, got)
		}
	}
}

// TestGPUIdentityConcurrentLookup checks that a request for the GPU of a
// file waits for a request to the host driver for the same file that is
// in progress, and then gets the identity without a second request to the
// host driver.
func TestGPUIdentityConcurrentLookup(t *testing.T) {
	tk := newTestKernel(t)
	nvp := newTestClients().nvp
	now := newTestClock(t)
	hostFD, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("open(/dev/null): %v", err)
	}
	t.Cleanup(func() { unix.Close(hostFD) })
	var stat unix.Stat_t
	if err := unix.Fstat(hostFD, &stat); err != nil {
		t.Fatalf("fstat(/dev/null): %v", err)
	}
	const deviceInst = 6
	inHost, proceed := make(chan struct{}), make(chan struct{})
	// lists is the number of requests for the list of GPUs. Requests can
	// come from two goroutines.
	var (
		listsMu sync.Mutex
		lists   int
	)
	listCount := func() int {
		listsMu.Lock()
		defer listsMu.Unlock()
		return lists
	}
	prev := hostIoctlFn
	hostIoctlFn = func(fd int32, cmd uintptr, arg unsafe.Pointer) (uintptr, unix.Errno) {
		switch uint32(cmd) & 0xff { // _IOC_NR
		case nvgpu.NV_ESC_CARD_INFO:
			// Only the first request waits in the host driver.
			listsMu.Lock()
			lists++
			isFirst := lists == 1
			listsMu.Unlock()
			if isFirst {
				close(inHost)
				<-proceed
			}
			cardInfos := (*[nvgpu.NV_MAX_DEVICES]nvgpu.IoctlCardInfo)(arg)
			cardInfos[0].Valid = 1
			cardInfos[0].MinorNumber = unix.Minor(uint64(stat.Rdev))
			cardInfos[0].GPUID = 0x100
		case nvgpu.NV_ESC_RM_ALLOC:
			(*nvgpu.NVOS64_PARAMETERS)(arg).HObjectNew = nvgpu.Handle{Val: 0xc1d0aaaa}
		case nvgpu.NV_ESC_RM_CONTROL:
			ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
			switch ioctlParams.Cmd {
			case nvgpu.NV0000_CTRL_CMD_GPU_GET_ID_INFO:
				(*nvgpu.NV0000_CTRL_GPU_GET_ID_INFO_PARAMS)(hostPtr(&ioctlParams.Params)).DeviceInstance = deviceInst
			case nvgpu.NV0000_CTRL_CMD_GPU_GET_UUID_FROM_GPU_ID:
				uuidParams := (*nvgpu.NV0000_CTRL_GPU_GET_UUID_FROM_GPU_ID_PARAMS)(hostPtr(&ioctlParams.Params))
				uuidParams.UUIDStrLen = uint32(copy(uuidParams.GPUUUID[:], testGPUA.uuid[:]))
			}
		}
		return 0, 0
	}
	t.Cleanup(func() { hostIoctlFn = prev })
	gpuFile := tk.newFrontendFile(nvp, 0, nil)
	gpuFile.hostFD = int32(hostFD)
	gpuFile.gpuOpened = *now
	p := tk.newProc("a", 1000)
	p.install(t, gpuFile)
	p.install(t, tk.newFrontendFile(nvp, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE, nil))
	status := func() uint32 {
		fi := p.ctlState(nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
		return fi.deviceAccessStatus(&nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: deviceInst})
	}
	first, second := make(chan uint32, 1), make(chan uint32, 1)
	go func() { first <- status() }()
	<-inHost
	// The second request starts after the first one asked for the list.
	*now = now.Add(time.Millisecond)
	go func() { second <- status() }()
	// The second request must not finish before the first one. Give it
	// the time to do so if it does not wait.
	select {
	case got := <-second:
		t.Errorf("a request during the request to the host driver: got the status %#x at once, want it to wait", got)
		second <- got
	case <-time.After(100 * time.Millisecond):
	}
	if got := listCount(); got != 1 {
		t.Errorf("the host driver got %d requests for the GPUs while the first one was in progress, want 1", got)
	}
	close(proceed)
	for name, ch := range map[string]chan uint32{"first": first, "second": second} {
		select {
		case got := <-ch:
			if got != nvgpu.NV_OK {
				t.Errorf("the %s request: got the status %#x, want NV_OK", name, got)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("the %s request did not return", name)
		}
	}
	// The second request uses the list of the first one.
	if got := listCount(); got != 1 {
		t.Errorf("the host driver got %d requests for the GPUs, want 1", got)
	}
}

// TestGPUIdentityFromHost checks that the identity of the GPU of a host
// file is the identity that the host driver gives for the minor number of
// the file.
func TestGPUIdentityFromHost(t *testing.T) {
	// These are character devices with different minor numbers.
	open := func(path string) (int32, uint32) {
		t.Helper()
		fd, err := unix.Open(path, unix.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("open(%s): %v", path, err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			t.Fatalf("fstat(%s): %v", path, err)
		}
		return int32(fd), unix.Minor(uint64(stat.Rdev))
	}
	fdA, minorA := open("/dev/null")
	fdB, minorB := open("/dev/zero")
	fdNone, minorNone := open("/dev/urandom")
	if minorA == minorB || minorA == minorNone || minorB == minorNone {
		t.Fatalf("the test files have the minor numbers %d, %d and %d, want different numbers", minorA, minorB, minorNone)
	}
	const (
		ctl    = 100
		gpuA   = 0x100
		gpuB   = 0x200
		hidden = 0xc1d0aaaa
	)
	uuidLen := uint32(len(nvgpu.NvUUID{}))
	allocated, freed := 0, 0
	var allocStatus uint32
	var allocErr unix.Errno
	host := newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		if fd != ctl {
			return unix.EBADF
		}
		switch nr {
		case nvgpu.NV_ESC_CARD_INFO:
			cardInfos := (*[nvgpu.NV_MAX_DEVICES]nvgpu.IoctlCardInfo)(arg)
			// An entry that is not valid does not count.
			cardInfos[0].MinorNumber = minorA
			cardInfos[0].GPUID = 0x900
			cardInfos[1].Valid = 1
			cardInfos[1].MinorNumber = minorB
			cardInfos[1].GPUID = gpuB
			cardInfos[2].Valid = 1
			cardInfos[2].MinorNumber = minorA
			cardInfos[2].GPUID = gpuA
		case nvgpu.NV_ESC_RM_ALLOC:
			if allocErr != 0 || allocStatus != nvgpu.NV_OK {
				(*nvgpu.NVOS64_PARAMETERS)(arg).Status = allocStatus
				return allocErr
			}
			allocated++
			(*nvgpu.NVOS64_PARAMETERS)(arg).HObjectNew = nvgpu.Handle{Val: hidden}
		case nvgpu.NV_ESC_RM_FREE:
			if (*nvgpu.NVOS00_PARAMETERS)(arg).HRoot.Val == hidden {
				freed++
			}
		case nvgpu.NV_ESC_RM_CONTROL:
			ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
			if ioctlParams.HClient.Val != hidden {
				ioctlParams.Status = nvgpu.NV_ERR_INVALID_CLIENT
				return 0
			}
			switch ioctlParams.Cmd {
			case nvgpu.NV0000_CTRL_CMD_GPU_GET_ID_INFO:
				idInfo := (*nvgpu.NV0000_CTRL_GPU_GET_ID_INFO_PARAMS)(hostPtr(&ioctlParams.Params))
				idInfo.DeviceInstance = idInfo.GpuID>>8 + 5
			case nvgpu.NV0000_CTRL_CMD_GPU_GET_UUID_FROM_GPU_ID:
				uuidParams := (*nvgpu.NV0000_CTRL_GPU_GET_UUID_FROM_GPU_ID_PARAMS)(hostPtr(&ioctlParams.Params))
				uuidParams.GPUUUID[0] = byte(uuidParams.GPUID >> 8)
				uuidParams.UUIDStrLen = uuidLen
			}
		}
		return 0
	})
	// identity returns the identity that a new list of the host driver has
	// for the GPU of the host file fd.
	identity := func(fd int32) *gpuIdentity {
		t.Helper()
		gpus, err := hostGPUsFromHost(ctl)
		if err != nil {
			t.Fatalf("hostGPUsFromHost(): %v", err)
		}
		minor, err := hostFileMinor(fd)
		if err != nil {
			t.Fatalf("hostFileMinor(): %v", err)
		}
		return (&hostGPUList{gpus: gpus}).identity(minor)
	}
	for _, tc := range []struct {
		name string
		fd   int32
		want gpuIdentity
	}{
		{"first GPU", fdA, gpuIdentity{deviceInstance: 6, uuid: nvgpu.NvUUID{1}, hasUUID: true}},
		{"second GPU", fdB, gpuIdentity{deviceInstance: 7, uuid: nvgpu.NvUUID{2}, hasUUID: true}},
	} {
		if got := identity(tc.fd); got == nil || *got != tc.want {
			t.Errorf("%s: got the identity %+v, want %+v", tc.name, got, tc.want)
		}
	}
	if got := identity(fdNone); got != nil {
		t.Errorf("a file of no GPU: got the identity %+v, want none", *got)
	}
	uuidLen = 8
	// A GPU without a UUID has an identity for the allocation of a device.
	// No UUID names it, also not the UUID of zeroes.
	if got := identity(fdA); got == nil || *got != (gpuIdentity{deviceInstance: 6}) || got.hasThisUUID(nvgpu.NvUUID{}) {
		t.Errorf("a UUID with a wrong length: got the identity %+v, want only the device instance 6", got)
	}
	if allocated != 4 || freed != 4 {
		t.Errorf("nvproxy allocated %d clients on the host file and freed %d, want 4 and 4", allocated, freed)
	}
	if _, err := hostGPUsFromHost(ctl + 1); err == nil {
		t.Errorf("a host file that fails: got no error")
	}
	// The host driver gives the list of cards but no client. nvproxy then
	// has no list, and no client to free.
	for _, tc := range []struct {
		name   string
		status uint32
		err    unix.Errno
	}{
		{"a status", nvgpu.NV_ERR_INSUFFICIENT_RESOURCES, 0},
		{"an error", nvgpu.NV_OK, unix.ENOMEM},
	} {
		allocStatus, allocErr = tc.status, tc.err
		requests := len(host.requests)
		if gpus, err := hostGPUsFromHost(ctl); err == nil {
			t.Errorf("an allocation of the client that fails with %s: got the GPUs %+v and no error", tc.name, gpus)
		}
		if got := len(host.requests) - requests; got != 2 {
			t.Errorf("an allocation of the client that fails with %s: the host driver got %d requests, want 2", tc.name, got)
		}
	}
	if allocated != 4 || freed != 4 {
		t.Errorf("nvproxy allocated %d clients on the host file and freed %d, want 4 and 4", allocated, freed)
	}
}

// TestGPUIdentityUnattached checks that a file of a GPU that the host
// driver has not attached has no identity: such a GPU has no device
// instance.
func TestGPUIdentityUnattached(t *testing.T) {
	list := &hostGPUList{gpus: []hostGPU{
		{minor: 3},
		{minor: 4, attached: true, deviceInstance: 2},
	}}
	if id := list.identity(3); id != nil {
		t.Errorf("a GPU that is not attached has the identity %+v, want none", id)
	}
	if id := list.identity(4); id == nil || id.deviceInstance != 2 || id.hasUUID {
		t.Errorf("an attached GPU has the identity %+v, want the device instance 2 and no UUID", id)
	}
	if id := list.identity(5); id != nil {
		t.Errorf("a minor number that is not in the list has the identity %+v, want none", id)
	}
	// The device instance 0 is not that of the GPU that is not attached.
	if !list.lacksInstance(0) {
		t.Errorf("the list has a GPU with the device instance 0, want none")
	}
}

// TestDeviceRefusalStatus checks the status of NV01_DEVICE_0 for a process
// that has no file of the GPU. The file of the client of nvproxy cannot
// be registered during its requests.
func TestDeviceRefusalStatus(t *testing.T) {
	procs := newTestGPUProcs(t)
	newTestClock(t)
	p := procs.other
	const (
		hidden = 0xc1d0aaaa
		gpuA   = 0x100
		gpuZ   = 0x200
		gpuOff = 0x300
	)
	fi := p.ctlState(procs.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
	allocated, freed, registrable := 0, 0, 0
	host := newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		// NV_ESC_REGISTER_FD is a request of another goroutine.
		locked := make(chan bool)
		go func() {
			ok := fi.fd.registerMu.TryLock()
			if ok {
				fi.fd.registerMu.Unlock()
			}
			locked <- ok
		}()
		if <-locked {
			registrable++
		}
		switch nr {
		case nvgpu.NV_ESC_CARD_INFO:
			cardInfos := (*[nvgpu.NV_MAX_DEVICES]nvgpu.IoctlCardInfo)(arg)
			for i, id := range []uint32{gpuOff, gpuA, gpuZ} {
				cardInfos[i].Valid = 1
				cardInfos[i].GPUID = id
			}
		case nvgpu.NV_ESC_RM_ALLOC:
			ioctlParams := (*nvgpu.NVOS64_PARAMETERS)(arg)
			allocated++
			ioctlParams.HObjectNew = nvgpu.Handle{Val: hidden}
		case nvgpu.NV_ESC_RM_FREE:
			if (*nvgpu.NVOS00_PARAMETERS)(arg).HRoot.Val == hidden {
				freed++
			}
		case nvgpu.NV_ESC_RM_CONTROL:
			ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
			if ioctlParams.Cmd != nvgpu.NV0000_CTRL_CMD_GPU_GET_ID_INFO {
				// The GPUs have no UUID.
				break
			}
			idInfo := (*nvgpu.NV0000_CTRL_GPU_GET_ID_INFO_PARAMS)(hostPtr(&ioctlParams.Params))
			switch idInfo.GpuID {
			case gpuA:
				idInfo.DeviceInstance = testGPUA.deviceInstance
			case gpuZ:
				idInfo.DeviceInstance = 0
			default:
				// The GPU is not attached. The answer is not valid.
				idInfo.DeviceInstance = 9
				ioctlParams.Status = nvgpu.NV_ERR_INVALID_ARGUMENT
			}
		}
		return 0
	})
	const (
		denied     = nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
		restrictVA = 0x800
	)
	for _, tc := range []struct {
		name    string
		version nvconf.DriverVersion
		params  *nvgpu.NV0080_ALLOC_PARAMETERS
		want    uint32
	}{
		{"a GPU of the host driver", nvconf.NewDriverVersion(590, 48, 1), &nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: testGPUA.deviceInstance}, denied},
		{"a device instance without a GPU", nvconf.NewDriverVersion(590, 48, 1), &nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: 9}, nvgpu.NV_ERR_INVALID_CLASS},
		{"a bad range of addresses", nvconf.NewDriverVersion(590, 48, 1), &nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: testGPUA.deviceInstance, Flags: restrictVA, VAStartInternal: 2, VALimitInternal: 1}, nvgpu.NV_ERR_INVALID_ARGUMENT},
		{"a range of addresses without a limit", nvconf.NewDriverVersion(590, 48, 1), &nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: testGPUA.deviceInstance, Flags: restrictVA}, nvgpu.NV_ERR_INVALID_ARGUMENT},
		{"a range of addresses that the driver ignores", nvconf.NewDriverVersion(590, 48, 1), &nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: testGPUA.deviceInstance, VAStartInternal: 2, VALimitInternal: 1}, denied},
		{"no parameters", nvconf.NewDriverVersion(590, 48, 1), nil, nvgpu.NV_ERR_INVALID_ARGUMENT},
		{"no parameters, a driver that takes the device instance 0", nvconf.NewDriverVersion(535, 183, 1), nil, denied},
		{"no parameters, the last driver before 550", nvconf.NewDriverVersion(545, 23, 6), nil, denied},
		{"no parameters, the first driver from 550", nvconf.NewDriverVersion(550, 40, 7), nil, nvgpu.NV_ERR_INVALID_ARGUMENT},
		// The check of the range comes before the check of the instance.
		{"a bad range of addresses and a device instance without a GPU", nvconf.NewDriverVersion(590, 48, 1), &nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: 9, Flags: restrictVA, VAStartInternal: 2, VALimitInternal: 1}, nvgpu.NV_ERR_INVALID_ARGUMENT},
	} {
		procs.nvp.version = tc.version
		if got := fi.deviceAccessStatus(tc.params); got != tc.want {
			t.Errorf("%s: got the status %#x, want %#x", tc.name, got, tc.want)
		}
	}
	if allocated != 1 || freed != 1 {
		t.Errorf("nvproxy allocated %d clients on the host file and freed %d, want 1 and 1", allocated, freed)
	}
	if got := host.count(nvgpu.NV_ESC_CARD_INFO); got != 1 {
		t.Errorf("nvproxy asked the host driver %d times for the GPUs, want 1", got)
	}
	if registrable != 0 {
		t.Errorf("the file could be registered during %d of %d requests, want 0", registrable, len(host.requests))
	}
}

// TestGPUIdentityLookup checks that nvproxy asks the host driver for the
// identity of the GPU of a file once, and that it can ask on a control
// file of another process.
func TestGPUIdentityLookup(t *testing.T) {
	tk := newTestKernel(t)
	nvp := newTestClients().nvp
	now := newTestClock(t)
	hostFD, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("open(/dev/null): %v", err)
	}
	t.Cleanup(func() { unix.Close(hostFD) })
	var stat unix.Stat_t
	if err := unix.Fstat(hostFD, &stat); err != nil {
		t.Fatalf("fstat(/dev/null): %v", err)
	}
	id := gpuIdentity{deviceInstance: 6, uuid: nvgpu.NvUUID{1}, hasUUID: true}
	var hostErr unix.Errno
	host := newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		switch nr {
		case nvgpu.NV_ESC_CARD_INFO:
			if hostErr != 0 {
				return hostErr
			}
			cardInfos := (*[nvgpu.NV_MAX_DEVICES]nvgpu.IoctlCardInfo)(arg)
			cardInfos[0].Valid = 1
			cardInfos[0].MinorNumber = unix.Minor(uint64(stat.Rdev))
			cardInfos[0].GPUID = 0x100
		case nvgpu.NV_ESC_RM_ALLOC:
			(*nvgpu.NVOS64_PARAMETERS)(arg).HObjectNew = nvgpu.Handle{Val: 0xc1d0aaaa}
		case nvgpu.NV_ESC_RM_CONTROL:
			ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
			switch ioctlParams.Cmd {
			case nvgpu.NV0000_CTRL_CMD_GPU_GET_ID_INFO:
				(*nvgpu.NV0000_CTRL_GPU_GET_ID_INFO_PARAMS)(hostPtr(&ioctlParams.Params)).DeviceInstance = id.deviceInstance
			case nvgpu.NV0000_CTRL_CMD_GPU_GET_UUID_FROM_GPU_ID:
				uuidParams := (*nvgpu.NV0000_CTRL_GPU_GET_UUID_FROM_GPU_ID_PARAMS)(hostPtr(&ioctlParams.Params))
				uuidParams.UUIDStrLen = uint32(copy(uuidParams.GPUUUID[:], id.uuid[:]))
			}
		}
		return 0
	})
	newGPUFile := func() *frontendFD {
		fd := tk.newFrontendFile(nvp, 0, nil)
		fd.hostFD = int32(hostFD)
		fd.gpuOpened = *now
		return fd
	}
	ctl := tk.newFrontendFile(nvp, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE, nil)

	// A process with a file of the GPU and a control file.
	p := tk.newProc("a", 1000)
	p.install(t, newGPUFile())
	p.install(t, ctl)
	fi := p.ctlState(nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
	for range 2 {
		if got := fi.deviceAccessStatus(&nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: id.deviceInstance}); got != nvgpu.NV_OK {
			t.Errorf("a process with a file of the GPU: got the status %#x, want NV_OK", got)
		}
	}
	if got := host.count(nvgpu.NV_ESC_CARD_INFO); got != 1 {
		t.Errorf("nvproxy asked the host driver %d times for the GPUs, want 1", got)
	}

	// A process with only a file of the GPU, when nvproxy has no copy of
	// the list of GPUs.
	nvp.hostGPUsMu.Lock()
	nvp.gpuList = nil
	nvp.hostGPUsMu.Unlock()
	q := tk.newProc("b", 1000)
	q.install(t, newGPUFile())
	if got := nvp.uuidAccessStatus(q.task, q.task.FDTable(), id.uuid); got != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
		t.Errorf("a sandbox without a control file: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", got)
	}
	nvp.frontendFDs = map[*frontendFD]struct{}{ctl: {}}
	if got := nvp.uuidAccessStatus(q.task, q.task.FDTable(), id.uuid); got != nvgpu.NV_OK {
		t.Errorf("a control file of another process: got the status %#x, want NV_OK", got)
	}
	// The identity is known now.
	nvp.frontendFDs = nil
	if got := nvp.uuidAccessStatus(q.task, q.task.FDTable(), id.uuid); got != nvgpu.NV_OK {
		t.Errorf("a file with a known identity: got the status %#x, want NV_OK", got)
	}
	// The copy of the list has the identity of a new file of the GPU.
	r := tk.newProc("c", 1000)
	r.install(t, newGPUFile())
	if got := nvp.uuidAccessStatus(r.task, r.task.FDTable(), id.uuid); got != nvgpu.NV_OK {
		t.Errorf("a new file of a GPU of the list: got the status %#x, want NV_OK", got)
	}
	if got := host.count(nvgpu.NV_ESC_CARD_INFO); got != 2 {
		t.Errorf("nvproxy asked the host driver %d times for the GPUs, want 2", got)
	}

	// A file that was opened after the request for the list does not get
	// its identity from the copy: the host driver can have given the
	// device instance to another GPU.
	*now = now.Add(time.Millisecond)
	old := id
	id = gpuIdentity{deviceInstance: 7, uuid: nvgpu.NvUUID{2}, hasUUID: true}
	late := newGPUFile()
	s := tk.newProc("d", 1000)
	s.install(t, late)
	if got := nvp.uuidAccessStatus(s.task, s.task.FDTable(), old.uuid); got != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
		t.Errorf("a later file, without a control file: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", got)
	}
	if got := late.gpu.Load(); got != nil {
		t.Errorf("a later file, without a control file: got the identity %+v, want none", *got)
	}
	nvp.frontendFDs = map[*frontendFD]struct{}{ctl: {}}
	// The identity is not from the copy of the list, and the host driver
	// has no GPU with the UUID now.
	if got := nvp.uuidAccessStatus(s.task, s.task.FDTable(), old.uuid); got != nvgpu.NV_ERR_GPU_UUID_NOT_FOUND {
		t.Errorf("a later file: got the status %#x, want NV_ERR_GPU_UUID_NOT_FOUND", got)
	}
	if got := late.gpu.Load(); got == nil || *got != id {
		t.Errorf("a later file: got the identity %+v, want %+v", got, id)
	}
	if got := host.count(nvgpu.NV_ESC_CARD_INFO); got != 3 {
		t.Errorf("nvproxy asked the host driver %d times for the GPUs, want 3", got)
	}

	// nvproxy asks for the identity of a file at most once in the lifetime
	// of the copy, and does not repeat a request that failed before then.
	hostErr = unix.EIO
	*now = now.Add(time.Millisecond)
	u := tk.newProc("e", 1000)
	failing, second := newGPUFile(), newGPUFile()
	u.install(t, failing)
	for range 3 {
		if got := nvp.uuidAccessStatus(u.task, u.task.FDTable(), id.uuid); got != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
			t.Errorf("a host driver that fails: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", got)
		}
	}
	u.install(t, second)
	nvp.uuidAccessStatus(u.task, u.task.FDTable(), id.uuid)
	if got := host.count(nvgpu.NV_ESC_CARD_INFO); got != 4 {
		t.Errorf("nvproxy asked the host driver %d times for the GPUs, want 4", got)
	}
	hostErr = 0
	*now = now.Add(hostGPUsLifetime)
	if got := nvp.uuidAccessStatus(u.task, u.task.FDTable(), id.uuid); got != nvgpu.NV_OK {
		t.Errorf("after the lifetime of the copy: got the status %#x, want NV_OK", got)
	}
	if got := host.count(nvgpu.NV_ESC_CARD_INFO); got != 5 {
		t.Errorf("nvproxy asked the host driver %d times for the GPUs, want 5", got)
	}

	// A file that is not in the list of the host driver: nvproxy asks for
	// it once in the lifetime of the copy.
	zeroFD, err := unix.Open("/dev/zero", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("open(/dev/zero): %v", err)
	}
	t.Cleanup(func() { unix.Close(zeroFD) })
	var zeroStat unix.Stat_t
	if err := unix.Fstat(zeroFD, &zeroStat); err != nil {
		t.Fatalf("fstat(/dev/zero): %v", err)
	}
	if unix.Minor(uint64(zeroStat.Rdev)) == unix.Minor(uint64(stat.Rdev)) {
		t.Fatalf("/dev/null and /dev/zero have the same minor number")
	}
	*now = now.Add(time.Millisecond)
	unlisted := tk.newFrontendFile(nvp, 0, nil)
	unlisted.hostFD = int32(zeroFD)
	unlisted.gpuOpened = *now
	v := tk.newProc("f", 1000)
	v.install(t, unlisted)
	for _, want := range []int{6, 6, 7} {
		*now = now.Add(hostGPUsLifetime / 2)
		if got := nvp.uuidAccessStatus(v.task, v.task.FDTable(), id.uuid); got != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
			t.Errorf("a file that is not in the list: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", got)
		}
		if got := host.count(nvgpu.NV_ESC_CARD_INFO); got != want {
			t.Errorf("nvproxy asked the host driver %d times for the GPUs, want %d", got, want)
		}
	}
}

// lockProbeMappable is memory that records whether a client is locked each
// time the MM asks for its pages, which the first access to a page does.
type lockProbeMappable struct {
	*mm.SpecialMappable
	client *rootClient
	// asked is the number of requests of the MM. locked is the number of
	// them during which the client was locked.
	asked, locked int
}

// Translate implements memmap.Mappable.Translate.
func (m *lockProbeMappable) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	m.asked++
	if m.client.objsMu.mu.TryLock() {
		m.client.objsMu.mu.Unlock()
	} else {
		m.locked++
	}
	return m.SpecialMappable.Translate(ctx, required, optional, at)
}

// mmapLockProbe maps a new page of p that records whether client is locked
// when it is first accessed.
func (p *testProc) mmapLockProbe(t *testing.T, client *rootClient) (hostarch.Addr, *lockProbeMappable) {
	t.Helper()
	mf := p.task.Kernel().MemoryFile()
	fr, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{})
	if err != nil {
		t.Fatalf("MemoryFile.Allocate(): %v", err)
	}
	probe := &lockProbeMappable{SpecialMappable: mm.NewSpecialMappable("lock-probe", mf, fr), client: client}
	addr, err := p.task.MemoryManager().MMap(p.task, memmap.MMapOpts{
		Length:          uint64(hostarch.PageSize),
		MappingIdentity: probe,
		Mappable:        probe,
		Perms:           hostarch.ReadWrite,
		MaxPerms:        hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap(): %v", err)
	}
	return addr, probe
}

// TestLockedControlResultsWithHost checks the controls that run with the
// client locked: the application gets the results of the host driver, and
// the client is not locked when nvproxy copies them to the application or
// after the request.
func TestLockedControlResultsWithHost(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	clients := newTestClients()
	nvp := clients.nvp
	var (
		hClient  = nvgpu.Handle{Val: 0xc1d00001}
		hP2P     = nvgpu.Handle{Val: 0x5c000001}
		hVASpace = nvgpu.Handle{Val: 0x5c000002}
		hMemory  = nvgpu.Handle{Val: 0x5c000003}
	)
	client := clients.add(hClient, p.identity())
	for _, h := range []nvgpu.Handle{hP2P, hVASpace, hMemory} {
		clients.addObject(client, h, hClient)
	}
	const (
		token  = 0x1234
		status = nvgpu.NV_WARN_NOTHING_TO_DO
	)
	wrote := byte(0)
	newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
		switch ioctlParams.Cmd {
		case nvgpu.NV503C_CTRL_CMD_REGISTER_VA_SPACE:
			(*nvgpu.NV503C_CTRL_REGISTER_VA_SPACE_PARAMS)(hostPtr(&ioctlParams.Params)).VASpaceToken = token
			ioctlParams.Status = nvgpu.NV_OK
		case nvgpu.NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY:
			ctrlParams := (*nvgpu.NV83DE_CTRL_DEBUG_WRITE_MEMORY_PARAMS)(hostPtr(&ioctlParams.Params))
			wrote = *(*byte)(hostPtr(&ctrlParams.Buffer))
			ioctlParams.Status = status
		}
		return 0
	})
	ctrlAddr := p.addr + 0x100
	run := func(cmd uint32, h nvgpu.Handle, ctrlParams marshal.Marshallable, handler func(*frontendIoctlState, *nvgpu.NVOS54_PARAMETERS) (uintptr, error)) uint32 {
		t.Helper()
		if _, err := ctrlParams.CopyOut(p.task, ctrlAddr); err != nil {
			t.Fatalf("copying out the control parameters: %v", err)
		}
		params := nvgpu.NVOS54_PARAMETERS{HClient: hClient, HObject: h, Cmd: cmd, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(ctrlParams.SizeBytes()), Status: testStatusNotSent}
		// The handler gets the ioctl parameters from the caller, so its copy of
		// them to the application is the first access to this page.
		paramsAddr, probe := p.mmapLockProbe(t, client)
		fi := p.frontendState(nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters)
		fi.ioctlParamsAddr = paramsAddr
		if _, err := handler(fi, &params); err != nil {
			t.Fatalf("control command %#x: %v", cmd, err)
		}
		if probe.asked == 0 || probe.locked != 0 {
			t.Errorf("control command %#x: the client was locked during %d of %d first accesses to the memory of the application, want 0 of at least 1", cmd, probe.locked, probe.asked)
		}
		if _, err := params.CopyIn(p.task, paramsAddr); err != nil {
			t.Fatalf("copying in the ioctl parameters: %v", err)
		}
		if _, err := ctrlParams.CopyIn(p.task, ctrlAddr); err != nil {
			t.Fatalf("copying in the control parameters: %v", err)
		}
		unlocked := make(chan struct{})
		go func() {
			client.objsMu.Lock()
			close(unlocked)
			client.objsMu.Unlock()
		}()
		select {
		case <-unlocked:
		case <-time.After(30 * time.Second):
			t.Fatalf("control command %#x: the client is locked after the request", cmd)
		}
		return params.Status
	}

	register := nvgpu.NV503C_CTRL_REGISTER_VA_SPACE_PARAMS{HVASpace: hVASpace}
	if got := run(nvgpu.NV503C_CTRL_CMD_REGISTER_VA_SPACE, hP2P, &register, ctrlRegisterVASpace); got != nvgpu.NV_OK {
		t.Errorf("NV503C_CTRL_CMD_REGISTER_VA_SPACE: got the status %#x, want NV_OK", got)
	}
	if register.VASpaceToken != token {
		t.Errorf("NV503C_CTRL_CMD_REGISTER_VA_SPACE: got the token %#x, want %#x", register.VASpaceToken, token)
	}
	client.objsMu.Lock()
	_, dep := client.resources[hP2P].deps[client.resources[hVASpace]]
	client.objsMu.Unlock()
	if !dep {
		t.Errorf("NV503C_CTRL_CMD_REGISTER_VA_SPACE: the dependency on the VA space is not recorded")
	}

	bufAddr := p.addr + 0x200
	if _, err := p.task.CopyOutBytes(bufAddr, []byte{0x5a}); err != nil {
		t.Fatalf("copying out the buffer: %v", err)
	}
	write := nvgpu.NV83DE_CTRL_DEBUG_WRITE_MEMORY_PARAMS{HMemory: hMemory.Val, Length: 1, Buffer: nvgpu.P64(bufAddr)}
	if got := run(nvgpu.NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY, hP2P, &write, ctrlDebugWriteMemory); got != status {
		t.Errorf("NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY: got the status %#x, want %#x", got, status)
	}
	if wrote != 0x5a || write.Buffer != nvgpu.P64(bufAddr) {
		t.Errorf("NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY: the host driver got the byte %#x and the application the buffer %#x, want 0x5a and %#x", wrote, write.Buffer, bufAddr)
	}
	// nvproxy refuses a memory object that it does not know.
	write.HMemory = 0x5c0000ff
	if got := run(nvgpu.NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY, hP2P, &write, ctrlDebugWriteMemory); got != nvgpu.NV_ERR_INVALID_OBJECT_HANDLE {
		t.Errorf("NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY, unknown memory: got the status %#x, want NV_ERR_INVALID_OBJECT_HANDLE", got)
	}
}

// TestAllocVirtualMemoryNoParamsWithHost checks the allocation of
// NV01_MEMORY_VIRTUAL without allocation parameters: the object is recorded
// below its parent.
func TestAllocVirtualMemoryNoParamsWithHost(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	nvp := newTestClients().nvp
	newTestHost(t, nil)
	var (
		hClient = nvgpu.Handle{Val: 0xc1d00001}
		hNew    = nvgpu.Handle{Val: 0x5c000001}
	)
	file := newTestFile(nvp)
	allocClient(t, p, file, hClient)
	params := nvgpu.NVOS64_PARAMETERS{HRoot: hClient, HObjectParent: hClient, HObjectNew: hNew, HClass: nvgpu.NV01_MEMORY_VIRTUAL}
	if _, err := params.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := rmAllocMemoryVirtual(p.request(file, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &params, true /* isNVOS64 */); err != nil {
		t.Fatalf("rmAllocMemoryVirtual(): %v", err)
	}
	client := nvp.knownClient(hClient)
	client.objsMu.Lock()
	defer client.objsMu.Unlock()
	if o := client.resources[hNew]; o == nil || o.parent != hClient {
		t.Errorf("the object is not recorded below the client: %+v", o)
	}
}

// TestFreeClientDuringRequestWithHost checks that a request that found
// its client, and then waited for a free of that client, is refused. The
// host driver does not get it.
func TestFreeClientDuringRequestWithHost(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	q := tk.newProc("a", 1000)
	nvp := newTestClients().nvp
	h := nvgpu.Handle{Val: 0xc1d00001}
	file := newTestFile(nvp)
	// racing passed its check before the free. It names the client again
	// during the free, when the client is still known.
	var racing *frontendIoctlState
	ctrlParams := nvgpu.NVOS54_PARAMETERS{HClient: h, HObject: h}
	type result struct {
		status uint32
		err    error
	}
	done := make(chan result, 1)
	var controls atomicbitops.Int32
	prev := hostIoctlFn
	t.Cleanup(func() { hostIoctlFn = prev })
	hostIoctlFn = func(fd int32, cmd uintptr, arg unsafe.Pointer) (uintptr, unix.Errno) {
		switch uint32(cmd) & 0xff {
		case nvgpu.NV_ESC_RM_CONTROL:
			controls.Add(1)
		case nvgpu.NV_ESC_RM_FREE:
			if nvp.knownClient(h) == nil {
				t.Errorf("the client is not known during the request to free it")
			}
			go func() {
				_, err := frontendIoctlInvoke(racing, &ctrlParams)
				done <- result{ctrlParams.Status, err}
			}()
			// Give the request the time to find the client and to wait
			// for the lock. If it is late, it finds no client and the
			// test passes.
			select {
			case <-done:
				t.Errorf("a request for the client did not wait for the free of the client")
			case <-time.After(200 * time.Millisecond):
			}
		}
		return 0, 0
	}
	allocClient(t, p, file, h)
	racing = q.request(file, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters)
	if !racing.checkClients(clientKnown, h) {
		t.Fatalf("the client %v is refused before it is freed", h)
	}
	freeParams := nvgpu.NVOS00_PARAMETERS{HRoot: h, HObjectOld: h}
	if _, err := freeParams.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := rmFree(p.request(file, nvgpu.NV_ESC_RM_FREE, nvgpu.SizeofNVOS00Parameters)); err != nil {
		t.Fatalf("rmFree(): %v", err)
	}
	select {
	case res := <-done:
		if res.err != nil || res.status != nvgpu.NV_ERR_INVALID_CLIENT {
			t.Errorf("request that waited for the free of its client: got the error %v and the status %#x, want nil and NV_ERR_INVALID_CLIENT", res.err, res.status)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the request did not return after the free of its client")
	}
	if got := controls.Load(); got != 0 {
		t.Errorf("the host driver got %d control requests, want 0", got)
	}
}

// TestShareRevokeUnknownClientWithHost checks NV_ESC_RM_SHARE with a
// policy that revokes a right from a client that nvproxy does not know.
// The host driver looks up that client for each action. See
// _serverShareResourceAccessClient() in
// src/nvidia/src/libraries/resserv/src/rs_server.c.
func TestShareRevokeUnknownClientWithHost(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	clients := newTestClients()
	nvp := clients.nvp
	host := newTestHost(t, nil)
	var (
		hClient = nvgpu.Handle{Val: 0xc1d00001}
		hObject = nvgpu.Handle{Val: 0x5c000001}
		unknown = nvgpu.Handle{Val: 0xc1d000ff}
	)
	file := newTestFile(nvp)
	allocClient(t, p, file, hClient)
	clients.addObject(nvp.knownClient(hClient), hObject, hClient)
	before := len(host.requests)
	for _, action := range []uint8{nvgpu.RS_SHARE_ACTION_FLAG_REVOKE, 0} {
		params := nvgpu.NVOS57_PARAMETERS{HClient: hClient, HObject: hObject, SharePolicy: *testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, action, testRightDup, unknown)}
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := rmShare(p.request(file, nvgpu.NV_ESC_RM_SHARE, nvgpu.SizeofNVOS57Parameters)); err != nil {
			t.Fatalf("rmShare(): %v", err)
		}
		if _, err := params.CopyIn(p.task, p.addr); err != nil {
			t.Fatalf("copying in the ioctl parameters: %v", err)
		}
		if params.Status != nvgpu.NV_ERR_INVALID_OBJECT_HANDLE {
			t.Errorf("action %#x: got the status %#x, want NV_ERR_INVALID_OBJECT_HANDLE", action, params.Status)
		}
	}
	if got := len(host.requests) - before; got != 0 {
		t.Errorf("the host driver got %d requests that name a client that nvproxy does not know, want 0", got)
	}
}

// TestFreeClientOnOtherFileWithHost checks NV_ESC_RM_FREE of a client from
// its process on another file, when the host driver frees the client: the
// client is gone.
func TestFreeClientOnOtherFileWithHost(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	nvp := newTestClients().nvp
	var client *rootClient
	host := newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		// The requests that name the client wait during the free. They
		// are requests of other goroutines.
		if nr == nvgpu.NV_ESC_RM_FREE {
			unlocked := make(chan bool)
			go func() {
				ok := client.freeMu.TryRLock()
				if ok {
					client.freeMu.RUnlock()
				}
				unlocked <- ok
			}()
			if <-unlocked {
				t.Errorf("the client is not locked during the request to free it")
			}
		}
		return 0
	})
	h := nvgpu.Handle{Val: 0xc1d00001}
	file, otherFile := newTestFile(nvp), newTestFile(nvp)
	allocClient(t, p, file, h)
	client = nvp.knownClient(h)
	freeParams := nvgpu.NVOS00_PARAMETERS{HRoot: h, HObjectOld: h}
	if _, err := freeParams.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := rmFree(p.request(otherFile, nvgpu.NV_ESC_RM_FREE, nvgpu.SizeofNVOS00Parameters)); err != nil {
		t.Fatalf("rmFree(): %v", err)
	}
	if got := host.count(nvgpu.NV_ESC_RM_FREE); got != 1 {
		t.Fatalf("the host driver got %d requests to free, want 1", got)
	}
	client.freeMu.RLock()
	wasFreed := client.freed
	client.freeMu.RUnlock()
	if !wasFreed {
		t.Errorf("the client is not marked as freed")
	}
	if nvp.knownClient(h) != nil {
		t.Errorf("the client is known after the host driver freed it")
	}
}

// TestFreeClientRefusedWithHost checks NV_ESC_RM_FREE for a client that the
// host driver does not free: the client stays. A request from another
// process that does not hold the file of the client fails, and does not
// wait for the requests that use the client.
func TestFreeClientRefusedWithHost(t *testing.T) {
	tk := newTestKernel(t)
	p, q := tk.newProc("a", 1000), tk.newProc("b", 1000)
	nvp := newTestClients().nvp
	h := nvgpu.Handle{Val: 0xc1d00001}
	refuse := true
	host := newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		if nr == nvgpu.NV_ESC_RM_FREE && refuse {
			(*nvgpu.NVOS00_PARAMETERS)(arg).Status = nvgpu.NV_ERR_INVALID_CLIENT
		}
		return 0
	})
	file, otherFile := newTestFile(nvp), newTestFile(nvp)
	allocClient(t, p, file, h)
	client := nvp.knownClient(h)
	// free returns the status of NV_ESC_RM_FREE for the client, from proc
	// on the file fd.
	free := func(proc *testProc, fd *frontendFD) (uint32, error) {
		params := nvgpu.NVOS00_PARAMETERS{HRoot: h, HObjectOld: h}
		if _, err := params.CopyOut(proc.task, proc.addr); err != nil {
			return 0, err
		}
		if _, err := rmFree(proc.request(fd, nvgpu.NV_ESC_RM_FREE, nvgpu.SizeofNVOS00Parameters)); err != nil {
			return 0, err
		}
		_, err := params.CopyIn(proc.task, proc.addr)
		return params.Status, err
	}
	isFreed := func() bool {
		client.freeMu.RLock()
		defer client.freeMu.RUnlock()
		return client.freed
	}
	if status, err := free(p, file); err != nil || status != nvgpu.NV_ERR_INVALID_CLIENT {
		t.Errorf("a free that the host driver refuses: got the status %#x and the error %v, want NV_ERR_INVALID_CLIENT and nil", status, err)
	}
	if isFreed() || nvp.knownClient(h) != client {
		t.Errorf("the client is gone after a free that the host driver refused")
	}

	// A request that uses the client is in progress.
	client.freeMu.RLock()
	type result struct {
		status uint32
		err    error
	}
	done := make(chan result)
	go func() {
		status, err := free(q, otherFile)
		done <- result{status, err}
	}()
	select {
	case res := <-done:
		if res.err != nil || res.status != nvgpu.NV_ERR_INVALID_CLIENT {
			t.Errorf("a free from another process: got the status %#x and the error %v, want NV_ERR_INVALID_CLIENT and nil", res.status, res.err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("a free from another process waits for the requests that use the client")
	}
	client.freeMu.RUnlock()
	// nvproxy refuses a free from a process that cannot use the client.
	// The host driver does not get it.
	if got := host.count(nvgpu.NV_ESC_RM_FREE); got != 1 {
		t.Errorf("the host driver got %d requests to free, want 1", got)
	}
	if isFreed() || nvp.knownClient(h) != client {
		t.Errorf("the client is gone after a free on another file")
	}

	refuse = false
	if status, err := free(q, file); err != nil || status != nvgpu.NV_OK {
		t.Errorf("a free that the host driver accepts: got the status %#x and the error %v, want NV_OK and nil", status, err)
	}
	if !isFreed() || nvp.knownClient(h) != nil {
		t.Errorf("the client stays after the host driver freed it")
	}
}

// TestGPUGetPIDsEmptyWithHost checks that NV2080_CTRL_CMD_GPU_GET_PIDS
// gives no process of the list of the host driver when nvproxy has no list
// of its own.
func TestGPUGetPIDsEmptyWithHost(t *testing.T) {
	tk := newTestKernel(t)
	tc := newTestClients()
	a := newTestGPUUser(tk, tc, 0xc1d00001)
	// A process uses the GPU with the device instance 0, which is not
	// the GPU of the requests.
	other := tc.add(nvgpu.Handle{Val: 0xc1d00002}, tk.newProc("a", 0).identity())
	tc.addDevice(other, nvgpu.Handle{Val: testHDevice}, 0, true)
	tc.addClass(other, nvgpu.Handle{Val: testHSubdevice}, nvgpu.NV20_SUBDEVICE_0, nvgpu.Handle{Val: testHDevice})
	newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
		ctrlParams := (*nvgpu.NV2080_CTRL_GPU_GET_PIDS_PARAMS)(hostPtr(&ioctlParams.Params))
		ctrlParams.PIDTblCount = 2
		ctrlParams.PIDTbl[0], ctrlParams.PIDTbl[1] = uint32(unix.Getpid()), uint32(unix.Getpid())
		return 0
	})
	p := a.proc
	for _, test := range []struct {
		name    string
		idType  uint32
		hObject nvgpu.Handle
	}{
		{"an ID type other than a class", nvgpu.NV2080_CTRL_GPU_GET_PIDS_ID_TYPE_CLASS + 1, nvgpu.Handle{Val: testHSubdevice}},
		{"an object that is not below a device", nvgpu.NV2080_CTRL_GPU_GET_PIDS_ID_TYPE_CLASS, a.hClient},
	} {
		ctrlParams := nvgpu.NV2080_CTRL_GPU_GET_PIDS_PARAMS{IDType: test.idType, ID: nvgpu.NV20_SUBDEVICE_0}
		ctrlAddr := p.mmap(t, uint64(hostarch.Addr(ctrlParams.SizeBytes()).MustRoundUp()))
		if _, err := ctrlParams.CopyOut(p.task, ctrlAddr); err != nil {
			t.Fatalf("copying out the control parameters: %v", err)
		}
		ioctlParams := nvgpu.NVOS54_PARAMETERS{HClient: a.hClient, HObject: test.hObject, Cmd: nvgpu.NV2080_CTRL_CMD_GPU_GET_PIDS, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(ctrlParams.SizeBytes())}
		if _, err := ioctlParams.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := ctrlSubdevGPUGetPIDs(p.frontendState(tc.nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &ioctlParams); err != nil {
			t.Fatalf("%s: ctrlSubdevGPUGetPIDs(): %v", test.name, err)
		}
		var out nvgpu.NV2080_CTRL_GPU_GET_PIDS_PARAMS
		if _, err := out.CopyIn(p.task, ctrlAddr); err != nil {
			t.Fatalf("copying in the control parameters: %v", err)
		}
		if out.PIDTblCount != 0 || out.PIDTbl[0] != 0 || out.PIDTbl[1] != 0 {
			t.Errorf("%s: got %d processes, %v, want none", test.name, out.PIDTblCount, out.PIDTbl[:2])
		}
	}
}

// TestGPUGetPIDInfoZeroPIDWithHost checks that the host driver gets the
// process ID 0 of NV2080_CTRL_CMD_GPU_GET_PID_INFO as it is, and not the
// process ID of the sentry.
func TestGPUGetPIDInfoZeroPIDWithHost(t *testing.T) {
	tk := newTestKernel(t)
	tc := newTestClients()
	tc.nvp.version = nvconf.NewDriverVersion(590, 48, 1)
	a := newTestGPUUser(tk, tc, 0xc1d00001)
	var hostPIDs []uint32
	newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
		ctrlParams := (*nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_PARAMS)(hostPtr(&ioctlParams.Params))
		for i := range ctrlParams.PIDInfoList[:ctrlParams.PIDInfoListCount] {
			hostPIDs = append(hostPIDs, ctrlParams.PIDInfoList[i].PID)
		}
		return 0
	})
	p := a.proc
	pid := p.pidIn(p.task.PIDNamespace())
	var ctrlParams nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_PARAMS
	ctrlParams.PIDInfoListCount = 2
	ctrlParams.PIDInfoList[1].PID = pid
	ctrlAddr := p.mmap(t, uint64(hostarch.Addr(ctrlParams.SizeBytes()).MustRoundUp()))
	if _, err := ctrlParams.CopyOut(p.task, ctrlAddr); err != nil {
		t.Fatalf("copying out the control parameters: %v", err)
	}
	ioctlParams := nvgpu.NVOS54_PARAMETERS{HClient: a.hClient, HObject: nvgpu.Handle{Val: testHSubdevice}, Cmd: nvgpu.NV2080_CTRL_CMD_GPU_GET_PID_INFO, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(ctrlParams.SizeBytes())}
	if _, err := ioctlParams.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := ctrlSubdevGPUGetPIDInfo(p.frontendState(tc.nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &ioctlParams); err != nil {
		t.Fatalf("ctrlSubdevGPUGetPIDInfo(): %v", err)
	}
	if want := []uint32{0, uint32(unix.Getpid())}; !slices.Equal(hostPIDs, want) {
		t.Errorf("the host driver got the process IDs %v, want %v", hostPIDs, want)
	}
	var out nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_PARAMS
	if _, err := out.CopyIn(p.task, ctrlAddr); err != nil {
		t.Fatalf("copying in the control parameters: %v", err)
	}
	if got, want := []uint32{out.PIDInfoList[0].PID, out.PIDInfoList[1].PID}, []uint32{0, pid}; !slices.Equal(got, want) {
		t.Errorf("the answer has the process IDs %v, want %v", got, want)
	}
}

// TestDebuggerSessionBindsClient checks that a debugger session for an
// object of another client runs only with the client that passed the check
// of the share policies, and records that client.
func TestDebuggerSessionBindsClient(t *testing.T) {
	procs := newTestSiteProcs(t)
	var (
		hApp      = nvgpu.Handle{Val: 0xc1d00001}
		hDebugger = nvgpu.Handle{Val: 0xc1d00002}
		hObject   = nvgpu.Handle{Val: 0x5c000001}
		hSession  = nvgpu.Handle{Val: 0x5c000100}
	)
	clients := newTestClients()
	app := clients.add(hApp, procs.owner.identity())
	clients.addObject(app, hObject, hApp)
	clients.share(app, hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDebug, nvgpu.Handle{}))
	p := procs.otherUser
	debugger := clients.add(hDebugger, p.identity())
	host := newTestHost(t, nil)
	allocParams := nvgpu.NV83DE_ALLOC_PARAMETERS{HAppClient: hApp, HClass3DObject: hObject}
	allocAddr := p.addr + 0x100
	if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
		t.Fatalf("copying out the allocation parameters: %v", err)
	}
	params := nvgpu.NVOS64_PARAMETERS{HRoot: hDebugger, HObjectParent: hDebugger, HObjectNew: hSession, HClass: nvgpu.GT200_DEBUGGER, PAllocParms: nvgpu.P64(allocAddr), ParamsSize: uint32(allocParams.SizeBytes())}
	fi := p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
	if _, err := rmAllocSMDebuggerSession(fi, &params, true /* isNVOS64 */); err != nil {
		t.Fatalf("rmAllocSMDebuggerSession(): %v", err)
	}
	if got := host.count(nvgpu.NV_ESC_RM_ALLOC); got != 1 {
		t.Fatalf("the host driver got %d allocations, want 1", got)
	}
	bound := false
	for _, check := range fi.clientsToLock {
		if check.handle == hApp {
			bound = check.id == app.id
		}
	}
	if !bound {
		t.Errorf("the request does not require the client that passed the check: %+v", fi.clientsToLock)
	}
	o := debugger.resources[hSession]
	if o == nil {
		t.Fatalf("the session is not recorded")
	}
	session, ok := o.impl.(*rmAllocObject)
	if !ok {
		t.Fatalf("the session is recorded with the type %T, want *rmAllocObject", o.impl)
	}
	if want := []clientRef{{handle: hApp, id: app.id}}; !slices.Equal(session.otherClients, want) {
		t.Errorf("the session records the clients %+v, want %+v", session.otherClients, want)
	}
}

// TestDebuggerSessionUnknownClient checks that a debugger session that
// names a client that does not exist fails before the host driver gets it.
func TestDebuggerSessionUnknownClient(t *testing.T) {
	procs := newTestSiteProcs(t)
	var (
		hDebugger = nvgpu.Handle{Val: 0xc1d00002}
		hUnknown  = nvgpu.Handle{Val: 0xc1d000ff}
	)
	clients := newTestClients()
	p := procs.owner
	clients.add(hDebugger, p.identity())
	host := newTestHost(t, nil)
	allocParams := nvgpu.NV83DE_ALLOC_PARAMETERS{HAppClient: hUnknown, HClass3DObject: nvgpu.Handle{Val: 0x5c000001}}
	allocAddr := p.addr + 0x100
	if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
		t.Fatalf("copying out the allocation parameters: %v", err)
	}
	params := nvgpu.NVOS64_PARAMETERS{HRoot: hDebugger, HObjectParent: hDebugger, HObjectNew: nvgpu.Handle{Val: 0x5c000100}, HClass: nvgpu.GT200_DEBUGGER, PAllocParms: nvgpu.P64(allocAddr), ParamsSize: uint32(allocParams.SizeBytes()), Status: testStatusNotSent}
	fi := p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
	if _, err := rmAllocSMDebuggerSession(fi, &params, true /* isNVOS64 */); err != nil {
		t.Fatalf("rmAllocSMDebuggerSession(): %v", err)
	}
	var out nvgpu.NVOS64_PARAMETERS
	if _, err := out.CopyIn(p.task, p.addr); err != nil {
		t.Fatalf("copying in the ioctl parameters: %v", err)
	}
	if out.Status != nvgpu.NV_ERR_INVALID_CLIENT {
		t.Errorf("got the status %#x, want NV_ERR_INVALID_CLIENT", out.Status)
	}
	if got := len(host.requests); got != 0 {
		t.Errorf("the host driver got %d requests, want 0", got)
	}
	// The check of the client refuses the request, before the request
	// asks for the locks of two clients.
	if fi.objsWith.Val != nvgpu.NV01_NULL_OBJECT {
		t.Errorf("the request asks for the lock of the client %v, want none", fi.objsWith)
	}
}

// TestDebuggerSessionObjectWaits checks that the object of another client
// that a debugger session names stays the checked one during the request
// to the host driver. The owner frees the object and uses its handle for an
// object without the right to debug it. The change must wait for the
// request. The test runs for both orders of the two client handles.
func TestDebuggerSessionObjectWaits(t *testing.T) {
	procs := newTestSiteProcs(t)
	var (
		hObject  = nvgpu.Handle{Val: 0x5c000001}
		hSession = nvgpu.Handle{Val: 0x5c000100}
	)
	for _, tc := range []struct {
		name            string
		hApp, hDebugger nvgpu.Handle
	}{
		{"application client first", nvgpu.Handle{Val: 0xc1d00001}, nvgpu.Handle{Val: 0xc1d00002}},
		{"debugger client first", nvgpu.Handle{Val: 0xc1d00002}, nvgpu.Handle{Val: 0xc1d00001}},
	} {
		clients := newTestClients()
		nvp := clients.nvp
		app := clients.add(tc.hApp, procs.owner.identity())
		clients.addObject(app, hObject, tc.hApp)
		clients.share(app, hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDebug, nvgpu.Handle{}))
		p := procs.otherUser
		debugger := clients.add(tc.hDebugger, p.identity())
		var changed atomicbitops.Bool
		early := false
		done := make(chan struct{})
		hostCalls := 0
		newTestHost(t, func(_ int32, nr uint32, _ unsafe.Pointer) unix.Errno {
			if nr != nvgpu.NV_ESC_RM_ALLOC {
				return 0
			}
			if hostCalls++; hostCalls > 1 {
				t.Errorf("%s: the host driver got %d allocations, want 1", tc.name, hostCalls)
				return 0
			}
			go func() {
				defer close(done)
				// These are the steps of NV_ESC_RM_FREE and NV_ESC_RM_ALLOC.
				c, unlock := nvp.getClientWithLock(context.Background(), tc.hApp)
				if c == nil {
					return
				}
				releases := nvp.objFree(context.Background(), c, hObject)
				nvp.objAdd(context.Background(), c, hObject, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, tc.hApp)
				changed.Store(true)
				unlock()
				for _, release := range releases {
					release()
				}
			}()
			select {
			case <-done:
			case <-time.After(200 * time.Millisecond):
			}
			early = changed.Load()
			return 0
		})
		alloc := func(h nvgpu.Handle) uint32 {
			allocParams := nvgpu.NV83DE_ALLOC_PARAMETERS{HAppClient: tc.hApp, HClass3DObject: hObject}
			allocAddr := p.addr + 0x100
			if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
				t.Fatalf("copying out the allocation parameters: %v", err)
			}
			params := nvgpu.NVOS64_PARAMETERS{HRoot: tc.hDebugger, HObjectParent: tc.hDebugger, HObjectNew: h, HClass: nvgpu.GT200_DEBUGGER, PAllocParms: nvgpu.P64(allocAddr), ParamsSize: uint32(allocParams.SizeBytes())}
			if _, err := params.CopyOut(p.task, p.addr); err != nil {
				t.Fatalf("copying out the ioctl parameters: %v", err)
			}
			fi := p.frontendState(nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
			if _, err := rmAllocSMDebuggerSession(fi, &params, true /* isNVOS64 */); err != nil {
				t.Fatalf("%s: rmAllocSMDebuggerSession(): %v", tc.name, err)
			}
			var out nvgpu.NVOS64_PARAMETERS
			if _, err := out.CopyIn(p.task, p.addr); err != nil {
				t.Fatalf("copying in the ioctl parameters: %v", err)
			}
			return out.Status
		}
		if status := alloc(hSession); status != nvgpu.NV_OK {
			t.Fatalf("%s: got the status %#x, want NV_OK", tc.name, status)
		}
		if early {
			t.Errorf("%s: the object changed during the request to the host driver", tc.name)
		}
		<-done
		if !changed.Load() {
			t.Fatalf("%s: the object did not change after the request", tc.name)
		}
		unlocked := func(when string) {
			t.Helper()
			for _, c := range []*rootClient{app, debugger} {
				if !c.objsMu.mu.TryLock() {
					t.Fatalf("%s: objsMu of the client %v is locked after the %s", tc.name, c.handle, when)
				}
				c.objsMu.mu.Unlock()
			}
		}
		unlocked("request")
		// The handle now names an object without the right.
		if status := alloc(nvgpu.Handle{Val: 0x5c000101}); status != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
			t.Errorf("%s: after the change: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", tc.name, status)
		}
		unlocked("refused request")
	}
}

// TestRefusedRequestDoesNotWait checks a request to duplicate or to debug
// an object of another client. A request without the right must fail
// without a wait for the objsMu of its own client, so it does not hold the
// objsMu of the other client during such a wait. A request with the right
// holds the objsMu of both clients during the request to the host driver.
// The test runs for both orders of the two client handles.
func TestRefusedRequestDoesNotWait(t *testing.T) {
	procs := newTestSiteProcs(t)
	var (
		hObject  = nvgpu.Handle{Val: 0x5c000001}
		hNew     = nvgpu.Handle{Val: 0x5c000100}
		hSession = nvgpu.Handle{Val: 0x5c000101}
	)
	for _, tc := range []struct {
		name            string
		hOwner, hSecond nvgpu.Handle
	}{
		{"owner client first", nvgpu.Handle{Val: 0xc1d00001}, nvgpu.Handle{Val: 0xc1d00002}},
		{"owner client second", nvgpu.Handle{Val: 0xc1d00002}, nvgpu.Handle{Val: 0xc1d00001}},
	} {
		clients := newTestClients()
		nvp := clients.nvp
		owner := clients.add(tc.hOwner, procs.owner.identity())
		clients.addObject(owner, hObject, tc.hOwner)
		p := procs.otherUser
		second := clients.add(tc.hSecond, p.identity())
		// locked asks on another goroutine, because the goroutine of the
		// request can have the lock.
		locked := func(c *rootClient) bool {
			res := make(chan bool)
			go func() {
				ok := c.objsMu.mu.TryLock()
				if ok {
					c.objsMu.mu.Unlock()
				}
				res <- !ok
			}()
			return <-res
		}
		hostCalls, bothLocked := 0, false
		newTestHost(t, func(_ int32, nr uint32, _ unsafe.Pointer) unix.Errno {
			if nr == nvgpu.NV_ESC_RM_DUP_OBJECT || nr == nvgpu.NV_ESC_RM_ALLOC {
				hostCalls++
				bothLocked = locked(owner) && locked(second)
			}
			return 0
		})
		// The requests report errors with t.Errorf, because they also run
		// on another goroutine.
		dup := func() uint32 {
			params := nvgpu.NVOS55_PARAMETERS{HClient: tc.hSecond, HParent: tc.hSecond, HObject: hNew, HClientSrc: tc.hOwner, HObjectSrc: hObject}
			if _, err := params.CopyOut(p.task, p.addr); err != nil {
				t.Errorf("copying out the ioctl parameters: %v", err)
			}
			if _, err := rmDupObject(p.frontendState(nvp, nvgpu.NV_ESC_RM_DUP_OBJECT, nvgpu.SizeofNVOS55Parameters)); err != nil {
				t.Errorf("%s: rmDupObject(): %v", tc.name, err)
			}
			if _, err := params.CopyIn(p.task, p.addr); err != nil {
				t.Errorf("copying in the ioctl parameters: %v", err)
			}
			return params.Status
		}
		debug := func() uint32 {
			allocParams := nvgpu.NV83DE_ALLOC_PARAMETERS{HAppClient: tc.hOwner, HClass3DObject: hObject}
			allocAddr := p.addr + 0x100
			if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
				t.Errorf("copying out the allocation parameters: %v", err)
			}
			params := nvgpu.NVOS64_PARAMETERS{HRoot: tc.hSecond, HObjectParent: tc.hSecond, HObjectNew: hSession, HClass: nvgpu.GT200_DEBUGGER, PAllocParms: nvgpu.P64(allocAddr), ParamsSize: uint32(allocParams.SizeBytes())}
			if _, err := params.CopyOut(p.task, p.addr); err != nil {
				t.Errorf("copying out the ioctl parameters: %v", err)
			}
			fi := p.frontendState(nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
			if _, err := rmAllocSMDebuggerSession(fi, &params, true /* isNVOS64 */); err != nil {
				t.Errorf("%s: rmAllocSMDebuggerSession(): %v", tc.name, err)
			}
			var out nvgpu.NVOS64_PARAMETERS
			if _, err := out.CopyIn(p.task, p.addr); err != nil {
				t.Errorf("copying in the ioctl parameters: %v", err)
			}
			return out.Status
		}
		requests := []struct {
			name    string
			request func() uint32
		}{{"duplicate", dup}, {"debugger session", debug}}
		for _, r := range requests {
			// The client of the request is locked, as during another
			// request of its process.
			second.objsMu.Lock()
			done := make(chan uint32, 1)
			go func() { done <- r.request() }()
			select {
			case status := <-done:
				if status != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
					t.Errorf("%s, %s without the right: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", tc.name, r.name, status)
				}
			case <-time.After(2 * time.Second):
				t.Errorf("%s, %s without the right: the request waits for the objsMu of its client, and the objsMu of the other client is locked: %t", tc.name, r.name, locked(owner))
				second.objsMu.Unlock()
				<-done
				second.objsMu.Lock()
			}
			if locked(owner) {
				t.Errorf("%s, %s without the right: objsMu of the other client is locked after the request", tc.name, r.name)
			}
			second.objsMu.Unlock()
		}
		if hostCalls != 0 {
			t.Errorf("%s: the host driver got %d requests without the right, want 0", tc.name, hostCalls)
		}
		clients.share(owner, hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup|testRightDebug, nvgpu.Handle{}))
		for i, r := range requests {
			bothLocked = false
			if status := r.request(); status != nvgpu.NV_OK {
				t.Errorf("%s, %s with the right: got the status %#x, want NV_OK", tc.name, r.name, status)
			}
			if hostCalls != i+1 || !bothLocked {
				t.Errorf("%s, %s with the right: the host driver got %d requests, and both clients were locked during the last: %t, want %d and true", tc.name, r.name, hostCalls, bothLocked, i+1)
			}
			if locked(owner) || locked(second) {
				t.Errorf("%s, %s with the right: a client is locked after the request", tc.name, r.name)
			}
		}
		// A check that fails only with both clients locked leaves no lock.
		calls := 0
		fi := p.frontendState(nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
		c, _, status := fi.lockRequestClientWith(tc.hSecond, tc.hOwner, func(_, _ *rootClient) uint32 {
			if calls++; calls == 2 {
				return nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
			}
			return nvgpu.NV_OK
		})
		if c != nil || status != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS || calls != 2 {
			t.Errorf("%s, a check that fails the second time: got a client: %t, the status %#x and %d calls, want false, NV_ERR_INSUFFICIENT_PERMISSIONS and 2", tc.name, c != nil, status, calls)
		}
		if locked(owner) || locked(second) {
			t.Errorf("%s, a check that fails the second time: a client is locked after it", tc.name)
		}
	}
}

// testCloser records a call of Close.
type testCloser struct {
	closed bool
}

// Close implements io.Closer.Close.
func (c *testCloser) Close() error {
	c.closed = true
	return nil
}

// TestRegisteredFileReferences checks that a registered file keeps the
// control file open until it is closed itself, and that
// registerFDOnHost gives the host driver the host files of both.
func TestRegisteredFileReferences(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	nvp := newTestClients().nvp
	var got []int32
	newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		if nr == nvgpu.NV_ESC_REGISTER_FD {
			got = append(got, fd, (*nvgpu.IoctlRegisterFD)(arg).CtlFD)
		}
		return 0
	})
	ctl := tk.newFrontendFile(nvp, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE, nil)
	dev := tk.newFrontendFile(nvp, 0, nil)
	ctlNum, err := p.task.FDTable().NewFD(p.task, 0, &ctl.vfsfd, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(): %v", err)
	}
	refs := ctl.vfsfd.ReadRefs()
	params := nvgpu.IoctlRegisterFD{CtlFD: ctlNum}
	if _, err := params.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := frontendRegisterFD(p.request(dev, nvgpu.NV_ESC_REGISTER_FD, nvgpu.SizeofIoctlRegisterFD)); err != nil {
		t.Fatalf("frontendRegisterFD(): %v", err)
	}
	if got := ctl.vfsfd.ReadRefs(); got != refs+1 {
		t.Errorf("the control file has %d references after the registration, want %d", got, refs+1)
	}

	// The control file is released first. Its host file must stay open.
	closer := &testCloser{}
	ctl.memmapFile.MmapFileRefs.Closer = closer
	ctl.memmapFile.MappableRelease()
	if closer.closed {
		t.Fatalf("the control file is closed while a file is registered to it")
	}
	dev.memmapFile.nvp = nvp
	if err := dev.memmapFile.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	if !closer.closed {
		t.Errorf("the control file is not closed after the registered file is closed")
	}
	if dev.memmapFile.ctlFD != nil {
		t.Errorf("the closed file keeps the registration")
	}

	got = nil
	if err := registerFDOnHost(7, 8); err != nil {
		t.Fatalf("registerFDOnHost(): %v", err)
	}
	if want := []int32{7, 8}; !slices.Equal(got, want) {
		t.Errorf("the host driver got the files %v, want %v", got, want)
	}
}

// TestInheritedSharePolicyWithHost checks that
// NV0000_CTRL_CMD_CLIENT_SET_INHERITED_SHARE_POLICY changes the share
// policies of the objects of the client.
func TestInheritedSharePolicyWithHost(t *testing.T) {
	procs := newTestSiteProcs(t)
	clients := newTestClients()
	nvp := clients.nvp
	host := newTestHost(t, nil)
	var (
		hA      = nvgpu.Handle{Val: 0xc1d00001}
		hB      = nvgpu.Handle{Val: 0xc1d00002}
		hObject = nvgpu.Handle{Val: 0x5c000001}
	)
	a, b := procs.owner, procs.otherContainer
	fileA, fileB := newTestFile(nvp), newTestFile(nvp)
	allocClient(t, a, fileA, hA)
	allocClient(t, b, fileB, hB)
	clientA, clientB := nvp.knownClient(hA), nvp.knownClient(hB)
	if clientA == nil || clientB == nil {
		t.Fatalf("the clients are not recorded")
	}
	clients.addObject(clientA, hObject, hA)
	if clients.sharesRight(clientA, hObject, nvgpu.RS_ACCESS_DUP_OBJECT, clientB, clientB.owner) {
		t.Fatalf("the object is shared before the request")
	}
	set := func(size uint32) (uint32, error) {
		t.Helper()
		ctrlParams := nvgpu.NV0000_CTRL_CLIENT_SET_INHERITED_SHARE_POLICY_PARAMS{SharePolicy: *testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{})}
		ctrlAddr := a.addr + 0x100
		if _, err := ctrlParams.CopyOut(a.task, ctrlAddr); err != nil {
			t.Fatalf("copying out the control parameters: %v", err)
		}
		params := nvgpu.NVOS54_PARAMETERS{HClient: hA, HObject: hA, Cmd: nvgpu.NV0000_CTRL_CMD_CLIENT_SET_INHERITED_SHARE_POLICY, Params: nvgpu.P64(ctrlAddr), ParamsSize: size}
		if _, err := params.CopyOut(a.task, a.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		_, err := ctrlClientSetInheritedSharePolicy(a.request(fileA, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &params)
		if _, copyErr := params.CopyIn(a.task, a.addr); copyErr != nil {
			t.Fatalf("copying in the ioctl parameters: %v", copyErr)
		}
		return params.Status, err
	}
	size := uint32((*nvgpu.NV0000_CTRL_CLIENT_SET_INHERITED_SHARE_POLICY_PARAMS)(nil).SizeBytes())
	if _, err := set(size - 1); !errors.Is(err, linuxerr.EINVAL) {
		t.Errorf("parameters with the wrong size: got the error %v, want EINVAL", err)
	}
	if got := host.count(nvgpu.NV_ESC_RM_CONTROL); got != 0 {
		t.Errorf("the host driver got %d requests with the wrong size, want 0", got)
	}
	if status, err := set(size); err != nil || status != nvgpu.NV_OK {
		t.Fatalf("the request: got the error %v and the status %#x, want nil and NV_OK", err, status)
	}
	if !clients.sharesRight(clientA, hObject, nvgpu.RS_ACCESS_DUP_OBJECT, clientB, clientB.owner) {
		t.Errorf("the object is not shared after the request")
	}
}

// TestImportedObjectsWithHost checks that the objects that a client imports
// from a file are recorded below their parent, that a checkpoint accepts
// them, and that a restore drops them.
func TestImportedObjectsWithHost(t *testing.T) {
	procs := newTestGPUProcs(t)
	nvp := procs.nvp
	p := procs.holder
	var (
		hClient  = nvgpu.Handle{Val: 0xc1d00001}
		hDevice  = nvgpu.Handle{Val: 0x5c000001}
		hOne     = nvgpu.Handle{Val: 0x5c000010}
		hTwo     = nvgpu.Handle{Val: 0x5c000011}
		hSkipped = nvgpu.Handle{Val: 0x5c000012}
		hLoose   = nvgpu.Handle{Val: 0x5c000013}
		hDup     = nvgpu.Handle{Val: 0x5c000014}
		hOld     = nvgpu.Handle{Val: 0x5c000015}
		hKept    = nvgpu.Handle{Val: 0x5c000016}
		hFresh   = nvgpu.Handle{Val: 0x5c000017}
		hFails   = nvgpu.Handle{Val: 0x5c000018}
		hUnknown = nvgpu.Handle{Val: 0x5c0000ff}
	)
	// hostFDs are the file descriptors that the host driver got.
	var hostFDs []int32
	// The host driver fails an import that names hFails.
	host := newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		if nr != nvgpu.NV_ESC_RM_CONTROL {
			return 0
		}
		ioctlParams := (*nvgpu.NVOS54_PARAMETERS)(arg)
		if ioctlParams.Cmd == nvgpu.NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECTS_FROM_FD {
			ctrlParams := (*nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS)(hostPtr(&ioctlParams.Params))
			hostFDs = append(hostFDs, ctrlParams.FD)
			if ctrlParams.Objects[1] == hFails {
				ioctlParams.Status = nvgpu.NV_ERR_INVALID_ARGUMENT
			}
		}
		return 0
	})
	clients := &testClients{nvp: nvp}
	client := clients.add(hClient, p.identity())
	clients.addDevice(client, hDevice, testGPUA.deviceInstance, false)
	// The file descriptor 0 of the process is a frontend file.
	const importFD = 0
	run := func(cmd uint32, ctrlParams marshal.Marshallable, handler func(*frontendIoctlState, *nvgpu.NVOS54_PARAMETERS) (uintptr, error)) uint32 {
		t.Helper()
		ctrlAddr := p.mmap(t, uint64(hostarch.Addr(ctrlParams.SizeBytes()).MustRoundUp()))
		if _, err := ctrlParams.CopyOut(p.task, ctrlAddr); err != nil {
			t.Fatalf("copying out the control parameters: %v", err)
		}
		params := nvgpu.NVOS54_PARAMETERS{HClient: hClient, HObject: hClient, Cmd: cmd, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(ctrlParams.SizeBytes())}
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := handler(p.ctlState(nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &params); err != nil {
			t.Fatalf("control command %#x: %v", cmd, err)
		}
		if _, err := params.CopyIn(p.task, p.addr); err != nil {
			t.Fatalf("copying in the ioctl parameters: %v", err)
		}
		if _, err := ctrlParams.CopyIn(p.task, ctrlAddr); err != nil {
			t.Fatalf("copying in the control parameters: %v", err)
		}
		return params.Status
	}
	one := nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECT_FROM_FD_PARAMS{FD: importFD}
	one.Object.Type = 1 // NV0000_CTRL_OS_UNIX_EXPORT_OBJECT_TYPE_RM
	hostarch.ByteOrder.PutUint32(one.Object.Data[4:], hDevice.Val)
	hostarch.ByteOrder.PutUint32(one.Object.Data[8:], hOne.Val)
	if status := run(nvgpu.NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECT_FROM_FD, &one, ctrlImportFromFD[nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECT_FROM_FD_PARAMS]); status != nvgpu.NV_OK {
		t.Errorf("an import of one object: got the status %#x, want NV_OK", status)
	}
	many := nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS{FD: importFD, HParent: hDevice, NumObjects: 2}
	many.Objects[0], many.ObjectTypes[0] = hTwo, 1
	// The host driver had nothing to import for the second handle.
	many.Objects[1], many.ObjectTypes[1] = hSkipped, nvgpu.NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECT_TYPE_NONE
	many.Objects[2], many.ObjectTypes[2] = hSkipped, 1
	if status := run(nvgpu.NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECTS_FROM_FD, &many, ctrlImportFromFD[nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS]); status != nvgpu.NV_OK {
		t.Errorf("an import of two objects: got the status %#x, want NV_OK", status)
	}
	// The host driver gets the host file of the frontend file, which is
	// -1 here. The application gets its own file descriptor back.
	if !slices.Equal(hostFDs, []int32{-1}) || many.FD != importFD {
		t.Errorf("import: the host driver got the file descriptors %v and the application %d, want [-1] and %d", hostFDs, many.FD, importFD)
	}
	// nvproxy does not know the parent of this object.
	loose := nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS{FD: importFD, HParent: hUnknown, NumObjects: 1}
	loose.Objects[0], loose.ObjectTypes[0] = hLoose, 1
	if status := run(nvgpu.NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECTS_FROM_FD, &loose, ctrlImportFromFD[nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS]); status != nvgpu.NV_OK {
		t.Errorf("an import below an unknown parent: got the status %#x, want NV_OK", status)
	}
	// A file descriptor that is not open fails before a request to the
	// host driver.
	for _, tc := range []struct {
		name string
		fd   int32
	}{
		{"a file descriptor that is not open", 1000},
	} {
		bad := nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS{FD: tc.fd, HParent: hDevice, NumObjects: 1}
		bad.Objects[0], bad.ObjectTypes[0] = hFresh, 1
		ctrlAddr := p.mmap(t, uint64(hostarch.Addr(bad.SizeBytes()).MustRoundUp()))
		if _, err := bad.CopyOut(p.task, ctrlAddr); err != nil {
			t.Fatalf("copying out the control parameters: %v", err)
		}
		params := nvgpu.NVOS54_PARAMETERS{HClient: hClient, HObject: hClient, Cmd: nvgpu.NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECTS_FROM_FD, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(bad.SizeBytes())}
		requests := len(host.requests)
		if _, err := ctrlImportFromFD[nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS](p.ctlState(nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &params); !errors.Is(err, linuxerr.EINVAL) {
			t.Errorf("an import from %s: got the error %v, want EINVAL", tc.name, err)
		}
		if got := len(host.requests) - requests; got != 0 {
			t.Errorf("an import from %s: the host driver got %d requests, want 0", tc.name, got)
		}
	}

	client.objsMu.Lock()
	for _, h := range []nvgpu.Handle{hOne, hTwo} {
		if o := client.resources[h]; o == nil || o.parent != hDevice {
			t.Errorf("the imported object %v is not recorded below the device: %+v", h, o)
		}
	}
	for _, h := range []nvgpu.Handle{hSkipped, hLoose} {
		if _, ok := client.resources[h]; ok {
			t.Errorf("the handle %v is recorded", h)
		}
	}
	client.objsMu.Unlock()

	// If an import fails, the host driver can free the objects with the
	// handles of its list. nvproxy refuses an import that names an object
	// of the client or the client there, and the host driver does not get
	// it. hOld has memory of the application that the host driver uses.
	released := 0
	client.objsMu.Lock()
	nvp.objAdd(p.task, client, hOld, 0 /* c */, &testReleaseObject{released: &released}, hDevice)
	nvp.objAdd(p.task, client, hKept, 0 /* c */, &importedObject{}, hDevice)
	client.objsMu.Unlock()
	const importMany = nvgpu.NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECTS_FROM_FD
	for _, tc := range []struct {
		name string
		h    nvgpu.Handle
		want uint32
	}{
		{"an object of the client", hOld, nvgpu.NV_ERR_INSERT_DUPLICATE_NAME},
		{"the client", hClient, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE},
	} {
		// The handle is refused at each place in the list.
		for pos := 0; pos < 2; pos++ {
			named := nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS{FD: importFD, HParent: hDevice, NumObjects: 2}
			named.Objects[1-pos], named.ObjectTypes[1-pos] = hFresh, 1
			named.Objects[pos], named.ObjectTypes[pos] = tc.h, 1
			requests := len(host.requests)
			if got := run(importMany, &named, ctrlImportFromFD[nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS]); got != tc.want {
				t.Errorf("an import that names %s at the place %d: got the status %#x, want %#x", tc.name, pos, got, tc.want)
			}
			if got := len(host.requests) - requests; got != 0 {
				t.Errorf("an import that names %s at the place %d: the host driver got %d requests, want 0", tc.name, pos, got)
			}
		}
	}
	// Control parameters with a wrong size fail before the host driver
	// gets the request.
	{
		params := nvgpu.NVOS54_PARAMETERS{HClient: hClient, HObject: hClient, Cmd: importMany, Params: nvgpu.P64(p.addr + 0x100), ParamsSize: uint32((*nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS)(nil).SizeBytes()) - 1}
		requests := len(host.requests)
		if _, err := ctrlImportFromFD[nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS](p.ctlState(nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &params); !errors.Is(err, linuxerr.EINVAL) {
			t.Errorf("an import with a wrong size of the parameters: got the error %v, want EINVAL", err)
		}
		if got := len(host.requests) - requests; got != 0 {
			t.Errorf("an import with a wrong size of the parameters: the host driver got %d requests, want 0", got)
		}
	}
	// The host driver fails this import. It names no object of the client
	// in its list, so nvproxy keeps all its objects. The host driver can
	// free the object hFresh, which nvproxy does not know and which is
	// shared with all clients. Its share policies must not stay for a
	// later object with the handle.
	stranger := clients.add(nvgpu.Handle{Val: 0xc1d00002}, procIdentity{tg: testTG(), euid: 2000})
	clients.share(client, hFresh, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{}))
	if !clients.sharesRight(client, hFresh, nvgpu.RS_ACCESS_DUP_OBJECT, stranger, stranger.owner) {
		t.Fatalf("the object %v is not shared before the import", hFresh)
	}
	failed := nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS{FD: importFD, HParent: hDevice, NumObjects: 2}
	failed.Objects[0], failed.ObjectTypes[0] = hFresh, 1
	failed.Objects[1], failed.ObjectTypes[1] = hFails, 1
	failed.Objects[2], failed.ObjectTypes[2] = hKept, 1
	requests := len(host.requests)
	if got := run(importMany, &failed, ctrlImportFromFD[nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS]); got != nvgpu.NV_ERR_INVALID_ARGUMENT {
		t.Errorf("an import that the host driver fails: got the status %#x, want NV_ERR_INVALID_ARGUMENT", got)
	}
	if got := len(host.requests) - requests; got != 1 {
		t.Errorf("an import that the host driver fails: the host driver got %d requests, want 1", got)
	}
	client.objsMu.Lock()
	for _, h := range []nvgpu.Handle{hOld, hKept, hOne, hTwo, hDevice} {
		if _, ok := client.resources[h]; !ok {
			t.Errorf("the object %v is not recorded after the imports that failed", h)
		}
	}
	for _, h := range []nvgpu.Handle{hFresh, hFails} {
		if _, ok := client.resources[h]; ok {
			t.Errorf("the handle %v is recorded after an import that failed", h)
		}
	}
	client.objsMu.Unlock()
	if released != 0 {
		t.Errorf("the memory of the object %v was released %d times, want 0", hOld, released)
	}
	if clients.sharesRight(client, hFresh, nvgpu.RS_ACCESS_DUP_OBJECT, stranger, stranger.owner) {
		t.Errorf("the handle %v is shared after an import that failed", hFresh)
	}
	if nvp.knownClient(hClient) != client {
		t.Fatalf("the client is gone after an import that failed")
	}
	// The host driver does not free an object for the import of one
	// object, so that import can name an object of the client.
	again := one
	requests = len(host.requests)
	if status := run(nvgpu.NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECT_FROM_FD, &again, ctrlImportFromFD[nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECT_FROM_FD_PARAMS]); status != nvgpu.NV_OK {
		t.Errorf("an import of one object that names an object: got the status %#x, want NV_OK", status)
	}
	if got := len(host.requests) - requests; got != 1 {
		t.Errorf("an import of one object that names an object: the host driver got %d requests, want 1", got)
	}

	// The duplicate of an imported object.
	dup := nvgpu.NVOS55_PARAMETERS{HClient: hClient, HParent: hDevice, HObject: hDup, HClientSrc: hClient, HObjectSrc: hOne}
	if _, err := dup.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := rmDupObject(p.ctlState(nvp, nvgpu.NV_ESC_RM_DUP_OBJECT, nvgpu.SizeofNVOS55Parameters)); err != nil {
		t.Fatalf("rmDupObject(): %v", err)
	}
	client.objsMu.Lock()
	if o := client.resources[hDup]; o == nil {
		t.Errorf("the duplicate of an imported object is not recorded")
	} else if _, ok := o.impl.(*importedObject); !ok {
		t.Errorf("the duplicate of an imported object is recorded with the type %T, want *importedObject", o.impl)
	}
	client.objsMu.Unlock()

	// A context DMA for an imported object is not recorded: a restore
	// has no object to make it for.
	hCtxDMA := nvgpu.Handle{Val: 0x5c0000c0}
	ctxDMA := nvgpu.NVOS39_PARAMETERS{HObjectParent: hClient, HObjectNew: hCtxDMA, HMemory: hDup}
	if _, err := ctxDMA.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	requests = len(host.requests)
	if _, err := rmAllocContextDMA2(p.ctlState(nvp, nvgpu.NV_ESC_RM_ALLOC_CONTEXT_DMA2, nvgpu.SizeofNVOS39Parameters)); err != nil {
		t.Fatalf("rmAllocContextDMA2(): %v", err)
	}
	if got := len(host.requests) - requests; got != 1 {
		t.Errorf("a context DMA for an imported object: the host driver got %d requests, want 1", got)
	}
	client.objsMu.Lock()
	if _, ok := client.resources[hCtxDMA]; ok {
		t.Errorf("the context DMA for an imported object is recorded")
	}
	client.objsMu.Unlock()

	// The free of the object releases its memory.
	client.objsMu.Lock()
	releases := nvp.objFree(p.task, client, hOld)
	client.objsMu.Unlock()
	for _, release := range releases {
		release()
	}
	if released != 1 {
		t.Errorf("the memory of the object %v was released %d times after its free, want 1", hOld, released)
	}

	nvp.beforeSave()
	nvp.dropUnrestorableObjects(p.task)
	client.objsMu.Lock()
	defer client.objsMu.Unlock()
	for _, h := range []nvgpu.Handle{hOne, hTwo, hDup, hKept} {
		if _, ok := client.resources[h]; ok {
			t.Errorf("the imported object %v is recorded after a restore", h)
		}
	}
	if _, ok := client.resources[hDevice]; !ok {
		t.Errorf("the device is not recorded after a restore")
	}
}

// TestRequestClientSites checks requests that have no rule for a client in
// their parameters: each request in the list of the test is refused, before
// the host driver gets it, for a client of another file and process.
func TestRequestClientSites(t *testing.T) {
	Init()
	for version, entry := range abis {
		t.Run(version.String(), func(t *testing.T) {
			testRequestClientSites(t, entry.cons())
		})
	}
}

func testRequestClientSites(t *testing.T, abi *driverABI) {
	tk := newTestKernel(t)
	p, q := tk.newProc("a", 1000), tk.newProc("b", 1000)
	nvp := newTestClients().nvp
	nvp.capsEnabled = nvconf.ValidCapabilities
	nvp.abi = abi
	host := newTestHost(t, nil)
	var (
		h       = nvgpu.Handle{Val: 0xc1d00001}
		hObject = nvgpu.Handle{Val: 0x5c000001}
		hNew    = nvgpu.Handle{Val: 0x5c000002}
	)
	file, otherFile := newTestFile(nvp), newTestFile(nvp)
	allocClient(t, p, file, h)
	type params interface {
		marshal.Marshallable
		GetStatus() uint32
	}
	// Each process has a frontend file with the file descriptor 0.
	for _, proc := range []*testProc{p, q} {
		proc.install(t, tk.newFrontendFile(nvp, 0, nil))
	}
	const noMap = nvgpu.NVOS02_FLAGS_MAPPING_NO_MAP << nvgpu.NVOS02_FLAGS_MAPPING_SHIFT
	allocMemory := func(class nvgpu.ClassID) params {
		ioctlParams := &nvgpu.IoctlNVOS02ParametersWithFD{FD: 0}
		ioctlParams.Params = nvgpu.NVOS02_PARAMETERS{HRoot: h, HObjectParent: h, HObjectNew: hNew, HClass: class, Flags: noMap, Limit: uint64(hostarch.PageSize) - 1}
		return ioctlParams
	}
	heapControl := func(function uint32) params {
		ioctlParams := &nvgpu.NVOS32_PARAMETERS{HRoot: h, HObjectParent: h, Function: function}
		if function == nvgpu.NVOS32_FUNCTION_ALLOC_OS_DESCRIPTOR {
			*(*nvgpu.NVOS32AllocOsDesc)(unsafe.Pointer(&ioctlParams.Data)) = nvgpu.NVOS32AllocOsDesc{
				HMemory: hNew,
				Limit:   uint64(hostarch.PageSize) - 1,
			}
		}
		return ioctlParams
	}
	for _, tc := range []struct {
		name    string
		nr      uint32
		params  params
		handler func(fi *frontendIoctlState) (uintptr, error)
	}{
		{
			name:    "NV_ESC_RM_ALLOC",
			nr:      nvgpu.NV_ESC_RM_ALLOC,
			params:  &nvgpu.NVOS64_PARAMETERS{HRoot: h, HObjectParent: h, HObjectNew: hNew, HClass: nvgpu.NV01_MEMORY_VIRTUAL},
			handler: rmAlloc,
		},
		{
			name:    "NV_ESC_RM_ALLOC with the short parameters",
			nr:      nvgpu.NV_ESC_RM_ALLOC,
			params:  &nvgpu.NVOS21_PARAMETERS{HRoot: h, HObjectParent: h, HObjectNew: hNew, HClass: nvgpu.NV01_MEMORY_VIRTUAL},
			handler: rmAlloc,
		},
		{
			name:    "NV_ESC_RM_ALLOC_CONTEXT_DMA2",
			nr:      nvgpu.NV_ESC_RM_ALLOC_CONTEXT_DMA2,
			params:  &nvgpu.NVOS39_PARAMETERS{HObjectParent: h, HObjectNew: hNew, HMemory: hObject},
			handler: rmAllocContextDMA2,
		},
		{
			name:    "NV_ESC_RM_ALLOC_MEMORY, system memory",
			nr:      nvgpu.NV_ESC_RM_ALLOC_MEMORY,
			params:  allocMemory(nvgpu.NV01_MEMORY_SYSTEM),
			handler: rmAllocMemory,
		},
		{
			name:    "NV_ESC_RM_ALLOC_MEMORY, video memory",
			nr:      nvgpu.NV_ESC_RM_ALLOC_MEMORY,
			params:  allocMemory(nvgpu.NV01_MEMORY_LOCAL_USER),
			handler: rmAllocMemory,
		},
		{
			name:    "NV_ESC_RM_ALLOC_MEMORY, OS descriptor",
			nr:      nvgpu.NV_ESC_RM_ALLOC_MEMORY,
			params:  allocMemory(nvgpu.NV01_MEMORY_SYSTEM_OS_DESCRIPTOR),
			handler: rmAllocMemory,
		},
		{
			name:    "NV_ESC_RM_FREE",
			nr:      nvgpu.NV_ESC_RM_FREE,
			params:  &nvgpu.NVOS00_PARAMETERS{HRoot: h, HObjectParent: h, HObjectOld: hObject},
			handler: rmFree,
		},
		{
			name:    "NV_ESC_RM_DUP_OBJECT",
			nr:      nvgpu.NV_ESC_RM_DUP_OBJECT,
			params:  &nvgpu.NVOS55_PARAMETERS{HClient: h, HParent: h, HObject: hNew, HClientSrc: h, HObjectSrc: hObject},
			handler: rmDupObject,
		},
		{
			name:    "NV_ESC_RM_VID_HEAP_CONTROL, allocation",
			nr:      nvgpu.NV_ESC_RM_VID_HEAP_CONTROL,
			params:  heapControl(nvgpu.NVOS32_FUNCTION_ALLOC_SIZE),
			handler: rmVidHeapControl,
		},
		{
			name:    "NV_ESC_RM_VID_HEAP_CONTROL, OS descriptor",
			nr:      nvgpu.NV_ESC_RM_VID_HEAP_CONTROL,
			params:  heapControl(nvgpu.NVOS32_FUNCTION_ALLOC_OS_DESCRIPTOR),
			handler: rmVidHeapControlWithOSDescriptor,
		},
		{
			name:    "NV_ESC_RM_UNMAP_MEMORY_DMA",
			nr:      nvgpu.NV_ESC_RM_UNMAP_MEMORY_DMA,
			params:  &nvgpu.NVOS47_PARAMETERS{Client: h},
			handler: frontendIoctlSimple[nvgpu.NVOS47_PARAMETERS],
		},
		{
			name:    "NV_ESC_RM_IDLE_CHANNELS",
			nr:      nvgpu.NV_ESC_RM_IDLE_CHANNELS,
			params:  &nvgpu.NVOS30_PARAMETERS{Client: h},
			handler: rmIdleChannels,
		},
		{
			name:    "NV_ESC_RM_CONTROL",
			nr:      nvgpu.NV_ESC_RM_CONTROL,
			params:  &nvgpu.NVOS54_PARAMETERS{HClient: h, HObject: h, Cmd: nvgpu.RM_GSS_LEGACY_MASK | 1},
			handler: rmControl,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The answer to a request changes tc.params.
			orig := make([]byte, tc.params.SizeBytes())
			tc.params.MarshalBytes(orig)
			issue := func(proc *testProc, fd *frontendFD) (uint32, error) {
				t.Helper()
				tc.params.UnmarshalBytes(orig)
				// The allocation parameters and an OS descriptor are in the
				// memory of the process.
				switch ioctlParams := tc.params.(type) {
				case *nvgpu.NVOS64_PARAMETERS:
					ioctlParams.PAllocParms = nvgpu.P64(proc.addr)
				case *nvgpu.NVOS21_PARAMETERS:
					ioctlParams.PAllocParms = nvgpu.P64(proc.addr)
				case *nvgpu.IoctlNVOS02ParametersWithFD:
					ioctlParams.Params.PMemory = nvgpu.P64(proc.addr)
				case *nvgpu.NVOS32_PARAMETERS:
					if ioctlParams.Function == nvgpu.NVOS32_FUNCTION_ALLOC_OS_DESCRIPTOR {
						(*nvgpu.NVOS32AllocOsDesc)(unsafe.Pointer(&ioctlParams.Data)).Descriptor = nvgpu.P64(proc.addr)
					}
				}
				if _, err := tc.params.CopyOut(proc.task, proc.addr+0x800); err != nil {
					t.Fatalf("copying out the ioctl parameters: %v", err)
				}
				fi := proc.request(fd, tc.nr, uint32(tc.params.SizeBytes()))
				fi.ioctlParamsAddr += 0x800
				if _, err := tc.handler(fi); err != nil {
					return 0, err
				}
				if _, err := tc.params.CopyIn(proc.task, proc.addr+0x800); err != nil {
					t.Fatalf("copying in the ioctl parameters: %v", err)
				}
				return tc.params.GetStatus(), nil
			}
			before := len(host.requests)
			for _, from := range []struct {
				name string
				proc *testProc
				fd   *frontendFD
			}{
				{"another process on another file", q, otherFile},
				{"another process on a file of a GPU", q, tk.newFrontendFile(nvp, 0, nil)},
			} {
				if status, err := issue(from.proc, from.fd); err != nil || status != nvgpu.NV_ERR_INVALID_CLIENT {
					t.Errorf("%s: got the status %#x and the error %v, want NV_ERR_INVALID_CLIENT and nil", from.name, status, err)
				}
			}
			if got := len(host.requests) - before; got != 0 {
				t.Errorf("the host driver got %d requests for a client of another file, want 0", got)
			}
			if status, err := issue(p, file); err != nil || status != nvgpu.NV_OK {
				t.Errorf("the process of the client on its file: got the status %#x and the error %v, want NV_OK and nil", status, err)
			}
			if got := len(host.requests) - before; got != 1 {
				t.Errorf("the host driver got %d requests from the process of the client, want 1", got)
			}
		})
	}
}

// TestHeldClientFile checks that a request on another file can use a
// client if the FD table of the process holds the file of the client, as
// after fork(), and only then.
func TestHeldClientFile(t *testing.T) {
	tk := newTestKernel(t)
	owner, child, stranger := tk.newProc("a", 1000), tk.newProc("a", 1000), tk.newProc("b", 1000)
	nvp := newTestClients().nvp
	host := newTestHost(t, nil)
	h := nvgpu.Handle{Val: 0xc1d00001}
	const ctlMinor = nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE
	file := tk.newFrontendFile(nvp, ctlMinor, nil)
	allocClient(t, owner, file, h)
	fileNum, err := child.task.FDTable().NewFD(child.task, 0, &file.vfsfd, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(): %v", err)
	}
	// free issues NV_ESC_RM_FREE for an object of the client on a new
	// file, and returns its status.
	free := func(proc *testProc) uint32 {
		t.Helper()
		params := nvgpu.NVOS00_PARAMETERS{HRoot: h, HObjectParent: h, HObjectOld: nvgpu.Handle{Val: 0x5c000001}}
		if _, err := params.CopyOut(proc.task, proc.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		if _, err := rmFree(proc.request(tk.newFrontendFile(nvp, ctlMinor, nil), nvgpu.NV_ESC_RM_FREE, nvgpu.SizeofNVOS00Parameters)); err != nil {
			t.Fatalf("rmFree(): %v", err)
		}
		if _, err := params.CopyIn(proc.task, proc.addr); err != nil {
			t.Fatalf("copying in the ioctl parameters: %v", err)
		}
		return params.Status
	}
	owned := func(proc *testProc) bool {
		return proc.request(tk.newFrontendFile(nvp, ctlMinor, nil), nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters).checkClients(clientOwned, h)
	}
	if !owned(child) {
		t.Errorf("a process that holds the file of the client cannot name the client on another file")
	}
	if got := free(child); got != nvgpu.NV_OK {
		t.Errorf("a process that holds the file of the client: got the status %#x, want NV_OK", got)
	}
	if got := host.count(nvgpu.NV_ESC_RM_FREE); got != 1 {
		t.Errorf("the host driver got %d requests, want 1", got)
	}
	if owned(stranger) {
		t.Errorf("a process that does not hold the file of the client can name the client")
	}
	if got := free(stranger); got != nvgpu.NV_ERR_INVALID_CLIENT {
		t.Errorf("a process that does not hold the file of the client: got the status %#x, want NV_ERR_INVALID_CLIENT", got)
	}
	// A request that names two clients needs the files of both.
	h2 := nvgpu.Handle{Val: 0xc1d00002}
	file2 := tk.newFrontendFile(nvp, ctlMinor, nil)
	allocClient(t, owner, file2, h2)
	ownedBoth := func(proc *testProc, clients ...nvgpu.Handle) bool {
		return proc.request(tk.newFrontendFile(nvp, ctlMinor, nil), nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters).checkClients(clientOwned, clients...)
	}
	if ownedBoth(child, h, h2) || ownedBoth(child, h2, h) {
		t.Errorf("a process that holds the file of one of two clients can name both")
	}
	if !ownedBoth(child, h, h) {
		t.Errorf("a process that holds the file of the client cannot name the client twice")
	}
	file2Num, err := child.task.FDTable().NewFD(child.task, 0, &file2.vfsfd, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(): %v", err)
	}
	if !ownedBoth(child, h, h2) || !ownedBoth(child, h2, h, h2) {
		t.Errorf("a process that holds the files of two clients cannot name both")
	}
	child.task.FDTable().Remove(child.task, file2Num).DecRef(child.task)
	// A request reads the FD table once.
	early := child.request(tk.newFrontendFile(nvp, ctlMinor, nil), nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters)
	if !early.holdsFile(file) {
		t.Errorf("the FD table of the process does not hold the file of the client")
	}
	// The process closes the file.
	child.task.FDTable().Remove(child.task, fileNum).DecRef(child.task)
	if !early.holdsFile(file) {
		t.Errorf("a request read the FD table a second time")
	}
	if owned(child) {
		t.Errorf("a process that closed the file of the client can name the client")
	}
	if got := free(child); got != nvgpu.NV_ERR_INVALID_CLIENT {
		t.Errorf("a process that closed the file of the client: got the status %#x, want NV_ERR_INVALID_CLIENT", got)
	}
	if got := host.count(nvgpu.NV_ESC_RM_FREE); got != 1 {
		t.Errorf("the host driver got %d requests, want 1", got)
	}
}

// TestInheritedClientPolicyWithHost checks an inherited share policy for a
// client: it holds for that client and not for a later client with the
// same handle, and a policy that revokes is not checked against the
// clients of nvproxy.
func TestInheritedClientPolicyWithHost(t *testing.T) {
	procs := newTestSiteProcs(t)
	clients := newTestClients()
	nvp := clients.nvp
	host := newTestHost(t, nil)
	var (
		hA      = nvgpu.Handle{Val: 0xc1d00001}
		hB      = nvgpu.Handle{Val: 0xc1d00002}
		hObject = nvgpu.Handle{Val: 0x5c000001}
		unknown = nvgpu.Handle{Val: 0xc1d000ff}
	)
	a, b := procs.owner, procs.otherContainer
	fileA, fileB := newTestFile(nvp), newTestFile(nvp)
	allocClient(t, a, fileA, hA)
	allocClient(t, b, fileB, hB)
	clientA, clientB := nvp.knownClient(hA), nvp.knownClient(hB)
	clients.addObject(clientA, hObject, hA)
	// set returns the status of the request and true if the host driver
	// got it.
	var fi *frontendIoctlState
	set := func(action uint8, target nvgpu.Handle) (uint32, bool) {
		t.Helper()
		requests := len(host.requests)
		ctrlParams := nvgpu.NV0000_CTRL_CLIENT_SET_INHERITED_SHARE_POLICY_PARAMS{SharePolicy: *testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, action, testRightDup, target)}
		ctrlAddr := a.addr + 0x100
		if _, err := ctrlParams.CopyOut(a.task, ctrlAddr); err != nil {
			t.Fatalf("copying out the control parameters: %v", err)
		}
		params := nvgpu.NVOS54_PARAMETERS{HClient: hA, HObject: hA, Cmd: nvgpu.NV0000_CTRL_CMD_CLIENT_SET_INHERITED_SHARE_POLICY, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(ctrlParams.SizeBytes())}
		if _, err := params.CopyOut(a.task, a.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		fi = a.request(fileA, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters)
		if _, err := ctrlClientSetInheritedSharePolicy(fi, &params); err != nil {
			t.Fatalf("ctrlClientSetInheritedSharePolicy(): %v", err)
		}
		if _, err := params.CopyIn(a.task, a.addr); err != nil {
			t.Fatalf("copying in the ioctl parameters: %v", err)
		}
		return params.Status, len(host.requests) != requests
	}
	shared := func(dst *rootClient) bool {
		return clients.sharesRight(clientA, hObject, nvgpu.RS_ACCESS_DUP_OBJECT, dst, dst.owner)
	}
	if status, sent := set(0, hB); status != nvgpu.NV_OK || !sent {
		t.Fatalf("a policy for a client: got the status %#x and sent = %t, want NV_OK and true", status, sent)
	}
	if !shared(clientB) {
		t.Errorf("the object is not shared with the client of the policy")
	}

	// The request is refused if the client of the request is one that
	// the request cannot use when the handler locks it: a client of
	// another process and file can have the handle after the first check.
	setClient := func(h nvgpu.Handle, client *rootClient) {
		nvp.clientsMu.Lock()
		nvp.clients[h] = client
		nvp.clientsMu.Unlock()
	}
	setClient(hA, clientB)
	if unlock, ok := nvp.lockClients(fi.clientsToLock); ok {
		unlock()
		t.Errorf("the request can run with a client of another process and file that has the handle of its client")
	}
	setClient(hA, clientA)
	if unlock, ok := nvp.lockClients(fi.clientsToLock); !ok {
		t.Errorf("the request cannot run with its client")
	} else {
		unlock()
	}

	// The client is freed and its handle is used again.
	free := nvgpu.NVOS00_PARAMETERS{HRoot: hB, HObjectOld: hB}
	if _, err := free.CopyOut(b.task, b.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := rmFree(b.request(fileB, nvgpu.NV_ESC_RM_FREE, nvgpu.SizeofNVOS00Parameters)); err != nil {
		t.Fatalf("rmFree(): %v", err)
	}
	allocClient(t, b, fileB, hB)
	later := nvp.knownClient(hB)
	if later == nil || later == clientB {
		t.Fatalf("the handle has the client %p after the first client %p was freed", later, clientB)
	}
	if shared(later) {
		t.Errorf("the object is shared with a later client that has the handle of the policy")
	}

	// A policy that revokes.
	if status, sent := set(0, hB); status != nvgpu.NV_OK || !sent || !shared(later) {
		t.Fatalf("a policy for the later client: got the status %#x, sent = %t and shared = %t, want NV_OK, true and true", status, sent, shared(later))
	}
	if status, sent := set(nvgpu.RS_SHARE_ACTION_FLAG_REVOKE, hB); status != nvgpu.NV_OK || !sent {
		t.Errorf("a policy that revokes: got the status %#x and sent = %t, want NV_OK and true", status, sent)
	}
	if shared(later) {
		t.Errorf("the object is shared after the policy was revoked")
	}
	if status, sent := set(nvgpu.RS_SHARE_ACTION_FLAG_REVOKE, unknown); status != nvgpu.NV_OK || !sent {
		t.Errorf("a policy that revokes from a client that nvproxy does not know: got the status %#x and sent = %t, want NV_OK and true", status, sent)
	}
	if status, sent := set(0, unknown); status != nvgpu.NV_ERR_INVALID_OBJECT_HANDLE || sent {
		t.Errorf("a policy for a client that nvproxy does not know: got the status %#x and sent = %t, want NV_ERR_INVALID_OBJECT_HANDLE and false", status, sent)
	}
}

// TestOtherClientsRecorded checks the clients and the dependencies that
// the allocations of a debugger session and of a profiler record.
func TestOtherClientsRecorded(t *testing.T) {
	procs := newTestSiteProcs(t)
	var (
		hApp     = nvgpu.Handle{Val: 0xc1d00001}
		hOwn     = nvgpu.Handle{Val: 0xc1d00002}
		hObject  = nvgpu.Handle{Val: 0x5c000001}
		hSession = nvgpu.Handle{Val: 0x5c000100}
		hProf    = nvgpu.Handle{Val: 0x5c000101}

		hNullSession = nvgpu.Handle{Val: 0x5c000102}
	)
	clients := newTestClients()
	app := clients.add(hApp, procs.owner.identity())
	p := procs.sameUser
	own := clients.add(hOwn, p.identity())
	clients.addObject(own, hObject, hOwn)
	host := newTestHost(t, nil)
	alloc := func(class nvgpu.ClassID, hNew nvgpu.Handle, allocParams marshal.Marshallable, handler func(*frontendIoctlState, *nvgpu.NVOS64_PARAMETERS, bool) (uintptr, error)) *object {
		t.Helper()
		allocAddr := p.addr + 0x100
		if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
			t.Fatalf("copying out the allocation parameters: %v", err)
		}
		params := nvgpu.NVOS64_PARAMETERS{HRoot: hOwn, HObjectParent: hOwn, HObjectNew: hNew, HClass: class, PAllocParms: nvgpu.P64(allocAddr), ParamsSize: uint32(allocParams.SizeBytes())}
		requests := len(host.requests)
		if _, err := handler(p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &params, true /* isNVOS64 */); err != nil {
			t.Fatalf("allocation of the class %v: %v", class, err)
		}
		if got := len(host.requests) - requests; got != 1 {
			t.Fatalf("allocation of the class %v: the host driver got %d requests, want 1", class, got)
		}
		own.objsMu.Lock()
		defer own.objsMu.Unlock()
		o := own.resources[hNew]
		if o == nil {
			t.Fatalf("the object of the class %v is not recorded", class)
		}
		return o
	}

	// A debugger session for an object of the client of the request
	// names no other client, and depends on the object.
	session := alloc(nvgpu.GT200_DEBUGGER, hSession, &nvgpu.NV83DE_ALLOC_PARAMETERS{HAppClient: hOwn, HClass3DObject: hObject}, rmAllocSMDebuggerSession)
	if others := session.impl.(*rmAllocObject).otherClients; len(others) != 0 {
		t.Errorf("the session records the clients %+v, want none", others)
	}
	own.objsMu.Lock()
	_, dep := session.deps[own.resources[hObject]]
	own.objsMu.Unlock()
	if !dep {
		t.Errorf("the session does not depend on the object that it debugs")
	}

	// A null hAppClient is the client of the request.
	null := alloc(nvgpu.GT200_DEBUGGER, hNullSession, &nvgpu.NV83DE_ALLOC_PARAMETERS{HClass3DObject: hObject}, rmAllocSMDebuggerSession)
	if others := null.impl.(*rmAllocObject).otherClients; len(others) != 0 {
		t.Errorf("the session with a null hAppClient records the clients %+v, want none", others)
	}
	own.objsMu.Lock()
	_, dep = null.deps[own.resources[hObject]]
	own.objsMu.Unlock()
	if !dep {
		t.Errorf("the session with a null hAppClient does not depend on the object that it debugs")
	}
	restored, sessions := false, 0
	for _, o := range clients.nvp.restoreOrder() {
		if o.client != own {
			continue
		}
		if o.handle == hObject {
			restored = true
		}
		if o.handle == hSession || o.handle == hNullSession {
			sessions++
			if !restored {
				t.Errorf("the restore order has the session %v before the object that it debugs", o.handle)
			}
		}
	}
	if !restored || sessions != 2 {
		t.Errorf("the restore order has the object: %t, and %d sessions, want true and 2", restored, sessions)
	}

	// A profiler for a client of another process of the user.
	profiler := alloc(nvgpu.MAXWELL_PROFILER_DEVICE, hProf, &nvgpu.NVB2CC_ALLOC_PARAMETERS{HClientTarget: hApp}, rmAllocProfilerDevice)
	if got, want := profiler.impl.(*rmAllocObject).otherClients, []clientRef{{handle: hApp, id: app.id}}; !slices.Equal(got, want) {
		t.Errorf("the profiler records the clients %+v, want %+v", got, want)
	}
}

// TestRegisterFDRefusedWithHost checks that a registration that the host
// driver refuses leaves no registration and no reference.
func TestRegisterFDRefusedWithHost(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	nvp := newTestClients().nvp
	newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		return unix.EINVAL
	})
	ctl := tk.newFrontendFile(nvp, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE, nil)
	dev := tk.newFrontendFile(nvp, 0, nil)
	ctlNum, err := p.task.FDTable().NewFD(p.task, 0, &ctl.vfsfd, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(): %v", err)
	}
	refs := ctl.vfsfd.ReadRefs()
	params := nvgpu.IoctlRegisterFD{CtlFD: ctlNum}
	if _, err := params.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := frontendRegisterFD(p.request(dev, nvgpu.NV_ESC_REGISTER_FD, nvgpu.SizeofIoctlRegisterFD)); !errors.Is(err, unix.EINVAL) {
		t.Errorf("got the error %v, want EINVAL of the host driver", err)
	}
	if got := ctl.vfsfd.ReadRefs(); got != refs {
		t.Errorf("the control file has %d references after the refusal, want %d", got, refs)
	}
	if dev.memmapFile.ctlFD != nil {
		t.Errorf("the registration is recorded after the refusal")
	}
}

// TestGPUGetPIDInfoLongListWithHost checks that
// NV2080_CTRL_CMD_GPU_GET_PID_INFO reads no entry after the end of the
// list if the count is larger than the list.
func TestGPUGetPIDInfoLongListWithHost(t *testing.T) {
	tk := newTestKernel(t)
	tc := newTestClients()
	a := newTestGPUUser(tk, tc, 0xc1d00001)
	host := newTestHost(t, nil)
	p := a.proc
	var ctrlParams nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_PARAMS
	ctrlParams.PIDInfoListCount = nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_MAX_COUNT + 1
	last := nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_MAX_COUNT - 1
	ctrlParams.PIDInfoList[last].PID = a.proc.pidIn(p.task.PIDNamespace())
	ctrlAddr := p.mmap(t, uint64(hostarch.Addr(ctrlParams.SizeBytes()).MustRoundUp()))
	if _, err := ctrlParams.CopyOut(p.task, ctrlAddr); err != nil {
		t.Fatalf("copying out the control parameters: %v", err)
	}
	ioctlParams := nvgpu.NVOS54_PARAMETERS{HClient: a.hClient, HObject: nvgpu.Handle{Val: testHSubdevice}, Cmd: nvgpu.NV2080_CTRL_CMD_GPU_GET_PID_INFO, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(ctrlParams.SizeBytes())}
	if _, err := ioctlParams.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := ctrlSubdevGPUGetPIDInfo(p.frontendState(tc.nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &ioctlParams); err != nil {
		t.Fatalf("ctrlSubdevGPUGetPIDInfo(): %v", err)
	}
	if got := host.count(nvgpu.NV_ESC_RM_CONTROL); got != 1 {
		t.Errorf("the host driver got %d requests, want 1", got)
	}
	var out nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_PARAMS
	if _, err := out.CopyIn(p.task, ctrlAddr); err != nil {
		t.Fatalf("copying in the control parameters: %v", err)
	}
	if got, want := out.PIDInfoList[last].PID, ctrlParams.PIDInfoList[last].PID; got != want {
		t.Errorf("the last entry has the process ID %d, want %d", got, want)
	}
}

// TestAllocRootClientParams checks that the allocation of a client copies
// the allocation parameters and the rights that the host driver wrote to
// the application, and keeps the addresses of the application.
func TestAllocRootClientParams(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	nvp := newTestClients().nvp
	var (
		hClient = nvgpu.Handle{Val: 0xc1d00001}
		hOut    = nvgpu.Handle{Val: 0xc1d00009}
		rights  = nvgpu.RS_ACCESS_MASK{Limbs: [nvgpu.SDK_RS_ACCESS_MAX_LIMBS]uint32{0x5}}
	)
	newTestHost(t, func(fd int32, nr uint32, arg unsafe.Pointer) unix.Errno {
		ioctlParams := (*nvgpu.NVOS64_PARAMETERS)(arg)
		*(*nvgpu.Handle)(hostPtr(&ioctlParams.PAllocParms)) = hOut
		*(*nvgpu.RS_ACCESS_MASK)(hostPtr(&ioctlParams.PRightsRequested)) = rights
		return 0
	})
	allocAddr, rightsAddr := p.addr+0x100, p.addr+0x200
	if _, err := hClient.CopyOut(p.task, allocAddr); err != nil {
		t.Fatalf("copying out the allocation parameters: %v", err)
	}
	var none nvgpu.RS_ACCESS_MASK
	if _, err := none.CopyOut(p.task, rightsAddr); err != nil {
		t.Fatalf("copying out the rights: %v", err)
	}
	params := nvgpu.NVOS64_PARAMETERS{HObjectNew: hClient, HClass: nvgpu.NV01_ROOT_CLIENT, PAllocParms: nvgpu.P64(allocAddr), PRightsRequested: nvgpu.P64(rightsAddr)}
	if _, err := params.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := rmAllocRootClient(p.request(newTestFile(nvp), nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &params, true /* isNVOS64 */); err != nil {
		t.Fatalf("rmAllocRootClient(): %v", err)
	}
	if nvp.knownClient(hClient) == nil {
		t.Fatalf("the client is not recorded")
	}
	var (
		gotParams nvgpu.NVOS64_PARAMETERS
		gotHandle nvgpu.Handle
		gotRights nvgpu.RS_ACCESS_MASK
	)
	if _, err := gotParams.CopyIn(p.task, p.addr); err != nil {
		t.Fatalf("copying in the ioctl parameters: %v", err)
	}
	if _, err := gotHandle.CopyIn(p.task, allocAddr); err != nil {
		t.Fatalf("copying in the allocation parameters: %v", err)
	}
	if _, err := gotRights.CopyIn(p.task, rightsAddr); err != nil {
		t.Fatalf("copying in the rights: %v", err)
	}
	if gotParams.PAllocParms != nvgpu.P64(allocAddr) || gotParams.PRightsRequested != nvgpu.P64(rightsAddr) {
		t.Errorf("the application got the addresses %#x and %#x, want %#x and %#x", gotParams.PAllocParms, gotParams.PRightsRequested, allocAddr, rightsAddr)
	}
	if gotHandle != hOut {
		t.Errorf("the application got the allocation parameters %v, want %v", gotHandle, hOut)
	}
	if gotRights != rights {
		t.Errorf("the application got the rights %+v, want %+v", gotRights, rights)
	}
}

// TestNewClientRecordedBeforeLock checks that a request that finds a new
// client in nvp.clients can lock it only after the client has its own
// object.
func TestNewClientRecordedBeforeLock(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	nvp := newTestClients().nvp
	newTestHost(t, nil)
	ctl := newTestFile(nvp)
	const clients = 20000
	var (
		next atomicbitops.Uint32
		bad  atomicbitops.Uint32
		done = make(chan struct{})
	)
	next.Store(0xc1d00000)
	// The goroutine ends also if the test fails.
	defer next.Store(0)
	go func() {
		defer close(done)
		for {
			h := nvgpu.Handle{Val: next.Load()}
			if h.Val == 0 {
				return
			}
			client := nvp.knownClient(h)
			if client == nil || !client.objsMu.mu.TryLock() {
				continue
			}
			if client.nvp != nvp || client.resources[h] != &client.object {
				bad.Add(1)
			}
			client.objsMu.mu.Unlock()
		}
	}()
	for i := uint32(0); i < clients; i++ {
		h := nvgpu.Handle{Val: 0xc1d00000 + i}
		next.Store(h.Val)
		if status := allocClient(t, p, ctl, h); status != nvgpu.NV_OK {
			t.Fatalf("allocation of the client %v: got the status %#x, want NV_OK", h, status)
		}
	}
	next.Store(0)
	<-done
	if n := bad.Load(); n != 0 {
		t.Errorf("%d clients could be locked before they were recorded", n)
	}
}

// setTestUVMHost replaces the host driver for UVM ioctls with answer until
// the test ends.
func setTestUVMHost(t *testing.T, answer func()) {
	prev := uvmHostIoctlFn
	uvmHostIoctlFn = func(int32, uint32, unsafe.Pointer) (uintptr, unix.Errno) {
		answer()
		return 0, 0
	}
	t.Cleanup(func() { uvmHostIoctlFn = prev })
}

// registerTestVASpace issues UVM_REGISTER_GPU_VASPACE from p for the object
// h of the client testUVMClient, and returns the status that p gets. ctl is
// the file descriptor of the control device in the request, or -1.
func registerTestVASpace(t *testing.T, nvp *nvproxy, p *testProc, h nvgpu.Handle, ctl int32) uint32 {
	t.Helper()
	params := nvgpu.UVM_REGISTER_GPU_VASPACE_PARAMS{RMCtrlFD: ctl, HClient: testUVMClient, HVASpace: h, RMStatus: testStatusNotSent}
	if _, err := params.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	if _, err := uvmIoctlHasFrontendFD[nvgpu.UVM_REGISTER_GPU_VASPACE_PARAMS](&uvmIoctlState{
		nvp:             nvp,
		hostFD:          -1,
		cmd:             nvgpu.UVM_REGISTER_GPU_VASPACE,
		ctx:             p.task,
		t:               p.task,
		ioctlParamsAddr: p.addr,
	}); err != nil {
		t.Fatalf("UVM_REGISTER_GPU_VASPACE: %v", err)
	}
	if _, err := params.CopyIn(p.task, p.addr); err != nil {
		t.Fatalf("copying in the ioctl parameters: %v", err)
	}
	return params.RMStatus
}

// testUVMControlFiles calls f for a request without a file of the control
// device, and for a request with such a file. install gives a process the
// file descriptor for the request.
func testUVMControlFiles(t *testing.T, f func(t *testing.T, install func(tk *testKernel, nvp *nvproxy, p *testProc) int32)) {
	t.Run("no control file", func(t *testing.T) {
		f(t, func(*testKernel, *nvproxy, *testProc) int32 { return -1 })
	})
	t.Run("control file", func(t *testing.T) {
		f(t, func(tk *testKernel, nvp *nvproxy, p *testProc) int32 {
			ctl := tk.newFrontendFile(nvp, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE, nil)
			num, err := p.task.FDTable().NewFD(p.task, 0, &ctl.vfsfd, kernel.FDFlags{})
			if err != nil {
				t.Fatalf("NewFD(): %v", err)
			}
			return num
		})
	})
}

// TestUVMSharedObjectLocks checks the locks of the client during the
// request of a UVM ioctl to the host driver. A request that names no object
// holds freeMu for reading and not objsMu. A request that names an object
// holds objsMu if the process has the right to duplicate the object. A
// request of a process without the right does not reach the host driver
// and leaves no lock.
func TestUVMSharedObjectLocks(t *testing.T) {
	testUVMControlFiles(t, testUVMSharedObjectLocks)
}

func testUVMSharedObjectLocks(t *testing.T, install func(tk *testKernel, nvp *nvproxy, p *testProc) int32) {
	tk := newTestKernel(t)
	owner := tk.newProc("a", 1000)
	other := tk.newProc("b", 1000)
	clients := newTestClients()
	ctlOf := map[*testProc]int32{
		owner: install(tk, clients.nvp, owner),
		other: install(tk, clients.nvp, other),
	}
	client := clients.add(testUVMClient, owner.identity())
	clients.addObject(client, testUVMObject, testUVMClient)
	var calls int
	var objsFree, canFree bool
	setTestUVMHost(t, func() {
		calls++
		// A second goroutine checks the locks, because this one can
		// hold them.
		done := make(chan struct{})
		go func() {
			defer close(done)
			if objsFree = client.objsMu.mu.TryLock(); objsFree {
				client.objsMu.mu.Unlock()
			}
			if canFree = client.freeMu.TryLock(); canFree {
				client.freeMu.Unlock()
			}
		}()
		<-done
	})
	for _, tc := range []struct {
		name       string
		p          *testProc
		h          nvgpu.Handle
		wantStatus uint32
		wantCalls  int
		wantFree   bool
		// wantCanFree is false if the request holds freeMu.
		wantCanFree bool
	}{
		{"no object", owner, nvgpu.Handle{}, testStatusNotSent, 1, true, false},
		{"an object", owner, testUVMObject, testStatusNotSent, 1, false, true},
		{"no object, other process", other, nvgpu.Handle{}, testStatusNotSent, 1, true, false},
		{"an object, other process", other, testUVMObject, nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS, 0, true, true},
	} {
		calls, objsFree = 0, true
		if status := registerTestVASpace(t, clients.nvp, tc.p, tc.h, ctlOf[tc.p]); status != tc.wantStatus || calls != tc.wantCalls {
			t.Fatalf("%s: got the status %#x after %d requests to the host driver, want %#x after %d", tc.name, status, calls, tc.wantStatus, tc.wantCalls)
		}
		if objsFree != tc.wantFree {
			t.Errorf("%s: objsMu is free during the request to the host driver: %t, want %t", tc.name, objsFree, tc.wantFree)
		}
		if tc.wantCalls != 0 && canFree != tc.wantCanFree {
			t.Errorf("%s: freeMu is free during the request to the host driver: %t, want %t", tc.name, canFree, tc.wantCanFree)
		}
		if !client.freeMu.TryLock() {
			t.Fatalf("%s: freeMu is locked after the request", tc.name)
		}
		client.freeMu.Unlock()
		if !client.objsMu.mu.TryLock() {
			t.Fatalf("%s: objsMu is locked after the request", tc.name)
		}
		client.objsMu.mu.Unlock()
	}
}

// TestUVMSharedObjectFreeWaits checks that the object of a UVM ioctl stays
// the checked one during the request to the host driver. The owner frees
// the shared object and uses its handle for a private object while another
// process has a request for it at the host driver. The change must wait
// for the request.
func TestUVMSharedObjectFreeWaits(t *testing.T) {
	testUVMControlFiles(t, testUVMSharedObjectFreeWaits)
}

func testUVMSharedObjectFreeWaits(t *testing.T, install func(tk *testKernel, nvp *nvproxy, p *testProc) int32) {
	tk := newTestKernel(t)
	owner := tk.newProc("a", 1000)
	other := tk.newProc("b", 1000)
	clients := newTestClients()
	nvp := clients.nvp
	ctl := install(tk, nvp, other)
	client := clients.add(testUVMClient, owner.identity())
	clients.addObject(client, testUVMObject, testUVMClient)
	clients.share(client, testUVMObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{}))
	var changed atomicbitops.Bool
	var early bool
	done := make(chan struct{})
	hostCalls := 0
	setTestUVMHost(t, func() {
		if hostCalls++; hostCalls > 1 {
			t.Errorf("the host driver got %d requests, want 1", hostCalls)
			return
		}
		go func() {
			defer close(done)
			// These are the steps of NV_ESC_RM_FREE and NV_ESC_RM_ALLOC.
			c, unlock := nvp.getClientWithLock(context.Background(), testUVMClient)
			if c == nil {
				return
			}
			releases := nvp.objFree(context.Background(), c, testUVMObject)
			nvp.objAdd(context.Background(), c, testUVMObject, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, testUVMClient)
			changed.Store(true)
			unlock()
			for _, release := range releases {
				release()
			}
		}()
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
		}
		early = changed.Load()
	})
	if status := registerTestVASpace(t, nvp, other, testUVMObject, ctl); status != testStatusNotSent {
		t.Fatalf("got the status %#x, want a request to the host driver", status)
	}
	if early {
		t.Errorf("the object changed during the request to the host driver")
	}
	<-done
	if !changed.Load() {
		t.Fatalf("the object did not change after the request")
	}
	// The handle now names a private object.
	if status := registerTestVASpace(t, nvp, other, testUVMObject, ctl); status != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
		t.Errorf("after the change: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", status)
	}
}
