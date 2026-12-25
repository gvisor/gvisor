// Copyright 2023 The gVisor Authors.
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
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/marshal"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// TestCapSetUsage changes global log state, so it must not run in parallel.
func TestCapSetUsage(t *testing.T) {
	oldEmitter := log.Log().Emitter
	oldLevel := log.Warning
	if log.Log().IsLogging(log.Debug) {
		oldLevel = log.Debug
	} else if log.Log().IsLogging(log.Info) {
		oldLevel = log.Info
	}
	t.Cleanup(func() {
		log.SetTarget(oldEmitter)
		log.SetLevel(oldLevel)
	})
	var output strings.Builder
	log.SetTarget(&log.Writer{Next: &output})
	log.SetLevel(log.Info)

	nvp := &nvproxy{capsEnabled: nvconf.CapCompute | nvconf.CapUtility | nvconf.CapVideo}
	fi := &frontendIoctlState{fd: &frontendFD{dev: &frontendDevice{nvp: nvp}}}
	ui := &uvmIoctlState{nvp: nvp}
	// An operation that passes the capability check counts as used even if
	// the handler then fails.
	errHandler := errors.New("handler failed")
	fe := feHandler(func(*frontendIoctlState) (uintptr, error) {
		return 0, errHandler
	}, nvconf.CapGraphics|nvconf.CapVideo)
	ctrl := ctrlHandler(func(*frontendIoctlState, *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
		return 0, errHandler
	}, nvconf.CapCompute)
	alloc := allocHandler(func(*frontendIoctlState, *nvgpu.NVOS64_PARAMETERS, bool) (uintptr, error) {
		return 0, errHandler
	}, nvconf.CapUtility)
	uvm := uvmHandler(func(*uvmIoctlState) (uintptr, error) {
		return 0, errHandler
	}, nvconf.CapCompute|nvconf.CapUtility)
	for range 2 {
		for _, handle := range []func() (uintptr, error){
			func() (uintptr, error) { return fe.handle(fi) },
			func() (uintptr, error) { return ctrl.handle(fi, nil) },
			func() (uintptr, error) { return alloc.handle(fi, nil, false) },
			func() (uintptr, error) { return uvm.handle(ui) },
		} {
			if _, err := handle(); err != errHandler {
				t.Fatalf("got error %v, want %v", err, errHandler)
			}
		}
	}
	if _, err := feHandler(fe.handler, nvconf.CapProfiling).handle(fi); err == errHandler {
		t.Fatal("handle called the handler without CapProfiling")
	}

	const prefix = "nvproxy: driver capability set used: "
	if got, want := strings.Count(output.String(), prefix), 4; got != want {
		t.Errorf("got %d capability set messages, want %d; logs: %q", got, want, output.String())
	}
	for _, capSet := range []string{"[graphics,video]", "[compute]", "[utility]", "[compute,utility]"} {
		if want := prefix + capSet + "\n"; !strings.Contains(output.String(), want) {
			t.Errorf("logs %q do not contain %q", output.String(), want)
		}
	}
}

func TestInit(t *testing.T) {
	// Test that initializing all driverABI works (does not panic or anything).
	Init()
	for _, abi := range abis {
		abi.cons()
	}
}

// testTG returns a thread group that is different from all others.
func testTG() *kernel.ThreadGroup {
	return &kernel.ThreadGroup{}
}

func TestProcIdentity(t *testing.T) {
	tg1, tg2 := testTG(), testTG()
	a := procIdentity{tg: tg1, euid: 1000}
	for _, tc := range []struct {
		name        string
		b           procIdentity
		sameProcess bool
		sameUser    bool
	}{
		{"same process", procIdentity{tg: tg1, euid: 1000}, true, true},
		// A process can change its user after it allocates a client.
		{"same process, other user", procIdentity{tg: tg1, euid: 2000}, true, true},
		{"other process, same user", procIdentity{tg: tg2, euid: 1000}, false, true},
		{"other process, other user", procIdentity{tg: tg2, euid: 2000}, false, false},
		// An identity with no process is the same as no identity.
		{"no process", procIdentity{euid: 1000}, false, false},
	} {
		if got := a.sameProcess(tc.b); got != tc.sameProcess {
			t.Errorf("%s: sameProcess = %t, want %t", tc.name, got, tc.sameProcess)
		}
		if got := tc.b.sameProcess(a); got != tc.sameProcess {
			t.Errorf("%s: sameProcess of the other = %t, want %t", tc.name, got, tc.sameProcess)
		}
		if got := a.sameUser(tc.b); got != tc.sameUser {
			t.Errorf("%s: sameUser = %t, want %t", tc.name, got, tc.sameUser)
		}
		if got := tc.b.sameUser(a); got != tc.sameUser {
			t.Errorf("%s: sameUser of the other = %t, want %t", tc.name, got, tc.sameUser)
		}
	}
	var none procIdentity
	if none.sameProcess(none) || none.sameUser(none) {
		t.Errorf("two identities with no process are the same")
	}
}

const (
	testRightDup   = 1 << nvgpu.RS_ACCESS_DUP_OBJECT
	testRightDebug = 1 << nvgpu.RS_ACCESS_DEBUG
)

// testPolicy returns an RS_SHARE_POLICY with the given fields.
func testPolicy(typ uint16, action uint8, rights uint32, target nvgpu.Handle) *nvgpu.RS_SHARE_POLICY {
	p := &nvgpu.RS_SHARE_POLICY{Type: typ, Action: action, Target: target.Val}
	p.AccessMask.Limbs[0] = rights
	return p
}

// TestShareListApply checks that a share policy list changes as
// clientShareResource_IMPL() of the host driver changes it.
func TestShareListApply(t *testing.T) {
	const (
		revoke  = nvgpu.RS_SHARE_ACTION_FLAG_REVOKE
		require = nvgpu.RS_SHARE_ACTION_FLAG_REQUIRE
		compose = nvgpu.RS_SHARE_ACTION_FLAG_COMPOSE
		pid     = nvgpu.RS_SHARE_TYPE_PID
		token   = nvgpu.RS_SHARE_TYPE_OS_SECURITY_TOKEN
		all     = nvgpu.RS_SHARE_TYPE_ALL
		client  = nvgpu.RS_SHARE_TYPE_CLIENT
	)
	c1 := nvgpu.Handle{Val: 0xc1d00001}
	c2 := nvgpu.Handle{Val: 0xc1d00002}
	type step struct {
		policy   *nvgpu.RS_SHARE_POLICY
		targetID uint64
	}
	for _, tc := range []struct {
		name  string
		steps []step
		want  []sharePolicy
	}{
		{
			name:  "a policy without compose replaces the inherited list",
			steps: []step{{testPolicy(all, 0, testRightDup, nvgpu.Handle{}), 0}},
			want:  []sharePolicy{{typ: all, rights: testRightDup}},
		},
		{
			name:  "the first policy with compose copies the inherited list",
			steps: []step{{testPolicy(all, compose, testRightDup, nvgpu.Handle{}), 0}},
			want:  []sharePolicy{{typ: pid, rights: testRightDup}, {typ: all, rights: testRightDup}},
		},
		{
			name: "a second policy without compose clears the list",
			steps: []step{
				{testPolicy(all, compose, testRightDup, nvgpu.Handle{}), 0},
				{testPolicy(token, 0, testRightDup, nvgpu.Handle{}), 0},
			},
			want: []sharePolicy{{typ: token, rights: testRightDup}},
		},
		{
			name: "rights of the same type merge",
			steps: []step{
				{testPolicy(all, 0, testRightDup, nvgpu.Handle{}), 0},
				{testPolicy(all, compose, testRightDebug, nvgpu.Handle{}), 0},
			},
			want: []sharePolicy{{typ: all, rights: testRightDup | testRightDebug}},
		},
		{
			name: "a policy that requires is a separate entry",
			steps: []step{
				{testPolicy(pid, 0, testRightDup, nvgpu.Handle{}), 0},
				{testPolicy(pid, compose|require, testRightDup, nvgpu.Handle{}), 0},
			},
			want: []sharePolicy{{typ: pid, rights: testRightDup}, {typ: pid, require: true, rights: testRightDup}},
		},
		{
			name: "revoke takes rights from an entry",
			steps: []step{
				{testPolicy(all, 0, testRightDup|testRightDebug, nvgpu.Handle{}), 0},
				{testPolicy(all, compose|revoke, testRightDebug, nvgpu.Handle{}), 0},
			},
			want: []sharePolicy{{typ: all, rights: testRightDup}},
		},
		{
			name: "revoke of all rights removes the entry",
			steps: []step{
				{testPolicy(all, compose, testRightDup, nvgpu.Handle{}), 0},
				{testPolicy(all, compose|revoke, testRightDup, nvgpu.Handle{}), 0},
			},
			want: []sharePolicy{{typ: pid, rights: testRightDup}},
		},
		{
			name:  "revoke with compose on a new list keeps the inherited list",
			steps: []step{{testPolicy(all, compose|revoke, testRightDup, nvgpu.Handle{}), 0}},
			want:  []sharePolicy{{typ: pid, rights: testRightDup}},
		},
		{
			// The inherited list itself must stay as it is.
			name:  "revoke with compose removes the copy of an inherited entry",
			steps: []step{{testPolicy(pid, compose|revoke, testRightDup, nvgpu.Handle{}), 0}},
			want:  nil,
		},
		{
			name:  "rights merge into the copy of an inherited entry",
			steps: []step{{testPolicy(pid, compose, testRightDebug, nvgpu.Handle{}), 0}},
			want:  []sharePolicy{{typ: pid, rights: testRightDup | testRightDebug}},
		},
		{
			name:  "revoke without compose leaves an empty list",
			steps: []step{{testPolicy(pid, revoke, testRightDebug, nvgpu.Handle{}), 0}},
			want:  nil,
		},
		{
			name: "each client has its own entry",
			steps: []step{
				{testPolicy(client, 0, testRightDup, c1), 1},
				{testPolicy(client, compose, testRightDup, c2), 2},
				{testPolicy(client, compose, testRightDebug, c1), 1},
			},
			want: []sharePolicy{
				{typ: client, rights: testRightDup | testRightDebug, target: c1, targetID: 1},
				{typ: client, rights: testRightDup, target: c2, targetID: 2},
			},
		},
		{
			// The request to revoke does not look up the client.
			name: "revoke for a client finds the entry by the handle",
			steps: []step{
				{testPolicy(client, 0, testRightDup, c1), 1},
				{testPolicy(client, compose|revoke, testRightDup, c1), 0},
			},
			want: nil,
		},
		{
			name: "a new client with the handle of a freed client gets a new entry",
			steps: []step{
				{testPolicy(client, 0, testRightDup|testRightDebug, c1), 1},
				{testPolicy(client, compose, testRightDup, c1), 7},
			},
			want: []sharePolicy{{typ: client, rights: testRightDup, target: c1, targetID: 7}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var l shareList
			for _, s := range tc.steps {
				inherited := defaultSharePolicies
				if l.modified {
					inherited = l.policies
				}
				l.apply(sharePolicyOf(s.policy, s.targetID), s.policy.Action, inherited)
			}
			if !l.modified {
				t.Errorf("the list is not marked as modified")
			}
			if !slices.Equal(l.policies, tc.want) {
				t.Errorf("got the list %+v, want %+v", l.policies, tc.want)
			}
		})
	}
	if len(defaultSharePolicies) != 1 || defaultSharePolicies[0] != (sharePolicy{typ: pid, rights: testRightDup}) {
		t.Errorf("a test changed defaultSharePolicies: %+v", defaultSharePolicies)
	}
}

// testClients is an nvproxy with clients for tests.
type testClients struct {
	nvp *nvproxy
}

func newTestClients() *testClients {
	return &testClients{nvp: &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}}
}

// add adds a client with the handle h that owner allocated.
func (tc *testClients) add(h nvgpu.Handle, owner procIdentity) *rootClient {
	client := &rootClient{
		resources: make(map[nvgpu.Handle]*object),
		owner:     owner,
	}
	client.initObject(tc.nvp, h, nvgpu.NV01_ROOT_CLIENT)
	tc.nvp.clientsMu.Lock()
	tc.nvp.lastClientID++
	client.id = tc.nvp.lastClientID
	tc.nvp.clients[h] = client
	tc.nvp.clientsMu.Unlock()
	client.objsMu.Lock()
	tc.nvp.objAdd(context.Background(), client, h, nvgpu.NV01_ROOT_CLIENT, client, nvgpu.Handle{})
	client.objsMu.Unlock()
	return client
}

// addObject adds an object with the handle h and the given parent to client.
func (tc *testClients) addObject(client *rootClient, h, parent nvgpu.Handle) {
	client.objsMu.Lock()
	tc.nvp.objAdd(context.Background(), client, h, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, parent)
	client.objsMu.Unlock()
}

// share changes the share policy list of the object h of client.
func (tc *testClients) share(client *rootClient, h nvgpu.Handle, p *nvgpu.RS_SHARE_POLICY) {
	var targetID uint64
	if p.Type == nvgpu.RS_SHARE_TYPE_CLIENT {
		if target := tc.nvp.knownClient(nvgpu.Handle{Val: p.Target}); target != nil {
			targetID = target.id
		}
	}
	client.objsMu.Lock()
	client.shareObject(h, p, targetID)
	client.objsMu.Unlock()
}

// sharesRight is rootClient.sharesRight with the lock.
func (tc *testClients) sharesRight(src *rootClient, h nvgpu.Handle, right uint, dst *rootClient, who procIdentity) bool {
	src.objsMu.Lock()
	defer src.objsMu.Unlock()
	return src.sharesRight(h, right, dst, who)
}

// TestSharesRight checks the access that each type of share policy gives to
// clients of the same process, of another process of the same user, and of
// another user.
func TestSharesRight(t *testing.T) {
	const (
		revoke  = nvgpu.RS_SHARE_ACTION_FLAG_REVOKE
		require = nvgpu.RS_SHARE_ACTION_FLAG_REQUIRE
		compose = nvgpu.RS_SHARE_ACTION_FLAG_COMPOSE
		dup     = nvgpu.RS_ACCESS_DUP_OBJECT
		debug   = nvgpu.RS_ACCESS_DEBUG
	)
	var (
		hOwner    = nvgpu.Handle{Val: 0xc1d00001}
		hSameProc = nvgpu.Handle{Val: 0xc1d00002}
		hSameUser = nvgpu.Handle{Val: 0xc1d00003}
		hOther    = nvgpu.Handle{Val: 0xc1d00004}
		hDevice   = nvgpu.Handle{Val: 0x5c000001}
		hObject   = nvgpu.Handle{Val: 0x5c000002}
		none      = nvgpu.Handle{}
	)
	ownerID := procIdentity{tg: testTG(), euid: 1000}
	sameUserID := procIdentity{tg: testTG(), euid: 1000}
	otherID := procIdentity{tg: testTG(), euid: 2000}
	// want has the expected result for a client of the same process, a client
	// of another process of the same user, and a client of another user.
	type want struct{ sameProc, sameUser, other bool }
	type share struct {
		object nvgpu.Handle
		policy *nvgpu.RS_SHARE_POLICY
	}
	for _, tc := range []struct {
		name   string
		shares []share
		right  uint
		want   want
	}{
		{"default list", nil, dup, want{true, false, false}},
		{"default list, right to debug", nil, debug, want{false, false, false}},
		{"process", []share{{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_PID, 0, testRightDup, none)}}, dup, want{true, false, false}},
		{"user", []share{{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_OS_SECURITY_TOKEN, 0, testRightDup, none)}}, dup, want{true, true, false}},
		{"all", []share{{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, none)}}, dup, want{true, true, true}},
		{"all, other right", []share{{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDebug, none)}}, dup, want{false, false, false}},
		{"client of another user", []share{{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, 0, testRightDup, hOther)}}, dup, want{false, false, true}},
		{"client, with the default list", []share{{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, compose, testRightDup, hSameUser)}}, dup, want{true, true, false}},
		{"revoke after share", []share{
			{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, compose, testRightDup, none)},
			{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, compose|revoke, testRightDup, none)},
		}, dup, want{true, false, false}},
		{"policy of the client", []share{{hOwner, testPolicy(nvgpu.RS_SHARE_TYPE_OS_SECURITY_TOKEN, 0, testRightDup, none)}}, dup, want{true, true, false}},
		{"policy of the parent", []share{{hDevice, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, none)}}, dup, want{true, true, true}},
		{"policy of the object comes before the policy of the client", []share{
			{hOwner, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, none)},
			{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_PID, 0, testRightDup, none)},
		}, dup, want{true, false, false}},
		{"all, but the process is required", []share{
			{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, none)},
			{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_PID, compose|require, testRightDup, none)},
		}, dup, want{true, false, false}},
		{"all, but the user is required", []share{
			{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, none)},
			{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_OS_SECURITY_TOKEN, compose|require, testRightDup, none)},
		}, dup, want{true, true, false}},
		// The host driver has the result of these policies.
		{"same GPU", []share{{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_GPU, 0, testRightDup, none)}}, dup, want{true, true, true}},
		{"same MIG partition", []share{{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_SMC_PARTITION, 0, testRightDup, none)}}, dup, want{true, true, true}},
		{"all, but the same GPU is required", []share{
			{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, none)},
			{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_GPU, compose|require, testRightDup, none)},
		}, dup, want{true, true, true}},
		{"only a required policy", []share{{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_GPU, require, testRightDup, none)}}, dup, want{false, false, false}},
		{"fabric management client", []share{{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_FM_CLIENT, 0, testRightDup, none)}}, dup, want{false, false, false}},
		{"empty list", []share{{hObject, testPolicy(nvgpu.RS_SHARE_TYPE_PID, revoke, testRightDup, none)}}, dup, want{false, false, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clients := newTestClients()
			owner := clients.add(hOwner, ownerID)
			sameProc := clients.add(hSameProc, ownerID)
			sameUser := clients.add(hSameUser, sameUserID)
			other := clients.add(hOther, otherID)
			clients.addObject(owner, hDevice, hOwner)
			clients.addObject(owner, hObject, hDevice)
			for _, s := range tc.shares {
				clients.share(owner, s.object, s.policy)
			}
			for _, dst := range []struct {
				name   string
				client *rootClient
				want   bool
			}{
				{"a client of the same process", sameProc, tc.want.sameProc},
				{"a client of the same user", sameUser, tc.want.sameUser},
				{"a client of another user", other, tc.want.other},
			} {
				if got := clients.sharesRight(owner, hObject, tc.right, dst.client, dst.client.owner); got != dst.want {
					t.Errorf("%s has the right: %t, want %t", dst.name, got, dst.want)
				}
			}
		})
	}
}

// TestDropHostPolicies checks that, after a restore, no client passes a
// share policy that only the host driver can decide and that the host
// driver no longer has. The other policies stay, and a policy that the
// host driver gets after the restore gives access again.
func TestDropHostPolicies(t *testing.T) {
	const (
		require = nvgpu.RS_SHARE_ACTION_FLAG_REQUIRE
		compose = nvgpu.RS_SHARE_ACTION_FLAG_COMPOSE
		dup     = nvgpu.RS_ACCESS_DUP_OBJECT
	)
	var (
		hOwner    = nvgpu.Handle{Val: 0xc1d00001}
		hSameUser = nvgpu.Handle{Val: 0xc1d00002}
		hOther    = nvgpu.Handle{Val: 0xc1d00003}
		hObject   = nvgpu.Handle{Val: 0x5c000001}
		none      = nvgpu.Handle{}
	)
	// want has the expected result for a client of another process of
	// the same user, and a client of another user.
	type want struct{ sameUser, other bool }
	for _, tc := range []struct {
		name     string
		policies []*nvgpu.RS_SHARE_POLICY
		// after is a policy that the host driver gets after the restore.
		after  *nvgpu.RS_SHARE_POLICY
		before want
		want   want
	}{
		{"same GPU", []*nvgpu.RS_SHARE_POLICY{testPolicy(nvgpu.RS_SHARE_TYPE_GPU, 0, testRightDup, none)}, nil, want{true, true}, want{false, false}},
		{"same MIG partition", []*nvgpu.RS_SHARE_POLICY{testPolicy(nvgpu.RS_SHARE_TYPE_SMC_PARTITION, 0, testRightDup, none)}, nil, want{true, true}, want{false, false}},
		{"user and same GPU", []*nvgpu.RS_SHARE_POLICY{
			testPolicy(nvgpu.RS_SHARE_TYPE_OS_SECURITY_TOKEN, 0, testRightDup, none),
			testPolicy(nvgpu.RS_SHARE_TYPE_GPU, compose, testRightDup, none),
		}, nil, want{true, true}, want{true, false}},
		{"all, but the same GPU is required", []*nvgpu.RS_SHARE_POLICY{
			testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, none),
			testPolicy(nvgpu.RS_SHARE_TYPE_GPU, compose|require, testRightDup, none),
		}, nil, want{true, true}, want{false, false}},
		{"same GPU, shared again after the restore", []*nvgpu.RS_SHARE_POLICY{
			testPolicy(nvgpu.RS_SHARE_TYPE_GPU, 0, testRightDup, none),
		}, testPolicy(nvgpu.RS_SHARE_TYPE_GPU, compose, testRightDup, none), want{true, true}, want{true, true}},
	} {
		clients := newTestClients()
		owner := clients.add(hOwner, procIdentity{tg: testTG(), euid: 1000})
		sameUser := clients.add(hSameUser, procIdentity{tg: testTG(), euid: 1000})
		other := clients.add(hOther, procIdentity{tg: testTG(), euid: 2000})
		clients.addObject(owner, hObject, hOwner)
		for _, p := range tc.policies {
			clients.share(owner, hObject, p)
		}
		results := func() want {
			return want{
				clients.sharesRight(owner, hObject, dup, sameUser, sameUser.owner),
				clients.sharesRight(owner, hObject, dup, other, other.owner),
			}
		}
		if got := results(); got != tc.before {
			t.Errorf("%s, before the restore: got %+v, want %+v", tc.name, got, tc.before)
		}
		// This is the step of a restore for each object.
		for _, obj := range owner.resources {
			obj.share.dropHostPolicies()
		}
		if tc.after != nil {
			clients.share(owner, hObject, tc.after)
		}
		if got := results(); got != tc.want {
			t.Errorf("%s, after the restore: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// TestSharesRightWithHost checks the access that share policies give when
// the host driver duplicates an object for the process of a request.
func TestSharesRightWithHost(t *testing.T) {
	var (
		hOwner   = nvgpu.Handle{Val: 0xc1d00001}
		hOther   = nvgpu.Handle{Val: 0xc1d00002}
		hGroup   = nvgpu.Handle{Val: 0x5c000001}
		hChannel = nvgpu.Handle{Val: 0x5c000002}
		none     = nvgpu.Handle{}
	)
	ownerID := procIdentity{tg: testTG(), euid: 1000}
	sameUserID := procIdentity{tg: testTG(), euid: 1000}
	otherID := procIdentity{tg: testTG(), euid: 2000}
	for _, tc := range []struct {
		name     string
		policy   *nvgpu.RS_SHARE_POLICY
		owner    bool
		sameUser bool
		other    bool
	}{
		{"default list", nil, true, false, false},
		{"user", testPolicy(nvgpu.RS_SHARE_TYPE_OS_SECURITY_TOKEN, 0, testRightDup, none), true, true, false},
		{"all", testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, none), true, true, true},
		// The host driver is not the client that the object is shared
		// with, and the policy replaced the default list.
		{"client", testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, 0, testRightDup, hOther), false, false, false},
		{"client, with the default list", testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, nvgpu.RS_SHARE_ACTION_FLAG_COMPOSE, testRightDup, hOther), true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clients := newTestClients()
			owner := clients.add(hOwner, ownerID)
			clients.add(hOther, otherID)
			clients.addObject(owner, hGroup, hOwner)
			clients.addObject(owner, hChannel, hGroup)
			if tc.policy != nil {
				clients.share(owner, hGroup, tc.policy)
			}
			// The driver duplicates the parent of a channel.
			params := &nvgpu.UVM_REGISTER_CHANNEL_PARAMS{HClient: hOwner, HChannel: hChannel}
			for _, who := range []struct {
				name string
				id   procIdentity
				want bool
			}{
				{"the process of the client", ownerID, tc.owner},
				{"another process of the same user", sameUserID, tc.sameUser},
				{"a process of another user", otherID, tc.other},
			} {
				owner.objsMu.Lock()
				got := owner.sharesRightWithHost(params, who.id)
				owner.objsMu.Unlock()
				if got != who.want {
					t.Errorf("%s has the right: %t, want %t", who.name, got, who.want)
				}
			}
		})
	}
	// A policy of the channel itself gives nothing: the host driver
	// duplicates the parent.
	func() {
		clients := newTestClients()
		owner := clients.add(hOwner, ownerID)
		clients.addObject(owner, hGroup, hOwner)
		clients.addObject(owner, hChannel, hGroup)
		clients.share(owner, hChannel, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, none))
		owner.objsMu.Lock()
		defer owner.objsMu.Unlock()
		if owner.sharesRightWithHost(&nvgpu.UVM_REGISTER_CHANNEL_PARAMS{HClient: hOwner, HChannel: hChannel}, otherID) {
			t.Errorf("a policy of the channel gives the right for its parent to a process of another user")
		}
	}()
	clients := newTestClients()
	owner := clients.add(hOwner, ownerID)
	owner.objsMu.Lock()
	defer owner.objsMu.Unlock()
	// The request names no object, as UVM_REGISTER_GPU without MIG.
	if !owner.sharesRightWithHost(&nvgpu.UVM_REGISTER_GPU_PARAMS{HClient: hOwner}, otherID) {
		t.Errorf("a request that names no object is refused")
	}
	// The policy of the client applies to an object that nvproxy does not know.
	if owner.sharesRightWithHost(&nvgpu.UVM_REGISTER_GPU_VASPACE_PARAMS{HClient: hOwner, HVASpace: hGroup}, otherID) {
		t.Errorf("an unknown object gives the right to a process of another user")
	}
	if owner.sharesRightWithHost(&nvgpu.UVM_REGISTER_CHANNEL_PARAMS{HClient: hOwner, HChannel: hChannel}, otherID) {
		t.Errorf("an unknown channel gives the right to a process of another user")
	}
	if !owner.sharesRightWithHost(&nvgpu.UVM_REGISTER_CHANNEL_PARAMS{HClient: hOwner, HChannel: hChannel}, ownerID) {
		t.Errorf("an unknown channel gives no right to the process of the client")
	}
}

// TestSharesRightWithHostUnknownObject checks that nvproxy leaves an object
// that it has no share policy list for to the host driver only for the
// process of the client.
func TestSharesRightWithHostUnknownObject(t *testing.T) {
	var (
		hOwner   = nvgpu.Handle{Val: 0xc1d00001}
		hMemory  = nvgpu.Handle{Val: 0x5c000001}
		hUnknown = nvgpu.Handle{Val: 0x5c0000ff}
	)
	ownerID := procIdentity{tg: testTG(), euid: 1000}
	sameUserID := procIdentity{tg: testTG(), euid: 1000}
	clients := newTestClients()
	owner := clients.add(hOwner, ownerID)
	clients.addObject(owner, hMemory, hOwner)
	// The unknown object can be below the memory, which has a list that
	// shares with all.
	clients.share(owner, hMemory, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{}))
	owner.objsMu.Lock()
	defer owner.objsMu.Unlock()
	if _, known := owner.activeSharePolicies(hUnknown); known {
		t.Fatalf("nvproxy has a share policy list for the unknown object")
	}
	params := &nvgpu.UVM_REGISTER_GPU_VASPACE_PARAMS{HClient: hOwner, HVASpace: hUnknown}
	if !owner.sharesRightWithHost(params, ownerID) {
		t.Errorf("the process of the client has no right for an unknown object of the client")
	}
	if owner.sharesRightWithHost(params, sameUserID) {
		t.Errorf("another process has the right for an unknown object without a list")
	}
	// The process of the client needs a policy for an object that nvproxy
	// knows, as on the host.
	clients.nvp.objAdd(context.Background(), owner, hUnknown, nvgpu.NV01_MEMORY_SYSTEM, &miscObject{}, hOwner)
	owner.resources[hUnknown].share = shareList{modified: true}
	owner.subtreeShareLists++
	if owner.sharesRightWithHost(params, ownerID) {
		t.Errorf("the process of the client has the right for an object whose list gives none")
	}
}

// TestUnknownShareListHidesPolicy checks that, while the client has a share
// policy list for an object that nvproxy does not know, no list applies to
// another unknown object or to an object with an unknown parent: they can
// be below the object with the list. Only the process of the client can
// then duplicate them, because the host driver has the exact result for it.
func TestUnknownShareListHidesPolicy(t *testing.T) {
	var (
		hOwner   = nvgpu.Handle{Val: 0xc1d00001}
		hOther   = nvgpu.Handle{Val: 0xc1d00002}
		hListed  = nvgpu.Handle{Val: 0x5c0000f0}
		hUnknown = nvgpu.Handle{Val: 0x5c0000f1}
		hParent  = nvgpu.Handle{Val: 0x5c0000f2}
		hChild   = nvgpu.Handle{Val: 0x5c000001}
	)
	clients := newTestClients()
	owner := clients.add(hOwner, procIdentity{tg: testTG(), euid: 1000})
	other := clients.add(hOther, procIdentity{tg: testTG(), euid: 1000})
	own := clients.add(nvgpu.Handle{Val: 0xc1d00003}, owner.owner)
	// nvproxy does not know the parent of the child.
	clients.addObject(owner, hChild, hParent)
	all := testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{})
	clients.share(owner, hOwner, all)
	dup := func(h nvgpu.Handle, dst *rootClient) bool {
		owner.objsMu.Lock()
		defer owner.objsMu.Unlock()
		return owner.sharesDupRight(h, dst, dst.owner)
	}
	for _, h := range []nvgpu.Handle{hUnknown, hChild} {
		if !dup(h, other) || !dup(h, own) {
			t.Errorf("the list of the client does not apply to the object %v", h)
		}
	}
	// The list of the unknown object takes the right from all.
	clients.share(owner, hListed, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, nvgpu.RS_SHARE_ACTION_FLAG_REVOKE, testRightDup, nvgpu.Handle{}))
	for _, h := range []nvgpu.Handle{hUnknown, hChild} {
		if dup(h, other) {
			t.Errorf("another process can duplicate the object %v, which can be below an unknown object with a list", h)
		}
		if clients.sharesRight(owner, h, nvgpu.RS_ACCESS_DUP_OBJECT, own, own.owner) {
			t.Errorf("a list applies to the object %v, which can be below an unknown object with a list", h)
		}
		if !dup(h, own) {
			t.Errorf("the process of the client cannot duplicate the object %v", h)
		}
	}
	// nvproxy has the list of the listed object, so it applies for another
	// process, and the host driver decides for the process of the client.
	if dup(hListed, other) || !dup(hListed, own) {
		t.Errorf("the list of the unknown object does not apply")
	}
	// The process of the client needs a policy for an object whose list
	// nvproxy knows.
	clients.addObject(owner, hUnknown, hOwner)
	clients.share(owner, hUnknown, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, nvgpu.RS_SHARE_ACTION_FLAG_REVOKE, testRightDup, nvgpu.Handle{}))
	if dup(hUnknown, own) {
		t.Errorf("the process of the client can duplicate an object whose list gives no right")
	}
}

// TestComposeOnUnknownList checks that a share policy that is added to a
// list that nvproxy cannot tell gives no right: that list can have policies
// with the require flag.
func TestComposeOnUnknownList(t *testing.T) {
	const compose = nvgpu.RS_SHARE_ACTION_FLAG_COMPOSE
	var (
		hOwner   = nvgpu.Handle{Val: 0xc1d00001}
		hOther   = nvgpu.Handle{Val: 0xc1d00002}
		hListed  = nvgpu.Handle{Val: 0x5c0000f0}
		hUnknown = nvgpu.Handle{Val: 0x5c0000f1}
		hParent  = nvgpu.Handle{Val: 0x5c0000f2}
		hChild   = nvgpu.Handle{Val: 0x5c000001}
	)
	clients := newTestClients()
	owner := clients.add(hOwner, procIdentity{tg: testTG(), euid: 1000})
	other := clients.add(hOther, procIdentity{tg: testTG(), euid: 1000})
	// nvproxy does not know the parent of the child.
	clients.addObject(owner, hChild, hParent)
	shares := func(h nvgpu.Handle) bool {
		return clients.sharesRight(owner, h, nvgpu.RS_ACCESS_DUP_OBJECT, other, other.owner)
	}
	// The other objects can be below this object, whose list takes the
	// right from the other processes.
	clients.share(owner, hListed, testPolicy(nvgpu.RS_SHARE_TYPE_PID, nvgpu.RS_SHARE_ACTION_FLAG_REQUIRE, testRightDup, nvgpu.Handle{}))
	for _, h := range []nvgpu.Handle{hUnknown, hChild} {
		clients.share(owner, h, testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, compose, testRightDup, hOther))
		if shares(h) {
			t.Errorf("a policy that is added to an unknown list of the object %v gives the right", h)
		}
	}
	if _, ok := owner.unknownShares[hUnknown]; ok || owner.resources[hChild].share.modified || owner.subtreeShareLists != 0 {
		t.Errorf("nvproxy has a list that it made from an unknown list")
	}
	if !owner.unknownSharesLost {
		t.Errorf("the client has no lost lists")
	}
	// A policy that replaces the list gives the right.
	for _, h := range []nvgpu.Handle{hUnknown, hChild} {
		clients.share(owner, h, testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, 0, testRightDup, hOther))
		if !shares(h) {
			t.Errorf("a policy that replaces the list of the object %v gives no right", h)
		}
	}
}

// TestFreeUnknownParent checks that the free of an object that nvproxy does
// not know removes the share policy lists of the other objects that nvproxy
// does not know: the host driver frees the objects below it too.
func TestFreeUnknownParent(t *testing.T) {
	var (
		hOwner  = nvgpu.Handle{Val: 0xc1d00001}
		hParent = nvgpu.Handle{Val: 0x5c0000f0}
		hChild  = nvgpu.Handle{Val: 0x5c0000f1}
		hOther  = nvgpu.Handle{Val: 0x5c0000f2}
	)
	clients := newTestClients()
	owner := clients.add(hOwner, procIdentity{tg: testTG(), euid: 1000})
	stranger := procIdentity{tg: testTG(), euid: 2000}
	shares := func(h nvgpu.Handle) bool {
		return clients.sharesRight(owner, h, nvgpu.RS_ACCESS_DUP_OBJECT, nil, stranger)
	}
	free := func(h nvgpu.Handle) {
		owner.objsMu.Lock()
		clients.nvp.objFree(context.Background(), owner, h)
		owner.objsMu.Unlock()
	}
	all := testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{})
	// The free of the only object with a list loses no list.
	clients.share(owner, hOther, all)
	free(hOther)
	if owner.unknownSharesLost {
		t.Errorf("the free of the only unknown object with a list lost lists")
	}
	clients.share(owner, hChild, all)
	if !shares(hChild) {
		t.Fatalf("the list of the unknown object does not apply")
	}
	free(hParent)
	if len(owner.unknownShares) != 0 || !owner.unknownSharesLost {
		t.Errorf("after the free of an unknown object, the client keeps %d lists of unknown objects and lost lists: %t, want 0 and true", len(owner.unknownShares), owner.unknownSharesLost)
	}
	// A later object can have the handle of the child.
	if shares(hChild) {
		t.Errorf("the list of an unknown object applies after the free of another unknown object")
	}
}

// TestShareUnknownObject checks that a share policy for an object that
// nvproxy does not know is kept, and is gone after the object is freed.
func TestShareUnknownObject(t *testing.T) {
	hOwner := nvgpu.Handle{Val: 0xc1d00001}
	hOther := nvgpu.Handle{Val: 0xc1d00002}
	hObject := nvgpu.Handle{Val: 0x5c000001}
	clients := newTestClients()
	owner := clients.add(hOwner, procIdentity{tg: testTG(), euid: 1000})
	other := clients.add(hOther, procIdentity{tg: testTG(), euid: 2000})
	if clients.sharesRight(owner, hObject, nvgpu.RS_ACCESS_DUP_OBJECT, other, other.owner) {
		t.Fatalf("the object is shared before the request")
	}
	clients.share(owner, hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{}))
	if !clients.sharesRight(owner, hObject, nvgpu.RS_ACCESS_DUP_OBJECT, other, other.owner) {
		t.Errorf("the object is not shared after the request")
	}
	// A checkpoint fails for an object that nvproxy cannot allocate again,
	// so the list must not add an object.
	if _, ok := owner.resources[hObject]; ok {
		t.Errorf("the share policy added an object for the unknown handle")
	}
	clients.nvp.beforeSave()
	owner.objsMu.Lock()
	clients.nvp.objFree(context.Background(), owner, hObject)
	owner.objsMu.Unlock()
	if clients.sharesRight(owner, hObject, nvgpu.RS_ACCESS_DUP_OBJECT, other, other.owner) {
		t.Errorf("the object is shared after it is freed")
	}
}

// TestShareWithFreedClient checks that a policy that shares with a client
// gives nothing to a later client that has the same handle.
func TestShareWithFreedClient(t *testing.T) {
	hOwner := nvgpu.Handle{Val: 0xc1d00001}
	hTarget := nvgpu.Handle{Val: 0xc1d00002}
	clients := newTestClients()
	owner := clients.add(hOwner, procIdentity{tg: testTG(), euid: 1000})
	target := clients.add(hTarget, procIdentity{tg: testTG(), euid: 2000})
	clients.share(owner, hOwner, testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, 0, testRightDup, hTarget))
	if !clients.sharesRight(owner, hOwner, nvgpu.RS_ACCESS_DUP_OBJECT, target, target.owner) {
		t.Fatalf("the client that the object is shared with has no right")
	}
	// The host driver frees the client and gives its handle to a new one.
	newTarget := clients.add(hTarget, procIdentity{tg: testTG(), euid: 3000})
	if clients.sharesRight(owner, hOwner, nvgpu.RS_ACCESS_DUP_OBJECT, newTarget, newTarget.owner) {
		t.Errorf("a new client with the handle of a freed client has the right")
	}
}

// TestClientLockOrder checks that clientLockOrder sorts the checks by the
// handles of their clients, keeps the order of the checks of one client,
// and leaves its argument as it is.
func TestClientLockOrder(t *testing.T) {
	h1 := nvgpu.Handle{Val: 0xc1d00001}
	h2 := nvgpu.Handle{Val: 0xc1d00002}
	h3 := nvgpu.Handle{Val: 0xc1d00003}
	in := []clientCheck{{handle: h3}, {handle: h1}, {handle: h3, use: clientSameUser}, {handle: h2}, {handle: h1}}
	want := []nvgpu.Handle{h1, h1, h2, h3, h3}
	var got []nvgpu.Handle
	out := clientLockOrder(in)
	for _, check := range out {
		got = append(got, check.handle)
	}
	if !slices.Equal(got, want) {
		t.Errorf("clientLockOrder gives the handles %v, want %v", got, want)
	}
	if in[0].handle != h3 {
		t.Errorf("clientLockOrder changed its argument")
	}
	if out[3].use != clientKnown || out[4].use != clientSameUser {
		t.Errorf("clientLockOrder changed the order of the checks of one client")
	}
}

// TestLockClients checks which clients lockClients accepts for each rule,
// and that it leaves no client locked when a check fails or after the
// returned function is called.
func TestLockClients(t *testing.T) {
	h1 := nvgpu.Handle{Val: 0xc1d00001}
	h2 := nvgpu.Handle{Val: 0xc1d00002}
	h3 := nvgpu.Handle{Val: 0xc1d00003}
	unknown := nvgpu.Handle{Val: 0xc1d00004}
	ownerID := procIdentity{tg: testTG(), euid: 1000}
	sameUserID := procIdentity{tg: testTG(), euid: 1000}
	otherID := procIdentity{tg: testTG(), euid: 2000}
	nvp := &nvproxy{
		clients: map[nvgpu.Handle]*rootClient{
			h1: {owner: ownerID},
			h2: {owner: ownerID, freed: true},
			h3: {owner: otherID},
		},
	}
	checks := func(use clientUse, who procIdentity, handles ...nvgpu.Handle) []clientCheck {
		var cs []clientCheck
		for _, h := range handles {
			cs = append(cs, clientCheck{handle: h, use: use, who: who})
		}
		return cs
	}
	// A second goroutine checks the locks, because this one holds them.
	canFree := func(clientH nvgpu.Handle) bool {
		free := make(chan bool, 1)
		go func() {
			ok := nvp.clients[clientH].freeMu.TryLock()
			if ok {
				nvp.clients[clientH].freeMu.Unlock()
			}
			free <- ok
		}()
		return <-free
	}
	allFree := func(t *testing.T) {
		t.Helper()
		for _, clientH := range []nvgpu.Handle{h1, h2, h3} {
			if !canFree(clientH) {
				t.Fatalf("the client %v is locked", clientH)
			}
		}
	}
	for _, tc := range []struct {
		name   string
		checks []clientCheck
		want   bool
	}{
		{"known client, any process", checks(clientKnown, otherID, h1), true},
		{"known clients of two users", checks(clientKnown, sameUserID, h3, h1), true},
		{"unknown client", checks(clientKnown, ownerID, unknown), false},
		{"null handle", checks(clientKnown, ownerID, nvgpu.Handle{}), false},
		{"freed client", checks(clientKnown, ownerID, h2), false},
		{"freed client after a good one", checks(clientKnown, ownerID, h1, h2), false},
		{"same user, same process", checks(clientSameUser, ownerID, h1), true},
		{"same user, other process", checks(clientSameUser, sameUserID, h1), true},
		{"same user, other user", checks(clientSameUser, otherID, h1), false},
		{"same user, no process", checks(clientSameUser, procIdentity{euid: 1000}, h1), false},
		{"same process, same process", checks(clientSameProcess, ownerID, h1), true},
		{"same process, other process", checks(clientSameProcess, sameUserID, h1), false},
		{"same process, other user", checks(clientSameProcess, otherID, h1), false},
		{"one of two clients of another user", checks(clientSameUser, ownerID, h1, h3), false},
		{"two checks of one client", append(checks(clientKnown, otherID, h1), checks(clientSameUser, sameUserID, h1)...), true},
		{"second check of one client fails", append(checks(clientKnown, otherID, h1), checks(clientSameProcess, sameUserID, h1)...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unlock, ok := nvp.lockClients(tc.checks)
			if ok != tc.want {
				t.Errorf("lockClients succeeded: %t, want %t", ok, tc.want)
			}
			if ok {
				for _, check := range tc.checks {
					if canFree(check.handle) {
						t.Errorf("the client %v can be freed during the request", check.handle)
					}
				}
				unlock()
			}
			allFree(t)
		})
	}
	// Another request that names a locked client does not wait.
	unlock, ok := nvp.lockClients(checks(clientKnown, ownerID, h1))
	if !ok {
		t.Fatalf("lockClients failed")
	}
	second := make(chan bool, 1)
	go func() {
		unlockOther, ok := nvp.lockClients(checks(clientKnown, ownerID, h1, h3))
		if ok {
			unlockOther()
		}
		second <- ok
	}()
	select {
	case ok := <-second:
		if !ok {
			t.Errorf("lockClients failed while the client was locked")
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("lockClients waits while another request has the client locked")
	}
	unlock()
	allFree(t)
}

// testKernel makes tasks for the tests of the ioctl handlers.
type testKernel struct {
	t     *testing.T
	k     *kernel.Kernel
	mntns *vfs.MountNamespace
}

func newTestKernel(t *testing.T) *testKernel {
	t.Helper()
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot(): %v", err)
	}
	ctx := k.SupervisorContext()
	mntns, err := k.VFS().NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", tmpfs.Name, &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace(): %v", err)
	}
	return &testKernel{t: t, k: k, mntns: mntns}
}

// testProc is a task that is alone in its thread group, with a page that it
// can read and write.
type testProc struct {
	task *kernel.Task
	addr hostarch.Addr
}

func (p *testProc) identity() procIdentity {
	return identityOf(p.task)
}

// newProc returns a new process of the user uid in the container with the
// ID containerID.
func (tk *testKernel) newProc(containerID string, uid auth.UID) *testProc {
	t := tk.t
	t.Helper()
	ctx := tk.k.SupervisorContext()
	root := tk.mntns.Root(ctx)
	tg := tk.k.NewThreadGroup(tk.k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, tk.k.GlobalInit().Limits())
	task, err := testutil.CreateTask(ctx, "nvproxy-test", tg, tk.mntns, root, root)
	if err != nil {
		t.Fatalf("CreateTask(): %v", err)
	}
	task.RestoreContainerID(containerID)
	if uid != 0 {
		if err := task.SetUID(uid); err != nil {
			t.Fatalf("SetUID(%d): %v", uid, err)
		}
	}
	if _, err := task.MemoryManager().SetMmapLayout(arch.New(arch.Host), tg.Limits()); err != nil {
		t.Fatalf("SetMmapLayout(): %v", err)
	}
	p := &testProc{task: task}
	p.addr = p.mmap(t, uint64(hostarch.PageSize))
	return p
}

// mmap maps length bytes that p can read and write, and returns
// their address.
func (p *testProc) mmap(t *testing.T, length uint64) hostarch.Addr {
	t.Helper()
	addr, err := p.task.MemoryManager().MMap(p.task, memmap.MMapOpts{
		Length:   length,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap(): %v", err)
	}
	return addr
}

// request returns the state of a frontend ioctl from p on the file fd.
func (p *testProc) request(fd *frontendFD, nr, size uint32) *frontendIoctlState {
	return &frontendIoctlState{
		fd:              fd,
		ctx:             p.task,
		t:               p.task,
		nr:              nr,
		ioctlParamsAddr: p.addr,
		ioctlParamsSize: size,
	}
}

// testStatusNotSent is a status that no code under test sets.
const testStatusNotSent = 0xffffffff

// testSiteProcs are the processes that the tests of the ioctl handlers
// issue requests from.
type testSiteProcs struct {
	// owner allocated the client of the tests.
	owner *testProc
	// sameUser is another process of the user of owner.
	sameUser *testProc
	// otherContainer is a process of the user of owner in another container.
	otherContainer *testProc
	// otherUser is a process of another user.
	otherUser *testProc
	// root is a process of the user 0.
	root *testProc
}

func newTestSiteProcs(t *testing.T) *testSiteProcs {
	tk := newTestKernel(t)
	return &testSiteProcs{
		owner:          tk.newProc("a", 1000),
		sameUser:       tk.newProc("a", 1000),
		otherContainer: tk.newProc("b", 1000),
		otherUser:      tk.newProc("a", 2000),
		root:           tk.newProc("a", 0),
	}
}

// frontendState returns the state of a frontend ioctl from p, on a file
// that has no host file.
func (p *testProc) frontendState(nvp *nvproxy, nr, size uint32) *frontendIoctlState {
	fd := &frontendFD{dev: &frontendDevice{nvp: nvp}, hostFD: -1}
	// A close of the file must not close the FD 0 of the test.
	fd.memmapFile.hostFD = -1
	return &frontendIoctlState{
		fd:              fd,
		ctx:             p.task,
		t:               p.task,
		nr:              nr,
		ioctlParamsAddr: p.addr,
		ioctlParamsSize: size,
	}
}

// checkSiteResult checks the result of a handler. If wantStatus is
// testStatusNotSent, the handler must have sent the request to the host
// file, which is not open. If not, the handler must have failed the request
// with wantStatus.
func checkSiteResult(t *testing.T, who string, err error, status, wantStatus uint32) {
	t.Helper()
	if wantStatus == testStatusNotSent {
		if !errors.Is(err, unix.EBADF) || status != testStatusNotSent {
			t.Errorf("%s: got the error %v and the status %#x, want EBADF from the host file and no status", who, err, status)
		}
		return
	}
	if err != nil || status != wantStatus {
		t.Errorf("%s: got the error %v and the status %#x, want nil and the status %#x", who, err, status, wantStatus)
	}
}

// TestDupObjectSite checks that NV_ESC_RM_DUP_OBJECT refuses what the share
// policies of the source object refuse for the process and the user of the
// destination client.
func TestDupObjectSite(t *testing.T) {
	procs := newTestSiteProcs(t)
	var (
		hSrc    = nvgpu.Handle{Val: 0xc1d00001}
		hObject = nvgpu.Handle{Val: 0x5c000001}
		none    = nvgpu.Handle{}
	)
	const denied = nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
	type want struct{ owner, sameUser, otherContainer, otherUser uint32 }
	for _, tc := range []struct {
		name   string
		policy *nvgpu.RS_SHARE_POLICY
		want   want
	}{
		{"default list", nil, want{testStatusNotSent, denied, denied, denied}},
		{"process", testPolicy(nvgpu.RS_SHARE_TYPE_PID, 0, testRightDup, none), want{testStatusNotSent, denied, denied, denied}},
		{"user", testPolicy(nvgpu.RS_SHARE_TYPE_OS_SECURITY_TOKEN, 0, testRightDup, none), want{testStatusNotSent, testStatusNotSent, testStatusNotSent, denied}},
		{"all", testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, none), want{testStatusNotSent, testStatusNotSent, testStatusNotSent, testStatusNotSent}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clients := newTestClients()
			src := clients.add(hSrc, procs.owner.identity())
			clients.addObject(src, hObject, hSrc)
			if tc.policy != nil {
				clients.share(src, hObject, tc.policy)
			}
			for i, dst := range []struct {
				name string
				proc *testProc
				want uint32
			}{
				{"the process of the source client", procs.owner, tc.want.owner},
				{"another process of the user", procs.sameUser, tc.want.sameUser},
				{"a process of the user in another container", procs.otherContainer, tc.want.otherContainer},
				{"a process of another user", procs.otherUser, tc.want.otherUser},
			} {
				hDst := nvgpu.Handle{Val: 0xc1d00010 + uint32(i)}
				clients.add(hDst, dst.proc.identity())
				ioctlParams := nvgpu.NVOS55_PARAMETERS{
					HClient:    hDst,
					HParent:    hDst,
					HObject:    nvgpu.Handle{Val: 0x5c000100},
					HClientSrc: hSrc,
					HObjectSrc: hObject,
					Status:     testStatusNotSent,
				}
				if _, err := ioctlParams.CopyOut(dst.proc.task, dst.proc.addr); err != nil {
					t.Fatalf("copying out the ioctl parameters: %v", err)
				}
				_, err := rmDupObject(dst.proc.frontendState(clients.nvp, nvgpu.NV_ESC_RM_DUP_OBJECT, nvgpu.SizeofNVOS55Parameters))
				var out nvgpu.NVOS55_PARAMETERS
				if _, copyErr := out.CopyIn(dst.proc.task, dst.proc.addr); copyErr != nil {
					t.Fatalf("copying in the ioctl parameters: %v", copyErr)
				}
				checkSiteResult(t, dst.name, err, out.Status, dst.want)
			}
		})
	}
	// A client can duplicate its own objects without a share policy, and a
	// source client that nvproxy does not know is refused.
	clients := newTestClients()
	src := clients.add(hSrc, procs.owner.identity())
	clients.addObject(src, hObject, hSrc)
	clients.share(src, hObject, testPolicy(nvgpu.RS_SHARE_TYPE_PID, nvgpu.RS_SHARE_ACTION_FLAG_REVOKE, testRightDup, none))
	for _, tc := range []struct {
		name string
		hSrc nvgpu.Handle
		want uint32
	}{
		{"own object", hSrc, testStatusNotSent},
		{"unknown source client", nvgpu.Handle{Val: 0xc1d000ff}, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE},
	} {
		ioctlParams := nvgpu.NVOS55_PARAMETERS{HClient: hSrc, HParent: hSrc, HObject: nvgpu.Handle{Val: 0x5c000100}, HClientSrc: tc.hSrc, HObjectSrc: hObject, Status: testStatusNotSent}
		if _, err := ioctlParams.CopyOut(procs.owner.task, procs.owner.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		_, err := rmDupObject(procs.owner.frontendState(clients.nvp, nvgpu.NV_ESC_RM_DUP_OBJECT, nvgpu.SizeofNVOS55Parameters))
		var out nvgpu.NVOS55_PARAMETERS
		if _, copyErr := out.CopyIn(procs.owner.task, procs.owner.addr); copyErr != nil {
			t.Fatalf("copying in the ioctl parameters: %v", copyErr)
		}
		checkSiteResult(t, tc.name, err, out.Status, tc.want)
	}
}

// TestDupUnknownObjectSite checks NV_ESC_RM_DUP_OBJECT for a source object
// that nvproxy does not know: the request reaches the host driver only from
// a client of the process of the source client, also when the source client
// has a list for the object.
func TestDupUnknownObjectSite(t *testing.T) {
	procs := newTestSiteProcs(t)
	var (
		hSrc     = nvgpu.Handle{Val: 0xc1d00001}
		hUnknown = nvgpu.Handle{Val: 0x5c0000ff}
		hListed  = nvgpu.Handle{Val: 0x5c0000fe}
	)
	const denied = nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
	clients := newTestClients()
	src := clients.add(hSrc, procs.owner.identity())
	// The list takes the right from the process of the client. nvproxy
	// does not see the free of an unknown object, so the list can be of
	// an earlier object.
	clients.share(src, hListed, testPolicy(nvgpu.RS_SHARE_TYPE_PID, nvgpu.RS_SHARE_ACTION_FLAG_REVOKE, testRightDup, nvgpu.Handle{}))
	for i, tc := range []struct {
		name    string
		proc    *testProc
		hObject nvgpu.Handle
		want    uint32
	}{
		{"the process of the source client, no list", procs.owner, hUnknown, testStatusNotSent},
		{"the process of the source client, a list", procs.owner, hListed, testStatusNotSent},
		{"another process of the user, no list", procs.sameUser, hUnknown, denied},
		{"another process of the user, a list", procs.sameUser, hListed, denied},
		{"a process of another user, no list", procs.otherUser, hUnknown, denied},
	} {
		hDst := nvgpu.Handle{Val: 0xc1d00010 + uint32(i)}
		clients.add(hDst, tc.proc.identity())
		ioctlParams := nvgpu.NVOS55_PARAMETERS{HClient: hDst, HParent: hDst, HObject: nvgpu.Handle{Val: 0x5c000100}, HClientSrc: hSrc, HObjectSrc: tc.hObject, Status: testStatusNotSent}
		if _, err := ioctlParams.CopyOut(tc.proc.task, tc.proc.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		_, err := rmDupObject(tc.proc.frontendState(clients.nvp, nvgpu.NV_ESC_RM_DUP_OBJECT, nvgpu.SizeofNVOS55Parameters))
		var out nvgpu.NVOS55_PARAMETERS
		if _, copyErr := out.CopyIn(tc.proc.task, tc.proc.addr); copyErr != nil {
			t.Fatalf("copying in the ioctl parameters: %v", copyErr)
		}
		checkSiteResult(t, tc.name, err, out.Status, tc.want)
	}
}

// TestLocalMemoryWithoutParams checks that an NV01_MEMORY_LOCAL_USER that
// was allocated without parameters is recorded.
func TestLocalMemoryWithoutParams(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	clients := newTestClients()
	hClient := nvgpu.Handle{Val: 0xc1d00001}
	hMemory := nvgpu.Handle{Val: 0x5c000001}
	client := clients.add(hClient, p.identity())
	fi := p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
	ioctlParams := nvgpu.NVOS64_PARAMETERS{HRoot: hClient, HObjectParent: hClient, HObjectNew: hMemory, HClass: nvgpu.NV01_MEMORY_LOCAL_USER}
	for _, add := range []func(){
		func() {
			addSimpleObjDepParentLocked[nvgpu.NV_MEMORY_ALLOCATION_PARAMS](fi, client, &ioctlParams, nvgpu.RS_ACCESS_MASK{}, nil)
		},
		func() {
			addSimpleObjDepParentLocked[nvgpu.NV_MEMORY_ALLOCATION_PARAMS_V545](fi, client, &ioctlParams, nvgpu.RS_ACCESS_MASK{}, nil)
		},
	} {
		client.objsMu.Lock()
		add()
		o := client.resources[hMemory]
		clients.nvp.objFree(context.Background(), client, hMemory)
		client.objsMu.Unlock()
		if o == nil {
			t.Fatalf("the memory is not recorded")
		}
	}
}

// TestUnknownClientStatus checks the status for a request that names a
// client that does not exist. The host driver gives
// NV_ERR_INVALID_OBJECT_HANDLE for most frontend ioctls, and
// NV_ERR_INVALID_CLIENT for the others.
func TestUnknownClientStatus(t *testing.T) {
	const (
		invalidClient = nvgpu.NV_ERR_INVALID_CLIENT
		invalidHandle = nvgpu.NV_ERR_INVALID_OBJECT_HANDLE
	)
	for _, tc := range []struct {
		nr   uint32
		want uint32
	}{
		{nvgpu.NV_ESC_RM_ALLOC_MEMORY, invalidHandle},
		{nvgpu.NV_ESC_RM_FREE, invalidHandle},
		{nvgpu.NV_ESC_RM_CONTROL, invalidClient},
		{nvgpu.NV_ESC_RM_ALLOC, invalidHandle},
		{nvgpu.NV_ESC_RM_DUP_OBJECT, invalidHandle},
		{nvgpu.NV_ESC_RM_SHARE, invalidHandle},
		{nvgpu.NV_ESC_RM_IDLE_CHANNELS, invalidClient},
		{nvgpu.NV_ESC_RM_VID_HEAP_CONTROL, invalidHandle},
		{nvgpu.NV_ESC_RM_MAP_MEMORY, invalidHandle},
		{nvgpu.NV_ESC_RM_UNMAP_MEMORY, invalidHandle},
		{nvgpu.NV_ESC_RM_ALLOC_CONTEXT_DMA2, invalidClient},
		{nvgpu.NV_ESC_RM_MAP_MEMORY_DMA, invalidHandle},
		{nvgpu.NV_ESC_RM_UNMAP_MEMORY_DMA, invalidHandle},
		{nvgpu.NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO, invalidHandle},
		{nvgpu.NV_ESC_EXPORT_TO_DMABUF_FD, invalidHandle},
	} {
		if got := unknownClientStatus(tc.nr); got != tc.want {
			t.Errorf("frontend ioctl %#x: got the status %#x, want %#x", tc.nr, got, tc.want)
		}
	}
	// The handlers that find the client themselves use the same status.
	procs := newTestSiteProcs(t)
	clients := newTestClients()
	p := procs.owner
	unknown := nvgpu.Handle{Val: 0xc1d000ff}
	freeParams := nvgpu.NVOS00_PARAMETERS{HRoot: unknown, HObjectOld: nvgpu.Handle{Val: 0x5c000001}, Status: testStatusNotSent}
	if _, err := freeParams.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	_, err := rmFree(p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_FREE, nvgpu.SizeofNVOS00Parameters))
	if _, copyErr := freeParams.CopyIn(p.task, p.addr); copyErr != nil {
		t.Fatalf("copying in the ioctl parameters: %v", copyErr)
	}
	checkSiteResult(t, "NV_ESC_RM_FREE", err, freeParams.Status, invalidHandle)
	ctrlParams := nvgpu.NVOS54_PARAMETERS{HClient: unknown, HObject: unknown, Cmd: nvgpu.NV0000_CTRL_CMD_GPU_GET_ATTACHED_IDS, Status: testStatusNotSent}
	if _, err := ctrlParams.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	_, err = rmControl(p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters))
	if _, copyErr := ctrlParams.CopyIn(p.task, p.addr); copyErr != nil {
		t.Fatalf("copying in the ioctl parameters: %v", copyErr)
	}
	checkSiteResult(t, "NV_ESC_RM_CONTROL", err, ctrlParams.Status, invalidClient)
	// The NULL command has no exception. The host driver returns NV_OK
	// for it before it looks up the client.
	hClient := nvgpu.Handle{Val: 0xc1d00001}
	clients.add(hClient, procs.owner.identity())
	for _, tc := range []struct {
		name string
		proc *testProc
		h    nvgpu.Handle
	}{
		{"NULL command, unknown client", procs.owner, unknown},
		{"NULL command, client of another process", procs.sameUser, hClient},
	} {
		p := tc.proc
		nullParams := nvgpu.NVOS54_PARAMETERS{HClient: tc.h, HObject: tc.h, Cmd: 0, Status: testStatusNotSent}
		if _, err := nullParams.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		_, err := rmControl(p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters))
		if _, copyErr := nullParams.CopyIn(p.task, p.addr); copyErr != nil {
			t.Fatalf("copying in the ioctl parameters: %v", copyErr)
		}
		checkSiteResult(t, tc.name, err, nullParams.Status, invalidClient)
	}
}

// TestClientRuleSites checks the handlers that apply a rule to a client
// that the request names, for processes that differ in thread group, user
// and container.
func TestClientRuleSites(t *testing.T) {
	procs := newTestSiteProcs(t)
	// copied fails the test if a copy to or from the memory of a test
	// process failed.
	// sub is the test or subtest that runs.
	sub := t
	copied := func(_ int, err error) {
		sub.Helper()
		if err != nil {
			sub.Fatalf("copying the parameters: %v", err)
		}
	}
	var (
		hClient = nvgpu.Handle{Val: 0xc1d00001}
		hOther  = nvgpu.Handle{Val: 0xc1d00002}
		hObject = nvgpu.Handle{Val: 0x5c000001}
		unknown = nvgpu.Handle{Val: 0xc1d000ff}
	)
	clients := newTestClients()
	client := clients.add(hClient, procs.owner.identity())
	// hOther is the client of the process that issues the request, where a
	// request names a second client.
	other := clients.add(hOther, procIdentity{})
	const (
		sent          = testStatusNotSent
		invalidClient = nvgpu.NV_ERR_INVALID_CLIENT
		invalidHandle = nvgpu.NV_ERR_INVALID_OBJECT_HANDLE
		notFound      = nvgpu.NV_ERR_OBJECT_NOT_FOUND
	)
	type want struct{ owner, sameUser, otherContainer, otherUser uint32 }
	// knownRule, userRule and ownedRule are the results of the rules
	// clientKnown, clientSameUser and clientOwned for a request on a new
	// file, which is not the file of the client.
	knownRule := want{sent, sent, sent, sent}
	userRule := want{sent, sent, sent, invalidClient}
	ownedRule := want{sent, invalidClient, invalidClient, invalidClient}
	for _, tc := range []struct {
		name string
		// run issues the request from p for the client h, and returns the
		// status and the error of the request.
		run  func(p *testProc, h nvgpu.Handle) (uint32, error)
		want want
		// wantUnknown is the status for a client that nvproxy does not know.
		wantUnknown uint32
	}{
		{
			// The host driver first checks the client against the file.
			name: "NV_ESC_RM_UNMAP_MEMORY on another file",
			run: func(p *testProc, h nvgpu.Handle) (uint32, error) {
				params := nvgpu.NVOS34_PARAMETERS{HClient: h, Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := frontendIoctlSimpleMapping[nvgpu.NVOS34_PARAMETERS](p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_UNMAP_MEMORY, uint32(params.SizeBytes())))
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			want:        want{sent, invalidClient, invalidClient, invalidClient},
			wantUnknown: invalidHandle,
		},
		{
			name: "NV_ESC_RM_UNMAP_MEMORY on the file of the client",
			run: func(p *testProc, h nvgpu.Handle) (uint32, error) {
				params := nvgpu.NVOS34_PARAMETERS{HClient: h, Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				fi := p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_UNMAP_MEMORY, uint32(params.SizeBytes()))
				client.params.fd = fi.fd
				_, err := frontendIoctlSimpleMapping[nvgpu.NVOS34_PARAMETERS](fi)
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			want:        want{sent, notFound, notFound, notFound},
			wantUnknown: invalidHandle,
		},
		{
			// The host driver takes the file that the file of the request
			// is registered to as the file of the request.
			name: "NV_ESC_RM_UNMAP_MEMORY on a file registered to the file of the client",
			run: func(p *testProc, h nvgpu.Handle) (uint32, error) {
				params := nvgpu.NVOS34_PARAMETERS{HClient: h, Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				fi := p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_UNMAP_MEMORY, uint32(params.SizeBytes()))
				client.params.fd = &frontendFD{dev: fi.fd.dev, hostFD: -1}
				fi.fd.memmapFile.ctlFD = client.params.fd
				_, err := frontendIoctlSimpleMapping[nvgpu.NVOS34_PARAMETERS](fi)
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			want:        want{sent, notFound, notFound, notFound},
			wantUnknown: invalidHandle,
		},
		{
			name: "NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO",
			run: func(p *testProc, h nvgpu.Handle) (uint32, error) {
				params := nvgpu.NVOS56_PARAMETERS{HClient: h, Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := frontendIoctlSimpleMapping[nvgpu.NVOS56_PARAMETERS](p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO, uint32(params.SizeBytes())))
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			want:        want{sent, notFound, notFound, notFound},
			wantUnknown: invalidHandle,
		},
		{
			// The host driver checks the client against the file. nvproxy
			// makes that check itself.
			name: "NV_ESC_RM_UNMAP_MEMORY_DMA",
			run: func(p *testProc, h nvgpu.Handle) (uint32, error) {
				params := nvgpu.NVOS47_PARAMETERS{Client: h, Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := frontendIoctlSimple[nvgpu.NVOS47_PARAMETERS](p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_UNMAP_MEMORY_DMA, uint32(params.SizeBytes())))
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			want:        ownedRule,
			wantUnknown: invalidHandle,
		},
		{
			name: "NV_ESC_RM_SHARE with a client, owner of the object",
			run: func(p *testProc, h nvgpu.Handle) (uint32, error) {
				params := nvgpu.NVOS57_PARAMETERS{HClient: h, HObject: hObject, SharePolicy: *testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, 0, testRightDup, hOther), Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := rmShare(p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_SHARE, nvgpu.SizeofNVOS57Parameters))
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			want:        ownedRule,
			wantUnknown: nvgpu.NV_ERR_INVALID_OBJECT_HANDLE,
		},
		{
			// The client that an object is shared with only has to exist.
			name: "NV_ESC_RM_SHARE with a client, client that it is shared with",
			run: func(p *testProc, h nvgpu.Handle) (uint32, error) {
				other.owner = p.identity()
				params := nvgpu.NVOS57_PARAMETERS{HClient: hOther, HObject: hObject, SharePolicy: *testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, 0, testRightDup, h), Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := rmShare(p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_SHARE, nvgpu.SizeofNVOS57Parameters))
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			want:        knownRule,
			wantUnknown: nvgpu.NV_ERR_INVALID_OBJECT_HANDLE,
		},
		{
			name: "NV_ESC_RM_SHARE with all",
			run: func(p *testProc, h nvgpu.Handle) (uint32, error) {
				params := nvgpu.NVOS57_PARAMETERS{HClient: h, HObject: hObject, SharePolicy: *testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{}), Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := rmShare(p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_SHARE, nvgpu.SizeofNVOS57Parameters))
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			want:        ownedRule,
			wantUnknown: invalidHandle,
		},
		{
			name: "NV0000_CTRL_CMD_CLIENT_SET_INHERITED_SHARE_POLICY, client that it is shared with",
			run: func(p *testProc, h nvgpu.Handle) (uint32, error) {
				other.owner = p.identity()
				ctrlParams := nvgpu.NV0000_CTRL_CLIENT_SET_INHERITED_SHARE_POLICY_PARAMS{SharePolicy: *testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, 0, testRightDup, h)}
				ctrlAddr := p.addr + 0x100
				copied(ctrlParams.CopyOut(p.task, ctrlAddr))
				params := nvgpu.NVOS54_PARAMETERS{HClient: hOther, HObject: hOther, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(ctrlParams.SizeBytes()), Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := ctrlClientSetInheritedSharePolicy(p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &params)
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			want:        knownRule,
			wantUnknown: nvgpu.NV_ERR_INVALID_OBJECT_HANDLE,
		},
		{
			name: "NV2080_CTRL_CMD_GR_CTXSW_ZCULL_BIND",
			run: func(p *testProc, h nvgpu.Handle) (uint32, error) {
				other.owner = p.identity()
				ctrlParams := nvgpu.NV2080_CTRL_GR_CTXSW_ZCULL_BIND_PARAMS{HClient: h}
				ctrlAddr := p.addr + 0x100
				copied(ctrlParams.CopyOut(p.task, ctrlAddr))
				params := nvgpu.NVOS54_PARAMETERS{HClient: hOther, HObject: hObject, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(ctrlParams.SizeBytes()), Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := rmControlHasOtherClients[nvgpu.NV2080_CTRL_GR_CTXSW_ZCULL_BIND_PARAMS](p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &params)
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			want:        ownedRule,
			wantUnknown: invalidClient,
		},
		{
			name: "NV2080_CTRL_CMD_FIFO_DISABLE_CHANNELS",
			run: func(p *testProc, h nvgpu.Handle) (uint32, error) {
				other.owner = p.identity()
				ctrlParams := nvgpu.NV2080_CTRL_FIFO_DISABLE_CHANNELS_PARAMS{NumChannels: 2}
				ctrlParams.HClientList[0] = hOther
				ctrlParams.HClientList[1] = h
				ctrlAddr := p.addr + 0x100
				copied(ctrlParams.CopyOut(p.task, ctrlAddr))
				params := nvgpu.NVOS54_PARAMETERS{HClient: hOther, HObject: hObject, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(ctrlParams.SizeBytes()), Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := ctrlSubdevFIFODisableChannels(p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &params)
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			want:        ownedRule,
			wantUnknown: invalidClient,
		},
		{
			// The host driver compares the client of the request with the
			// client that the parameters name.
			name: "MAXWELL_PROFILER_DEVICE",
			run: func(p *testProc, h nvgpu.Handle) (uint32, error) {
				other.owner = p.identity()
				allocParams := nvgpu.NVB2CC_ALLOC_PARAMETERS{HClientTarget: h}
				allocAddr := p.addr + 0x100
				copied(allocParams.CopyOut(p.task, allocAddr))
				params := nvgpu.NVOS64_PARAMETERS{HRoot: hOther, HObjectParent: hOther, HObjectNew: hObject, HClass: nvgpu.MAXWELL_PROFILER_DEVICE, PAllocParms: nvgpu.P64(allocAddr), ParamsSize: uint32(allocParams.SizeBytes()), Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := rmAllocProfilerDevice(p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &params, true /* isNVOS64 */)
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			want:        userRule,
			wantUnknown: invalidClient,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub = t
			// The requests change the clients.
			clients = newTestClients()
			client = clients.add(hClient, procs.owner.identity())
			other = clients.add(hOther, procIdentity{})
			for _, from := range []struct {
				name string
				proc *testProc
				want uint32
			}{
				{"the process of the client", procs.owner, tc.want.owner},
				{"another process of the user", procs.sameUser, tc.want.sameUser},
				{"a process of the user in another container", procs.otherContainer, tc.want.otherContainer},
				{"a process of another user", procs.otherUser, tc.want.otherUser},
				// nvproxy has no exception for root.
				{"a process of root", procs.root, tc.want.otherUser},
			} {
				status, err := tc.run(from.proc, hClient)
				checkSiteResult(t, from.name, err, status, from.want)
			}
			status, err := tc.run(procs.owner, unknown)
			checkSiteResult(t, "a client that nvproxy does not know", err, status, tc.wantUnknown)
		})
	}
}

// TestProfilerDeviceClientOwner checks that the allocation of
// MAXWELL_PROFILER_DEVICE compares the user of the client of the request,
// not the user of the process that issues the request, with the user of the
// client that the parameters name.
func TestProfilerDeviceClientOwner(t *testing.T) {
	tk := newTestKernel(t)
	var (
		hTarget  = nvgpu.Handle{Val: 0xc1d00001}
		hRequest = nvgpu.Handle{Val: 0xc1d00002}
		hObject  = nvgpu.Handle{Val: 0x5c000001}
	)
	for _, tc := range []struct {
		name string
		// clientUID is the user of the client of the request. procUID
		// is the user of the process that issues the request on the file
		// of that client.
		clientUID, procUID auth.UID
		want               uint32
	}{
		{"the client of the user of the target, a process of another user", 1000, 2000, testStatusNotSent},
		{"the client of another user, a process of the user of the target", 2000, 1000, nvgpu.NV_ERR_INVALID_CLIENT},
	} {
		clients := newTestClients()
		clients.add(hTarget, tk.newProc("a", 1000).identity())
		client := clients.add(hRequest, tk.newProc("a", tc.clientUID).identity())
		p := tk.newProc("a", tc.procUID)
		allocParams := nvgpu.NVB2CC_ALLOC_PARAMETERS{HClientTarget: hTarget}
		allocAddr := p.addr + 0x100
		if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
			t.Fatalf("copying out the allocation parameters: %v", err)
		}
		params := nvgpu.NVOS64_PARAMETERS{HRoot: hRequest, HObjectParent: hRequest, HObjectNew: hObject, HClass: nvgpu.MAXWELL_PROFILER_DEVICE, PAllocParms: nvgpu.P64(allocAddr), ParamsSize: uint32(allocParams.SizeBytes()), Status: testStatusNotSent}
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		fi := p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
		// The request is on the file of its client, so the process can
		// use that client.
		client.params.fd = fi.fd
		_, err := rmAllocProfilerDevice(fi, &params, true /* isNVOS64 */)
		if _, copyErr := params.CopyIn(p.task, p.addr); copyErr != nil {
			t.Fatalf("copying in the ioctl parameters: %v", copyErr)
		}
		checkSiteResult(t, tc.name, err, params.Status, tc.want)
	}
}

// TestSharedObjectClientOwner checks that the share policies of an object
// are compared with the owner of the client of the request, not with the
// process that issues the request on the file of that client.
func TestSharedObjectClientOwner(t *testing.T) {
	tk := newTestKernel(t)
	var (
		hSrc     = nvgpu.Handle{Val: 0xc1d00001}
		hRequest = nvgpu.Handle{Val: 0xc1d00002}
		hObject  = nvgpu.Handle{Val: 0x5c000001}
		hUnknown = nvgpu.Handle{Val: 0x5c0000ff}
		hNew     = nvgpu.Handle{Val: 0x5c000100}
	)
	const denied = nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
	dup := func(hObjectSrc nvgpu.Handle) func(p *testProc, fi *frontendIoctlState) (uint32, error) {
		return func(p *testProc, fi *frontendIoctlState) (uint32, error) {
			fi.nr, fi.ioctlParamsSize = nvgpu.NV_ESC_RM_DUP_OBJECT, nvgpu.SizeofNVOS55Parameters
			params := nvgpu.NVOS55_PARAMETERS{HClient: hRequest, HParent: hRequest, HObject: hNew, HClientSrc: hSrc, HObjectSrc: hObjectSrc, Status: testStatusNotSent}
			if _, err := params.CopyOut(p.task, p.addr); err != nil {
				t.Fatalf("copying out the ioctl parameters: %v", err)
			}
			_, err := rmDupObject(fi)
			if _, copyErr := params.CopyIn(p.task, p.addr); copyErr != nil {
				t.Fatalf("copying in the ioctl parameters: %v", copyErr)
			}
			return params.Status, err
		}
	}
	debugger := func(p *testProc, fi *frontendIoctlState) (uint32, error) {
		fi.nr, fi.ioctlParamsSize = nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters
		allocParams := nvgpu.NV83DE_ALLOC_PARAMETERS{HAppClient: hSrc, HClass3DObject: hObject}
		allocAddr := p.addr + 0x100
		if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
			t.Fatalf("copying out the allocation parameters: %v", err)
		}
		params := nvgpu.NVOS64_PARAMETERS{HRoot: hRequest, HObjectParent: hRequest, HObjectNew: hNew, HClass: nvgpu.GT200_DEBUGGER, PAllocParms: nvgpu.P64(allocAddr), ParamsSize: uint32(allocParams.SizeBytes()), Status: testStatusNotSent}
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		_, err := rmAllocSMDebuggerSession(fi, &params, true /* isNVOS64 */)
		if _, copyErr := params.CopyIn(p.task, p.addr); copyErr != nil {
			t.Fatalf("copying in the ioctl parameters: %v", copyErr)
		}
		return params.Status, err
	}
	for _, tc := range []struct {
		name string
		// policy is the share policy of the object, or nil for the
		// default list, which gives the right to duplicate to the process
		// of the client.
		policy *nvgpu.RS_SHARE_POLICY
		run    func(p *testProc, fi *frontendIoctlState) (uint32, error)
	}{
		{"NV_ESC_RM_DUP_OBJECT", nil, dup(hObject)},
		{"NV_ESC_RM_DUP_OBJECT, unknown object", nil, dup(hUnknown)},
		{"GT200_DEBUGGER", testPolicy(nvgpu.RS_SHARE_TYPE_PID, 0, testRightDebug, nvgpu.Handle{}), debugger},
	} {
		for _, who := range []struct {
			name string
			// If ownerHasRight is true, the client of the request is of
			// the process of the source client, and another process issues
			// the request. If not, it is the other way around.
			ownerHasRight bool
			want          uint32
		}{
			{"the client of the process that has the right, another process", true, testStatusNotSent},
			{"the client of another process, the process that has the right", false, denied},
		} {
			srcOwner, other := tk.newProc("a", 1000), tk.newProc("a", 1000)
			clientOwner, p := srcOwner, other
			if !who.ownerHasRight {
				clientOwner, p = other, srcOwner
			}
			clients := newTestClients()
			src := clients.add(hSrc, srcOwner.identity())
			clients.addObject(src, hObject, hSrc)
			if tc.policy != nil {
				clients.share(src, hObject, tc.policy)
			}
			client := clients.add(hRequest, clientOwner.identity())
			fi := p.frontendState(clients.nvp, 0, 0)
			// The request is on the file of its client, so the process
			// can use that client.
			client.params.fd = fi.fd
			status, err := tc.run(p, fi)
			checkSiteResult(t, tc.name+": "+who.name, err, status, who.want)
		}
	}
}

// TestOwnedClientSites checks the handlers that apply the rule clientOwned
// to a client that the host driver does not check. A process can name the
// client only if it is the process of the client, if the request is on the
// file of the client or on a file that is registered to it, or if the
// process has the file of the client in its FD table.
func TestOwnedClientSites(t *testing.T) {
	tk := newTestKernel(t)
	owner := tk.newProc("a", 1000)
	// copied fails the test if a copy to or from the memory of a test
	// process failed.
	// sub is the test or subtest that runs.
	sub := t
	copied := func(_ int, err error) {
		sub.Helper()
		if err != nil {
			sub.Fatalf("copying the parameters: %v", err)
		}
	}
	others := []struct {
		name string
		proc *testProc
	}{
		{"another process of the user", tk.newProc("a", 1000)},
		{"a process of the user in another container", tk.newProc("b", 1000)},
		{"a process of another user", tk.newProc("a", 2000)},
	}
	var (
		hClient = nvgpu.Handle{Val: 0xc1d00001}
		hOther  = nvgpu.Handle{Val: 0xc1d00002}
		hObject = nvgpu.Handle{Val: 0x5c000001}
		unknown = nvgpu.Handle{Val: 0xc1d000ff}
	)
	clients := newTestClients()
	nvp := clients.nvp
	client := clients.add(hClient, owner.identity())
	// hOther is the client of the process that issues the request, where a
	// request names a second client.
	other := clients.add(hOther, procIdentity{})
	// Each process has a file for events.
	eventFDs := make(map[*testProc]int32)
	for _, p := range append([]*testProc{owner}, others[0].proc, others[1].proc, others[2].proc) {
		fdNum, err := p.task.FDTable().NewFD(p.task, 0, &tk.newFrontendFile(nvp, 0, nil).vfsfd, kernel.FDFlags{})
		if err != nil {
			t.Fatalf("NewFD(): %v", err)
		}
		eventFDs[p] = fdNum
	}
	const (
		sent          = testStatusNotSent
		invalidClient = nvgpu.NV_ERR_INVALID_CLIENT
	)
	for _, tc := range []struct {
		name string
		nr   uint32
		size uint32
		// run issues the request fi from p, which names the client h, and
		// returns the status and the error of the request.
		run func(p *testProc, fi *frontendIoctlState, h nvgpu.Handle) (uint32, error)
		// wantUnknown is the status for a client that nvproxy does not know.
		wantUnknown uint32
	}{
		{
			name: "NV_ESC_ALLOC_OS_EVENT",
			nr:   nvgpu.NV_ESC_ALLOC_OS_EVENT,
			size: uint32((*nvgpu.IoctlAllocOSEvent)(nil).SizeBytes()),
			run: func(p *testProc, fi *frontendIoctlState, h nvgpu.Handle) (uint32, error) {
				params := nvgpu.IoctlAllocOSEvent{HClient: h, FD: uint32(eventFDs[p]), Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := frontendIoctlHasFD[nvgpu.IoctlAllocOSEvent](fi)
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			wantUnknown: invalidClient,
		},
		{
			name: "NV_ESC_FREE_OS_EVENT",
			nr:   nvgpu.NV_ESC_FREE_OS_EVENT,
			size: uint32((*nvgpu.IoctlFreeOSEvent)(nil).SizeBytes()),
			run: func(p *testProc, fi *frontendIoctlState, h nvgpu.Handle) (uint32, error) {
				params := nvgpu.IoctlFreeOSEvent{HClient: h, FD: uint32(eventFDs[p]), Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := frontendIoctlHasFD[nvgpu.IoctlFreeOSEvent](fi)
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			wantUnknown: invalidClient,
		},
		{
			name: "NV_ESC_EXPORT_TO_DMABUF_FD",
			nr:   nvgpu.NV_ESC_EXPORT_TO_DMABUF_FD,
			size: uint32((*nvgpu.IoctlExportToDMABufFD)(nil).SizeBytes()),
			run: func(p *testProc, fi *frontendIoctlState, h nvgpu.Handle) (uint32, error) {
				params := nvgpu.IoctlExportToDMABufFD{FD: -1, HClient: h, Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := frontendExportToDMABufFD[nvgpu.IoctlExportToDMABufFD](fi)
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			wantUnknown: nvgpu.NV_ERR_INVALID_OBJECT_HANDLE,
		},
		{
			name: "NV2080_CTRL_CMD_GPU_EXEC_REG_OPS",
			nr:   nvgpu.NV_ESC_RM_CONTROL,
			size: nvgpu.SizeofNVOS54Parameters,
			run: func(p *testProc, fi *frontendIoctlState, h nvgpu.Handle) (uint32, error) {
				ctrlParams := nvgpu.NV2080_CTRL_GPU_EXEC_REG_OPS_PARAMS{HClientTarget: h}
				ctrlAddr := p.addr + 0x100
				copied(ctrlParams.CopyOut(p.task, ctrlAddr))
				params := nvgpu.NVOS54_PARAMETERS{HClient: hOther, HObject: hObject, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(ctrlParams.SizeBytes()), Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := ctrlGpuExecRegOps(fi, &params)
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			wantUnknown: invalidClient,
		},
		{
			name: "NV01_EVENT_OS_EVENT",
			nr:   nvgpu.NV_ESC_RM_ALLOC,
			size: nvgpu.SizeofNVOS64Parameters,
			run: func(p *testProc, fi *frontendIoctlState, h nvgpu.Handle) (uint32, error) {
				other.owner = p.identity()
				allocParams := nvgpu.NV0005_ALLOC_PARAMETERS{HParentClient: h, Data: nvgpu.P64(eventFDs[p])}
				allocAddr := p.addr + 0x100
				copied(allocParams.CopyOut(p.task, allocAddr))
				params := nvgpu.NVOS64_PARAMETERS{HRoot: hOther, HObjectParent: hOther, HObjectNew: hObject, HClass: nvgpu.NV01_EVENT_OS_EVENT, PAllocParms: nvgpu.P64(allocAddr), Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := rmAllocEventOSEvent(fi, &params, true /* isNVOS64 */)
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			wantUnknown: invalidClient,
		},
		{
			// The host driver does not check the client of a legacy GSS
			// control against the file.
			name: "legacy GSS control",
			nr:   nvgpu.NV_ESC_RM_CONTROL,
			size: nvgpu.SizeofNVOS54Parameters,
			run: func(p *testProc, fi *frontendIoctlState, h nvgpu.Handle) (uint32, error) {
				params := nvgpu.NVOS54_PARAMETERS{HClient: h, HObject: h, Cmd: nvgpu.RM_GSS_LEGACY_MASK | 1, Status: sent}
				copied(params.CopyOut(p.task, p.addr))
				_, err := rmControl(fi)
				copied(params.CopyIn(p.task, p.addr))
				return params.Status, err
			},
			wantUnknown: invalidClient,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub = t
			// The requests change the clients.
			clients = newTestClients()
			nvp = clients.nvp
			client = clients.add(hClient, owner.identity())
			other = clients.add(hOther, procIdentity{})
			status, err := tc.run(owner, owner.frontendState(nvp, tc.nr, tc.size), hClient)
			checkSiteResult(t, "the process of the client, on another file", err, status, sent)
			for _, from := range others {
				p := from.proc
				status, err := tc.run(p, p.frontendState(nvp, tc.nr, tc.size), hClient)
				checkSiteResult(t, from.name+", on another file", err, status, invalidClient)
				// The process received the file of the client.
				fi := p.frontendState(nvp, tc.nr, tc.size)
				client.params.fd = fi.fd
				status, err = tc.run(p, fi, hClient)
				client.params.fd = nil
				checkSiteResult(t, from.name+", on the file of the client", err, status, sent)
				// The file of the request is registered to the file of
				// the client.
				fi = p.frontendState(nvp, tc.nr, tc.size)
				ctlFD := &frontendFD{dev: &frontendDevice{nvp: nvp}, hostFD: -1}
				fi.fd.memmapFile.ctlFD = ctlFD
				client.params.fd = ctlFD
				status, err = tc.run(p, fi, hClient)
				client.params.fd = nil
				checkSiteResult(t, from.name+", on a file that is registered to the file of the client", err, status, sent)
				// The FD table of the process holds the file of the client,
				// as after fork().
				held := tk.newFrontendFile(nvp, 0, nil)
				heldNum, fdErr := p.task.FDTable().NewFD(p.task, 0, &held.vfsfd, kernel.FDFlags{})
				if fdErr != nil {
					t.Fatalf("NewFD(): %v", fdErr)
				}
				client.params.fd = held
				status, err = tc.run(p, p.frontendState(nvp, tc.nr, tc.size), hClient)
				checkSiteResult(t, from.name+", with the file of the client in its FD table", err, status, sent)
				p.task.FDTable().Remove(p.task, heldNum).DecRef(p.task)
				status, err = tc.run(p, p.frontendState(nvp, tc.nr, tc.size), hClient)
				checkSiteResult(t, from.name+", after it closed the file of the client", err, status, invalidClient)
				client.params.fd = nil
			}
			status, err = tc.run(owner, owner.frontendState(nvp, tc.nr, tc.size), unknown)
			checkSiteResult(t, "a client that nvproxy does not know", err, status, tc.wantUnknown)
		})
	}
}

// TestAllocMemoryMappingSite checks that NV_ESC_RM_ALLOC_MEMORY with a
// mapping refuses a process other than the process of the client, also on
// the file of the client.
func TestAllocMemoryMappingSite(t *testing.T) {
	tk := newTestKernel(t)
	hClient := nvgpu.Handle{Val: 0xc1d00001}
	clients := newTestClients()
	nvp := clients.nvp
	owner := tk.newProc("a", 1000)
	client := clients.add(hClient, owner.identity())
	const noMap = nvgpu.NVOS02_FLAGS_MAPPING_NO_MAP << nvgpu.NVOS02_FLAGS_MAPPING_SHIFT
	for _, tc := range []struct {
		name  string
		proc  *testProc
		flags uint32
		// If otherFile is true, the request is not on the file of the client.
		otherFile bool
		// If heldFile is true, the process also holds the file of the client.
		heldFile bool
		// If registered is true, the file of the request is registered to
		// the file of the client.
		registered bool
		// If refused is true, the request is refused: with a status if it
		// is not on the file of the client, and with an error if it is. The
		// host driver then cannot make the mapping.
		refused bool
	}{
		{"the process of the client", owner, 0, false, false, false, false},
		{"another process of the user", tk.newProc("a", 1000), 0, false, false, false, true},
		{"another process of the user, without a mapping", tk.newProc("a", 1000), noMap, false, false, false, false},
		{"a process of the user in another container", tk.newProc("b", 1000), 0, false, false, false, true},
		{"a process of another user", tk.newProc("a", 2000), 0, false, false, false, true},
		{"another process on another file", tk.newProc("a", 1000), 0, true, false, false, true},
		{"another process that holds the file of the client, on another file", tk.newProc("a", 1000), 0, true, true, false, true},
		{"another process that holds the file of the client, on another file, without a mapping", tk.newProc("a", 1000), noMap, true, true, false, false},
		{"another process on a file that is registered to the file of the client", tk.newProc("a", 1000), 0, false, false, true, true},
		{"the process of the client on a file that is registered to the file of the client", owner, 0, false, false, true, false},
	} {
		p := tc.proc
		fdNum, err := p.task.FDTable().NewFD(p.task, 0, &tk.newFrontendFile(nvp, 0, nil).vfsfd, kernel.FDFlags{})
		if err != nil {
			t.Fatalf("NewFD(): %v", err)
		}
		params := nvgpu.IoctlNVOS02ParametersWithFD{FD: fdNum}
		params.Params = nvgpu.NVOS02_PARAMETERS{HRoot: hClient, HObjectParent: hClient, HClass: nvgpu.NV01_MEMORY_SYSTEM, Flags: tc.flags, Status: testStatusNotSent}
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		fi := p.frontendState(nvp, nvgpu.NV_ESC_RM_ALLOC_MEMORY, uint32(params.SizeBytes()))
		client.params.fd = fi.fd
		if tc.otherFile {
			client.params.fd = &frontendFD{}
		}
		if tc.heldFile {
			client.params.fd = tk.newFrontendFile(nvp, 0, nil)
			p.install(t, client.params.fd)
		}
		if tc.registered {
			client.params.fd = &frontendFD{dev: &frontendDevice{nvp: nvp}, hostFD: -1}
			fi.fd.memmapFile.ctlFD = client.params.fd
		}
		_, err = rmAllocMemorySystem(fi, &params)
		var out nvgpu.IoctlNVOS02ParametersWithFD
		if _, copyErr := out.CopyIn(p.task, p.addr); copyErr != nil {
			t.Fatalf("copying in the ioctl parameters: %v", copyErr)
		}
		if !tc.refused {
			checkSiteResult(t, tc.name, err, out.Params.Status, testStatusNotSent)
		} else if tc.otherFile {
			checkSiteResult(t, tc.name, err, out.Params.Status, nvgpu.NV_ERR_INVALID_CLIENT)
		} else if !errors.Is(err, linuxerr.EINVAL) || out.Params.Status != testStatusNotSent {
			t.Errorf("%s: got the error %v and the status %#x, want EINVAL and no status", tc.name, err, out.Params.Status)
		}
	}
}

// TestShareListStaysBounded checks that the share policy list of a
// client does not grow with the clients that it was shared with and that
// were freed.
func TestShareListStaysBounded(t *testing.T) {
	hOwner := nvgpu.Handle{Val: 0xc1d00001}
	hObject := nvgpu.Handle{Val: 0x5c000001}
	clients := newTestClients()
	nvp := clients.nvp
	owner := clients.add(hOwner, procIdentity{tg: testTG(), euid: 1000})
	clients.addObject(owner, hObject, hOwner)
	const compose = nvgpu.RS_SHARE_ACTION_FLAG_COMPOSE
	for i := uint32(0); i < 100; i++ {
		// The host driver gives a new handle to each new client.
		hTarget := nvgpu.Handle{Val: 0xc1d10000 + i}
		target := clients.add(hTarget, procIdentity{tg: testTG(), euid: 2000})
		clients.share(owner, hOwner, testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, compose, testRightDup, hTarget))
		if !clients.sharesRight(owner, hObject, nvgpu.RS_ACCESS_DUP_OBJECT, target, target.owner) {
			t.Fatalf("the client %v that the object is shared with has no right", hTarget)
		}
		target.params.fd = &frontendFD{}
		target.objsMu.Lock()
		nvp.objFree(context.Background(), target, hTarget)
		target.objsMu.Unlock()
	}
	// The list has the default policy and the policy for the last client.
	if got := len(owner.share.policies); got > 2 {
		t.Errorf("the list of the client has %d policies, want at most 2", got)
	}
	// An object that copies the list of the client does not copy the
	// policies for freed clients.
	clients.share(owner, hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, compose, testRightDebug, nvgpu.Handle{}))
	if got := len(owner.resources[hObject].share.policies); got > 2 {
		t.Errorf("the list of the object has %d policies, want at most 2", got)
	}
}

// TestShareListFreedRequiredClient checks that a policy with the require
// flag for a client keeps its effect when the client is freed, as in the
// host driver, and that the list does not grow with such clients.
func TestShareListFreedRequiredClient(t *testing.T) {
	const (
		compose = nvgpu.RS_SHARE_ACTION_FLAG_COMPOSE
		require = nvgpu.RS_SHARE_ACTION_FLAG_REQUIRE
	)
	hOwner := nvgpu.Handle{Val: 0xc1d00001}
	hOther := nvgpu.Handle{Val: 0xc1d00002}
	hObject := nvgpu.Handle{Val: 0x5c000001}
	clients := newTestClients()
	nvp := clients.nvp
	owner := clients.add(hOwner, procIdentity{tg: testTG(), euid: 1000})
	clients.addObject(owner, hObject, hOwner)
	other := clients.add(hOther, procIdentity{tg: testTG(), euid: 2000})
	free := func(client *rootClient) {
		client.params.fd = &frontendFD{}
		client.objsMu.Lock()
		nvp.objFree(context.Background(), client, client.handle)
		client.objsMu.Unlock()
	}
	hasDup := func(dst *rootClient) bool {
		return clients.sharesRight(owner, hObject, nvgpu.RS_ACCESS_DUP_OBJECT, dst, dst.owner)
	}
	all := testPolicy(nvgpu.RS_SHARE_TYPE_ALL, compose, testRightDup, nvgpu.Handle{})
	clients.share(owner, hOwner, all)
	if !hasDup(other) {
		t.Fatalf("a policy for all clients gives no right")
	}

	// A new client with the handle of the freed client gets the entry
	// when a request names it, as in the host driver.
	hTarget := nvgpu.Handle{Val: 0xc1d10000}
	required := testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, compose|require, testRightDup, hTarget)
	target := clients.add(hTarget, procIdentity{tg: testTG(), euid: 2000})
	clients.share(owner, hOwner, required)
	if !hasDup(target) || hasDup(other) {
		t.Errorf("a required client: got the rights %t for it and %t for another client, want true and false", hasDup(target), hasDup(other))
	}
	free(target)
	if hasDup(other) {
		t.Errorf("a client has the right after the required client was freed")
	}
	target = clients.add(hTarget, procIdentity{tg: testTG(), euid: 2000})
	if hasDup(target) {
		t.Errorf("a new client with the handle of the required client has the right before a request names it")
	}
	clients.share(owner, hOwner, required)
	if !hasDup(target) || hasDup(other) {
		t.Errorf("a new required client with the same handle: got the rights %t for it and %t for another client, want true and false", hasDup(target), hasDup(other))
	}
	if got := len(owner.share.policies); got != 3 {
		t.Errorf("the list of the client has %d policies, want 3", got)
	}
	free(target)

	// The policies of freed clients stay in effect after later changes.
	for i := uint32(1); i < 100; i++ {
		h := nvgpu.Handle{Val: hTarget.Val + i}
		c := clients.add(h, procIdentity{tg: testTG(), euid: 2000})
		clients.share(owner, hOwner, testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, compose|require, testRightDup, h))
		if hasDup(c) || hasDup(other) {
			t.Fatalf("a client has the right after a required client was freed")
		}
		free(c)
	}
	clients.share(owner, hOwner, all)
	if hasDup(other) {
		t.Errorf("a client has the right after the required clients were freed")
	}
	// The list has the default policy, the policy for all clients and one
	// entry for the freed clients.
	if got := len(owner.share.policies); got != 3 {
		t.Errorf("the list of the client has %d policies, want 3", got)
	}
	// A request cannot change the entry for the freed clients.
	clients.share(owner, hOwner, testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, compose|require|nvgpu.RS_SHARE_ACTION_FLAG_REVOKE, testRightDup, nvgpu.Handle{}))
	if hasDup(other) {
		t.Errorf("a revoke for the null handle removed the policies of the freed clients")
	}
}

// TestRestoreOrder checks that a restore allocates an object after the
// clients that its allocation parameters name.
func TestRestoreOrder(t *testing.T) {
	hA := nvgpu.Handle{Val: 0xc1d00001}
	hProfiler := nvgpu.Handle{Val: 0x5c000001}
	clients := newTestClients()
	nvp := clients.nvp
	a := clients.add(hA, procIdentity{tg: testTG(), euid: 1000})
	var checks []clientCheck
	for i := uint32(0); i < 32; i++ {
		h := nvgpu.Handle{Val: 0xc1d00100 + i}
		clients.add(h, procIdentity{tg: testTG(), euid: 1000})
		checks = append(checks, clientCheck{handle: h})
	}
	a.objsMu.Lock()
	nvp.objAdd(context.Background(), a, hProfiler, nvgpu.MAXWELL_PROFILER_DEVICE, &rmAllocObject{otherClients: nvp.clientRefs(checks)}, hA)
	a.objsMu.Unlock()
	// The order of a Go map is random, so make the order many times.
	for run := 0; run < 100; run++ {
		order := nvp.restoreOrder()
		if len(order) != 34 {
			t.Fatalf("the order has %d objects, want 34", len(order))
		}
		restored := make(map[nvgpu.Handle]bool)
		for _, o := range order {
			if o.handle != hProfiler {
				restored[o.handle] = true
				continue
			}
			for _, check := range checks {
				if !restored[check.handle] {
					t.Fatalf("the client %v is after the object that names it", check.handle)
				}
			}
		}
	}
}

// testDeviceParams returns the saved parameters of a device with the given
// device instance.
func testDeviceParams(deviceInst uint32) capturedRmAllocParams {
	allocParams := nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: deviceInst}
	buf := make([]byte, allocParams.SizeBytes())
	allocParams.MarshalBytes(buf)
	return capturedRmAllocParams{allocParams: buf}
}

// TestRestoreOrderShareDevice checks that a restore allocates the objects
// below a device with a share client after the devices of the share client
// for the same GPU. The host driver takes the address space from such a
// device when an object below first uses the default address space.
func TestRestoreOrderShareDevice(t *testing.T) {
	var (
		hA      = nvgpu.Handle{Val: 0xc1d00001}
		hB      = nvgpu.Handle{Val: 0xc1d00002}
		hC      = nvgpu.Handle{Val: 0xc1d00003}
		hDevA   = nvgpu.Handle{Val: 0x5c000001}
		hChild  = nvgpu.Handle{Val: 0x5c000002}
		hDevB   = nvgpu.Handle{Val: 0x5c000003}
		hDevB2  = nvgpu.Handle{Val: 0x5c000004}
		hOtherB = nvgpu.Handle{Val: 0x5c000005}
		hDevC   = nvgpu.Handle{Val: 0x5c000006}
	)
	ctx := context.Background()
	// build makes the objects. The device of a shares the client b, and
	// the first device of b shares the client c. If cycle is true, the
	// device of c shares the client a.
	build := func(cycle bool) *nvproxy {
		clients := newTestClients()
		nvp := clients.nvp
		a := clients.add(hA, procIdentity{tg: testTG(), euid: 1000})
		b := clients.add(hB, procIdentity{tg: testTG(), euid: 1000})
		c := clients.add(hC, procIdentity{tg: testTG(), euid: 1000})
		for i := uint32(0); i < 16; i++ {
			clients.add(nvgpu.Handle{Val: 0xc1d00100 + i}, procIdentity{tg: testTG(), euid: 1000})
		}
		refs := func(h nvgpu.Handle) []clientRef {
			return nvp.clientRefs([]clientCheck{{handle: h}})
		}
		device := func(client *rootClient, clientH, h nvgpu.Handle, deviceInst uint32, share []clientRef) {
			client.objsMu.Lock()
			defer client.objsMu.Unlock()
			nvp.objAdd(ctx, client, h, nvgpu.NV01_DEVICE_0, &rmAllocObject{params: testDeviceParams(deviceInst), otherClients: share, reservesClients: len(share) != 0}, clientH)
		}
		device(a, hA, hDevA, 2, refs(hB))
		device(b, hB, hDevB, 2, refs(hC))
		device(b, hB, hDevB2, 2, nil)
		device(b, hB, hOtherB, 3, nil)
		if cycle {
			device(c, hC, hDevC, 2, refs(hA))
		} else {
			device(c, hC, hDevC, 2, nil)
		}
		a.objsMu.Lock()
		nvp.objAdd(ctx, a, hChild, nvgpu.KEPLER_CHANNEL_GROUP_A, &rmAllocObject{}, hDevA)
		a.objsMu.Unlock()
		return nvp
	}
	for _, cycle := range []bool{false, true} {
		// The order of a Go map is random, so make the order many times.
		for run := 0; run < 200; run++ {
			nvp := build(cycle)
			order := nvp.restoreOrder()
			if want := 3 + 16 + 6; len(order) != want {
				t.Fatalf("cycle = %t: the order has %d objects, want %d", cycle, len(order), want)
			}
			index := make(map[nvgpu.Handle]int)
			for i, o := range order {
				index[o.handle] = i
			}
			before := func(first, second nvgpu.Handle) {
				t.Helper()
				if index[first] > index[second] {
					t.Fatalf("cycle = %t: the object %v is after the object %v", cycle, first, second)
				}
			}
			before(hA, hDevA)
			before(hB, hDevA)
			before(hDevA, hChild)
			before(hC, hDevB)
			if cycle {
				// No order of the three devices is right for the host
				// driver. Each device is still after its clients.
				before(hA, hDevC)
				continue
			}
			before(hDevB, hChild)
			before(hDevB2, hChild)
			before(hDevC, hChild)
			before(hDevC, hDevB)
		}
	}
}

// TestSharePolicyParentCycle checks that the search for the share policy
// list of an object ends, with no policy, if the parents of the objects
// form a cycle.
func TestSharePolicyParentCycle(t *testing.T) {
	var (
		hClient = nvgpu.Handle{Val: 0xc1d00001}
		hOther  = nvgpu.Handle{Val: 0xc1d00002}
		hA      = nvgpu.Handle{Val: 0x5c000001}
		hB      = nvgpu.Handle{Val: 0x5c000002}
	)
	owner := procIdentity{tg: testTG(), euid: 1000}
	clients := newTestClients()
	client := clients.add(hClient, owner)
	other := clients.add(hOther, owner)
	clients.addObject(client, hA, hClient)
	clients.addObject(client, hB, hA)
	if !clients.sharesRight(client, hB, nvgpu.RS_ACCESS_DUP_OBJECT, other, owner) {
		t.Fatalf("the object is not shared with the process of its client")
	}
	client.objsMu.Lock()
	client.resources[hA].parent = hB
	client.objsMu.Unlock()
	shared := make(chan bool, 1)
	go func() {
		shared <- clients.sharesRight(client, hB, nvgpu.RS_ACCESS_DUP_OBJECT, other, owner)
	}()
	select {
	case ok := <-shared:
		if ok {
			t.Errorf("an object below a cycle of parents is shared")
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the search for the share policy list does not end")
	}
}

// TestOrphanReleasesOfTwoClients checks that the unlock function for two
// clients calls the release functions of both with neither client locked.
func TestOrphanReleasesOfTwoClients(t *testing.T) {
	clients := newTestClients()
	a := clients.add(nvgpu.Handle{Val: 0xc1d00001}, procIdentity{tg: testTG(), euid: 1000})
	b := clients.add(nvgpu.Handle{Val: 0xc1d00002}, procIdentity{tg: testTG(), euid: 1000})
	for _, order := range [][2]*rootClient{{a, b}, {b, a}} {
		_, _, unlock := clients.nvp.getClientsWithLock(context.Background(), order[0].handle, order[1].handle)
		called := 0
		release := func() {
			called++
			unlocked := make(chan struct{})
			go func() {
				defer close(unlocked)
				for _, client := range []*rootClient{a, b} {
					func() {
						client.objsMu.Lock()
						defer client.objsMu.Unlock()
					}()
				}
			}()
			select {
			case <-unlocked:
			case <-time.After(30 * time.Second):
				t.Fatalf("a client is locked during a release")
			}
		}
		a.orphanReleases = append(a.orphanReleases, release)
		b.orphanReleases = append(b.orphanReleases, release)
		unlock()
		if called != 2 {
			t.Errorf("unlock called %d release functions, want 2", called)
		}
		if len(a.orphanReleases) != 0 || len(b.orphanReleases) != 0 {
			t.Errorf("unlock left release functions")
		}
	}
}

// TestDebuggerSite checks that the allocation of a GT200_DEBUGGER for an
// object of another client needs the right to debug the object.
func TestDebuggerSite(t *testing.T) {
	procs := newTestSiteProcs(t)
	var (
		hApp      = nvgpu.Handle{Val: 0xc1d00001}
		hDebugger = nvgpu.Handle{Val: 0xc1d00002}
		hObject   = nvgpu.Handle{Val: 0x5c000001}
		none      = nvgpu.Handle{}
	)
	const denied = nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
	for _, tc := range []struct {
		name     string
		policy   *nvgpu.RS_SHARE_POLICY
		sameUser uint32
		other    uint32
	}{
		{"default list", nil, denied, denied},
		{"right to duplicate for all", testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, none), denied, denied},
		{"right to debug for the user", testPolicy(nvgpu.RS_SHARE_TYPE_OS_SECURITY_TOKEN, 0, testRightDebug, none), testStatusNotSent, denied},
		{"right to debug for all", testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDebug, none), testStatusNotSent, testStatusNotSent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clients := newTestClients()
			app := clients.add(hApp, procs.owner.identity())
			clients.addObject(app, hObject, hApp)
			if tc.policy != nil {
				clients.share(app, hObject, tc.policy)
			}
			for _, from := range []struct {
				name string
				proc *testProc
				want uint32
			}{
				{"another process of the user", procs.sameUser, tc.sameUser},
				{"a process of the user in another container", procs.otherContainer, tc.sameUser},
				{"a process of another user", procs.otherUser, tc.other},
			} {
				p := from.proc
				clients.add(hDebugger, p.identity())
				allocParams := nvgpu.NV83DE_ALLOC_PARAMETERS{HAppClient: hApp, HClass3DObject: hObject}
				allocAddr := p.addr + 0x100
				if _, err := allocParams.CopyOut(p.task, allocAddr); err != nil {
					t.Fatalf("copying out the allocation parameters: %v", err)
				}
				params := nvgpu.NVOS64_PARAMETERS{HRoot: hDebugger, HObjectParent: hDebugger, HObjectNew: nvgpu.Handle{Val: 0x5c000100}, HClass: nvgpu.GT200_DEBUGGER, PAllocParms: nvgpu.P64(allocAddr), ParamsSize: uint32(allocParams.SizeBytes()), Status: testStatusNotSent}
				if _, err := params.CopyOut(p.task, p.addr); err != nil {
					t.Fatalf("copying out the ioctl parameters: %v", err)
				}
				_, err := rmAllocSMDebuggerSession(p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &params, true /* isNVOS64 */)
				var out nvgpu.NVOS64_PARAMETERS
				if _, copyErr := out.CopyIn(p.task, p.addr); copyErr != nil {
					t.Fatalf("copying in the ioctl parameters: %v", copyErr)
				}
				checkSiteResult(t, from.name, err, out.Status, from.want)
			}
		})
	}
}

// testUVMSharedObjectSite checks that the UVM ioctl cmd, for which the host
// driver duplicates an object, refuses a process that the share policies of
// the object give no right to. newParams returns the parameters for the
// client h, with a status that no code under test sets. status returns the
// status in the parameters. unknown is the status of the host driver for
// a client that does not exist.
func testUVMSharedObjectSite[Params any, PtrParams hasFrontendFDSharedObjectAndStatusPtr[Params]](t *testing.T, cmd uint32, unknown uint32, newParams func(h nvgpu.Handle) Params, status func(p *Params) uint32) {
	procs := newTestSiteProcs(t)
	var (
		hClient = testUVMClient
		hObject = testUVMObject
		none    = nvgpu.Handle{}
	)
	const (
		denied = nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
		sent   = testStatusNotSent
	)
	type want struct{ owner, sameUser, otherContainer, otherUser uint32 }
	for _, tc := range []struct {
		name   string
		policy *nvgpu.RS_SHARE_POLICY
		want   want
	}{
		{"default list", nil, want{sent, denied, denied, denied}},
		{"user", testPolicy(nvgpu.RS_SHARE_TYPE_OS_SECURITY_TOKEN, 0, testRightDup, none), want{sent, sent, sent, denied}},
		{"all", testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, none), want{sent, sent, sent, sent}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clients := newTestClients()
			client := clients.add(hClient, procs.owner.identity())
			clients.addObject(client, hObject, hClient)
			// The host driver duplicates the parent of a channel.
			clients.addObject(client, testUVMChannel, hObject)
			if tc.policy != nil {
				clients.share(client, hObject, tc.policy)
			}
			for _, from := range []struct {
				name string
				proc *testProc
				want uint32
			}{
				{"the process of the client", procs.owner, tc.want.owner},
				{"another process of the user", procs.sameUser, tc.want.sameUser},
				{"a process of the user in another container", procs.otherContainer, tc.want.otherContainer},
				{"a process of another user", procs.otherUser, tc.want.otherUser},
			} {
				p := from.proc
				for _, h := range []nvgpu.Handle{hClient, {Val: 0xc1d000ff}} {
					params := newParams(h)
					if _, err := PtrParams(&params).CopyOut(p.task, p.addr); err != nil {
						t.Fatalf("copying out the ioctl parameters: %v", err)
					}
					_, err := uvmIoctlHasFrontendFD[Params, PtrParams](&uvmIoctlState{
						nvp:             clients.nvp,
						hostFD:          -1,
						cmd:             cmd,
						ctx:             p.task,
						t:               p.task,
						ioctlParamsAddr: p.addr,
					})
					var out Params
					if _, copyErr := PtrParams(&out).CopyIn(p.task, p.addr); copyErr != nil {
						t.Fatalf("copying in the ioctl parameters: %v", copyErr)
					}
					if h == hClient {
						checkSiteResult(t, from.name, err, status(&out), from.want)
					} else {
						checkSiteResult(t, from.name+", unknown client", err, status(&out), unknown)
					}
				}
			}
		})
	}
}

var (
	testUVMClient  = nvgpu.Handle{Val: 0xc1d00001}
	testUVMObject  = nvgpu.Handle{Val: 0x5c000001}
	testUVMChannel = nvgpu.Handle{Val: 0x5c000002}
)

// TestUVMSharedObjectSite runs testUVMSharedObjectSite for each UVM ioctl
// that names an object of a client.
func TestUVMSharedObjectSite(t *testing.T) {
	const sent = testStatusNotSent
	t.Run("UVM_REGISTER_GPU_VASPACE", func(t *testing.T) {
		testUVMSharedObjectSite(t, nvgpu.UVM_REGISTER_GPU_VASPACE, nvgpu.NV_ERR_INVALID_CLIENT, func(h nvgpu.Handle) nvgpu.UVM_REGISTER_GPU_VASPACE_PARAMS {
			return nvgpu.UVM_REGISTER_GPU_VASPACE_PARAMS{RMCtrlFD: -1, HClient: h, HVASpace: testUVMObject, RMStatus: sent}
		}, func(p *nvgpu.UVM_REGISTER_GPU_VASPACE_PARAMS) uint32 { return p.RMStatus })
	})
	t.Run("UVM_REGISTER_CHANNEL", func(t *testing.T) {
		testUVMSharedObjectSite(t, nvgpu.UVM_REGISTER_CHANNEL, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE, func(h nvgpu.Handle) nvgpu.UVM_REGISTER_CHANNEL_PARAMS {
			return nvgpu.UVM_REGISTER_CHANNEL_PARAMS{RMCtrlFD: -1, HClient: h, HChannel: testUVMChannel, RMStatus: sent}
		}, func(p *nvgpu.UVM_REGISTER_CHANNEL_PARAMS) uint32 { return p.RMStatus })
	})
	t.Run("UVM_MAP_EXTERNAL_ALLOCATION", func(t *testing.T) {
		testUVMSharedObjectSite(t, nvgpu.UVM_MAP_EXTERNAL_ALLOCATION, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE, func(h nvgpu.Handle) nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS {
			return nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS{RMCtrlFD: -1, HClient: h.Val, HMemory: testUVMObject.Val, RMStatus: sent}
		}, func(p *nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS) uint32 { return p.RMStatus })
	})
	t.Run("UVM_MAP_EXTERNAL_ALLOCATION_V550", func(t *testing.T) {
		testUVMSharedObjectSite(t, nvgpu.UVM_MAP_EXTERNAL_ALLOCATION, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE, func(h nvgpu.Handle) nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS_V550 {
			return nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS_V550{RMCtrlFD: -1, HClient: h.Val, HMemory: testUVMObject.Val, RMStatus: sent}
		}, func(p *nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS_V550) uint32 { return p.RMStatus })
	})
}

// TestUVMSharedObjectControlFile checks a UVM ioctl that names an object of
// a client and a file: the client is not locked after the request, whether
// the request names a file of the control device or not.
func TestUVMSharedObjectControlFile(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	clients := newTestClients()
	client := clients.add(testUVMClient, p.identity())
	clients.addObject(client, testUVMObject, testUVMClient)
	ctl := tk.newFrontendFile(clients.nvp, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE, nil)
	ctlNum, err := p.task.FDTable().NewFD(p.task, 0, &ctl.vfsfd, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(): %v", err)
	}
	// A file that is not of a frontend device. It stays open.
	other := &uvmFD{hostFD: -1}
	vd := tk.k.VFS().NewAnonVirtualDentry("[nvproxy-test]")
	if err := other.vfsfd.Init(other, linux.O_RDWR, p.task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("FileDescription.Init(): %v", err)
	}
	vd.DecRef(p.task)
	otherNum, err := p.task.FDTable().NewFD(p.task, 0, &other.vfsfd, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(): %v", err)
	}
	const sent = testStatusNotSent
	for _, tc := range []struct {
		name    string
		fd      int32
		h       nvgpu.Handle
		wantErr error
	}{
		{"a file of the control device", ctlNum, testUVMClient, unix.EBADF},
		{"a file of the control device, no client", ctlNum, nvgpu.Handle{}, unix.EBADF},
		{"a file descriptor without a file", ctlNum + 100, testUVMClient, linuxerr.EINVAL},
		{"a file of another device", otherNum, testUVMClient, linuxerr.EINVAL},
	} {
		params := nvgpu.UVM_REGISTER_GPU_VASPACE_PARAMS{RMCtrlFD: tc.fd, HClient: tc.h, HVASpace: testUVMObject, RMStatus: sent}
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		_, err := uvmIoctlHasFrontendFD[nvgpu.UVM_REGISTER_GPU_VASPACE_PARAMS](&uvmIoctlState{
			nvp:             clients.nvp,
			hostFD:          -1,
			cmd:             nvgpu.UVM_REGISTER_GPU_VASPACE,
			ctx:             p.task,
			t:               p.task,
			ioctlParamsAddr: p.addr,
		})
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: got the error %v, want %v", tc.name, err, tc.wantErr)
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
			t.Fatalf("%s: the client is locked after the request", tc.name)
		}
	}
	// A request that names no object and a client that does not exist
	// does not get to the host driver.
	params := nvgpu.UVM_REGISTER_GPU_PARAMS{RMCtrlFD: ctlNum, HClient: nvgpu.Handle{Val: 0xc1d000ff}, RMStatus: sent}
	if _, err := params.CopyOut(p.task, p.addr); err != nil {
		t.Fatalf("copying out the ioctl parameters: %v", err)
	}
	_, err = uvmIoctlHasFrontendFDParams(&uvmIoctlState{
		nvp:             clients.nvp,
		hostFD:          -1,
		cmd:             nvgpu.UVM_REGISTER_GPU,
		ctx:             p.task,
		t:               p.task,
		ioctlParamsAddr: p.addr,
	}, &params)
	var out nvgpu.UVM_REGISTER_GPU_PARAMS
	if _, copyErr := out.CopyIn(p.task, p.addr); copyErr != nil {
		t.Fatalf("copying in the ioctl parameters: %v", copyErr)
	}
	checkSiteResult(t, "no object, unknown client", err, out.RMStatus, nvgpu.NV_ERR_INVALID_CLIENT)
}

// newFrontendFile returns a file of the frontend device with the minor
// number minor, which has no host file. If id is not nil, it is the
// identity of the GPU of the file.
func (tk *testKernel) newFrontendFile(nvp *nvproxy, minor uint32, id *gpuIdentity) *frontendFD {
	tk.t.Helper()
	ctx := tk.k.SupervisorContext()
	root := tk.mntns.Root(ctx)
	defer root.DecRef(ctx)
	fd := &frontendFD{dev: &frontendDevice{nvp: nvp, minor: minor}, hostFD: -1}
	// A close of the file must not close the FD 0 of the test.
	fd.memmapFile.hostFD = -1
	if err := fd.vfsfd.Init(fd, linux.O_RDWR, auth.CredentialsFromContext(ctx), root.Mount(), root.Dentry(), &vfs.FileDescriptionOptions{UseDentryMetadata: true}); err != nil {
		tk.t.Fatalf("vfs.FileDescription.Init(): %v", err)
	}
	if id != nil {
		fd.gpu.Store(id)
	}
	return fd
}

// install adds fd to the FD table of p. The FD table keeps fd open until
// the end of the test.
func (p *testProc) install(t *testing.T, fd *frontendFD) {
	t.Helper()
	if _, err := p.task.FDTable().NewFD(p.task, 0, &fd.vfsfd, kernel.FDFlags{}); err != nil {
		t.Fatalf("NewFD(): %v", err)
	}
}

// testGPUProcs are processes with different frontend files in their
// FD tables.
type testGPUProcs struct {
	nvp *nvproxy
	// holder opened a file of the GPU a and a file of the control device.
	holder *testProc
	// receiver has the file of the GPU a that holder opened, as after
	// SCM_RIGHTS, and a file of the control device.
	receiver *testProc
	// other has a file of the GPU b and a file of the control device.
	other *testProc
	// unknown has a file of a GPU that the host driver gives no identity
	// for, and a file of the control device.
	unknown *testProc
	// ctlOnly has only a file of the control device.
	ctlOnly *testProc
	// zero has a file of the GPU with the device instance 0 and a file of
	// the control device.
	zero *testProc
	// devOnly has only a file of the GPU a.
	devOnly *testProc
}

var (
	testGPUA = gpuIdentity{deviceInstance: 1, uuid: nvgpu.NvUUID{0xa}, hasUUID: true}
	testGPUB = gpuIdentity{deviceInstance: 2, uuid: nvgpu.NvUUID{0xb}, hasUUID: true}
	testGPUZ = gpuIdentity{deviceInstance: 0, uuid: nvgpu.NvUUID{0xe}, hasUUID: true}
)

// reservedCounts returns, for each reserved client handle, the number of
// devices that name it.
func reservedCounts(nvp *nvproxy) map[nvgpu.Handle]int {
	nvp.clientsMu.Lock()
	defer nvp.clientsMu.Unlock()
	counts := make(map[nvgpu.Handle]int)
	for h, r := range nvp.reservedClients {
		for _, n := range r.files {
			counts[h] += n
		}
	}
	return counts
}

// sameHandles returns true if a and b have the same handles in any order.
func sameHandles(a, b []nvgpu.Handle) bool {
	order := func(x, y nvgpu.Handle) int { return cmp.Compare(x.Val, y.Val) }
	a, b = slices.Clone(a), slices.Clone(b)
	slices.SortFunc(a, order)
	slices.SortFunc(b, order)
	return slices.Equal(a, b)
}

func newTestGPUProcs(t *testing.T) *testGPUProcs {
	tk := newTestKernel(t)
	nvp := newTestClients().nvp
	const ctl = nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE
	procs := &testGPUProcs{
		nvp:      nvp,
		holder:   tk.newProc("a", 1000),
		receiver: tk.newProc("a", 1000),
		other:    tk.newProc("b", 1000),
		unknown:  tk.newProc("b", 1000),
		ctlOnly:  tk.newProc("b", 1000),
		zero:     tk.newProc("b", 1000),
		devOnly:  tk.newProc("b", 1000),
	}
	fileA := tk.newFrontendFile(nvp, 0, &testGPUA)
	procs.holder.install(t, fileA)
	procs.receiver.install(t, fileA)
	procs.other.install(t, tk.newFrontendFile(nvp, 1, &testGPUB))
	procs.unknown.install(t, tk.newFrontendFile(nvp, 2, nil))
	procs.zero.install(t, tk.newFrontendFile(nvp, 3, &testGPUZ))
	procs.devOnly.install(t, tk.newFrontendFile(nvp, 0, &testGPUA))
	for _, p := range []*testProc{procs.holder, procs.receiver, procs.other, procs.unknown, procs.ctlOnly, procs.zero} {
		p.install(t, tk.newFrontendFile(nvp, ctl, nil))
	}
	return procs
}

// ctlState returns the state of a frontend ioctl from p on a file of the
// control device that has no host file.
func (p *testProc) ctlState(nvp *nvproxy, nr, size uint32) *frontendIoctlState {
	fi := p.frontendState(nvp, nr, size)
	fi.fd.dev.minor = nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE
	return fi
}

func testDeviceAccessStatus(fi *frontendIoctlState, deviceInst uint32) uint32 {
	return fi.deviceAccessStatus(&nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: deviceInst})
}

// TestDeviceAccessStatus checks that only a process with an open file of
// the device node of a GPU passes the check of access to that GPU.
func TestDeviceAccessStatus(t *testing.T) {
	procs := newTestGPUProcs(t)
	const (
		ok     = nvgpu.NV_OK
		denied = nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
	)
	for _, tc := range []struct {
		name         string
		proc         *testProc
		wantA, wantB uint32
	}{
		{"the process that opened the file", procs.holder, ok, denied},
		{"a process that received the file", procs.receiver, ok, denied},
		{"a process with a file of another GPU", procs.other, denied, ok},
		{"a process with a file of a GPU without identity", procs.unknown, denied, denied},
		{"a process with only a file of the control device", procs.ctlOnly, denied, denied},
	} {
		fi := tc.proc.ctlState(procs.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
		if got := testDeviceAccessStatus(fi, testGPUA.deviceInstance); got != tc.wantA {
			t.Errorf("%s, GPU a: got the status %#x, want %#x", tc.name, got, tc.wantA)
		}
		if got := testDeviceAccessStatus(fi, testGPUB.deviceInstance); got != tc.wantB {
			t.Errorf("%s, GPU b: got the status %#x, want %#x", tc.name, got, tc.wantB)
		}
		// The host driver fails these requests before its check.
		if got := testDeviceAccessStatus(fi, nvgpu.NV_MAX_DEVICES); got != ok {
			t.Errorf("%s, device instance out of range: got the status %#x, want NV_OK", tc.name, got)
		}
		fi = tc.proc.frontendState(procs.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
		if got := testDeviceAccessStatus(fi, testGPUA.deviceInstance); got != ok {
			t.Errorf("%s, request on a file of a GPU: got the status %#x, want NV_OK", tc.name, got)
		}
		// The host driver fails the ioctl on a file of a GPU, also when the
		// file is registered to a control file.
		fi = tc.proc.frontendState(procs.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
		fi.fd.memmapFile.ctlFD = tc.proc.ctlState(procs.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters).fd
		for _, gpu := range []gpuIdentity{testGPUA, testGPUB} {
			if got := testDeviceAccessStatus(fi, gpu.deviceInstance); got != ok {
				t.Errorf("%s, request on a registered file of a GPU: got the status %#x, want NV_OK", tc.name, got)
			}
		}
	}
}

// TestGPUFilesInheritedFDTable checks that a file of a GPU counts in an FD
// table that is a copy of the FD table of the process that opened it, as
// after fork().
func TestGPUFilesInheritedFDTable(t *testing.T) {
	procs := newTestGPUProcs(t)
	ctx := procs.holder.task
	child := procs.holder.task.FDTable().Fork(ctx, kernel.MaxFdLimit)
	defer child.DecRef(ctx)
	if got := procs.nvp.uuidAccessStatus(ctx, child, testGPUA.uuid); got != nvgpu.NV_OK {
		t.Errorf("the GPU a with a copy of the FD table of its holder: got the status %#x, want NV_OK", got)
	}
	if got := procs.nvp.uuidAccessStatus(ctx, child, testGPUB.uuid); got != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
		t.Errorf("the GPU b with a copy of the FD table of the holder of the GPU a: got the status %#x, want NV_ERR_INSUFFICIENT_PERMISSIONS", got)
	}
	files := gpuFilesOf(ctx, child)
	if len(files.devs) != 1 || files.ctl == nil {
		t.Errorf("got %d files of GPUs and the control file %v, want 1 file and a control file", len(files.devs), files.ctl)
	}
	files.release(ctx)
}

// TestAllocDeviceSite checks that the allocation of NV01_DEVICE_0 fails
// with NV_ERR_INSUFFICIENT_PERMISSIONS for a process that has no open file
// of the GPU.
func TestAllocDeviceSite(t *testing.T) {
	procs := newTestGPUProcs(t)
	const (
		denied = nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
		sent   = testStatusNotSent
	)
	var (
		none    = nvgpu.Handle{}
		hOther  = nvgpu.Handle{Val: 0xc1d000f0}
		hSecond = nvgpu.Handle{Val: 0xc1d000f1}
		hHeld   = nvgpu.Handle{Val: 0xc1d000f2}
		unknown = nvgpu.Handle{Val: 0xc1d000ff}
	)
	(&testClients{nvp: procs.nvp}).add(hOther, procs.other.identity())
	(&testClients{nvp: procs.nvp}).add(hSecond, procs.holder.identity())
	// The holder has the file of a client of another process.
	heldFile := newTestKernel(t).newFrontendFile(procs.nvp, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE, nil)
	procs.holder.install(t, heldFile)
	(&testClients{nvp: procs.nvp}).add(hHeld, procs.other.identity()).params.fd = heldFile
	for i, tc := range []struct {
		name string
		proc *testProc
		// noParams is true if the request has no allocation parameters,
		// which selects the device instance 0.
		noParams bool
		// share and target are the handles in HClientShare and HTargetClient.
		share, target nvgpu.Handle
		want          uint32
	}{
		{"the process that opened the file", procs.holder, false, none, none, sent},
		{"a process that received the file", procs.receiver, false, none, none, sent},
		{"a process with a file of another GPU", procs.other, false, none, none, denied},
		{"a process with only a file of the control device", procs.ctlOnly, false, none, none, denied},
		// Without parameters, a host driver before 550 uses the device
		// instance 0.
		{"no parameters, a process with a file of another GPU", procs.holder, true, none, none, denied},
		{"no parameters, a process with a file of the GPU", procs.zero, true, none, none, sent},
		// The host driver does not look up the target client.
		{"the target client of another process", procs.holder, false, none, hOther, sent},
		{"a target client that nvproxy does not know", procs.holder, false, none, unknown, sent},
		// Some host drivers, for example 590.48.01, look up the share
		// client only after the request. Others, for example 580.178.04
		// and 610.57.04, also validate it in the allocation.
		{"a share client of the same process", procs.holder, false, hSecond, none, sent},
		{"a share client whose file the process holds", procs.holder, false, hHeld, none, sent},
		{"the share client of another process", procs.holder, false, hOther, none, nvgpu.NV_ERR_INVALID_CLIENT},
		{"a share client that nvproxy does not know", procs.holder, false, unknown, none, nvgpu.NV_ERR_INVALID_CLIENT},
	} {
		p := tc.proc
		hClient := nvgpu.Handle{Val: 0xc1d00001 + uint32(i)}
		clients := &testClients{nvp: procs.nvp}
		// A reservation is for the file of the client of the device.
		clients.add(hClient, p.identity()).params.fd = p.ctlState(procs.nvp, 0, 0).fd
		allocParamsAddr := p.addr + 0x100
		allocParams := nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: testGPUA.deviceInstance, HClientShare: tc.share, HTargetClient: tc.target}
		if _, err := allocParams.CopyOut(p.task, allocParamsAddr); err != nil {
			t.Fatalf("copying out the allocation parameters: %v", err)
		}
		ioctlParams := nvgpu.NVOS64_PARAMETERS{
			HRoot:         hClient,
			HObjectParent: hClient,
			HObjectNew:    nvgpu.Handle{Val: 0x5c000001},
			HClass:        nvgpu.NV01_DEVICE_0,
			Status:        sent,
		}
		if !tc.noParams {
			ioctlParams.PAllocParms = nvgpu.P64(allocParamsAddr)
		}
		if _, err := ioctlParams.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		fi := p.ctlState(procs.nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters)
		_, err := rmAllocDevice(fi, &ioctlParams, true /* isNVOS64 */)
		var out nvgpu.NVOS64_PARAMETERS
		if _, copyErr := out.CopyIn(p.task, p.addr); copyErr != nil {
			t.Fatalf("copying in the ioctl parameters: %v", copyErr)
		}
		checkSiteResult(t, tc.name, err, out.Status, tc.want)
	}
	// No device was allocated, so no handle is reserved.
	if got := reservedCounts(procs.nvp); len(got) != 0 {
		t.Errorf("the reserved client handles are %v, want none", got)
	}
}

// TestUVMRegisterGPUSite checks that UVM_REGISTER_GPU fails with
// NV_ERR_INSUFFICIENT_PERMISSIONS for a process that has no open file of
// the GPU.
func TestUVMRegisterGPUSite(t *testing.T) {
	procs := newTestGPUProcs(t)
	const (
		denied = nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
		sent   = testStatusNotSent
	)
	var (
		none     = nvgpu.Handle{}
		hOwn     = nvgpu.Handle{Val: 0xc1d00001}
		hForeign = nvgpu.Handle{Val: 0xc1d00002}
		hUnknown = nvgpu.Handle{Val: 0xc1d000ff}
		hPart    = nvgpu.Handle{Val: 0x5c000001}
	)
	// The host driver duplicates the object that HSMCPartRef names.
	clients := &testClients{nvp: procs.nvp}
	for h, p := range map[nvgpu.Handle]*testProc{hOwn: procs.holder, hForeign: procs.other} {
		clients.addObject(clients.add(h, p.identity()), hPart, h)
	}
	for _, tc := range []struct {
		name         string
		proc         *testProc
		client, part nvgpu.Handle
		want         uint32
	}{
		{"the process that opened the file", procs.holder, none, none, sent},
		{"a process that received the file", procs.receiver, none, none, sent},
		{"a process with a file of another GPU", procs.other, none, none, denied},
		{"a process with a file of a GPU without identity", procs.unknown, none, none, denied},
		{"a process with only a file of the control device", procs.ctlOnly, none, none, denied},
		{"a process with only a file of the GPU", procs.devOnly, none, none, sent},
		{"an object of a client of the process", procs.holder, hOwn, hPart, sent},
		{"an object of a client of another process", procs.holder, hForeign, hPart, denied},
		{"an object of a client that nvproxy does not know", procs.holder, hUnknown, hPart, nvgpu.NV_ERR_INVALID_CLIENT},
		{"a client of another process and no object", procs.holder, hForeign, none, sent},
	} {
		p := tc.proc
		params := nvgpu.UVM_REGISTER_GPU_PARAMS{GPUUUID: testGPUA.uuid, RMCtrlFD: -1, HClient: tc.client, HSMCPartRef: tc.part, RMStatus: sent}
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		_, err := uvmRegisterGPU(&uvmIoctlState{
			nvp:             procs.nvp,
			hostFD:          -1,
			cmd:             nvgpu.UVM_REGISTER_GPU,
			ctx:             p.task,
			t:               p.task,
			ioctlParamsAddr: p.addr,
		})
		var out nvgpu.UVM_REGISTER_GPU_PARAMS
		if _, copyErr := out.CopyIn(p.task, p.addr); copyErr != nil {
			t.Fatalf("copying in the ioctl parameters: %v", copyErr)
		}
		checkSiteResult(t, tc.name, err, out.RMStatus, tc.want)
	}
}

// TestMapMemorySite checks that NV_ESC_RM_MAP_MEMORY refuses a process
// other than the process of the client, also on the file of the client.
func TestMapMemorySite(t *testing.T) {
	procs := newTestSiteProcs(t)
	hClient := nvgpu.Handle{Val: 0xc1d00001}
	clients := newTestClients()
	client := clients.add(hClient, procs.owner.identity())
	for _, from := range []struct {
		name string
		proc *testProc
		want uint32
	}{
		{"the process of the client", procs.owner, testStatusNotSent},
		{"another process of the user", procs.sameUser, nvgpu.NV_ERR_INVALID_CLIENT},
		{"a process of the user in another container", procs.otherContainer, nvgpu.NV_ERR_INVALID_CLIENT},
		{"a process of another user", procs.otherUser, nvgpu.NV_ERR_INVALID_CLIENT},
	} {
		p := from.proc
		fi := p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_MAP_MEMORY, nvgpu.SizeofIoctlNVOS33ParametersWithFD)
		// The file of the request is the file of the client and of the
		// mapping.
		client.params.fd = fi.fd
		vd := p.task.Kernel().VFS().NewAnonVirtualDentry("[nvproxy-test]")
		if err := fi.fd.vfsfd.Init(fi.fd, linux.O_RDWR, p.task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
			t.Fatalf("FileDescription.Init(): %v", err)
		}
		vd.DecRef(p.task)
		fdNum, err := p.task.NewFDFrom(0, &fi.fd.vfsfd, kernel.FDFlags{})
		if err != nil {
			t.Fatalf("NewFDFrom(): %v", err)
		}
		params := nvgpu.IoctlNVOS33ParametersWithFD{FD: fdNum}
		params.Params.HClient = hClient
		params.Params.Status = testStatusNotSent
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		_, err = rmMapMemory(fi)
		var out nvgpu.IoctlNVOS33ParametersWithFD
		if _, copyErr := out.CopyIn(p.task, p.addr); copyErr != nil {
			t.Fatalf("copying in the ioctl parameters: %v", copyErr)
		}
		checkSiteResult(t, from.name, err, out.Params.Status, from.want)
	}
}

// newProcIn is like newProc, for a process of the user root in the PID
// namespace ns.
func (tk *testKernel) newProcIn(ns *kernel.PIDNamespace) *testProc {
	t := tk.t
	t.Helper()
	ctx := tk.k.SupervisorContext()
	root := tk.mntns.Root(ctx)
	tg := tk.k.NewThreadGroup(ns, kernel.NewSignalHandlers(), linux.SIGCHLD, tk.k.GlobalInit().Limits())
	task, err := testutil.CreateTask(ctx, "nvproxy-test", tg, tk.mntns, root, root)
	if err != nil {
		t.Fatalf("CreateTask(): %v", err)
	}
	return &testProc{task: task}
}

// pidIn returns the process ID of p in the PID namespace ns.
func (p *testProc) pidIn(ns *kernel.PIDNamespace) uint32 {
	return uint32(ns.IDOfThreadGroup(p.task.ThreadGroup()))
}

// addClass adds an object of the given class to client.
func (tc *testClients) addClass(client *rootClient, h nvgpu.Handle, class nvgpu.ClassID, parent nvgpu.Handle) *object {
	o := &miscObject{}
	client.objsMu.Lock()
	tc.nvp.objAdd(context.Background(), client, h, class, o, parent)
	client.objsMu.Unlock()
	return &o.object
}

// addDevice adds a device with the device instance inst to client. If
// noParams is true, the allocation had no parameters.
func (tc *testClients) addDevice(client *rootClient, h nvgpu.Handle, inst uint32, noParams bool) {
	o := &rmAllocObject{}
	if !noParams {
		allocParams := nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: inst}
		o.params.allocParams = make([]byte, allocParams.SizeBytes())
		allocParams.MarshalBytes(o.params.allocParams)
	}
	client.objsMu.Lock()
	tc.nvp.objAdd(context.Background(), client, h, nvgpu.NV01_DEVICE_0, o, client.handle)
	client.objsMu.Unlock()
}

// addVideoMemory adds a memory object with size bytes of video memory
// to client.
func (tc *testClients) addVideoMemory(client *rootClient, h, parent nvgpu.Handle, size uint64) {
	o := tc.addClass(client, h, nvgpu.NV01_MEMORY_LOCAL_USER, parent)
	client.objsMu.Lock()
	o.setVideoMemory(size)
	client.objsMu.Unlock()
}

// TestGPUPIDs checks that the list of the processes that use a GPU has the
// owners of the clients with a matching object on that GPU, with their
// process IDs in the PID namespace of the caller.
func TestGPUPIDs(t *testing.T) {
	tk := newTestKernel(t)
	rootNS := tk.k.RootPIDNamespace()
	childNS := rootNS.NewChild(tk.k.SupervisorContext(), tk.k, tk.k.RootUserNamespace())
	procA, procB := tk.newProc("a", 0), tk.newProc("a", 1000)
	procC := tk.newProcIn(childNS)
	tc := newTestClients()
	const (
		hDev     = 0x5c000001
		hSubdev  = 0x5c000002
		hChannel = 0x5c000003
		hEngine  = 0x5c000004
		hMPS     = 0x5c000005
		hLoose   = 0x5c000006
		compute  = 0xc9c0
		loose    = 0xc9b5
	)
	h := func(val uint32) nvgpu.Handle { return nvgpu.Handle{Val: val} }
	// procA has two clients with a subdevice on the GPU 1.
	for _, hClient := range []uint32{0xc1d00001, 0xc1d00002} {
		client := tc.add(h(hClient), procA.identity())
		tc.addDevice(client, h(hDev), 1, false)
		tc.addClass(client, h(hSubdev), nvgpu.NV20_SUBDEVICE_0, h(hDev))
	}
	// procB has a compute object below a channel on the GPU 1, an object
	// of another class that is not below a channel, and a client on the
	// GPU 2.
	clientB := tc.add(h(0xc1d00003), procB.identity())
	tc.addDevice(clientB, h(hDev), 1, false)
	tc.addClass(clientB, h(hSubdev), nvgpu.NV20_SUBDEVICE_0, h(hDev))
	tc.addClass(clientB, h(hChannel), nvgpu.BLACKWELL_CHANNEL_GPFIFO_A, h(hDev))
	tc.addClass(clientB, h(hEngine), compute, h(hChannel))
	tc.addClass(clientB, h(hLoose), loose, h(hDev))
	clientB2 := tc.add(h(0xc1d00004), procB.identity())
	tc.addDevice(clientB2, h(hDev), 2, false)
	tc.addClass(clientB2, h(hSubdev), nvgpu.NV20_SUBDEVICE_0, h(hDev))
	// procC, in the child PID namespace, has an MPS object on the GPU 1.
	clientC := tc.add(h(0xc1d00005), procC.identity())
	tc.addDevice(clientC, h(hDev), 1, false)
	tc.addClass(clientC, h(hSubdev), nvgpu.NV20_SUBDEVICE_0, h(hDev))
	tc.addClass(clientC, h(hMPS), nvgpu.MPS_COMPUTE, h(hDev))
	// A client with a device and no subdevice, and a client with no
	// device, are not in a list.
	clientD := tc.add(h(0xc1d00006), procA.identity())
	tc.addDevice(clientD, h(hDev), 1, false)
	tc.add(h(0xc1d00007), procA.identity())
	// A device without allocation parameters is on the GPU 0.
	clientE := tc.add(h(0xc1d00008), procB.identity())
	tc.addDevice(clientE, h(hDev), 0, true)
	tc.addClass(clientE, h(hSubdev), nvgpu.NV20_SUBDEVICE_0, h(hDev))

	// A process that exited has no ID. Its client is not in a list.
	clientF := tc.add(h(0xc1d00009), procIdentity{tg: testTG(), euid: 1000})
	tc.addDevice(clientF, h(hDev), 1, false)
	tc.addClass(clientF, h(hSubdev), nvgpu.NV20_SUBDEVICE_0, h(hDev))

	a, b, c := procA.pidIn(rootNS), procB.pidIn(rootNS), procC.pidIn(rootNS)
	cInChild := procC.pidIn(childNS)
	if a == 0 || b == 0 || c == 0 || cInChild == 0 || procA.pidIn(childNS) != 0 {
		t.Fatalf("got the process IDs %d, %d, %d in the root namespace and %d, %d in the child namespace", a, b, c, cInChild, procA.pidIn(childNS))
	}
	for _, test := range []struct {
		name     string
		ns       *kernel.PIDNamespace
		inst, id uint32
		want     []uint32
	}{
		{"subdevices, root namespace", rootNS, 1, nvgpu.NV20_SUBDEVICE_0, []uint32{a, a, b, c}},
		{"subdevices, child namespace", childNS, 1, nvgpu.NV20_SUBDEVICE_0, []uint32{cInChild}},
		{"subdevices, GPU 2", rootNS, 2, nvgpu.NV20_SUBDEVICE_0, []uint32{b}},
		{"subdevices, GPU 0", rootNS, 0, nvgpu.NV20_SUBDEVICE_0, []uint32{b}},
		{"subdevices, GPU without clients", rootNS, 3, nvgpu.NV20_SUBDEVICE_0, nil},
		{"object below a channel", rootNS, 1, compute, []uint32{b}},
		{"object below a channel, child namespace", childNS, 1, compute, nil},
		{"object not below a channel", rootNS, 1, loose, nil},
		{"class of the channel", rootNS, 1, nvgpu.BLACKWELL_CHANNEL_GPFIFO_A, nil},
		{"MPS", rootNS, 1, nvgpu.MPS_COMPUTE, []uint32{c}},
		{"MPS, child namespace", childNS, 1, nvgpu.MPS_COMPUTE, []uint32{cInChild}},
	} {
		got := tc.nvp.gpuPIDs(test.ns, test.inst, test.id)
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got the process IDs %v, want %v", test.name, got, test.want)
		}
	}
}

// TestGPUMemoryUsers checks the video memory that nvproxy gives for each
// process, also when a client duplicates a memory object.
func TestGPUMemoryUsers(t *testing.T) {
	type usage = videoMemoryUsage
	tk := newTestKernel(t)
	procA, procB := tk.newProc("a", 0), tk.newProc("b", 0)
	tgA, tgB := procA.task.ThreadGroup(), procB.task.ThreadGroup()
	tc := newTestClients()
	const (
		hDev  = 0x5c000001
		hDev2 = 0x5c000002
		hMem  = 0x5c000003
		hMem2 = 0x5c000004
		hDup  = 0x5c000005
		mb    = 1 << 20
	)
	h := func(val uint32) nvgpu.Handle { return nvgpu.Handle{Val: val} }
	ctx := context.Background()
	clientA := tc.add(h(0xc1d00001), procA.identity())
	tc.addDevice(clientA, h(hDev), 1, false)
	tc.addDevice(clientA, h(hDev2), 2, false)
	tc.addVideoMemory(clientA, h(hMem), h(hDev), 16*mb)
	tc.addVideoMemory(clientA, h(hMem2), h(hDev2), 4*mb)
	// System memory does not count.
	tc.addObject(clientA, h(0x5c000009), h(hDev))
	clientA2 := tc.add(h(0xc1d00002), procA.identity())
	tc.addDevice(clientA2, h(hDev), 1, false)
	clientB := tc.add(h(0xc1d00003), procB.identity())
	tc.addDevice(clientB, h(hDev), 1, false)
	tc.addVideoMemory(clientB, h(hMem), h(hDev), 32*mb)

	check := func(when string, inst uint32, want map[*kernel.ThreadGroup]usage) {
		t.Helper()
		got := tc.nvp.gpuMemoryUsers(inst)
		if !maps.Equal(got, want) {
			t.Errorf("%s: got the memory users %+v of the GPU %d, want %+v", when, got, inst, want)
		}
	}
	check("private memory", 1, map[*kernel.ThreadGroup]usage{
		tgA: {private: 16 * mb},
		tgB: {private: 32 * mb},
	})
	check("private memory", 2, map[*kernel.ThreadGroup]usage{tgA: {private: 4 * mb}})
	check("no client", 3, map[*kernel.ThreadGroup]usage{})

	// procB duplicates the memory of procA.
	_, _, unlock := tc.nvp.getClientsWithLock(ctx, clientB.handle, clientA.handle)
	tc.nvp.objDup(ctx, clientB, clientA, h(hDup), h(hDev), h(hMem))
	unlock()
	check("after the duplicate", 1, map[*kernel.ThreadGroup]usage{
		tgA: {sharedOwned: 16 * mb},
		tgB: {private: 32 * mb, sharedDuped: 16 * mb},
	})

	// The duplicate is the only object of the memory after procA frees
	// its device.
	clientA.objsMu.Lock()
	tc.nvp.objFree(ctx, clientA, h(hDev))
	clientA.objsMu.Unlock()
	check("after the free of the first object", 1, map[*kernel.ThreadGroup]usage{
		tgA: {},
		tgB: {private: 48 * mb},
	})
	clientB.objsMu.Lock()
	tc.nvp.objFree(ctx, clientB, h(hDup))
	clientB.objsMu.Unlock()
	check("after the free of the duplicate", 1, map[*kernel.ThreadGroup]usage{
		tgA: {},
		tgB: {private: 32 * mb},
	})

	// The host driver has the right answer for a process only if no other
	// process of the sandbox has a device on the GPU. procA holds no
	// memory, but its second client has a device.
	users := tc.nvp.gpuMemoryUsers(1)
	if !othersUseGPU(users, tgB) || !othersUseGPU(users, tgA) {
		t.Errorf("got that others use the GPU: %t for procB and %t for procA, want true for both", othersUseGPU(users, tgB), othersUseGPU(users, tgA))
	}
	clientA2.objsMu.Lock()
	tc.nvp.objFree(ctx, clientA2, h(hDev))
	clientA2.objsMu.Unlock()
	users = tc.nvp.gpuMemoryUsers(1)
	if othersUseGPU(users, tgB) || !othersUseGPU(users, tgA) {
		t.Errorf("after the free of the last device of procA: got that others use the GPU: %t for procB and %t for procA, want false and true", othersUseGPU(users, tgB), othersUseGPU(users, tgA))
	}
	// The fields for protected memory keep the answer of the host driver.
	data := [6]uint64{9, 9, 9, 4, 5, 6}
	(usage{private: 1, sharedOwned: 2, sharedDuped: 3}).setData(&data)
	if want := [6]uint64{1, 2, 3, 4, 5, 6}; data != want {
		t.Errorf("got the data %v, want %v", data, want)
	}
}

// TestHostRecordsProcess checks the driver versions whose answer for the
// memory of the sentry process nvproxy can use.
func TestHostRecordsProcess(t *testing.T) {
	for _, tc := range []struct {
		version nvconf.DriverVersion
		want    bool
	}{
		{nvconf.NewDriverVersion(535, 288, 1), false},
		{nvconf.NewDriverVersion(570, 133, 20), false},
		{nvconf.NewDriverVersion(570, 172, 8), true},
		{nvconf.NewDriverVersion(570, 195, 3), true},
		{nvconf.NewDriverVersion(575, 57, 8), false},
		{nvconf.NewDriverVersion(580, 65, 6), true},
		{nvconf.NewDriverVersion(590, 48, 1), true},
	} {
		if got := hostRecordsProcess(tc.version); got != tc.want {
			t.Errorf("hostRecordsProcess(%v): got %t, want %t", tc.version, got, tc.want)
		}
	}
}

// TestGPUUseSummary checks that the summary of a client follows its
// objects, that a request for the processes of a GPU does not wait for a
// client that is busy, and that the summary of a restore is the same.
func TestGPUUseSummary(t *testing.T) {
	tk := newTestKernel(t)
	procA, procB := tk.newProc("a", 0), tk.newProc("b", 0)
	tgA, tgB := procA.task.ThreadGroup(), procB.task.ThreadGroup()
	rootNS := tk.k.RootPIDNamespace()
	tc := newTestClients()
	const (
		hDev     = 0x5c000001
		hSubdev  = 0x5c000002
		hChannel = 0x5c000003
		hEngine  = 0x5c000004
		hMem     = 0x5c000005
		hDup     = 0x5c000006
		compute  = 0xc9c0
		mb       = 1 << 20
	)
	h := func(val uint32) nvgpu.Handle { return nvgpu.Handle{Val: val} }
	ctx := context.Background()
	clientA := tc.add(h(0xc1d00001), procA.identity())
	clientB := tc.add(h(0xc1d00002), procB.identity())
	for _, client := range []*rootClient{clientA, clientB} {
		tc.addDevice(client, h(hDev), 1, false)
		tc.addClass(client, h(hSubdev), nvgpu.NV20_SUBDEVICE_0, h(hDev))
		tc.addClass(client, h(hChannel), nvgpu.BLACKWELL_CHANNEL_GPFIFO_A, h(hDev))
		tc.addClass(client, h(hEngine), compute, h(hChannel))
	}
	tc.addVideoMemory(clientA, h(hMem), h(hDev), 16*mb)
	_, _, unlock := tc.nvp.getClientsWithLock(ctx, clientB.handle, clientA.handle)
	tc.nvp.objDup(ctx, clientB, clientA, h(hDup), h(hDev), h(hMem))
	unlock()

	type view struct {
		subdevs, engines []uint32
		memory           map[*kernel.ThreadGroup]videoMemoryUsage
	}
	look := func() view {
		var v view
		v.subdevs = tc.nvp.gpuPIDs(rootNS, 1, nvgpu.NV20_SUBDEVICE_0)
		v.engines = tc.nvp.gpuPIDs(rootNS, 1, compute)
		v.memory = tc.nvp.gpuMemoryUsers(1)
		return v
	}
	same := func(a, b view) bool {
		return slices.Equal(a.subdevs, b.subdevs) && slices.Equal(a.engines, b.engines) && maps.Equal(a.memory, b.memory)
	}
	a, b := procA.pidIn(rootNS), procB.pidIn(rootNS)
	want := view{
		subdevs: []uint32{a, b},
		engines: []uint32{a, b},
		memory: map[*kernel.ThreadGroup]videoMemoryUsage{
			tgA: {sharedOwned: 16 * mb},
			tgB: {sharedDuped: 16 * mb},
		},
	}
	if got := look(); !same(got, want) {
		t.Errorf("got the view %+v, want %+v", got, want)
	}

	// The requests take no objsMu.
	clientA.objsMu.Lock()
	clientB.objsMu.Lock()
	done := make(chan view)
	go func() { done <- look() }()
	select {
	case got := <-done:
		if !same(got, want) {
			t.Errorf("with the clients locked: got the view %+v, want %+v", got, want)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the request waits for a client that is locked")
	}
	clientB.objsMu.Unlock()
	clientA.objsMu.Unlock()

	// A restore makes the same summary from the objects.
	for _, client := range []*rootClient{clientA, clientB} {
		client.use = gpuUse{}
		client.rebuildGPUUse()
	}
	if got := look(); !same(got, want) {
		t.Errorf("after rebuildGPUUse: got the view %+v, want %+v", got, want)
	}

	// A second object with the handle of the memory replaces it. The
	// duplicate is then the only object of the memory.
	tc.addClass(clientA, h(hMem), nvgpu.NV01_MEMORY_SYSTEM, h(hDev))
	want.memory = map[*kernel.ThreadGroup]videoMemoryUsage{
		tgA: {},
		tgB: {private: 16 * mb},
	}
	if got := look(); !same(got, want) {
		t.Errorf("after the handle of the memory is used again: got the view %+v, want %+v", got, want)
	}

	// The free of the channel removes the object below it.
	clientB.objsMu.Lock()
	tc.nvp.objFree(ctx, clientB, h(hChannel))
	clientB.objsMu.Unlock()
	want.engines = []uint32{a}
	if got := look(); !same(got, want) {
		t.Errorf("after the free of a channel: got the view %+v, want %+v", got, want)
	}
	// The free of the device removes the client from the GPU.
	clientB.objsMu.Lock()
	tc.nvp.objFree(ctx, clientB, h(hDev))
	clientB.objsMu.Unlock()
	want.subdevs = []uint32{a}
	want.memory = map[*kernel.ThreadGroup]videoMemoryUsage{tgA: {}}
	if got := look(); !same(got, want) {
		t.Errorf("after the free of a device: got the view %+v, want %+v", got, want)
	}
	clientB.use.mu.Lock()
	left := len(clientB.use.devices) + len(clientB.use.classes) + len(clientB.use.memory)
	clientB.use.mu.Unlock()
	if left != 0 {
		t.Errorf("the summary of the client keeps %d entries after the free of its device, want 0", left)
	}
}

// TestUnknownSharesCap checks that a client keeps the share policy lists of
// at most maxUnknownShares objects that nvproxy does not know.
func TestUnknownSharesCap(t *testing.T) {
	clients := newTestClients()
	owner := clients.add(nvgpu.Handle{Val: 0xc1d00001}, procIdentity{tg: testTG(), euid: 1000})
	other := clients.add(nvgpu.Handle{Val: 0xc1d00002}, procIdentity{tg: testTG(), euid: 2000})
	all := testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{})
	for i := range uint32(maxUnknownShares + 10) {
		clients.share(owner, nvgpu.Handle{Val: 0x5c000000 + i}, all)
	}
	// At the limit, the client starts again without the earlier lists.
	if got := len(owner.unknownShares); got != 10 {
		t.Errorf("the client keeps %d lists, want 10", got)
	}
	if !clients.sharesRight(owner, nvgpu.Handle{Val: 0x5c000000 + maxUnknownShares + 9}, nvgpu.RS_ACCESS_DUP_OBJECT, other, other.owner) {
		t.Errorf("the last object is not shared")
	}
	// The owner can have made a list that takes a right from its own
	// process. nvproxy no longer has it, so the object gives no right.
	same := procIdentity{tg: owner.owner.tg, euid: owner.owner.euid}
	for _, h := range []nvgpu.Handle{{Val: 0x5c000000}, {Val: 0x5cffffff}} {
		if clients.sharesRight(owner, h, nvgpu.RS_ACCESS_DUP_OBJECT, nil, same) {
			t.Errorf("the object %v without a list gives a right after the client lost lists", h)
		}
	}
}

// TestUnknownObjectPolicy checks which share policy list applies to an
// object that nvproxy does not know and has no list for: the list of the
// client, unless the object can be below an object with a list of its own.
func TestUnknownObjectPolicy(t *testing.T) {
	var (
		hOwner   = nvgpu.Handle{Val: 0xc1d00001}
		hDevice  = nvgpu.Handle{Val: 0x5c000001}
		hMemory  = nvgpu.Handle{Val: 0x5c000002}
		hUnknown = nvgpu.Handle{Val: 0x5c0000ff}
		hListed  = nvgpu.Handle{Val: 0x5c0000fe}
	)
	clients := newTestClients()
	owner := clients.add(hOwner, procIdentity{tg: testTG(), euid: 1000})
	clients.addObject(owner, hDevice, hOwner)
	clients.addObject(owner, hMemory, hDevice)
	same := owner.owner
	shares := func(h nvgpu.Handle) bool {
		return clients.sharesRight(owner, h, nvgpu.RS_ACCESS_DUP_OBJECT, nil, same)
	}
	all := testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{})
	if !shares(hUnknown) {
		t.Errorf("the list of the client does not apply to an unknown object")
	}
	// A list of the client itself changes nothing.
	clients.share(owner, hOwner, testPolicy(nvgpu.RS_SHARE_TYPE_PID, 0, testRightDup, nvgpu.Handle{}))
	if !shares(hUnknown) {
		t.Errorf("the list of the client does not apply after the client changed it")
	}
	// The unknown object can be below the memory.
	clients.share(owner, hMemory, all)
	clients.share(owner, hMemory, all)
	if shares(hUnknown) {
		t.Errorf("an unknown object gives a right while an object has a list of its own")
	}
	owner.objsMu.Lock()
	clients.nvp.objFree(context.Background(), owner, hMemory)
	owner.objsMu.Unlock()
	if owner.subtreeShareLists != 0 {
		t.Errorf("the client counts %d objects with a list after their free, want 0", owner.subtreeShareLists)
	}
	if !shares(hUnknown) {
		t.Errorf("the list of the client does not apply after the free of the object with a list")
	}
	// The host driver can free an unknown object together with an object
	// that nvproxy knows.
	clients.share(owner, hListed, all)
	if !shares(hListed) {
		t.Errorf("the list of an unknown object does not apply")
	}
	owner.objsMu.Lock()
	clients.nvp.objFree(context.Background(), owner, hDevice)
	owner.objsMu.Unlock()
	if len(owner.unknownShares) != 0 {
		t.Errorf("the client keeps %d lists of unknown objects after a free, want 0", len(owner.unknownShares))
	}
	if shares(hListed) || shares(hUnknown) {
		t.Errorf("an unknown object gives a right after the client lost lists")
	}
}

// testReleaseObject is an objectImpl that counts the calls of the function
// that its Release returns.
type testReleaseObject struct {
	object
	released *int
}

// Release implements objectImpl.Release.
func (o *testReleaseObject) Release(ctx context.Context) func() {
	return func() { *o.released++ }
}

// TestHandleUsedAgain checks an allocation with a handle that nvproxy still
// has an object for: the old object and the objects that depend on it are
// gone, and the free of the old parent does not remove the new object.
func TestHandleUsedAgain(t *testing.T) {
	var (
		hClient = nvgpu.Handle{Val: 0xc1d00001}
		hDevice = nvgpu.Handle{Val: 0x5c000001}
		hOldPar = nvgpu.Handle{Val: 0x5c000002}
		hNewPar = nvgpu.Handle{Val: 0x5c000003}
		hChild  = nvgpu.Handle{Val: 0x5c000004}
		h       = nvgpu.Handle{Val: 0x5c000010}
	)
	ctx := context.Background()
	clients := newTestClients()
	client := clients.add(hClient, procIdentity{tg: testTG(), euid: 1000})
	clients.addDevice(client, hDevice, 1, false)
	clients.addObject(client, hOldPar, hDevice)
	clients.addObject(client, hNewPar, hDevice)
	released := 0
	client.objsMu.Lock()
	old := &testReleaseObject{released: &released}
	clients.nvp.objAdd(ctx, client, h, nvgpu.NV01_MEMORY_LOCAL_USER, old, hOldPar)
	old.setVideoMemory(100)
	client.objsMu.Unlock()
	clients.addObject(client, hChild, h)

	// The host driver freed the old object without a request.
	clients.addVideoMemory(client, h, hNewPar, 200)
	client.objsMu.Lock()
	defer client.objsMu.Unlock()
	if _, ok := client.resources[hChild]; ok {
		t.Errorf("the object that depends on the old object is recorded")
	}
	if n := len(client.resources[hOldPar].rdeps); n != 0 {
		t.Errorf("the old parent has %d dependents, want 0", n)
	}
	if old.vidmem != nil {
		t.Errorf("the old object keeps its video memory")
	}
	for _, release := range clients.nvp.objFree(ctx, client, hOldPar) {
		release()
	}
	if released != 1 {
		t.Errorf("the release function of the old object ran %d times, want 1", released)
	}
	if o := client.resources[h]; o == nil || o.parent != hNewPar {
		t.Fatalf("the new object is not recorded after the free of the old parent: %+v", o)
	}
	clients.nvp.objFree(ctx, client, h)
	client.use.mu.Lock()
	left := len(client.use.memory)
	client.use.mu.Unlock()
	if left != 0 {
		t.Errorf("the summary of the client keeps %d memory entries after the free of the new object, want 0", left)
	}
}

// TestDupUnknownSource checks that the duplicate of an object that nvproxy
// does not know, or that a client imported, is recorded as an object that
// a checkpoint accepts, and that a restore drops it.
func TestDupUnknownSource(t *testing.T) {
	var (
		hSrc      = nvgpu.Handle{Val: 0xc1d00001}
		hDst      = nvgpu.Handle{Val: 0xc1d00002}
		hObject   = nvgpu.Handle{Val: 0x5c000001}
		hImported = nvgpu.Handle{Val: 0x5c000002}
		hKnown    = nvgpu.Handle{Val: 0x5c000003}
		hDup      = nvgpu.Handle{Val: 0x5c000010}
		hDupImp   = nvgpu.Handle{Val: 0x5c000011}
		hDupKnown = nvgpu.Handle{Val: 0x5c000012}
	)
	ctx := context.Background()
	clients := newTestClients()
	nvp := clients.nvp
	src := clients.add(hSrc, procIdentity{tg: testTG(), euid: 1000})
	dst := clients.add(hDst, procIdentity{tg: testTG(), euid: 1000})
	clients.addObject(src, hKnown, hSrc)
	src.objsMu.Lock()
	dst.objsMu.Lock()
	nvp.objAdd(ctx, src, hImported, 0 /* c */, &importedObject{}, hSrc)
	nvp.objDup(ctx, dst, src, hDup, hDst, hObject)
	nvp.objDup(ctx, dst, src, hDupImp, hDst, hImported)
	nvp.objDup(ctx, dst, src, hDupKnown, hDst, hKnown)
	for _, h := range []nvgpu.Handle{hDup, hDupImp} {
		o := dst.resources[h]
		if o == nil || o.parent != hDst {
			t.Errorf("the duplicate %v is not recorded below its parent: %+v", h, o)
		} else if _, ok := o.impl.(*importedObject); !ok {
			t.Errorf("the duplicate %v is recorded with the type %T, want *importedObject", h, o.impl)
		}
	}
	if o := dst.resources[hDupKnown]; o == nil {
		t.Errorf("the duplicate of a known object is not recorded")
	} else if _, ok := o.impl.(*miscObject); !ok {
		t.Errorf("the duplicate of a known object is recorded with the type %T, want *miscObject", o.impl)
	}
	// A checkpoint does not accept the duplicate of a known object, nor
	// the known object of this test.
	for _, release := range nvp.objFree(ctx, dst, hDupKnown) {
		release()
	}
	for _, release := range nvp.objFree(ctx, src, hKnown) {
		release()
	}
	dst.objsMu.Unlock()
	src.objsMu.Unlock()

	// A checkpoint and a restore.
	nvp.beforeSave()
	nvp.dropUnrestorableObjects(ctx)
	dst.objsMu.Lock()
	defer dst.objsMu.Unlock()
	for _, h := range []nvgpu.Handle{hDup, hDupImp} {
		if _, ok := dst.resources[h]; ok {
			t.Errorf("the duplicate %v is recorded after a restore", h)
		}
	}
}

// TestGPUPIDsLongList checks that the list of processes of a GPU ends at the
// length of the table of NV2080_CTRL_CMD_GPU_GET_PIDS.
func TestGPUPIDsLongList(t *testing.T) {
	tk := newTestKernel(t)
	p := tk.newProc("a", 1000)
	tc := newTestClients()
	const (
		max     = nvgpu.NV2080_CTRL_GPU_GET_PIDS_MAX_COUNT
		hFirst  = 0xc1d00001
		hDev    = 0x5c000001
		hSubdev = 0x5c000002
	)
	for i := range uint32(max + 5) {
		client := tc.add(nvgpu.Handle{Val: hFirst + i}, p.identity())
		tc.addDevice(client, nvgpu.Handle{Val: hDev}, 1, false)
		tc.addClass(client, nvgpu.Handle{Val: hSubdev}, nvgpu.NV20_SUBDEVICE_0, nvgpu.Handle{Val: hDev})
	}
	ioctlParams := nvgpu.NVOS54_PARAMETERS{HClient: nvgpu.Handle{Val: hFirst}, HObject: nvgpu.Handle{Val: hSubdev}}
	ctrlParams := nvgpu.NV2080_CTRL_GPU_GET_PIDS_PARAMS{IDType: nvgpu.NV2080_CTRL_GPU_GET_PIDS_ID_TYPE_CLASS, ID: nvgpu.NV20_SUBDEVICE_0}
	tc.nvp.setGPUPIDs(p.frontendState(tc.nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &ioctlParams, &ctrlParams)
	if ctrlParams.PIDTblCount != max {
		t.Errorf("the list has %d processes, want %d", ctrlParams.PIDTblCount, max)
	}
	if want := p.pidIn(p.task.PIDNamespace()); ctrlParams.PIDTbl[max-1] != want {
		t.Errorf("the last entry is the process %d, want %d", ctrlParams.PIDTbl[max-1], want)
	}
}

// TestHandlerTables checks, for each driver version, that the requests
// that nvproxy must refuse or change go to the handlers that do so. Each
// request here has another result with a handler that only sends it to the
// host driver.
func TestHandlerTables(t *testing.T) {
	Init()
	procs := newTestGPUProcs(t)
	nvp := procs.nvp
	nvp.capsEnabled = nvconf.ValidCapabilities
	// p has only a file of the control device, with the file descriptor 0.
	p := procs.ctlOnly
	var (
		hClient  = nvgpu.Handle{Val: 0xc1d00001}
		hOwn     = nvgpu.Handle{Val: 0xc1d00002}
		hForeign = nvgpu.Handle{Val: 0xc1d00003}
		hUnknown = nvgpu.Handle{Val: 0xc1d000ff}
		hObject  = nvgpu.Handle{Val: 0x5c000001}
	)
	clients := &testClients{nvp: nvp}
	holderClient := clients.add(hClient, procs.holder.identity())
	clients.add(hOwn, p.identity())
	clients.add(hForeign, procIdentity{tg: testTG(), euid: 2000})
	const sent = testStatusNotSent
	// sub is the test or subtest that runs.
	sub := t
	copied := func(_ int, err error) {
		sub.Helper()
		if err != nil {
			sub.Fatalf("copying the parameters: %v", err)
		}
	}
	paramsAddr := p.addr + 0x100
	pidInfoSize := hostarch.Addr((*nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_PARAMS)(nil).SizeBytes())
	pidInfoAddr := p.mmap(t, uint64(pidInfoSize.MustRoundUp()))
	for version, entry := range abis {
		abi := entry.cons()
		frontend := func(nr uint32, params marshal.Marshallable) error {
			copied(params.CopyOut(p.task, p.addr))
			_, err := abi.frontendIoctl[nr].handle(p.ctlState(nvp, nr, uint32(params.SizeBytes())))
			copied(params.CopyIn(p.task, p.addr))
			return err
		}
		control := func(ioctlParams *nvgpu.NVOS54_PARAMETERS) error {
			copied(ioctlParams.CopyOut(p.task, p.addr))
			_, err := abi.controlCmd[ioctlParams.Cmd].handle(p.ctlState(nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), ioctlParams)
			copied(ioctlParams.CopyIn(p.task, p.addr))
			return err
		}
		alloc := func(ioctlParams *nvgpu.NVOS64_PARAMETERS, allocParams marshal.Marshallable) error {
			copied(allocParams.CopyOut(p.task, paramsAddr))
			ioctlParams.PAllocParms = nvgpu.P64(paramsAddr)
			ioctlParams.ParamsSize = uint32(allocParams.SizeBytes())
			ioctlParams.Status = sent
			copied(ioctlParams.CopyOut(p.task, p.addr))
			_, err := abi.allocationClass[ioctlParams.HClass].handle(p.ctlState(nvp, nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), ioctlParams, true /* isNVOS64 */)
			copied(ioctlParams.CopyIn(p.task, p.addr))
			return err
		}
		check := func(name string, err error, status, want uint32) {
			sub.Helper()
			if err != nil || status != want {
				sub.Errorf("%v, %s: got the error %v and the status %#x, want nil and the status %#x", version, name, err, status, want)
			}
		}
		checkErr := func(name string, err error, status uint32, want error) {
			sub.Helper()
			if !errors.Is(err, want) || status != sent {
				sub.Errorf("%v, %s: got the error %v and the status %#x, want %v and no status", version, name, err, status, want)
			}
		}

		share := nvgpu.NVOS57_PARAMETERS{HClient: hClient, HObject: hClient, SharePolicy: *testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{}), Status: sent}
		err := frontend(nvgpu.NV_ESC_RM_SHARE, &share)
		check("NV_ESC_RM_SHARE", err, share.Status, nvgpu.NV_ERR_INVALID_CLIENT)
		// The owner of an object shares it with a client that does not
		// exist.
		share = nvgpu.NVOS57_PARAMETERS{HClient: hOwn, HObject: hOwn, SharePolicy: *testPolicy(nvgpu.RS_SHARE_TYPE_CLIENT, 0, testRightDup, hUnknown), Status: sent}
		err = frontend(nvgpu.NV_ESC_RM_SHARE, &share)
		check("NV_ESC_RM_SHARE with a client that does not exist", err, share.Status, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE)

		// The request is on the file of the client, from another process.
		unmap := nvgpu.NVOS34_PARAMETERS{HClient: hClient, Status: sent}
		copied(unmap.CopyOut(p.task, p.addr))
		unmapState := p.ctlState(nvp, nvgpu.NV_ESC_RM_UNMAP_MEMORY, uint32(unmap.SizeBytes()))
		holderClient.params.fd = unmapState.fd
		_, err = abi.frontendIoctl[nvgpu.NV_ESC_RM_UNMAP_MEMORY].handle(unmapState)
		holderClient.params.fd = nil
		copied(unmap.CopyIn(p.task, p.addr))
		check("NV_ESC_RM_UNMAP_MEMORY", err, unmap.Status, nvgpu.NV_ERR_OBJECT_NOT_FOUND)

		update := nvgpu.NVOS56_PARAMETERS{HClient: hClient, Status: sent}
		err = frontend(nvgpu.NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO, &update)
		check("NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO", err, update.Status, nvgpu.NV_ERR_OBJECT_NOT_FOUND)

		for _, cmd := range []uint32{nvgpu.NV0000_CTRL_CMD_CLIENT_SET_INHERITED_SHARE_POLICY, nvgpu.NV2080_CTRL_CMD_GR_CTXSW_ZCULL_BIND} {
			wrongSize := nvgpu.NVOS54_PARAMETERS{HClient: hOwn, HObject: hOwn, Cmd: cmd, Params: nvgpu.P64(paramsAddr), ParamsSize: 1, Status: sent}
			err = control(&wrongSize)
			checkErr(fmt.Sprintf("control command %#x with the wrong size", cmd), err, wrongSize.Status, linuxerr.EINVAL)
		}
		t.Run("lists", func(t *testing.T) {
			sub = t
			// The host driver leaves these lists as they are here. The
			// client has no device, so the lists of nvproxy are empty.
			newTestHost(t, nil)
			pids := nvgpu.NV2080_CTRL_GPU_GET_PIDS_PARAMS{IDType: nvgpu.NV2080_CTRL_GPU_GET_PIDS_ID_TYPE_CLASS, PIDTblCount: 1}
			copied(pids.CopyOut(p.task, paramsAddr))
			getPIDs := nvgpu.NVOS54_PARAMETERS{HClient: hOwn, HObject: hOwn, Cmd: nvgpu.NV2080_CTRL_CMD_GPU_GET_PIDS, Params: nvgpu.P64(paramsAddr), ParamsSize: uint32(pids.SizeBytes())}
			err := control(&getPIDs)
			copied(pids.CopyIn(p.task, paramsAddr))
			check("NV2080_CTRL_CMD_GPU_GET_PIDS", err, pids.PIDTblCount, 0)

			pidInfo := nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_PARAMS{PIDInfoListCount: 1}
			pidInfo.PIDInfoList[0].PID = 1
			pidInfo.PIDInfoList[0].Data[0] = 1
			copied(pidInfo.CopyOut(p.task, pidInfoAddr))
			getPIDInfo := nvgpu.NVOS54_PARAMETERS{HClient: hOwn, HObject: hOwn, Cmd: nvgpu.NV2080_CTRL_CMD_GPU_GET_PID_INFO, Params: nvgpu.P64(pidInfoAddr), ParamsSize: uint32(pidInfo.SizeBytes())}
			err = control(&getPIDInfo)
			copied(pidInfo.CopyIn(p.task, pidInfoAddr))
			check("NV2080_CTRL_CMD_GPU_GET_PID_INFO", err, uint32(pidInfo.PIDInfoList[0].Data[0]), 0)
		})
		sub = t

		importOne := nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECT_FROM_FD_PARAMS{FD: 0}
		importMany := nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS{FD: 0}
		for cmd, ctrlParams := range map[uint32]marshal.Marshallable{
			nvgpu.NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECT_FROM_FD:  &importOne,
			nvgpu.NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECTS_FROM_FD: &importMany,
		} {
			copied(ctrlParams.CopyOut(p.task, paramsAddr))
			unknown := nvgpu.NVOS54_PARAMETERS{HClient: hUnknown, HObject: hUnknown, Cmd: cmd, Params: nvgpu.P64(paramsAddr), ParamsSize: uint32(ctrlParams.SizeBytes()), Status: sent}
			err = control(&unknown)
			check(fmt.Sprintf("control command %#x for a client that nvproxy does not know", cmd), err, unknown.Status, nvgpu.NV_ERR_INVALID_CLIENT)
		}

		device := nvgpu.NVOS64_PARAMETERS{HRoot: hOwn, HObjectParent: hOwn, HObjectNew: hObject, HClass: nvgpu.NV01_DEVICE_0}
		err = alloc(&device, &nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: testGPUA.deviceInstance})
		check("NV01_DEVICE_0", err, device.Status, nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS)

		profiler := nvgpu.NVOS64_PARAMETERS{HRoot: hOwn, HObjectParent: hOwn, HObjectNew: hObject, HClass: nvgpu.MAXWELL_PROFILER_DEVICE}
		err = alloc(&profiler, &nvgpu.NVB2CC_ALLOC_PARAMETERS{HClientTarget: hForeign})
		check("MAXWELL_PROFILER_DEVICE", err, profiler.Status, nvgpu.NV_ERR_INVALID_CLIENT)

		register := nvgpu.UVM_REGISTER_GPU_PARAMS{GPUUUID: testGPUA.uuid, RMCtrlFD: -1, RMStatus: sent}
		copied(register.CopyOut(p.task, p.addr))
		_, err = abi.uvmIoctl[nvgpu.UVM_REGISTER_GPU].handle(&uvmIoctlState{
			nvp:             nvp,
			hostFD:          -1,
			cmd:             nvgpu.UVM_REGISTER_GPU,
			ctx:             p.task,
			t:               p.task,
			ioctlParamsAddr: p.addr,
		})
		copied(register.CopyIn(p.task, p.addr))
		check("UVM_REGISTER_GPU", err, register.RMStatus, nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS)
	}
}

// TestClientCheckID checks that a check that names the id of a client fails
// for a later client with the same handle.
func TestClientCheckID(t *testing.T) {
	clients := newTestClients()
	h := nvgpu.Handle{Val: 0xc1d00001}
	first := clients.add(h, procIdentity{tg: testTG(), euid: 1000})
	check := []clientCheck{{handle: h, use: clientKnown, id: first.id}}
	unlock, ok := clients.nvp.lockClients(check)
	if !ok {
		t.Fatalf("the check fails for the client that it names")
	}
	unlock()
	second := clients.add(h, procIdentity{tg: testTG(), euid: 1000})
	if second.id == first.id {
		t.Fatalf("the second client has the id of the first")
	}
	if unlock, ok := clients.nvp.lockClients(check); ok {
		unlock()
		t.Errorf("the check passes for a later client with the same handle")
	}
	// The second check of the same handle in one request has the id too.
	both := []clientCheck{{handle: h, use: clientKnown}, {handle: h, use: clientKnown, id: first.id}}
	if unlock, ok := clients.nvp.lockClients(both); ok {
		unlock()
		t.Errorf("the second check of the handle passes for a later client")
	}
}

// TestPIDControlsBadSize checks the requests for the processes of a GPU
// whose parameters have the wrong size, or are at the null address. nvproxy
// must not read them as the full structure.
func TestPIDControlsBadSize(t *testing.T) {
	procs := newTestSiteProcs(t)
	p := procs.owner
	nvp := newTestClients().nvp
	for _, tc := range []struct {
		name    string
		handler func(*frontendIoctlState, *nvgpu.NVOS54_PARAMETERS) (uintptr, error)
		size    int
	}{
		{"NV2080_CTRL_CMD_GPU_GET_PIDS", ctrlSubdevGPUGetPIDs, (*nvgpu.NV2080_CTRL_GPU_GET_PIDS_PARAMS)(nil).SizeBytes()},
		{"NV2080_CTRL_CMD_GPU_GET_PID_INFO", ctrlSubdevGPUGetPIDInfo, (*nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_PARAMS)(nil).SizeBytes()},
	} {
		run := func(ioctlParams nvgpu.NVOS54_PARAMETERS) (uint32, error) {
			ioctlParams.Status = testStatusNotSent
			if _, err := ioctlParams.CopyOut(p.task, p.addr); err != nil {
				t.Fatalf("copying out the ioctl parameters: %v", err)
			}
			fi := p.frontendState(nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters)
			_, err := tc.handler(fi, &ioctlParams)
			var out nvgpu.NVOS54_PARAMETERS
			if _, copyErr := out.CopyIn(p.task, p.addr); copyErr != nil {
				t.Fatalf("copying in the ioctl parameters: %v", copyErr)
			}
			return out.Status, err
		}
		// The parameters are the last 8 bytes of the page. A read of the
		// full structure fails.
		const size = 8
		status, err := run(nvgpu.NVOS54_PARAMETERS{
			Params:     nvgpu.P64(p.addr + hostarch.Addr(hostarch.PageSize) - size),
			ParamsSize: size,
		})
		checkSiteResult(t, tc.name+" with the wrong size", err, status, testStatusNotSent)
		status, err = run(nvgpu.NVOS54_PARAMETERS{ParamsSize: uint32(tc.size)})
		if !errors.Is(err, linuxerr.EINVAL) || status != testStatusNotSent {
			t.Errorf("%s at the null address: got the error %v and the status %#x, want EINVAL and no status", tc.name, err, status)
		}
	}
}

// TestNamesOtherClientInBytes checks that namesOtherClientInBytes finds a
// handle that is neither null nor the client of the request.
func TestNamesOtherClientInBytes(t *testing.T) {
	own := nvgpu.Handle{Val: 0xc1d00001}
	other := nvgpu.Handle{Val: 0xc1d00002}
	encode := func(handles ...nvgpu.Handle) []byte {
		var buf []byte
		for _, h := range handles {
			buf = hostarch.ByteOrder.AppendUint32(buf, h.Val)
		}
		return buf
	}
	null := nvgpu.Handle{Val: nvgpu.NV01_NULL_OBJECT}
	for _, test := range []struct {
		others []byte
		want   bool
	}{
		{nil, false},
		{encode(null, own, own), false},
		{encode(null, own, other, own), true},
		{encode(other), true},
		{encode(own, other), true},
		// Bytes after the last full handle are not a handle.
		{append(encode(own, own), 0x03, 0x00, 0xd0), false},
		{[]byte{0x02, 0x00, 0xd0}, false},
	} {
		if got := namesOtherClientInBytes(own, test.others); got != test.want {
			t.Errorf("namesOtherClientInBytes(%v, %v) = %t, want %t", own, test.others, got, test.want)
		}
	}
}

// TestIdleChannelsClients checks that NV_ESC_RM_IDLE_CHANNELS refuses a
// client list that names a client other than the client of the request,
// with the status of the host driver, and only if the host driver reads
// the list.
func TestIdleChannelsClients(t *testing.T) {
	procs := newTestSiteProcs(t)
	task := procs.owner.task
	own := nvgpu.Handle{Val: 0xc1d00001}
	own2 := nvgpu.Handle{Val: 0xc1d00002}
	foreign := nvgpu.Handle{Val: 0xc1d00003}
	null := nvgpu.Handle{Val: nvgpu.NV01_NULL_OBJECT}
	nvp := &nvproxy{
		clients: map[nvgpu.Handle]*rootClient{
			own:     {owner: procs.owner.identity()},
			own2:    {owner: procs.owner.identity()},
			foreign: {owner: procs.otherUser.identity()},
		},
	}
	const (
		listFlags = nvgpu.NVOS30_FLAGS_CHANNEL_LIST << nvgpu.NVOS30_FLAGS_CHANNEL_SHIFT
		// noListFlags selects the channels in another way than by the lists.
		noListFlags = (nvgpu.NVOS30_FLAGS_CHANNEL_LIST + 1) << nvgpu.NVOS30_FLAGS_CHANNEL_SHIFT
	)
	manyHandles := make([]nvgpu.Handle, 1024)
	for i := range manyHandles {
		manyHandles[i] = nvgpu.Handle{Val: 0xc1d00002 + uint32(i)}
	}
	for _, tc := range []struct {
		name    string
		flags   uint32
		clients []nvgpu.Handle
		// refused is true if nvproxy fails the request with
		// NV_ERR_INSUFFICIENT_PERMISSIONS. If not, the request gets to
		// the host file, which is not open.
		refused bool
	}{
		{"client of the request", listFlags, []nvgpu.Handle{own, own}, false},
		{"null handle", listFlags, []nvgpu.Handle{own, null}, false},
		{"other client of the process", listFlags, []nvgpu.Handle{own, own2}, true},
		{"client of another user", listFlags, []nvgpu.Handle{own, foreign}, true},
		{"client of another user at the end", listFlags, []nvgpu.Handle{own, own, foreign}, true},
		{"client that does not exist", listFlags, []nvgpu.Handle{{Val: 0xc1d00004}}, true},
		{"many handles", listFlags, manyHandles, true},
		{"list that the host driver does not read", noListFlags, []nvgpu.Handle{foreign}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var lists []byte
			for _, h := range tc.clients {
				lists = hostarch.ByteOrder.AppendUint32(lists, h.Val)
			}
			listsAddr := procs.owner.mmap(t, uint64(len(lists)))
			if _, err := task.CopyOutBytes(listsAddr, lists); err != nil {
				t.Fatalf("CopyOutBytes(): %v", err)
			}
			ioctlParams := nvgpu.NVOS30_PARAMETERS{
				Client:      own,
				NumChannels: uint32(len(tc.clients)),
				Clients:     nvgpu.P64(listsAddr),
				Devices:     nvgpu.P64(listsAddr),
				Channels:    nvgpu.P64(listsAddr),
				Flags:       tc.flags,
				Status:      testStatusNotSent,
			}
			addr := procs.owner.addr
			if _, err := ioctlParams.CopyOut(task, addr); err != nil {
				t.Fatalf("copying out the ioctl parameters: %v", err)
			}
			fi := procs.owner.frontendState(nvp, nvgpu.NV_ESC_RM_IDLE_CHANNELS, nvgpu.SizeofNVOS30Parameters)
			_, err := rmIdleChannels(fi)
			var out nvgpu.NVOS30_PARAMETERS
			if _, copyErr := out.CopyIn(task, addr); copyErr != nil {
				t.Fatalf("copying in the ioctl parameters: %v", copyErr)
			}
			// Only the client of the request has a check.
			if len(fi.clientsToLock) != 1 || fi.clientsToLock[0].handle != own {
				t.Errorf("the request made %d checks, want one for %v", len(fi.clientsToLock), own)
			}
			if tc.refused {
				if err != nil || out.Status != nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS {
					t.Errorf("rmIdleChannels() returned the error %v and the status %#x, want nil and NV_ERR_INSUFFICIENT_PERMISSIONS", err, out.Status)
				}
				return
			}
			if !errors.Is(err, unix.EBADF) || out.Status != testStatusNotSent {
				t.Errorf("rmIdleChannels() returned the error %v and the status %#x, want EBADF from the host file and no status", err, out.Status)
			}
		})
	}
}

// TestControlHandlersUseCheckedClient checks the control handlers that read
// or change the record of the client of the request: they do so only for a
// client that the process of the request can use, also when
// NV_ESC_RM_CONTROL made no check before the handler.
func TestControlHandlersUseCheckedClient(t *testing.T) {
	tk := newTestKernel(t)
	owner := tk.newProc("a", 1000)
	stranger := tk.newProc("b", 2000)
	clients := newTestClients()
	var (
		hClient = nvgpu.Handle{Val: 0xc1d00001}
		hDevice = nvgpu.Handle{Val: 0x5c000001}
		hObject = nvgpu.Handle{Val: 0x5c000002}
	)
	client := clients.add(hClient, owner.identity())
	clients.addDevice(client, hDevice, 3, false)
	clients.addObject(client, hObject, hDevice)
	clients.share(client, hObject, testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{}))
	const hUnknown = 0x5c0000ff
	client.objsMu.Lock()
	client.unknownShares = map[nvgpu.Handle]*shareList{{Val: hUnknown}: {}}
	client.objsMu.Unlock()
	file := tk.newFrontendFile(clients.nvp, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE, nil)
	fileNum, err := stranger.task.FDTable().NewFD(stranger.task, 0, &file.vfsfd, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(): %v", err)
	}

	state := func(p *testProc) *frontendIoctlState {
		return p.frontendState(clients.nvp, nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters)
	}
	if inst, ok := clients.nvp.deviceInstanceOf(state(owner), hClient, hObject); !ok || inst != 3 {
		t.Errorf("deviceInstanceOf() for the process of the client = (%d, %t), want (3, true)", inst, ok)
	}
	if inst, ok := clients.nvp.deviceInstanceOf(state(stranger), hClient, hObject); ok {
		t.Errorf("deviceInstanceOf() for a process of another user = (%d, true), want false", inst)
	}

	importParams := nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS{FD: fileNum, HParent: hDevice, NumObjects: 2}
	// The first handle is of an object of the client. The second one has
	// a share policy list that a failed import removes.
	importParams.Objects[0], importParams.ObjectTypes[0] = hObject, 1
	importParams.Objects[1], importParams.ObjectTypes[1] = nvgpu.Handle{Val: hUnknown}, 1
	for _, tc := range []struct {
		name       string
		ctrlParams marshal.Marshallable
		handler    func(*frontendIoctlState, *nvgpu.NVOS54_PARAMETERS) (uintptr, error)
	}{
		{"NV503C_CTRL_CMD_REGISTER_VA_SPACE", &nvgpu.NV503C_CTRL_REGISTER_VA_SPACE_PARAMS{HVASpace: hObject}, ctrlRegisterVASpace},
		{"NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY", &nvgpu.NV83DE_CTRL_DEBUG_WRITE_MEMORY_PARAMS{HMemory: 0x5c0000fe}, ctrlDebugWriteMemory},
		{"NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECTS_FROM_FD", &importParams, ctrlImportFromFD[nvgpu.NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS]},
		{"NV0000_CTRL_CMD_CLIENT_SET_INHERITED_SHARE_POLICY", &nvgpu.NV0000_CTRL_CLIENT_SET_INHERITED_SHARE_POLICY_PARAMS{SharePolicy: *testPolicy(nvgpu.RS_SHARE_TYPE_ALL, 0, testRightDup, nvgpu.Handle{})}, ctrlClientSetInheritedSharePolicy},
	} {
		p := stranger
		ctrlAddr := p.mmap(t, uint64(hostarch.Addr(tc.ctrlParams.SizeBytes()).MustRoundUp()))
		if _, err := tc.ctrlParams.CopyOut(p.task, ctrlAddr); err != nil {
			t.Fatalf("copying out the control parameters: %v", err)
		}
		params := nvgpu.NVOS54_PARAMETERS{HClient: hClient, HObject: hDevice, Params: nvgpu.P64(ctrlAddr), ParamsSize: uint32(tc.ctrlParams.SizeBytes()), Status: testStatusNotSent}
		if _, err := params.CopyOut(p.task, p.addr); err != nil {
			t.Fatalf("copying out the ioctl parameters: %v", err)
		}
		_, err := tc.handler(state(p), &params)
		var out nvgpu.NVOS54_PARAMETERS
		if _, copyErr := out.CopyIn(p.task, p.addr); copyErr != nil {
			t.Fatalf("copying in the ioctl parameters: %v", copyErr)
		}
		checkSiteResult(t, tc.name, err, out.Status, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	client.objsMu.Lock()
	defer client.objsMu.Unlock()
	if _, ok := client.unknownShares[nvgpu.Handle{Val: hUnknown}]; !ok || client.unknownSharesLost {
		t.Errorf("a refused request changed the share policy lists of the client")
	}
	if client.share.modified {
		t.Errorf("a refused request changed the share policy list of the client itself")
	}
}

// TestParamsClients checks that each parameter type gives the fields that
// name a client, and no other field.
func TestParamsClients(t *testing.T) {
	c1 := nvgpu.Handle{Val: 0xc1d00001}
	notClient := nvgpu.Handle{Val: 0xbeef0001}
	for _, test := range []struct {
		name string
		got  []nvgpu.Handle
		want []nvgpu.Handle
	}{
		{
			name: "NV0005_ALLOC_PARAMETERS.OtherClients",
			got:  (&nvgpu.NV0005_ALLOC_PARAMETERS{HParentClient: c1, HSrcResource: notClient}).OtherClients(),
			want: []nvgpu.Handle{c1},
		},
		{
			name: "NV83DE_ALLOC_PARAMETERS.OtherClients",
			got:  (&nvgpu.NV83DE_ALLOC_PARAMETERS{HDebuggerClient_Obsolete: notClient, HAppClient: c1, HClass3DObject: notClient}).OtherClients(),
			want: []nvgpu.Handle{c1},
		},
		{
			name: "NVB2CC_ALLOC_PARAMETERS.OtherClients",
			got:  (&nvgpu.NVB2CC_ALLOC_PARAMETERS{HClientTarget: c1, HContextTarget: notClient}).OtherClients(),
			want: []nvgpu.Handle{c1},
		},
		{
			name: "NV2080_CTRL_GR_CTXSW_ZCULL_BIND_PARAMS.OtherClients",
			got:  (&nvgpu.NV2080_CTRL_GR_CTXSW_ZCULL_BIND_PARAMS{HClient: c1, HChannel: notClient}).OtherClients(),
			want: []nvgpu.Handle{c1},
		},
	} {
		if !slices.Equal(test.got, test.want) {
			t.Errorf("%s() = %v, want %v", test.name, test.got, test.want)
		}
	}
	// The client of the request.
	for _, test := range []struct {
		name   string
		params nvgpu.HasClient
	}{
		{"IoctlAllocOSEvent", &nvgpu.IoctlAllocOSEvent{HClient: c1, HDevice: notClient}},
		{"IoctlFreeOSEvent", &nvgpu.IoctlFreeOSEvent{HClient: c1, HDevice: notClient}},
		{"IoctlExportToDMABufFD", &nvgpu.IoctlExportToDMABufFD{HClient: c1}},
		{"IoctlExportToDMABufFD_V570", &nvgpu.IoctlExportToDMABufFD_V570{HClient: c1}},
		{"IoctlExportToDMABufFD_V580", &nvgpu.IoctlExportToDMABufFD_V580{HClient: c1}},
		{"NVOS34_PARAMETERS", &nvgpu.NVOS34_PARAMETERS{HClient: c1, HDevice: notClient, HMemory: notClient}},
		{"NVOS46_PARAMETERS", &nvgpu.NVOS46_PARAMETERS{Client: c1, Device: notClient, Dma: notClient, Memory: notClient}},
		{"NVOS46_PARAMETERS_V580", &nvgpu.NVOS46_PARAMETERS_V580{Client: c1, Device: notClient, Dma: notClient, Memory: notClient}},
		{"NVOS47_PARAMETERS", &nvgpu.NVOS47_PARAMETERS{Client: c1, Device: notClient, Dma: notClient, Memory: notClient}},
		{"NVOS47_PARAMETERS_V550", &nvgpu.NVOS47_PARAMETERS_V550{Client: c1, Device: notClient, Dma: notClient, Memory: notClient}},
		{"NVOS56_PARAMETERS", &nvgpu.NVOS56_PARAMETERS{HClient: c1, HDevice: notClient, HMemory: notClient}},
		{"UVM_REGISTER_GPU_PARAMS", &nvgpu.UVM_REGISTER_GPU_PARAMS{HClient: c1, HSMCPartRef: notClient}},
		{"UVM_REGISTER_GPU_VASPACE_PARAMS", &nvgpu.UVM_REGISTER_GPU_VASPACE_PARAMS{HClient: c1, HVASpace: notClient}},
		{"UVM_REGISTER_CHANNEL_PARAMS", &nvgpu.UVM_REGISTER_CHANNEL_PARAMS{HClient: c1, HChannel: notClient}},
		{"UVM_MAP_EXTERNAL_ALLOCATION_PARAMS", &nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS{HClient: c1.Val, HMemory: notClient.Val}},
		{"UVM_MAP_EXTERNAL_ALLOCATION_PARAMS_V550", &nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS_V550{HClient: c1.Val, HMemory: notClient.Val}},
	} {
		if got := test.params.GetClient(); got != c1 {
			t.Errorf("%s.GetClient() = %v, want %v", test.name, got, c1)
		}
	}
	// The object that the driver duplicates for the request.
	for _, test := range []struct {
		name     string
		params   nvgpu.HasSharedObject
		ofParent bool
	}{
		{"UVM_REGISTER_GPU_PARAMS", &nvgpu.UVM_REGISTER_GPU_PARAMS{HClient: c1, HSMCPartRef: notClient}, false},
		{"UVM_REGISTER_GPU_VASPACE_PARAMS", &nvgpu.UVM_REGISTER_GPU_VASPACE_PARAMS{HClient: c1, HVASpace: notClient}, false},
		{"UVM_REGISTER_CHANNEL_PARAMS", &nvgpu.UVM_REGISTER_CHANNEL_PARAMS{HClient: c1, HChannel: notClient}, true},
		{"UVM_MAP_EXTERNAL_ALLOCATION_PARAMS", &nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS{HClient: c1.Val, HMemory: notClient.Val}, false},
		{"UVM_MAP_EXTERNAL_ALLOCATION_PARAMS_V550", &nvgpu.UVM_MAP_EXTERNAL_ALLOCATION_PARAMS_V550{HClient: c1.Val, HMemory: notClient.Val}, false},
	} {
		if got, ofParent := test.params.SharedObject(); got != notClient || ofParent != test.ofParent {
			t.Errorf("%s.SharedObject() = (%v, %t), want (%v, %t)", test.name, got, ofParent, notClient, test.ofParent)
		}
	}
}

// TestDropUnrestorableObjects checks which objects a restore does not
// allocate again because they name a client other than their own.
func TestDropUnrestorableObjects(t *testing.T) {
	hA := nvgpu.Handle{Val: 0xc1d00001}
	hB := nvgpu.Handle{Val: 0xc1d00002}
	hGone := nvgpu.Handle{Val: 0xc1d00003}
	clients := newTestClients()
	nvp := clients.nvp
	ctx := context.Background()
	refs := func(handles ...nvgpu.Handle) []clientRef {
		var checks []clientCheck
		for _, h := range handles {
			checks = append(checks, clientCheck{handle: h})
		}
		return nvp.clientRefs(checks)
	}
	a := clients.add(hA, procIdentity{tg: testTG(), euid: 1000})
	clients.add(hB, procIdentity{tg: testTG(), euid: 2000})
	// The client with the handle hGone was freed. Another client has the
	// handle now.
	clients.add(hGone, procIdentity{tg: testTG(), euid: 1000})
	gone := refs(hGone)
	clients.add(hGone, procIdentity{tg: testTG(), euid: 1000})

	next := uint32(0x5c000001)
	class := nvgpu.ClassID(nvgpu.MAXWELL_PROFILER_DEVICE)
	add := func(client *rootClient, parent nvgpu.Handle, others []clientRef) nvgpu.Handle {
		h := nvgpu.Handle{Val: next}
		next++
		client.objsMu.Lock()
		nvp.objAdd(ctx, client, h, class, &rmAllocObject{otherClients: others}, parent)
		client.objsMu.Unlock()
		return h
	}
	plain := add(a, hA, nil)
	other := add(a, hA, refs(hB))
	two := add(a, hA, refs(hB, hGone))
	unknown := add(a, hA, refs(nvgpu.Handle{Val: 0xc1d000ff}))
	replaced := add(a, hA, gone)
	child := add(a, replaced, nil)
	// The host driver has no share policies after a restore, so it refuses
	// a debugger session for an object of another client.
	class = nvgpu.GT200_DEBUGGER
	ownSession := add(a, hA, nil)
	otherSession := add(a, hA, refs(hB))
	// Two devices that reserve the handle of their share client.
	addDevice := func(others []clientRef) nvgpu.Handle {
		h := nvgpu.Handle{Val: next}
		next++
		a.objsMu.Lock()
		nvp.objAdd(ctx, a, h, nvgpu.NV01_DEVICE_0, &rmAllocObject{otherClients: others, reservesClients: true}, hA)
		a.objsMu.Unlock()
		return h
	}
	// The share client has a device for the same GPU.
	clients.addDevice(nvp.clients[hB], nvgpu.Handle{Val: 0x5c0000ff}, 0, true /* noParams */)
	shares := addDevice(refs(hB))
	sharesGone := addDevice(gone)

	nvp.dropUnrestorableObjects(ctx)
	nvp.rebuildReservedClients()
	if got := reservedCounts(nvp); len(got) != 1 || got[hB] != 1 {
		t.Errorf("the reserved client handles after a restore are %v, want only %v with the count 1", got, hB)
	}

	for _, test := range []struct {
		name   string
		handle nvgpu.Handle
		want   bool
	}{
		{"an object that names no other client", plain, true},
		{"an object that names a client that exists", other, true},
		{"an object that names two clients that exist", two, true},
		{"an object that names a client that nvproxy does not know", unknown, false},
		{"an object that names a client that was freed and replaced", replaced, false},
		{"an object that depends on a dropped object", child, false},
		{"a debugger session for an object of its client", ownSession, true},
		{"a debugger session for an object of another client", otherSession, false},
		{"a device with a share client that exists", shares, true},
		{"a device with a share client that was freed and replaced", sharesGone, false},
	} {
		if _, got := a.resources[test.handle]; got != test.want {
			t.Errorf("%s is kept: %t, want %t", test.name, got, test.want)
		}
	}
	for h, client := range nvp.clients {
		if _, ok := client.resources[h]; !ok {
			t.Errorf("the client %v was dropped", h)
		}
	}
}

// TestDropShareDevices checks which devices with a share client a restore
// keeps. The host driver takes the address space of such a device from a
// device of the share client for the same GPU. Some host drivers, for
// example 580.178.04 and 610.57.04, refuse such a device that has no
// address space yet and has a share client of its own.
func TestDropShareDevices(t *testing.T) {
	var (
		hW    = nvgpu.Handle{Val: 0xc1d00001}
		hX    = nvgpu.Handle{Val: 0xc1d00002}
		hY    = nvgpu.Handle{Val: 0xc1d00003}
		hZ    = nvgpu.Handle{Val: 0xc1d00004}
		hDev  = nvgpu.Handle{Val: 0x5c000001}
		hDev2 = nvgpu.Handle{Val: 0x5c000002}
		hDev3 = nvgpu.Handle{Val: 0x5c000003}
		hSub  = nvgpu.Handle{Val: 0x5c000004}
	)
	type testDevice struct {
		client, handle nvgpu.Handle
		inst           uint32
		// share is the handle of the share client, or the null handle.
		share nvgpu.Handle
		// freed is true if the share client was freed before the
		// checkpoint, and another client has its handle.
		freed bool
		kept  bool
	}
	ctx := context.Background()
	for _, test := range []struct {
		name     string
		devices  []testDevice
		reserved map[nvgpu.Handle]int
	}{
		{
			name: "the share client has a device for the same GPU",
			devices: []testDevice{
				{client: hX, handle: hDev, inst: 2, share: hY, kept: true},
				{client: hY, handle: hDev, inst: 2, kept: true},
			},
			reserved: map[nvgpu.Handle]int{hY: 1},
		},
		{
			name: "the share client freed its device for the same GPU",
			devices: []testDevice{
				{client: hX, handle: hDev, inst: 2, share: hY},
				{client: hY, handle: hDev, inst: 3, kept: true},
			},
		},
		{
			name: "the device of the share client names a freed client",
			devices: []testDevice{
				{client: hX, handle: hDev, inst: 2, share: hY},
				{client: hY, handle: hDev, inst: 2, share: hZ, freed: true},
				{client: hZ, handle: hDev, inst: 2, kept: true},
			},
		},
		{
			name: "a chain of three",
			devices: []testDevice{
				{client: hX, handle: hDev, inst: 2, share: hY},
				{client: hY, handle: hDev, inst: 2, share: hZ, kept: true},
				{client: hZ, handle: hDev, inst: 2, kept: true},
			},
			reserved: map[nvgpu.Handle]int{hZ: 1},
		},
		{
			name: "a chain of four that ends at a client without a device",
			devices: []testDevice{
				{client: hW, handle: hDev, inst: 2, share: hX},
				{client: hX, handle: hDev, inst: 2, share: hY},
				{client: hY, handle: hDev, inst: 2, share: hZ},
				{client: hZ, handle: hDev, inst: 3, kept: true},
			},
		},
		{
			name: "two devices that name the clients of each other",
			devices: []testDevice{
				{client: hX, handle: hDev, inst: 2, share: hY},
				{client: hY, handle: hDev, inst: 2, share: hX},
			},
		},
		{
			name: "the share client has a second device that names a freed client",
			devices: []testDevice{
				{client: hX, handle: hDev, inst: 2, share: hY, kept: true},
				{client: hY, handle: hDev, inst: 2, kept: true},
				{client: hY, handle: hDev2, inst: 2, share: hZ, freed: true},
			},
			reserved: map[nvgpu.Handle]int{hY: 1},
		},
		{
			name: "the share client has a second device with a share client",
			devices: []testDevice{
				{client: hX, handle: hDev, inst: 2, share: hY},
				{client: hY, handle: hDev, inst: 2, kept: true},
				{client: hY, handle: hDev2, inst: 2, share: hZ, kept: true},
				{client: hY, handle: hDev3, inst: 3, share: hZ},
				{client: hZ, handle: hDev, inst: 2, kept: true},
			},
			reserved: map[nvgpu.Handle]int{hZ: 1},
		},
		{
			name: "the share client has a second device whose share client has no device",
			devices: []testDevice{
				{client: hX, handle: hDev, inst: 2, share: hY, kept: true},
				{client: hY, handle: hDev, inst: 2, kept: true},
				{client: hY, handle: hDev2, inst: 2, share: hZ},
			},
			reserved: map[nvgpu.Handle]int{hY: 1},
		},
		{
			name: "two devices that name the clients of each other, which have other devices",
			devices: []testDevice{
				{client: hX, handle: hDev, inst: 2, share: hY},
				{client: hX, handle: hDev2, inst: 2, kept: true},
				{client: hY, handle: hDev, inst: 2, share: hX},
				{client: hY, handle: hDev2, inst: 2, kept: true},
				// This device only waits for the two that are lost.
				{client: hW, handle: hDev, inst: 2, share: hX, kept: true},
			},
			reserved: map[nvgpu.Handle]int{hX: 1},
		},
		{
			name: "a device waits for a chain that waits for a loop",
			devices: []testDevice{
				{client: hW, handle: hDev, inst: 2, share: hX},
				{client: hX, handle: hDev, inst: 2, share: hY, kept: true},
				{client: hX, handle: hDev2, inst: 2, kept: true},
				{client: hY, handle: hDev, inst: 2, share: hZ},
				{client: hY, handle: hDev2, inst: 2, kept: true},
				{client: hZ, handle: hDev, inst: 2, share: hY},
				{client: hZ, handle: hDev2, inst: 2, kept: true},
			},
			reserved: map[nvgpu.Handle]int{hY: 1},
		},
	} {
		// The result must not depend on the order in which the code
		// visits the clients and the devices. Go starts each walk of a map
		// at a random place, so the runs sample these orders. The seed
		// only sets the order of the inserts.
		for run := 0; run < 200; run++ {
			rng := rand.New(rand.NewSource(int64(run)))
			handles := []nvgpu.Handle{hW, hX, hY, hZ}
			rng.Shuffle(len(handles), func(i, j int) { handles[i], handles[j] = handles[j], handles[i] })
			devices := slices.Clone(test.devices)
			rng.Shuffle(len(devices), func(i, j int) { devices[i], devices[j] = devices[j], devices[i] })
			clients := newTestClients()
			nvp := clients.nvp
			freed := make(map[nvgpu.Handle][]clientRef)
			for _, h := range handles {
				clients.add(h, procIdentity{tg: testTG(), euid: 1000})
				freed[h] = nvp.clientRefs([]clientCheck{{handle: h}})
			}
			for _, dev := range devices {
				if dev.freed {
					clients.add(dev.share, procIdentity{tg: testTG(), euid: 1000})
				}
			}
			for _, dev := range devices {
				var share []clientRef
				if dev.share.Val != nvgpu.NV01_NULL_OBJECT {
					share = freed[dev.share]
					if !dev.freed {
						share = nvp.clientRefs([]clientCheck{{handle: dev.share}})
					}
				}
				client := nvp.clients[dev.client]
				client.objsMu.Lock()
				nvp.objAdd(ctx, client, dev.handle, nvgpu.NV01_DEVICE_0, &rmAllocObject{params: testDeviceParams(dev.inst), otherClients: share, reservesClients: len(share) != 0}, dev.client)
				// An object below each device.
				nvp.objAdd(ctx, client, nvgpu.Handle{Val: hSub.Val + dev.handle.Val}, nvgpu.KEPLER_CHANNEL_GROUP_A, &rmAllocObject{}, dev.handle)
				client.objsMu.Unlock()
			}
			nvp.dropUnrestorableObjects(ctx)
			nvp.rebuildReservedClients()
			for _, dev := range test.devices {
				resources := nvp.clients[dev.client].resources
				if _, got := resources[dev.handle]; got != dev.kept {
					t.Fatalf("%s: the device %v:%v is kept: %t, want %t", test.name, dev.client, dev.handle, got, dev.kept)
				}
				if _, got := resources[nvgpu.Handle{Val: hSub.Val + dev.handle.Val}]; got != dev.kept {
					t.Fatalf("%s: the object below the device %v:%v is kept: %t, want %t", test.name, dev.client, dev.handle, got, dev.kept)
				}
			}
			// Only the kept devices have counts.
			got := reservedCounts(nvp)
			if len(got) != len(test.reserved) || !maps.Equal(got, test.reserved) {
				t.Fatalf("%s: the reserved client handles are %v, want %v", test.name, got, test.reserved)
			}
		}
	}
}

// TestRootClientReleaseKeepsNewerClient checks that the release of a
// client does not remove a newer client that has the same handle.
func TestRootClientReleaseKeepsNewerClient(t *testing.T) {
	h := nvgpu.Handle{Val: 0xc1d00001}
	fd := &frontendFD{}
	older, newer := &rootClient{}, &rootClient{}
	nvp := &nvproxy{clients: map[nvgpu.Handle]*rootClient{h: newer}}
	for _, client := range []*rootClient{older, newer} {
		client.nvp = nvp
		client.handle = h
		client.params.fd = fd
	}
	fd.clients = map[*rootClient]struct{}{older: {}, newer: {}}
	// The host driver freed older and used its handle again for newer
	// before nvproxy released older.
	older.Release(context.Background())
	if !older.released {
		t.Errorf("the older client is not released")
	}
	if nvp.clients[h] != newer {
		t.Errorf("the release of the older client removed the newer client with the same handle")
	}
	if _, ok := fd.clients[older]; ok {
		t.Errorf("the file still has the older client")
	}
	if _, ok := fd.clients[newer]; !ok {
		t.Errorf("the file lost the newer client")
	}
	newer.Release(context.Background())
	if len(nvp.clients) != 0 || len(fd.clients) != 0 {
		t.Errorf("the release of the newer client left %d clients in nvproxy and %d in the file", len(nvp.clients), len(fd.clients))
	}
}

// TestOtherClientHandles checks which handles of allocation parameters
// count as other clients of a request.
func TestOtherClientHandles(t *testing.T) {
	own := nvgpu.Handle{Val: 0xc1d00001}
	other := nvgpu.Handle{Val: 0xc1d00002}
	null := nvgpu.Handle{Val: nvgpu.NV01_NULL_OBJECT}
	for _, test := range []struct {
		others []nvgpu.Handle
		want   []nvgpu.Handle
	}{
		{nil, nil},
		{[]nvgpu.Handle{null}, nil},
		{[]nvgpu.Handle{own}, nil},
		{[]nvgpu.Handle{other}, []nvgpu.Handle{other}},
		{[]nvgpu.Handle{null, own, other, null}, []nvgpu.Handle{other}},
	} {
		if got := otherClientHandles(own, test.others); !slices.Equal(got, test.want) {
			t.Errorf("otherClientHandles(%v, %v) = %v, want %v", own, test.others, got, test.want)
		}
	}
}

// TestIdleChannelsReadsLists checks that only the channel field of the
// flags of NV_ESC_RM_IDLE_CHANNELS selects the lists.
func TestIdleChannelsReadsLists(t *testing.T) {
	const shift = nvgpu.NVOS30_FLAGS_CHANNEL_SHIFT
	list := uint32(nvgpu.NVOS30_FLAGS_CHANNEL_LIST) << shift
	// notList is a value of the channel field that does not select the lists.
	notList := uint32(nvgpu.NVOS30_FLAGS_CHANNEL_LIST+1) << shift
	// The bits outside the channel field do not change the result.
	outside := ^(uint32(nvgpu.NVOS30_FLAGS_CHANNEL_MASK) << shift)
	for _, test := range []struct {
		flags uint32
		want  bool
	}{
		{list, true},
		{list | outside, true},
		{notList, false},
		{notList | outside, false},
	} {
		got := idleChannelsReadsLists(test.flags)
		if got != test.want {
			t.Errorf("idleChannelsReadsLists(%#x) = %t, want %t",
				test.flags, got, test.want)
		}
	}
}

// TestSharePolicyOtherClients checks which share policies name a client
// that the request must lock.
func TestSharePolicyOtherClients(t *testing.T) {
	target := nvgpu.Handle{Val: 0xc1d00002}
	for _, test := range []struct {
		name        string
		policy      nvgpu.RS_SHARE_POLICY
		want        []nvgpu.Handle
		wantControl []nvgpu.Handle
	}{
		{
			name:        "client",
			policy:      nvgpu.RS_SHARE_POLICY{Target: target.Val, Type: nvgpu.RS_SHARE_TYPE_CLIENT},
			want:        []nvgpu.Handle{target},
			wantControl: []nvgpu.Handle{target},
		},
		{
			// The host driver locks the target client for NV_ESC_RM_SHARE if the
			// policy revokes, but does not look it up for the control.
			name:   "revoke from client",
			policy: nvgpu.RS_SHARE_POLICY{Target: target.Val, Type: nvgpu.RS_SHARE_TYPE_CLIENT, Action: nvgpu.RS_SHARE_ACTION_FLAG_REVOKE},
			want:   []nvgpu.Handle{target},
		},
		{
			// Target is not the handle of a client for the other types.
			name:   "process",
			policy: nvgpu.RS_SHARE_POLICY{Target: target.Val, Type: nvgpu.RS_SHARE_TYPE_PID},
		},
		{
			name:   "all",
			policy: nvgpu.RS_SHARE_POLICY{Target: target.Val, Type: nvgpu.RS_SHARE_TYPE_ALL},
		},
	} {
		if got := test.policy.OtherClients(); !slices.Equal(got, test.want) {
			t.Errorf("%s: RS_SHARE_POLICY.OtherClients() = %v, want %v", test.name, got, test.want)
		}
		control := nvgpu.NV0000_CTRL_CLIENT_SET_INHERITED_SHARE_POLICY_PARAMS{SharePolicy: test.policy}
		if got := control.OtherClients(); !slices.Equal(got, test.wantControl) {
			t.Errorf("%s: NV0000_CTRL_CLIENT_SET_INHERITED_SHARE_POLICY_PARAMS.OtherClients() = %v, want %v", test.name, got, test.wantControl)
		}
	}
}

// TestRegisterFDOrder checks that registerFDOrder returns the registered
// files in an order that the host driver accepts.
func TestRegisterFDOrder(t *testing.T) {
	// r is registered to c, c is registered to d, and r2 is registered to d.
	// The host driver refuses the registration of r if c is registered first.
	r, c, d, r2, other := &frontendFD{}, &frontendFD{}, &frontendFD{}, &frontendFD{}, &frontendFD{}
	r.memmapFile.ctlFD = c
	c.memmapFile.ctlFD = d
	r2.memmapFile.ctlFD = d
	for _, fds := range [][]*frontendFD{
		{r, c, d, r2, other},
		{other, r2, d, c, r},
		{c, r, r2, d, other},
	} {
		got := registerFDOrder(fds)
		if len(got) != 3 {
			t.Fatalf("registerFDOrder returned %d files, want the 3 registered ones", len(got))
		}
		for _, fd := range []*frontendFD{r, c, r2} {
			if !slices.Contains(got, fd) {
				t.Fatalf("registerFDOrder did not return a registered file")
			}
		}
		if slices.Index(got, r) > slices.Index(got, c) {
			t.Errorf("registerFDOrder registers a file before the file that is registered to it")
		}
		if slices.Contains(got, d) || slices.Contains(got, other) {
			t.Errorf("registerFDOrder returned a file that is not registered")
		}
	}
	// A long chain: each file is registered to the next one.
	chain := make([]*frontendFD, 1000)
	for i := range chain {
		chain[i] = &frontendFD{}
		if i > 0 {
			chain[i-1].memmapFile.ctlFD = chain[i]
		}
	}
	reversed := slices.Clone(chain)
	slices.Reverse(reversed)
	if got := registerFDOrder(reversed); !slices.Equal(got, chain[:len(chain)-1]) {
		t.Errorf("registerFDOrder does not return a chain of %d files in the order of the registrations", len(chain))
	}
	// A cycle cannot exist on the host. registerFDOrder must still return
	// each registered file once for one.
	x, y := &frontendFD{}, &frontendFD{}
	x.memmapFile.ctlFD, y.memmapFile.ctlFD = y, x
	if got := registerFDOrder([]*frontendFD{x, y}); len(got) != 2 {
		t.Errorf("registerFDOrder returns %d files for a cycle of 2, want 2", len(got))
	}
}

// TestAllSupportedHashesPresent tests that all the supported versions in nvproxy have hash entries
// in this tool's map. If you're here because of failures run:
// `make sudo TARGETS=//tools/gpu:main ARGS="validate_checksum"`and fix mismatches.
func TestAllSupportedHashesPresent(t *testing.T) {
	Init()
	for version, abi := range abis {
		if !abi.supported {
			continue
		}
		if abi.checksums.X86_64 == "" || abi.checksums.ARM64 == "" {
			t.Errorf("unexpected empty value for driver %q", version.String())
		}
	}
}

func TestPublicInstallerUnavailable(t *testing.T) {
	digest := strings.Repeat("a", 64)
	public := NewChecksums(digest, digest)
	noPublicAMD := public
	noPublicAMD.NoPublicX86_64Installer = true
	noPublicARM := public
	noPublicARM.NoPublicARM64Installer = true
	emptyAMD := noPublicAMD
	emptyAMD.X86_64 = ""
	emptyARM := noPublicARM
	emptyARM.ARM64 = ""
	for _, test := range []struct {
		name        string
		checksums   Checksums
		arch        string
		unavailable bool
		wantErr     bool
	}{
		{"public_amd", public, "amd64", false, false},
		{"public_arm", public, "arm64", false, false},
		{"no_driver", NewChecksums(ChecksumNoDriver, ChecksumNoDriver), "amd64", true, false},
		{"unavailable_amd", noPublicAMD, "amd64", true, false},
		{"unavailable_arm", noPublicARM, "arm64", true, false},
		{"only_amd_unavailable", noPublicAMD, "arm64", false, false},
		{"only_arm_unavailable", noPublicARM, "amd64", false, false},
		{"empty_amd", emptyAMD, "amd64", false, true},
		{"empty_arm", emptyARM, "arm64", false, true},
		{"unknown_architecture", noPublicARM, "unknown", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			unavailable, err := test.checksums.PublicInstallerUnavailable(test.arch)
			if got, want := err != nil, test.wantErr; got != want {
				t.Fatalf("PublicInstallerUnavailable error = %v, want error %t", err, want)
			}
			if got, want := unavailable, test.unavailable; got != want {
				t.Errorf("PublicInstallerUnavailable = %t, want %t", got, want)
			}
		})
	}
}

// TestABIStructNamesInSync tests that all the supported ioctls in an ABI version are also mapped
// by GetStructNames.
func TestABIStructNamesInSync(t *testing.T) {
	Init()
	for version, abiEntry := range abis {
		t.Run(version.String(), func(t *testing.T) {
			abi := abiEntry.cons()
			info := abi.getInfo()

			for ioctl := range abi.frontendIoctl {
				if _, ok := info.FrontendInfos[ioctl]; !ok {
					t.Errorf("Frontend ioctl %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.frontendIoctl) != len(info.FrontendInfos) {
				t.Errorf("Frontend ioctl count mismatch for version %s: %d != %d", version, len(abi.frontendIoctl), len(info.FrontendInfos))
			}
			for ioctl := range abi.uvmIoctl {
				if _, ok := info.UvmInfos[ioctl]; !ok {
					t.Errorf("UVM ioctl %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.uvmIoctl) != len(info.UvmInfos) {
				t.Errorf("UVM ioctl count mismatch for version %s: %d != %d", version, len(abi.uvmIoctl), len(info.UvmInfos))
			}
			for ioctl := range abi.controlCmd {
				if _, ok := info.ControlInfos[ioctl]; !ok {
					t.Errorf("Control command %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.controlCmd) != len(info.ControlInfos) {
				t.Errorf("Control command count mismatch for version %s: %d != %d", version, len(abi.controlCmd), len(info.ControlInfos))
			}
			for ioctl := range abi.allocationClass {
				if _, ok := info.AllocationInfos[ioctl]; !ok {
					t.Errorf("Alloc class %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.allocationClass) != len(info.AllocationInfos) {
				t.Errorf("Alloc class count mismatch for version %s: %d != %d", version, len(abi.allocationClass), len(info.AllocationInfos))
			}
		})
	}
}

// testHandler is a helper function to test an ioctl handler type.
// `handleFn` must call the `Handler`'s `handle` method with the given `Input`.
// `validHandler` must accept `CapCompute` and return 42.
// `validInput` must be a valid input for the handler that enables `CapCompute`.
// `invalidInput` must not enable `CapCompute`.
func testHandler[Handler, Input any](
	t *testing.T,
	handleFn func(Handler, Input) (uintptr, error),
	validHandler Handler,
	validInput, invalidInput Input,
) {
	t.Helper()
	for _, test := range []struct {
		name       string
		handler    Handler
		input      Input
		wantResult uintptr
		wantErr    error
	}{
		{
			name:       "valid",
			handler:    validHandler,
			input:      validInput,
			wantResult: 42,
		},
		{
			name:    "undefined handler",
			wantErr: &errUndefinedHandler,
		},
		{
			name:    "missing capability",
			handler: validHandler,
			input:   invalidInput,
			wantErr: &errMissingCapability,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := handleFn(test.handler, test.input)
			if err != test.wantErr {
				t.Errorf("handle returned err=%v wantErr=%t", err, test.wantErr)
			}
			if got != test.wantResult {
				t.Errorf("handle returned got=%v want=%v", got, test.wantResult)
			}
		})
	}
}

func TestHandlers(t *testing.T) {
	capComputeNVP := &nvproxy{
		capsEnabled: nvconf.CapCompute,
	}
	capComputeState := &frontendIoctlState{
		fd: &frontendFD{
			dev: &frontendDevice{nvp: capComputeNVP},
		},
	}
	capUtilityNVP := &nvproxy{
		capsEnabled: nvconf.CapUtility,
	}
	capUtilityState := &frontendIoctlState{
		fd: &frontendFD{
			dev: &frontendDevice{nvp: capUtilityNVP},
		},
	}
	capCompute := nvconf.CapCompute
	t.Run("frontend", func(t *testing.T) {
		testHandler(
			t,
			func(handler frontendIoctlHandler, fi *frontendIoctlState) (uintptr, error) {
				return handler.handle(fi)
			},
			feHandler(func(*frontendIoctlState) (uintptr, error) {
				return 42, nil
			}, capCompute),
			capComputeState,
			capUtilityState,
		)
	})
	t.Run("control command", func(t *testing.T) {
		type controlCmdInput struct {
			fi     *frontendIoctlState
			params *nvgpu.NVOS54_PARAMETERS
		}
		testHandler(
			t,
			func(handler controlCmdHandler, input controlCmdInput) (uintptr, error) {
				return handler.handle(input.fi, input.params)
			},
			ctrlHandler(func(*frontendIoctlState, *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
				return 42, nil
			}, capCompute),
			controlCmdInput{fi: capComputeState},
			controlCmdInput{fi: capUtilityState},
		)
	})
	t.Run("allocation class", func(t *testing.T) {
		type allocClassInput struct {
			fi          *frontendIoctlState
			ioctlParams *nvgpu.NVOS64_PARAMETERS
			isNVOS64    bool
		}
		testHandler(
			t,
			func(handler allocationClassHandler, input allocClassInput) (uintptr, error) {
				return handler.handle(input.fi, input.ioctlParams, input.isNVOS64)
			},
			allocHandler(func(*frontendIoctlState, *nvgpu.NVOS64_PARAMETERS, bool) (uintptr, error) {
				return 42, nil
			}, capCompute),
			allocClassInput{fi: capComputeState},
			allocClassInput{fi: capUtilityState},
		)
	})
	t.Run("uvm", func(t *testing.T) {
		testHandler(
			t,
			func(handler uvmIoctlHandler, ui *uvmIoctlState) (uintptr, error) {
				return handler.handle(ui)
			},
			uvmHandler(func(*uvmIoctlState) (uintptr, error) {
				return 42, nil
			}, capCompute),
			&uvmIoctlState{nvp: capComputeNVP},
			&uvmIoctlState{nvp: capUtilityNVP},
		)
	})
}

// TestFilterCapabilities loosely verifies that the seccomp filters have the
// expected number of entries relative to the capabilities that are enabled
// by comparing them against what the ABI handlers would suggest.
// This also acts as a useful reminder to keep the seccomp filters in sync
// with the ABI handers.
func TestFilterCapabilities(t *testing.T) {
	var (
		// Set of frontend ioctls that nvproxy accepts but does not forward to the
		// host.
		nonForwardedFrontendIoctls = map[uint32]struct{}{
			nvgpu.NV_ESC_NUMA_INFO:      struct{}{},
			nvgpu.NV_ESC_IOCTL_XFER_CMD: struct{}{},
		}

		// Set of frontend ioctls that nvproxy makes but does not accept from the
		// application.
		nvproxyOnlyFrontendIoctls = map[uint32]struct{}{ /* Empty right now. */ }

		// Set of UVM ioctls that nvproxy accepts but does not forward to the host.
		nonForwardedUVMIoctls = map[uint32]struct{}{ /* Empty right now. */ }

		// Set of UVM ioctls that nvproxy makes but does not accept from the
		// application.
		nvproxyOnlyUVMIoctls = map[uint32]struct{}{
			// UVM_TOOLS_READ_PROCESS_MEMORY is manually invoked by
			// nvproxy when handling reads for UVM memory-mapped data.
			nvgpu.UVM_TOOLS_READ_PROCESS_MEMORY: struct{}{},
			// Similar deal for writing to UVM memory-mapped data.
			nvgpu.UVM_TOOLS_WRITE_PROCESS_MEMORY: struct{}{},
		}
	)

	// Build list of interesting capability sets.
	capSets := []nvconf.DriverCaps{
		0,
		nvconf.ValidCapabilities,
		nvconf.SupportedDriverCaps,
		nvconf.DefaultDriverCaps,
	}
	for _, capName := range strings.Split(nvconf.ValidCapabilities.String(), ",") {
		individualCap, _, err := nvconf.DriverCapsFromString(capName)
		if err != nil {
			t.Fatalf("nvconf.DriverCapsFromString(%q) failed: %v", capName, err)
		}
		capSets = append(capSets, individualCap)
	}
	capSets = append(capSets, nvconf.PopularCapabilitySets()...)

	// Build all the ABIs.
	Init()
	allAbis := make(map[string]*driverABI, len(abis))
	for version, abiEntry := range abis {
		allAbis[version.String()] = abiEntry.cons()
	}

	// Check that the filters are correct for each capability set.
	// Dedupe the capability sets to avoid redundant tests.
	tried := make(map[nvconf.DriverCaps]struct{}, len(capSets))
	for _, caps := range capSets {
		if _, ok := tried[caps]; ok {
			continue
		}
		tried[caps] = struct{}{}
		testName := caps.String()
		if testName == "" {
			testName = "no_capabilities"
		}
		t.Run(testName, func(t *testing.T) {
			frontendIoctls := map[uint32]struct{}{}
			uvmIoctls := map[uint32]struct{}{}
			if caps != 0 {
				for frontendIoctl := range nvproxyOnlyFrontendIoctls {
					frontendIoctls[frontendIoctl] = struct{}{}
				}
				for uvmIoctl := range nvproxyOnlyUVMIoctls {
					uvmIoctls[uvmIoctl] = struct{}{}
				}
				for _, abi := range allAbis {
					for ioctl, feHandler := range abi.frontendIoctl {
						if _, nonForwarded := nonForwardedFrontendIoctls[ioctl]; nonForwarded {
							continue
						}
						if feHandler.capSet&caps != 0 {
							frontendIoctls[ioctl] = struct{}{}
						}
					}
					for ioctl, uvmHandler := range abi.uvmIoctl {
						if _, nonForwarded := nonForwardedUVMIoctls[ioctl]; nonForwarded {
							continue
						}
						if uvmHandler.capSet&caps != 0 {
							uvmIoctls[ioctl] = struct{}{}
						}
					}
				}
			}
			wantFrontendIoctls := len(frontendIoctls)
			if gotFrontendIoctls := len(frontendIoctlFilters(caps)); gotFrontendIoctls != wantFrontendIoctls {
				t.Errorf("frontendIoctlFilters(%q) returned %d frontend ioctls, expected %d", caps.String(), gotFrontendIoctls, wantFrontendIoctls)
			}
			wantUvmIoctls := len(uvmIoctls)
			if gotUvmIoctls := len(uvmIoctlFilters(caps)); gotUvmIoctls != wantUvmIoctls {
				t.Errorf("uvmIoctlFilters(%q) returned %d UVM ioctls, expected %d", caps.String(), gotUvmIoctls, wantUvmIoctls)
			}
			if t.Failed() {
				return
			}
			// Check that the total adds up too.
			ioctlRules := Filters(caps).Get(unix.SYS_IOCTL)
			if ioctlRules == nil {
				t.Fatalf("Filters(%q) returned no SYS_IOCTL rules", caps.String())
			}
			ioctlOr, isOr := ioctlRules.(seccomp.Or)
			if !isOr {
				t.Fatalf("Filters(%q) returned a non-Or rule for SYS_IOCTL: %v (type: %T)", caps.String(), ioctlRules, ioctlRules)
			}
			wantTotalIoctls := wantFrontendIoctls + wantUvmIoctls
			if gotTotalIoctls := len(ioctlOr); gotTotalIoctls != wantTotalIoctls {
				t.Errorf("Filters(%q) returned %d total ioctl rules, expected %d", caps.String(), gotTotalIoctls, wantTotalIoctls)
			}
		})
	}
}

func BenchmarkFrontendIoctlHandle(b *testing.B) {
	fi := &frontendIoctlState{fd: &frontendFD{dev: &frontendDevice{nvp: &nvproxy{capsEnabled: nvconf.CapCompute}}}}
	h := feHandler(func(*frontendIoctlState) (uintptr, error) { return 0, nil }, nvconf.CapCompute)
	if _, err := h.handle(fi); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			h.handle(fi)
		}
	})
}
