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
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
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

func TestClientOfContainer(t *testing.T) {
	clientOfA := nvgpu.Handle{Val: 0xc1d00001}
	clientOfNone := nvgpu.Handle{Val: 0xc1d00002}
	unknown := nvgpu.Handle{Val: 0xc1d00003}
	nvp := &nvproxy{
		clients: map[nvgpu.Handle]*rootClient{
			clientOfA:    {containerID: "a"},
			clientOfNone: {},
		},
	}
	for _, tc := range []struct {
		name        string
		containerID string
		clientH     nvgpu.Handle
		want        bool
	}{
		{name: "own client", containerID: "a", clientH: clientOfA, want: true},
		{name: "client of another container", containerID: "b", clientH: clientOfA},
		{name: "client of no container", containerID: "a", clientH: clientOfNone},
		{name: "no container", clientH: clientOfNone},
		// An unknown client can be a client outside the sandbox.
		{name: "unknown client", containerID: "a", clientH: unknown},
		{name: "null handle", containerID: "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := nvp.clientOfContainer(tc.containerID, tc.clientH) != nil; got != tc.want {
				t.Errorf("clientOfContainer(%q, %v) found a client: %t, want %t", tc.containerID, tc.clientH, got, tc.want)
			}
		})
	}
}

func TestDisownContainerClients(t *testing.T) {
	h1 := nvgpu.Handle{Val: 0xc1d00001}
	h2 := nvgpu.Handle{Val: 0xc1d00002}
	nvp := &nvproxy{
		clients: map[nvgpu.Handle]*rootClient{
			h1: {containerID: "a"},
			h2: {containerID: "b"},
		},
	}
	nvp.disownContainer("a")
	if nvp.clientOfContainer("a", h1) != nil {
		t.Errorf("a container with the ID of a destroyed container can use its client %v", h1)
	}
	if nvp.clientOfContainer("b", h2) == nil {
		t.Errorf("container %q cannot use its client %v", "b", h2)
	}
}

func TestRestoreContainerIDsClients(t *testing.T) {
	h1 := nvgpu.Handle{Val: 0xc1d00001}
	h2 := nvgpu.Handle{Val: 0xc1d00002}
	h3 := nvgpu.Handle{Val: 0xc1d00003}
	nvp := &nvproxy{
		clients: map[nvgpu.Handle]*rootClient{
			h1: {containerID: "old-a"},
			h2: {containerID: "old-gone"},
			h3: {},
		},
	}
	// No task of the checkpoint had the ID "old-gone". An empty ID in the
	// map must not give a client with no container to a container.
	nvp.restoreContainerIDs(map[string]string{"old-a": "new-a", "": "new-b"})
	for clientH, want := range map[nvgpu.Handle]string{h1: "new-a", h2: "", h3: ""} {
		if got := nvp.clients[clientH].containerID; got != want {
			t.Errorf("client %v has the container ID %q after restore, want %q", clientH, got, want)
		}
	}
	if nvp.clientOfContainer("old-a", h1) != nil {
		t.Errorf("the container ID of the checkpoint can use the client %v", h1)
	}
}

func TestRestoreContainerIDsSameNewID(t *testing.T) {
	h1 := nvgpu.Handle{Val: 0xc1d00001}
	h2 := nvgpu.Handle{Val: 0xc1d00002}
	h3 := nvgpu.Handle{Val: 0xc1d00003}
	nvp := &nvproxy{
		clients: map[nvgpu.Handle]*rootClient{
			h1: {containerID: "old-a"},
			h2: {containerID: "old-b"},
			h3: {containerID: "old-c"},
		},
	}
	// Two containers of the checkpoint must not become one container that
	// can use the clients of both.
	nvp.restoreContainerIDs(map[string]string{"old-a": "new-a", "old-b": "new-a", "old-c": "new-c"})
	for clientH, want := range map[nvgpu.Handle]string{h1: "", h2: "", h3: "new-c"} {
		if got := nvp.clients[clientH].containerID; got != want {
			t.Errorf("client %v has the container ID %q after restore, want %q", clientH, got, want)
		}
	}
	if nvp.clientOfContainer("new-a", h1) != nil || nvp.clientOfContainer("new-a", h2) != nil {
		t.Errorf("the container %q can use the clients of two containers of the checkpoint", "new-a")
	}
}

func TestFileOfContainer(t *testing.T) {
	ctx := context.Background()
	nvp := &nvproxy{fileOwners: make(map[*fileOwner]struct{})}
	fileOfA := &fileOwner{containerID: "a"}
	fileOfNone := &fileOwner{}
	for _, tc := range []struct {
		name        string
		containerID string
		owner       *fileOwner
		want        bool
	}{
		{name: "own file", containerID: "a", owner: fileOfA, want: true},
		{name: "file of another container", containerID: "b", owner: fileOfA},
		{name: "file of no container", containerID: "a", owner: fileOfNone},
		{name: "no container", owner: fileOfNone},
		{name: "file with no owner", containerID: "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := nvp.isFileOfContainer(tc.containerID, tc.owner); got != tc.want {
				t.Errorf("isFileOfContainer(%q, %+v) = %t, want %t", tc.containerID, tc.owner, got, tc.want)
			}
		})
	}
	// A context without a task has no container, so it can use no file,
	// and the file that it opens belongs to no container.
	if nvp.canUseFile(ctx, fileOfA) {
		t.Errorf("canUseFile succeeded for a context with no container")
	}
	owner := nvp.newFileOwner(ctx)
	nvp.clientsMu.RLock()
	_, ok := nvp.fileOwners[owner]
	nvp.clientsMu.RUnlock()
	if !ok || owner.containerID != "" {
		t.Errorf("newFileOwner for a context with no container returned %+v, in nvproxy: %t", owner, ok)
	}
	if nvp.isFileOfContainer("a", owner) || nvp.canUseFile(ctx, owner) {
		t.Errorf("a file that a context with no container opened can be used")
	}
	nvp.dropFileOwner(owner)
	nvp.clientsMu.RLock()
	numOwners := len(nvp.fileOwners)
	nvp.clientsMu.RUnlock()
	if numOwners != 0 {
		t.Errorf("nvproxy has %d files after dropFileOwner, want 0", numOwners)
	}
}

func TestDisownContainerFiles(t *testing.T) {
	fileOfA := &fileOwner{containerID: "a"}
	fileOfB := &fileOwner{containerID: "b"}
	nvp := &nvproxy{fileOwners: map[*fileOwner]struct{}{fileOfA: {}, fileOfB: {}}}
	nvp.disownContainer("a")
	if nvp.isFileOfContainer("a", fileOfA) {
		t.Errorf("a container with the ID of a destroyed container can use its file")
	}
	if !nvp.isFileOfContainer("b", fileOfB) {
		t.Errorf("container %q cannot use its file", "b")
	}
}

func TestRestoreContainerIDsFiles(t *testing.T) {
	files := map[string]*fileOwner{
		"old-a":    {containerID: "old-a"},
		"old-b":    {containerID: "old-b"},
		"old-c":    {containerID: "old-c"},
		"old-gone": {containerID: "old-gone"},
		"":         {},
	}
	nvp := &nvproxy{fileOwners: make(map[*fileOwner]struct{})}
	for _, owner := range files {
		nvp.fileOwners[owner] = struct{}{}
	}
	// "old-a" and "old-b" have the same new ID, and no task of the
	// checkpoint had the ID "old-gone". An empty ID in the map must not
	// give a file with no container to a container.
	nvp.restoreContainerIDs(map[string]string{"old-a": "new-a", "old-b": "new-a", "old-c": "new-c", "": "new-d"})
	for oldID, want := range map[string]string{"old-a": "", "old-b": "", "old-c": "new-c", "old-gone": "", "": ""} {
		if got := files[oldID].containerID; got != want {
			t.Errorf("the file of %q has the container ID %q after restore, want %q", oldID, got, want)
		}
	}
	if !nvp.isFileOfContainer("new-c", files["old-c"]) {
		t.Errorf("container %q cannot use its file after restore", "new-c")
	}
	if nvp.isFileOfContainer("old-c", files["old-c"]) {
		t.Errorf("the container ID of the checkpoint can use a file")
	}
	if nvp.isFileOfContainer("new-a", files["old-a"]) || nvp.isFileOfContainer("new-a", files["old-b"]) {
		t.Errorf("the container %q can use the files of two containers of the checkpoint", "new-a")
	}
}

// TestParamsClients checks that each parameter type gives the fields that
// name a client, and no other field.
func TestParamsClients(t *testing.T) {
	c1 := nvgpu.Handle{Val: 0xc1d00001}
	c2 := nvgpu.Handle{Val: 0xc1d00002}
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
			name: "NV0080_ALLOC_PARAMETERS.StoredClients",
			got:  (&nvgpu.NV0080_ALLOC_PARAMETERS{HClientShare: c1, HTargetClient: c2, HTargetDevice: notClient}).StoredClients(),
			want: []nvgpu.Handle{c1, c2},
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
}

// TestDropObjectsNamingLostClients checks which objects a restore does not
// allocate again because they name a client other than their own.
func TestDropObjectsNamingLostClients(t *testing.T) {
	hA := nvgpu.Handle{Val: 0xc1d00001}
	hA2 := nvgpu.Handle{Val: 0xc1d00002}
	hB := nvgpu.Handle{Val: 0xc1d00003}
	hGone := nvgpu.Handle{Val: 0xc1d00004}
	hNone := nvgpu.Handle{Val: 0xc1d00005}
	hNone2 := nvgpu.Handle{Val: 0xc1d00006}
	nvp := &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}
	ctx := context.Background()
	addClient := func(h nvgpu.Handle, containerID string) *rootClient {
		client := &rootClient{
			resources:   make(map[nvgpu.Handle]*object),
			containerID: containerID,
		}
		nvp.clientsMu.Lock()
		nvp.lastClientID++
		client.id = nvp.lastClientID
		nvp.clients[h] = client
		nvp.clientsMu.Unlock()
		nvp.objAdd(ctx, client, h, nvgpu.NV01_ROOT_CLIENT, client, nvgpu.Handle{})
		return client
	}
	a := addClient(hA, "a")
	a2 := addClient(hA2, "a")
	addClient(hB, "b")
	none := addClient(hNone, "")
	addClient(hNone2, "")
	// The client with the handle hGone was freed. Another client has the
	// handle now, also of the container "a".
	addClient(hGone, "a")
	gone := nvp.clientRefs([]nvgpu.Handle{hGone})
	addClient(hGone, "a")

	next := uint32(0x5c000001)
	add := func(client *rootClient, parent nvgpu.Handle, others ...nvgpu.Handle) nvgpu.Handle {
		h := nvgpu.Handle{Val: next}
		next++
		nvp.objAdd(ctx, client, h, nvgpu.GT200_DEBUGGER, &rmAllocObject{otherClients: nvp.clientRefs(others)}, parent)
		return h
	}
	plain := add(a, hA)
	sameContainer := add(a, hA, hA2)
	otherContainer := add(a, hA, hB)
	child := add(a, otherContainer)
	unknown := add(a, hA, nvgpu.Handle{Val: 0xc1d000ff})
	replaced := add(a, hA)
	a.resources[replaced].impl.(*rmAllocObject).otherClients = gone
	inOther := add(a2, hA2, hA)
	noContainer := add(none, hNone, hA)
	bothNoContainer := add(none, hNone, hNone2)
	namesNoContainer := add(a, hA, hNone)
	twoClients := add(a, hA, hA2, hB)

	nvp.dropObjectsNamingLostClients(ctx)

	for _, test := range []struct {
		name   string
		client *rootClient
		handle nvgpu.Handle
		want   bool
	}{
		{"an object that names no other client", a, plain, true},
		{"an object that names a client of its container", a, sameContainer, true},
		{"an object of the named client's container", a2, inOther, true},
		{"an object that names a client of another container", a, otherContainer, false},
		{"an object that depends on a dropped object", a, child, false},
		{"an object that names a client that nvproxy does not know", a, unknown, false},
		{"an object that names a client that was freed and replaced", a, replaced, false},
		{"an object of a client of no container", none, noContainer, false},
		{"an object of a client of no container that names another one", none, bothNoContainer, false},
		{"an object that names a client of no container", a, namesNoContainer, false},
		{"an object that names a client of each container", a, twoClients, false},
	} {
		if _, got := test.client.resources[test.handle]; got != test.want {
			t.Errorf("%s is kept: %t, want %t", test.name, got, test.want)
		}
	}
	for h, client := range nvp.clients {
		if _, ok := client.resources[h]; !ok {
			t.Errorf("the client %v was dropped", h)
		}
	}
}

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

func TestIdleChannelsReadsLists(t *testing.T) {
	const shift = nvgpu.NVOS30_FLAGS_CHANNEL_SHIFT
	list := uint32(nvgpu.NVOS30_FLAGS_CHANNEL_LIST) << shift
	// notList is a value of the channel field that does not select the
	// lists.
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
			// The host driver locks the target client for NV_ESC_RM_SHARE
			// if the policy revokes, but does not look it up for the
			// control.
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

func TestRegisterFDOrder(t *testing.T) {
	// r is registered to c, c is registered to d, and r2 is registered to
	// d. The host driver refuses the registration of r if c is registered
	// first.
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

func TestClientLockOrder(t *testing.T) {
	h1 := nvgpu.Handle{Val: 0xc1d00001}
	h2 := nvgpu.Handle{Val: 0xc1d00002}
	h3 := nvgpu.Handle{Val: 0xc1d00003}
	in := []nvgpu.Handle{h3, h1, h3, h2, h1}
	want := []nvgpu.Handle{h1, h2, h3}
	if got := clientLockOrder(in); !slices.Equal(got, want) {
		t.Errorf("clientLockOrder(%v) = %v, want %v", in, got, want)
	}
	if in[0] != h3 {
		t.Errorf("clientLockOrder changed its argument")
	}
}

func TestLockClients(t *testing.T) {
	ctx := context.Background()
	h1 := nvgpu.Handle{Val: 0xc1d00001}
	h2 := nvgpu.Handle{Val: 0xc1d00002}
	h3 := nvgpu.Handle{Val: 0xc1d00003}
	nvp := &nvproxy{
		clients: map[nvgpu.Handle]*rootClient{
			h1: {containerID: "a"},
			h2: {containerID: "a", freed: true},
			h3: {containerID: "a"},
		},
	}
	// Two clients of the container are both locked, and both unlocked.
	unlockBoth, ok := nvp.lockClientsOfContainer(ctx, "a", h3, h1)
	if !ok {
		t.Fatalf("lockClientsOfContainer(%v, %v) failed for two clients of the container", h3, h1)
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
	for _, locked := range []bool{true, false} {
		if !locked {
			unlockBoth()
		}
		for _, clientH := range []nvgpu.Handle{h1, h3} {
			if free := canFree(clientH); free == locked {
				t.Errorf("the client %v can be freed: %t, want %t", clientH, free, !locked)
			}
		}
	}
	// A handle that is given twice is locked once; TestClientLockOrder
	// checks that. Here, only a build with the checklocks tag fails if it
	// is locked twice.
	unlock, ok := nvp.lockClientsOfContainer(ctx, "a", h1, h1)
	if !ok {
		t.Fatalf("lockClientsOfContainer(%v, %v) failed for a client of the container", h1, h1)
	}
	// The host driver cannot free the client now, and another request that
	// names the client does not wait for this one. A second goroutine
	// checks this, because the first one holds the lock.
	writeLocked, readLocked := make(chan bool, 1), make(chan bool, 1)
	go func() {
		wl := nvp.clients[h1].freeMu.TryLock()
		if wl {
			nvp.clients[h1].freeMu.Unlock()
		}
		writeLocked <- wl
		unlockOther, ok := nvp.lockClientsOfContainer(ctx, "a", h1)
		if ok {
			unlockOther()
		}
		readLocked <- ok
	}()
	if <-writeLocked {
		t.Errorf("the client %v is not locked", h1)
	}
	// A lock that excludes other requests would make the second goroutine
	// wait forever.
	select {
	case ok := <-readLocked:
		if !ok {
			t.Errorf("lockClientsOfContainer(%v) failed while the client was locked", h1)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("lockClientsOfContainer(%v) waits while another request has the client locked", h1)
	}
	unlock()
	if !nvp.clients[h1].freeMu.TryLock() {
		t.Fatalf("the client %v is locked after unlock", h1)
	}
	nvp.clients[h1].freeMu.Unlock()
	// h2 is the client that the host driver freed.
	if _, ok := nvp.lockClientsOfContainer(ctx, "a", h2); ok {
		t.Errorf("lockClientsOfContainer(%q, %v) succeeded for a client that is freed", "a", h2)
	}
	for _, containerID := range []string{"a", "b"} {
		if _, ok := nvp.lockClientsOfContainer(ctx, containerID, h1, h2); ok {
			t.Errorf("lockClientsOfContainer(%q, %v, %v) succeeded, want a refusal", containerID, h1, h2)
		}
		for _, clientH := range []nvgpu.Handle{h1, h2} {
			if !nvp.clients[clientH].freeMu.TryLock() {
				t.Fatalf("the client %v is locked after a refusal", clientH)
			}
			nvp.clients[clientH].freeMu.Unlock()
		}
	}
	// A context without a task has no container. This only checks that
	// lockClients refuses such a context. A unit test cannot make a task,
	// so no unit test calls lockClients for a task that has a container.
	if _, ok := nvp.lockClients(ctx, h1); ok {
		t.Errorf("lockClients(%v) succeeded for a context with no container", h1)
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
