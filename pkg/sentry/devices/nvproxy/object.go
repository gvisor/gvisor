// Copyright 2024 The gVisor Authors.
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
	"slices"

	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/marshal"
	"gvisor.dev/gvisor/pkg/sync"
)

// object tracks a driver object.
//
// +stateify savable
type object struct {
	// These fields are initialized by nvproxy.objAdd() and are immutable thereafter.
	nvp    *nvproxy
	client *rootClient // may be == impl
	class  nvgpu.ClassID
	handle nvgpu.Handle // in client.resources, and also nvp.clients if impl is rootClient
	parent nvgpu.Handle
	impl   objectImpl

	// The driver tracks parent/child relationships and "arbitrary dependency"
	// relationships between objects separately; we treat parent/child
	// relationships as equivalent to other dependencies. These fields are
	// protected by client.objsMu.
	deps  map[*object]struct{} // objects that this object depends on
	rdeps map[*object]struct{} // objects that depend on this object
	objectFreeEntry
}

type objectImpl interface {
	// Object returns the object embedded in this objectImpl.
	Object() *object

	// Release is called when the driver object represented by this objectImpl
	// is freed. It may return a function that should be called after nvproxy
	// locks are released.
	//
	// Precondition: client.objsMu must be locked.
	Release(ctx context.Context) func()
}

// Object implements objectImpl.Object.
func (o *object) Object() *object {
	return o
}

// objAdd records the allocation of a driver object with class c and handle h,
// in the given client, represented by oi. Each non-zero handle in parentH and
// deps is a dependency of the created object, such that the freeing of any of
// those objects also results in the freeing of the recorded object.
//
// Precondition: client.objsMu must be locked.
func (nvp *nvproxy) objAdd(ctx context.Context, client *rootClient, h nvgpu.Handle, c nvgpu.ClassID, oi objectImpl, parentH nvgpu.Handle, deps ...nvgpu.Handle) {
	if h.Val == nvgpu.NV01_NULL_OBJECT {
		log.Traceback("nvproxy: new object (class %v) has invalid handle %v", c, h)
		return
	}

	o := oi.Object()
	o.nvp = nvp
	o.client = client
	o.class = c
	o.handle = h
	o.parent = parentH
	o.impl = oi
	if _, ok := client.resources[h]; ok {
		ctx.Warningf("nvproxy: handle %v:%v already in use", client.handle, h)
	}
	client.resources[h] = o

	if parentH.Val != nvgpu.NV01_NULL_OBJECT {
		parent, ok := client.resources[parentH]
		if !ok {
			log.Traceback("nvproxy: new object %v:%v (class %v) has invalid parent handle %v", client.handle, h, c, parentH)
		} else {
			objDep(o, parent)
		}
	}
	for _, depH := range deps {
		if depH.Val == nvgpu.NV01_NULL_OBJECT {
			continue
		}
		dep, ok := client.resources[depH]
		if !ok {
			log.Traceback("nvproxy: new object %v:%v (class %v) has invalid dependency handle %v", client.handle, h, c, depH)
			continue
		}
		objDep(o, dep)
	}

	if ctx.IsLogging(log.Debug) {
		ctx.Debugf("nvproxy: added object %v:%v (class %v) with parent %v, dependencies %v", client.handle, h, c, parentH, deps)
	}
}

// objAddDep records a dependency between the existing object with handle h1 on
// the existing object with handle h2, such that the freeing of the object with
// handle h2 results in the freeing of object h1. Both h1 and h2 are handles in
// the client c.
//
// Precondition: c.objsMu must be locked.
func (c *rootClient) objAddDep(h1, h2 nvgpu.Handle) {
	if h1.Val == 0 || h2.Val == 0 || h1 == c.handle {
		return
	}
	if c == nil {
		log.Traceback("nvproxy: invalid client")
		return
	}
	o1, ok := c.resources[h1]
	if !ok {
		log.Traceback("nvproxy: invalid handle %v:%v", c.handle, h1)
		return
	}
	o2, ok := c.resources[h2]
	if !ok {
		log.Traceback("nvproxy: invalid handle %v:%v", c.handle, h2)
		return
	}
	objDep(o1, o2)
}

// Precondition: objsMu for clients of both o1 and o2 must be locked.
func objDep(o1, o2 *object) {
	if o1.deps == nil {
		o1.deps = make(map[*object]struct{})
	}
	o1.deps[o2] = struct{}{}
	if o2.rdeps == nil {
		o2.rdeps = make(map[*object]struct{})
	}
	o2.rdeps[o1] = struct{}{}
}

// objDup records the duplication of the driver object with handle srcH in the
// clientSrcH client, to handle dstH in the clientDst client, with
// new parent parentDstH.
//
// Precondition: clientDst.objsMu and clientSrc.objsMu must be locked.
func (nvp *nvproxy) objDup(ctx context.Context, clientDst, clientSrc *rootClient, dstH, parentDstH nvgpu.Handle, srcH nvgpu.Handle) {
	oSrc := clientSrc.getObject(ctx, srcH)
	if oSrc == nil {
		return
	}
	oDst := &miscObject{}
	nvp.objAdd(ctx, clientDst, dstH, oSrc.class, oDst, parentDstH)
}

// hasClient reports whether clientH is currently tracked as a rootClient owned
// by this nvproxy instance. It is suitable only as an early fail-fast check
// before copying in parameters; callers must still hold the client alive across
// the host ioctl via useClients or getClient*.
func (nvp *nvproxy) hasClient(clientH nvgpu.Handle) bool {
	if clientH.Val == nvgpu.NV01_NULL_OBJECT {
		return false
	}
	nvp.clientsMu.RLock()
	_, ok := nvp.clients[clientH]
	nvp.clientsMu.RUnlock()
	return ok
}

// hasOptionalClient reports whether clientH is NV01_NULL_OBJECT or currently
// tracked as owned by this nvproxy instance. See hasClient for lifetime rules.
func (nvp *nvproxy) hasOptionalClient(clientH nvgpu.Handle) bool {
	return clientH.Val == nvgpu.NV01_NULL_OBJECT || nvp.hasClient(clientH)
}

// useClients validates that every handle in handles is a live rootClient owned
// by this nvproxy instance and read-locks each distinct client's useMu (in
// ascending handle order) so none of them can be freed or have its handle
// reused before the returned unlock function is called.
//
// Postconditions:
//   - rootClient.useMu is read-locked for each distinct client if ok is true.
//   - The caller must invoke unlock after the host ioctl completes (and must not
//     re-enter useClients/getClient* or perform usermem copies while held).
func (nvp *nvproxy) useClients(handles ...nvgpu.Handle) (func(), bool) {
	_, unlock, ok := nvp.lockClientsForUse(handles...)
	return unlock, ok
}

// lockClientsForUse implements useClients and also returns the locked
// rootClient corresponding to handles[0] when handles is non-empty.
func (nvp *nvproxy) lockClientsForUse(handles ...nvgpu.Handle) (*rootClient, func(), bool) {
	if len(handles) == 0 {
		return nil, func() {}, true
	}
	if len(handles) == 1 {
		h := handles[0]
		if h.Val == nvgpu.NV01_NULL_OBJECT {
			return nil, nil, false
		}
		nvp.clientsMu.RLock()
		client := nvp.clients[h]
		nvp.clientsMu.RUnlock()
		if client == nil {
			return nil, nil, false
		}
		client.useMu.RLock()
		if client.released {
			client.useMu.RUnlock()
			return nil, nil, false
		}
		return client, client.useMu.RUnlock, true
	}

	// Copy, reject NV01_NULL_OBJECT, sort by ascending handle value, and dedupe.
	primaryH := handles[0]
	var stackBuf [4]nvgpu.Handle
	sorted := stackBuf[:0]
	if len(handles) > len(stackBuf) {
		sorted = make([]nvgpu.Handle, 0, len(handles))
	}
	for _, h := range handles {
		if h.Val == nvgpu.NV01_NULL_OBJECT {
			return nil, nil, false
		}
		sorted = append(sorted, h)
	}
	slices.SortFunc(sorted, func(a, b nvgpu.Handle) int {
		return cmp.Compare(a.Val, b.Val)
	})
	sorted = slices.Compact(sorted)

	var primary *rootClient
	clients := make([]*rootClient, len(sorted))
	nvp.clientsMu.RLock()
	for i, h := range sorted {
		c := nvp.clients[h]
		if c == nil {
			nvp.clientsMu.RUnlock()
			return nil, nil, false
		}
		clients[i] = c
		if h == primaryH {
			primary = c
		}
	}
	nvp.clientsMu.RUnlock()

	for i, c := range clients {
		c.useMu.RLock()
		if c.released {
			for j := i; j >= 0; j-- {
				clients[j].useMu.RUnlock()
			}
			return nil, nil, false
		}
	}
	return primary, func() {
		for i := len(clients) - 1; i >= 0; i-- {
			clients[i].useMu.RUnlock()
		}
	}, true
}

// sharePolicyExtraClients returns the secondary client handle referenced by
// policy when policy targets an RM client (RS_SHARE_TYPE_CLIENT), or nil for
// policy types where Target is not an RM client handle.
func sharePolicyExtraClients(policy nvgpu.RS_SHARE_POLICY) []nvgpu.Handle {
	if policy.Type == nvgpu.RS_SHARE_TYPE_CLIENT {
		return []nvgpu.Handle{{Val: policy.Target}}
	}
	return nil
}

// getClientWithLock returns the rootClient with the given handle, keeping it
// alive with useMu read-locked and objsMu write-locked.
//
// Postconditions:
//   - rootClient.useMu is read-locked and rootClient.objsMu is locked, if client
//     is non-nil.
//   - The caller must call the returned unlock function when done using client.
func (nvp *nvproxy) getClientWithLock(ctx context.Context, clientH nvgpu.Handle) (*rootClient, func()) {
	return nvp.getClientWithExtraUsed(ctx, clientH)
}

// getClientWithExtraUsed is like getClientWithLock, and additionally keeps
// every non-null handle in extraOptional alive (with useMu read-locked, in
// ascending handle order) until the returned unlock function is called.
func (nvp *nvproxy) getClientWithExtraUsed(ctx context.Context, clientH nvgpu.Handle, extraOptional ...nvgpu.Handle) (*rootClient, func()) {
	if clientH.Val == nvgpu.NV01_NULL_OBJECT {
		ctx.Warningf("nvproxy: failed to get client with null handle")
		return nil, nil
	}
	var stackBuf [4]nvgpu.Handle
	handles := append(stackBuf[:0], clientH)
	for _, h := range extraOptional {
		if h.Val != nvgpu.NV01_NULL_OBJECT && h != clientH {
			handles = append(handles, h)
		}
	}
	client, unlockUse, ok := nvp.lockClientsForUse(handles...)
	if !ok {
		ctx.Warningf("nvproxy: failed to get client %v (extras %v)", clientH, extraOptional)
		return nil, nil
	}
	client.objsMu.Lock()
	if client.released {
		client.objsMu.Unlock()
		unlockUse()
		ctx.Warningf("nvproxy: client %v is already released", client.handle)
		return nil, nil
	}
	return client, func() {
		client.objsMu.Unlock()
		unlockUse()
	}
}

// getClientForTeardown returns the rootClient with the given handle with both
// useMu and objsMu exclusively locked, waiting for all in-flight uses of the
// client to finish before the client is freed.
func (nvp *nvproxy) getClientForTeardown(ctx context.Context, clientH nvgpu.Handle) (*rootClient, func()) {
	if clientH.Val == nvgpu.NV01_NULL_OBJECT {
		ctx.Warningf("nvproxy: failed to get client with null handle")
		return nil, nil
	}
	nvp.clientsMu.RLock()
	client := nvp.clients[clientH]
	nvp.clientsMu.RUnlock()
	if client == nil {
		ctx.Warningf("nvproxy: failed to get client with unknown handle %v", clientH)
		return nil, nil
	}
	client.useMu.Lock()
	client.objsMu.Lock()
	if client.released {
		ctx.Warningf("nvproxy: client %v is already released", client.handle)
		client.objsMu.Unlock()
		client.useMu.Unlock()
		return nil, nil
	}
	return client, func() {
		client.objsMu.Unlock()
		client.useMu.Unlock()
	}
}

// getClientsWithLock returns the rootClients with the given handles.
//
// Postconditions:
//   - rootClient.useMu is read-locked and rootClient.objsMu is locked for both
//     clients, if clients are non-nil.
//   - The caller must call the returned unlock function when done using clients.
func (nvp *nvproxy) getClientsWithLock(ctx context.Context, clientH1, clientH2 nvgpu.Handle) (*rootClient, *rootClient, func()) {
	if clientH1.Val == nvgpu.NV01_NULL_OBJECT || clientH2.Val == nvgpu.NV01_NULL_OBJECT {
		ctx.Warningf("nvproxy: failed to get clients with null handle (%v, %v)", clientH1, clientH2)
		return nil, nil, nil
	}
	nvp.clientsMu.RLock()
	client1 := nvp.clients[clientH1]
	client2 := nvp.clients[clientH2]
	nvp.clientsMu.RUnlock()
	if client1 == nil || client2 == nil {
		ctx.Warningf("nvproxy: failed to get clients with unknown handles %v (%p) and %v (%p)", clientH1, client1, clientH2, client2)
		return nil, nil, nil
	}
	// To avoid deadlock, choose locking order based on the numerical values of
	// client handles. This is similar to what the driver does in
	// src/nvidia/src/libraries/resserv/src/rs_server.c:_serverLockDualClientWithLockInfo().
	var unlock func()
	if client1 == client2 {
		client1.useMu.RLock()
		client1.objsMu.Lock()
		unlock = func() {
			client1.objsMu.Unlock()
			client1.useMu.RUnlock()
		}
	} else if client1.handle.Val < client2.handle.Val {
		client1.useMu.RLock()
		client2.useMu.RLock()
		client1.objsMu.Lock()
		client2.objsMu.Lock()
		unlock = func() {
			client2.objsMu.Unlock()
			client1.objsMu.Unlock()
			client2.useMu.RUnlock()
			client1.useMu.RUnlock()
		}
	} else {
		client2.useMu.RLock()
		client1.useMu.RLock()
		client2.objsMu.Lock()
		client1.objsMu.Lock()
		unlock = func() {
			client1.objsMu.Unlock()
			client2.objsMu.Unlock()
			client1.useMu.RUnlock()
			client2.useMu.RUnlock()
		}
	}
	if client1.released || client2.released {
		ctx.Warningf("nvproxy: client %v or %v is already released", client1.handle, client2.handle)
		unlock()
		return nil, nil, nil
	}
	return client1, client2, unlock
}

// closeFrontendClients runs closeHostFD while exclusively holding useMu on all
// clients (in ascending handle order), then frees any remaining client state
// and runs deferred object releases after dropping nvproxy locks.
func closeFrontendClients(nvp *nvproxy, clientSet map[*rootClient]struct{}, closeHostFD func()) {
	if len(clientSet) == 0 {
		closeHostFD()
		return
	}
	clients := make([]*rootClient, 0, len(clientSet))
	for client := range clientSet {
		clients = append(clients, client)
	}
	slices.SortFunc(clients, func(a, b *rootClient) int {
		return cmp.Compare(a.handle.Val, b.handle.Val)
	})
	for _, client := range clients {
		client.useMu.Lock()
	}
	closeHostFD()
	// src/nvidia/arch/nvalloc/unix/src/osapi.c:rm_cleanup_file_private() =>
	// RmFreeUnusedClients()
	ctx := context.Background()
	var deferReleases []func()
	for _, client := range clients {
		client.objsMu.Lock()
		if !client.released {
			deferReleases = append(deferReleases, nvp.objFree(ctx, client, client.handle)...)
		}
		client.objsMu.Unlock()
	}
	for i := len(clients) - 1; i >= 0; i-- {
		clients[i].useMu.Unlock()
	}
	for _, release := range deferReleases {
		release()
	}
}

// objFree marks an object and its transitive dependents as freed. It returns
// a list of functions that must be called after nvproxy locks are released.
//
// Compare
// src/nvidia/src/libraries/resserv/src/rs_server.c:serverFreeResourceTree().
//
// Precondition: client.objsMu must be locked.
func (nvp *nvproxy) objFree(ctx context.Context, client *rootClient, h nvgpu.Handle) []func() {
	// Check for recursive calls to objFree() (via objectImpl.Release()).
	// serverFreeResourceTree() permits this; we currently don't for
	// simplicity.
	if !client.objsFreeList.Empty() {
		panic("nvproxy.objFree called with non-empty free list (possible recursion?)")
	}

	o, ok := client.resources[h]
	if !ok {
		// When RS_COMPATABILITY_MODE is defined as true in the driver (as it
		// is in Linux), the driver permits NV_ESC_RM_FREE on nonexistent
		// handles as a no-op, and applications do this, so log at level INFO
		// rather than WARNING.
		ctx.Infof("nvproxy: freeing object with unknown handle %v:%v", client.handle, h)
		return nil
	}
	if client.objsFreeSet == nil {
		client.objsFreeSet = make(map[*object]struct{})
	}
	client.prependFreedLockedRecursive(o)
	var deferReleases []func()
	for !client.objsFreeList.Empty() {
		o2 := client.objsFreeList.Front()
		deferRelease := o2.impl.Release(ctx)
		if deferRelease != nil {
			deferReleases = append(deferReleases, deferRelease)
		}
		for o3 := range o2.deps {
			delete(o3.rdeps, o2)
		}
		delete(o2.client.resources, o2.handle)
		client.objsFreeList.Remove(o2)
		delete(client.objsFreeSet, o2)
		if ctx.IsLogging(log.Debug) {
			ctx.Debugf("nvproxy: freed object %v:%v (class %v)", o2.client.handle, o2.handle, o2.class)
		}
	}
	return deferReleases
}

// Precondition: c.objsMu must be locked.
func (c *rootClient) prependFreedLockedRecursive(o *object) {
	if _, ok := c.objsFreeSet[o]; ok {
		// o is already on the free list; move it to the front so that it
		// remains freed before our caller's o.
		c.objsFreeList.Remove(o)
	} else {
		c.objsFreeSet[o] = struct{}{}
	}
	c.objsFreeList.PushFront(o)

	// In the driver, freeing an object causes its children and dependents to
	// be freed first; see
	// src/nvidia/src/libraries/resserv/src/rs_server.c:serverFreeResourceTree()
	// => clientUpdatePendingFreeList_IMPL(). Replicate this freeing order.
	for o2 := range o.rdeps {
		c.prependFreedLockedRecursive(o2)
	}
}

// +stateify savable
type capturedRmAllocParams struct {
	fd              *frontendFD
	ioctlParams     nvgpu.NVOS64_PARAMETERS
	rightsRequested nvgpu.RS_ACCESS_MASK
	allocParams     []byte
}

func captureRmAllocParams[Params any](fd *frontendFD, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *Params) capturedRmAllocParams {
	var allocParamsBuf []byte
	if allocParams != nil {
		if allocParamsMarshal, ok := any(allocParams).(marshal.Marshallable); ok {
			allocParamsBuf = make([]byte, allocParamsMarshal.SizeBytes())
			allocParamsMarshal.MarshalBytes(allocParamsBuf)
		} else {
			log.Traceback("nvproxy: allocParams %T is not marshalable")
		}
	}
	return capturedRmAllocParams{
		fd:              fd,
		ioctlParams:     *ioctlParams,
		rightsRequested: rightsRequested,
		allocParams:     allocParamsBuf,
	}
}

// rmAllocObject is an objectImpl tracking a driver object allocated by an
// invocation of NV_ESC_RM_ALLOC whose class is not represented by a more
// specific type.
//
// +stateify savable
type rmAllocObject struct {
	object

	params capturedRmAllocParams
}

func newRmAllocObject[Params any](fd *frontendFD, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *Params) *rmAllocObject {
	return &rmAllocObject{
		params: captureRmAllocParams(fd, ioctlParams, rightsRequested, allocParams),
	}
}

// Release implements objectImpl.Release.
func (o *rmAllocObject) Release(ctx context.Context) func() {
	// no-op
	return nil
}

// miscObject is an objectImpl tracking a driver object allocated by something
// other than an invocation of NV_ESC_RM_ALLOC, whose class is not represented
// by a more specific type.
type miscObject struct {
	object
}

// Release implements objectImpl.Release.
func (o *miscObject) Release(ctx context.Context) func() {
	// no-op
	return nil
}

// rootClient is an objectImpl tracking a NV01_ROOT_CLIENT.
//
// +stateify savable
type rootClient struct {
	object

	// useMu keeps the underlying host RM client alive while in-flight ioctls
	// hold useMu.RLock(); teardown paths (explicit NV_ESC_RM_FREE of the client
	// and final close of the allocating frontendFD) hold useMu.Lock() across the
	// host operation and removal from nvproxy.clients.
	useMu sync.RWMutex `state:"nosave"`

	objsMu objsMutex `state:"nosave"`
	// These fields are protected by objsMu.
	objsFreeList objectFreeList       `state:"nosave"`
	objsFreeSet  map[*object]struct{} `state:"nosave"`
	resources    map[nvgpu.Handle]*object
	released     bool

	params capturedRmAllocParams
}

func newRootClient[Params any](fd *frontendFD, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *Params) *rootClient {
	return &rootClient{
		resources: make(map[nvgpu.Handle]*object),
		params:    captureRmAllocParams(fd, ioctlParams, rightsRequested, allocParams),
	}
}

// Release implements objectImpl.Release.
func (c *rootClient) Release(ctx context.Context) func() {
	c.released = true
	c.nvp.clientsMu.Lock()
	defer c.nvp.clientsMu.Unlock()
	delete(c.params.fd.clients, c)
	if c.nvp.clients[c.handle] == c {
		delete(c.nvp.clients, c.handle)
	}
	return nil
}

// Precondition: c.objsMu must be locked.
func (c *rootClient) getObject(ctx context.Context, h nvgpu.Handle) *object {
	o := c.resources[h]
	if o == nil {
		ctx.Warningf("nvproxy: failed to get object with unknown handle %v:%v", c.handle, h)
	}
	return o
}

// osDescMem is an objectImpl tracking a NV01_MEMORY_SYSTEM_OS_DESCRIPTOR.
type osDescMem struct {
	object
	appMirror

	// pinnedWritable records whether the backing pages were pinned for writing.
	pinnedWritable bool
}

// Release implements objectImpl.Release.
func (o *osDescMem) Release(ctx context.Context) func() {
	// Unpin pages (which takes MM locks) without holding nvproxy locks.
	return func() {
		o.appMirror.release(ctx)
		if ctx.IsLogging(log.Debug) {
			total := uint64(0)
			for _, pr := range o.pinnedRanges {
				total += uint64(pr.Source.Length())
			}
			ctx.Debugf("nvproxy: unpinned %d bytes for released OS descriptor", total)
		}
	}
}
