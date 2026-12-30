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
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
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
	// share is the share policy list of the object, as shareList
	// specifies. It is protected by client.objsMu.
	share shareList
	// vidmem is the video memory of the object, or nil. It is protected
	// by client.objsMu.
	vidmem *videoMemory
	// use is what the object added to client.use. It is protected
	// by client.objsMu.
	use objectUse `state:"nosave"`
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
	if o != &client.object {
		o.nvp = nvp
		o.client = client
		o.class = c
		o.handle = h
		o.parent = parentH
		o.impl = oi
	}
	if old, ok := client.resources[h]; ok {
		noticeLog.Warningf("nvproxy: handle %v:%v already in use", client.handle, h)
		if old != &client.object {
			// The host driver freed the old object, and the objects that
			// depend on it, without a request that nvproxy saw.
			client.orphanReleases = append(client.orphanReleases, nvp.objFreeTree(ctx, client, h)...)
		}
	}
	client.resources[h] = o
	delete(client.unknownShares, h)
	client.use.add(o)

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
	if h1.Val == 0 || h2.Val == 0 {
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
		// nvproxy does not know the object or its class. A restore cannot
		// make the duplicate again.
		nvp.objAdd(ctx, clientDst, dstH, 0 /* c */, &importedObject{}, parentDstH)
		return
	}
	if _, ok := oSrc.impl.(*importedObject); ok {
		nvp.objAdd(ctx, clientDst, dstH, oSrc.class, &importedObject{}, parentDstH)
		return
	}
	oDst := &miscObject{}
	nvp.objAdd(ctx, clientDst, dstH, oSrc.class, oDst, parentDstH)
	oDst.dupVideoMemory(oSrc)
}

// getClientWithLock returns the rootClient with the given handle. The host
// driver does not free the client while objsMu is locked, so it cannot use
// the handle again for another client.
//
// Postconditions:
// - rootClient.objsMu is locked, if client is non-nil
// - the caller must call the returned unlock function when done using client
func (nvp *nvproxy) getClientWithLock(ctx context.Context, clientH nvgpu.Handle) (*rootClient, func()) {
	client := nvp.knownClient(clientH)
	if client == nil {
		refusalLog.Warningf("nvproxy: failed to get client with unknown handle %v", clientH)
		return nil, nil
	}
	client.objsMu.Lock()
	if client.released {
		refusalLog.Warningf("nvproxy: client %v is already released", client.handle)
		client.objsMu.Unlock()
		return nil, nil
	}
	return client, client.unlockObjs
}

// unlockObjs unlocks c.objsMu and then calls c.orphanReleases.
//
// Precondition: c.objsMu must be locked.
func (c *rootClient) unlockObjs() {
	releases := c.orphanReleases
	c.orphanReleases = nil
	c.objsMu.Unlock()
	for _, release := range releases {
		release()
	}
}

// getClientsWithLock returns the rootClients with the given handles.
//
// Postconditions:
// - rootClient.objsMu is locked for both clients, if clients are non-nil
// - the caller must call the returned unlock function when done using clients
func (nvp *nvproxy) getClientsWithLock(ctx context.Context, clientH1, clientH2 nvgpu.Handle) (*rootClient, *rootClient, func()) {
	client1 := nvp.knownClient(clientH1)
	client2 := nvp.knownClient(clientH2)
	if client1 == nil || client2 == nil {
		refusalLog.Warningf("nvproxy: failed to get clients with unknown handles %v (%p) and %v (%p)", clientH1, client1, clientH2, client2)
		return nil, nil, nil
	}
	// To avoid deadlock, choose locking order based on the numerical values of
	// client handles. This is similar to what the driver does in
	// src/nvidia/src/libraries/resserv/src/rs_server.c:_serverLockDualClientWithLockInfo().
	var unlock func()
	if client1 == client2 {
		client1.objsMu.Lock()
		unlock = client1.unlockObjs
	} else {
		first, second := client1, client2
		if first.handle.Val > second.handle.Val {
			first, second = second, first
		}
		first.objsMu.Lock()
		second.objsMu.Lock()
		unlock = func() {
			// Call the releases with neither client locked.
			releases := append(first.orphanReleases, second.orphanReleases...)
			first.orphanReleases, second.orphanReleases = nil, nil
			second.objsMu.Unlock()
			first.objsMu.Unlock()
			for _, release := range releases {
				release()
			}
		}
	}
	if client1.released || client2.released {
		refusalLog.Warningf("nvproxy: client %v or %v is already released", client1.handle, client2.handle)
		unlock()
		return nil, nil, nil
	}
	return client1, client2, unlock
}

// objFree marks an object and its transitive dependents as freed. It returns
// a list of functions that must be called after nvproxy locks are released.
//
// Compare
// src/nvidia/src/libraries/resserv/src/rs_server.c:serverFreeResourceTree().
//
// Precondition: client.objsMu must be locked.
func (nvp *nvproxy) objFree(ctx context.Context, client *rootClient, h nvgpu.Handle) []func() {
	releases := append(client.orphanReleases, nvp.objFreeTree(ctx, client, h)...)
	client.orphanReleases = nil
	return releases
}

// objFreeTree is objFree without rootClient.orphanReleases.
//
// Precondition: client.objsMu must be locked.
func (nvp *nvproxy) objFreeTree(ctx context.Context, client *rootClient, h nvgpu.Handle) []func() {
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
		delete(client.unknownShares, h)
		// The host driver frees the objects below this one too.
		client.forgetUnknownShares()
		return nil
	}
	// The host driver can free objects that nvproxy does not know together
	// with o. A later object can then have one of their handles.
	client.forgetUnknownShares()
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
		client.use.remove(o2)
		if o2.share.modified && o2 != &o2.client.object {
			o2.client.subtreeShareLists--
		}
		// Another object can have the handle now.
		if o2.client.resources[o2.handle] == o2 {
			delete(o2.client.resources, o2.handle)
		}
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

	// otherClients are the clients other than object.client that the
	// allocation parameters name. For an object of the class
	// NV01_DEVICE_0 it has only the share client. otherClients is
	// immutable.
	otherClients []clientRef
	// reservesClients is true if the object holds a count in
	// nvproxy.reservedClients for each of otherClients. It is immutable.
	reservesClients bool
}

// clientRef identifies a client that the allocation parameters of an object
// name. The handle alone does not, because the host driver can use the
// handle of a freed client again.
//
// +stateify savable
type clientRef struct {
	handle nvgpu.Handle
	id     uint64
}

// clientRefs returns a clientRef for the client of each of checks. The
// clientRef of a handle that names no client has an id that no client has.
func (nvp *nvproxy) clientRefs(checks []clientCheck) []clientRef {
	nvp.clientsMu.RLock()
	defer nvp.clientsMu.RUnlock()
	refs := make([]clientRef, 0, len(checks))
	for i := range checks {
		clientH := checks[i].handle
		ref := clientRef{handle: clientH}
		if client := nvp.clients[clientH]; client != nil {
			ref.id = client.id
		}
		refs = append(refs, ref)
	}
	return refs
}

// otherClientsUsable returns true if a restore can allocate o again: each
// client that the allocation parameters of o name still exists, and the
// host driver accepts the allocation without the share policies that these
// clients had before the restore.
//
// Precondition: nvp.clientsMu must be locked.
func (nvp *nvproxy) otherClientsUsable(o *rmAllocObject) bool {
	for _, ref := range o.otherClients {
		other := nvp.clients[ref.handle]
		if other == nil || other.id != ref.id {
			return false
		}
		// A restore does not give the share policies to the host driver
		// again. The host driver then refuses a debugger session for an
		// object of another client.
		if o.class == nvgpu.GT200_DEBUGGER && other != o.client {
			return false
		}
	}
	return true
}

// shareDeviceUsable tells if a restore can allocate again the device obj,
// which has a share client, so that the objects below obj can use its
// address space. The host driver takes that address space from a device of
// the share client with the device instance of obj, when an object below
// obj first uses it. Some host drivers, for example 580.178.04 and
// 610.57.04, refuse such a device that has no address space yet and has a
// share client of another handle. See
// deviceInitClientShare() in src/nvidia/src/kernel/gpu/device_share.c. The
// host driver can take any such device of the share client, so each one
// that the restore keeps must have no share client. lost has the objects
// that the restore does not keep, and kept has the devices with a share
// client that it keeps. waits has the devices with a share client that are
// in neither. If waits is not empty, the result depends on them and usable
// is not valid.
//
// Preconditions:
//   - nvp.clientsMu must be locked.
//   - otherClientsUsable(o) is true, where o is the implementation of obj.
func (nvp *nvproxy) shareDeviceUsable(obj *object, o *rmAllocObject, lost, kept map[*object]bool) (usable bool, waits []*object) {
	inst, _ := obj.deviceInstance()
	for _, ref := range o.otherClients {
		found := false
		for _, dev := range nvp.clients[ref.handle].resources {
			if devInst, ok := dev.deviceInstance(); !ok || devInst != inst || lost[dev] {
				continue
			}
			if dev.impl.(*rmAllocObject).reservesClients {
				if kept[dev] {
					return false, nil
				}
				waits = append(waits, dev)
				continue
			}
			found = true
		}
		if !found {
			// The share client has no device without a share client.
			return false, nil
		}
	}
	return true, waits
}

// inShareLoop tells if the device obj waits for itself in waits, which
// has the result of shareDeviceUsable for each device that is not decided.
func inShareLoop(obj *object, waits map[*object][]*object) bool {
	seen := make(map[*object]bool)
	todo := append([]*object(nil), waits[obj]...)
	for len(todo) != 0 {
		dev := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if dev == obj {
			return true
		}
		if !seen[dev] {
			seen[dev] = true
			todo = append(todo, waits[dev]...)
		}
	}
	return false
}

// dropUnrestorableObjects removes each object that otherClientsUsable or
// shareDeviceUsable refuses and each imported object, and the objects that
// depend on them. A restore must not allocate an object again that
// otherClientsUsable refuses: a handle in its parameters can now be of
// another client.
//
// Precondition: no other goroutine uses nvp.
func (nvp *nvproxy) dropUnrestorableObjects(ctx context.Context) {
	var lost []*object
	isLost := make(map[*object]bool)
	nvp.clientsMu.RLock()
	for _, client := range nvp.clients {
		for _, obj := range client.resources {
			switch o := obj.impl.(type) {
			case *rmAllocObject:
				if !nvp.otherClientsUsable(o) {
					lost = append(lost, obj)
					isLost[obj] = true
				}
			case *importedObject:
				lost = append(lost, obj)
				isLost[obj] = true
			}
		}
	}
	// The result for a device with a share client depends on the results
	// for the devices with a share client of that client. Decide a device
	// only when these are decided, so that the order of the devices does
	// not change the result. When no device can be decided, some of the
	// devices that are left wait for each other in a loop. These are
	// lost, and the others are then decided as before.
	kept := make(map[*object]bool)
	for {
		decided := false
		waits := make(map[*object][]*object)
		for _, client := range nvp.clients {
			for _, obj := range client.resources {
				o, ok := obj.impl.(*rmAllocObject)
				if !ok || !o.reservesClients || isLost[obj] || kept[obj] {
					continue
				}
				usable, w := nvp.shareDeviceUsable(obj, o, isLost, kept)
				if len(w) != 0 {
					waits[obj] = w
					continue
				}
				if usable {
					kept[obj] = true
				} else {
					lost = append(lost, obj)
					isLost[obj] = true
				}
				decided = true
			}
		}
		if decided {
			continue
		}
		if len(waits) == 0 {
			break
		}
		// Each device in waits has an entry for each device that it
		// waits for, so there is a loop.
		for obj := range waits {
			if inShareLoop(obj, waits) {
				lost = append(lost, obj)
				isLost[obj] = true
			}
		}
	}
	nvp.clientsMu.RUnlock()
	for _, l := range lost {
		client := l.client
		client.objsMu.Lock()
		var releases []func()
		// The object can be gone already, as a dependent of another one.
		if obj, ok := client.resources[l.handle]; ok && obj == l {
			ctx.Warningf("nvproxy: dropping the object %v:%v (class %v), which the restore cannot make again", client.handle, l.handle, obj.class)
			releases = nvp.objFree(ctx, client, l.handle)
		}
		client.objsMu.Unlock()
		for _, release := range releases {
			release()
		}
	}
}

func newRmAllocObject[Params any](fd *frontendFD, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *Params) *rmAllocObject {
	return &rmAllocObject{
		params: captureRmAllocParams(fd, ioctlParams, rightsRequested, allocParams),
	}
}

// Release implements objectImpl.Release.
func (o *rmAllocObject) Release(ctx context.Context) func() {
	if o.reservesClients {
		o.nvp.unreserveClients(o.otherClients, o.client.params.fd)
	}
	return nil
}

// clientReservation is the record of a reserved client handle. It is
// protected by nvproxy.clientsMu.
type clientReservation struct {
	// files counts the devices that name the handle, for the file of the
	// client of each device. That file is open while it has a count.
	files map[*frontendFD]int
	// holder is the file in files on which nvproxy has an empty client
	// with the handle on the host, or nil. nvproxy allocates that client
	// when the client that the devices name is freed. Then the host
	// driver gives the handle to no other client, of any sandbox, that
	// the devices would find. It is not in nvp.clients, so no request can
	// name it.
	holder *frontendFD
}

// clientReserved returns true if clientH is in nvp.reservedClients.
func (nvp *nvproxy) clientReserved(clientH nvgpu.Handle) bool {
	nvp.clientsMu.RLock()
	defer nvp.clientsMu.RUnlock()
	return nvp.reservedClients[clientH] != nil
}

// reserveClient adds a count of file for clientH to nvp.reservedClients
// and returns the clientRef of the client.
//
// Precondition: the client is locked as nvproxy.lockClients specifies.
func (nvp *nvproxy) reserveClient(clientH nvgpu.Handle, file *frontendFD) clientRef {
	nvp.clientsMu.Lock()
	defer nvp.clientsMu.Unlock()
	return nvp.reserveClientLocked(clientH, file)
}

// +checklocks:nvp.clientsMu
func (nvp *nvproxy) reserveClientLocked(clientH nvgpu.Handle, file *frontendFD) clientRef {
	ref := clientRef{handle: clientH}
	if client := nvp.clients[clientH]; client != nil {
		ref.id = client.id
	}
	if nvp.reservedClients == nil {
		nvp.reservedClients = make(map[nvgpu.Handle]*clientReservation)
	}
	r := nvp.reservedClients[clientH]
	if r == nil {
		r = &clientReservation{files: make(map[*frontendFD]int)}
		nvp.reservedClients[clientH] = r
	}
	r.files[file]++
	return ref
}

// rebuildReservedClients makes nvp.reservedClients again from the live
// objects. Each handle then names a live client, so none has a holder.
//
// Precondition: no other goroutine uses nvp.
func (nvp *nvproxy) rebuildReservedClients() {
	nvp.clientsMu.Lock()
	defer nvp.clientsMu.Unlock()
	nvp.reservedClients = nil
	for _, client := range nvp.clients {
		for _, obj := range client.resources {
			if o, ok := obj.impl.(*rmAllocObject); ok && o.reservesClients {
				for _, ref := range o.otherClients {
					nvp.reserveClientLocked(ref.handle, client.params.fd)
				}
			}
		}
	}
}

// unreserveClients removes one count of file from nvp.reservedClients for
// each of refs. A handle that keeps counts keeps its client on the host:
// if file was the holder, another file becomes it.
func (nvp *nvproxy) unreserveClients(refs []clientRef, file *frontendFD) {
	nvp.clientsMu.Lock()
	defer nvp.clientsMu.Unlock()
	for _, ref := range refs {
		r := nvp.reservedClients[ref.handle]
		if r == nil {
			continue
		}
		if r.files[file]--; r.files[file] > 0 {
			continue
		}
		delete(r.files, file)
		if r.holder == file {
			r.holder = nil
			hostClient{hostFD: file.memmapFile.hostFD, handle: ref.handle}.free()
		}
		if len(r.files) == 0 {
			delete(nvp.reservedClients, ref.handle)
		} else {
			nvp.holdReservedClientLocked(ref.handle)
		}
	}
}

// holdReservedClient allocates an empty client with the handle clientH on
// the host, if the handle is reserved and has no client. See
// clientReservation.holder. If the host driver refuses, only the new
// clients of this sandbox do not get the handle.
//
// Precondition: the host driver has no client of nvproxy with the handle.
func (nvp *nvproxy) holdReservedClient(clientH nvgpu.Handle) {
	nvp.clientsMu.Lock()
	defer nvp.clientsMu.Unlock()
	nvp.holdReservedClientLocked(clientH)
}

// +checklocks:nvp.clientsMu
func (nvp *nvproxy) holdReservedClientLocked(clientH nvgpu.Handle) {
	r := nvp.reservedClients[clientH]
	if r == nil || r.holder != nil || nvp.clients[clientH] != nil {
		return
	}
	for file := range r.files {
		// clientsMu keeps the count of file, so its host file stays open.
		if _, err := newHostClient(file.memmapFile.hostFD, clientH); err != nil {
			noticeLog.Warningf("nvproxy: the host driver has no client for the reserved handle %v: %v", clientH, err)
		} else {
			r.holder = file
		}
		return
	}
}

// importedObject is an objectImpl tracking a driver object that a client
// imported from a file, or a duplicate of an object that nvproxy does not
// know or that was imported. A restore does not make it again.
//
// +stateify savable
type importedObject struct {
	object
}

// Release implements objectImpl.Release.
func (o *importedObject) Release(ctx context.Context) func() {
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

	objsMu objsMutex `state:"nosave"`
	// These fields are protected by objsMu.
	objsFreeList objectFreeList       `state:"nosave"`
	objsFreeSet  map[*object]struct{} `state:"nosave"`
	resources    map[nvgpu.Handle]*object
	released     bool
	// unknownShares are the share policy lists of objects that are not in
	// resources. They are not saved: a restore does not make these
	// objects again.
	unknownShares map[nvgpu.Handle]*shareList `state:"nosave"`
	// unknownSharesLost is true if nvproxy removed a list from
	// unknownShares whose object can still exist, or did not record a list
	// that the host driver made from a list that nvproxy cannot tell. It
	// stays true while the client exists: nvproxy cannot tell when that
	// object is gone.
	unknownSharesLost bool `state:"nosave"`
	// subtreeShareLists is the number of objects in resources, other than
	// the client, whose shareList.modified is true.
	subtreeShareLists int
	// orphanReleases are the functions of objectImpl.Release for objects
	// that were removed because a new object has their handle. They must
	// be called after objsMu is unlocked.
	orphanReleases []func() `state:"nosave"`

	params capturedRmAllocParams

	// id is different for each client, also for clients that have the same
	// handle one after the other. id is immutable.
	id uint64

	// owner is the process and the user that allocated the client. It
	// is immutable.
	owner procIdentity

	// use is a summary of resources. Its lock comes after objsMu.
	use gpuUse `state:"nosave"`

	// freeMu is locked for writing while the host driver frees the client.
	// It is locked for reading during a request to the host driver that
	// locked the client with lockClients.
	freeMu sync.RWMutex `state:"nosave"`
	// freed is true if the host driver freed the client.
	// +checklocks:freeMu
	freed bool
}

func newRootClient[Params any](fd *frontendFD, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *Params) *rootClient {
	return &rootClient{
		resources: make(map[nvgpu.Handle]*object),
		params:    captureRmAllocParams(fd, ioctlParams, rightsRequested, allocParams),
	}
}

// initObject sets the fields of the object of c. Requests read some of
// them without c.objsMu, so objAdd does not set them for a client.
//
// Precondition: c is not in nvp.clients.
func (c *rootClient) initObject(nvp *nvproxy, h nvgpu.Handle, class nvgpu.ClassID) {
	c.nvp = nvp
	c.client = c
	c.class = class
	c.handle = h
	c.impl = c
}

// procIdentity is the identity that the host driver would record for a
// request if the application process were a process of the host. The
// host driver sees only the process and the user of the sentry, so
// nvproxy compares these identities where the host driver compares
// processes or users.
//
// +stateify savable
type procIdentity struct {
	// tg is the thread group of the task. A thread group keeps its
	// identity across execve, and a fork makes a new one. No two thread
	// groups are equal, also not after one of them exits.
	tg *kernel.ThreadGroup
	// euid is the effective user ID of the task in the root user namespace.
	euid auth.KUID
}

// identityOf returns the identity of the task t.
func identityOf(t *kernel.Task) procIdentity {
	return procIdentity{tg: t.ThreadGroup(), euid: t.Credentials().EffectiveKUID}
}

// sameProcess returns true if a and b are of the same process. It mirrors
// the comparisons of RmClient::ProcID with osGetCurrentProcess() in the
// host driver.
func (a procIdentity) sameProcess(b procIdentity) bool {
	return a.tg != nil && a.tg == b.tg
}

// sameUser returns true if a and b are of the same user or of the same
// process. It mirrors osValidateClientTokens() in
// src/nvidia/arch/nvalloc/unix/src/os.c.
func (a procIdentity) sameUser(b procIdentity) bool {
	return a.tg != nil && b.tg != nil && (a.euid == b.euid || a.tg == b.tg)
}

// clientUse is the rule that nvproxy applies when a request names a client.
type clientUse uint8

const (
	// clientKnown requires only that the client exists in the sandbox.
	// The host driver makes no check of such a client. A handle that
	// nvproxy does not know is refused, because it can be the handle of a
	// client outside the sandbox.
	clientKnown clientUse = iota
	// clientSameUser is clientKnown with procIdentity.sameUser, as
	// osValidateClientTokens() of the host driver requires.
	clientSameUser
	// clientOwned is clientKnown for a client of the file of the
	// request, of the process of the request, or of a file in the FD table
	// of that process. A process can use such a client with a request on
	// the file of the client, so the rule gives it no new access. The host
	// driver checks the client of a request against the file of the
	// request only if its client validation is strict, which is a setting
	// of the host. nvproxy does not depend on that setting.
	clientOwned
	// clientSameProcess is clientKnown with procIdentity.sameProcess, as
	// the host driver requires when it compares RmClient::ProcID with the
	// process of the request.
	clientSameProcess
)

// clientCheck is a client that a request names, with the rule for it.
type clientCheck struct {
	handle nvgpu.Handle
	use    clientUse
	// who is the identity that the rule compares the client with.
	who procIdentity
	// file is the file that clientOwned compares the file of the client with.
	file *frontendFD
	// held is the file of the client if the FD table of the process of the
	// request holds it, or nil. clientOwned also accepts this file.
	held *frontendFD
	// If id is not 0, the client must have this rootClient.id. The check
	// then fails for a later client with the same handle.
	id uint64
}

// knownClient returns the client with the handle clientH, or nil if the
// sandbox has no such client.
func (nvp *nvproxy) knownClient(clientH nvgpu.Handle) *rootClient {
	nvp.clientsMu.RLock()
	defer nvp.clientsMu.RUnlock()
	return nvp.clients[clientH]
}

// allows returns true if the rule check.use lets check.who name client.
func (check *clientCheck) allows(client *rootClient) bool {
	if check.id != 0 && client.id != check.id {
		return false
	}
	switch check.use {
	case clientKnown:
		return true
	case clientSameUser:
		return client.owner.sameUser(check.who)
	case clientSameProcess:
		return client.owner.sameProcess(check.who)
	case clientOwned:
		fd := client.params.fd
		return fd == check.file || (check.held != nil && fd == check.held) || client.owner.sameProcess(check.who)
	default:
		return false
	}
}

// lockClients applies each of checks. If all of them pass, lockClients
// returns a function that must be called after the request to the host
// driver. Until then the host driver does not free these clients, so it
// cannot use their handles again for other clients. Do not access the memory
// of the application until then.
func (nvp *nvproxy) lockClients(checks []clientCheck) (func(), bool) {
	if len(checks) == 1 {
		client := nvp.lockClient(&checks[0])
		if client == nil {
			return nil, false
		}
		return client.freeMu.RUnlock, true
	}
	checks = clientLockOrder(checks)
	locked := make([]*rootClient, 0, len(checks))
	unlock := func() {
		for _, client := range locked {
			client.freeMu.RUnlock()
		}
	}
	for i := range checks {
		if i > 0 && checks[i].handle == checks[i-1].handle {
			// The client is locked. A second read lock can wait behind a
			// writer that waits for the first one.
			if !checks[i].allows(locked[len(locked)-1]) {
				unlock()
				return nil, false
			}
			continue
		}
		client := nvp.lockClient(&checks[i])
		if client == nil {
			unlock()
			return nil, false
		}
		locked = append(locked, client)
	}
	return unlock, true
}

// clientLockOrder returns checks in the order in which their clients are
// locked. The order is the same for all requests, so that requests that wait
// for the same clients cannot wait for each other.
func clientLockOrder(checks []clientCheck) []clientCheck {
	checks = slices.Clone(checks)
	slices.SortStableFunc(checks, func(a, b clientCheck) int { return cmp.Compare(a.handle.Val, b.handle.Val) })
	return checks
}

// lockClient returns the client that check names, with freeMu locked for
// reading, if check passes. If not, it returns nil.
func (nvp *nvproxy) lockClient(check *clientCheck) *rootClient {
	client := nvp.knownClient(check.handle)
	if client != nil && check.allows(client) {
		client.freeMu.RLock()
		if !client.freed {
			return client
		}
		client.freeMu.RUnlock()
	}
	return nil
}

// Release implements objectImpl.Release.
func (c *rootClient) Release(ctx context.Context) func() {
	c.released = true
	c.nvp.clientsMu.Lock()
	defer c.nvp.clientsMu.Unlock()
	// The clients of a released file are in its memmapFile.
	delete(c.params.fd.clients, c)
	delete(c.params.fd.memmapFile.clients, c)
	// The host driver can use the handle again as soon as it frees the
	// client, so the handle can be of another client now.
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
