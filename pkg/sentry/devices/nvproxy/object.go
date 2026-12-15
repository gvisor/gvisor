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
	"gvisor.dev/gvisor/pkg/sentry/vfs"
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
		return
	}
	oDst := &miscObject{}
	nvp.objAdd(ctx, clientDst, dstH, oSrc.class, oDst, parentDstH)
}

// getClientWithLock returns the rootClient with the given handle, if the
// container of ctx can use it. The host driver does not free the client
// while objsMu is locked, so it cannot use the handle again for a client of
// another container.
//
// Postconditions:
// - rootClient.objsMu is locked, if client is non-nil
// - the caller must call the returned unlock function when done using client
func (nvp *nvproxy) getClientWithLock(ctx context.Context, clientH nvgpu.Handle) (*rootClient, func()) {
	containerID, _ := containerIDFromContext(ctx)
	client := nvp.clientOfContainer(containerID, clientH)
	if client == nil {
		ctx.Warningf("nvproxy: container %q cannot use the client %v", containerID, clientH)
		return nil, nil
	}
	client.objsMu.Lock()
	if client.released {
		ctx.Warningf("nvproxy: client %v is already released", client.handle)
		client.objsMu.Unlock()
		return nil, nil
	}
	return client, client.objsMu.Unlock
}

// getClientsWithLock returns the rootClients with the given handles, if the
// container of ctx can use them.
//
// Postconditions:
// - rootClient.objsMu is locked for both clients, if clients are non-nil
// - the caller must call the returned unlock function when done using clients
func (nvp *nvproxy) getClientsWithLock(ctx context.Context, clientH1, clientH2 nvgpu.Handle) (*rootClient, *rootClient, func()) {
	containerID, _ := containerIDFromContext(ctx)
	client1 := nvp.clientOfContainer(containerID, clientH1)
	client2 := nvp.clientOfContainer(containerID, clientH2)
	if client1 == nil || client2 == nil {
		ctx.Warningf("nvproxy: container %q cannot use the clients %v (%p) and %v (%p)", containerID, clientH1, client1, clientH2, client2)
		return nil, nil, nil
	}
	// To avoid deadlock, choose locking order based on the numerical values of
	// client handles. This is similar to what the driver does in
	// src/nvidia/src/libraries/resserv/src/rs_server.c:_serverLockDualClientWithLockInfo().
	var unlock func()
	if client1 == client2 {
		client1.objsMu.Lock()
		unlock = client1.objsMu.Unlock
	} else if client1.handle.Val < client2.handle.Val {
		client1.objsMu.Lock()
		client2.objsMu.Lock()
		unlock = func() {
			client2.objsMu.Unlock()
			client1.objsMu.Unlock()
		}
	} else {
		client2.objsMu.Lock()
		client1.objsMu.Lock()
		unlock = func() {
			client1.objsMu.Unlock()
			client2.objsMu.Unlock()
		}
	}
	if client1.released || client2.released {
		ctx.Warningf("nvproxy: client %v or %v is already released", client1.handle, client2.handle)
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

	// otherClients are the clients other than object.client that the
	// allocation parameters name. otherClients is immutable.
	otherClients []clientRef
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

// clientRefs returns a clientRef for each of the given handles. The
// clientRef of a handle that names no client has an id that no client has.
func (nvp *nvproxy) clientRefs(clients []nvgpu.Handle) []clientRef {
	nvp.clientsMu.RLock()
	defer nvp.clientsMu.RUnlock()
	refs := make([]clientRef, 0, len(clients))
	for _, clientH := range clients {
		ref := clientRef{handle: clientH}
		if client := nvp.clients[clientH]; client != nil {
			ref.id = client.id
		}
		refs = append(refs, ref)
	}
	return refs
}

// otherClientsUsable returns true if each client that the allocation
// parameters of o name still exists and belongs to the container of the
// client of o.
//
// Precondition: nvp.clientsMu must be locked.
func (nvp *nvproxy) otherClientsUsable(o *rmAllocObject) bool {
	containerID := o.client.containerID
	for _, ref := range o.otherClients {
		other := nvp.clients[ref.handle]
		if other == nil || other.id != ref.id || containerID == "" || other.containerID != containerID {
			return false
		}
	}
	return true
}

// dropObjectsNamingLostClients removes each object whose allocation parameters
// name a client that otherClientsUsable refuses, and the objects that depend
// on it. A restore must not allocate such an object again: the handle can
// now be of a client of another container.
//
// Precondition: no other goroutine uses nvp.
func (nvp *nvproxy) dropObjectsNamingLostClients(ctx context.Context) {
	type lostObject struct {
		client *rootClient
		handle nvgpu.Handle
	}
	var lost []lostObject
	nvp.clientsMu.RLock()
	for _, client := range nvp.clients {
		for h, obj := range client.resources {
			if o, ok := obj.impl.(*rmAllocObject); ok && !nvp.otherClientsUsable(o) {
				lost = append(lost, lostObject{client, h})
			}
		}
	}
	nvp.clientsMu.RUnlock()
	for _, l := range lost {
		l.client.objsMu.Lock()
		var releases []func()
		// The object can be gone already, as a dependent of another one.
		if obj, ok := l.client.resources[l.handle]; ok {
			ctx.Warningf("nvproxy: dropping the object %v:%v (class %v), which names a client that no longer exists or is of another container", l.client.handle, l.handle, obj.class)
			releases = nvp.objFree(ctx, l.client, l.handle)
		}
		l.client.objsMu.Unlock()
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

	objsMu objsMutex `state:"nosave"`
	// These fields are protected by objsMu.
	objsFreeList objectFreeList       `state:"nosave"`
	objsFreeSet  map[*object]struct{} `state:"nosave"`
	resources    map[nvgpu.Handle]*object
	released     bool

	params capturedRmAllocParams

	// id is different for each client, also for clients that have the same
	// handle one after the other. id is immutable.
	id uint64

	// containerID is the ID of the container of the task that allocated the
	// client. It is empty if that container is not known or was destroyed,
	// or if a restore found no container for the client.
	// containerID is protected by nvproxy.clientsMu.
	containerID string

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

// containerIDFromContext returns the ID of the container of the task of ctx.
// Containers with the same name have different IDs. It returns false if ctx
// has no task, or if the task has no container ID.
func containerIDFromContext(ctx context.Context) (string, bool) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return "", false
	}
	containerID := t.ContainerID()
	return containerID, containerID != ""
}

// clientOfContainer returns the client with the handle clientH if a task of
// the container with the ID containerID allocated it, and nil if not. The
// host driver does not always check that a request can use the clients that
// it names, or it only checks that they are of the same process, and the
// containers share the process of the sentry. nvproxy thus checks each
// client that a request names. A handle that nvproxy does not know is
// refused, because it can be the handle of a client outside the sandbox.
func (nvp *nvproxy) clientOfContainer(containerID string, clientH nvgpu.Handle) *rootClient {
	nvp.clientsMu.RLock()
	defer nvp.clientsMu.RUnlock()
	client := nvp.clients[clientH]
	if client == nil || containerID == "" || client.containerID != containerID {
		return nil
	}
	return client
}

// fileOwner is the container that can use a frontend or UVM file. It is the
// container of the task that opened the file. The host driver keeps state
// for a file that a request does not name with a client: the clients of the
// file, its events, its memory mappings, its UVM address space. A container
// can pass a file to another container, for example through a socket in a
// volume that they share, so nvproxy refuses each ioctl and mmap on a file
// by a container that did not open it.
//
// +stateify savable
type fileOwner struct {
	// containerID is empty if the container is not known or was destroyed,
	// or if a restore found no container for the file.
	// containerID is protected by nvproxy.clientsMu.
	containerID string
}

// newFileOwner returns the fileOwner of a file that the task of ctx opens.
func (nvp *nvproxy) newFileOwner(ctx context.Context) *fileOwner {
	owner := &fileOwner{}
	owner.containerID, _ = containerIDFromContext(ctx)
	nvp.clientsMu.Lock()
	defer nvp.clientsMu.Unlock()
	nvp.fileOwners[owner] = struct{}{}
	return owner
}

// dropFileOwner removes the fileOwner of a file that is released.
func (nvp *nvproxy) dropFileOwner(owner *fileOwner) {
	nvp.clientsMu.Lock()
	defer nvp.clientsMu.Unlock()
	delete(nvp.fileOwners, owner)
}

// isFileOfContainer returns true if the container with the ID containerID
// opened the file of owner.
func (nvp *nvproxy) isFileOfContainer(containerID string, owner *fileOwner) bool {
	nvp.clientsMu.RLock()
	defer nvp.clientsMu.RUnlock()
	return owner != nil && containerID != "" && owner.containerID == containerID
}

// canUseFile returns true if the container of ctx opened the file of owner.
// It logs a refusal.
func (nvp *nvproxy) canUseFile(ctx context.Context, owner *fileOwner) bool {
	containerID, _ := containerIDFromContext(ctx)
	if nvp.isFileOfContainer(containerID, owner) {
		return true
	}
	ctx.Warningf("nvproxy: container %q cannot use a file that it did not open", containerID)
	return false
}

// DisownContainer makes the clients and the files of the container with the
// ID containerID belong to no container. A client or a file can stay alive
// after its container if another container has the file. Without this, a
// new container with the same ID could use it.
func DisownContainer(vfsObj *vfs.VirtualFilesystem, containerID string) {
	if nvp := nvproxyFromVFS(vfsObj); nvp != nil {
		nvp.disownContainer(containerID)
	}
}

func (nvp *nvproxy) disownContainer(containerID string) {
	nvp.clientsMu.Lock()
	defer nvp.clientsMu.Unlock()
	for _, client := range nvp.clients {
		if client.containerID == containerID {
			client.containerID = ""
		}
	}
	for owner := range nvp.fileOwners {
		if owner.containerID == containerID {
			owner.containerID = ""
		}
	}
}

// lockClients checks that the container of ctx can use each of the clients
// with the given handles. If it can, lockClients returns a function that
// must be called after the request to the host driver. Until then the host
// driver does not free these clients, so it cannot use their handles again
// for clients of another container. Do not access the memory of the
// application until then.
func (nvp *nvproxy) lockClients(ctx context.Context, clients ...nvgpu.Handle) (func(), bool) {
	containerID, ok := containerIDFromContext(ctx)
	if !ok {
		ctx.Warningf("nvproxy: a request with no container cannot name the clients %v", clients)
		return nil, false
	}
	return nvp.lockClientsOfContainer(ctx, containerID, clients...)
}

// lockClientsOfContainer is lockClients for the container with the ID
// containerID.
func (nvp *nvproxy) lockClientsOfContainer(ctx context.Context, containerID string, clients ...nvgpu.Handle) (func(), bool) {
	if len(clients) == 1 {
		client := nvp.lockClient(ctx, containerID, clients[0])
		if client == nil {
			return nil, false
		}
		return client.freeMu.RUnlock, true
	}
	clients = clientLockOrder(clients)
	locked := make([]*rootClient, 0, len(clients))
	unlock := func() {
		for _, client := range locked {
			client.freeMu.RUnlock()
		}
	}
	for _, clientH := range clients {
		client := nvp.lockClient(ctx, containerID, clientH)
		if client == nil {
			unlock()
			return nil, false
		}
		locked = append(locked, client)
	}
	return unlock, true
}

// clientLockOrder returns the handles in clients in the order in which their
// clients are locked, with each handle once. The order is the same for all
// requests, so that requests that wait for the same clients cannot wait for
// each other. A handle is not locked twice, because a second read lock can
// wait behind a writer that waits for the first one.
func clientLockOrder(clients []nvgpu.Handle) []nvgpu.Handle {
	clients = slices.Clone(clients)
	slices.SortFunc(clients, func(a, b nvgpu.Handle) int { return cmp.Compare(a.Val, b.Val) })
	return slices.Compact(clients)
}

// lockClient returns the client with the handle clientH, with freeMu locked
// for reading, if the container with the ID containerID can use it. If not,
// it returns nil.
func (nvp *nvproxy) lockClient(ctx context.Context, containerID string, clientH nvgpu.Handle) *rootClient {
	client := nvp.clientOfContainer(containerID, clientH)
	if client != nil {
		client.freeMu.RLock()
		if !client.freed {
			return client
		}
		client.freeMu.RUnlock()
	}
	ctx.Warningf("nvproxy: container %q cannot use the client %v", containerID, clientH)
	return nil
}

// Release implements objectImpl.Release.
func (c *rootClient) Release(ctx context.Context) func() {
	c.released = true
	c.nvp.clientsMu.Lock()
	defer c.nvp.clientsMu.Unlock()
	delete(c.params.fd.clients, c)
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
