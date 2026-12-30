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
	"sort"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sync"
)

// The host driver tells a process which processes use a GPU, and how much
// video memory a process holds. For each client it keeps the ID of the
// process that allocated the client, in RmClient.ProcID, and the PID
// information of the task that did, in RmClient.pOsPidInfo. It gives the
// process IDs of a GPU from the PID information, in the PID namespace of
// the caller. A task that is not in that PID namespace is not in the
// answer. See gpuGetProcWithObject_IMPL() and
// gpuFindClientInfoWithPidIterator_IMPL() in
// src/nvidia/src/kernel/gpu/gpu_rmapi.c.
//
// To the host driver, the sentry process allocated every client of the
// sandbox. nvproxy therefore gives these answers from the processes that
// own its clients.

// partitionIDInvalid is PARTITIONID_INVALID in
// src/common/sdk/nvidia/inc/ctrl/ctrl2080/ctrl2080gpu.h.
const partitionIDInvalid = 0xffffffff

// maxObjectDepth is more than the depth of the object tree of a client.
const maxObjectDepth = 32

// videoMemory is the video memory of a memory object.
//
// +stateify savable
type videoMemory struct {
	// size is the size of the memory in bytes.
	size uint64
	// objects is the number of objects of the memory: the object that
	// allocated it and the duplicates of that object. These objects share
	// the counter.
	objects *atomicbitops.Int32
	// dup is true if the object is a duplicate.
	dup bool
}

// setVideoMemory records that o allocated size bytes of video memory.
//
// Precondition: o.client.objsMu must be locked.
func (o *object) setVideoMemory(size uint64) {
	if o.client == nil {
		// objAdd did not record o.
		return
	}
	o.releaseVideoMemory()
	objects := atomicbitops.FromInt32(1)
	o.vidmem = &videoMemory{size: size, objects: &objects}
	o.client.use.addMemory(o)
}

// dupVideoMemory records that o is a duplicate of src.
//
// Precondition: The objsMu of the clients of o and src must be locked.
func (o *object) dupVideoMemory(src *object) {
	if src.vidmem == nil || o.client == nil {
		return
	}
	src.vidmem.objects.Add(1)
	o.vidmem = &videoMemory{size: src.vidmem.size, objects: src.vidmem.objects, dup: true}
	o.client.use.addMemory(o)
}

// releaseVideoMemory records that the host driver freed the memory of o.
//
// Precondition: o.client.objsMu must be locked.
func (o *object) releaseVideoMemory() {
	if o.vidmem != nil {
		o.client.use.removeMemory(o)
		o.vidmem.objects.Add(-1)
		o.vidmem = nil
	}
}

// isChannelClass returns true if class is a class of channels.
func isChannelClass(class nvgpu.ClassID) bool {
	switch class {
	case nvgpu.TURING_CHANNEL_GPFIFO_A,
		nvgpu.AMPERE_CHANNEL_GPFIFO_A,
		nvgpu.HOPPER_CHANNEL_GPFIFO_A,
		nvgpu.BLACKWELL_CHANNEL_GPFIFO_A,
		nvgpu.BLACKWELL_CHANNEL_GPFIFO_B:
		return true
	}
	return false
}

// deviceInstance returns the device instance of o, which is an object of
// the class NV01_DEVICE_0.
func (o *object) deviceInstance() (uint32, bool) {
	alloc, ok := o.impl.(*rmAllocObject)
	if !ok || o.class != nvgpu.NV01_DEVICE_0 {
		return 0, false
	}
	// Without parameters, a host driver before 550 uses the device
	// instance 0. A later host driver makes no device.
	// DeviceID is the first field of NV0080_ALLOC_PARAMETERS.
	if len(alloc.params.allocParams) < 4 {
		return 0, true
	}
	return hostarch.ByteOrder.Uint32(alloc.params.allocParams), true
}

// device returns the device object that o is, or is below. It returns nil
// if there is none.
//
// Precondition: o.client.objsMu must be locked.
func (o *object) device() *object {
	for depth := 0; o != nil && depth < maxObjectDepth; depth++ {
		if o.class == nvgpu.NV01_DEVICE_0 {
			return o
		}
		o = o.client.resources[o.parent]
	}
	return nil
}

// deviceInstanceOf returns the device instance of the device that the
// object with the handle h of the client with the handle clientH is below.
func (nvp *nvproxy) deviceInstanceOf(fi *frontendIoctlState, clientH, h nvgpu.Handle) (uint32, bool) {
	client, unlock, _ := fi.lockRequestClient(clientH)
	if client == nil {
		return 0, false
	}
	defer unlock()
	dev := client.resources[h].device()
	if dev == nil {
		return 0, false
	}
	return dev.deviceInstance()
}

// anyInstance is the device instance in a gpuUseKey for a class that
// counts on every GPU of its client.
const anyInstance = 0xffffffff

// gpuUseKey names the objects of a class that make the host driver list
// the process of their client for a GPU. See gpuGetProcWithObject_IMPL().
type gpuUseKey struct {
	// inst is the device instance of the GPU, or anyInstance.
	inst  uint32
	class nvgpu.ClassID
}

// gpuUseKeyOf returns the gpuUseKey for the class id in a request for the
// GPU with the device instance inst.
func gpuUseKeyOf(inst, id uint32) gpuUseKey {
	switch id {
	case nvgpu.NV20_SUBDEVICE_0, nvgpu.MPS_COMPUTE:
		return gpuUseKey{inst: anyInstance, class: nvgpu.ClassID(id)}
	default:
		// The host driver takes an object of the class that is below a
		// channel of a device on the GPU.
		return gpuUseKey{inst: inst, class: nvgpu.ClassID(id)}
	}
}

// objectUse is what an object added to the gpuUse of its client.
type objectUse struct {
	// device is true if the object is a device with the instance inst.
	device bool
	inst   uint32
	// key is counted in gpuUse.classes if counted is true.
	key     gpuUseKey
	counted bool
}

// gpuUse is a summary of the objects of a client, for the requests that list
// the processes of a GPU. These requests come from any process, and must not
// wait for the objsMu of a client, which is locked during the requests of
// the client to the host driver. A restore makes the summary again.
type gpuUse struct {
	mu sync.Mutex
	// devices is the number of devices for each device instance.
	// +checklocks:mu
	devices map[uint32]int
	// classes is the number of objects for each gpuUseKey.
	// +checklocks:mu
	classes map[gpuUseKey]int
	// memory has the device instance for each video memory of an object
	// below a device.
	// +checklocks:mu
	memory map[*videoMemory]uint32
}

// instanceBelow returns the device instance of the device that o is, or
// is below.
//
// Precondition: o.client.objsMu must be locked.
func (o *object) instanceBelow() (uint32, bool) {
	dev := o.device()
	if dev == nil {
		return 0, false
	}
	return dev.deviceInstance()
}

// add records the new object o, which is in the resources of its client.
//
// Precondition: o.client.objsMu must be locked.
func (u *gpuUse) add(o *object) {
	var use objectUse
	if inst, ok := o.deviceInstance(); ok {
		use.device, use.inst = true, inst
	}
	switch o.class {
	case nvgpu.NV20_SUBDEVICE_0, nvgpu.MPS_COMPUTE:
		use.key, use.counted = gpuUseKey{inst: anyInstance, class: o.class}, true
	default:
		if channel := o.client.resources[o.parent]; channel != nil && isChannelClass(channel.class) {
			if inst, ok := channel.instanceBelow(); ok {
				use.key, use.counted = gpuUseKey{inst: inst, class: o.class}, true
			}
		}
	}
	o.use = use
	if !use.device && !use.counted {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if use.device {
		if u.devices == nil {
			u.devices = make(map[uint32]int)
		}
		u.devices[use.inst]++
	}
	if use.counted {
		if u.classes == nil {
			u.classes = make(map[gpuUseKey]int)
		}
		u.classes[use.key]++
	}
}

// remove undoes add for o, and removes the video memory of o.
//
// Precondition: o.client.objsMu must be locked.
func (u *gpuUse) remove(o *object) {
	o.releaseVideoMemory()
	use := o.use
	o.use = objectUse{}
	if !use.device && !use.counted {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if use.device {
		if u.devices[use.inst]--; u.devices[use.inst] == 0 {
			delete(u.devices, use.inst)
		}
	}
	if use.counted {
		if u.classes[use.key]--; u.classes[use.key] == 0 {
			delete(u.classes, use.key)
		}
	}
}

// addMemory records the video memory of o, if o is below a device.
//
// Precondition: o.client.objsMu must be locked.
func (u *gpuUse) addMemory(o *object) {
	inst, ok := o.instanceBelow()
	if !ok {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.memory == nil {
		u.memory = make(map[*videoMemory]uint32)
	}
	u.memory[o.vidmem] = inst
}

// removeMemory undoes addMemory for o.
func (u *gpuUse) removeMemory(o *object) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.memory, o.vidmem)
}

// rebuildGPUUse makes c.use again from the objects of c.
//
// Precondition: no other goroutine uses c.
func (c *rootClient) rebuildGPUUse() {
	c.use.mu.Lock()
	c.use.devices, c.use.classes, c.use.memory = nil, nil, nil
	c.use.mu.Unlock()
	for _, o := range c.resources {
		c.use.add(o)
		if o.vidmem != nil {
			c.use.addMemory(o)
		}
	}
}

// gpuClients returns the clients of the sandbox in the order of
// their handles.
func (nvp *nvproxy) gpuClients() []*rootClient {
	nvp.clientsMu.RLock()
	clients := make([]*rootClient, 0, len(nvp.clients))
	for _, client := range nvp.clients {
		clients = append(clients, client)
	}
	nvp.clientsMu.RUnlock()
	sort.Slice(clients, func(i, j int) bool { return clients[i].handle.Val < clients[j].handle.Val })
	return clients
}

// gpuPIDs returns the process IDs, in the PID namespace ns, of the clients
// that have an object for the class id on the GPU with the device instance
// inst. A process has one entry for each of its clients, as the host driver
// gives it to a caller that is not in the initial PID namespace.
func (nvp *nvproxy) gpuPIDs(ns *kernel.PIDNamespace, inst, id uint32) []uint32 {
	var pids []uint32
	key := gpuUseKeyOf(inst, id)
	for _, client := range nvp.gpuClients() {
		client.use.mu.Lock()
		listed := client.use.devices[inst] != 0 && client.use.classes[key] != 0
		client.use.mu.Unlock()
		if !listed {
			continue
		}
		if pid := ns.IDOfThreadGroup(client.owner.tg); pid != 0 {
			pids = append(pids, uint32(pid))
		}
	}
	return pids
}

// videoMemoryUsage is the video memory of a process on a GPU, in bytes. The
// fields are the first three of
// NV2080_CTRL_GPU_PID_INFO_VIDEO_MEMORY_USAGE_DATA.
type videoMemoryUsage struct {
	private     uint64
	sharedOwned uint64
	sharedDuped uint64
}

// setData sets the first three fields of data, which is
// NV2080_CTRL_GPU_PID_INFO.Data, from u. The other fields are for protected
// memory, which nvproxy has no record of.
func (u videoMemoryUsage) setData(data *[6]uint64) {
	data[0], data[1], data[2] = u.private, u.sharedOwned, u.sharedDuped
}

// add adds the video memory vm to u.
func (u *videoMemoryUsage) add(vm *videoMemory) {
	switch {
	case vm.objects.Load() == 1:
		u.private += vm.size
	case vm.dup:
		u.sharedDuped += vm.size
	default:
		u.sharedOwned += vm.size
	}
}

// gpuMemoryUsers returns the video memory of each process that owns a
// client with a device on the GPU with the device instance inst. It mirrors
// _gpuCollectMemInfo(), except that it does not see the duplicates that the
// host driver makes for itself.
func (nvp *nvproxy) gpuMemoryUsers(inst uint32) map[*kernel.ThreadGroup]videoMemoryUsage {
	users := make(map[*kernel.ThreadGroup]videoMemoryUsage)
	for _, client := range nvp.gpuClients() {
		client.use.mu.Lock()
		if client.use.devices[inst] != 0 {
			usage := users[client.owner.tg]
			for vm, vmInst := range client.use.memory {
				if vmInst == inst {
					usage.add(vm)
				}
			}
			users[client.owner.tg] = usage
		}
		client.use.mu.Unlock()
	}
	return users
}

// othersUseGPU returns true if users has a process other than tg. The
// answer of the host driver for the sentry then also has the memory of
// that process, with the part that nvproxy has no record of.
func othersUseGPU(users map[*kernel.ThreadGroup]videoMemoryUsage, tg *kernel.ThreadGroup) bool {
	for other := range users {
		if other != tg {
			return true
		}
	}
	return false
}

// sentryPID returns the process ID that the host driver gives for the
// clients of the sandbox to a request of the sentry, if
// hostRecordsProcess is true.
func sentryPID() uint32 {
	return uint32(unix.Getpid())
}

// hostRecordsProcessVersion is a driver version in which
// kernel-open/nvidia/os-interface.c:os_get_pid_info() gives the PID
// information of the process. In the version 570.133.20 and earlier it
// gives that of the thread, so the host driver gives the ID of the sentry
// thread that allocated a client. RmClient.ProcID is the ID of the process
// in all versions.
var hostRecordsProcessVersion = nvconf.NewDriverVersion(570, 172, 8)

// hostRecordsProcess returns true if the host driver with the version v
// has the PID information of the sentry process for each client of the
// sandbox.
func hostRecordsProcess(v nvconf.DriverVersion) bool {
	// IsGreaterThan returns true if the versions are equal. This assumes
	// that the 575 branch, which started before hostRecordsProcessVersion,
	// gives the ID of the thread.
	return v.IsGreaterThan(hostRecordsProcessVersion) && v.Major() != 575
}

// ctrlSubdevGPUGetPIDs handles NV2080_CTRL_CMD_GPU_GET_PIDS.
func ctrlSubdevGPUGetPIDs(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV2080_CTRL_GPU_GET_PIDS_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) || ioctlParams.Params == 0 {
		// The request fails without a list.
		return rmControlSimple(fi, ioctlParams)
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	// The host driver checks the request. Its list has IDs of the sentry
	// for the clients of the sandbox.
	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams)
	if err != nil {
		return n, err
	}
	if ioctlParams.Status == nvgpu.NV_OK {
		fi.fd.dev.nvp.setGPUPIDs(fi, ioctlParams, &ctrlParams)
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

// setGPUPIDs replaces the list of processes in ctrlParams, which the host
// driver made for the sentry, with the list for the calling process.
func (nvp *nvproxy) setGPUPIDs(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS, ctrlParams *nvgpu.NV2080_CTRL_GPU_GET_PIDS_PARAMS) {
	ctrlParams.PIDTblCount = 0
	ctrlParams.PIDTbl = [nvgpu.NV2080_CTRL_GPU_GET_PIDS_MAX_COUNT]uint32{}
	// Only the hosts of virtual GPUs have objects of the other ID types.
	if ctrlParams.IDType != nvgpu.NV2080_CTRL_GPU_GET_PIDS_ID_TYPE_CLASS {
		return
	}
	inst, ok := nvp.deviceInstanceOf(fi, ioctlParams.HClient, ioctlParams.HObject)
	if !ok {
		noticeLog.Warningf("nvproxy: no device for the object %v:%v", ioctlParams.HClient, ioctlParams.HObject)
		return
	}
	pids := nvp.gpuPIDs(fi.t.PIDNamespace(), inst, ctrlParams.ID)
	ctrlParams.PIDTblCount = uint32(copy(ctrlParams.PIDTbl[:], pids))
}

// ctrlSubdevGPUGetPIDInfo handles NV2080_CTRL_CMD_GPU_GET_PID_INFO.
func ctrlSubdevGPUGetPIDInfo(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) || ioctlParams.Params == 0 {
		// The request fails without a list.
		return rmControlSimple(fi, ioctlParams)
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	nvp := fi.fd.dev.nvp
	list := ctrlParams.PIDInfoList[:min(ctrlParams.PIDInfoListCount, nvgpu.NV2080_CTRL_GPU_GET_PID_INFO_MAX_COUNT)]
	var users map[*kernel.ThreadGroup]videoMemoryUsage
	if inst, ok := nvp.deviceInstanceOf(fi, ioctlParams.HClient, ioctlParams.HObject); ok {
		users = nvp.gpuMemoryUsers(inst)
	}
	// If hostRecordsProcess is true, the host driver has the memory of all
	// clients of the sandbox under the process ID of the sentry. It gets no
	// other process ID, so that it cannot give the memory of a process
	// outside the sandbox.
	hostExact := hostRecordsProcess(nvp.version)
	ns := fi.t.PIDNamespace()
	pids := make([]uint32, len(list))
	for i := range list {
		pids[i] = list[i].PID
		if list[i].PID != 0 {
			list[i].PID = sentryPID()
		}
	}
	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams)
	for i := range list {
		list[i].PID = pids[i]
	}
	if err != nil {
		return n, err
	}
	if ioctlParams.Status == nvgpu.NV_OK {
		for i := range list {
			if list[i].Result != nvgpu.NV_OK {
				continue
			}
			tg := ns.ThreadGroupWithID(kernel.ThreadID(pids[i]))
			usage, ok := users[tg]
			switch {
			case !ok:
				// The host driver gives this answer for a process that
				// has no client with a device on the GPU.
				list[i].Data = [6]uint64{}
				list[i].SMCSubscription = nvgpu.NV2080_CTRL_SMC_SUBSCRIPTION_INFO{
					ComputeInstanceID: partitionIDInvalid,
					GPUInstanceID:     partitionIDInvalid,
				}
			case !hostExact || othersUseGPU(users, tg):
				// The answer of the host driver is not for this process alone.
				usage.setData(&list[i].Data)
				if !hostExact {
					// The process ID that the host driver compared is
					// not that of a client of the sandbox.
					clear(list[i].Data[3:])
				}
			default:
				// The answer of the host driver stays. It also counts
				// memory of the process that nvproxy does not record.
			}
		}
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}
