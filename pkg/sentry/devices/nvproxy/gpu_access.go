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
	"time"

	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// The host driver lets a process use a GPU only if the file table of the
// process holds an open file of the device node of that GPU. See
// nv_is_gpu_accessible() in kernel-open/nvidia/nv.c. It is reached through
// osIsGpuAccessible() from deviceConstruct_IMPL() in
// src/nvidia/src/kernel/gpu/device.c, for the allocation of NV01_DEVICE_0,
// and from nvGpuOpsGetGpuInfo() in
// src/nvidia/src/kernel/rmapi/nv_gpu_ops.c, for UVM_REGISTER_GPU.
//
// The host driver sees the file table of the sentry, which holds the files
// of all applications. nvproxy therefore makes the check with the FD table
// of the task. A file counts however the FD table got it. A file of the
// control device does not count.

// gpuIdentity holds the names that the host driver has for a GPU.
type gpuIdentity struct {
	// deviceInstance is the device instance of the GPU.
	deviceInstance uint32
	// uuid is the UUID of the GPU in the binary SHA-1 format. It is set
	// only if hasUUID is true: the host driver can have a GPU that it gives
	// no UUID for.
	uuid    nvgpu.NvUUID
	hasUUID bool
}

// hasThisUUID returns true if id is of a GPU with the given UUID.
func (id *gpuIdentity) hasThisUUID(uuid nvgpu.NvUUID) bool {
	return id != nil && id.hasUUID && id.uuid == uuid
}

// gpuFiles holds references on the frontend files of an FD table.
type gpuFiles struct {
	// devs are the files of GPU device nodes.
	devs []*frontendFD
	// ctl is a file of the control device, or nil if there is none.
	ctl *frontendFD
}

// gpuFilesOf returns the frontend files in fdTable. It reads fdTable with
// the lock of fdTable held, and takes no lock of nvproxy then. The caller
// must call release, with no client locked.
func gpuFilesOf(ctx context.Context, fdTable *kernel.FDTable) gpuFiles {
	var files gpuFiles
	if fdTable == nil {
		return files
	}
	fdTable.ForEach(ctx, func(_ int32, file *vfs.FileDescription, _ kernel.FDFlags) bool {
		fd, ok := file.Impl().(*frontendFD)
		if !ok {
			return true
		}
		if !fd.dev.isCtlDevice() {
			file.IncRef()
			files.devs = append(files.devs, fd)
		} else if files.ctl == nil {
			file.IncRef()
			files.ctl = fd
		}
		return true
	})
	return files
}

// release drops the references that files holds.
func (files *gpuFiles) release(ctx context.Context) {
	for _, fd := range files.devs {
		fd.vfsfd.DecRef(ctx)
	}
	if files.ctl != nil {
		files.ctl.vfsfd.DecRef(ctx)
	}
	*files = gpuFiles{}
}

// hostGPUsLifetime is the time for which nvproxy uses its copy of the list
// of GPUs of the host driver without a new request to the host driver.
const hostGPUsLifetime = time.Second

// hostGPUsNow returns the current time for the copy of the list of GPUs.
var hostGPUsNow = time.Now

// hostGPUList is a copy of the list of GPUs of the host driver.
type hostGPUList struct {
	// at is the time of the request to the host driver.
	at   time.Time
	gpus []hostGPU
}

// identity returns the identity of the GPU with the minor number minor, or
// nil if the list does not have it.
func (l *hostGPUList) identity(minor uint32) *gpuIdentity {
	if l == nil {
		return nil
	}
	for i := range l.gpus {
		if gpu := &l.gpus[i]; gpu.minor == minor && gpu.attached {
			id := &gpuIdentity{deviceInstance: gpu.deviceInstance}
			if gpu.hasUUID {
				id.uuid, id.hasUUID = gpu.uuid, true
			}
			return id
		}
	}
	return nil
}

// lacksInstance returns true if the list shows that the host driver has no
// GPU with the device instance deviceInst.
func (l *hostGPUList) lacksInstance(deviceInst uint32) bool {
	if l == nil {
		return false
	}
	for i := range l.gpus {
		if l.gpus[i].attached && l.gpus[i].deviceInstance == deviceInst {
			return false
		}
	}
	return true
}

// lacksUUID returns true if the list shows that the host driver has no GPU
// with the given UUID.
func (l *hostGPUList) lacksUUID(uuid nvgpu.NvUUID) bool {
	if l == nil {
		return false
	}
	for i := range l.gpus {
		if !l.gpus[i].hasUUID || l.gpus[i].uuid == uuid {
			return false
		}
	}
	return true
}

// hostGPUs returns the copy of the list of GPUs of the host driver, or nil
// if there is no copy that is newer than hostGPUsLifetime. If ctl is not
// nil, hostGPUs first replaces a copy that is too old, or older than
// newerThan, with a request on ctl, which is a file of the control device.
// It does not repeat a request that failed before hostGPUsLifetime has
// passed. The result can thus be older than newerThan. The copy answers
// all requests that need no newer list, which include all requests that
// nvproxy refuses. It does not limit the requests for files of GPUs that
// were opened after the copy was made.
//
// Precondition: ctl.registerMu must be locked, if ctl is not nil.
func (nvp *nvproxy) hostGPUs(ctl *frontendFD, newerThan time.Time) *hostGPUList {
	nvp.hostGPUsMu.Lock()
	defer nvp.hostGPUsMu.Unlock()
	now := hostGPUsNow()
	list := nvp.gpuList
	if list != nil && now.Sub(list.at) >= hostGPUsLifetime {
		list = nil
	}
	if list != nil && !list.at.Before(newerThan) {
		return list
	}
	if ctl == nil || (!nvp.gpuListFailedAt.IsZero() && now.Sub(nvp.gpuListFailedAt) < hostGPUsLifetime) {
		return list
	}
	gpus, err := hostGPUsFromHost(ctl.hostFD)
	if err != nil {
		nvp.gpuListFailedAt = now
		noticeLog.Warningf("nvproxy: no list of the GPUs of the host driver: %v", err)
		return list
	}
	list = &hostGPUList{at: now, gpus: gpus}
	nvp.gpuList = list
	return list
}

// gpuIdentity returns the identity of the GPU of fd, which is a file of a
// GPU device node. It returns nil if nvproxy does not have the identity.
// The GPU stays attached to the host driver, with the same identity, while
// fd is open, so gpuIdentity takes the identity only from a list of GPUs
// that is not older than fd.gpuOpened. If ctl is not nil, it is a file of
// the control device on which nvproxy can ask the host driver for the list.
// A list that is new enough for fd answers the later requests for fd until
// it is too old, also if it has no identity for fd. An identity without a
// UUID is not kept for fd, so that a later list can give the UUID.
//
// Precondition: ctl.registerMu must be locked, if ctl is not nil.
func (fd *frontendFD) gpuIdentity(ctl *frontendFD) *gpuIdentity {
	if id := fd.gpu.Load(); id != nil {
		return id
	}
	nvp := fd.dev.nvp
	list := nvp.hostGPUs(nil, time.Time{})
	if list == nil || list.at.Before(fd.gpuOpened) {
		if ctl == nil {
			return nil
		}
		// hostGPUs waits for a request of another task that is in
		// progress, and uses its list if that list is new enough.
		list = nvp.hostGPUs(ctl, fd.gpuOpened)
		if id := fd.gpu.Load(); id != nil {
			// Another request got the identity in the meantime.
			return id
		}
		if list == nil || list.at.Before(fd.gpuOpened) {
			return nil
		}
	}
	minor, err := hostFileMinor(fd.hostFD)
	if err != nil {
		noticeLog.Warningf("nvproxy: no identity for the GPU of %s: %v", fd.dev.basename(), err)
		return nil
	}
	id := list.identity(minor)
	if id == nil {
		noticeLog.Warningf("nvproxy: no identity for the GPU of %s", fd.dev.basename())
		return nil
	}
	if id.hasUUID {
		fd.gpu.Store(id)
	}
	return id
}

// someCtlFile returns a file of the control device in the sandbox, with a
// reference, or nil if there is none.
func (nvp *nvproxy) someCtlFile() *frontendFD {
	nvp.fdsMu.Lock()
	defer nvp.fdsMu.Unlock()
	for fd := range nvp.frontendFDs {
		if fd.dev.isCtlDevice() && fd.vfsfd.TryIncRef() {
			return fd
		}
	}
	return nil
}

// deviceAllocRestrictsVA mirrors
// NV_DEVICE_ALLOCATION_FLAGS_RESTRICT_RESERVED_VALIMITS.
const deviceAllocRestrictsVA = 0x800

// deviceAccessStatus returns NV_OK if the host driver is to decide the
// allocation of NV01_DEVICE_0 by the calling process. allocParams are the
// allocation parameters, or nil if the request has none. If the calling
// process has no open file of the GPU, deviceAccessStatus returns a status
// without a request for that GPU. It mirrors the checks of
// deviceConstruct_IMPL() that do not need the GPU.
func (fi *frontendIoctlState) deviceAccessStatus(allocParams *nvgpu.NV0080_ALLOC_PARAMETERS) uint32 {
	// Without parameters, a host driver before 550 uses the device
	// instance 0. A later host driver refuses the request.
	deviceInst := uint32(0)
	if allocParams != nil {
		deviceInst = allocParams.DeviceID
	}
	if !fi.fd.dev.isCtlDevice() || deviceInst >= nvgpu.NV_MAX_DEVICES {
		// The host driver fails these requests before its check. It
		// allocates a device only for a request on a file of the control
		// device. See NV_CTL_DEVICE_ONLY in RmIoctl() in
		// src/nvidia/arch/nvalloc/unix/src/escape.c.
		return nvgpu.NV_OK
	}
	ctl := fi.requestFile()
	files := gpuFilesOf(fi.ctx, fi.t.FDTable())
	defer files.release(fi.ctx)
	ctl.registerMu.RLock()
	defer ctl.registerMu.RUnlock()
	for _, fd := range files.devs {
		if id := fd.gpuIdentity(ctl); id != nil && id.deviceInstance == deviceInst {
			return nvgpu.NV_OK
		}
	}
	// The host driver makes these checks before its access check.
	if allocParams == nil {
		if fi.fd.dev.nvp.version.Major() >= 550 {
			// See resservResourceFactory() in
			// src/nvidia/src/kernel/rmapi/alloc_free.c.
			return nvgpu.NV_ERR_INVALID_ARGUMENT
		}
	} else if allocParams.Flags&deviceAllocRestrictsVA != 0 && (allocParams.VALimitInternal < allocParams.VAStartInternal || allocParams.VALimitInternal == 0) {
		return nvgpu.NV_ERR_INVALID_ARGUMENT
	}
	if fi.fd.dev.nvp.hostGPUs(ctl, time.Time{}).lacksInstance(deviceInst) {
		return nvgpu.NV_ERR_INVALID_CLASS
	}
	refusalLog.Warningf("nvproxy: the process has no open file of the GPU of the device instance %d", deviceInst)
	return nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
}

// uuidAccessStatus returns NV_OK if fdTable holds an open file of the
// device node of the GPU with the given UUID. If not, it returns a status
// for UVM_REGISTER_GPU: that of the host driver, if nvproxy has the
// identity of each GPU file in fdTable.
func (nvp *nvproxy) uuidAccessStatus(ctx context.Context, fdTable *kernel.FDTable, uuid nvgpu.NvUUID) uint32 {
	files := gpuFilesOf(ctx, fdTable)
	defer files.release(ctx)
	known := true
	for _, fd := range files.devs {
		id := fd.gpu.Load()
		if id.hasThisUUID(uuid) {
			return nvgpu.NV_OK
		}
		known = known && id != nil
	}
	if files.ctl == nil && (!known || nvp.hostGPUs(nil, time.Time{}) == nil) {
		// The list of GPUs is the same on each control file. Use a control
		// file of another process only if nvproxy cannot answer without
		// the host driver.
		files.ctl = nvp.someCtlFile()
	}
	if files.ctl != nil {
		files.ctl.registerMu.RLock()
		defer files.ctl.registerMu.RUnlock()
	}
	for _, fd := range files.devs {
		if fd.gpuIdentity(files.ctl).hasThisUUID(uuid) {
			return nvgpu.NV_OK
		}
	}
	// The host driver first looks for a GPU with the UUID.
	if nvp.hostGPUs(files.ctl, time.Time{}).lacksUUID(uuid) {
		return nvgpu.NV_ERR_GPU_UUID_NOT_FOUND
	}
	refusalLog.Warningf("nvproxy: the process has no open file of the GPU that UVM_REGISTER_GPU names")
	return nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
}

// rmAllocDevice handles the allocation of NV01_DEVICE_0.
func rmAllocDevice(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	if ioctlParams.PAllocParms == 0 {
		if status := fi.deviceAccessStatus(nil); status != nvgpu.NV_OK {
			return 0, rmAllocFailWithStatus(fi, ioctlParams, isNVOS64, status)
		}
		return rmAllocInvoke[nvgpu.NV0080_ALLOC_PARAMETERS](fi, ioctlParams, nil, isNVOS64, addSimpleObjDepParentLocked)
	}
	var allocParams nvgpu.NV0080_ALLOC_PARAMETERS
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}
	// The host driver stores HClientShare and looks the client up when the
	// device first uses its default address space, in
	// deviceInitClientShare() in src/nvidia/src/kernel/gpu/device_share.c.
	// Some host drivers, for example 580.178.04 and 610.57.04, also check
	// the client in the allocation, in _deviceValidateClientShare() in
	// src/nvidia/src/kernel/gpu/device.c, and 590.48.01 does not. The
	// device then shares the address space of that client's device, so
	// the client must be one that the process can use.
	nvp := fi.fd.dev.nvp
	shareH := allocParams.HClientShare
	sharesClient := shareH.Val != nvgpu.NV01_NULL_OBJECT && shareH != ioctlParams.HRoot
	if sharesClient && !fi.checkClients(clientOwned, shareH) {
		return 0, rmAllocFailWithStatus(fi, ioctlParams, isNVOS64, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	// The host driver does not look up HTargetClient. It sends it, with
	// HTargetDevice, to the host of a virtual GPU or to the GPU firmware.
	// See deviceConstruct_IMPL() in src/nvidia/src/kernel/gpu/device.c. The
	// host driver gets these handles only if they name a client that the
	// process can use.
	origTargetClient, origTargetDevice := allocParams.HTargetClient, allocParams.HTargetDevice
	if h := origTargetClient; h.Val != nvgpu.NV01_NULL_OBJECT && h != ioctlParams.HRoot {
		fi.quietCheck = true
		ok := fi.checkClients(clientOwned, h)
		fi.quietCheck = false
		if !ok {
			allocParams.HTargetClient = nvgpu.Handle{}
			allocParams.HTargetDevice = nvgpu.Handle{}
		}
	}
	if status := fi.deviceAccessStatus(&allocParams); status != nvgpu.NV_OK {
		return 0, rmAllocFailWithStatus(fi, ioctlParams, isNVOS64, status)
	}
	var share []clientRef
	// shareFile is the file of the client of the new device.
	var shareFile *frontendFD
	if sharesClient {
		// The client exists while it is locked, so no other client has
		// its handle when the handle is reserved.
		fi.whileLocked = func() {
			shareFile = fi.reqClient.params.fd
			share = append(share, nvp.reserveClient(shareH, shareFile))
		}
		// If the host driver made no device, remove the count while the
		// client is locked. A later client with the handle does not see it.
		fi.afterHost = func(failed bool) {
			if failed || ioctlParams.Status != nvgpu.NV_OK {
				nvp.unreserveClients(share, shareFile)
				share = nil
			}
		}
	}
	recorded := false
	n, err := rmAllocInvoke(fi, ioctlParams, &allocParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV0080_ALLOC_PARAMETERS) {
		saved := *allocParams
		if saved.HTargetClient != ioctlParams.HRoot {
			// The target client can be gone at a restore, and its handle
			// can then be of another client.
			saved.HTargetClient = nvgpu.Handle{}
			saved.HTargetDevice = nvgpu.Handle{}
		}
		o := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, &saved)
		o.otherClients = share
		o.reservesClients = len(share) != 0
		// objAdd does not record an object that has no handle.
		recorded = ioctlParams.HObjectNew.Val != nvgpu.NV01_NULL_OBJECT
		nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, o, ioctlParams.HObjectParent)
	})
	fi.whileLocked, fi.afterHost = nil, nil
	if !recorded {
		// No device holds the counts.
		nvp.unreserveClients(share, shareFile)
	}
	allocParams.HTargetClient, allocParams.HTargetDevice = origTargetClient, origTargetDevice
	if err != nil {
		return n, err
	}
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}
