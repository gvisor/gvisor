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
	"fmt"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fdnotifier"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// uvmDevice implements vfs.Device for /dev/nvidia-uvm.
//
// +stateify savable
type uvmDevice struct {
	nvp *nvproxy
}

// Open implements vfs.Device.Open.
func (dev *uvmDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &uvmFD{
		dev: dev,
	}
	var err error
	fd.hostFD, fd.containerName, err = openHostDevFile(ctx, "nvidia-uvm", dev.nvp.useDevGofer, opts.Flags)
	if err != nil {
		return nil, err
	}
	if err := fdnotifier.AddFD(fd.hostFD, &fd.queue); err != nil {
		unix.Close(int(fd.hostFD))
		return nil, err
	}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		fdnotifier.RemoveFD(fd.hostFD)
		unix.Close(int(fd.hostFD))
		return nil, err
	}
	fd.memmapFile.SetFD(int(fd.hostFD))
	fd.memmapFile.RequireAddrEqualsFileOffset()
	return &fd.vfsfd, nil
}

// uvmFD implements vfs.FileDescriptionImpl for /dev/nvidia-uvm.
//
// +stateify savable
type uvmFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	memmap.MappableNoTrackMappings
	memmap.MappableNoHugepages

	dev           *uvmDevice
	containerName string
	hostFD        int32
	memmapFile    uvmFDMemmapFile

	queue waiter.Queue

	// multiProcessSharingAdded is true if the host VA space of this FD is in
	// multi-process sharing mode only because uvmInitialize added
	// UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE to the flags that the
	// application passed to UVM_INITIALIZE.
	multiProcessSharingAdded atomicbitops.Bool `state:"nosave"`
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *uvmFD) Release(context.Context) {
	fdnotifier.RemoveFD(fd.hostFD)
	fd.queue.Notify(waiter.EventHUp)
	fd.memmapFile.MappableRelease()
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *uvmFD) EventRegister(e *waiter.Entry) error {
	fd.queue.EventRegister(e)
	if err := fdnotifier.UpdateFD(fd.hostFD); err != nil {
		fd.queue.EventUnregister(e)
		return err
	}
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *uvmFD) EventUnregister(e *waiter.Entry) {
	fd.queue.EventUnregister(e)
	if err := fdnotifier.UpdateFD(fd.hostFD); err != nil {
		panic(fmt.Sprint("UpdateFD:", err))
	}
}

// Readiness implements waiter.Waitable.Readiness.
func (fd *uvmFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	return fdnotifier.NonBlockingPoll(fd.hostFD, mask)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *uvmFD) Epollable() bool {
	return true
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
func (fd *uvmFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	return uvmIoctl(ctx, fd.dev.nvp, fd.hostFD, fd, nil /* toolsFD */, args)
}

func uvmIoctl(ctx context.Context, nvp *nvproxy, hostFD int32, fd *uvmFD, toolsFD *uvmToolsFD, args arch.SyscallArguments) (uintptr, error) {
	cmd := args[1].Uint()
	argPtr := args[2].Pointer()

	t := kernel.TaskFromContext(ctx)
	if t == nil {
		panic("Ioctl should be called from a task context")
	}

	if ctx.IsLogging(log.Debug) {
		ctx.Debugf("nvproxy: uvm ioctl %d = %#x", cmd, cmd)
	}

	ui := uvmIoctlState{
		nvp:             nvp,
		hostFD:          hostFD,
		fd:              fd,
		toolsFD:         toolsFD,
		ctx:             ctx,
		t:               t,
		cmd:             cmd,
		ioctlParamsAddr: argPtr,
	}
	result, err := nvp.abi.uvmIoctl[cmd].handle(&ui)
	if err != nil {
		if handleErr, ok := err.(*errHandler); ok {
			ctx.Warningf("nvproxy: %v for uvm ioctl %d = %#x", handleErr, cmd, cmd)
			return 0, linuxerr.EINVAL
		}
	}
	return result, err
}

// IsNvidiaDeviceFD implements NvidiaDeviceFD.IsNvidiaDeviceFD.
func (fd *uvmFD) IsNvidiaDeviceFD() {}

// uvmIoctlState holds the state of a call to uvmIoctl().
type uvmIoctlState struct {
	nvp    *nvproxy
	hostFD int32
	cmd    uint32
	// fd is the /dev/nvidia-uvm FD the ioctl was issued on, or nil if it was
	// issued on /dev/nvidia-uvm-tools.
	fd *uvmFD
	// toolsFD is the /dev/nvidia-uvm-tools FD the ioctl was issued on, or
	// nil if it was issued on /dev/nvidia-uvm.
	toolsFD         *uvmToolsFD
	ctx             context.Context
	t               *kernel.Task
	ioctlParamsAddr hostarch.Addr
}

func uvmIoctlNoParams(ui *uvmIoctlState) (uintptr, error) {
	n, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(ui.hostFD), uintptr(ui.cmd), 0 /* params */)
	if errno != 0 {
		return n, errno
	}
	return n, nil
}

func uvmIoctlSimple[Params any, PtrParams hasStatusPtr[Params]](ui *uvmIoctlState) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if _, err := ioctlParams.CopyIn(ui.t, ui.ioctlParamsAddr); err != nil {
		return 0, err
	}
	n, err := uvmIoctlInvoke(ui, ioctlParams)
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func uvmInitialize(ui *uvmIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.UVM_INITIALIZE_PARAMS
	if _, err := ioctlParams.CopyIn(ui.t, ui.ioctlParamsAddr); err != nil {
		return 0, err
	}
	origFlags := ioctlParams.Flags
	// This is necessary to share the host UVM FD between sentry and
	// application processes.
	ioctlParams.Flags = ioctlParams.Flags | nvgpu.UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE
	n, err := uvmIoctlInvoke(ui, &ioctlParams)
	// Only expose the MULTI_PROCESS_SHARING_MODE flag if it was already present.
	ioctlParams.Flags &^= ^origFlags & nvgpu.UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE
	if err != nil {
		return n, err
	}
	if ioctlParams.RMStatus == nvgpu.NV_OK && ui.fd != nil {
		ui.fd.multiProcessSharingAdded.Store(origFlags&nvgpu.UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE == 0)
	}
	if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func uvmMMInitialize(ui *uvmIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.UVM_MM_INITIALIZE_PARAMS
	if _, err := ioctlParams.CopyIn(ui.t, ui.ioctlParamsAddr); err != nil {
		return 0, err
	}

	uvmFileGeneric, _ := ui.t.FDTable().Get(ioctlParams.UvmFD)
	if uvmFileGeneric == nil {
		return 0, uvmFailWithStatus(ui, &ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
	}
	defer uvmFileGeneric.DecRef(ui.ctx)
	uvmFile, ok := uvmFileGeneric.Impl().(*uvmFD)
	if !ok {
		return 0, uvmFailWithStatus(ui, &ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
	}

	origFD := ioctlParams.UvmFD
	ioctlParams.UvmFD = uvmFile.hostFD
	n, err := uvmIoctlInvoke(ui, &ioctlParams)
	ioctlParams.UvmFD = origFD
	if err != nil {
		return n, err
	}
	// If the host VA space is in multi-process sharing mode only because
	// uvmInitialize added the flag, the host driver returns
	// NV_WARN_NOTHING_TO_DO. Return NV_OK instead, as the driver does by
	// default for the first UVM_MM_INITIALIZE on a VA space without this mode.
	if ioctlParams.RMStatus == nvgpu.NV_WARN_NOTHING_TO_DO && uvmFile.multiProcessSharingAdded.Load() {
		ioctlParams.RMStatus = nvgpu.NV_OK
	}
	if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// uvmIoctlHasFrontendFD handles an ioctl whose parameters have the file
// descriptor of a frontend device, the handle of a client and the handle of
// an object of that client. The host driver does not check the client
// against a file. It duplicates the object for itself, and requires that
// the object gives the right to duplicate it to the process of the request.
// See the uses of NV04_DUP_HANDLE_FLAGS_REJECT_KERNEL_DUP_PRIVILEGE in
// src/nvidia/src/kernel/rmapi/nv_gpu_ops.c.
func uvmIoctlHasFrontendFD[Params any, PtrParams hasFrontendFDSharedObjectAndStatusPtr[Params]](ui *uvmIoctlState) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if _, err := ioctlParams.CopyIn(ui.t, ui.ioctlParamsAddr); err != nil {
		return 0, err
	}
	return uvmIoctlHasFrontendFDParams(ui, ioctlParams)
}

// uvmIoctlHasFrontendFDParams is uvmIoctlHasFrontendFD for parameters that
// are already copied in.
func uvmIoctlHasFrontendFDParams[Params any, PtrParams hasFrontendFDSharedObjectAndStatusPtr[Params]](ui *uvmIoctlState, ioctlParams PtrParams) (uintptr, error) {
	// The handle is null when the request does not name a client. For a
	// request that names an object, objsMu of the client stays locked
	// during the request to the host driver. The object and its share
	// policies thus stay those of the check, and the host driver cannot
	// free the client. Only a process that has the right to duplicate the
	// object holds the lock for that time. Other requests for the client
	// wait. For a request that names no object, only freeMu of the client
	// is locked, so that the host driver does not free the client.
	unlock := func() {}
	if clientH := ioctlParams.GetClient(); clientH.Val != nvgpu.NV01_NULL_OBJECT {
		if h, _ := ioctlParams.SharedObject(); h.Val == nvgpu.NV01_NULL_OBJECT {
			unlockFree, ok := ui.nvp.lockClients([]clientCheck{{handle: clientH, use: clientKnown}})
			if !ok {
				refusalLog.Warningf("nvproxy: UVM ioctl %#x names the unknown client %v", ui.cmd, clientH)
				return 0, uvmFailWithStatus(ui, ioctlParams, uvmUnknownClientStatus(ui.cmd))
			}
			unlock = unlockFree
		} else {
			client, unlockObjs := ui.nvp.getClientWithLock(ui.ctx, clientH)
			if client == nil {
				return 0, uvmFailWithStatus(ui, ioctlParams, uvmUnknownClientStatus(ui.cmd))
			}
			if !client.sharesRightWithHost(ioctlParams, identityOf(ui.t)) {
				unlockObjs()
				refusalLog.Warningf("nvproxy: the process has no right to duplicate an object of the client %v for UVM ioctl %#x", clientH, ui.cmd)
				return 0, uvmFailWithStatus(ui, ioctlParams, nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS)
			}
			unlock = unlockObjs
		}
	}

	origFD := ioctlParams.GetFrontendFD()
	if origFD < 0 {
		n, err := uvmIoctlInvoke(ui, ioctlParams)
		unlock()
		if err != nil {
			return n, err
		}
		if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
			return n, err
		}
		return n, nil
	}

	ctlFileGeneric, _ := ui.t.FDTable().Get(origFD)
	if ctlFileGeneric == nil {
		unlock()
		return 0, linuxerr.EINVAL
	}
	// The file is released after unlock: its release can free clients.
	defer ctlFileGeneric.DecRef(ui.ctx)
	ctlFile, ok := ctlFileGeneric.Impl().(*frontendFD)
	if !ok {
		unlock()
		return 0, linuxerr.EINVAL
	}

	ioctlParams.SetFrontendFD(ctlFile.hostFD)
	n, err := uvmIoctlInvoke(ui, ioctlParams)
	unlock()
	ioctlParams.SetFrontendFD(origFD)
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(ui.t, ui.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// uvmUnknownClientStatus returns the status that the host driver gives to
// the UVM ioctl cmd for a client that does not exist. See
// nvGpuOpsRetainChannel(), nvGpuOpsGetMemoryByHandle() and
// nvGpuOpsDupAddressSpace() in src/nvidia/src/kernel/rmapi/nv_gpu_ops.c.
func uvmUnknownClientStatus(cmd uint32) uint32 {
	switch cmd {
	case nvgpu.UVM_REGISTER_CHANNEL, nvgpu.UVM_MAP_EXTERNAL_ALLOCATION:
		return nvgpu.NV_ERR_INVALID_OBJECT_HANDLE
	default:
		return nvgpu.NV_ERR_INVALID_CLIENT
	}
}

// uvmRegisterGPU handles UVM_REGISTER_GPU. The host driver registers a GPU
// only for a process that has an open file of its device node.
func uvmRegisterGPU(ui *uvmIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.UVM_REGISTER_GPU_PARAMS
	if _, err := ioctlParams.CopyIn(ui.t, ui.ioctlParamsAddr); err != nil {
		return 0, err
	}
	if status := ui.nvp.uuidAccessStatus(ui.ctx, ui.t.FDTable(), ioctlParams.GPUUUID); status != nvgpu.NV_OK {
		return 0, uvmFailWithStatus(ui, &ioctlParams, status)
	}
	return uvmIoctlHasFrontendFDParams(ui, &ioctlParams)
}

func uvmFailWithStatus[Params any, PtrParams hasStatusPtr[Params]](ui *uvmIoctlState, ioctlParams PtrParams, status uint32) error {
	return failWithStatus(ui.ctx, ui.t, ui.ioctlParamsAddr, ioctlParams, status)
}
