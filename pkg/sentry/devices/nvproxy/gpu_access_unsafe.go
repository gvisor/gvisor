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
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
)

// hostClient is a client of nvproxy on a host file of the control device.
// nvproxy does not record it, so no application can name it.
type hostClient struct {
	hostFD int32
	handle nvgpu.Handle
}

// newHostClient allocates a client on the host file hostFD. The host driver
// chooses the handle if clientH is the null handle.
//
// Precondition: As for hostGPUsFromHost, if clientH is the null handle.
func newHostClient(hostFD int32, clientH nvgpu.Handle) (hostClient, error) {
	ioctlParams := nvgpu.NVOS64_PARAMETERS{HRoot: clientH}
	if _, errno := hostIoctl(hostFD, frontendIoctlCmd(nvgpu.NV_ESC_RM_ALLOC, nvgpu.SizeofNVOS64Parameters), &ioctlParams); errno != 0 {
		return hostClient{}, fmt.Errorf("allocation of a client: %w", errno)
	}
	if ioctlParams.Status != nvgpu.NV_OK {
		return hostClient{}, fmt.Errorf("allocation of a client: status %#x", ioctlParams.Status)
	}
	c := hostClient{hostFD: hostFD, handle: ioctlParams.HObjectNew}
	if clientH.Val != nvgpu.NV01_NULL_OBJECT && c.handle != clientH {
		c.free()
		return hostClient{}, fmt.Errorf("allocation of a client: handle %v, not %v", c.handle, clientH)
	}
	return c, nil
}

// free frees the client.
func (c hostClient) free() {
	if status, err := rmFreeClientOnHost(c.hostFD, c.handle); err != nil || status != nvgpu.NV_OK {
		noticeLog.Warningf("nvproxy: failed to free the client %v of nvproxy: status=%#x, err=%v", c.handle, status, err)
	}
}

// hostClientControl issues the control command cmd on the client c.
func hostClientControl[Params any](c hostClient, cmd uint32, params *Params) error {
	// The host driver reads params through a pointer that the garbage
	// collector does not see.
	var pinner runtime.Pinner
	pinner.Pin(params)
	defer pinner.Unpin()
	ioctlParams := nvgpu.NVOS54_PARAMETERS{
		HClient:    c.handle,
		HObject:    c.handle,
		Cmd:        cmd,
		Params:     p64FromPtr(unsafe.Pointer(params)),
		ParamsSize: uint32(unsafe.Sizeof(*params)),
	}
	if _, errno := hostIoctl(c.hostFD, frontendIoctlCmd(nvgpu.NV_ESC_RM_CONTROL, nvgpu.SizeofNVOS54Parameters), &ioctlParams); errno != 0 {
		return fmt.Errorf("control command %#x: %w", cmd, errno)
	}
	if ioctlParams.Status != nvgpu.NV_OK {
		return fmt.Errorf("control command %#x: status %#x", cmd, ioctlParams.Status)
	}
	return nil
}

// hostGPU is what the host driver gives for one of its GPUs.
type hostGPU struct {
	// minor is the minor number of the device node of the GPU.
	minor uint32
	// attached is true if the GPU has a device instance.
	attached bool
	// deviceInstance is the device instance, if attached is true.
	deviceInstance uint32
	// hasUUID is true if the host driver gave a UUID for the GPU.
	hasUUID bool
	// uuid is the UUID in the binary SHA-1 format, if hasUUID is true.
	uuid nvgpu.NvUUID
}

// hostFileMinor returns the minor number of the device node of the host
// file hostFD.
func hostFileMinor(hostFD int32) (uint32, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(hostFD), &stat); err != nil {
		return 0, fmt.Errorf("fstat: %w", err)
	}
	return unix.Minor(uint64(stat.Rdev)), nil
}

// hostGPUsFromHost asks the host driver for its GPUs. ctlHostFD is a host
// file of the control device. The requests do not use a GPU.
//
// Precondition: The registerMu of the file of ctlHostFD must be locked. An
// NV_ESC_REGISTER_FD on that file would make the host driver refuse to free
// the client that nvproxy allocates on it.
func hostGPUsFromHost(ctlHostFD int32) ([]hostGPU, error) {
	var cardInfos [nvgpu.NV_MAX_DEVICES]nvgpu.IoctlCardInfo
	if _, errno := hostIoctl(ctlHostFD, frontendIoctlCmd(nvgpu.NV_ESC_CARD_INFO, uint32(unsafe.Sizeof(cardInfos))), &cardInfos); errno != 0 {
		return nil, fmt.Errorf("NV_ESC_CARD_INFO: %w", errno)
	}
	client, err := newHostClient(ctlHostFD, nvgpu.Handle{})
	if err != nil {
		return nil, err
	}
	defer client.free()
	var gpus []hostGPU
	for i := range cardInfos {
		if cardInfos[i].Valid == 0 {
			continue
		}
		gpu := hostGPU{minor: cardInfos[i].MinorNumber}
		// GPU ID => device instance. The control command fails for a GPU
		// that is not attached.
		idInfo := nvgpu.NV0000_CTRL_GPU_GET_ID_INFO_PARAMS{
			GpuID: cardInfos[i].GPUID,
		}
		if err := hostClientControl(client, nvgpu.NV0000_CTRL_CMD_GPU_GET_ID_INFO, &idInfo); err == nil {
			gpu.attached = true
			gpu.deviceInstance = idInfo.DeviceInstance
		}
		// GPU ID => UUID. The host driver can have a GPU that it gives no
		// UUID for.
		uuidParams := nvgpu.NV0000_CTRL_GPU_GET_UUID_FROM_GPU_ID_PARAMS{
			GPUID: cardInfos[i].GPUID,
			Flags: nvgpu.NV0000_CTRL_CMD_GPU_GET_UUID_FROM_GPU_ID_FLAGS_FORMAT_BINARY,
		}
		if err := hostClientControl(client, nvgpu.NV0000_CTRL_CMD_GPU_GET_UUID_FROM_GPU_ID, &uuidParams); err == nil {
			n := copy(gpu.uuid[:], uuidParams.GPUUUID[:])
			gpu.hasUUID = uuidParams.UUIDStrLen == uint32(n)
		}
		gpus = append(gpus, gpu)
	}
	return gpus, nil
}
