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

package nvconf

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
)

// GPUATSCapabilities reports, by GPU minor, whether the host driver says the
// GPU is ATS-capable. The UVM driver reads the same value.
//
// ctlFD must be a freshly opened /dev/nvidiactl. The caller must close it
// afterward, which frees the temporary RM client and children allocated here.
// The caller must also keep a host FD open for each queried GPU until this
// returns, because the driver checks it before allocating the device.
func GPUATSCapabilities(ctlFD int, minors []uint32, driverVersion DriverVersion) (map[uint32]bool, error) {
	if len(minors) == 0 {
		return nil, nil
	}
	listSize := gpuInfoListSize(driverVersion)

	var cards [nvgpu.NV_MAX_DEVICES]nvgpu.IoctlCardInfo
	if err := hostGPUIoctl(ctlFD, nvgpu.NV_ESC_CARD_INFO, unsafe.Pointer(&cards), unsafe.Sizeof(cards)); err != nil {
		return nil, fmt.Errorf("NV_ESC_CARD_INFO: %w", err)
	}
	cardByMinor := make(map[uint32]nvgpu.IoctlCardInfo)
	for _, card := range cards {
		if card.Valid != 0 {
			cardByMinor[card.MinorNumber] = card
		}
	}
	var selected []nvgpu.IoctlCardInfo
	seen := make(map[uint32]struct{})
	for _, minor := range minors {
		if _, ok := seen[minor]; ok {
			continue
		}
		card, ok := cardByMinor[minor]
		if !ok {
			return nil, fmt.Errorf("GPU minor %d is exposed but missing from NV_ESC_CARD_INFO", minor)
		}
		seen[minor] = struct{}{}
		selected = append(selected, card)
	}

	var root nvgpu.NVOS64_PARAMETERS
	if err := hostGPUIoctl(ctlFD, nvgpu.NV_ESC_RM_ALLOC, unsafe.Pointer(&root), unsafe.Sizeof(root)); err != nil {
		return nil, fmt.Errorf("allocate GPU ATS query client: %w", err)
	}
	if root.Status != nvgpu.NV_OK {
		return nil, fmt.Errorf("allocate GPU ATS query client: status=%#x", root.Status)
	}
	client := root.HObjectNew

	capable := make(map[uint32]bool, len(selected))
	for i, card := range selected {
		id := nvgpu.NV0000_CTRL_GPU_GET_ID_INFO_PARAMS{GpuID: card.GPUID}
		if err := hostGPUControl(ctlFD, client, client, nvgpu.NV0000_CTRL_CMD_GPU_GET_ID_INFO, uintptr(unsafe.Pointer(&id)), unsafe.Sizeof(id)); err != nil {
			return nil, fmt.Errorf("query GPU minor %d device instance: %w", card.MinorNumber, err)
		}
		device := nvgpu.Handle{Val: uint32(2*i + 1)}
		subdevice := nvgpu.Handle{Val: uint32(2*i + 2)}
		deviceParams := nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: id.DeviceInstance}
		if err := hostGPUAlloc(ctlFD, client, client, device, nvgpu.NV01_DEVICE_0, uintptr(unsafe.Pointer(&deviceParams)), unsafe.Sizeof(deviceParams)); err != nil {
			return nil, fmt.Errorf("allocate GPU minor %d device: %w", card.MinorNumber, err)
		}
		subdeviceParams := nvgpu.NV2080_ALLOC_PARAMETERS{SubDeviceID: id.SubDeviceInstance}
		if err := hostGPUAlloc(ctlFD, client, device, subdevice, nvgpu.NV20_SUBDEVICE_0, uintptr(unsafe.Pointer(&subdeviceParams)), unsafe.Sizeof(subdeviceParams)); err != nil {
			return nil, fmt.Errorf("allocate GPU minor %d subdevice: %w", card.MinorNumber, err)
		}
		var info gpuGetInfoV2Params
		info.ListSize = 1
		info.List[0].Index = nvgpu.NV2080_CTRL_GPU_INFO_INDEX_GPU_ATS_CAPABILITY
		// RM rejects any size but its own sizeof, so size the list for this
		// driver version.
		size := unsafe.Offsetof(info.List) + uintptr(listSize)*unsafe.Sizeof(info.List[0])
		if err := hostGPUControl(ctlFD, client, subdevice, nvgpu.NV2080_CTRL_CMD_GPU_GET_INFO_V2, uintptr(unsafe.Pointer(&info)), size); err != nil {
			return nil, fmt.Errorf("query GPU minor %d ATS capability: %w", card.MinorNumber, err)
		}
		capable[card.MinorNumber] = info.List[0].Data == nvgpu.NV2080_CTRL_GPU_INFO_INDEX_GPU_ATS_CAPABILITY_YES
	}
	return capable, nil
}

// gpuGetInfoV2Params is NV2080_CTRL_GPU_GET_INFO_V2_PARAMS with room for the
// longest list in gpuInfoListSize.
type gpuGetInfoV2Params struct {
	ListSize uint32
	List     [0x49]nvgpu.NV2080_CTRL_GPU_INFO
}

// gpuInfoListSize returns NV2080_CTRL_GPU_INFO_MAX_LIST_SIZE for a driver
// version. If a new driver changes the size, add it here, or
// GPUATSCapabilities fails on that driver.
func gpuInfoListSize(v DriverVersion) uint32 {
	switch {
	case !v.IsGreaterThan(NewDriverVersion(545, 23, 5)):
		return 0x40
	case !v.IsGreaterThan(NewDriverVersion(575, 51, 1)):
		return 0x41
	case !v.IsGreaterThan(NewDriverVersion(580, 65, 5)):
		return 0x42
	case !v.IsGreaterThan(NewDriverVersion(610, 43, 1)):
		return 0x46
	case !v.IsGreaterThan(NewDriverVersion(620, 70, 5)):
		return 0x48
	default:
		return 0x49
	}
}

func hostGPUIoctl(fd int, nr uint32, params unsafe.Pointer, size uintptr) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(linux.IOWR(nvgpu.NV_IOCTL_MAGIC, nr, uint32(size))), uintptr(params)); errno != 0 {
		return errno
	}
	return nil
}

// Parameters stored in a P64 must escape the Go stack before the ioctl helper
// can grow it. uintptrescapes also keeps the target alive throughout this call.
//
//go:uintptrescapes
func hostGPUControl(fd int, client, object nvgpu.Handle, cmd uint32, params uintptr, size uintptr) error {
	ctrl := nvgpu.NVOS54_PARAMETERS{
		HClient:    client,
		HObject:    object,
		Cmd:        cmd,
		Params:     nvgpu.P64(params),
		ParamsSize: uint32(size),
	}
	if err := hostGPUIoctl(fd, nvgpu.NV_ESC_RM_CONTROL, unsafe.Pointer(&ctrl), unsafe.Sizeof(ctrl)); err != nil {
		return err
	}
	if ctrl.Status != nvgpu.NV_OK {
		return fmt.Errorf("control %#x: status=%#x", cmd, ctrl.Status)
	}
	return nil
}

//go:uintptrescapes
func hostGPUAlloc(fd int, client, parent, object nvgpu.Handle, class nvgpu.ClassID, params uintptr, size uintptr) error {
	alloc := nvgpu.NVOS64_PARAMETERS{
		HRoot:         client,
		HObjectParent: parent,
		HObjectNew:    object,
		HClass:        class,
		PAllocParms:   nvgpu.P64(params),
		ParamsSize:    uint32(size),
	}
	if err := hostGPUIoctl(fd, nvgpu.NV_ESC_RM_ALLOC, unsafe.Pointer(&alloc), unsafe.Sizeof(alloc)); err != nil {
		return err
	}
	if alloc.Status != nvgpu.NV_OK {
		return fmt.Errorf("allocate class %#x: status=%#x", class, alloc.Status)
	}
	return nil
}
