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

// Package nvgpu tracks the ABI of the Nvidia GPU Linux kernel driver:
// https://github.com/NVIDIA/open-gpu-kernel-modules
package nvgpu

import (
	"fmt"
	"structs"
)

// Device numbers.
const (
	// From kernel-open/common/inc/nv-chardev-numbers.h:
	NV_MAJOR_DEVICE_NUMBER                = 195
	NV_MINOR_DEVICE_NUMBER_REGULAR_MAX    = 247
	NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE = 255

	// From kernel-open/nvidia-uvm/uvm_common.h:
	NVIDIA_UVM_PRIMARY_MINOR_NUMBER = 0
	NVIDIA_UVM_TOOLS_MINOR_NUMBER   = 1

	// From kernel-open/nvidia/nv-caps.c:
	NV_CAP_DRV_MINOR_COUNT = 8192
)

// Handle is NvHandle, from src/common/sdk/nvidia/inc/nvtypes.h.
//
// +marshal
// +stateify savable
type Handle struct {
	_   structs.HostLayout
	Val uint32
}

// String implements fmt.Stringer.String.
func (h Handle) String() string {
	return fmt.Sprintf("%#x", h.Val)
}

// P64 is NvP64, from src/common/sdk/nvidia/inc/nvtypes.h.
//
// +marshal
type P64 uint64

// From src/common/sdk/nvidia/inc/nvlimits.h:
const (
	NV_MAX_DEVICES    = 32
	NV_MAX_SUBDEVICES = 8
)

// From src/common/sdk/nvidia/inc/alloc/alloc_channel.h.
const (
	CC_CHAN_ALLOC_IV_SIZE_DWORD    = 3
	CC_CHAN_ALLOC_NONCE_SIZE_DWORD = 8
)

// RS_ACCESS_MASK is RS_ACCESS_MASK, from
// src/common/sdk/nvidia/inc/rs_access.h.
//
// +marshal
// +stateify savable
type RS_ACCESS_MASK struct {
	_     structs.HostLayout
	Limbs [SDK_RS_ACCESS_MAX_LIMBS]uint32 // RsAccessLimb
}

const SDK_RS_ACCESS_MAX_LIMBS = 1

// RS_SHARE_POLICY is RS_SHARE_POLICY, from
// src/common/sdk/nvidia/inc/rs_access.h.
//
// +marshal
type RS_SHARE_POLICY struct {
	_          structs.HostLayout
	Target     uint32
	AccessMask RS_ACCESS_MASK
	Type       uint16
	Action     uint8
	Pad        [1]byte
}

// Values of RS_SHARE_POLICY.Type, from
// src/common/sdk/nvidia/inc/rs_access.h. RS_SHARE_POLICY.Target is the
// handle of a client only for RS_SHARE_TYPE_CLIENT.
const (
	RS_SHARE_TYPE_NONE              = 0
	RS_SHARE_TYPE_ALL               = 1
	RS_SHARE_TYPE_OS_SECURITY_TOKEN = 2
	RS_SHARE_TYPE_CLIENT            = 3
	RS_SHARE_TYPE_PID               = 4
	RS_SHARE_TYPE_SMC_PARTITION     = 5
	RS_SHARE_TYPE_GPU               = 6
	RS_SHARE_TYPE_FM_CLIENT         = 7
)

// Flags in RS_SHARE_POLICY.Action, from
// src/common/sdk/nvidia/inc/rs_access.h.
const (
	RS_SHARE_ACTION_FLAG_REVOKE  = 1 << 0
	RS_SHARE_ACTION_FLAG_REQUIRE = 1 << 1
	RS_SHARE_ACTION_FLAG_COMPOSE = 1 << 2
)

// Access rights, from src/common/sdk/nvidia/inc/rs_access.h. Each is the
// index of a bit in RS_ACCESS_MASK.
const (
	RS_ACCESS_DUP_OBJECT = 0
	RS_ACCESS_NICE       = 1
	RS_ACCESS_DEBUG      = 2
	RS_ACCESS_PERFMON    = 3
)

// OtherClients implements HasOtherClients.OtherClients. It returns the
// handle of the client that p shares with or revokes the access of, if p
// names a client.
func (p *RS_SHARE_POLICY) OtherClients() []Handle {
	if p.Type != RS_SHARE_TYPE_CLIENT {
		return nil
	}
	return []Handle{{Val: p.Target}}
}

// NvUUID is defined in src/common/inc/nvCpuUuid.h.
//
// +marshal
type NvUUID [16]uint8

// HasStatus is an interface for parameter structs that have a Status field.
type HasStatus interface {
	GetStatus() uint32
	SetStatus(status uint32)
}
