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

package kernel

import "gvisor.dev/gvisor/pkg/context"

// BackingIOOperation distinguishes independent read and write rates.
type BackingIOOperation int

const (
	BackingRead BackingIOOperation = iota
	BackingWrite
)

// BackingIOStats is the actual work performed while holding one admission.
type BackingIOStats struct {
	ReadBytes, WriteBytes uint64
	Reads, Writes         uint64
}

// BackingIOGrant stages a retry without holding a device slot across lock
// acquisition. Each Dispatch must be paired with Complete around one backing
// transfer. Release ends the attempt even if it needed no transfers.
type BackingIOGrant interface {
	Dispatch(ctx context.Context, bytes, ops uint64)
	Complete(transfer BackingIOStats)
	Release()
}

// BackingIOController schedules transfers against the same guest device
// identity and group as CgroupIOAccountant.
type BackingIOController interface {
	CgroupIOAccountant
	ControlsIO(minor uint32) bool
	AcquireIO(ctx context.Context, minor uint32, op BackingIOOperation, bytes uint64) (BackingIOGrant, error)
}
