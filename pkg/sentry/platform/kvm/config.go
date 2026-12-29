// Copyright 2025 The gVisor Authors.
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

//go:build !false
// +build !false

package kvm

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/timing"
)

// Config sets configuration options for each platform instance.
type Config struct {
	// ApplicationCores is the same parameter passed into
	// kernel.InitKernelArgs. It is necessary to forward it to KVM in order
	// to initialize the correct amount of vCPUs.
	ApplicationCores int

	// UseCPUNums use KVM vCPU numbers as CPU numbers in the sentry.
	// This is necessary to support features like RSEQ and CPU preemption detection.
	UseCPUNums bool

	// MaxVCPUs is the maximum total number of vCPUs the platform instance will
	// create, including reserved page-table vCPUs (for example, MaxVCPUs: 4
	// allocates 3 user vCPUs and 1 reserved vCPU; MaxVCPUs < 2 leaves no
	// reserved vCPU and logs a warning). When non-zero, MaxVCPUs overrides
	// ApplicationCores and is clamped to the host KVM vCPU limit. If MaxVCPUs
	// is 0, the platform chooses a default based on GOMAXPROCS and
	// ApplicationCores.
	MaxVCPUs int

	// StartupTimer is used to track KVM initialization milestones.
	StartupTimer *timing.Timer

	// ParkFD records the VM FD. May be nil. See `platform.Options.ParkFD`.
	ParkFD func(hostFD int)

	// TSCOffset is the offset to apply to the guest TSC.
	TSCOffset uint64
}

func (m *machine) applyConfig(config *Config) error {
	if config.MaxVCPUs < 0 {
		return fmt.Errorf("invalid Config.MaxVCPUs: %d", config.MaxVCPUs)
	}
	m.maxVCPUs = config.MaxVCPUs
	return nil
}
