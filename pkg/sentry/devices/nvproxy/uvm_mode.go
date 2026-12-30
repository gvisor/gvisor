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

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/devutil"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// UseApplicationMMUVM selects the UVM mode for the GPUs exposed to a container.
// Call it during device setup, before any application UVM FDs are opened. The
// driver queries use temporary host FDs, independent of application RM clients.
// driverVersion is the NVIDIA driver ABI version configured for the sandbox.
func UseApplicationMMUVM(ctx context.Context, devClient *devutil.GoferClient, minors []uint32, caps nvconf.DriverCaps, driverVersion nvconf.DriverVersion) (bool, error) {
	if runtime.GOARCH != "arm64" || len(minors) == 0 || caps&compUtil == 0 {
		return false, nil
	}
	if devClient == nil {
		return false, fmt.Errorf("nvproxy: device gofer is unavailable for UVM mode selection")
	}
	ctlFD, err := devClient.OpenAt(ctx, "nvidiactl", unix.O_RDONLY)
	if err != nil {
		return false, fmt.Errorf("nvproxy: open nvidiactl for UVM mode selection: %w", err)
	}
	// Closing the fresh control FD frees the temporary RM client and children.
	defer unix.Close(ctlFD)
	for _, minor := range minors {
		fd, err := devClient.OpenAt(ctx, fmt.Sprintf("nvidia%d", minor), unix.O_RDONLY)
		if err != nil {
			return false, fmt.Errorf("nvproxy: open GPU %d for UVM mode selection: %w", minor, err)
		}
		// The driver requires these FDs to stay open during device allocation.
		defer unix.Close(fd)
	}
	ats, err := nvconf.GPUATSCapabilities(ctlFD, minors, driverVersion)
	if err != nil {
		return false, fmt.Errorf("nvproxy: query GPU ATS capability for UVM mode selection: %w", err)
	}
	return applicationMMUVMForGPUs(ats, driverVersion)
}

// applicationMMUVMForGPUs selects application-mm UVM if any GPU uses ATS.
// ATS (Address Translation Services) translates GPU accesses through the
// application's page tables. UVM can reach those tables only from an FD
// associated with the application's mm.
func applicationMMUVMForGPUs(ats map[uint32]bool, driverVersion nvconf.DriverVersion) (bool, error) {
	for _, capable := range ats {
		if !capable {
			continue
		}
		// Only the V550 preferred-location handler translates application
		// addresses. nvproxy cannot use application-mm UVM with older driver
		// ABIs, and falling back to the legacy mode would disable the mm
		// association required for ATS on these GPUs.
		minDriverVersion := nvconf.NewDriverVersion(550, 40, 7)
		if !driverVersion.Equals(minDriverVersion) && !driverVersion.IsGreaterThan(minDriverVersion) {
			return false, fmt.Errorf("nvproxy: GPU requiring application-mm UVM needs NVIDIA driver %v or later, got %v", minDriverVersion, driverVersion)
		}
		return true, nil
	}
	return false, nil
}

// SetContainerUVMMode records a mode selected during device setup. Each UVM FD
// keeps the mode of its opening container even if passed to another container.
func SetContainerUVMMode(vfsObj *vfs.VirtualFilesystem, containerName string, applicationMM bool) {
	nvp := nvproxyFromVFS(vfsObj)
	if nvp == nil {
		panic("nvproxy: setting UVM mode before device registration")
	}
	nvp.fdsMu.Lock()
	defer nvp.fdsMu.Unlock()
	nvp.containerUVMModes[containerName] = applicationMM
}
