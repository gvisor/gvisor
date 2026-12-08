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
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"gvisor.dev/gvisor/pkg/log"
)

// HostSettings contains properties of the host Nvidia driver that must be
// observed before filter installation, or entering a chroot or pivot_root.
type HostSettings struct {
	// ProcDriverNvidiaParams is the contents of /proc/driver/nvidia/params.
	ProcDriverNvidiaParams string

	// NVCaps are the nvcaps of the host driver that the containers of the
	// sandbox may have, which HostSettingsOptions selects.
	NVCaps []NVCap
}

// HostSettingsOptions holds arguments to GetHostSettings.
type HostSettingsOptions struct {
	// DriverCaps are the driver capabilities that the sandbox may have.
	// The returned HostSettings has the nvcaps that they allow.
	DriverCaps DriverCaps

	// If WantMIGNVCaps is true, the returned HostSettings has the
	// nvcaps that grant access to the host's MIG GPU instances and
	// compute instances.
	WantMIGNVCaps bool

	// If SelectMIGDevices is true, the MIG nvcaps that WantMIGNVCaps asks
	// for are only those in MIGDeviceList, which is what
	// `nvidia-container-cli list` prints for the devices that legacy
	// hook-based injection selects. It is an error if there are none.
	SelectMIGDevices bool
	MIGDeviceList    []byte
}

const (
	// hostProcDriverNvidia is the directory of the NVIDIA driver in procfs.
	hostProcDriverNvidia = "/proc/driver/nvidia"

	// nvcapsDirName is the name of the directory in hostProcDriverNvidia
	// in which the driver advertises its nvcaps.
	nvcapsDirName = "capabilities"
)

// GetHostSettings returns HostSettings.
func GetHostSettings(opts HostSettingsOptions) (*HostSettings, error) {
	return getHostSettings(opts, hostProcDriverNvidia)
}

// getHostSettings returns HostSettings from the files in procDriverNvidia,
// which is /proc/driver/nvidia on a host.
func getHostSettings(opts HostSettingsOptions, procDriverNvidia string) (*HostSettings, error) {
	settings := &HostSettings{}

	paramsPath := filepath.Join(procDriverNvidia, "params")
	params, err := os.ReadFile(paramsPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", paramsPath, err)
	}
	settings.ProcDriverNvidiaParams = string(params)

	var nvcaps []NVCap
	if opts.wantsNVCaps() {
		nvcaps, err = ReadNVCaps(filepath.Join(procDriverNvidia, nvcapsDirName))
		if err != nil {
			return nil, err
		}
	}
	settings.NVCaps = allowedNVCaps(nvcaps, opts.DriverCaps)
	if opts.WantMIGNVCaps {
		migNVCaps := MIGNVCaps(nvcaps)
		if opts.SelectMIGDevices {
			migNVCaps, err = selectMIGNVCaps(migNVCaps, opts.MIGDeviceList)
			if err != nil {
				return nil, fmt.Errorf("failed to restrict NVIDIA MIG nvcaps to the selected devices: %w", err)
			}
		}
		settings.NVCaps = append(settings.NVCaps, migNVCaps...)
	}

	return settings, nil
}

// wantsNVCaps returns true if the options can put an nvcap in HostSettings.
func (opts HostSettingsOptions) wantsNVCaps() bool {
	if opts.WantMIGNVCaps {
		return true
	}
	for _, driverCap := range nvcapDriverCap {
		if opts.DriverCaps&driverCap != 0 {
			return true
		}
	}
	return false
}

// nvcapDriverCap has the driver capability that guards an nvcap, by the
// path of the nvcap. A sandbox must be allowed the driver capability for one
// of its containers to have the nvcap.
var nvcapDriverCap = map[string]DriverCaps{
	NVCapFabricIMEXManagement: CapFabricIMEXManagement,
	NVCapMNCCManagement:       CapFabricIMEXManagement,
	NVCapMIGMonitor:           CapMIGMonitor,
}

// allowedNVCaps returns the nvcaps in nvcaps that the driver capabilities
// driverCaps allow.
func allowedNVCaps(nvcaps []NVCap, driverCaps DriverCaps) []NVCap {
	var allowed []NVCap
	for _, c := range nvcaps {
		if nvcapDriverCap[c.Path]&driverCaps != 0 {
			allowed = append(allowed, c)
		}
	}
	return allowed
}

// IMEXChannelCount returns the number of IMEX channels indicated by
// /proc/driver/nvidia/params. See description of NVreg_ImexChannelCount in the
// Nvidia GPU driver's kernel-open/nvidia/nv-reg.h.
func (s *HostSettings) IMEXChannelCount() uint32 {
	m := regexp.MustCompile(`ImexChannelCount: (\d+)`).FindStringSubmatch(s.ProcDriverNvidiaParams)
	if m == nil {
		return 0
	}
	imexChannelCount, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil {
		log.Warningf("Failed to parse ImexChannelCount %s: %v", m[1], err)
		return 0
	}
	return uint32(imexChannelCount)
}
