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
	"slices"
	"testing"
)

func TestMIGNVCaps(t *testing.T) {
	gpuInstance := NVCap{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 0o400}
	computeInstance := NVCap{Path: "gpu0/mig/gi1/ci2/access", Minor: 12, Mode: 0o444}
	got := MIGNVCaps([]NVCap{
		{Path: NVCapFabricIMEXManagement, Minor: 7, Mode: 0o400},
		gpuInstance,
		{Path: "mig/config", Minor: 1, Mode: 0o400},
		computeInstance,
		{Path: "mig/monitor", Minor: 2, Mode: 0o444},
		{Path: "gpu0/mig/gi1/ci2/other", Minor: 13, Mode: 0o444},
	})
	if want := []NVCap{gpuInstance, computeInstance}; !slices.Equal(got, want) {
		t.Errorf("MIGNVCaps() = %+v, want %+v", got, want)
	}
}

func TestGetHostSettingsMIG(t *testing.T) {
	const (
		gpuInstance     = "DeviceFileMinor: 11\nDeviceFileMode: 256\nDeviceFileModify: 1\n"
		computeInstance = "DeviceFileMinor: 12\nDeviceFileMode: 292\nDeviceFileModify: 1\n"
		otherInstance   = "DeviceFileMinor: 21\nDeviceFileMode: 256\nDeviceFileModify: 1\n"
	)
	dir := writeNVCaps(t, map[string]string{
		"params":                               testParams,
		"capabilities/fabric-imex-mgmt":        testNVCap7,
		"capabilities/mig/config":              testNVCap1,
		"capabilities/mig/monitor":             "DeviceFileMinor: 2\nDeviceFileMode: 292\nDeviceFileModify: 1\n",
		"capabilities/gpu0/mig/gi1/access":     gpuInstance,
		"capabilities/gpu0/mig/gi1/ci0/access": computeInstance,
		"capabilities/gpu0/mig/gi2/access":     otherInstance,
	})
	fabricIMEXMgmt := NVCap{Path: NVCapFabricIMEXManagement, Minor: 7, Mode: 256}
	migMonitor := NVCap{Path: NVCapMIGMonitor, Minor: 2, Mode: 292}
	gi1 := NVCap{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 256}
	ci0 := NVCap{Path: "gpu0/mig/gi1/ci0/access", Minor: 12, Mode: 292}
	gi2 := NVCap{Path: "gpu0/mig/gi2/access", Minor: 21, Mode: 256}

	for _, tc := range []struct {
		name string
		opts HostSettingsOptions
		want []NVCap
	}{
		{name: "MIG", opts: HostSettingsOptions{WantMIGNVCaps: true}, want: []NVCap{gi1, ci0, gi2}},
		{name: "MIG and fabric-imex-mgmt", opts: HostSettingsOptions{WantMIGNVCaps: true, DriverCaps: CapFabricIMEXManagement}, want: []NVCap{fabricIMEXMgmt, gi1, ci0, gi2}},
		{name: "mig-monitor", opts: HostSettingsOptions{DriverCaps: CapMIGMonitor}, want: []NVCap{migMonitor}},
		{name: "mig-monitor and MIG", opts: HostSettingsOptions{DriverCaps: CapMIGMonitor, WantMIGNVCaps: true}, want: []NVCap{migMonitor, gi1, ci0, gi2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := getHostSettings(tc.opts, dir)
			if err != nil {
				t.Fatalf("getHostSettings(): %v", err)
			}
			if !slices.Equal(got.NVCaps, tc.want) {
				t.Errorf("getHostSettings() has the nvcaps %+v, want %+v", got.NVCaps, tc.want)
			}
		})
	}
}
