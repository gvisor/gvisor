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

func TestSelectMIGNVCaps(t *testing.T) {
	nvcaps := []NVCap{
		{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 0o400},
		{Path: "gpu0/mig/gi1/ci0/access", Minor: 12, Mode: 0o444},
		{Path: "gpu0/mig/gi2/access", Minor: 21, Mode: 0o400},
		{Path: "gpu0/mig/gi2/ci0/access", Minor: 22, Mode: 0o444},
	}
	for _, tc := range []struct {
		name    string
		output  string
		want    []NVCap
		wantErr bool
	}{
		{
			name: "select assigned GPU and compute instance",
			output: "/dev/nvidiactl\n" +
				"/proc/driver/nvidia/capabilities/gpu0/mig/gi1/access\n" +
				"/proc/driver/nvidia/capabilities/gpu0/mig/gi1/ci0/access\n" +
				"/dev/nvidia-caps/nvidia-cap11\n/dev/nvidia-caps/nvidia-cap12\n",
			want: nvcaps[:2],
		},
		{
			name:    "nvcap device without procfs entry",
			output:  "/dev/nvidia-caps/nvidia-cap11\n",
			wantErr: true,
		},
		{
			name:    "procfs entry without nvcap device",
			output:  "/proc/driver/nvidia/capabilities/gpu0/mig/gi1/access\n",
			wantErr: true,
		},
		{
			name:    "malformed nvcap device",
			output:  "/dev/nvidia-caps/nvidia-cap011\n",
			wantErr: true,
		},
		{
			name:    "no selected MIG devices",
			output:  "/dev/nvidiactl\n/dev/nvidia0\n",
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectMIGNVCaps(nvcaps, []byte(tc.output))
			if (err != nil) != tc.wantErr {
				t.Fatalf("selectMIGNVCaps() error = %v, wantErr %t", err, tc.wantErr)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("selectMIGNVCaps() = %+v, want %+v", got, tc.want)
			}
		})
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

	deviceList := []byte("/proc/driver/nvidia/capabilities/gpu0/mig/gi1/access\n" +
		"/proc/driver/nvidia/capabilities/gpu0/mig/gi1/ci0/access\n" +
		"/dev/nvidia-caps/nvidia-cap11\n/dev/nvidia-caps/nvidia-cap12\n")

	for _, tc := range []struct {
		name    string
		opts    HostSettingsOptions
		want    []NVCap
		wantErr bool
	}{
		{name: "MIG", opts: HostSettingsOptions{WantMIGNVCaps: true}, want: []NVCap{gi1, ci0, gi2}},
		{name: "MIG and fabric-imex-mgmt", opts: HostSettingsOptions{WantMIGNVCaps: true, DriverCaps: CapFabricIMEXManagement}, want: []NVCap{fabricIMEXMgmt, gi1, ci0, gi2}},
		{name: "mig-monitor", opts: HostSettingsOptions{DriverCaps: CapMIGMonitor}, want: []NVCap{migMonitor}},
		{name: "mig-monitor and MIG", opts: HostSettingsOptions{DriverCaps: CapMIGMonitor, WantMIGNVCaps: true}, want: []NVCap{migMonitor, gi1, ci0, gi2}},
		{name: "device list", opts: HostSettingsOptions{WantMIGNVCaps: true, SelectMIGDevices: true, MIGDeviceList: deviceList}, want: []NVCap{gi1, ci0}},
		{name: "device list that is not used", opts: HostSettingsOptions{WantMIGNVCaps: true, MIGDeviceList: deviceList}, want: []NVCap{gi1, ci0, gi2}},
		{name: "empty device list", opts: HostSettingsOptions{WantMIGNVCaps: true, SelectMIGDevices: true}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := getHostSettings(tc.opts, dir)
			if (err != nil) != tc.wantErr {
				t.Fatalf("getHostSettings() = %+v, %v, want error: %t", got, err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if !slices.Equal(got.NVCaps, tc.want) {
				t.Errorf("getHostSettings() has the nvcaps %+v, want %+v", got.NVCaps, tc.want)
			}
		})
	}
}
