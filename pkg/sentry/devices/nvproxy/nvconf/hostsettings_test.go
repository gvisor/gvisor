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

const (
	testParams = "ModifyDeviceFiles: 1\n"
	testNVCap7 = "DeviceFileMinor: 7\nDeviceFileMode: 256\nDeviceFileModify: 1\n"
	testNVCap8 = "DeviceFileMinor: 8\nDeviceFileMode: 256\nDeviceFileModify: 1\n"
	testNVCap1 = "DeviceFileMinor: 1\nDeviceFileMode: 256\nDeviceFileModify: 1\n"
)

// setNVCapDriverCap makes CapProfiling guard the nvcaps "guarded" and
// "guarded2" until the test ends.
func setNVCapDriverCap(t *testing.T) {
	t.Helper()
	old := nvcapDriverCap
	nvcapDriverCap = map[string]DriverCaps{"guarded": CapProfiling, "guarded2": CapProfiling}
	t.Cleanup(func() { nvcapDriverCap = old })
}

func TestGetHostSettings(t *testing.T) {
	setNVCapDriverCap(t)
	guarded := NVCap{Path: "guarded", Minor: 7, Mode: 256}
	guarded2 := NVCap{Path: "guarded2", Minor: 8, Mode: 256}
	for _, tc := range []struct {
		name    string
		files   map[string]string
		opts    HostSettingsOptions
		want    []NVCap
		wantErr bool
	}{
		{
			name:  "driver capability not allowed",
			files: map[string]string{"params": testParams, "capabilities/guarded": testNVCap7},
		},
		{
			// The nvcaps of the host are not read if none is wanted.
			name:  "invalid nvcap that is not wanted",
			files: map[string]string{"params": testParams, "capabilities/other": "DeviceFileMinor: 1\n"},
		},
		{
			name:    "invalid nvcap",
			files:   map[string]string{"params": testParams, "capabilities/other": "DeviceFileMinor: 1\n"},
			opts:    HostSettingsOptions{DriverCaps: CapProfiling},
			wantErr: true,
		},
		{
			name:  "driver capability allowed",
			files: map[string]string{"params": testParams, "capabilities/guarded": testNVCap7, "capabilities/other": testNVCap1},
			opts:  HostSettingsOptions{DriverCaps: CapProfiling},
			want:  []NVCap{guarded},
		},
		{
			name:  "two nvcaps of a driver capability",
			files: map[string]string{"params": testParams, "capabilities/guarded": testNVCap7, "capabilities/guarded2": testNVCap8},
			opts:  HostSettingsOptions{DriverCaps: CapProfiling},
			want:  []NVCap{guarded, guarded2},
		},
		{
			name:  "nvcap not on the host",
			files: map[string]string{"params": testParams},
			opts:  HostSettingsOptions{DriverCaps: CapProfiling},
		},
		{
			name:    "no params",
			files:   map[string]string{"capabilities/guarded": testNVCap7},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := getHostSettings(tc.opts, writeNVCaps(t, tc.files))
			if (err != nil) != tc.wantErr {
				t.Fatalf("getHostSettings() = %+v, %v, want error: %t", got, err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if got.ProcDriverNvidiaParams != testParams {
				t.Errorf("getHostSettings() has the params %q, want %q", got.ProcDriverNvidiaParams, testParams)
			}
			if !slices.Equal(got.NVCaps, tc.want) {
				t.Errorf("getHostSettings() has the nvcaps %+v, want %+v", got.NVCaps, tc.want)
			}
		})
	}
}

// allowedNVCapsTest is a test of allowedNVCaps.
type allowedNVCapsTest struct {
	name       string
	nvcaps     []NVCap
	driverCaps DriverCaps
	want       []NVCap
}

func (tc allowedNVCapsTest) run(t *testing.T) {
	t.Run(tc.name, func(t *testing.T) {
		if got := allowedNVCaps(tc.nvcaps, tc.driverCaps); !slices.Equal(got, tc.want) {
			t.Errorf("allowedNVCaps(%+v, %v) = %+v, want %+v", tc.nvcaps, tc.driverCaps, got, tc.want)
		}
	})
}

func TestAllowedNVCaps(t *testing.T) {
	setNVCapDriverCap(t)
	guarded := NVCap{Path: "guarded", Minor: 7, Mode: 256}
	guarded2 := NVCap{Path: "guarded2", Minor: 8, Mode: 256}
	other := NVCap{Path: "other", Minor: 1, Mode: 256}
	for _, tc := range []allowedNVCapsTest{
		{name: "driver capability not allowed", nvcaps: []NVCap{guarded, guarded2}, driverCaps: CapCompute},
		{name: "driver capability allowed", nvcaps: []NVCap{other, guarded}, driverCaps: CapCompute | CapProfiling, want: []NVCap{guarded}},
		{name: "two nvcaps of a driver capability", nvcaps: []NVCap{guarded2, other, guarded}, driverCaps: CapProfiling, want: []NVCap{guarded2, guarded}},
		{name: "nvcap not on the host", nvcaps: []NVCap{other}, driverCaps: CapProfiling},
	} {
		tc.run(t)
	}
}

func TestFabricIMEXManagementNVCaps(t *testing.T) {
	fabricIMEXMgmt := NVCap{Path: NVCapFabricIMEXManagement, Minor: 7, Mode: 256}
	mnccMgmt := NVCap{Path: NVCapMNCCManagement, Minor: 8, Mode: 256}
	other := NVCap{Path: "mig/config", Minor: 1, Mode: 256}
	for _, tc := range []allowedNVCapsTest{
		{name: "driver capability not allowed", nvcaps: []NVCap{fabricIMEXMgmt, mnccMgmt}, driverCaps: CapCompute},
		{name: "fabric-imex-mgmt", nvcaps: []NVCap{other, fabricIMEXMgmt}, driverCaps: CapCompute | CapFabricIMEXManagement, want: []NVCap{fabricIMEXMgmt}},
		{name: "fabric-imex-mgmt and mncc-mgmt", nvcaps: []NVCap{fabricIMEXMgmt, mnccMgmt}, driverCaps: CapFabricIMEXManagement, want: []NVCap{fabricIMEXMgmt, mnccMgmt}},
	} {
		tc.run(t)
	}
}

func TestMIGMonitorNVCaps(t *testing.T) {
	fabricIMEXMgmt := NVCap{Path: NVCapFabricIMEXManagement, Minor: 7, Mode: 256}
	migConfig := NVCap{Path: "mig/config", Minor: 1, Mode: 256}
	migMonitor := NVCap{Path: NVCapMIGMonitor, Minor: 2, Mode: 292}
	for _, tc := range []allowedNVCapsTest{
		{name: "driver capability not allowed", nvcaps: []NVCap{migConfig, migMonitor}, driverCaps: CapCompute},
		{name: "mig-monitor", nvcaps: []NVCap{migConfig, migMonitor}, driverCaps: CapCompute | CapMIGMonitor, want: []NVCap{migMonitor}},
		{name: "mig-monitor and fabric-imex-mgmt", nvcaps: []NVCap{migConfig, migMonitor, fabricIMEXMgmt}, driverCaps: CapMIGMonitor | CapFabricIMEXManagement, want: []NVCap{migMonitor, fabricIMEXMgmt}},
	} {
		tc.run(t)
	}
}
