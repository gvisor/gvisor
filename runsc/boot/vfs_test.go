// Copyright 2021 The gVisor Authors.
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

package boot

import (
	"slices"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestGetMountAccessType(t *testing.T) {
	const source = "foo"
	for _, tst := range []struct {
		name        string
		annotations map[string]string
		want        config.FileAccessType
	}{
		{
			name: "container=exclusive",
			annotations: map[string]string{
				sentryapi.MountPrefix + "mount1.source": source,
				sentryapi.MountPrefix + "mount1.type":   "bind",
				sentryapi.MountPrefix + "mount1.share":  "container",
			},
			want: config.FileAccessExclusive,
		},
		{
			name: "pod=shared",
			annotations: map[string]string{
				sentryapi.MountPrefix + "mount1.source": source,
				sentryapi.MountPrefix + "mount1.type":   "bind",
				sentryapi.MountPrefix + "mount1.share":  "pod",
			},
			want: config.FileAccessShared,
		},
		{
			name: "share=shared",
			annotations: map[string]string{
				sentryapi.MountPrefix + "mount1.source": source,
				sentryapi.MountPrefix + "mount1.type":   "bind",
				sentryapi.MountPrefix + "mount1.share":  "shared",
			},
			want: config.FileAccessShared,
		},
		{
			name: "default=shared",
			annotations: map[string]string{
				sentryapi.MountPrefix + "mount1.source": source + "mismatch",
				sentryapi.MountPrefix + "mount1.type":   "bind",
				sentryapi.MountPrefix + "mount1.share":  "container",
			},
			want: config.FileAccessShared,
		},
		{
			name: "tmpfs+container=exclusive",
			annotations: map[string]string{
				sentryapi.MountPrefix + "mount1.source": source,
				sentryapi.MountPrefix + "mount1.type":   "tmpfs",
				sentryapi.MountPrefix + "mount1.share":  "container",
			},
			want: config.FileAccessExclusive,
		},
		{
			name: "tmpfs+pod=exclusive",
			annotations: map[string]string{
				sentryapi.MountPrefix + "mount1.source": source,
				sentryapi.MountPrefix + "mount1.type":   "tmpfs",
				sentryapi.MountPrefix + "mount1.share":  "pod",
			},
			want: config.FileAccessExclusive,
		},
	} {
		t.Run(tst.name, func(t *testing.T) {
			spec := &specs.Spec{Annotations: tst.annotations}
			podHints, err := sentryapi.NewPodMountHints(spec)
			if err != nil {
				t.Fatalf("newPodMountHints failed: %v", err)
			}
			conf := &config.Config{FileAccessMounts: config.FileAccessShared}
			if got := getMountAccessType(conf, podHints.FindMount(source)); got != tst.want {
				t.Errorf("getMountAccessType(), got: %v, want: %v", got, tst.want)
			}
		})
	}
}

func TestMountInfosBindOption(t *testing.T) {
	mounts := []specs.Mount{
		{Destination: "/img", Type: "erofs", Source: "/img", Options: []string{"rbind"}},
		{Destination: "/data", Type: "none", Source: "/data", Options: []string{"rbind"}},
	}
	infos, err := mountInfos(mounts, []specutils.GoferMountConf{erofsConf, erofsConf, dirConf}, &sentryapi.PodMountHints{})
	if err != nil {
		t.Fatalf("mountInfos() failed: %v", err)
	}
	if len(infos) != len(mounts) {
		t.Fatalf("mountInfos() returned %d entries, want %d", len(infos), len(mounts))
	}
	for i, want := range []string{"erofs", sentryapi.Bind} {
		if got := infos[i].mount.Type; got != want {
			t.Errorf("mount %q has type %q, want %q", infos[i].mount.Destination, got, want)
		}
	}
}

func TestGoferMountDataDirectFS(t *testing.T) {
	for _, tc := range []struct {
		name             string
		directFS         bool
		suppressDirectFS bool
		wantEnabled      bool
	}{
		{
			name:        "global on, not suppressed",
			directFS:    true,
			wantEnabled: true,
		},
		{
			name:             "global on, suppressed",
			directFS:         true,
			suppressDirectFS: true,
			wantEnabled:      false,
		},
		{
			name:             "global off, suppressed",
			directFS:         false,
			suppressDirectFS: true,
			wantEnabled:      false,
		},
		{
			name:        "global off, not suppressed",
			directFS:    false,
			wantEnabled: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := &config.Config{DirectFS: tc.directFS, HostFifo: config.HostFifoOpen}
			mc := specutils.GoferMountConf{Lower: specutils.Lisafs, SuppressDirectFS: tc.suppressDirectFS}
			opts := goferMountData(7, config.FileAccessExclusive, conf, mc)
			gotEnabled := slices.Contains(opts, "directfs")
			if gotEnabled != tc.wantEnabled {
				t.Errorf("directfs option present = %t, want %t (opts=%v)", gotEnabled, tc.wantEnabled, opts)
			}
		})
	}
}

func TestGoferMountDataInodeNumbers(t *testing.T) {
	for _, mode := range []config.InodeNumbers{config.InodeNumbersPassthrough, config.InodeNumbersVirtual} {
		conf := &config.Config{InodeNumbers: mode}
		opts := goferMountData(7, config.FileAccessExclusive, conf, dirConf)
		if got, want := slices.Contains(opts, "virtual_inode_numbers"), mode == config.InodeNumbersVirtual; got != want {
			t.Errorf("--inode-numbers=%v: virtual_inode_numbers option present = %t, want %t (opts=%v)", mode, got, want, opts)
		}
	}
}

func TestCgroupfsCPUDefaults(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rawQuota   int64
		rawPeriod  int64
		wantQuota  int64
		wantPeriod int64
	}{
		{
			name:       "finite quota",
			rawQuota:   150000,
			rawPeriod:  100000,
			wantQuota:  150000,
			wantPeriod: 100000,
		},
		{
			name:       "unlimited quota keeps linux default",
			rawQuota:   -1,
			rawPeriod:  100000,
			wantQuota:  -1,
			wantPeriod: 100000,
		},
		{
			name:       "unset period falls back to linux default period",
			rawQuota:   -1,
			rawPeriod:  0,
			wantQuota:  -1,
			wantPeriod: 100000,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defaults := cgroupfsCPUDefaults(tc.rawQuota, tc.rawPeriod)
			if got := defaults["cpu.cfs_quota_us"]; got != tc.wantQuota {
				t.Errorf("quota = %d, want %d", got, tc.wantQuota)
			}
			if got := defaults["cpu.cfs_period_us"]; got != tc.wantPeriod {
				t.Errorf("period = %d, want %d", got, tc.wantPeriod)
			}
		})
	}
}

func TestFindByResourceID(t *testing.T) {
	type testItem struct {
		id checkpoint.ResourceID
	}
	getID := func(item testItem) checkpoint.ResourceID {
		return item.id
	}

	m := map[checkpoint.ResourceID]testItem{
		{ContainerName: "c1", Path: "/data"}: {id: checkpoint.ResourceID{ContainerName: "c1", Path: "/data"}},
		{ContainerName: "", Path: "/shared"}: {id: checkpoint.ResourceID{ContainerName: "", Path: "/shared"}},
	}

	// Exact match.
	if got, ok, err := findByResourceID(m, checkpoint.ResourceID{ContainerName: "c1", Path: "/data"}, getID, "Test"); err != nil || !ok || got.id.Path != "/data" {
		t.Errorf("findByResourceID exact match got (%v, %v, %v), want ({c1, /data}, true, nil)", got, ok, err)
	}

	// Fallback match: query has empty container name, matches c1:/data unambiguously.
	if got, ok, err := findByResourceID(m, checkpoint.ResourceID{ContainerName: "", Path: "/data"}, getID, "Test"); err != nil || !ok || got.id.Path != "/data" {
		t.Errorf("findByResourceID fallback match got (%v, %v, %v), want ({c1, /data}, true, nil)", got, ok, err)
	}

	// Fallback match: query has container name c2, matches :/shared unambiguously.
	if got, ok, err := findByResourceID(m, checkpoint.ResourceID{ContainerName: "c2", Path: "/shared"}, getID, "Test"); err != nil || !ok || got.id.Path != "/shared" {
		t.Errorf("findByResourceID fallback match got (%v, %v, %v), want ({, /shared}, true, nil)", got, ok, err)
	}

	// Conflicting container names: query has c2 for /data, map only has c1. Should not match.
	if got, ok, err := findByResourceID(m, checkpoint.ResourceID{ContainerName: "c2", Path: "/data"}, getID, "Test"); err != nil || ok {
		t.Errorf("findByResourceID conflicting container got (%v, %v, %v), want zero, false, nil", got, ok, err)
	}

	// Ambiguous match: two containers have /multi, query has empty container name. Should error.
	ambiguousMap := map[checkpoint.ResourceID]testItem{
		{ContainerName: "c1", Path: "/multi"}: {id: checkpoint.ResourceID{ContainerName: "c1", Path: "/multi"}},
		{ContainerName: "c2", Path: "/multi"}: {id: checkpoint.ResourceID{ContainerName: "c2", Path: "/multi"}},
	}
	if got, ok, err := findByResourceID(ambiguousMap, checkpoint.ResourceID{ContainerName: "", Path: "/multi"}, getID, "Test"); err == nil || ok {
		t.Errorf("findByResourceID ambiguous match got (%v, %v, %v), want zero, false, error", got, ok, err)
	}
}

func TestParseMountOption(t *testing.T) {
	allowed := []string{"dcache", "overlayfs_stale_read"}
	for _, tc := range []struct {
		name    string
		opt     string
		wantOK  bool
		wantErr bool
	}{
		{name: "allowed bare option", opt: "overlayfs_stale_read", wantOK: true},
		{name: "allowed key value", opt: "dcache=100", wantOK: true},
		{name: "allowed option with comma rejected", opt: "dcache=100,directfs", wantErr: true},
		{name: "allowed bare option with comma rejected", opt: "overlayfs_stale_read=1,directfs", wantErr: true},
		{name: "too many equals rejected", opt: "dcache=1=2", wantErr: true},
		{name: "unrecognized option ignored", opt: "rw", wantOK: false},
		{name: "unrecognized option with comma ignored", opt: "mpol=bind:0,1", wantOK: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := parseMountOption(tc.opt, allowed...)
			if tc.wantErr {
				if err == nil {
					t.Errorf("parseMountOption(%q) = (%t, nil), want error", tc.opt, ok)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseMountOption(%q) unexpected error: %v", tc.opt, err)
			}
			if ok != tc.wantOK {
				t.Errorf("parseMountOption(%q) = %t, want %t", tc.opt, ok, tc.wantOK)
			}
		})
	}
}

func TestNvidiaNVCaps(t *testing.T) {
	gi1 := nvconf.NVCap{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 0o400}
	ci2 := nvconf.NVCap{Path: "gpu0/mig/gi1/ci2/access", Minor: 12, Mode: 0o400}
	fabricIMEXMgmt := nvconf.NVCap{Path: nvconf.NVCapFabricIMEXManagement, Minor: 7, Mode: 0o400}
	hostSettings := &nvconf.HostSettings{NVCaps: []nvconf.NVCap{gi1, ci2}}
	allDevices := &specs.LinuxResources{Devices: []specs.LinuxDeviceCgroup{{Allow: true, Access: "rwm"}}}
	migMonitor := nvconf.NVCap{Path: nvconf.NVCapMIGMonitor, Minor: 2, Mode: 0o444}
	hostSettingsWithMonitor := &nvconf.HostSettings{NVCaps: []nvconf.NVCap{migMonitor, gi1, ci2}}
	migMonitorHookConf := config.Config{NVProxyDocker: true, NVProxyAllowedDriverCapabilities: "compute,utility,mig-monitor"}
	hostSettingsWithFabric := &nvconf.HostSettings{NVCaps: []nvconf.NVCap{fabricIMEXMgmt, gi1, ci2}}
	for _, tc := range []struct {
		name     string
		spec     specs.Spec
		conf     config.Config
		settings *nvconf.HostSettings
		want     []nvconf.NVCap
		wantErr  bool
	}{
		{
			name: "direct nvcap devices",
			spec: specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia-caps/nvidia-cap12", Type: "c", Minor: 12},
				{Path: "/dev/nvidia-caps/nvidia-cap11", Type: "c", Minor: 11},
				{Path: "/dev/nvidia-caps/nvidia-cap12", Type: "c", Minor: 12},
			}}},
			settings: hostSettings,
			want:     []nvconf.NVCap{gi1, ci2},
		},
		{
			name:     "hook nvcap devices",
			spec:     specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=MIG-9f5bcf42-1d79-489c-9e7a-991292dc5f33"}}},
			conf:     config.Config{NVProxyDocker: true},
			settings: hostSettings,
			want:     []nvconf.NVCap{gi1, ci2},
		},
		{
			name: "MIG devices in the spec with void visible devices",
			spec: specs.Spec{
				Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=void"}},
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{
					{Path: "/dev/nvidia-caps/nvidia-cap11", Type: "c", Minor: 11},
					{Path: "/dev/nvidia-caps/nvidia-cap12", Type: "c", Minor: 12},
				}},
			},
			settings: hostSettings,
			want:     []nvconf.NVCap{gi1, ci2},
		},
		{
			name:     "no linux section",
			settings: hostSettingsWithFabric,
		},
		{
			name: "fabric nvcap without MIG",
			spec: specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia-caps/nvidia-cap7", Type: "c", Minor: 7},
			}}},
			settings: &nvconf.HostSettings{NVCaps: []nvconf.NVCap{fabricIMEXMgmt}},
			want:     []nvconf.NVCap{fabricIMEXMgmt},
		},
		{
			name: "fabric nvcap device not listed",
			spec: specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia-caps/nvidia-cap12", Type: "c", Minor: 12},
				{Path: "/dev/nvidia-caps/nvidia-cap11", Type: "c", Minor: 11},
			}}},
			settings: hostSettingsWithFabric,
			want:     []nvconf.NVCap{gi1, ci2},
		},
		{
			name: "fabric and MIG nvcaps coexist",
			spec: specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia-caps/nvidia-cap7", Type: "c", Minor: 7},
				{Path: "/dev/nvidia-caps/nvidia-cap12", Type: "c", Minor: 12},
				{Path: "/dev/nvidia-caps/nvidia-cap11", Type: "c", Minor: 11},
			}}},
			settings: hostSettingsWithFabric,
			want:     []nvconf.NVCap{fabricIMEXMgmt, gi1, ci2},
		},
		{
			name: "whole-GPU hook and fabric nvcap do not expose sibling MIG devices",
			spec: specs.Spec{
				Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=0"}},
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{
					{Path: "/dev/nvidia-caps/nvidia-cap7", Type: "c", Minor: 7},
				}},
			},
			conf:     config.Config{NVProxyDocker: true},
			settings: hostSettingsWithFabric,
			want:     []nvconf.NVCap{fabricIMEXMgmt},
		},
		{
			name: "minor mismatch",
			spec: specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia-caps/nvidia-cap11", Type: "c", Minor: 12},
			}}},
			settings: hostSettings,
			wantErr:  true,
		},
		{
			name: "non-character device",
			spec: specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia-caps/nvidia-cap11", Type: "b", Minor: 11},
			}}},
			settings: hostSettings,
			wantErr:  true,
		},
		{
			name: "non-MIG nvcap device",
			spec: specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia-caps/nvidia-cap1", Type: "c", Minor: 1},
			}}},
			settings: hostSettings,
			wantErr:  true,
		},
		{
			name: "missing host nvcap metadata",
			spec: specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia-caps/nvidia-cap11", Type: "c", Minor: 11},
			}}},
			settings: &nvconf.HostSettings{},
			wantErr:  true,
		},
		{
			name: "mig/monitor device",
			spec: specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia-caps/nvidia-cap2", Type: "c", Minor: 2},
				{Path: "/dev/nvidia-caps/nvidia-cap11", Type: "c", Minor: 11},
			}}},
			settings: hostSettingsWithMonitor,
			want:     []nvconf.NVCap{migMonitor, gi1},
		},
		{
			name: "mig/monitor device without the driver capability",
			spec: specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia-caps/nvidia-cap2", Type: "c", Minor: 2},
			}}},
			settings: hostSettings,
			wantErr:  true,
		},
		{
			name: "mig/monitor is not requested",
			spec: specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia-caps/nvidia-cap11", Type: "c", Minor: 11},
			}}},
			settings: hostSettingsWithMonitor,
			want:     []nvconf.NVCap{gi1},
		},
		{
			name: "privileged with mig/monitor",
			spec: specs.Spec{Linux: &specs.Linux{
				Resources: allDevices,
				Devices: []specs.LinuxDevice{
					{Path: "/dev/nvidia-caps/nvidia-cap1", Type: "c", Minor: 1},
					{Path: "/dev/nvidia-caps/nvidia-cap2", Type: "c", Minor: 2},
				},
			}},
			settings: &nvconf.HostSettings{NVCaps: []nvconf.NVCap{migMonitor}},
			want:     []nvconf.NVCap{migMonitor},
		},
		{
			name: "privileged hook container that asks for mig/monitor",
			spec: specs.Spec{
				Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=all", "NVIDIA_MIG_MONITOR_DEVICES=all"}},
				Linux:   &specs.Linux{Resources: allDevices},
			},
			conf:     migMonitorHookConf,
			settings: hostSettingsWithMonitor,
			want:     []nvconf.NVCap{migMonitor, gi1, ci2},
		},
		{
			name: "privileged hook container that does not ask for mig/monitor",
			spec: specs.Spec{
				Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=all"}},
				Linux:   &specs.Linux{Resources: allDevices},
			},
			conf:     migMonitorHookConf,
			settings: hostSettingsWithMonitor,
			want:     []nvconf.NVCap{gi1, ci2},
		},
		{
			name:     "hook container with every device",
			spec:     specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=all"}}},
			conf:     config.Config{NVProxyDocker: true},
			settings: hostSettingsWithMonitor,
			want:     []nvconf.NVCap{gi1, ci2},
		},
		{
			name:     "hook container with every device of a host without MIG",
			spec:     specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=all"}}},
			conf:     config.Config{NVProxyDocker: true},
			settings: &nvconf.HostSettings{},
		},
		{
			// The spec of a privileged container lists every device that
			// is in /dev of the host, as it does without the hook.
			name: "privileged hook container whose spec lists the nvcap devices",
			spec: specs.Spec{
				Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=all"}},
				Linux: &specs.Linux{
					Resources: allDevices,
					Devices: []specs.LinuxDevice{
						{Path: "/dev/nvidia-caps/nvidia-cap1", Type: "c", Minor: 1},
						{Path: "/dev/nvidia-caps/nvidia-cap2", Type: "c", Minor: 2},
						{Path: "/dev/nvidia-caps/nvidia-cap11", Type: "c", Minor: 11},
						{Path: "/dev/nvidia-caps/nvidia-cap12", Type: "c", Minor: 12},
					},
				},
			},
			conf:     migMonitorHookConf,
			settings: hostSettingsWithMonitor,
			want:     []nvconf.NVCap{migMonitor, gi1, ci2},
		},
		{
			name: "privileged hook container with a MIG device",
			spec: specs.Spec{
				Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=MIG-9f5bcf42-1d79-489c-9e7a-991292dc5f33"}},
				Linux:   &specs.Linux{Resources: allDevices},
			},
			conf:     migMonitorHookConf,
			settings: hostSettingsWithMonitor,
			want:     []nvconf.NVCap{gi1, ci2},
		},
		{
			name:     "unprivileged hook container that asks for mig/monitor",
			spec:     specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=all", "NVIDIA_MIG_MONITOR_DEVICES=all"}}},
			conf:     migMonitorHookConf,
			settings: hostSettingsWithMonitor,
			wantErr:  true,
		},
		{
			name: "privileged without MIG",
			spec: specs.Spec{Linux: &specs.Linux{
				Resources: allDevices,
				Devices: []specs.LinuxDevice{
					{Path: "/dev/nvidia-caps/nvidia-cap1", Type: "c", Minor: 1},
					{Path: "/dev/nvidia-caps/nvidia-cap2", Type: "c", Minor: 2},
				},
			}},
			settings: &nvconf.HostSettings{},
		},
		{
			name: "privileged with MIG",
			spec: specs.Spec{Linux: &specs.Linux{
				Resources: allDevices,
				Devices: []specs.LinuxDevice{
					{Path: "/dev/nvidia-caps/nvidia-cap1", Type: "c", Minor: 1},
					{Path: "/dev/nvidia-caps/nvidia-cap11", Type: "c", Minor: 11},
					{Path: "/dev/nvidia-caps/nvidia-cap12", Type: "c", Minor: 12},
				},
			}},
			settings: hostSettings,
			want:     []nvconf.NVCap{gi1, ci2},
		},
		{
			name: "unlisted nvcap device with some devices allowed",
			spec: specs.Spec{Linux: &specs.Linux{
				Resources: &specs.LinuxResources{Devices: []specs.LinuxDeviceCgroup{{Allow: true, Type: "c", Access: "rwm"}}},
				Devices:   []specs.LinuxDevice{{Path: "/dev/nvidia-caps/nvidia-cap1", Type: "c", Minor: 1}},
			}},
			settings: hostSettings,
			wantErr:  true,
		},
		{
			name:     "regular gpu",
			spec:     specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{Path: "/dev/nvidia0", Type: "c", Minor: 0}}}},
			settings: hostSettings,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := nvidiaNVCaps(&tc.spec, &tc.conf, tc.settings.NVCaps)
			if (err != nil) != tc.wantErr {
				t.Fatalf("nvidiaNVCaps() error = %v, wantErr %t", err, tc.wantErr)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("nvidiaNVCaps() = %v, want %v", got, tc.want)
			}
		})
	}
}
