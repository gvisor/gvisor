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
	"gvisor.dev/gvisor/pkg/hostsysfs"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/sys"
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

func TestHostSysfsContainerGate(t *testing.T) {
	snap := &hostsysfs.Snapshot{
		PCINodes: []hostsysfs.PCINode{{Path: "devices/pci0000:00"}},
		RDMA:     &hostsysfs.RDMA{VerbsABIVersion: "6\n"},
	}
	withDevices := func(paths ...string) *specs.Spec {
		spec := &specs.Spec{Linux: &specs.Linux{}}
		for _, p := range paths {
			spec.Linux.Devices = append(spec.Linux.Devices, specs.LinuxDevice{Path: p})
		}
		return spec
	}
	for _, tc := range []struct {
		name     string
		spec     *specs.Spec
		conf     config.Config
		snap     *hostsysfs.Snapshot
		want     bool
		wantRDMA bool
	}{
		{
			name: "container with GPUs",
			spec: withDevices("/dev/nvidiactl"),
			conf: config.Config{NVProxy: true},
			snap: snap,
			want: true,
		},
		{
			name: "container with GPUs via nvidia hook",
			spec: &specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=all"}}},
			conf: config.Config{NVProxy: true, NVProxyDocker: true},
			snap: snap,
			want: true,
		},
		{
			name: "container with GPUs and nil snapshot",
			spec: withDevices("/dev/nvidiactl"),
			conf: config.Config{NVProxy: true},
		},
		{
			name: "container with GPUs and TPU proxy",
			spec: withDevices("/dev/nvidiactl"),
			conf: config.Config{NVProxy: true, TPUProxy: true},
			snap: snap,
		},
		{
			name: "container without GPUs",
			spec: withDevices(),
			conf: config.Config{NVProxy: true},
			snap: snap,
		},
		{
			name:     "container with RDMA devices",
			spec:     withDevices("/dev/infiniband/uverbs0"),
			conf:     config.Config{RDMAProxy: true},
			snap:     snap,
			want:     true,
			wantRDMA: true,
		},
		{
			name: "GPU-only container in RDMA sandbox",
			spec: withDevices("/dev/nvidiactl"),
			conf: config.Config{NVProxy: true, RDMAProxy: true},
			snap: snap,
			want: true,
		},
		{
			name: "container without RDMA devices",
			spec: withDevices(),
			conf: config.Config{RDMAProxy: true},
			snap: snap,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &mountInfo{mount: &specs.Mount{Type: sys.Name}}
			_, opts, err := getMountNameAndOptions(tc.spec, &tc.conf, m, "", "", "", nil, tc.snap)
			if err != nil {
				t.Fatalf("getMountNameAndOptions failed: %v", err)
			}
			gotSnap := opts.GetFilesystemOptions.InternalData.(*sys.InternalData).HostSysfs
			if got := gotSnap != nil; got != tc.want {
				t.Errorf("HostSysfs set = %t, want %t", got, tc.want)
			}
			if gotRDMA := gotSnap != nil && gotSnap.RDMA != nil; gotRDMA != tc.wantRDMA {
				t.Errorf("HostSysfs.RDMA set = %t, want %t", gotRDMA, tc.wantRDMA)
			}
			if snap.RDMA == nil {
				t.Fatal("getMountNameAndOptions mutated caller snapshot RDMA")
			}
		})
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
