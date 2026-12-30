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

package hostsysfs

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCollectNCCLMergePaths(t *testing.T) {
	sysRoot := t.TempDir()
	write := func(name, contents string) {
		t.Helper()
		p := filepath.Join(sysRoot, name)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	addNIC := func(uverbs string, minor int64, ibdev, leaf string) UverbsSpec {
		t.Helper()
		write(leaf+"/uevent", "DRIVER=mlx5_core\n")
		write("class/infiniband_verbs/"+uverbs+"/dev", fmt.Sprintf("231:%d\n", minor))
		write("class/infiniband_verbs/"+uverbs+"/ibdev", ibdev+"\n")
		write("class/infiniband_verbs/"+uverbs+"/abi_version", "1\n")
		write("class/infiniband/"+ibdev+"/ports/1/gids/0", "fe80::1\n")
		if err := os.Symlink(filepath.Join(sysRoot, leaf), filepath.Join(sysRoot, "class/infiniband", ibdev, "device")); err != nil {
			t.Fatal(err)
		}
		return UverbsSpec{Name: uverbs, Major: 231, Minor: minor}
	}
	write("class/infiniband_verbs/abi_version", "6\n")

	// A VM that places NICs and other devices directly on a root bus
	// whose slot 0 is a host bridge.
	const hostBridge = "devices/pci0002:00/0002:00:00.0"
	write(hostBridge+"/class", "0x060000\n")
	write(hostBridge+"/vendor", "0x8086\n")
	write(hostBridge+"/uevent", "PCI_CLASS=60000\n")
	write(hostBridge+"/config", "host bridge config")
	write("devices/pci0002:00/0002:00:05.0/class", "0x010802\n")
	vfNIC := addNIC("uverbs5", 5, "mlx5_5", "devices/pci0002:00/0002:00:09.0")

	// Port 1 of a two-port NIC whose port 0 is not in the spec.
	const port0 = "devices/pci0000:3a/0000:3a:00.0/0000:3b:00.0"
	write(port0+"/class", "0x020700\n")
	write("devices/pci0000:3a/0000:3a:00.0/0000:3b:00.2/class", "0x020700\n")
	port1NIC := addNIC("uverbs1", 1, "mlx5_1", "devices/pci0000:3a/0000:3a:00.0/0000:3b:00.1")

	// A NIC on a bus with no function at slot 0.
	soloNIC := addNIC("uverbs2", 2, "mlx5_2", "devices/pci0001:00/0001:00:02.0")

	snap, err := Collect(sysRoot, []UverbsSpec{vfNIC, port1NIC, soloNIC})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, n := range snap.PCINodes {
		paths = append(paths, n.Path)
		if n.Path == hostBridge {
			wantAttrs := map[string]string{
				"class":  "0x060000\n",
				"vendor": "0x8086\n",
				"uevent": "PCI_CLASS=60000\n",
			}
			if !reflect.DeepEqual(n.Attrs, wantAttrs) || string(n.Config) != "host bridge config" {
				t.Errorf("host bridge node = %+v, want attrs %v and its config", n, wantAttrs)
			}
		}
	}
	wantPaths := []string{
		"devices/pci0000:3a",
		"devices/pci0000:3a/0000:3a:00.0",
		port0,
		"devices/pci0000:3a/0000:3a:00.0/0000:3b:00.1",
		"devices/pci0001:00",
		"devices/pci0001:00/0001:00:02.0",
		"devices/pci0002:00",
		hostBridge,
		"devices/pci0002:00/0002:00:09.0",
	}
	if !reflect.DeepEqual(paths, wantPaths) {
		t.Errorf("PCI node paths = %v, want %v", paths, wantPaths)
	}
}

func TestCollectWithoutRDMA(t *testing.T) {
	sysRoot := t.TempDir()
	const (
		bridge     = "devices/pci0000:16/0000:16:01.0"
		gpu        = bridge + "/0000:17:00.0"
		nvswitch   = "devices/pci0000:16/0000:16:02.0"
		vfioGPU    = "devices/pci0000:80/0000:80:01.0/0000:81:00.0"
		unboundGPU = "devices/pci0000:80/0000:80:02.0/0000:82:00.0"
		vmbusGPU   = "devices/LNXSYSTM:00/VMBUS:00/pci0001:00/0001:00:00.0"
		oddGPU     = "devices/pci0000:90/virtual0/0000:91:00.0"
		vga        = "devices/pci0000:00/0000:00:02.0"
		smbus      = "devices/pci0000:00/0000:00:01.3"
		nic        = "devices/pci0000:00/0000:00:1c.0/0000:02:00.0"
	)
	config := make([]byte, 4096)
	copy(config[:64], strings.Repeat("h", 64))
	config[pciStatusOffset] = pciStatusCapList
	config[pciStatusOffset+1] = 0
	config[pciHeaderTypeOffset] = pciHeaderTypeNormal
	config[pciCapListOffset] = 0x40
	// Capability chain: PM (0x40) -> PCIe (0x60) -> Vendor (0x9c).
	config[0x40], config[0x41], config[0x42] = 0x01, 0x60, 0xaa
	config[0x60], config[0x61] = pciCapIDExp, 0x9c
	config[0x62], config[0x63] = 0x02, 0x3f // version 2, slot + IRQ bits set
	config[0x64], config[0x68] = 0xde, 0xad // DEVCAP/DEVCTL (should be scrubbed)
	copy(config[0x6c:0x70], []byte{0x05, 0x79, 0x45, 0x00})
	config[0x70], config[0x71] = 0xbe, 0xef // LNKCTL (should be scrubbed)
	copy(config[0x72:0x74], []byte{0x05, 0x11})
	config[0x9c], config[0x9d], config[0x9e] = 0x09, 0x00, 0xff
	config[0x100] = 0xee
	shortConfig := strings.Repeat("s", 64)
	wantGPUAttrs := map[string]string{
		"class":              "0x030200\n",
		"current_link_width": "16\n",
		"uevent":             "DRIVER=nvidia\n",
	}
	files := map[string]string{
		bridge + "/class":                      "0x060400\n",
		gpu + "/config":                        string(config),
		nvswitch + "/class":                    "0x068000\n",
		nvswitch + "/config":                   shortConfig,
		vfioGPU + "/class":                     "0x030200\n",
		unboundGPU + "/class":                  "0x030200\n",
		vmbusGPU + "/class":                    "0x030200\n",
		oddGPU + "/class":                      "0x030200\n",
		vga + "/class":                         "0x030000\n",
		smbus + "/class":                       "0x068000\n",
		nic + "/class":                         "0x020000\n",
		"bus/pci/drivers/nvidia/bind":          "",
		"bus/pci/drivers/nvidia/module":        "",
		"bus/pci/drivers/nvidia-nvswitch/bind": "",
		"devices/system/node/has_cpu":          "0-1\n",
	}
	for name, val := range wantGPUAttrs {
		files[gpu+"/"+name] = val
	}
	writeTestFiles(t, sysRoot, files)
	symlink := func(target, name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	for _, fn := range []string{gpu, nvswitch, vfioGPU, unboundGPU, vmbusGPU, oddGPU, vga, smbus, nic} {
		symlink(filepath.Join(sysRoot, fn), filepath.Join(sysRoot, "bus/pci/devices", filepath.Base(fn)))
	}
	for _, fn := range []string{gpu, vmbusGPU, oddGPU} {
		symlink(filepath.Join(sysRoot, fn), filepath.Join(sysRoot, "bus/pci/drivers/nvidia", filepath.Base(fn)))
	}
	symlink(filepath.Join(sysRoot, nvswitch), filepath.Join(sysRoot, "bus/pci/drivers/nvidia-nvswitch", filepath.Base(nvswitch)))
	symlink(filepath.Join(sysRoot, vfioGPU), filepath.Join(sysRoot, "bus/pci/drivers/vfio-pci", filepath.Base(vfioGPU)))
	symlink(filepath.Join(sysRoot, vga), filepath.Join(sysRoot, "bus/pci/drivers/cirrus", filepath.Base(vga)))
	symlink(filepath.Join(sysRoot, smbus), filepath.Join(sysRoot, "bus/pci/drivers/piix4_smbus", filepath.Base(smbus)))
	// A dangling driver binding simulates a GPU unbound mid-scan.
	symlink(filepath.Join(sysRoot, "devices/pci0000:a0/0000:a0:00.0"), filepath.Join(sysRoot, "bus/pci/drivers/nvidia/0000:a0:00.0"))

	// Only functions bound to the NVIDIA drivers that sit under devices/pci*
	// are included; VFIO/unbound GPUs, unrelated VGA/bridge devices, dangling
	// bindings and GPUs outside the PCI tree are left out.
	snap, err := Collect(sysRoot, nil)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if snap == nil {
		t.Fatal("Collect returned no snapshot")
	}
	var paths []string
	wantGPUConfig := make([]byte, pciStdConfigSpaceSize)
	copy(wantGPUConfig[:64], config[:64])
	wantGPUConfig[pciCapListOffset] = 0x60
	wantGPUConfig[0x60], wantGPUConfig[0x61] = pciCapIDExp, 0x00
	wantGPUConfig[0x62], wantGPUConfig[0x63] = 0x02, 0x00
	copy(wantGPUConfig[0x6c:0x70], config[0x6c:0x70])
	copy(wantGPUConfig[0x72:0x74], config[0x72:0x74])
	for _, n := range snap.PCINodes {
		paths = append(paths, n.Path)
		if n.Path == gpu && (!reflect.DeepEqual(n.Attrs, wantGPUAttrs) || !reflect.DeepEqual(n.Config, wantGPUConfig)) {
			t.Errorf("GPU has attributes %v and config %x, want %v and %x", n.Attrs, n.Config, wantGPUAttrs, wantGPUConfig)
		}
		if n.Path == nvswitch && string(n.Config) != shortConfig {
			t.Errorf("NVSwitch has %d bytes of config, want %d bytes", len(n.Config), len(shortConfig))
		}
	}
	if want := []string{"devices/pci0000:16", bridge, gpu, nvswitch}; !reflect.DeepEqual(paths, want) {
		t.Errorf("PCI node paths = %v, want %v", paths, want)
	}
	if snap.RDMA != nil {
		t.Errorf("RDMA = %+v, want nil", snap.RDMA)
	}
	if snap.NUMA == nil || !reflect.DeepEqual(snap.NUMA.Aggregate, map[string]string{"has_cpu": "0-1\n"}) {
		t.Errorf("NUMA = %+v, want the host's NUMA nodes", snap.NUMA)
	}

	noGPURoot := t.TempDir()
	writeTestFiles(t, noGPURoot, map[string]string{
		vga + "/class":   "0x030000\n",
		smbus + "/class": "0x068000\n",
		nic + "/class":   "0x020000\n",
	})
	for _, fn := range []string{vga, smbus, nic} {
		symlink(filepath.Join(noGPURoot, fn), filepath.Join(noGPURoot, "bus/pci/devices", filepath.Base(fn)))
	}
	symlink(filepath.Join(noGPURoot, vga), filepath.Join(noGPURoot, "bus/pci/drivers/cirrus", filepath.Base(vga)))
	symlink(filepath.Join(noGPURoot, smbus), filepath.Join(noGPURoot, "bus/pci/drivers/piix4_smbus", filepath.Base(smbus)))
	if snap, err := Collect(noGPURoot, nil); snap != nil || err != nil {
		t.Errorf("Collect without GPUs = %+v, %v, want nil, nil", snap, err)
	}

	// Non-ENOENT errors while reading a GPU driver directory (e.g. ENOTDIR)
	// must be surfaced.
	badDriverRoot := t.TempDir()
	writeTestFiles(t, badDriverRoot, map[string]string{"bus/pci/drivers/nvidia": ""})
	if _, err := Collect(badDriverRoot, nil); err == nil {
		t.Errorf("Collect succeeded with non-directory nvidia driver path, want error")
	}

	// A driver symlink resolving outside sysRoot must be rejected.
	escapeRoot := t.TempDir()
	outsideTarget := t.TempDir()
	symlink(outsideTarget, filepath.Join(escapeRoot, "bus/pci/drivers/nvidia/0000:17:00.0"))
	if _, err := Collect(escapeRoot, nil); err == nil {
		t.Errorf("Collect succeeded with symlink resolving outside sysRoot, want error")
	}
}

func TestCollectWithRDMAAndGPU(t *testing.T) {
	sysRoot := t.TempDir()
	const (
		nicLeaf = "devices/pci0000:07/0000:07:01.0/0000:0c:00.0"
		gpuLeaf = "devices/pci0000:16/0000:16:01.0/0000:17:00.0"
	)
	writeTestFiles(t, sysRoot, map[string]string{
		"class/infiniband_verbs/abi_version":         "6\n",
		"class/infiniband_verbs/uverbs0/dev":         "231:192\n",
		"class/infiniband_verbs/uverbs0/ibdev":       "mlx5_0\n",
		"class/infiniband_verbs/uverbs0/abi_version": "1\n",
		"class/infiniband/mlx5_0/ports/1/gids/0":     "fe80::1\n",
		nicLeaf + "/uevent":                          "DRIVER=mlx5_core\n",
		gpuLeaf + "/class":                           "0x030200\n",
		gpuLeaf + "/uevent":                          "DRIVER=nvidia\n",
		"devices/system/node/has_cpu":                "0-1\n",
	})
	symlink := func(target, name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	symlink(filepath.Join(sysRoot, nicLeaf), filepath.Join(sysRoot, "class/infiniband/mlx5_0/device"))
	symlink(filepath.Join(sysRoot, gpuLeaf), filepath.Join(sysRoot, "bus/pci/drivers/nvidia", filepath.Base(gpuLeaf)))

	snap, err := Collect(sysRoot, []UverbsSpec{{Name: "uverbs0", Major: 231, Minor: 192}})
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if snap == nil || snap.RDMA == nil {
		t.Fatalf("Collect = %+v, want snapshot with RDMA", snap)
	}
	if len(snap.RDMA.Devices) != 1 || snap.RDMA.Devices[0].DriverID == 0 {
		t.Errorf("RDMA devices = %+v, want 1 mlx5 device with non-zero DriverID", snap.RDMA.Devices)
	}
	var paths []string
	for _, n := range snap.PCINodes {
		paths = append(paths, n.Path)
	}
	wantPaths := []string{
		"devices/pci0000:07",
		"devices/pci0000:07/0000:07:01.0",
		nicLeaf,
		"devices/pci0000:16",
		"devices/pci0000:16/0000:16:01.0",
		gpuLeaf,
	}
	if !reflect.DeepEqual(paths, wantPaths) {
		t.Errorf("PCI node paths = %v, want %v", paths, wantPaths)
	}
	if snap.NUMA == nil || snap.NUMA.Aggregate["has_cpu"] != "0-1\n" {
		t.Errorf("NUMA = %+v, want has_cpu 0-1", snap.NUMA)
	}
}

func TestSanitizePCIConfig(t *testing.T) {
	// Short configs (<= 64B) are returned as an independent copy.
	short := []byte("host bridge config")
	gotShort := sanitizePCIConfig(short)
	if !reflect.DeepEqual(gotShort, short) {
		t.Errorf("short config = %q, want %q", gotShort, short)
	}
	short[0] = 'X'
	if gotShort[0] == 'X' {
		t.Errorf("short config aliases input backing array")
	}

	// Empty config file returns (nil, nil) from readPCIConfig.
	emptyPath := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(emptyPath, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if got, err := readPCIConfig(emptyPath); got != nil || err != nil {
		t.Errorf("readPCIConfig(empty) = %v, %v, want nil, nil", got, err)
	}

	// Bridge (type 1) with unaligned capability pointers keeps bridge bus
	// numbers and PCIe link fields while scrubbing other capabilities and
	// high PCI_EXP_FLAGS bits.
	bridgeCfg := make([]byte, 512) // > 256B input must still be capped to 256B
	bridgeCfg[pciStatusOffset] = pciStatusCapList
	bridgeCfg[pciHeaderTypeOffset] = pciHeaderTypeBridge | 0x80 // multi-function bridge
	bridgeCfg[0x18], bridgeCfg[0x19], bridgeCfg[0x1a] = 0x00, 0x01, 0x03
	bridgeCfg[pciCapListOffset] = 0x53 // low 2 bits masked to 0x50
	bridgeCfg[0x50], bridgeCfg[0x51], bridgeCfg[0x52] = 0x01, 0x83, 0x99
	bridgeCfg[0x80], bridgeCfg[0x81] = pciCapIDExp, 0xa0
	bridgeCfg[0x82], bridgeCfg[0x83] = 0x62, 0xff // Downstream Switch Port (0x6), v2
	bridgeCfg[0x84] = 0x77
	copy(bridgeCfg[0x8c:0x90], []byte{0x04, 0x01, 0x02, 0x03})
	copy(bridgeCfg[0x92:0x94], []byte{0x04, 0x11})
	bridgeCfg[0xa0], bridgeCfg[0xa1], bridgeCfg[0xa2] = 0x11, 0x00, 0xbb

	gotBridge := sanitizePCIConfig(bridgeCfg)
	if len(gotBridge) != pciStdConfigSpaceSize {
		t.Fatalf("bridge config len = %d, want %d", len(gotBridge), pciStdConfigSpaceSize)
	}
	if gotBridge[0x18] != 0x00 || gotBridge[0x19] != 0x01 || gotBridge[0x1a] != 0x03 {
		t.Errorf("bridge bus numbers = %x %x %x, want 00 01 03", gotBridge[0x18], gotBridge[0x19], gotBridge[0x1a])
	}
	if gotBridge[pciCapListOffset] != 0x80 || gotBridge[0x80] != pciCapIDExp || gotBridge[0x81] != 0 {
		t.Errorf("bridge cap header = ptr:%#x id:%#x next:%#x", gotBridge[pciCapListOffset], gotBridge[0x80], gotBridge[0x81])
	}
	if gotBridge[0x82] != 0x62 || gotBridge[0x83] != 0x00 {
		t.Errorf("bridge PCI_EXP_FLAGS = %#x %#x, want 0x62 0x00", gotBridge[0x82], gotBridge[0x83])
	}
	if !reflect.DeepEqual(gotBridge[0x8c:0x90], []byte{0x04, 0x01, 0x02, 0x03}) || !reflect.DeepEqual(gotBridge[0x92:0x94], []byte{0x04, 0x11}) {
		t.Errorf("bridge link fields modified: cap=%x sta=%x", gotBridge[0x8c:0x90], gotBridge[0x92:0x94])
	}
	if gotBridge[0x50] != 0 || gotBridge[0x84] != 0 || gotBridge[0xa0] != 0 {
		t.Errorf("privileged bytes leaked: 0x50=%#x 0x84=%#x 0xa0=%#x", gotBridge[0x50], gotBridge[0x84], gotBridge[0xa0])
	}

	// Exact boundary offset 0xec (0xec + 20 == 256) succeeds.
	edgeCfg := make([]byte, 256)
	edgeCfg[pciStatusOffset] = pciStatusCapList
	edgeCfg[pciCapListOffset] = 0xec
	edgeCfg[0xec], edgeCfg[0xed], edgeCfg[0xee] = pciCapIDExp, 0x00, 0x02
	edgeCfg[0xfe], edgeCfg[0xff] = 0x05, 0x11
	gotEdge := sanitizePCIConfig(edgeCfg)
	if len(gotEdge) != 256 || gotEdge[0xfe] != 0x05 || gotEdge[0xff] != 0x11 {
		t.Errorf("boundary 0xec config = len %d tail %x, want len 256 tail 0511", len(gotEdge), gotEdge[len(gotEdge)-2:])
	}

	// Config without PCIe cap, RCiEP/RCEC (no Link registers), cyclic caps,
	// unset CAP_LIST, CardBus header, out-of-range/header cap pointer, all-0xff
	// fault response, or truncated PCIe cap all fall back to an isolated 64B
	// header copy.
	for name, tc := range map[string]func([]byte){
		"no-cap-list": func(b []byte) {},
		"no-pcie-cap": func(b []byte) {
			b[pciStatusOffset] = pciStatusCapList
			b[pciCapListOffset] = 0x40
			b[0x40] = 0x01
		},
		"rciep-v1": func(b []byte) {
			b[pciStatusOffset] = pciStatusCapList
			b[pciCapListOffset] = 0x60
			b[0x60], b[0x61], b[0x62] = pciCapIDExp, 0x6c, 0x91 // RCiEP (0x9), v1
			b[0x6c], b[0x6d], b[0x6e] = 0x09, 0x00, 0xff        // adjacent vendor cap
		},
		"rcec": func(b []byte) {
			b[pciStatusOffset] = pciStatusCapList
			b[pciCapListOffset] = 0x60
			b[0x60], b[0x62] = pciCapIDExp, 0xa2 // RCEC (0xa), v2
		},
		"cyclic-caps": func(b []byte) {
			b[pciStatusOffset] = pciStatusCapList
			b[pciCapListOffset] = 0x40
			b[0x40], b[0x41] = 0x01, 0x40
		},
		"cardbus": func(b []byte) {
			b[pciHeaderTypeOffset] = 2
			b[pciStatusOffset] = pciStatusCapList
			b[pciCapListOffset] = 0x60
			b[0x60] = pciCapIDExp
		},
		"ptr-in-header": func(b []byte) {
			b[pciStatusOffset] = pciStatusCapList
			b[pciCapListOffset] = 0x20
		},
		"truncated-exp": func(b []byte) {
			b[pciStatusOffset] = pciStatusCapList
			b[pciCapListOffset] = 0xf0 // 0xf0 + 20 > 256
			b[0xf0] = pciCapIDExp
		},
		"all-ff": func(b []byte) {
			for i := range b {
				b[i] = 0xff
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			raw := make([]byte, 256)
			raw[0] = 0xde
			raw[0x80] = 0xaa
			tc(raw)
			want := append([]byte(nil), raw[:pciStdHeaderSize]...)
			got := sanitizePCIConfig(raw)
			if len(got) != pciStdHeaderSize || cap(got) != pciStdHeaderSize || !reflect.DeepEqual(got, want) {
				t.Errorf("sanitizePCIConfig(%s) len=%d cap=%d, want isolated 64-byte header", name, len(got), cap(got))
			}
			raw[0] = 0x00
			if got[0] != want[0] {
				t.Errorf("sanitizePCIConfig(%s) aliases input backing array", name)
			}
		})
	}
}
