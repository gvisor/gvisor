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
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/log"
)

// UverbsSpec identifies one /dev/infiniband/uverbs* device from the
// container's OCI spec.
type UverbsSpec struct {
	// Name is the device file name, e.g. "uverbs0".
	Name string
	// Major and Minor are the char device numbers from the spec.
	Major int64
	Minor int64
}

// Static PCI attribute files captured at every level of the hierarchy.
// uevent is captured verbatim (NCCL parses PCI_SLOT_NAME out of it;
// libibverbs matches drivers on modalias).
var pciAttrNames = []string{
	"class", "vendor", "device", "subsystem_vendor", "subsystem_device",
	"revision", "numa_node", "local_cpus", "local_cpulist",
	"max_link_speed", "max_link_width", "current_link_speed",
	"current_link_width", "modalias", "uevent", "resource",
}

// Static identity attributes of /sys/class/infiniband/<ibdev>/.
var ibAttrNames = []string{
	"node_type", "node_guid", "sys_image_guid", "fw_ver", "board_id",
	"hca_type", "hw_rev", "node_desc",
}

// Per-port attributes served live (they change at runtime: the RoCE GID
// table repopulates when netdevs move namespaces and acquire addresses;
// link state and rate can change on retrain).
var portLiveAttrNames = []string{
	"state", "phys_state", "rate", "lid", "lid_mask_count", "sm_lid", "sm_sl",
}

// Per-port attributes that are fixed for the sandbox lifetime.
var portStaticAttrNames = []string{"link_layer", "cap_mask"}

// Curated netdev attribute set (see NetDev for why these are static).
var netAttrNames = []string{
	"address", "addr_len", "type", "dev_id", "dev_port", "mtu", "speed",
	"duplex", "operstate", "carrier", "ifindex",
}

// NUMA aggregate range files.
var numaAggregateNames = []string{
	"online", "possible", "has_cpu", "has_memory", "has_normal_memory",
}

// GPU/accelerator PCI drivers whose bound functions are included as leaves
// (beyond the NIC leaves derived from the spec). Selecting by driver binding
// skips unrelated VGA/bridge devices (such as BMC graphics or chipset bridges),
// as well as GPUs that are unbound or bound to VFIO whose config space reads
// can block during VM resets.
var gpuDriverNames = []string{"nvidia", "nvidia-nvswitch"}

// Maps a host PCI driver module name (the DRIVER= field of the leaf PCI
// function's uevent) to the kernel's enum rdma_driver_id value
// (linux.RDMA_DRIVER_*) of the RDMA driver stacked on that module. The
// sentry's NETLINK_RDMA shim reports it in RDMA_NLDEV_ATTR_UVERBS_DRIVER_ID,
// which is how libibverbs binds a provider library before its fallback to PCI
// ID matching.
var rdmaDriverIDFromName = map[string]uint32{
	"mlx5_core": linux.RDMA_DRIVER_MLX5,
	"irdma":     linux.RDMA_DRIVER_IRDMA,
	"ice":       linux.RDMA_DRIVER_IRDMA,
	"idpf":      linux.RDMA_DRIVER_IRDMA,
	"i40e":      linux.RDMA_DRIVER_I40IW,
	"efa":       linux.RDMA_DRIVER_EFA,
}

// Collect builds a snapshot of the host's GPUs and the given spec RDMA
// devices, if any, by reading host sysfs rooted at sysRoot (normally "/sys";
// overridable for tests). It returns (nil, nil) if there are no such devices.
//
// The snapshot is collected by runsc during sandbox creation (while host
// sysfs is still reachable, before pivot_root) and consumed by the sentry's
// sysfs implementation to build a virtual /sys tree that is path-identical
// to the host layout: one canonical /sys/devices/pci... subtree per device,
// with /sys/class/* and /sys/bus/pci/devices as pure symlink farms. Path
// identity matters because consumers (libibverbs, NCCL, NVML) resolve
// symlinks with realpath() and walk the resolved paths.
//
// Only the host's GPUs and devices derived from the container's OCI spec are
// captured: the closure starts at the GPU PCI functions and the spec's
// /dev/infiniband/uverbs* entries, and expands to their ibdevs, associated
// netdevs, PCI ancestor chains, the PCI functions NCCL reads in place of each
// NIC (see addNCCLMergePaths), and the NUMA node topology. Nothing outside
// that closure is exposed to the sandbox.
//
// With uverbs devices, it must run while the RDMA netdevs are still in the
// host netns.
func Collect(sysRoot string, uverbs []UverbsSpec) (*Snapshot, error) {
	s := &Snapshot{}
	if len(uverbs) > 0 {
		abi, err := mustReadAttr(path.Join(sysRoot, "class/infiniband_verbs/abi_version"))
		if err != nil {
			return nil, fmt.Errorf("reading verbs abi_version: %w", err)
		}
		s.RDMA = &RDMA{VerbsABIVersion: abi}
	}

	// pciPaths accumulates every PCI directory (relative to sysRoot) in
	// the closure; expanded with ancestors below.
	pciPaths := make(map[string]bool)

	for _, u := range uverbs {
		if !SafeName(u.Name) {
			return nil, fmt.Errorf("unsafe uverbs device name %q", u.Name)
		}
		uvDir := path.Join(sysRoot, "class/infiniband_verbs", u.Name)
		// dev is reproduced verbatim as the uverbs "dev" file, but the
		// major:minor check needs the value without its trailing newline.
		dev, err := mustReadAttr(path.Join(uvDir, "dev"))
		if err != nil {
			return nil, fmt.Errorf("uverbs device %q: reading dev: %w", u.Name, err)
		}
		if want := fmt.Sprintf("%d:%d", u.Major, u.Minor); strings.TrimSpace(dev) != want {
			return nil, fmt.Errorf("uverbs device %q: sysfs dev is %q but the "+
				"OCI spec says %q; the host may have renumbered devices since "+
				"the spec was built", u.Name, strings.TrimSpace(dev), want)
		}
		// ibdev is a directory name (used in paths and symlink targets), so
		// keep the trimmed value; its file reproduction re-adds the newline.
		ibdevRaw, err := mustReadAttr(path.Join(uvDir, "ibdev"))
		if err != nil {
			return nil, fmt.Errorf("uverbs device %q: reading ibdev: %w", u.Name, err)
		}
		ibdev := strings.TrimSpace(ibdevRaw)
		if !SafeName(ibdev) {
			return nil, fmt.Errorf("uverbs device %q: unusable ibdev name %q", u.Name, ibdev)
		}
		ibDir := path.Join(sysRoot, "class/infiniband", ibdev)

		leaf, err := relRealpath(sysRoot, path.Join(ibDir, "device"))
		if err != nil {
			return nil, fmt.Errorf("resolving PCI device of %s: %w", ibdev, err)
		}
		if err := addWithAncestors(pciPaths, leaf); err != nil {
			return nil, fmt.Errorf("ibdev %s: %w", ibdev, err)
		}
		if err := addNCCLMergePaths(sysRoot, pciPaths, leaf); err != nil {
			return nil, fmt.Errorf("ibdev %s: %w", ibdev, err)
		}

		abiVersion, err := mustReadAttr(path.Join(uvDir, "abi_version"))
		if err != nil {
			return nil, fmt.Errorf("uverbs device %q: reading abi_version: %w", u.Name, err)
		}
		ibAttrs, err := readAttrs(ibDir, ibAttrNames)
		if err != nil {
			return nil, fmt.Errorf("ibdev %s: %w", ibdev, err)
		}
		d := Device{
			Uverbs:     u.Name,
			IBDev:      ibdev,
			LeafPCI:    leaf,
			Dev:        dev,
			ABIVersion: abiVersion,
			IBAttrs:    ibAttrs,
			Ports:      map[string]Port{},
		}
		if err := d.collectPorts(ibDir); err != nil {
			return nil, fmt.Errorf("ibdev %s: %w", ibdev, err)
		}
		if err := d.collectNetDevs(sysRoot, path.Join(ibDir, "device/net")); err != nil {
			return nil, fmt.Errorf("ibdev %s: %w", ibdev, err)
		}
		s.RDMA.Devices = append(s.RDMA.Devices, d)
	}

	// GPU/accelerator leaves bound to the GPU kernel drivers; fold each into
	// the PCI closure so its ancestors are materialized alongside the NIC
	// leaves.
	gpus, err := gpuLeaves(sysRoot)
	if err != nil {
		return nil, err
	}
	for _, g := range gpus {
		// Unlike the NICs, GPUs do not come from the spec, so leave out
		// those outside the PCI hierarchy (e.g. below VMBus in Hyper-V
		// guests) instead of failing.
		if err := addWithAncestors(pciPaths, g); err != nil {
			log.Warningf("Not exposing GPU in sysfs: %v", err)
		}
	}
	if len(pciPaths) == 0 {
		return nil, nil
	}

	// Materialize every PCI node with its static attributes and config space.
	for p := range pciPaths {
		attrs, err := readAttrs(path.Join(sysRoot, p), pciAttrNames)
		if err != nil {
			return nil, fmt.Errorf("PCI node %q: %w", p, err)
		}
		// config is best-effort: root complexes and some bridges lack it.
		config, err := readPCIConfig(path.Join(sysRoot, p, "config"))
		if err != nil {
			return nil, fmt.Errorf("reading PCI config of %q: %w", p, err)
		}
		s.PCINodes = append(s.PCINodes, PCINode{Path: p, Attrs: attrs, Config: config})
	}
	sort.Slice(s.PCINodes, func(i, j int) bool { return s.PCINodes[i].Path < s.PCINodes[j].Path })

	// Assign driver IDs to each driver by matching the driver name from the
	// DRIVER= line in the uevent of each PCI node.
	if s.RDMA != nil {
		uevents := make(map[string]string, len(s.PCINodes))
		for i := range s.PCINodes {
			uevents[s.PCINodes[i].Path] = s.PCINodes[i].Attrs["uevent"]
		}
		for i := range s.RDMA.Devices {
			driver_name, err := pciDriverName(uevents[s.RDMA.Devices[i].LeafPCI])
			if err != nil {
				return nil, err
			}
			s.RDMA.Devices[i].DriverID = rdmaDriverIDFromName[driver_name]
		}
	}

	numa, err := collectNUMA(sysRoot)
	if err != nil {
		return nil, err
	}
	s.NUMA = numa
	return s, nil
}

// addWithAncestors records leaf and every ancestor directory whose name is
// a PCI function or root complex. The walk is textual: no symlinks are
// followed (leaf is already fully resolved). On error, set is unchanged, so
// that a caller that goes on with the other leaves holds no part of this one.
func addWithAncestors(set map[string]bool, leaf string) error {
	if !strings.HasPrefix(leaf, "devices/pci") {
		return fmt.Errorf("PCI path %q is not under devices/pci*", leaf)
	}
	var walked []string
	p := leaf
	for {
		base := path.Base(p)
		if bdfRE.MatchString(base) {
			walked = append(walked, p)
			p = path.Dir(p)
			continue
		}
		if len(walked) == 0 || !pciRootRE.MatchString(base) {
			return fmt.Errorf("unexpected component %q in PCI path %q", base, leaf)
		}
		walked = append(walked, p)
		p = path.Dir(p)
		if p == "devices" {
			for _, w := range walked {
				set[w] = true
			}
			return nil
		}
	}
}

// addNCCLMergePaths records the PCI functions that NCCL reads in place of a
// NIC leaf. NCCL merges the ports of a multi-port NIC by rewriting the leaf's
// address to function 0 of its slot, and by default (NCCL_IB_MERGE_VFS=1)
// merges virtual functions by also rewriting the slot to 0. It then treats the
// PCI function at the rewritten address as the NIC, whatever that function
// is: e.g. a host bridge in VMs that place NICs directly on a root bus.
func addNCCLMergePaths(sysRoot string, set map[string]bool, leaf string) error {
	dir, bdf := path.Split(leaf)
	if !bdfRE.MatchString(bdf) {
		return fmt.Errorf("PCI path %q does not end in a PCI function", leaf)
	}
	// bdf is "DDDD:BB:SS.F".
	for _, p := range []string{
		dir + bdf[:len(bdf)-1] + "0",
		dir + bdf[:len(bdf)-4] + "00.0",
	} {
		if set[p] {
			continue
		}
		if _, err := os.Lstat(path.Join(sysRoot, p)); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return err
		}
		set[p] = true
	}
	return nil
}

func (d *Device) collectPorts(ibDir string) error {
	portsDir := path.Join(ibDir, "ports")
	ents, err := os.ReadDir(portsDir)
	if err != nil {
		return fmt.Errorf("reading %q: %w", portsDir, err)
	}
	for _, e := range ents {
		num := e.Name()
		if !SafeName(num) {
			continue
		}
		pDir := path.Join(portsDir, num)
		staticAttrs, err := readAttrs(pDir, portStaticAttrNames)
		if err != nil {
			return fmt.Errorf("port %s: %w", num, err)
		}
		// gids is a mandatory part of every IB/RoCE port; its absence
		// means a broken port tree, so any failure is fatal. pkeys, counters
		// and hw_counters vary by device, so a missing directory is tolerated.
		gids, err := listSafeNames(path.Join(pDir, "gids"))
		if err != nil {
			return fmt.Errorf("port %s: %w", num, err)
		}
		pkeys, err := listOptionalNames(path.Join(pDir, "pkeys"))
		if err != nil {
			return fmt.Errorf("port %s: %w", num, err)
		}
		counters, err := listOptionalNames(path.Join(pDir, "counters"))
		if err != nil {
			return fmt.Errorf("port %s: %w", num, err)
		}
		hwCounters, err := listOptionalNames(path.Join(pDir, "hw_counters"))
		if err != nil {
			return fmt.Errorf("port %s: %w", num, err)
		}
		d.Ports[num] = Port{
			StaticAttrs:    staticAttrs,
			LiveAttrs:      append([]string{}, portLiveAttrNames...),
			GIDNames:       gids,
			PKeyNames:      pkeys,
			CounterNames:   counters,
			HWCounterNames: hwCounters,
		}
	}
	if len(d.Ports) == 0 {
		return fmt.Errorf("no ports under %q", portsDir)
	}
	return nil
}

func (d *Device) collectNetDevs(sysRoot, netDir string) error {
	ents, err := os.ReadDir(netDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// InfiniBand-link-layer devices may have no netdev; fine.
			return nil
		}
		return fmt.Errorf("reading %q: %w", netDir, err)
	}
	for _, e := range ents {
		name := e.Name()
		if !SafeName(name) {
			continue
		}
		nd := NetDev{Name: name, Attrs: map[string]string{}, ErrAttrs: map[string]int32{}}
		for _, attr := range netAttrNames {
			p := path.Join(sysRoot, "class/net", name, attr)
			content, present, err := readAttr(p)
			if err != nil {
				// The kernel fails reads of some attributes with EINVAL while
				// the link is down. Record the errno so the sandbox reproduces it.
				if errors.Is(err, unix.EINVAL) {
					nd.ErrAttrs[attr] = int32(unix.EINVAL)
					continue
				}
				return fmt.Errorf("reading %q: %w", p, err)
			}
			if present {
				nd.Attrs[attr] = content
			}
		}
		d.NetDevs = append(d.NetDevs, nd)
	}
	sort.Slice(d.NetDevs, func(i, j int) bool { return d.NetDevs[i].Name < d.NetDevs[j].Name })
	return nil
}

// gpuLeaves returns the leaf paths (relative to sysRoot) of every host GPU
// and NVSwitch bound to the drivers in gpuDriverNames. NCCL needs the GPU PCI
// positions to compute GPU<->NIC distance, and NVML the GPU topology. We
// include all such host devices: the exposure is read-only PCI metadata (NCCL
// discovers GPUs via CUDA, not sysfs, so extra nodes are inert). Selecting by
// driver binding leaves out unrelated VGA/bridge devices and GPUs that are
// unbound or bound to VFIO, whose config space reads block during VM resets.
func gpuLeaves(sysRoot string) ([]string, error) {
	var leaves []string
	for _, driver := range gpuDriverNames {
		driverDir := path.Join(sysRoot, "bus/pci/drivers", driver)
		names, err := listOptionalNames(driverDir)
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			if !bdfRE.MatchString(name) {
				continue
			}
			leaf, err := relRealpath(sysRoot, path.Join(driverDir, name))
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					// The device was unbound or removed mid-scan; skip it.
					continue
				}
				return nil, fmt.Errorf("resolving PCI path of GPU %q: %w", name, err)
			}
			leaves = append(leaves, leaf)
		}
	}
	return leaves, nil
}

func collectNUMA(sysRoot string) (*NUMA, error) {
	nodeDir := path.Join(sysRoot, "devices/system/node")
	if _, err := os.Stat(nodeDir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// Non-NUMA system (or tests): no node topology to expose.
			return nil, nil
		}
		return nil, fmt.Errorf("statting %q: %w", nodeDir, err)
	}
	agg, err := readAttrs(nodeDir, numaAggregateNames)
	if err != nil {
		return nil, err
	}
	return &NUMA{Aggregate: agg}, nil
}

// pciDriverName returns the DRIVER= field of a PCI uevent, or errors if
// field is missing.
func pciDriverName(uevent string) (string, error) {
	for _, line := range strings.Split(uevent, "\n") {
		if driver, ok := strings.CutPrefix(line, "DRIVER="); ok {
			return driver, nil
		}
	}
	return "", errors.New("DRIVER= field not found in uevent")
}

// relRealpath resolves p and returns it relative to sysRoot.
func relRealpath(sysRoot, p string) (string, error) {
	root, err := filepath.EvalSymlinks(sysRoot)
	if err != nil {
		return "", err
	}
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, r)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%q resolves outside %q", p, sysRoot)
	}
	return rel, nil
}

// readAttr reads the attribute file at p and returns its contents. present is
// false only when the file is absent (ENOENT). Any other error (permissions,
// I/O) is returned rather than swallowed.
func readAttr(p string) (content string, present bool, err error) {
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	return string(b), true, nil
}

// mustReadAttr reads an attribute file that is expected to have. Unlike
// readAttr, it treats absence (ENOENT) as an error.
func mustReadAttr(p string) (string, error) {
	content, present, err := readAttr(p)
	if err != nil {
		return "", err
	}
	if !present {
		return "", fmt.Errorf("required sysfs file %q is missing", p)
	}
	return content, nil
}

// readAttrs reads the named attribute files under dir. Absent files (ENOENT)
// are omitted so the sandbox mirrors the host's exact set of files. Any
// non-ENOENT read error aborts collection.
func readAttrs(dir string, names []string) (map[string]string, error) {
	m := make(map[string]string)
	for _, name := range names {
		p := path.Join(dir, name)
		content, present, err := readAttr(p)
		if err != nil {
			return nil, fmt.Errorf("reading %q: %w", p, err)
		}
		if present {
			m[name] = content
		}
	}
	return m, nil
}

// listSafeNames returns the safe entry names under dir, sorted. The ReadDir
// error is returned (never swallowed); callers decide whether an absent
// directory is acceptable (see listOptionalNames).
func listSafeNames(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading %q: %w", dir, err)
	}
	var names []string
	for _, e := range ents {
		if SafeName(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

// listOptionalNames is listSafeNames for a directory that may legitimately be
// absent: a missing directory yields (nil, nil), but a read error is still
// surfaced.
func listOptionalNames(dir string) ([]string, error) {
	names, err := listSafeNames(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return names, err
}

const (
	pciStdHeaderSize = 64
	// pciStdConfigSpaceSize is the size of the standard PCI configuration space
	// (0x00..0xFF). Reading past 256 bytes into PCIe extended config space (up to
	// 4096 bytes) issues 16x as many ECAM reads under Linux's global pci_lock,
	// adding hundreds of milliseconds per boot on multi-GPU hosts and serializing
	// concurrent sandbox starts.
	pciStdConfigSpaceSize = 256

	pciStatusOffset     = 0x06
	pciStatusCapList    = 0x0010
	pciHeaderTypeOffset = 0x0e
	pciHeaderTypeMask   = 0x7f
	pciHeaderTypeNormal = 0
	pciHeaderTypeBridge = 1
	pciCapListOffset    = 0x34
	pciCapIDExp         = 0x10
	pciExpMinSize       = 20
	pciExpFlagsOffset   = 0x02
	pciExpLnkCapOffset  = 0x0c
	pciExpLnkCapSize    = 4
	pciExpLnkStaOffset  = 0x12
	pciExpLnkStaSize    = 2
)

// pcieTypeHasLink reports whether a PCIe Device/Port Type (PCI_EXP_FLAGS bits
// 7:4) implements the Link Capabilities and Link Status registers (matches
// Linux pcie_cap_has_lnkctl). Root Complex Integrated Endpoints (0x9) and Event
// Collectors (0xa) do not; under PCIe capability v1 their capability structure
// ends at +0x0c where another capability may begin.
func pcieTypeHasLink(devType byte) bool {
	switch devType {
	case 0x0, // Endpoint
		0x1, // Legacy Endpoint
		0x4, // Root Port
		0x5, // Upstream Switch Port
		0x6, // Downstream Switch Port
		0x7, // PCIe-to-PCI Bridge
		0x8: // PCI-to-PCIe Bridge
		return true
	default:
		return false
	}
}

func readPCIConfig(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, pciStdConfigSpaceSize)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	return sanitizePCIConfig(buf[:n]), nil
}

// sanitizePCIConfig limits a PCI config space snapshot to the unprivileged
// 64-byte standard header plus only the read-only PCIe capability fields
// (capability flags, Link Capabilities, and Link Status) used by topology tools
// such as hwloc. On native Linux, bytes >= 64 require CAP_SYS_ADMIN in
// init_user_ns, which runsc may hold during chroot setup (e.g. under
// --network=host), while the sentry serves the config file mode 0444 to any
// container reader. Scrubbing all other capabilities and registers avoids
// exposing privileged config space while keeping bridge and link-speed
// discovery working. Always returns an independent slice so no privileged bytes
// remain in the backing array.
func sanitizePCIConfig(raw []byte) []byte {
	if len(raw) <= pciStdHeaderSize {
		return bytes.Clone(raw)
	}
	if len(raw) > pciStdConfigSpaceSize {
		raw = raw[:pciStdConfigSpaceSize]
	}
	hdrType := raw[pciHeaderTypeOffset] & pciHeaderTypeMask
	if hdrType != pciHeaderTypeNormal && hdrType != pciHeaderTypeBridge {
		return bytes.Clone(raw[:pciStdHeaderSize])
	}
	if binary.LittleEndian.Uint16(raw[pciStatusOffset:pciStatusOffset+2])&pciStatusCapList == 0 {
		return bytes.Clone(raw[:pciStdHeaderSize])
	}

	var seen [pciStdConfigSpaceSize / 4]bool
	ptr := int(raw[pciCapListOffset] & 0xfc)
	for ptr >= pciStdHeaderSize && ptr+2 <= len(raw) {
		slot := ptr / 4
		if slot >= len(seen) || seen[slot] {
			break
		}
		seen[slot] = true
		if raw[ptr] == pciCapIDExp {
			if ptr+pciExpMinSize > len(raw) {
				break
			}
			devType := (raw[ptr+pciExpFlagsOffset] >> 4) & 0x0f
			if !pcieTypeHasLink(devType) {
				break
			}
			out := make([]byte, len(raw))
			copy(out[:pciStdHeaderSize], raw[:pciStdHeaderSize])
			out[pciCapListOffset] = byte(ptr)
			out[ptr] = pciCapIDExp
			out[ptr+1] = 0
			// Keep only the low byte of PCI_EXP_FLAGS (version and device/port
			// type); clear the Slot Implemented bit (SLTCAP is zeroed) and the
			// interrupt message number.
			out[ptr+pciExpFlagsOffset] = raw[ptr+pciExpFlagsOffset]
			copy(out[ptr+pciExpLnkCapOffset:ptr+pciExpLnkCapOffset+pciExpLnkCapSize],
				raw[ptr+pciExpLnkCapOffset:ptr+pciExpLnkCapOffset+pciExpLnkCapSize])
			copy(out[ptr+pciExpLnkStaOffset:ptr+pciExpLnkStaOffset+pciExpLnkStaSize],
				raw[ptr+pciExpLnkStaOffset:ptr+pciExpLnkStaOffset+pciExpLnkStaSize])
			return out
		}
		ptr = int(raw[ptr+1] & 0xfc)
	}
	return bytes.Clone(raw[:pciStdHeaderSize])
}
