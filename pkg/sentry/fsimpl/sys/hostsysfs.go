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

package sys

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/bitmap"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostsysfs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

// This file builds the sysfs surface of the host's GPU and RDMA device
// topology from a hostsysfs.Snapshot. rdma.go adds the RDMA devices.
//
// The layout is path-identical to the host: one canonical subtree under
// /sys/devices/pci... holds every attribute, with the device-class
// directories (infiniband, infiniband_verbs, net) as real directories under
// their PCI leaf, exactly as the kernel lays them out. /sys/class/* and
// /sys/bus/pci/devices contain only symlinks into the canonical subtree,
// with kernel-identical relative targets. Fidelity matters because
// consumers resolve these links with realpath() and then navigate the
// resolved paths: NVML locates GPUs via /sys/bus/pci/devices, libibverbs
// discovers devices via /sys/class/infiniband_verbs, and NCCL's topology
// discovery realpath()s /sys/class/infiniband/<dev>/device, walks the PCI
// hierarchy upward reading bridge attributes, and locates GPUs via
// "/sys/class/pci_bus/<bus>/../../<bdf>".

// hostSysfsDirs is the output of newHostSysfs: subtrees for GetFilesystem
// to graft into the overall /sys hierarchy.
type hostSysfsDirs struct {
	// devices maps the pciXXXX:YY root-complex names to their subtrees,
	// to be added under /sys/devices.
	devices map[string]kernfs.Inode
	// class maps class-directory names (infiniband, infiniband_verbs,
	// net, pci_bus) to symlink-farm directories for /sys/class.
	class map[string]kernfs.Inode
	// busPCIDevices contains the /sys/bus/pci/devices symlinks.
	busPCIDevices map[string]kernfs.Inode
	// busPCIDrivers maps a kernel driver name to its
	// /sys/bus/pci/drivers/<driver> directory of bound-device back-symlinks.
	busPCIDrivers map[string]kernfs.Inode
}

// hostDirTree is the intermediate mutable representation, keyed by entry
// name.
type hostDirTree struct {
	children  map[string]*hostDirTree
	files     map[string]string // static file contents
	hostFiles map[string]string // file name -> host path read at access time
	errFiles  map[string]int32  // file name -> errno every read fails with
	symlinks  map[string]string // link name -> relative target
}

func newHostDirTree() *hostDirTree {
	return &hostDirTree{
		children:  map[string]*hostDirTree{},
		files:     map[string]string{},
		hostFiles: map[string]string{},
		errFiles:  map[string]int32{},
		symlinks:  map[string]string{},
	}
}

// get returns the subtree at relPath (slash-separated), creating
// intermediate directories.
func (t *hostDirTree) get(relPath string) *hostDirTree {
	cur := t
	for _, part := range strings.Split(relPath, "/") {
		if part == "" {
			continue
		}
		next, ok := cur.children[part]
		if !ok {
			next = newHostDirTree()
			cur.children[part] = next
		}
		cur = next
	}
	return cur
}

// newHostSysfs builds the sysfs subtrees of the PCI topology and RDMA
// devices in snap.
func (fs *filesystem) newHostSysfs(ctx context.Context, creds *auth.Credentials, snap *hostsysfs.Snapshot) (*hostSysfsDirs, error) {
	root := newHostDirTree()
	classPCIBus := map[string]string{} // bus ("0000:0c") -> symlink target

	// The canonical PCI hierarchy with per-level static attributes, plus
	// the "subsystem" symlink every PCI device carries. NCCL and other
	// consumers classify a directory as a PCI device by following
	// subsystem to /sys/bus/pci; without it a device reads as "not a PCI
	// device" and topology discovery aborts. The link points into our own
	// synthesized /sys/bus/pci, so it is not a host escape hatch. The
	// bus/<bus> entry each device sits on is created for pci_bus below.
	cores := kernel.KernelFromContext(ctx).ApplicationCores()
	hostNodes := hostCPUNodes(snap.NUMA)
	for _, n := range snap.PCINodes {
		if err := checkRelPath(n.Path); err != nil {
			return nil, err
		}
		d := root.get(n.Path)
		for name, val := range n.Attrs {
			if hostsysfs.SafeName(name) {
				d.files[name] = val
			}
		}
		// CPU-affinity attributes (from pciAttrNames) need to be rewritten.
		// gVisor presents just 1 NUMA node (over CPUs 0..cores-1) to the
		// application. A "-1" numa_node (device on no node) is preserved.
		// Devices keep their relative host locality: a device on the i-th of
		// the n host nodes with CPUs is local to the i-th of n shares of the
		// CPUs, so topology tools such as hwloc still group devices by host
		// node.
		first, end := uint(0), cores
		if v, ok := d.files["numa_node"]; ok && strings.TrimSpace(v) != "-1" {
			first, end = localCPUs(v, hostNodes, cores)
			d.files["numa_node"] = "0\n"
		}
		if _, ok := d.files["local_cpus"]; ok {
			d.files["local_cpus"] = cpuMask(first, end, cores) + "\n"
		}
		if _, ok := d.files["local_cpulist"]; ok {
			d.files["local_cpulist"] = cpuListString(first, end)
		}
		// Sanitized PCI config space (binary). hwloc reads it to rebuild the
		// PCI bridge hierarchy and link speeds; without it aws-ofi-nccl's NCCL
		// topology write fails.
		if len(n.Config) > 0 {
			d.files["config"] = string(n.Config)
		}
		// Root complexes (pciXXXX:YY) carry no subsystem link and sit on
		// no parent bus; only function directories (BDFs) do.
		if hostsysfs.IsBDF(path.Base(n.Path)) {
			// depth of n.Path below /sys == number of "../" to reach /sys.
			depth := strings.Count(n.Path, "/") + 1
			d.symlinks["subsystem"] = strings.Repeat("../", depth) + "bus/pci"
			fs.addPCIBus(root, n.Path, classPCIBus)
		}
	}

	out := &hostSysfsDirs{
		devices:       map[string]kernfs.Inode{},
		class:         map[string]kernfs.Inode{},
		busPCIDevices: map[string]kernfs.Inode{},
		busPCIDrivers: map[string]kernfs.Inode{},
	}
	if snap.RDMA != nil {
		if err := fs.addRDMA(ctx, creds, root, snap, out); err != nil {
			return nil, err
		}
	}

	devicesTree, ok := root.children["devices"]
	if !ok {
		return nil, fmt.Errorf("host sysfs snapshot contains no devices/ paths")
	}
	for name, sub := range devicesTree.children {
		out.devices[name] = fs.buildHostDir(ctx, creds, sub)
	}
	if len(classPCIBus) > 0 {
		out.class["pci_bus"] = fs.newDir(ctx, creds, defaultSysDirMode, fs.symlinkFarm(ctx, creds, classPCIBus))
	}
	for _, n := range snap.PCINodes {
		base := path.Base(n.Path)
		if hostsysfs.IsBDF(base) {
			out.busPCIDevices[base] = kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), "../../../"+n.Path)
		}
	}
	return out, nil
}

// addPCIBus creates <parent-of-leaf>/pci_bus/<bus> (the kernel places a
// bus directory inside the bridge that creates the bus) and records the
// /sys/class/pci_bus symlink. NCCL resolves GPU and NIC positions via
// "/sys/class/pci_bus/<bus>/../../<bdf>".
//
// Precondition: hostsysfs.IsBDF(path.Base(leaf)) == true
func (fs *filesystem) addPCIBus(root *hostDirTree, leaf string, classPCIBus map[string]string) {
	base := path.Base(leaf)
	i := strings.LastIndex(base, ":")
	if i < 0 {
		panic(fmt.Sprintf("PCI leaf %q is not a PCI BDF", leaf))
	}
	bus := base[:i] // "0000:0c" of "0000:0c:00.0"
	parent := path.Dir(leaf)
	root.get(parent + "/pci_bus/" + bus)
	classPCIBus[bus] = "../../" + parent + "/pci_bus/" + bus
}

// hostCPUNodes returns the host's NUMA nodes with CPUs in ascending order.
// Memory-only nodes (e.g. CXL or HBM) have no CPUs to share.
func hostCPUNodes(numa *hostsysfs.NUMA) []uint32 {
	if numa == nil {
		return nil
	}
	// 1024 is Linux's largest MAX_NUMNODES.
	nodes, err := bitmap.ParseList(numa.Aggregate["has_cpu"], 1024)
	if err != nil {
		return nil
	}
	return nodes.ToSlice()
}

// localCPUs returns the share [first, end) of CPUs 0..cores-1 that is local
// to a device on host NUMA node numaNode. hostNodes are the host nodes with
// CPUs, one share each. All CPUs are local if the device's node is not one of
// them, there is a single one, or there are too few CPUs to share.
func localCPUs(numaNode string, hostNodes []uint32, cores uint) (first, end uint) {
	n := uint(len(hostNodes))
	node, err := strconv.ParseUint(strings.TrimSpace(numaNode), 10, 32)
	i := slices.Index(hostNodes, uint32(node))
	if err != nil || i < 0 || n < 2 || cores < n {
		return 0, cores
	}
	return uint(i) * cores / n, (uint(i) + 1) * cores / n
}

// buildHostDir converts a hostDirTree into kernfs inodes.
func (fs *filesystem) buildHostDir(ctx context.Context, creds *auth.Credentials, t *hostDirTree) kernfs.Inode {
	entries := map[string]kernfs.Inode{}
	for name, val := range t.files {
		entries[name] = fs.newStaticFile(ctx, creds, defaultSysMode, val)
	}
	for name, hostPath := range t.hostFiles {
		// Read from host sysfs at file-read time via openat(-1, ...,
		// O_RDONLY|O_NOFOLLOW) (sys.hostFile.Generate); the rdmaproxy seccomp
		// filter allows that openat.
		entries[name] = fs.newHostFile(ctx, creds, defaultSysMode, hostPath)
	}
	for name, errno := range t.errFiles {
		entries[name] = fs.newErrorFile(ctx, creds, defaultSysMode, errno)
	}
	for name, target := range t.symlinks {
		entries[name] = kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target)
	}
	for name, child := range t.children {
		entries[name] = fs.buildHostDir(ctx, creds, child)
	}
	return fs.newDir(ctx, creds, defaultSysDirMode, entries)
}

func (fs *filesystem) symlinkFarm(ctx context.Context, creds *auth.Credentials, targets map[string]string) map[string]kernfs.Inode {
	entries := map[string]kernfs.Inode{}
	for name, target := range targets {
		if hostsysfs.SafeName(name) {
			entries[name] = kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target)
		}
	}
	return entries
}

// checkRelPath validates a snapshot-provided sysfs-relative path: rooted
// under devices/, with every component a safe name (see SafeName).
func checkRelPath(relPath string) error {
	if !strings.HasPrefix(relPath, "devices/") {
		return fmt.Errorf("host sysfs path %q is not under devices/", relPath)
	}
	for _, part := range strings.Split(relPath, "/") {
		if !hostsysfs.SafeName(part) {
			return fmt.Errorf("host sysfs path %q contains unsafe component %q", relPath, part)
		}
	}
	return nil
}
