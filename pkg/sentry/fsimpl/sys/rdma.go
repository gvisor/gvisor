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
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostsysfs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

// This file adds the RDMA devices of a hostsysfs.Snapshot to the PCI tree
// built in hostsysfs.go.
//
// Most attributes are static snapshots. Per-port dynamic state (link state,
// rate, and above all the RoCE GID table, which repopulates whenever the
// paired netdev's netns or addresses change) is served by reading host sysfs
// at access time; those host paths are bind-mounted into the sandbox's chroot.

// addRDMA adds the class subtrees and driver links of the RDMA devices in
// snap to the PCI tree root, and their /sys/class and /sys/bus/pci/drivers
// entries to out.
//
// Precondition: snap.RDMA != nil.
func (fs *filesystem) addRDMA(ctx context.Context, creds *auth.Credentials, root *hostDirTree, snap *hostsysfs.Snapshot, out *hostSysfsDirs) error {
	classIB := map[string]string{}     // ibdev -> symlink target
	classUverbs := map[string]string{} // uverbsN -> symlink target
	classNet := map[string]string{}    // netdev -> symlink target

	// Each leaf PCI function gets a device/driver symlink to its kernel
	// driver (from the DRIVER= line of the leaf's uevent), and
	// /sys/bus/pci/drivers/<driver> a back-symlink to it, which libfabric's
	// EFA provider realpath's to confirm the bound driver during discovery.
	leaves := map[string]bool{}
	for i := range snap.RDMA.Devices {
		leaves[snap.RDMA.Devices[i].LeafPCI] = true
	}
	classPCIDrivers := map[string][]string{} // driver -> leaf PCI paths bound to it
	for _, n := range snap.PCINodes {
		if !leaves[n.Path] || !hostsysfs.IsBDF(path.Base(n.Path)) {
			continue
		}
		for _, line := range strings.Split(n.Attrs["uevent"], "\n") {
			if drv, ok := strings.CutPrefix(line, "DRIVER="); ok && hostsysfs.SafeName(drv) {
				depth := strings.Count(n.Path, "/") + 1
				root.get(n.Path).symlinks["driver"] = strings.Repeat("../", depth) + "bus/pci/drivers/" + drv
				classPCIDrivers[drv] = append(classPCIDrivers[drv], n.Path)
				break
			}
		}
	}

	// Per-device class subtrees under their PCI leaves.
	for i := range snap.RDMA.Devices {
		dev := &snap.RDMA.Devices[i]
		if err := checkRelPath(dev.LeafPCI); err != nil {
			return err
		}
		if !hostsysfs.SafeName(dev.IBDev) || !hostsysfs.SafeName(dev.Uverbs) {
			return fmt.Errorf("unsafe RDMA device names %q/%q", dev.IBDev, dev.Uverbs)
		}
		// From <leaf>/<classdir>/<name>, the PCI function directory is
		// three levels up plus its own name.
		deviceLink := "../../../" + path.Base(dev.LeafPCI)

		// infiniband/<ibdev>/
		ibRel := dev.LeafPCI + "/infiniband/" + dev.IBDev
		ib := root.get(ibRel)
		for name, val := range dev.IBAttrs {
			if hostsysfs.SafeName(name) {
				ib.files[name] = val
			}
		}
		ib.symlinks["device"] = deviceLink
		fs.addPorts(ib, dev)
		classIB[dev.IBDev] = "../../" + ibRel

		// infiniband_verbs/<uverbsN>/
		uvRel := dev.LeafPCI + "/infiniband_verbs/" + dev.Uverbs
		uv := root.get(uvRel)
		// IBDev is the trimmed device name (it is also a path component); the
		// sysfs "ibdev" file holds that name followed by a newline. dev and
		// abi_version were snapshotted verbatim, so they already carry the
		// host's trailing newline.
		uv.files["ibdev"] = dev.IBDev + "\n"
		uv.files["abi_version"] = dev.ABIVersion
		// The RDMA proxy registers the uverbs device at the host's fixed
		// IB uverbs major (IB_UVERBS_MAJOR), so this host "major:minor"
		// already matches the guest /dev/infiniband node and needs no rewrite.
		uv.files["dev"] = dev.Dev
		uv.symlinks["device"] = deviceLink
		classUverbs[dev.Uverbs] = "../../" + uvRel

		// net/<name>/
		for _, nd := range dev.NetDevs {
			if !hostsysfs.SafeName(nd.Name) {
				continue
			}
			netRel := dev.LeafPCI + "/net/" + nd.Name
			nt := root.get(netRel)
			for name, val := range nd.Attrs {
				if hostsysfs.SafeName(name) {
					nt.files[name] = val
				}
			}
			for name, errno := range nd.ErrAttrs {
				if hostsysfs.SafeName(name) && errno > 0 {
					nt.errFiles[name] = errno
				}
			}
			nt.symlinks["device"] = deviceLink
			classNet[nd.Name] = "../../" + netRel
		}
	}

	out.class["infiniband"] = fs.newDir(ctx, creds, defaultSysDirMode, fs.symlinkFarm(ctx, creds, classIB))
	uverbsEntries := fs.symlinkFarm(ctx, creds, classUverbs)
	if snap.RDMA.VerbsABIVersion != "" {
		uverbsEntries["abi_version"] = fs.newStaticFile(ctx, creds, defaultSysMode, snap.RDMA.VerbsABIVersion)
	}
	out.class["infiniband_verbs"] = fs.newDir(ctx, creds, defaultSysDirMode, uverbsEntries)
	if len(classNet) > 0 {
		out.class["net"] = fs.newDir(ctx, creds, defaultSysDirMode, fs.symlinkFarm(ctx, creds, classNet))
	}

	for drv, leaves := range classPCIDrivers {
		entries := map[string]kernfs.Inode{}
		for _, leaf := range leaves {
			entries[path.Base(leaf)] = kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), "../../../../"+leaf)
		}
		out.busPCIDrivers[drv] = fs.newDir(ctx, creds, defaultSysDirMode, entries)
	}
	return nil
}

// addPorts populates <ibdev>/ports/<n>/ with static attributes and
// live host-backed files (GIDs, GID attributes, P_Keys, state, counters).
func (fs *filesystem) addPorts(ib *hostDirTree, dev *hostsysfs.Device) {
	for num, port := range dev.Ports {
		if !hostsysfs.SafeName(num) {
			continue
		}
		hostBase := path.Join("/sys/class/infiniband", dev.IBDev, "ports", num)
		p := ib.get("ports/" + num)
		for name, val := range port.StaticAttrs {
			if hostsysfs.SafeName(name) {
				p.files[name] = val
			}
		}
		for _, name := range port.LiveAttrs {
			if hostsysfs.SafeName(name) {
				p.hostFiles[name] = path.Join(hostBase, name)
			}
		}
		gids := p.get("gids")
		types := p.get("gid_attrs/types")
		ndevs := p.get("gid_attrs/ndevs")
		for _, idx := range port.GIDNames {
			if !hostsysfs.SafeName(idx) {
				continue
			}
			gids.hostFiles[idx] = path.Join(hostBase, "gids", idx)
			types.hostFiles[idx] = path.Join(hostBase, "gid_attrs/types", idx)
			ndevs.hostFiles[idx] = path.Join(hostBase, "gid_attrs/ndevs", idx)
		}
		for _, idx := range port.PKeyNames {
			if hostsysfs.SafeName(idx) {
				p.get("pkeys").hostFiles[idx] = path.Join(hostBase, "pkeys", idx)
			}
		}
		for _, name := range port.CounterNames {
			if hostsysfs.SafeName(name) {
				p.get("counters").hostFiles[name] = path.Join(hostBase, "counters", name)
			}
		}
		for _, name := range port.HWCounterNames {
			if hostsysfs.SafeName(name) {
				p.get("hw_counters").hostFiles[name] = path.Join(hostBase, "hw_counters", name)
			}
		}
	}
}
