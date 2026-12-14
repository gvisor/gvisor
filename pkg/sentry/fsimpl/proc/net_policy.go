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

package proc

import (
	"bytes"
	"fmt"
	"math"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/socket/netstack"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/usermem"
)

// +stateify savable
type netPolicySetting uint8

const (
	keepaliveTime netPolicySetting = iota
	keepaliveInterval
	keepaliveProbes
	unprivilegedPortStart
	localPortRange
	devicePolicy
	neighborGC
)

// +stateify savable
type netPolicyFile struct {
	kernfs.DynamicBytesFile
	kind  netPolicySetting
	proto tcpip.NetworkProtocolNumber
	link  string
	index int
}

func openerNetNS(ctx context.Context, k *kernel.Kernel) *inet.Namespace {
	if t := kernel.TaskFromContext(ctx); t != nil {
		return t.NetworkNamespace()
	}
	return k.RootNetworkNamespace()
}

func (f *netPolicyFile) Generate(ctx context.Context, dst *bytes.Buffer) error {
	data := netPolicyData{ns: openerNetNS(ctx, kernel.KernelFromContext(ctx)), file: f}
	return data.Generate(ctx, dst)
}

func (f *netPolicyFile) CheckPermissions(ctx context.Context, creds *auth.Credentials, ats vfs.AccessTypes) error {
	return f.checkPermissions(ctx, creds, openerNetNS(ctx, kernel.KernelFromContext(ctx)), ats)
}

func (f *netPolicyFile) checkPermissions(ctx context.Context, creds *auth.Credentials, ns *inet.Namespace, ats vfs.AccessTypes) error {
	if creds.HasCapabilityIn(linux.CAP_NET_ADMIN, ns.UserNamespace()) && ats&vfs.MayExec == 0 {
		return nil
	}
	return f.DynamicBytesFile.CheckPermissions(ctx, creds, ats)
}

func (f *netPolicyFile) Valid(ctx context.Context, parent *kernfs.Dentry, name string) bool {
	if f.kind != devicePolicy || f.link == "all" || f.link == "default" {
		return true
	}
	return netPolicyLinkExists(ctx, kernel.KernelFromContext(ctx), f.link)
}

func (f *netPolicyFile) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	ns := openerNetNS(ctx, kernel.KernelFromContext(ctx))
	st, ok := ns.Stack().(*netstack.Stack)
	if !ok && (f.kind != localPortRange || ns.Stack() == nil) {
		return nil, linuxerr.ENOENT
	}
	if f.kind == devicePolicy {
		if _, err := st.Stack.IPv4DeviceSetting(f.link, stack.IPv4DeviceSetting(f.index)); err != nil {
			return nil, linuxerr.ENOENT
		}
	}
	ns.IncRef()
	fd := &netPolicyFD{ns: ns}
	data := &netPolicyData{ns: ns, file: f}
	if err := fd.InitWithImpl(fd, rp.Mount(), d, data, f.Locks(), opts.Flags, rp.Credentials()); err != nil {
		ns.DecRef(ctx)
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// +stateify savable
type netPolicyFD struct {
	kernfs.DynamicBytesFD
	ns *inet.Namespace
}

func (fd *netPolicyFD) Release(ctx context.Context) {
	fd.DynamicBytesFD.Release(ctx)
	fd.ns.DecRef(ctx)
}

// +stateify savable
type netPolicyData struct {
	ns   *inet.Namespace
	file *netPolicyFile
}

func (d *netPolicyData) Generate(ctx context.Context, dst *bytes.Buffer) error {
	if d.file.kind == localPortRange {
		return (&portRange{stack: d.ns.Stack()}).Generate(ctx, dst)
	}
	st, ok := d.ns.Stack().(*netstack.Stack)
	if !ok {
		return linuxerr.ENOENT
	}
	f := d.file
	var value int64
	var err tcpip.Error
	switch f.kind {
	case keepaliveTime, keepaliveInterval, keepaliveProbes:
		var v tcpip.TCPKeepaliveDefaultsOption
		err = st.Stack.TransportProtocolOption(header.TCPProtocolNumber, &v)
		switch f.kind {
		case keepaliveTime:
			value = int64(v.Idle / time.Second)
		case keepaliveInterval:
			value = int64(v.Interval / time.Second)
		case keepaliveProbes:
			value = int64(v.Count)
		}
	case unprivilegedPortStart:
		value = int64(st.Stack.PortManager.UnprivilegedPortStart())
	case devicePolicy, neighborGC:
		var v int32
		if f.kind == devicePolicy {
			v, err = st.Stack.IPv4DeviceSetting(f.link, stack.IPv4DeviceSetting(f.index))
		} else {
			v, err = st.Stack.NeighborGCThreshold(f.proto, f.index)
		}
		value = int64(v)
	}
	if err != nil {
		return syserr.TranslateNetstackError(err).ToError()
	}
	_, writeErr := fmt.Fprintf(dst, "%d\n", value)
	return writeErr
}

func (d *netPolicyData) Write(ctx context.Context, fd *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if err := d.file.checkPermissions(ctx, auth.CredentialsFromContext(ctx), d.ns, vfs.MayWrite); err != nil {
		return 0, linuxerr.EPERM
	}
	if d.file.kind == localPortRange {
		return (&portRange{stack: d.ns.Stack()}).Write(ctx, fd, src, offset)
	}
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	st, ok := d.ns.Stack().(*netstack.Stack)
	if !ok {
		return 0, linuxerr.ENOENT
	}
	f := d.file
	var values [1]int32
	n, err := ParseInt32Vec(ctx, src, values[:])
	if err != nil || n == 0 {
		return 0, err
	}
	var setErr tcpip.Error
	switch f.kind {
	case keepaliveTime, keepaliveInterval, keepaliveProbes:
		setErr = st.Stack.SetTransportProtocolOption(header.TCPProtocolNumber, &tcpip.TCPKeepaliveDefaultOption{Setting: stackKeepaliveSetting(f.kind), Value: values[0]})
	case unprivilegedPortStart:
		if values[0] < 0 || values[0] > math.MaxUint16 {
			return 0, linuxerr.EINVAL
		}
		setErr = st.Stack.PortManager.SetUnprivilegedPortStart(uint16(values[0]))
	case devicePolicy:
		setErr = st.Stack.SetIPv4DeviceSetting(f.link, stack.IPv4DeviceSetting(f.index), values[0])
	case neighborGC:
		setErr = st.Stack.SetNeighborGCThreshold(f.proto, f.index, values[0])
	}
	if setErr != nil {
		return 0, syserr.TranslateNetstackError(setErr).ToError()
	}
	return n, nil
}

func stackKeepaliveSetting(s netPolicySetting) tcpip.TCPKeepaliveSetting {
	switch s {
	case keepaliveTime:
		return tcpip.TCPKeepaliveIdle
	case keepaliveInterval:
		return tcpip.TCPKeepaliveInterval
	default:
		return tcpip.TCPKeepaliveProbes
	}
}

func (fs *filesystem) ipv4DevicePolicyFiles(ctx context.Context, root *auth.Credentials, name string) map[string]kernfs.Inode {
	return map[string]kernfs.Inode{
		"rp_filter":      fs.newInode(ctx, root, 0644, &netPolicyFile{kind: devicePolicy, link: name, index: int(stack.IPv4RPFilter)}),
		"src_valid_mark": fs.newInode(ctx, root, 0644, &netPolicyFile{kind: devicePolicy, link: name, index: int(stack.IPv4SourceValidMark)}),
		"proxy_arp":      fs.newInode(ctx, root, 0644, &netPolicyFile{kind: devicePolicy, link: name, index: int(stack.IPv4ProxyARP)}),
	}
}

func (fs *filesystem) neighborGCFiles(ctx context.Context, root *auth.Credentials, proto tcpip.NetworkProtocolNumber) map[string]kernfs.Inode {
	return map[string]kernfs.Inode{
		"gc_thresh1": fs.newInode(ctx, root, 0644, &netPolicyFile{kind: neighborGC, proto: proto, index: 0}),
		"gc_thresh2": fs.newInode(ctx, root, 0644, &netPolicyFile{kind: neighborGC, proto: proto, index: 1}),
		"gc_thresh3": fs.newInode(ctx, root, 0644, &netPolicyFile{kind: neighborGC, proto: proto, index: 2}),
	}
}

func netPolicyLinkExists(ctx context.Context, k *kernel.Kernel, name string) bool {
	st, ok := openerNetNS(ctx, k).Stack().(*netstack.Stack)
	if !ok {
		return false
	}
	_, err := st.Stack.IPv4DeviceSetting(name, stack.IPv4RPFilter)
	return err == nil
}

// +stateify savable
type ipv4DevicePolicyDirFD struct {
	kernfs.GenericDirectoryFD
	children kernfs.OrderedChildren
}

func (fd *ipv4DevicePolicyDirFD) Release(ctx context.Context) {
	fd.children.Destroy(ctx)
}

func (d *lazySysDir) openIPv4DevicePolicyDir(ctx context.Context, rp *vfs.ResolvingPath, kd *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &ipv4DevicePolicyDirFD{}
	fd.children.Init(kernfs.OrderedChildrenOptions{})
	if err := fd.Init(&fd.children, &d.devicePolicyLocks, &opts, kernfs.GenericDirectoryFDOptions{SeekEnd: kernfs.SeekEndZero}); err != nil {
		return nil, err
	}
	children := make(map[string]kernfs.Inode)
	for _, name := range sysSubdirs(d.path, d.k.RootNetworkNamespace().Stack()) {
		child, err := d.StaticDirectory.Lookup(ctx, name)
		if err != nil {
			panic(fmt.Sprintf("missing static device policy directory %q: %v", name, err))
		}
		children[name] = child
	}
	if st, ok := openerNetNS(ctx, d.k).Stack().(*netstack.Stack); ok {
		for _, iface := range st.Interfaces() {
			if _, exists := children[iface.Name]; !exists {
				children[iface.Name] = d.fs.newLazySysDir(ctx, d.creds, d.k, d.path+"/"+iface.Name)
			}
		}
	}
	fd.children.Populate(children)
	vfsfd := fd.VFSFileDescription()
	if err := vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), kd.VFSDentry(), &vfs.FileDescriptionOptions{}); err != nil {
		fd.children.Destroy(ctx)
		return nil, err
	}
	return vfsfd, nil
}

func (fs *filesystem) keepaliveSysctl(ctx context.Context, root *auth.Credentials, st inet.Stack, kind netPolicySetting, fallback string) kernfs.Inode {
	if _, ok := st.(*netstack.Stack); !ok {
		return fs.newInode(ctx, root, 0444, newStaticFile(fallback))
	}
	return fs.newInode(ctx, root, 0644, &netPolicyFile{kind: kind})
}
