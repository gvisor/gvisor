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
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/usermem"
)

// +stateify savable
type netPolicySetting uint8

const (
	devicePolicy netPolicySetting = iota
)

// +stateify savable
type netPolicyFile struct {
	kernfs.DynamicBytesFile
	kind  netPolicySetting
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
	data, err := f.openData(openerNetNS(ctx, kernel.KernelFromContext(ctx)))
	if err != nil {
		return err
	}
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

func (f *netPolicyFile) openData(ns *inet.Namespace) (*netPolicyData, error) {
	st, ok := ns.Stack().(*netstack.Stack)
	if !ok {
		return nil, linuxerr.ENOENT
	}
	data := &netPolicyData{ns: ns, file: f}
	if f.kind == devicePolicy {
		registration, err := st.Stack.OpenIPv4Device(f.link)
		if err != nil {
			return nil, linuxerr.ENOENT
		}
		data.registration = registration
	}
	return data, nil
}

func (f *netPolicyFile) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	ns := openerNetNS(ctx, kernel.KernelFromContext(ctx))
	data, err := f.openData(ns)
	if err != nil {
		return nil, err
	}
	ns.IncRef()
	fd := &netPolicyFD{policy: data}
	if err := fd.InitWithImpl(fd, rp.Mount(), d, data, f.Locks(), opts.Flags, rp.Credentials()); err != nil {
		ns.DecRef(ctx)
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// +stateify savable
type netPolicyFD struct {
	kernfs.DynamicBytesFD
	policy *netPolicyData
}

// DynamicBytesFD may satisfy a continued read from its cache without
// calling Generate. The registration must still be live for that read.
func (fd *netPolicyFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	if err := fd.policy.checkRegistration(); err != nil {
		return 0, err
	}
	return fd.DynamicBytesFD.Read(ctx, dst, opts)
}

// PRead implements vfs.FileDescriptionImpl.PRead.
func (fd *netPolicyFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	if err := fd.policy.checkRegistration(); err != nil {
		return 0, err
	}
	return fd.DynamicBytesFD.PRead(ctx, dst, offset, opts)
}

func (fd *netPolicyFD) Release(ctx context.Context) {
	fd.DynamicBytesFD.Release(ctx)
	fd.policy.ns.DecRef(ctx)
}

// +stateify savable
type netPolicyData struct {
	ns           *inet.Namespace
	file         *netPolicyFile
	registration *stack.IPv4DeviceRegistration
}

func (d *netPolicyData) checkRegistration() error {
	if d.registration == nil {
		return nil
	}
	st, ok := d.ns.Stack().(*netstack.Stack)
	if !ok || !d.registration.Valid(st.Stack) {
		return linuxerr.ENOENT
	}
	return nil
}

func (d *netPolicyData) Generate(ctx context.Context, dst *bytes.Buffer) error {
	st, ok := d.ns.Stack().(*netstack.Stack)
	if !ok {
		return linuxerr.ENOENT
	}
	f := d.file
	var value int64
	var err tcpip.Error
	switch f.kind {
	case devicePolicy:
		var v int32
		v, err = d.registration.Read(st.Stack, stack.IPv4DeviceSetting(f.index))
		value = int64(v)
	}
	if err != nil {
		return syserr.TranslateNetstackError(err).ToError()
	}
	_, writeErr := fmt.Fprintf(dst, "%d\n", value)
	return writeErr
}

func (d *netPolicyData) Write(ctx context.Context, fd *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if err := d.checkRegistration(); err != nil {
		return 0, err
	}
	if err := d.file.checkPermissions(ctx, auth.CredentialsFromContext(ctx), d.ns, vfs.MayWrite); err != nil {
		return 0, linuxerr.EPERM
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
	case devicePolicy:
		setErr = d.registration.Write(st.Stack, stack.IPv4DeviceSetting(f.index), values[0])
	}
	if setErr != nil {
		return 0, syserr.TranslateNetstackError(setErr).ToError()
	}
	return n, nil
}

func (fs *filesystem) ipv4DevicePolicyFiles(ctx context.Context, root *auth.Credentials, name string) map[string]kernfs.Inode {
	return map[string]kernfs.Inode{
		"rp_filter":      fs.newInode(ctx, root, 0644, &netPolicyFile{kind: devicePolicy, link: name, index: int(stack.IPv4RPFilter)}),
		"src_valid_mark": fs.newInode(ctx, root, 0644, &netPolicyFile{kind: devicePolicy, link: name, index: int(stack.IPv4SourceValidMark)}),
		"proxy_arp":      fs.newInode(ctx, root, 0644, &netPolicyFile{kind: devicePolicy, link: name, index: int(stack.IPv4ProxyARP)}),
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
	for _, name := range sysSubdirs(d.path) {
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
