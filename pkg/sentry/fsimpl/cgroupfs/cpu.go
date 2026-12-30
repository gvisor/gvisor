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

package cgroupfs

import (
	"bytes"
	"fmt"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

// +stateify savable
type cpuController struct {
	controllerCommon
	controllerStateless
	controllerNoResource

	// mu protects the CFS fields.
	mu sync.Mutex `state:"nosave"`

	// cfsSet is set once the CFS quota or period is written. Until then the
	// cgroup reports defaults.
	//
	// +checklocks:mu
	cfsSet bool

	// CFS bandwidth control parameters, values in microseconds.
	//
	// +checklocks:mu
	cfsPeriod int64
	// +checklocks:mu
	cfsQuota int64

	// defaults is shared by every cpu cgroup of the hierarchy, so that
	// UpdateCPUDefaults reaches cgroups created concurrently with it.
	defaults *cpuCFSDefaults

	// CPU shares, values should be (num core * 1024).
	shares atomicbitops.Int64
}

var _ controller = (*cpuController)(nil)

// cpuCFSDefaults are the CFS quota and period of cpu cgroups whose own were
// never written.
//
// +stateify savable
type cpuCFSDefaults struct {
	mu sync.Mutex `state:"nosave"`

	// +checklocks:mu
	period int64
	// +checklocks:mu
	quota int64
}

func (d *cpuCFSDefaults) get() (quota, period int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.quota, d.period
}

func (d *cpuCFSDefaults) set(quota, period int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.quota, d.period = quota, period
}

func newCPUController(fs *filesystem, defaults map[string]int64) *cpuController {
	// Default values for controller parameters from Linux.
	cfs := &cpuCFSDefaults{period: 100000, quota: -1}
	c := &cpuController{
		defaults: cfs,
		shares:   atomicbitops.FromInt64(1024),
	}

	if val, ok := defaults["cpu.cfs_period_us"]; ok {
		cfs.period = val
		delete(defaults, "cpu.cfs_period_us")
	}
	if val, ok := defaults["cpu.cfs_quota_us"]; ok {
		cfs.quota = val
		delete(defaults, "cpu.cfs_quota_us")
	}
	if val, ok := defaults["cpu.shares"]; ok {
		c.shares = atomicbitops.FromInt64(val)
		delete(defaults, "cpu.shares")
	}

	c.controllerCommon.init(kernel.CgroupControllerCPU, fs)
	return c
}

// Clone implements controller.Clone.
func (c *cpuController) Clone() controller {
	c.mu.Lock()
	defer c.mu.Unlock()
	new := &cpuController{
		cfsSet:    c.cfsSet,
		cfsPeriod: c.cfsPeriod,
		cfsQuota:  c.cfsQuota,
		defaults:  c.defaults,
		shares:    atomicbitops.FromInt64(c.shares.Load()),
	}
	new.controllerCommon.cloneFromParent(c)
	return new
}

// AddControlFiles implements controller.AddControlFiles.
func (c *cpuController) AddControlFiles(ctx context.Context, creds *auth.Credentials, _ *cgroupInode, contents map[string]kernfs.Inode) {
	contents["cpu.cfs_period_us"] = c.newCFSFile(ctx, creds, true /* period */)
	contents["cpu.cfs_quota_us"] = c.newCFSFile(ctx, creds, false /* period */)
	contents["cpu.shares"] = c.fs.newStubControllerFile(ctx, creds, &c.shares, true)
}

// +checklocks:c.mu
func (c *cpuController) cfsLocked() (quota, period int64) {
	if c.cfsSet {
		return c.cfsQuota, c.cfsPeriod
	}
	return c.defaults.get()
}

// UpdateCPUDefaults sets the CFS quota and period reported by the cpu cgroups
// in vfsfs whose own were never written.
func UpdateCPUDefaults(vfsfs *vfs.Filesystem, defaults map[string]int64) {
	fs := vfsfs.Impl().(*filesystem)
	if c, ok := fs.root.Inode().(*cgroupInode).controllers[kernel.CgroupControllerCPU].(*cpuController); ok {
		c.defaults.set(defaults["cpu.cfs_quota_us"], defaults["cpu.cfs_period_us"])
	}
}

// cpuCFSFile is cpu.cfs_period_us or cpu.cfs_quota_us.
//
// +stateify savable
type cpuCFSFile struct {
	controllerFile
	c      *cpuController
	period bool
}

var _ controllerFileImpl = (*cpuCFSFile)(nil)

func (c *cpuController) newCFSFile(ctx context.Context, creds *auth.Credentials, period bool) kernfs.Inode {
	f := &cpuCFSFile{
		controllerFile: controllerFile{allowBackgroundAccess: true},
		c:              c,
		period:         period,
	}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, c.fs.devMinor, c.fs.NextIno(), f, writableFileMode)
	return f
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *cpuCFSFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	f.c.mu.Lock()
	quota, period := f.c.cfsLocked()
	f.c.mu.Unlock()
	if f.period {
		fmt.Fprintf(buf, "%d\n", period)
	} else {
		fmt.Fprintf(buf, "%d\n", quota)
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *cpuCFSFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	return f.WriteBackground(ctx, src)
}

// WriteBackground implements writableControllerFileImpl.WriteBackground.
func (f *cpuCFSFile) WriteBackground(ctx context.Context, src usermem.IOSequence) (int64, error) {
	val, n, err := parseInt64FromString(ctx, src)
	if err != nil {
		return 0, err
	}
	c := f.c
	c.mu.Lock()
	defer c.mu.Unlock()
	// Writing one of the pair stops the other from following the defaults too.
	c.cfsQuota, c.cfsPeriod = c.cfsLocked()
	c.cfsSet = true
	if f.period {
		c.cfsPeriod = val
	} else {
		c.cfsQuota = val
	}
	return n, nil
}
