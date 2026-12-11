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

package gofer

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

type admissionProbe struct {
	testIOAccountant
	acquire func(uint32, kernel.BackingIOOperation) error
	charged []kernel.BackingIOStats
}

func (*admissionProbe) ControlsIO(uint32) bool { return true }

func (p *admissionProbe) AcquireIO(_ context.Context, minor uint32, op kernel.BackingIOOperation) (kernel.BackingIOCompletion, error) {
	if err := p.acquire(minor, op); err != nil {
		return nil, err
	}
	return func(_ context.Context, stats kernel.BackingIOStats) {
		p.charged = append(p.charged, stats)
	}, nil
}

func TestGoferBackingAdmission(t *testing.T) {
	for _, opts := range []string{"", moptDisableFileHandleSharing} {
		t.Run(opts, func(t *testing.T) {
			ctx, creds, _, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
				Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
				Mode:     linux.S_IFREG | 0666,
				Ino:      50,
				DevMinor: 1,
				Size:     23,
			}, opts)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
			fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_DIRECT})
			if err != nil {
				t.Fatal(err)
			}
			defer fd.DecRef(ctx)
			d := fd.Dentry().Impl().(*dentry)
			probe := &admissionProbe{}
			ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: probe})
			probe.acquire = func(minor uint32, op kernel.BackingIOOperation) error {
				if minor != d.inode.devMinor || op != kernel.BackingWrite {
					t.Fatalf("write admission = (%d, %v)", minor, op)
				}
				d.inode.metadataMu.Lock()
				size := d.inode.size.Load()
				d.inode.metadataMu.Unlock()
				if size != 23 {
					t.Fatalf("file size before admitting write = %d, want 23", size)
				}
				return linuxerr.EINTR
			}
			buf := usermem.BytesIOSequence(make([]byte, 4096))
			if n, err := fd.PWrite(ctx, buf, 0, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINTR, err) {
				t.Fatalf("denied write = (%d, %v), want (0, EINTR)", n, err)
			}
			if probe.writeBytes != 0 || len(probe.charged) != 0 {
				t.Fatal("interrupted write performed backing I/O")
			}
			probe.acquire = func(minor uint32, op kernel.BackingIOOperation) error {
				if minor != d.inode.devMinor || op != kernel.BackingRead {
					t.Fatalf("read admission = (%d, %v)", minor, op)
				}
				d.inode.handleMu.Lock()
				d.inode.dataMu.Lock()
				size := d.inode.size.Load()
				d.inode.dataMu.Unlock()
				d.inode.handleMu.Unlock()
				if size != 23 {
					t.Fatalf("file size after denied write = %d, want 23", size)
				}
				return nil
			}
			if n, err := fd.PRead(ctx, buf, 0, vfs.ReadOptions{}); n != 23 || err != nil {
				t.Fatalf("short read = (%d, %v), want (23, nil)", n, err)
			}
			want := kernel.BackingIOStats{ReadBytes: 23, Reads: 1}
			if len(probe.charged) != 1 || probe.charged[0] != want || probe.readBytes != 23 {
				t.Fatalf("charged %v, accounted %d bytes, want %v", probe.charged, probe.readBytes, want)
			}
			if n, err := fd.PRead(maintenanceIO(ctx), buf, 0, vfs.ReadOptions{}); n != 23 || err != nil {
				t.Fatalf("maintenance read = (%d, %v)", n, err)
			}
			if len(probe.charged) != 1 || probe.readBytes != 23 {
				t.Fatal("maintenance consumed guest service")
			}
		})
	}
}
