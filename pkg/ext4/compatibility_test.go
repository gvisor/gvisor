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

package ext4_test

import (
	"os"
	"testing"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/ext4/ext4test"
)

const implementedCaps = ext4test.CapSuperblockCsum |
	ext4test.CapWireCodecs |
	ext4test.CapFormat |
	ext4test.CapRead |
	ext4test.CapJBD2Replay |
	ext4test.CapJBD2Commit |
	ext4test.CapWriteInode |
	ext4test.CapAlloc |
	ext4test.CapExtentWrite |
	ext4test.CapTruncateOrphan

type pkgExt4Backend struct{}

func (*pkgExt4Backend) Name() string {
	return "pkg/ext4"
}

func (*pkgExt4Backend) Caps() ext4test.Capability {
	return implementedCaps
}

func (*pkgExt4Backend) CRC32C(seed uint32, data []byte) uint32 {
	return ext4.RawCRC32C(seed, data)
}

func (*pkgExt4Backend) DXHash(uint8, [4]uint32, string) (uint32, uint32) {
	return 0, 0
}

func (*pkgExt4Backend) Format(_ *testing.T, imgPath string, sizeBytes uint64) error {
	f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	err = ext4.FormatFile(f, ext4.FormatOptions{SizeBytes: sizeBytes})
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func (*pkgExt4Backend) FormatDevice(_ *testing.T, dev ext4.BlockDevice, sizeBytes uint64) error {
	return ext4.FormatDevice(dev, ext4.FormatOptions{SizeBytes: sizeBytes})
}

func (*pkgExt4Backend) ExecOps(*testing.T, string, ext4test.MountOptions, []ext4test.Op) (ext4test.ExecResult, error) {
	return ext4test.ExecResult{}, ext4test.ErrNotImplemented
}

func (*pkgExt4Backend) ExecOpsOnDevice(*testing.T, ext4.BlockDevice, ext4test.MountOptions, []ext4test.Op) (ext4test.ExecResult, error) {
	return ext4test.ExecResult{}, ext4test.ErrNotImplemented
}

func openDeviceForTest(dev ext4.BlockDevice, opts ext4test.MountOptions) (*ext4.Image, error) {
	return ext4.OpenWithOptions(dev, ext4.OpenOptions{
		ReadOnly: opts.ReadOnly,
	})
}

func (b *pkgExt4Backend) Snapshot(t *testing.T, imgPath string, opts ext4test.MountOptions) (*ext4test.TreeSnapshot, error) {
	flags := os.O_RDWR
	if opts.ReadOnly {
		flags = os.O_RDONLY
	}
	f, err := os.OpenFile(imgPath, flags, 0)
	if err != nil {
		return nil, err
	}
	dev, err := ext4.NewFileDevice(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	defer dev.Close()
	return b.SnapshotDevice(t, dev, opts)
}

func (*pkgExt4Backend) SnapshotDevice(_ *testing.T, dev ext4.BlockDevice, opts ext4test.MountOptions) (*ext4test.TreeSnapshot, error) {
	img, err := openDeviceForTest(dev, opts)
	if err != nil {
		return nil, err
	}
	defer img.Close()
	if _, err := img.ReadInode(ext4abi.RootIno); err != nil {
		return nil, err
	}
	return &ext4test.TreeSnapshot{Entries: make(map[string]ext4test.EntrySnapshot)}, nil
}

func TestCompatibilitySuite(t *testing.T) {
	runner := &ext4test.SuiteRunner{
		Impl:         &pkgExt4Backend{},
		ExpectedCaps: implementedCaps,
	}
	runner.RunAll(t)
}
