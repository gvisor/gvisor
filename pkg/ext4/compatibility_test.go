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

	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/ext4/ext4test"
)

const implementedCaps = ext4test.CapSuperblockCsum |
	ext4test.CapWireCodecs |
	ext4test.CapFormat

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

func (*pkgExt4Backend) Snapshot(*testing.T, string, ext4test.MountOptions) (*ext4test.TreeSnapshot, error) {
	return nil, ext4test.ErrNotImplemented
}

func TestCompatibilitySuite(t *testing.T) {
	runner := &ext4test.SuiteRunner{
		Impl:         &pkgExt4Backend{},
		ExpectedCaps: implementedCaps,
	}
	runner.RunAll(t)
}
