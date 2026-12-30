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

package ext4

import (
	"encoding/binary"
	"testing"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
)

func makeValid64KiBSuperBlock() []byte {
	raw := make([]byte, ext4abi.SuperBlockSize)
	le := binary.LittleEndian
	le.PutUint32(raw[0x00:], 1024)               // s_inodes_count
	le.PutUint32(raw[0x04:], 1024)               // s_blocks_count_lo
	le.PutUint32(raw[0x18:], 6)                  // s_log_block_size -> 65536
	le.PutUint32(raw[0x1C:], 6)                  // s_log_cluster_size
	le.PutUint32(raw[0x20:], 1024)               // s_blocks_per_group
	le.PutUint32(raw[0x24:], 1024)               // s_clusters_per_group
	le.PutUint32(raw[0x28:], 1024)               // s_inodes_per_group
	le.PutUint16(raw[0x38:], ext4abi.SuperMagic) // s_magic
	le.PutUint32(raw[0x4C:], 1)                  // s_rev_level
	le.PutUint16(raw[0x58:], 256)                // s_inode_size
	le.PutUint32(raw[0x60:], ext4abi.IncompatExtents|ext4abi.Incompat64Bit)
	le.PutUint16(raw[0xFE:], ext4abi.DescSize64) // s_desc_size
	return raw
}

func TestParseSuperBlock64KiBAndBounds(t *testing.T) {
	sb, err := ParseSuperBlock(makeValid64KiBSuperBlock())
	if err != nil {
		t.Fatalf("ParseSuperBlock(64KiB) failed: %v", err)
	}
	if sb.BlockSize != 65536 {
		t.Fatalf("BlockSize = %d, want 65536", sb.BlockSize)
	}

	// Non-power-of-two desc size must be rejected.
	badDesc := makeValid64KiBSuperBlock()
	binary.LittleEndian.PutUint16(badDesc[0xFE:], 96)
	if _, err := ParseSuperBlock(badDesc); err == nil {
		t.Fatalf("expected error for non-power-of-two s_desc_size=96")
	}

	// s_blocks_per_group > BlockSize*8 must be rejected.
	badBPG := makeValid64KiBSuperBlock()
	binary.LittleEndian.PutUint32(badBPG[0x20:], 65536*8+1)
	if _, err := ParseSuperBlock(badBPG); err == nil {
		t.Fatalf("expected error for s_blocks_per_group > BlockSize*8")
	}
}
