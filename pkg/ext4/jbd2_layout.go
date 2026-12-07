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
	"fmt"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
)

const (
	jbd2SupportedIncompat = ext4abi.JBD2FeatureIncompatRevoke |
		ext4abi.JBD2FeatureIncompat64Bit |
		ext4abi.JBD2FeatureIncompatCsumV2 |
		ext4abi.JBD2FeatureIncompatCsumV3

	maxJournalBlocks = 1 << 20
)

// jbd2Superblock represents the parsed JBD2 superblock in journal block 0.
type jbd2Superblock struct {
	raw             [ext4abi.JBD2SuperblockSize]byte
	blockType       uint32
	blockSize       uint32
	maxLen          uint32
	first           uint32
	sequence        uint32
	start           uint32
	errno           uint32
	featureCompat   uint32
	featureIncompat uint32
	featureROCompat uint32
	uuid            [16]byte
	checksumType    uint8
	checksum        uint32
	csumSeed        uint32
}

func parseJBD2Superblock(buf []byte) (*jbd2Superblock, error) {
	if len(buf) < ext4abi.JBD2SuperblockSize {
		return nil, errCorrupt("jbd2 superblock too short")
	}
	be := binary.BigEndian
	magic := be.Uint32(buf[0:4])
	if magic != ext4abi.JBD2MagicNumber {
		return nil, errCorrupt(fmt.Sprintf("bad jbd2 magic 0x%x", magic))
	}
	jsb := &jbd2Superblock{
		blockType:       be.Uint32(buf[4:8]),
		blockSize:       be.Uint32(buf[12:16]),
		maxLen:          be.Uint32(buf[16:20]),
		first:           be.Uint32(buf[20:24]),
		sequence:        be.Uint32(buf[24:28]),
		start:           be.Uint32(buf[28:32]),
		errno:           be.Uint32(buf[32:36]),
		featureCompat:   be.Uint32(buf[36:40]),
		featureIncompat: be.Uint32(buf[40:44]),
		featureROCompat: be.Uint32(buf[44:48]),
		checksumType:    buf[80],
		checksum:        be.Uint32(buf[ext4abi.JBD2SBCsumOffset : ext4abi.JBD2SBCsumOffset+4]),
	}
	copy(jsb.raw[:], buf[:ext4abi.JBD2SuperblockSize])
	copy(jsb.uuid[:], buf[48:64])

	if jsb.blockType != ext4abi.JBD2SuperblockV1 && jsb.blockType != ext4abi.JBD2SuperblockV2 {
		return nil, errCorrupt(fmt.Sprintf("unexpected jbd2 superblock type %d", jsb.blockType))
	}
	if jsb.first == 0 || jsb.maxLen <= jsb.first {
		return nil, errCorrupt("invalid jbd2 ring geometry")
	}
	if jsb.start != 0 && (jsb.start < jsb.first || jsb.start >= jsb.maxLen) {
		return nil, errCorrupt("jbd2 s_start out of ring bounds")
	}
	if unsupported := jsb.featureIncompat &^ jbd2SupportedIncompat; unsupported != 0 {
		return nil, errInvalid(fmt.Sprintf("unsupported jbd2 incompat features: 0x%x", unsupported))
	}
	if jsb.start != 0 && jsb.featureIncompat&ext4abi.JBD2FeatureIncompatCsumV2 != 0 && !jsb.hasCsumV3() {
		return nil, errInvalid("replaying JBD2 CSUM_V2 journal without CSUM_V3 is not supported")
	}
	jsb.csumSeed = rawCRC32C(^uint32(0), jsb.uuid[:])

	if jsb.hasCsumV2OrV3() {
		if jsb.checksumType != ext4abi.JBD2CRC32CChksum {
			return nil, errInvalid(fmt.Sprintf("unsupported jbd2 checksum type %d", jsb.checksumType))
		}
		if got := jsb.computeChecksum(); got != jsb.checksum {
			return nil, errCorrupt(fmt.Sprintf("jbd2 superblock checksum mismatch: got 0x%x want 0x%x", got, jsb.checksum))
		}
	}
	return jsb, nil
}

func (jsb *jbd2Superblock) hasCsumV3() bool {
	return jsb.featureIncompat&ext4abi.JBD2FeatureIncompatCsumV3 != 0
}

func (jsb *jbd2Superblock) hasCsumV2OrV3() bool {
	return jsb.featureIncompat&(ext4abi.JBD2FeatureIncompatCsumV2|ext4abi.JBD2FeatureIncompatCsumV3) != 0
}

func (jsb *jbd2Superblock) has64Bit() bool {
	return jsb.featureIncompat&ext4abi.JBD2FeatureIncompat64Bit != 0
}

// computeChecksum computes the CRC32C of the JBD2 superblock with s_checksum zeroed.
func (jsb *jbd2Superblock) computeChecksum() uint32 {
	var tmp [ext4abi.JBD2SuperblockSize]byte
	copy(tmp[:], jsb.raw[:])
	tmp[ext4abi.JBD2SBCsumOffset] = 0
	tmp[ext4abi.JBD2SBCsumOffset+1] = 0
	tmp[ext4abi.JBD2SBCsumOffset+2] = 0
	tmp[ext4abi.JBD2SBCsumOffset+3] = 0
	return rawCRC32C(^uint32(0), tmp[:])
}

func (jsb *jbd2Superblock) serialize(blockSize uint32) []byte {
	be := binary.BigEndian
	be.PutUint32(jsb.raw[0:4], ext4abi.JBD2MagicNumber)
	be.PutUint32(jsb.raw[4:8], jsb.blockType)
	be.PutUint32(jsb.raw[8:12], 0)
	be.PutUint32(jsb.raw[12:16], jsb.blockSize)
	be.PutUint32(jsb.raw[16:20], jsb.maxLen)
	be.PutUint32(jsb.raw[20:24], jsb.first)
	be.PutUint32(jsb.raw[24:28], jsb.sequence)
	be.PutUint32(jsb.raw[28:32], jsb.start)
	be.PutUint32(jsb.raw[32:36], jsb.errno)
	be.PutUint32(jsb.raw[36:40], jsb.featureCompat)
	be.PutUint32(jsb.raw[40:44], jsb.featureIncompat)
	be.PutUint32(jsb.raw[44:48], jsb.featureROCompat)
	copy(jsb.raw[48:64], jsb.uuid[:])
	jsb.raw[80] = jsb.checksumType
	if jsb.hasCsumV2OrV3() {
		jsb.checksum = jsb.computeChecksum()
		be.PutUint32(jsb.raw[ext4abi.JBD2SBCsumOffset:ext4abi.JBD2SBCsumOffset+4], jsb.checksum)
	}
	out := make([]byte, blockSize)
	copy(out, jsb.raw[:])
	return out
}
