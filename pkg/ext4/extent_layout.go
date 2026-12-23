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
	"fmt"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
)

type extentHeader struct {
	magic      uint16
	entries    uint16
	max        uint16
	depth      uint16
	generation uint32
}

type extentLeaf struct {
	logical   uint32
	len       uint16 // > ExtentMaxInitLen => unwritten (actual len = len - ExtentMaxInitLen)
	physStart uint64
}

func (e extentLeaf) isUnwritten() bool {
	return e.len > ext4abi.ExtentMaxInitLen
}

func (e extentLeaf) blockCount() uint32 {
	if e.len > ext4abi.ExtentMaxInitLen {
		return uint32(e.len - ext4abi.ExtentMaxInitLen)
	}
	return uint32(e.len)
}

type extentIdx struct {
	logical uint32
	leaf    uint64
}

func parseExtentHeader(buf []byte) (extentHeader, error) {
	if len(buf) < ext4abi.ExtentHeaderSize {
		return extentHeader{}, errCorrupt("extent header too short")
	}
	var rh ext4abi.ExtentHeader
	rh.UnmarshalBytes(buf[:ext4abi.ExtentHeaderSize])
	h := extentHeader{
		magic:      rh.Magic,
		entries:    rh.Entries,
		max:        rh.Max,
		depth:      rh.Depth,
		generation: rh.Generation,
	}
	if h.magic != ext4abi.ExtentMagic {
		return extentHeader{}, errCorrupt(fmt.Sprintf("bad extent magic 0x%x", h.magic))
	}
	if h.max == 0 {
		return extentHeader{}, errCorrupt("extent header max == 0")
	}
	if h.entries > h.max {
		return extentHeader{}, errCorrupt("extent entries > max")
	}
	if h.depth > ext4abi.MaxExtentDepth {
		return extentHeader{}, errCorrupt("extent tree depth exceeds limit")
	}
	if ext4abi.ExtentHeaderSize+int(h.max)*ext4abi.ExtentEntrySize > len(buf) {
		return extentHeader{}, errCorrupt("extent header max exceeds buffer length")
	}
	return h, nil
}

func writeExtentHeader(buf []byte, h extentHeader) {
	rh := ext4abi.ExtentHeader{
		Magic:      h.magic,
		Entries:    h.entries,
		Max:        h.max,
		Depth:      h.depth,
		Generation: h.generation,
	}
	rh.MarshalBytes(buf)
}

func initEmptyExtentHeader(buf []byte, maxEntries uint16) {
	clear(buf)
	writeExtentHeader(buf, extentHeader{
		magic:   ext4abi.ExtentMagic,
		entries: 0,
		max:     maxEntries,
		depth:   0,
	})
}

func parseExtentLeaf(buf []byte) extentLeaf {
	var rl ext4abi.ExtentLeaf
	rl.UnmarshalBytes(buf[:ext4abi.ExtentEntrySize])
	return extentLeaf{
		logical:   rl.Block,
		len:       rl.Len,
		physStart: uint64(rl.StartLo) | (uint64(rl.StartHi) << 32),
	}
}

func writeExtentLeaf(buf []byte, e extentLeaf) {
	rl := ext4abi.ExtentLeaf{
		Block:   e.logical,
		Len:     e.len,
		StartHi: uint16(e.physStart >> 32),
		StartLo: uint32(e.physStart),
	}
	rl.MarshalBytes(buf)
}

func parseExtentIdx(buf []byte) extentIdx {
	var ri ext4abi.ExtentIdx
	ri.UnmarshalBytes(buf[:ext4abi.ExtentEntrySize])
	return extentIdx{
		logical: ri.Block,
		leaf:    uint64(ri.LeafLo) | (uint64(ri.LeafHi) << 32),
	}
}

func writeExtentIdx(buf []byte, idx extentIdx) {
	ri := ext4abi.ExtentIdx{
		Block:  idx.logical,
		LeafLo: uint32(idx.leaf),
		LeafHi: uint16(idx.leaf >> 32),
	}
	ri.MarshalBytes(buf)
}
