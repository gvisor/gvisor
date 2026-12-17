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

package checkescape

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

type textSymbol struct {
	name  string
	pc    uint64
	code  []byte
	arm64 bool
}

func archiveText(path string) ([]textSymbol, error) {
	archive, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	archive, ok := bytes.CutPrefix(archive, []byte("!<arch>\n"))
	if !ok {
		return nil, fmt.Errorf("invalid Go archive header")
	}
	var text []textSymbol
	var found bool
	for len(archive) > 0 {
		if len(archive) < 60 || string(archive[58:60]) != "`\n" {
			return nil, fmt.Errorf("invalid archive member header")
		}
		name := strings.TrimSpace(string(archive[:16]))
		size, err := strconv.ParseInt(strings.TrimSpace(string(archive[48:58])), 10, 64)
		archive = archive[60:]
		if err != nil || size < 0 || size+size%2 > int64(len(archive)) {
			return nil, fmt.Errorf("invalid size for archive member %q", name)
		}
		member := archive[:size]
		archive = archive[size+size%2:]
		if name == "__.PKGDEF" || !bytes.HasPrefix(member, []byte("go object ")) {
			continue
		}
		header, obj, ok := bytes.Cut(member, []byte("\n!\n"))
		line, _, _ := bytes.Cut(header, []byte("\n"))
		fields := bytes.Fields(line)
		if !ok || len(fields) < 4 || len(obj) < 20 || string(obj[:8]) != "\x00go120ld" {
			return nil, fmt.Errorf("invalid Go object %q", name)
		}
		const fromAssembly = 1 << 2
		if binary.LittleEndian.Uint32(obj[16:])&fromAssembly != 0 {
			continue
		}
		if found {
			return nil, fmt.Errorf("multiple compiler objects in archive")
		}
		found = true
		text, err = objectText(obj, string(fields[3]))
		if err != nil {
			return nil, fmt.Errorf("reading %q: %w", name, err)
		}
	}
	if !found {
		return nil, fmt.Errorf("no compiler object in archive")
	}
	return text, nil
}

func objectText(obj []byte, arch string) ([]textSymbol, error) {
	const (
		blkSymdef    = 3
		blkNonpkgref = 7
		blkDataIdx   = 13
		blkReloc     = 14
		blkData      = 16
		blkRefName   = 17
		blkEnd       = 18
		symSize      = 21
		stext        = 1
		stextFIPS    = 2
	)
	var offsets [blkEnd + 1]uint32
	n, err := binary.Decode(obj[20:], binary.LittleEndian, &offsets)
	if err != nil || !slices.IsSorted(offsets[:]) || int(offsets[0]) < 20+n || int(offsets[blkEnd]) != len(obj) {
		return nil, fmt.Errorf("invalid Go object block offsets")
	}
	defs := obj[offsets[blkSymdef]:offsets[blkNonpkgref]]
	index := obj[offsets[blkDataIdx]:offsets[blkReloc]]
	data := obj[offsets[blkData]:offsets[blkRefName]]
	if len(defs)%symSize != 0 || len(index) != 4*(len(defs)/symSize+1) {
		return nil, fmt.Errorf("invalid Go symbol or data index size")
	}
	var text []textSymbol
	for i := range len(defs) / symSize {
		sym := defs[i*symSize:]
		if sym[10] != stext && sym[10] != stextFIPS {
			continue
		}
		length := int(binary.LittleEndian.Uint32(sym))
		off := int(binary.LittleEndian.Uint32(sym[4:]))
		if length == 0 || off+length > int(offsets[0]) {
			return nil, fmt.Errorf("invalid name for text symbol %d", i)
		}
		name := string(obj[off : off+length])
		if binary.LittleEndian.Uint16(sym[8:]) == 0xffff {
			name += "<1>"
		}
		start := int(binary.LittleEndian.Uint32(index[i*4:]))
		end := int(binary.LittleEndian.Uint32(index[(i+1)*4:]))
		size := int(binary.LittleEndian.Uint32(sym[13:]))
		if start+size > end || end > len(data) {
			return nil, fmt.Errorf("invalid code range for %q", name)
		}
		text = append(text, textSymbol{
			name:  name,
			pc:    uint64(offsets[blkData]) + uint64(start),
			code:  data[start : start+size],
			arm64: arch == "arm64",
		})
	}
	return text, nil
}

func (s *textSymbol) consume(address, encoding string) bool {
	pc, err := strconv.ParseUint(address, 0, 64)
	var instruction [15]byte
	if err != nil || pc != s.pc || len(encoding) > 2*len(instruction) {
		return false
	}
	n, err := hex.Decode(instruction[:], []byte(encoding))
	if err != nil || n == 0 || s.arm64 && n != 4 {
		return false
	}
	if s.arm64 {
		slices.Reverse(instruction[:n])
	}
	if !bytes.HasPrefix(s.code, instruction[:n]) {
		return false
	}
	s.pc += uint64(n)
	s.code = s.code[n:]
	return true
}
