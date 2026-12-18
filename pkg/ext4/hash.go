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
	"math/bits"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
)

// DirHash computes the ext4 HTree directory hash for name using hashVersion,
// seed, and superblock flags, returning (majorHash, minorHash).
func DirHash(name string, hashVersion uint8, seed [4]uint32, sbFlags uint32) (uint32, uint32, error) {
	return dirHash(name, hashVersion, seed, sbFlags)
}

// dirHash computes the ext4 HTree directory hash for name using hashVersion
// and the superblock hash seed, returning (majorHash, minorHash).
// Bit 0 of majorHash is cleared (reserved for hash-collision continuation) and
// 0xfffffffe is remapped to 0xfffffffc (reserved HTree EOF cookie).
func dirHash(name string, hashVersion uint8, seed [4]uint32, sbFlags uint32) (uint32, uint32, error) {
	v := hashVersion
	if sbFlags&ext4abi.SBFlagUnsignedDirHash != 0 && v <= ext4abi.DXHashTea {
		v += 3
	}
	var h, m uint32
	switch v {
	case ext4abi.DXHashLegacy:
		h = dxHackHash(name, true /* signed */)
	case ext4abi.DXHashLegacyUnsigned:
		h = dxHackHash(name, false /* signed */)
	case ext4abi.DXHashHalfMD4:
		h, m = dxHalfMD4Hash(name, seed, true /* signed */)
	case ext4abi.DXHashHalfMD4Unsigned:
		h, m = dxHalfMD4Hash(name, seed, false /* signed */)
	case ext4abi.DXHashTea:
		h, m = dxTeaHash(name, seed, true /* signed */)
	case ext4abi.DXHashTeaUnsigned:
		h, m = dxTeaHash(name, seed, false /* signed */)
	default:
		return 0, 0, errInvalid("unsupported HTree directory hash version")
	}
	h &^= 1
	if h == 0xfffffffe {
		h = 0xfffffffc
	}
	return h, m, nil
}

func dxHackHash(name string, signed bool) uint32 {
	var hash0 uint32 = 0x12a3fe2d
	var hash1 uint32 = 0x37abe8f9
	for i := 0; i < len(name); i++ {
		var c uint32
		if signed {
			c = uint32(int32(int8(name[i])))
		} else {
			c = uint32(name[i])
		}
		h := hash1 + (hash0 ^ (c * 7152373))
		if h&0x80000000 != 0 {
			h -= 0x7fffffff
		}
		hash1 = hash0
		hash0 = h
	}
	return hash0 << 1
}

// str2HashBuf packs string bytes into little-endian uint32 hash words with
// length padding.
func str2HashBuf(s string, dst []uint32, signed bool) {
	n := len(s)
	pad := uint32(n) | (uint32(n) << 8)
	pad |= pad << 16
	val := pad
	maxLen := len(dst) * 4
	if n > maxLen {
		n = maxLen
	}
	pos := 0
	for i := 0; i < n; i++ {
		if signed {
			val = uint32(int32(int8(s[i]))) + (val << 8)
		} else {
			val = uint32(s[i]) + (val << 8)
		}
		if i%4 == 3 {
			dst[pos] = val
			pos++
			val = pad
		}
	}
	if pos < len(dst) {
		dst[pos] = val
		pos++
	}
	for pos < len(dst) {
		dst[pos] = pad
		pos++
	}
}

func initHashBuf(seed [4]uint32) [4]uint32 {
	if seed[0] != 0 || seed[1] != 0 || seed[2] != 0 || seed[3] != 0 {
		return seed
	}
	return [4]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476}
}

func halfMD4F(x, y, z uint32) uint32 { return z ^ (x & (y ^ z)) }
func halfMD4G(x, y, z uint32) uint32 { return (x & y) + ((x ^ y) & z) }
func halfMD4H(x, y, z uint32) uint32 { return x ^ y ^ z }

// halfMD4Transform runs the 3-round Half-MD4 compression function.
func halfMD4Transform(buf *[4]uint32, in *[8]uint32) {
	a, b, c, d := buf[0], buf[1], buf[2], buf[3]

	// Round 1.
	a = bits.RotateLeft32(a+halfMD4F(b, c, d)+in[0], 3)
	d = bits.RotateLeft32(d+halfMD4F(a, b, c)+in[1], 7)
	c = bits.RotateLeft32(c+halfMD4F(d, a, b)+in[2], 11)
	b = bits.RotateLeft32(b+halfMD4F(c, d, a)+in[3], 19)
	a = bits.RotateLeft32(a+halfMD4F(b, c, d)+in[4], 3)
	d = bits.RotateLeft32(d+halfMD4F(a, b, c)+in[5], 7)
	c = bits.RotateLeft32(c+halfMD4F(d, a, b)+in[6], 11)
	b = bits.RotateLeft32(b+halfMD4F(c, d, a)+in[7], 19)

	// Round 2 (K = 013240474631 octal = 0x5a827999).
	const k2 = 0x5a827999
	a = bits.RotateLeft32(a+halfMD4G(b, c, d)+in[1]+k2, 3)
	d = bits.RotateLeft32(d+halfMD4G(a, b, c)+in[3]+k2, 5)
	c = bits.RotateLeft32(c+halfMD4G(d, a, b)+in[5]+k2, 9)
	b = bits.RotateLeft32(b+halfMD4G(c, d, a)+in[7]+k2, 13)
	a = bits.RotateLeft32(a+halfMD4G(b, c, d)+in[0]+k2, 3)
	d = bits.RotateLeft32(d+halfMD4G(a, b, c)+in[2]+k2, 5)
	c = bits.RotateLeft32(c+halfMD4G(d, a, b)+in[4]+k2, 9)
	b = bits.RotateLeft32(b+halfMD4G(c, d, a)+in[6]+k2, 13)

	// Round 3 (K = 015666365641 octal = 0x6ed9eba1).
	const k3 = 0x6ed9eba1
	a = bits.RotateLeft32(a+halfMD4H(b, c, d)+in[3]+k3, 3)
	d = bits.RotateLeft32(d+halfMD4H(a, b, c)+in[7]+k3, 9)
	c = bits.RotateLeft32(c+halfMD4H(d, a, b)+in[2]+k3, 11)
	b = bits.RotateLeft32(b+halfMD4H(c, d, a)+in[6]+k3, 15)
	a = bits.RotateLeft32(a+halfMD4H(b, c, d)+in[1]+k3, 3)
	d = bits.RotateLeft32(d+halfMD4H(a, b, c)+in[5]+k3, 9)
	c = bits.RotateLeft32(c+halfMD4H(d, a, b)+in[0]+k3, 11)
	b = bits.RotateLeft32(b+halfMD4H(c, d, a)+in[4]+k3, 15)

	buf[0] += a
	buf[1] += b
	buf[2] += c
	buf[3] += d
}

func dxHalfMD4Hash(name string, seed [4]uint32, signed bool) (uint32, uint32) {
	buf := initHashBuf(seed)
	var in [8]uint32
	for p := name; len(p) > 0; {
		str2HashBuf(p, in[:], signed)
		halfMD4Transform(&buf, &in)
		if len(p) <= 32 {
			break
		}
		p = p[32:]
	}
	return buf[1], buf[2]
}

// teaTransform runs the 16-round TEA hash transform.
func teaTransform(buf *[4]uint32, in *[4]uint32) {
	const delta = 0x9E3779B9
	b0, b1 := buf[0], buf[1]
	a, b, c, d := in[0], in[1], in[2], in[3]
	var sum uint32
	for i := 0; i < 16; i++ {
		sum += delta
		b0 += ((b1 << 4) + a) ^ (b1 + sum) ^ ((b1 >> 5) + b)
		b1 += ((b0 << 4) + c) ^ (b0 + sum) ^ ((b0 >> 5) + d)
	}
	buf[0] += b0
	buf[1] += b1
}

func dxTeaHash(name string, seed [4]uint32, signed bool) (uint32, uint32) {
	buf := initHashBuf(seed)
	var in [4]uint32
	for p := name; len(p) > 0; {
		str2HashBuf(p, in[:], signed)
		teaTransform(&buf, &in)
		if len(p) <= 16 {
			break
		}
		p = p[16:]
	}
	return buf[0], buf[1]
}
