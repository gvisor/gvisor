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

package ipset

import (
	"encoding/binary"
	"math/bits"
	"slices"
	"time"
)

func jhash2(key []byte, seed uint32) uint32 {
	a := 0xdeadbeef + uint32(len(key)) + seed
	b, c := a, a
	for len(key) > 12 {
		a += binary.NativeEndian.Uint32(key)
		b += binary.NativeEndian.Uint32(key[4:])
		c += binary.NativeEndian.Uint32(key[8:])
		a = (a - c) ^ bits.RotateLeft32(c, 4)
		c += b
		b = (b - a) ^ bits.RotateLeft32(a, 6)
		a += c
		c = (c - b) ^ bits.RotateLeft32(b, 8)
		b += a
		a = (a - c) ^ bits.RotateLeft32(c, 16)
		c += b
		b = (b - a) ^ bits.RotateLeft32(a, 19)
		a += c
		c = (c - b) ^ bits.RotateLeft32(b, 4)
		b += a
		key = key[12:]
	}
	if len(key) == 12 {
		c += binary.NativeEndian.Uint32(key[8:])
	}
	if len(key) >= 8 {
		b += binary.NativeEndian.Uint32(key[4:])
	}
	a += binary.NativeEndian.Uint32(key)
	c = (c ^ b) - bits.RotateLeft32(b, 14)
	a = (a ^ c) - bits.RotateLeft32(c, 11)
	b = (b ^ a) - bits.RotateLeft32(a, 25)
	c = (c ^ b) - bits.RotateLeft32(b, 16)
	a = (a ^ c) - bits.RotateLeft32(c, 4)
	b = (b ^ a) - bits.RotateLeft32(a, 14)
	return (c ^ b) - bits.RotateLeft32(b, 24)
}

func (s *Set) keyHash(k *hashKey) uint32 {
	var key [36]byte
	size := addrSize(s.family)
	n := copy(key[:], k.ip[:size])
	if s.spec.hasIP2 {
		n += copy(key[n:], k.ip2[:size])
	}
	switch {
	case s.spec.hasPort:
		binary.BigEndian.PutUint16(key[n:], k.port)
		key[n+2] = k.proto
		if s.spec.ipNet {
			key[n+3] = k.cidr - 1
		} else if s.spec.ip2Net {
			key[n+2], key[n+3] = k.cidr2-1, k.proto
		}
		n += 4
	case s.spec.ip2Net:
		key[n+2], key[n+3] = k.cidr, k.cidr2
		n += 4
		if s.family == FamilyIPv4 {
			n += 4
		}
	case s.spec.ipNet:
		key[n+3] = k.cidr
		n += 4
	}
	return jhash2(key[:n], s.initVal)
}

// +stateify savable
type hashBucket struct {
	mask  uint32
	slots []int
}

func (st *store) bucket(hash, mask uint32) []int {
	for m := mask; m >= minimalHashSize-1; m >>= 1 {
		key := hash & m
		b, ok := st.buckets[key]
		if !ok || b.mask != m {
			continue
		}
		if m == mask {
			return b.slots
		}
		delete(st.buckets, key)
		for _, i := range b.slots {
			e := &st.entries[i]
			e.bucket = e.hash & mask
			slots := st.buckets[e.bucket].slots
			st.buckets[e.bucket] = hashBucket{mask: mask, slots: append(slots, i)}
		}
		return st.buckets[hash&mask].slots
	}
	return nil
}

func (st *store) reserveBucket(s *Set, e *entry, now time.Duration) int {
	e.hash = s.keyHash(&e.key)
	if st.hasExpired(now) {
		for _, i := range st.bucket(e.hash, s.hashSize-1) {
			if expiredAt(st.entries[i].expires, now) {
				e.bucket = st.entries[i].bucket
				return i
			}
		}
		st.remove(s, st.expiring[0])
	}
	for {
		mask := s.hashSize - 1
		slots := st.bucket(e.hash, mask)
		e.bucket = e.hash & mask
		if len(st.entries) >= int(s.maxElem) {
			if len(slots) == 0 {
				return -ErrHashFull
			}
			return slots[0]
		}
		if len(slots) < int(s.bucketSize) {
			i := len(st.entries)
			st.buckets[e.bucket] = hashBucket{mask: mask, slots: append(slots, i)}
			return i
		}
		if s.hashSize == 0 || s.hashSize >= 1<<27 {
			return -ErrHashFull
		}
		s.hashSize *= 2
	}
}

func (st *store) removeBucketSlot(i int) {
	key := st.entries[i].bucket
	b := st.buckets[key]
	if len(b.slots) == 1 {
		delete(st.buckets, key)
		return
	}
	pos := slices.Index(b.slots, i)
	b.slots = slices.Delete(b.slots, pos, pos+1)
	st.buckets[key] = b
}
