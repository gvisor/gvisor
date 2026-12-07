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

package tcp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"fmt"
)

// cmac is AES-CMAC, per RFC 4493.
type cmac struct {
	c      cipher.Block
	k1, k2 [aes.BlockSize]byte

	// x is the state of the MAC. buf has the last n bytes written: the last
	// block of the message is not processed until Sum, which has it in
	// last.
	x, buf, last [aes.BlockSize]byte
	n            int
}

func newCMAC(key []byte) *cmac {
	c, err := aes.NewCipher(key)
	if err != nil {
		panic(fmt.Sprintf("AES-CMAC with a key of %d bytes: %v", len(key), err))
	}
	m := &cmac{c: c}
	c.Encrypt(m.k1[:], m.k1[:])
	cmacDouble(&m.k1)
	m.k2 = m.k1
	cmacDouble(&m.k2)
	return m
}

// cmacDouble multiplies b by x in GF(2^128).
func cmacDouble(b *[aes.BlockSize]byte) {
	msb := b[0] >> 7
	for i := 0; i < len(b)-1; i++ {
		b[i] = b[i]<<1 | b[i+1]>>7
	}
	b[len(b)-1] = b[len(b)-1]<<1 ^ 0x87*msb
}

// Size implements hash.Hash.Size.
func (m *cmac) Size() int { return aes.BlockSize }

// BlockSize implements hash.Hash.BlockSize.
func (m *cmac) BlockSize() int { return aes.BlockSize }

// Reset implements hash.Hash.Reset.
func (m *cmac) Reset() {
	m.x = [aes.BlockSize]byte{}
	m.n = 0
}

// Write implements hash.Hash.Write.
func (m *cmac) Write(p []byte) (int, error) {
	for q := p; len(q) != 0; {
		if m.n == aes.BlockSize {
			subtle.XORBytes(m.x[:], m.x[:], m.buf[:])
			m.c.Encrypt(m.x[:], m.x[:])
			m.n = 0
		}
		c := copy(m.buf[m.n:], q)
		m.n += c
		q = q[c:]
	}
	return len(p), nil
}

// Sum implements hash.Hash.Sum.
func (m *cmac) Sum(b []byte) []byte {
	k := &m.k1
	m.last = m.buf
	if m.n < aes.BlockSize {
		m.last[m.n] = 0x80
		clear(m.last[m.n+1:])
		k = &m.k2
	}
	subtle.XORBytes(m.last[:], m.last[:], k[:])
	subtle.XORBytes(m.last[:], m.last[:], m.x[:])
	m.c.Encrypt(m.last[:], m.last[:])
	return append(b, m.last[:]...)
}
