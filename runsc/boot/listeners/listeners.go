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

// Package listeners defines the messages that tell netgofer which ports the
// sandbox listens on.
//
// The sentry sends one message on a SOCK_SEQPACKET socket after each change. A
// message always has the complete set of listeners, so netgofer only needs the
// latest one.
package listeners

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	// Max is the maximum number of listeners in one message.
	Max = 1024

	// MaxMessageSize is the size of a message with Max listeners.
	MaxMessageSize = headerSize + Max*entrySize

	// version is the first byte of each message.
	version = 1

	headerSize = 4

	// entrySize is the size of a listener: flags (1 byte), zero (1 byte), port
	// (2 bytes, big-endian), and address (16 bytes).
	entrySize = 20
)

const (
	flagUDP = 1 << iota
	flagIPv4
	flagIPv6

	flagsMask = flagUDP | flagIPv4 | flagIPv6
)

// Listener is a port that the sandbox listens on.
type Listener struct {
	UDP  bool
	Port uint16

	// Addr is the address that the sandbox listens on. If it is the zero Addr,
	// the sandbox listens on all addresses of the versions in IPv4 and IPv6.
	Addr netip.Addr
	IPv4 bool
	IPv6 bool
}

// Marshal returns the message for ls. Listeners after the first Max are
// ignored.
func Marshal(ls []Listener) []byte {
	ls = ls[:min(len(ls), Max)]
	b := make([]byte, headerSize, headerSize+len(ls)*entrySize)
	b[0] = version
	for _, l := range ls {
		var e [entrySize]byte
		if l.UDP {
			e[0] |= flagUDP
		}
		if l.IPv4 {
			e[0] |= flagIPv4
		}
		if l.IPv6 {
			e[0] |= flagIPv6
		}
		binary.BigEndian.PutUint16(e[2:], l.Port)
		if l.Addr.IsValid() {
			a := l.Addr.As16()
			copy(e[4:], a[:])
		}
		b = append(b, e[:]...)
	}
	return b
}

// Unmarshal returns the listeners in the message b. The caller must not trust
// the values in it, because the sender can be compromised.
func Unmarshal(b []byte) ([]Listener, error) {
	if len(b) < headerSize || b[0] != version {
		return nil, errors.New("invalid header")
	}
	b = b[headerSize:]
	if len(b)%entrySize != 0 {
		return nil, errors.New("truncated listener")
	}
	if len(b)/entrySize > Max {
		return nil, errors.New("too many listeners")
	}
	ls := make([]Listener, 0, len(b)/entrySize)
	for ; len(b) > 0; b = b[entrySize:] {
		flags := b[0]
		l := Listener{
			UDP:  flags&flagUDP != 0,
			Port: binary.BigEndian.Uint16(b[2:]),
			IPv4: flags&flagIPv4 != 0,
			IPv6: flags&flagIPv6 != 0,
		}
		if flags&^flagsMask != 0 || b[1] != 0 || l.Port == 0 || (!l.IPv4 && !l.IPv6) {
			return nil, errors.New("invalid listener")
		}
		if a := netip.AddrFrom16([16]byte(b[4:entrySize])).Unmap(); !a.IsUnspecified() {
			l.Addr = a
		}
		ls = append(ls, l)
	}
	return ls, nil
}
