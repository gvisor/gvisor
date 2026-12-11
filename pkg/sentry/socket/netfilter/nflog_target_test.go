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

package netfilter

import (
	"bytes"
	"encoding/binary"
	"testing"

	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestNFLogTargetABI(t *testing.T) {
	const headerSize = 32
	for _, proto := range []tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber, header.IPv6ProtocolNumber} {
		var wire [112]byte
		binary.NativeEndian.PutUint16(wire[:2], 112)
		copy(wire[2:], "NFLOG")
		binary.NativeEndian.PutUint32(wire[headerSize:][:4], 0x01020304)
		binary.NativeEndian.PutUint16(wire[headerSize+4:][:2], 0x3546)
		binary.NativeEndian.PutUint16(wire[headerSize+6:][:2], 17)
		binary.NativeEndian.PutUint16(wire[headerSize+8:][:2], 1)
		copy(wire[headerSize+12:], "label\x00trailing")
		maker := nflogTargetMaker{proto}
		parsed, err := maker.unmarshal(wire[:], stack.IPHeaderFilter{})
		if err != nil {
			t.Fatalf("protocol %d: decode valid NFLOG rule: %v", proto, err)
		}
		rule := parsed.(*nflogTarget).rule
		if rule.CopyLength != 0x01020304 || rule.Group != 0x3546 || rule.Threshold != 17 || !rule.LimitPayload {
			t.Fatalf("protocol %d: decoded NFLOG rule: %+v", proto, rule)
		}
		if got := maker.marshal(parsed); !bytes.Equal(got, wire[:]) {
			t.Fatalf("protocol %d: encode = %x, want %x", proto, got, wire)
		}
		wire[headerSize+75] = 'x'
		if _, err := maker.unmarshal(wire[:], stack.IPHeaderFilter{}); err != syserr.ErrInvalidArgument {
			t.Fatalf("protocol %d: unterminated prefix = %v, want EINVAL", proto, err)
		}
		wire[headerSize+75] = 0
		binary.NativeEndian.PutUint16(wire[headerSize+8:][:2], 2)
		if _, err := maker.unmarshal(wire[:], stack.IPHeaderFilter{}); err != syserr.ErrInvalidArgument {
			t.Fatalf("protocol %d: unknown flags = %v, want EINVAL", proto, err)
		}
	}
}
