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

package hello

import (
	"bytes"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"
	pb "gvisor.dev/gvisor/pkg/netproxy/hello/hello_go_proto"
)

// seeds returns a valid datagram of each type, and one that encodes again
// larger than it was received.
func seeds(f *testing.F) [][]byte {
	var out [][]byte
	for _, m := range []struct {
		typ Type
		msg proto.Message
	}{
		{TypeOffer, singleLinkOffer()},
		{TypeConfig, validConfig()},
		{TypeConfig, &pb.Config{Mtu: 1500, Ifname: "net1", LinkIndex: proto.Uint32(1), Addresses: []*pb.Address{addr("10.1.0.2/24")}}},
		{TypeAck, &pb.Ack{}},
		{TypeError, (&Error{Code: pb.ErrorCode_ERROR_CODE_REFUSED, Field: "ifname", Message: "no"}).Proto()},
	} {
		b, err := Marshal(Header{Type: m.typ, Major: Major, XID: 7}, m.msg)
		if err != nil {
			f.Fatalf("Marshal(%v) failed: %v", m.typ, err)
		}
		out = append(out, b)
	}
	return append(out, growingError())
}

// growingError returns an Error datagram of MaxMessageSize bytes whose
// supported_majors uses the unpacked encoding. Marshal packs it, which makes
// the datagram one byte too large.
func growingError() []byte {
	// The body is a 3-byte key and length, the message, and a 2-byte
	// supported_majors entry.
	const msgLen = MaxMessageSize - HeaderSize - 5
	b := []byte{0xF0, 0x47, 0x56, 0x48, byte(TypeError), Major, 0, 0, MaxMessageSize >> 8, MaxMessageSize & 0xff, 0, 0, 0, 0, 0, 7}
	// Field 3 (message), length-delimited, with a 2-byte varint length.
	b = append(b, 3<<3|2, msgLen&0x7f|0x80, msgLen>>7)
	b = append(b, bytes.Repeat([]byte{'x'}, msgLen)...)
	// Field 4 (supported_majors), one unpacked varint.
	return append(b, 4<<3, Major)
}

// tooLarge reports whether msg encodes to a datagram larger than
// MaxMessageSize. A decoded message can encode larger than it was received,
// for example when a repeated scalar field arrived unpacked.
func tooLarge(msg proto.Message) bool {
	return HeaderSize+proto.Size(msg) > MaxMessageSize
}

// checkTooLarge fails t unless err is the LIMIT_EXCEEDED that Marshal returns
// for a message of type typ that doesn't fit in a datagram.
func checkTooLarge(t *testing.T, typ Type, err error) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != pb.ErrorCode_ERROR_CODE_LIMIT_EXCEEDED {
		t.Fatalf("Marshal() of a %v larger than %d bytes = %v, want LIMIT_EXCEEDED", typ, MaxMessageSize, err)
	}
}

// checkError fails t unless err is nil or an *Error with a known code.
func checkError(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		return
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("%s returned %v (%T), want an *Error", what, err, err)
	}
	if _, ok := pb.ErrorCode_name[int32(e.Code)]; !ok || e.Code == pb.ErrorCode_ERROR_CODE_UNSPECIFIED {
		t.Fatalf("%s returned code %v, want a defined code", what, e.Code)
	}
}

// FuzzValidate decodes arbitrary bytes after a valid header and validates the
// result. Every failure must be an *Error. A valid Offer or Config must fit in
// a datagram when encoded again; an Ack or Error that no longer fits must be
// refused with LIMIT_EXCEEDED.
func FuzzValidate(f *testing.F) {
	for _, b := range seeds(f) {
		// The target maps typ to Type(typ%4 + 1).
		f.Add(b[4]-1, b[HeaderSize:])
	}
	f.Fuzz(func(t *testing.T, typ uint8, body []byte) {
		h := Header{Type: Type(typ%4 + 1), Major: Major}
		b, err := Marshal(h, newMessage(h.Type))
		if err != nil {
			t.Fatalf("Marshal(%v) failed: %v", h.Type, err)
		}
		b = append(b, body...)
		if len(b) > MaxMessageSize {
			return
		}
		b[8], b[9] = byte(len(b)>>8), byte(len(b))
		_, msg, err := Unmarshal(b)
		checkError(t, "Unmarshal()", err)
		if err != nil {
			return
		}
		switch m := msg.(type) {
		case *pb.Offer:
			err = ValidateOffer(m)
			checkError(t, "ValidateOffer()", err)
		case *pb.Config:
			for _, offer := range []*pb.Offer{
				singleLinkOffer(),
				{SupportedMajors: []uint32{Major}, LinkIndex: 1, LinkCount: 2},
			} {
				err = ValidateConfig(m, offer)
				checkError(t, "ValidateConfig()", err)
			}
		}
		if err != nil {
			return
		}
		_, err = Marshal(h, msg)
		switch {
		case !tooLarge(msg):
			if err != nil {
				t.Fatalf("Marshal() of a valid %v failed: %v", h.Type, err)
			}
		case h.Type == TypeOffer || h.Type == TypeConfig:
			t.Fatalf("a valid %v encodes to more than %d bytes", h.Type, MaxMessageSize)
		default:
			checkTooLarge(t, h.Type, err)
		}
	})
}

// FuzzRoundTrip checks that any datagram that decodes encodes again to one
// that decodes to an equal header and message, unless the message no longer
// fits in a datagram, which Marshal refuses with LIMIT_EXCEEDED.
func FuzzRoundTrip(f *testing.F) {
	for _, b := range seeds(f) {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		h, msg, err := Unmarshal(b)
		checkError(t, "Unmarshal()", err)
		if err != nil {
			return
		}
		b2, err := Marshal(h, msg)
		if tooLarge(msg) {
			checkTooLarge(t, h.Type, err)
			return
		}
		if err != nil {
			t.Fatalf("Marshal() of a decoded %v failed: %v", h.Type, err)
		}
		h2, msg2, err := Unmarshal(b2)
		if err != nil {
			t.Fatalf("Unmarshal() of a re-encoded %v failed: %v", h.Type, err)
		}
		if h2 != h {
			t.Errorf("header changed in a round trip: got %+v, want %+v", h2, h)
		}
		if !proto.Equal(msg2, msg) {
			t.Errorf("message changed in a round trip: got %v, want %v", msg2, msg)
		}
	})
}
