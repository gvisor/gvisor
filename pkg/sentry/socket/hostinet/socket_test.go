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

package hostinet

import (
	"fmt"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
)

func TestParseUnixControlMessagesTruncated(t *testing.T) {
	cases := []struct {
		name  string
		level int32
		typ   int32
		size  int
	}{
		{"SO_TIMESTAMP", linux.SOL_SOCKET, linux.SO_TIMESTAMP, (*linux.Timeval)(nil).SizeBytes()},
		{"IP_TOS", linux.SOL_IP, linux.IP_TOS, (*primitive.Uint8)(nil).SizeBytes()},
		{"IP_TTL", linux.SOL_IP, linux.IP_TTL, (*primitive.Uint32)(nil).SizeBytes()},
		{"IP_PKTINFO", linux.SOL_IP, linux.IP_PKTINFO, (*linux.ControlMessageIPPacketInfo)(nil).SizeBytes()},
		{"IP_RECVORIGDSTADDR", linux.SOL_IP, linux.IP_RECVORIGDSTADDR, (*linux.SockAddrInet)(nil).SizeBytes()},
		{"IP_RECVERR", linux.SOL_IP, unix.IP_RECVERR, (*linux.SockErrCMsgIPv4)(nil).SizeBytes()},
		{"IPV6_TCLASS", linux.SOL_IPV6, linux.IPV6_TCLASS, (*primitive.Uint32)(nil).SizeBytes()},
		{"IPV6_PKTINFO", linux.SOL_IPV6, linux.IPV6_PKTINFO, (*linux.ControlMessageIPv6PacketInfo)(nil).SizeBytes()},
		{"IPV6_HOPLIMIT", linux.SOL_IPV6, linux.IPV6_HOPLIMIT, (*primitive.Uint32)(nil).SizeBytes()},
		{"IPV6_RECVORIGDSTADDR", linux.SOL_IPV6, linux.IPV6_RECVORIGDSTADDR, (*linux.SockAddrInet6)(nil).SizeBytes()},
		{"IPV6_RECVERR", linux.SOL_IPV6, unix.IPV6_RECVERR, (*linux.SockErrCMsgIPv6)(nil).SizeBytes()},
		{"TCP_INQ", linux.SOL_TCP, linux.TCP_INQ, (*primitive.Int32)(nil).SizeBytes()},
	}

	for _, tc := range cases {
		lens := []int{0}
		if tc.size > 1 {
			lens = append(lens, tc.size-1)
		}
		for _, n := range lens {
			t.Run(fmt.Sprintf("%s/len=%d", tc.name, n), func(t *testing.T) {
				cmsgs := []unix.SocketControlMessage{{
					Header: unix.Cmsghdr{
						Level: tc.level,
						Type:  tc.typ,
					},
					Data: make([]byte, n),
				}}
				got := parseUnixControlMessages(cmsgs)
				if got.IP.HasTimestamp || got.IP.HasTOS || got.IP.HasTTL ||
					got.IP.HasIPPacketInfo || got.IP.OriginalDstAddress != nil ||
					got.IP.SockErr != nil || got.IP.HasTClass ||
					got.IP.HasIPv6PacketInfo || got.IP.HasHopLimit || got.IP.HasInq {
					t.Fatalf("parseUnixControlMessages(%s, len=%d) populated control message: %+v", tc.name, n, got)
				}
			})
		}
	}
}

func TestParseUnixControlMessagesValidAndMixed(t *testing.T) {
	// Padded IP_TOS (4 bytes for 1-byte payload) alongside a truncated
	// SO_TIMESTAMP, followed by a valid IP_TTL.
	tosData := []byte{0x28, 0, 0, 0}
	ttlVal := primitive.Uint32(64)
	ttlData := make([]byte, ttlVal.SizeBytes())
	ttlVal.MarshalUnsafe(ttlData)

	cmsgs := []unix.SocketControlMessage{
		{
			Header: unix.Cmsghdr{Level: linux.SOL_IP, Type: linux.IP_TOS},
			Data:   tosData,
		},
		{
			Header: unix.Cmsghdr{Level: linux.SOL_SOCKET, Type: linux.SO_TIMESTAMP},
			Data:   make([]byte, (*linux.Timeval)(nil).SizeBytes()-1),
		},
		{
			Header: unix.Cmsghdr{Level: linux.SOL_IP, Type: linux.IP_TTL},
			Data:   ttlData,
		},
	}

	got := parseUnixControlMessages(cmsgs)
	if !got.IP.HasTOS || got.IP.TOS != 0x28 {
		t.Errorf("IP_TOS: got (has=%v, val=%#x), want (true, 0x28)", got.IP.HasTOS, got.IP.TOS)
	}
	if got.IP.HasTimestamp {
		t.Errorf("truncated SO_TIMESTAMP should be ignored, got %+v", got.IP.Timestamp)
	}
	if !got.IP.HasTTL || got.IP.TTL != 64 {
		t.Errorf("IP_TTL: got (has=%v, val=%d), want (true, 64)", got.IP.HasTTL, got.IP.TTL)
	}
}

func TestParseUnixControlMessagesWireTruncated(t *testing.T) {
	// Build a raw control buffer with a valid cmsghdr whose cmsg_len stops
	// short of sizeof(linux.Timeval), matching what Linux writes alongside
	// MSG_CTRUNC when controlLen is between sizeof(cmsghdr) and CMSG_LEN(payload).
	hdr := unix.Cmsghdr{
		Level: linux.SOL_SOCKET,
		Type:  linux.SO_TIMESTAMP,
	}
	hdr.SetLen(unix.CmsgLen(4))
	raw := make([]byte, unix.CmsgSpace(4))
	hdrLen := primitive.Uint64(hdr.Len)
	hdrLen.MarshalUnsafe(raw[:8])
	lvl := primitive.Int32(hdr.Level)
	lvl.MarshalUnsafe(raw[8:12])
	typ := primitive.Int32(hdr.Type)
	typ.MarshalUnsafe(raw[12:16])

	parsed, err := unix.ParseSocketControlMessage(raw)
	if err != nil {
		t.Fatalf("ParseSocketControlMessage failed: %v", err)
	}
	if len(parsed) != 1 || len(parsed[0].Data) != 4 {
		t.Fatalf("ParseSocketControlMessage = %+v, want 1 message with 4-byte payload", parsed)
	}
	got := parseUnixControlMessages(parsed)
	if got.IP.HasTimestamp {
		t.Fatalf("truncated wire SO_TIMESTAMP was populated: %+v", got)
	}
}
