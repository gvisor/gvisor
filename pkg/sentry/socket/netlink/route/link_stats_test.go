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

package route

import (
	"encoding/binary"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestLinkStatsSurviveNameReuse(t *testing.T) {
	s := netstack.NewStack(stack.New(stack.Options{}), 1)
	defer s.Stack.Destroy()
	if err := s.Stack.CreateNICWithOptions(1, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		t.Fatalf("CreateNICWithOptions(1): %v", err)
	}
	const size = 64
	if err := s.Stack.WriteRawPacket(1, 0, buffer.MakeWithData(make([]byte, size))); err != nil {
		t.Fatalf("WriteRawPacket: %v", err)
	}
	iface := s.Interfaces()[1]
	if err := s.Stack.SetNICName(1, "renamed"); err != nil {
		t.Fatalf("SetNICName: %v", err)
	}
	if err := s.Stack.CreateNICWithOptions(2, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		t.Fatalf("CreateNICWithOptions(2): %v", err)
	}

	ms := nlmsg.NewMessageSet(0, 1)
	(&Protocol{}).addNewLinkMessageWithStats(ms, 1, iface)
	var ifi linux.InterfaceInfoMessage
	view, ok := ms.Messages[0].GetData(&ifi)
	if !ok || ifi.Index != 1 {
		t.Fatalf("RTM_NEWLINK header = %+v, ok = %t, want index 1", ifi, ok)
	}
	attrs, ok := view.Parse()
	if !ok {
		t.Fatal("invalid RTM_NEWLINK attributes")
	}
	stats := attrs[linux.IFLA_STATS64]
	if len(stats) < 4*8 {
		t.Fatalf("IFLA_STATS64 size = %d, want at least 32", len(stats))
	}
	for i, want := range []uint64{1, 1, size, size} {
		if got := binary.NativeEndian.Uint64(stats[i*8:]); got != want {
			t.Errorf("IFLA_STATS64 field %d for index 1 after name reuse = %d, want %d", i, got, want)
		}
	}
}

func TestLinkStats64FollowsTheKernelLayout(t *testing.T) {
	var stats inet.LinkStats
	for i := range stats {
		stats[i] = 1<<40 + uint64(i)
	}
	ms := nlmsg.NewMessageSet(0, 1)
	(&Protocol{}).addNewLinkMessageWithStats(ms, 1, inet.Interface{Stats: &stats})
	var info linux.InterfaceInfoMessage
	view, ok := ms.Messages[0].GetData(&info)
	if !ok {
		t.Fatal("missing ifinfomsg")
	}
	attrs, ok := view.Parse()
	if !ok {
		t.Fatal("invalid RTM_NEWLINK attributes")
	}
	b := attrs[linux.IFLA_STATS64]
	if len(b) != 25*8 {
		t.Fatalf("IFLA_STATS64 size = %d, want 200", len(b))
	}
	for i, want := range stats {
		if got := binary.NativeEndian.Uint64(b[i*8:]); got != want {
			t.Errorf("rtnl_link_stats64 field %d = %d, want %d", i, got, want)
		}
	}
	legacy := attrs[linux.IFLA_STATS]
	if len(legacy) != 24*4 {
		t.Fatalf("IFLA_STATS size = %d, want 96", len(legacy))
	}
	for i := range 24 {
		if got, want := binary.NativeEndian.Uint32(legacy[i*4:]), uint32(i); got != want {
			t.Errorf("rtnl_link_stats field %d = %d, want %d (low bits of %d)", i, got, want, stats[i])
		}
	}
}
