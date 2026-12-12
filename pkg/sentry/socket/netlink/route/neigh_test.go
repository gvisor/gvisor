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
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/netstack"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// request builds a neighbor message of the type with the body and the master
// attribute.
func request(typ uint16, body []byte, master uint32) *nlmsg.Message {
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: typ, Flags: linux.NLM_F_REQUEST | linux.NLM_F_DUMP})
	m.Put(primitive.AsByteSlice(body))
	if master != 0 {
		m.PutAttr(iflaMaster, primitive.AllocateUint32(master))
	}
	return m
}

func TestParseNdmsgReadsTheShortAndTheLongFormOfAnFDBDump(t *testing.T) {
	short := ndmsg{family: afBridge, ifindex: 7}.bytes()
	long := make([]byte, ifinfoSize)
	long[0] = afBridge
	binary.NativeEndian.PutUint32(long[4:], 9)
	// ifi_flags and ifi_change would read as the state and flags of ndmsg.
	binary.NativeEndian.PutUint32(long[8:], 0xffffffff)

	tests := []struct {
		name       string
		msg        *nlmsg.Message
		ifindex    int32
		wantMaster uint32
		long       bool
	}{
		{"struct ndmsg", request(linux.RTM_GETNEIGH, short, 0), 7, 0, false},
		{"struct ndmsg with IFLA_MASTER", request(linux.RTM_GETNEIGH, short, 3), 7, 3, false},
		{"struct ifinfomsg", request(linux.RTM_GETNEIGH, long, 0), 9, 0, true},
		{"struct ifinfomsg with IFLA_MASTER", request(linux.RTM_GETNEIGH, long, 4), 9, 4, true},
	}
	for _, tc := range tests {
		nd, attrs, ok := parseNdmsg(tc.msg)
		if !ok || nd.family != afBridge || nd.ifindex != tc.ifindex {
			t.Errorf("%s: parseNdmsg = family %d, ifindex %d, ok %v; want AF_BRIDGE, %d, true", tc.name, nd.family, nd.ifindex, ok, tc.ifindex)
			continue
		}
		if tc.long && (nd.state != 0 || nd.flags != 0) {
			t.Errorf("%s: state %#x and flags %#x come from ifi_flags, want 0", tc.name, nd.state, nd.flags)
		}
		// dumpNeigh reads the bridge from the key ndaMaster.
		var master uint32
		if v, ok := attrs[ndaMaster]; ok {
			master, _ = v.Uint32()
		}
		if master != tc.wantMaster {
			t.Errorf("%s: master = %d, want %d", tc.name, master, tc.wantMaster)
		}
	}
}

func TestParseNdmsgKeepsTheStateOfARequestToChangeAnEntry(t *testing.T) {
	body := ndmsg{family: afBridge, ifindex: 5, state: nudPermanent, flags: ntfSelf}.bytes()
	nd, _, ok := parseNdmsg(request(linux.RTM_NEWNEIGH, body, 0))
	if !ok || nd.state != nudPermanent || nd.flags != ntfSelf || nd.ifindex != 5 {
		t.Fatalf("parseNdmsg = %+v, %v; want the state and the flags of the request", nd, ok)
	}
}

func TestParseNdmsgRejectsAShortBody(t *testing.T) {
	if _, _, ok := parseNdmsg(request(linux.RTM_GETNEIGH, []byte{afBridge, 0, 0, 0}, 0)); ok {
		t.Fatal("parseNdmsg accepted a body shorter than struct ndmsg")
	}
}

func TestExclusiveStaticNeighborCreation(t *testing.T) {
	st := newNeighTestStack(t)
	nd := ndmsg{family: linux.AF_INET, ifindex: 1, state: nudPermanent}
	const create = linux.NLM_F_CREATE | linux.NLM_F_EXCL
	for i := range 32 {
		dst := nlmsg.BytesView{192, 0, 2, byte(i + 1)}
		var results [8]*syserr.Error
		var ready, writers sync.WaitGroup
		ready.Add(len(results))
		start := make(chan struct{})
		for j := range results {
			writers.Go(func() {
				attrs := map[uint16]nlmsg.BytesView{
					ndaDst:    dst,
					ndaLLAddr: {2, 0, 0, 0, 0, byte(j + 1)},
				}
				ready.Done()
				<-start
				results[j] = newNeigh(st, nd, attrs, create)
			})
		}
		ready.Wait()
		close(start)
		writers.Wait()

		var winner tcpip.LinkAddress
		for j, err := range results {
			switch err {
			case nil:
				if winner != "" {
					t.Fatalf("multiple exclusive creates succeeded for %v", dst)
				}
				winner = tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, byte(j + 1)})
			case syserr.ErrExists:
			default:
				t.Fatalf("exclusive create for %v: %v, want success or EEXIST", dst, err)
			}
		}
		if winner == "" {
			t.Fatalf("no exclusive create succeeded for %v", dst)
		}
		k, err := parseNeighKey(st, nd, map[uint16]nlmsg.BytesView{ndaDst: dst})
		if err != nil {
			t.Fatal(err)
		}
		if got, ok, err := findNeigh(st, k); err != nil || !ok || got.State != stack.Static || got.LinkAddr != winner {
			t.Fatalf("neighbor for %v = (%+v, %t, %v), want static %s", dst, got, ok, err, winner)
		}
	}
}

func TestStaticNeighborUpdateFlags(t *testing.T) {
	st := newNeighTestStack(t)
	nd := ndmsg{family: linux.AF_INET, ifindex: 1, state: nudPermanent}
	attrs := map[uint16]nlmsg.BytesView{
		ndaDst:    {192, 0, 2, 1},
		ndaLLAddr: {2, 0, 0, 0, 0, 1},
	}
	if err := newNeigh(st, nd, attrs, linux.NLM_F_REPLACE); err != syserr.ErrNoFileOrDir {
		t.Fatalf("replace missing neighbor: %v, want ENOENT", err)
	}
	if err := newNeigh(st, nd, attrs, linux.NLM_F_CREATE); err != nil {
		t.Fatal(err)
	}
	first := tcpip.LinkAddress(attrs[ndaLLAddr])
	attrs[ndaLLAddr] = nlmsg.BytesView{2, 0, 0, 0, 0, 2}
	for _, test := range []struct {
		flags uint16
		want  tcpip.LinkAddress
	}{
		{linux.NLM_F_CREATE, first},
		{linux.NLM_F_REPLACE, tcpip.LinkAddress(attrs[ndaLLAddr])},
	} {
		if err := newNeigh(st, nd, attrs, test.flags); err != nil {
			t.Fatal(err)
		}
		entries, err := st.Stack.Neighbors(1, ipv4.ProtocolNumber)
		if err != nil || len(entries) != 1 || entries[0].LinkAddr != test.want {
			t.Errorf("flags %#x: neighbors = (%v, %v), want %s", test.flags, entries, err, test.want)
		}
	}

	attrs[ndaDst] = nlmsg.BytesView{192, 0, 2, 2}
	k, err := parseNeighKey(st, nd, attrs)
	if err != nil {
		t.Fatal(err)
	}
	nic, terr := st.Stack.GetNICByID(k.nic)
	if terr != nil {
		t.Fatal(terr)
	}
	if err := nic.HandleNeighborProbe(k.proto, k.addr, first); err != nil {
		t.Fatal(err)
	}
	check := func(want stack.NeighborState) {
		t.Helper()
		if got, ok, err := findNeigh(st, k); err != nil || !ok || got.State != want || got.LinkAddr != first {
			t.Fatalf("learned neighbor = (%+v, %t, %v), want %s at %s", got, ok, err, want, first)
		}
	}
	check(stack.Stale)
	if err := newNeigh(st, nd, attrs, linux.NLM_F_CREATE|linux.NLM_F_EXCL|linux.NLM_F_REPLACE); err != syserr.ErrExists {
		t.Fatalf("exclusive replace: %v, want EEXIST", err)
	}
	check(stack.Stale)
	if err := newNeigh(st, nd, attrs, linux.NLM_F_CREATE); err != nil {
		t.Fatal(err)
	}
	check(stack.Stale)
	attrs[ndaLLAddr] = nlmsg.BytesView(first)
	if err := newNeigh(st, nd, attrs, linux.NLM_F_CREATE); err != nil {
		t.Fatal(err)
	}
	check(stack.Static)
}

func TestVxlanSelfFDB(t *testing.T) {
	ctx := context.Background()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	t.Cleanup(s.Destroy)
	st := netstack.NewStack(s, 1)
	msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.RTM_NEWLINK, Flags: linux.NLM_F_REQUEST | linux.NLM_F_CREATE | linux.NLM_F_EXCL})
	msg.Put(&linux.InterfaceInfoMessage{})
	msg.PutAttrString(linux.IFLA_IFNAME, "vxlan42")
	var data, info nlmsg.NestedAttr
	const iflaVxlanID = 1
	data.PutAttr(iflaVxlanID, primitive.AllocateUint32(42))
	info.PutAttrString(linux.IFLA_INFO_KIND, "vxlan")
	info.PutAttr(linux.IFLA_INFO_DATA|linux.NLA_F_NESTED, primitive.AsByteSlice(data))
	msg.PutNestedAttr(linux.IFLA_LINKINFO|linux.NLA_F_NESTED, info)
	if err := st.SetInterface(ctx, msg); err != nil {
		t.Fatalf("creating vxlan42: %v", err)
	}
	ids := st.InterfaceIDs()
	if len(ids) != 1 {
		t.Fatalf("interfaces after creation: %v, want one", ids)
	}
	nd := ndmsg{family: afBridge, ifindex: ids[0], state: nudPermanent}
	attrs := map[uint16]nlmsg.BytesView{
		ndaLLAddr: {2, 0, 0, 0, 0, 42},
		ndaDst:    {192, 0, 2, 42},
	}
	const create = linux.NLM_F_CREATE | linux.NLM_F_EXCL
	// Linux rtnl_fdb_add calls the VXLAN driver only for NTF_SELF.
	if err := newFDB(st, nd, attrs, create); err != syserr.ErrNotSupported {
		t.Fatalf("add without NTF_SELF: %v, want EOPNOTSUPP", err)
	}
	nd.flags = ntfSelf
	if err := newFDB(st, nd, attrs, create); err != nil {
		t.Fatalf("adding remote: %v", err)
	}
	if err := newFDB(st, nd, attrs, create); err != syserr.ErrExists {
		t.Fatalf("duplicate add: %v, want EEXIST", err)
	}
	if err := delFDB(st, nd, attrs); err != nil {
		t.Fatalf("deleting remote: %v", err)
	}
	if err := delFDB(st, nd, attrs); err != syserr.ErrNoFileOrDir {
		t.Fatalf("second deletion: %v, want ENOENT", err)
	}
	if err := st.RemoveInterface(ctx, nd.ifindex); err != nil {
		t.Fatalf("removing vxlan42: %v", err)
	}
	if err := st.SetInterface(ctx, msg); err != nil {
		t.Fatalf("reusing deleted link's VNI and port: %v", err)
	}
}
