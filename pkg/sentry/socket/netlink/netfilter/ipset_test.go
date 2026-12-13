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
	"encoding/binary"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/ipset"
)

func ipsetMessage(cmd uint16, a attrBuilder) *nlmsg.Message {
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{
		Type:  uint16(linux.NFNL_SUBSYS_IPSET)<<8 | cmd,
		Flags: linux.NLM_F_REQUEST | linux.NLM_F_EXCL,
	})
	m.Put(&linux.NetFilterGenMsg{Family: linux.AF_INET})
	m.Put(primitive.AsByteSlice(a.b))
	m.Finalize()
	return m
}

func ipsetCommand(t *testing.T, reg *ipset.Registry, cmd uint16, a attrBuilder, want int) *nlmsg.MessageSet {
	t.Helper()
	ms := nlmsg.NewMessageSet(1, 1)
	if err := serveIPSet(reg, nil, ipsetMessage(cmd, a), ms); err != nil {
		t.Fatalf("command %d: %v", cmd, err)
	}
	got := 0
	if ms.ContainsError {
		got = -int(int32(binary.NativeEndian.Uint32(ms.Messages[0].Buffer()[linux.NetlinkMessageHeaderSize:])))
	}
	if got != want {
		t.Fatalf("command %d: errno = %d, want %d", cmd, got, want)
	}
	return ms
}

func namedIPSet(name string) attrBuilder {
	var a attrBuilder
	a.u8(ipsetAttrProtocol, ipset.ProtocolVersion)
	a.str(ipsetAttrSetname, name)
	return a
}

func (a *attrBuilder) requestIP(family uint8, addr ipset.Addr) {
	a.nest(ipsetAttrIP, func() {
		if family == ipset.FamilyIPv6 {
			a.put(ipsetAttrIPAddrV6|nlaFNetByteorder, addr[:])
			return
		}
		a.put(ipsetAttrIPAddrV4|nlaFNetByteorder, addr[:4])
	})
}

func TestIPSetCommandPolicies(t *testing.T) {
	reg := ipset.NewRegistry(2, nil)
	var a attrBuilder
	a.put(ipsetAttrProtocol, nil)
	ipsetCommand(t, reg, ipsetCmdProtocol, a, errnoRange)
	a = attrBuilder{}
	a.u8(ipsetAttrProtocol, ipset.ProtocolVersion)
	a.put(ipsetAttrSetname, []byte("ignored"))
	if ms := ipsetCommand(t, reg, ipsetCmdProtocol, a, 0); len(ms.Messages) != 1 {
		t.Errorf("PROTOCOL with irrelevant name: %d replies, want 1", len(ms.Messages))
	}
	if err := reg.Create(&ipset.CreateParams{Name: "abc", TypeName: "hash:ip", Family: ipset.FamilyIPv4}); err != nil {
		t.Fatal(err)
	}
	a = attrBuilder{}
	a.u8(ipsetAttrProtocol, ipset.ProtocolVersion)
	a.put(ipsetAttrSetname, append([]byte("abc"), make([]byte, ipsetMaxNameLen)...))
	ipsetCommand(t, reg, ipsetCmdDestroy, a, errnoRange)
	if err := reg.Create(&ipset.CreateParams{Name: "list", TypeName: "list:set"}); err != nil {
		t.Fatal(err)
	}
	a = namedIPSet("list")
	a.nest(ipsetAttrData, func() { a.put(ipsetAttrName, []byte("abc")) })
	ipsetCommand(t, reg, ipsetCmdAdd, a, 0)
	ipsetCommand(t, reg, ipsetCmdTest, a, 0)
}

func TestIPSetBatchStopsAtMalformedTail(t *testing.T) {
	reg := ipset.NewRegistry(1, nil)
	if err := reg.Create(&ipset.CreateParams{Name: "hosts", TypeName: "hash:ip", Family: ipset.FamilyIPv4}); err != nil {
		t.Fatal(err)
	}
	addr := ipset.Addr{192, 0, 2, 1}
	a := namedIPSet("hosts")
	a.net32(ipsetAttrLineno, 1)
	a.nest(ipsetAttrADT, func() {
		a.nest(ipsetAttrData, func() { a.requestIP(ipset.FamilyIPv4, addr) })
		a.b = append(a.b, 0, 0, 0, 0)
	})
	ipsetCommand(t, reg, ipsetCmdAdd, a, 0)
	a = namedIPSet("hosts")
	a.nest(ipsetAttrData, func() {
		a.requestIP(ipset.FamilyIPv4, addr)
		a.put(ipsetAttrIPTo|nlaFNested, nil)
	})
	ipsetCommand(t, reg, ipsetCmdTest, a, 0)
}

func TestIPSetCreatePolicy(t *testing.T) {
	reg := ipset.NewRegistry(1, nil)
	for _, tc := range []struct {
		revision uint8
		typ      uint16
		size     int
		want     int
	}{
		{255, ipsetAttrHashsize, 1, ipset.ErrFindType},
		{0, ipsetAttrSize, 4, ipset.ErrProtocol},
		{0, ipsetAttrHashsize, 5, ipset.ErrProtocol},
		{0, ipsetAttrHashsize | nlaFNested, 4, ipset.ErrProtocol},
		{0, 100, 4, ipset.ErrProtocol},
	} {
		a := namedIPSet("hosts")
		a.str(ipsetAttrTypename, "hash:ip")
		a.u8(ipsetAttrRevision, tc.revision)
		a.u8(ipsetAttrFamily, ipset.FamilyIPv4)
		a.nest(ipsetAttrData, func() { a.put(tc.typ|nlaFNetByteorder, make([]byte, tc.size)) })
		ipsetCommand(t, reg, ipsetCmdCreate, a, tc.want)
		if _, _, ok := reg.Lookup("hosts"); ok {
			t.Fatalf("invalid create %+v installed a set", tc)
		}
	}
	a := namedIPSet("hosts")
	a.str(ipsetAttrTypename, "hash:ip")
	a.u8(ipsetAttrRevision, 6)
	a.u8(ipsetAttrFamily, ipset.FamilyIPv4)
	a.nest(ipsetAttrData, func() { a.put(ipsetAttrInitval, []byte{1, 2, 3, 4}) })
	ipsetCommand(t, reg, ipsetCmdCreate, a, 0)
	var lookup attrBuilder
	lookup.u8(ipsetAttrProtocol, ipset.ProtocolVersion)
	lookup.put(ipsetAttrIndex, []byte{0, 0})
	if ms := ipsetCommand(t, reg, ipsetCmdGetByIndex, lookup, 0); len(ms.Messages) != 1 {
		t.Errorf("GET_BYINDEX returned %d messages, want one", len(ms.Messages))
	}
}

func TestIPSetADTPolicyPrecedesMutation(t *testing.T) {
	reg := ipset.NewRegistry(2, nil)
	for _, family := range []uint8{ipset.FamilyIPv4, ipset.FamilyIPv6} {
		if err := reg.Create(&ipset.CreateParams{Name: "hosts", TypeName: "hash:ip", Family: family}); err != nil {
			t.Fatal(err)
		}
		addr := ipset.Addr{192, 0, 2, 1}
		a := namedIPSet("hosts")
		a.nest(ipsetAttrData, func() {
			a.requestIP(family, addr)
			a.net16(ipsetAttrPort, 80)
		})
		ipsetCommand(t, reg, ipsetCmdAdd, a, ipset.ErrProtocol)
		ipsetCommand(t, reg, ipsetCmdTest, a, ipset.ErrProtocol)
		if family == ipset.FamilyIPv6 {
			a = namedIPSet("hosts")
			a.nest(ipsetAttrData, func() {
				a.nest(ipsetAttrIP, func() { a.put(ipsetAttrIPAddrV6|nlaFNetByteorder, append(addr[:], 1)) })
			})
			ipsetCommand(t, reg, ipsetCmdAdd, a, ipset.ErrProtocol)
		}
		e := ipset.Element{Has: ipset.HasIP, IP: addr}
		if got := reg.Uadt("hosts", ipset.AdtTest, &e, 0); got != 0 {
			t.Errorf("invalid ADD for family %d changed membership: %d", family, got)
		}
		if err := reg.Destroy("hosts", false, false); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIPSetRestoreLineAndTestErrors(t *testing.T) {
	reg := ipset.NewRegistry(1, nil)
	if err := reg.Create(&ipset.CreateParams{Name: "ports", TypeName: "bitmap:port", Given: ipset.GivenPortFrom | ipset.GivenPortTo, PortTo: 80}); err != nil {
		t.Fatal(err)
	}
	a := namedIPSet("ports")
	a.nest(ipsetAttrData, func() { a.put(ipsetAttrPort, []byte{0, 80}) })
	ipsetCommand(t, reg, ipsetCmdTest, a, ipset.ErrExist)
	a = namedIPSet("ports")
	lineOffset := linux.NetlinkMessageHeaderSize + linux.SizeOfNetfilterGenMsg + len(a.b) + linux.NetlinkAttrHeaderSize
	a.net32(ipsetAttrLineno, 1)
	a.nest(ipsetAttrADT, func() {
		a.nest(ipsetAttrData, func() {
			a.put(ipsetAttrPort, []byte{0, 80})
			a.net32(ipsetAttrLineno, 42)
		})
	})
	ms := ipsetCommand(t, reg, ipsetCmdAdd, a, ipset.ErrProtocol)
	echo := ms.Messages[0].Buffer()[linux.NetlinkMessageHeaderSize+4:]
	if got := binary.BigEndian.Uint32(echo[lineOffset:]); got != 42 {
		t.Errorf("echoed line = %d, want 42", got)
	}
}

func TestIPSetDumpReleasesCompletedSets(t *testing.T) {
	for _, flags := range []uint32{ipset.FlagListSetname, ipset.FlagListHeader, 0} {
		reg := ipset.NewRegistry(1, nil)
		if err := reg.Create(&ipset.CreateParams{Name: "hosts", TypeName: "hash:ip", Family: ipset.FamilyIPv4}); err != nil {
			t.Fatal(err)
		}
		for i := byte(1); i <= 2; i++ {
			e := ipset.Element{Has: ipset.HasIP, IP: ipset.Addr{192, 0, 2, i}}
			if got := reg.Uadt("hosts", ipset.AdtAdd, &e, 0); got != 0 {
				t.Fatalf("seed: %d", got)
			}
		}
		a := namedIPSet("hosts")
		a.net32(ipsetAttrFlags, flags)
		d := &ipsetDump{reg: reg, request: a.b}
		chunk := func() {
			t.Helper()
			ms := nlmsg.NewMessageSet(1, 1)
			if more, err := d.DumpChunk(context.Background(), ms, 1); err != nil || !more || len(ms.Messages) != 1 {
				t.Fatalf("flags %d: chunk more=%t, messages=%d, err=%v", flags, more, len(ms.Messages), err)
			}
		}
		chunk()
		if flags == 0 {
			if err := reg.Destroy("hosts", false, false); err == nil {
				t.Fatal("partial listing did not pin the set")
			}
			chunk()
		}
		if err := reg.Destroy("hosts", false, false); err != nil {
			t.Errorf("flags %d: completed set still pinned before next read: %v", flags, err)
		}
		d.DumpDone()
	}
}

func TestIPSetDumpAdmissionPrecedesParsingAndLookup(t *testing.T) {
	reg := ipset.NewRegistry(1, nil)
	a := namedIPSet("missing")
	a.u8(ipsetAttrRevision, 1)
	for _, busy := range []bool{true, false} {
		ms := nlmsg.NewMessageSet(1, 1)
		start := func(d netlink.Dumper) *syserr.Error {
			if busy {
				return syserr.ErrBusy
			}
			_, err := d.DumpChunk(context.Background(), ms, 4096)
			return err
		}
		if err := serveIPSet(reg, start, ipsetMessage(ipsetCmdList, a), ms); err != nil || !ms.ContainsError {
			t.Fatalf("busy=%t: missing dump error, err=%v", busy, err)
		}
		want := syserr.ErrInvalidArgument
		if busy {
			want = syserr.ErrBusy
		}
		if got := int32(binary.NativeEndian.Uint32(ms.Messages[0].Buffer()[linux.NetlinkMessageHeaderSize:])); got != -int32(want.ToLinux()) {
			t.Errorf("busy=%t: dump status = %d, want %v", busy, got, want)
		}
	}
}
