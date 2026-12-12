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

package bridge_test

import (
	"testing"
	"testing/synctest"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/link/veth"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestBridgeEgressLinkStats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			mtu   = 128
			proto = 0x88b5
		)
		s := stack.New(stack.Options{})
		defer s.Destroy()
		in := channel.New(0, 1500, dispatchPort1Addr)
		out, peer := veth.NewPair(mtu, 4)
		defer out.Close()
		bridge := stack.NewBridgeEndpoint(1500)
		for i, ep := range []stack.LinkEndpoint{ethernet.New(in), ethernet.NewWithNetworkMTU(out), ethernet.NewWithNetworkMTU(peer), bridge} {
			if err := s.CreateNIC(tcpip.NICID(i+1), ep); err != nil {
				t.Fatalf("CreateNIC(%d): %v", i+1, err)
			}
		}
		for _, id := range []tcpip.NICID{1, 2} {
			if err := s.SetNICCoordinator(id, 4); err != nil {
				t.Fatalf("SetNICCoordinator(%d): %v", id, err)
			}
		}
		learn := makeEthernetFrame(dispatchRemoteAddr, bridge.LinkAddress(), proto, nil)
		out.InjectInbound(proto, learn)
		learn.DecRef()

		check := func(payloadSize int, wantPackets uint64) {
			t.Helper()
			before := s.NICInfo()
			payload := make([]byte, payloadSize)
			for _, dst := range []tcpip.LinkAddress{header.EthernetBroadcastAddress, dispatchRemoteAddr} {
				pkt := makeEthernetFrame(dispatchSrcAddr, dst, proto, payload)
				in.InjectInbound(proto, pkt)
				pkt.DecRef()
			}
			if err := s.WritePacketToRemote(4, header.EthernetBroadcastAddress, proto, buffer.MakeWithData(payload)); err != nil {
				t.Fatalf("WritePacketToRemote: %v", err)
			}
			synctest.Wait()
			after := s.NICInfo()
			wantBytes := wantPackets * uint64(payloadSize+header.EthernetMinimumSize)
			if got, size := after[2].TxPackets-before[2].TxPackets, after[2].TxBytes-before[2].TxBytes; got != wantPackets || size != wantBytes || after[2].TxDropped != 0 {
				t.Errorf("payload %d: port TX = %d packets/%d bytes/%d drops, want %d/%d/0", payloadSize, got, size, after[2].TxDropped, wantPackets, wantBytes)
			}
			if got, size := after[3].RxPackets-before[3].RxPackets, after[3].RxBytes-before[3].RxBytes; got != wantPackets || size != wantBytes {
				t.Errorf("payload %d: peer RX = %d packets/%d bytes, want %d/%d", payloadSize, got, size, wantPackets, wantBytes)
			}
		}
		if err := s.DisableNIC(2); err != nil {
			t.Fatalf("DisableNIC: %v", err)
		}
		check(mtu, 0)
		if err := s.EnableNIC(2); err != nil {
			t.Fatalf("EnableNIC: %v", err)
		}
		check(mtu+5, 0)
		check(mtu+4, 3)
	})
}

func TestBridgeForwardsOversizeGSO(t *testing.T) {
	c := newDispatchTestContext(t, true)
	pkt := makeEthernetFrame(dispatchSrcAddr, dispatchRemoteAddr, header.IPv4ProtocolNumber, make([]byte, 2000))
	defer pkt.DecRef()
	pkt.GSOOptions = stack.GSO{Type: stack.GSOTCPv4, MSS: 1000}
	c.ch1.InjectInbound(header.IPv4ProtocolNumber, pkt)
	fwd := c.ch2.Read()
	if fwd == nil {
		t.Fatal("bridge dropped a GSO frame larger than the egress MTU")
	}
	defer fwd.DecRef()
	if got := fwd.GSOOptions; got != pkt.GSOOptions {
		t.Errorf("forwarded GSO options = %+v, want %+v", got, pkt.GSOOptions)
	}
}
