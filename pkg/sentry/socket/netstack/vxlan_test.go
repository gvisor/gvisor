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

package netstack

import (
	"encoding/binary"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/vxlan"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

func TestVxlanCreationMTU(t *testing.T) {
	for _, test := range []struct {
		name      string
		mtu, want uint32
	}{
		{"above lower link limit", 1500, 1450},
		{"below lower link limit", 1400, 1400},
	} {
		t.Run(test.name, func(t *testing.T) {
			stk := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
			})
			t.Cleanup(stk.Destroy)
			lower := stk.NextNICID()
			if err := stk.CreateNIC(lower, channel.New(1, 1500, "")); err != nil {
				t.Fatal(err)
			}
			var data, info nlmsg.NestedAttr
			data.PutAttr(iflaVxlanID, primitive.AllocateUint32(42))
			data.PutAttr(iflaVxlanLink, primitive.AllocateUint32(uint32(lower)))
			info.PutAttrString(linux.IFLA_INFO_KIND, "vxlan")
			info.PutAttr(linux.IFLA_INFO_DATA, primitive.AsByteSlice(data))
			msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{
				Type:  linux.RTM_NEWLINK,
				Flags: linux.NLM_F_REQUEST | linux.NLM_F_CREATE,
			})
			msg.Put(&linux.InterfaceInfoMessage{})
			msg.PutAttrString(linux.IFLA_IFNAME, "vxlan0")
			msg.PutAttr(linux.IFLA_MTU, primitive.AllocateUint32(test.mtu))
			msg.PutNestedAttr(linux.IFLA_LINKINFO, info)
			if err := NewStack(stk, 1).SetInterface(context.Background(), msg); err != nil {
				t.Fatalf("RTM_NEWLINK: %v", err)
			}
			for _, nic := range stk.NICInfo() {
				if nic.Name == "vxlan0" {
					if nic.MTU != test.want {
						t.Fatalf("MTU = %d, want %d", nic.MTU, test.want)
					}
					return
				}
			}
			t.Fatal("missing vxlan0")
		})
	}
}

func vxlanData(extra map[uint16]nlmsg.BytesView) map[uint16]nlmsg.BytesView {
	data := map[uint16]nlmsg.BytesView{iflaVxlanID: binary.NativeEndian.AppendUint32(nil, 42)}
	for k, v := range extra {
		data[k] = v
	}
	return data
}

func TestVxlanUDPChecksumAttribute(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra map[uint16]nlmsg.BytesView
		want  bool
	}{
		{"absent", nil, true},
		{"noudpcsum", map[uint16]nlmsg.BytesView{iflaVxlanUDPCsum: {0}}, false},
		{"udpcsum", map[uint16]nlmsg.BytesView{iflaVxlanUDPCsum: {1}}, true},
	} {
		cfg, err := parseVxlanConfig(nil, 1, vxlanData(tc.extra))
		if err != nil {
			t.Errorf("%s: parseVxlanConfig: %v", tc.name, err)
			continue
		}
		if cfg.UDPCsum != tc.want {
			t.Errorf("%s: UDPCsum = %t, want %t", tc.name, cfg.UDPCsum, tc.want)
		}
	}
}

// TestVxlanLimitAttribute reads IFLA_VXLAN_LIMIT. Linux stores it in
// vxlan->cfg.addrmax, and the value 0 means no limit.
func TestVxlanLimitAttribute(t *testing.T) {
	tests := []struct {
		name    string
		extra   map[uint16]nlmsg.BytesView
		want    uint32
		wantErr *syserr.Error
	}{
		{"absent means no limit", nil, 0, nil},
		{"zero means no limit", map[uint16]nlmsg.BytesView{iflaVxlanLimit: binary.NativeEndian.AppendUint32(nil, 0)}, 0, nil},
		{"small limit", map[uint16]nlmsg.BytesView{iflaVxlanLimit: binary.NativeEndian.AppendUint32(nil, 5)}, 5, nil},
		{"limit above the old fixed table size", map[uint16]nlmsg.BytesView{iflaVxlanLimit: binary.NativeEndian.AppendUint32(nil, 1<<20)}, 1 << 20, nil},
		{"largest limit", map[uint16]nlmsg.BytesView{iflaVxlanLimit: binary.NativeEndian.AppendUint32(nil, 1<<32-1)}, 1<<32 - 1, nil},
		{"short attribute", map[uint16]nlmsg.BytesView{iflaVxlanLimit: {1, 0}}, 0, syserr.ErrInvalidArgument},
	}
	for _, tc := range tests {
		cfg, err := parseVxlanConfig(nil, 1, vxlanData(tc.extra))
		if err != tc.wantErr {
			t.Errorf("%s: error = %v, want %v", tc.name, err, tc.wantErr)
			continue
		}
		if err == nil && cfg.Limit != tc.want {
			t.Errorf("%s: Limit = %d, want %d", tc.name, cfg.Limit, tc.want)
		}
	}
}

func TestVxlanRejectsUnsupportedOptions(t *testing.T) {
	for _, typ := range []uint16{iflaVxlanProxy, iflaVxlanRSC, iflaVxlanCollectMeta, iflaVxlanRemcsumTx, iflaVxlanUDPZeroCsum6Rx} {
		_, err := parseVxlanConfig(nil, 1, vxlanData(map[uint16]nlmsg.BytesView{typ: {1}}))
		if err != syserr.ErrNotSupported {
			t.Errorf("typ %d value %d: error = %v, want %v", typ, 1, err, syserr.ErrNotSupported)
		}
		// iproute2 can explicitly disable these options.
		_, err = parseVxlanConfig(nil, 1, vxlanData(map[uint16]nlmsg.BytesView{typ: {0}}))
		if err != nil {
			t.Errorf("typ %d value %d: error = %v, want nil", typ, 0, err)
		}
	}
}

// Linux vxlan_validate rejects a source port range whose high port is below its low port.
func TestVxlanRejectsReversedSourcePortRange(t *testing.T) {
	_, err := parseVxlanConfig(nil, 1, vxlanData(map[uint16]nlmsg.BytesView{iflaVxlanPortRange: {0x10, 0, 0x0f, 0xff}}))
	if err != syserr.ErrInvalidArgument {
		t.Errorf("error = %v, want %v", err, syserr.ErrInvalidArgument)
	}
}

// TestFullFDBAnswersENOSPC maps the error of a full table to the errno that
// vxlan_fdb_create returns.
func TestFullFDBAnswersENOSPC(t *testing.T) {
	if got := VxlanSyserr(vxlan.ErrNoSpace); got != syserr.ErrNoSpace {
		t.Errorf("VxlanSyserr(ErrNoSpace) = %v, want ENOSPC", got)
	}
}
