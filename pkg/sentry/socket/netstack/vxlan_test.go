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

	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/link/vxlan"
)

func vxlanData(extra map[uint16]nlmsg.BytesView) map[uint16]nlmsg.BytesView {
	data := map[uint16]nlmsg.BytesView{iflaVxlanID: binary.NativeEndian.AppendUint32(nil, 42)}
	for k, v := range extra {
		data[k] = v
	}
	return data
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
