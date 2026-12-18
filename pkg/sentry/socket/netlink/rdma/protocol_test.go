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

package rdma

import (
	"os"
	"path/filepath"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/linux/errno"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/rdma"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
)

func TestPortGet(t *testing.T) {
	const wantName = "test_rdma1"
	data := &rdma.Snapshot{Devices: []rdma.Device{
		{IBDev: "test_rdma0", Ports: map[string]rdma.Port{"1": {}}},
		{IBDev: wantName, Ports: map[string]rdma.Port{"10": {}, "2": {}}},
	}}
	for _, tc := range []struct {
		name      string
		flags     uint16
		port      uint32
		wantPorts []uint32
		wantErr   *syserr.Error
	}{
		{name: "direct", port: 2, wantPorts: []uint32{2}},
		{name: "missing port", wantErr: syserr.ErrInvalidArgument},
		{name: "unknown port", port: 1, wantErr: syserr.ErrInvalidArgument},
		{name: "root", flags: linux.NLM_F_ROOT, wantPorts: []uint32{2, 10}},
		{name: "match", flags: linux.NLM_F_MATCH, wantPorts: []uint32{2, 10}},
		{name: "dump", flags: linux.NLM_F_DUMP, wantPorts: []uint32{2, 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{
				Type:  linux.RDMANetlinkTypeFor(linux.RDMA_NLDEV_CMD_PORT_GET),
				Flags: linux.NLM_F_REQUEST | tc.flags,
			})
			msg.PutAttr(linux.RDMA_NLDEV_ATTR_DEV_INDEX, primitive.AllocateUint32(1))
			if tc.port != 0 {
				msg.PutAttr(linux.RDMA_NLDEV_ATTR_PORT_INDEX, primitive.AllocateUint32(tc.port))
			}
			ms := nlmsg.NewMessageSet(0, 0)
			if err := portGet(data, msg, ms); err != tc.wantErr {
				t.Fatalf("portGet error = %v, want %v", err, tc.wantErr)
			}
			dump := tc.flags != 0
			if ms.Multi != dump || ms.DumpStatus != 0 || len(ms.Messages) != len(tc.wantPorts) {
				t.Fatalf("got Multi=%t, DumpStatus=%d, %d messages, want %t, 0, %d", ms.Multi, ms.DumpStatus, len(ms.Messages), dump, len(tc.wantPorts))
			}
			wantType := linux.RDMANetlinkTypeFor(linux.RDMA_NLDEV_CMD_GET)
			if dump {
				wantType = msg.Header().Type
			}
			for i, m := range ms.Messages {
				hdr := m.Header()
				if hdr.Type != wantType || (hdr.Flags&linux.NLM_F_MULTI != 0) != dump {
					t.Errorf("reply %d: got header %+v, want type %d, multipart %t", i, hdr, wantType, dump)
				}
				attrs, ok := parseAttrs(m)
				if !ok {
					t.Fatalf("reply %d: invalid attributes", i)
				}
				dev := attrs[linux.RDMA_NLDEV_ATTR_DEV_INDEX]
				if idx, ok := dev.Uint32(); !ok || idx != 1 {
					t.Errorf("reply %d: device index = %v, want 1", i, dev)
				}
				devName := attrs[linux.RDMA_NLDEV_ATTR_DEV_NAME]
				if got := devName.String(); got != wantName {
					t.Errorf("reply %d: device name = %q, want %q", i, got, wantName)
				}
				port := attrs[linux.RDMA_NLDEV_ATTR_PORT_INDEX]
				if got, ok := port.Uint32(); !ok || got != tc.wantPorts[i] {
					t.Errorf("reply %d: port = %d, want %d", i, got, tc.wantPorts[i])
				}
			}
		})
	}
}

func TestPortGetInvalidDevice(t *testing.T) {
	data := &rdma.Snapshot{Devices: []rdma.Device{{IBDev: "test_rdma0"}}}
	for _, flags := range []uint16{0, linux.NLM_F_ROOT, linux.NLM_F_MATCH, linux.NLM_F_DUMP} {
		for _, name := range []string{"missing", "unknown", "truncated"} {
			msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{
				Type:  linux.RDMANetlinkTypeFor(linux.RDMA_NLDEV_CMD_PORT_GET),
				Flags: linux.NLM_F_REQUEST | flags,
			})
			switch name {
			case "unknown":
				msg.PutAttr(linux.RDMA_NLDEV_ATTR_DEV_INDEX, primitive.AllocateUint32(1))
			case "truncated":
				msg.Put(&linux.NetlinkAttrHeader{Type: linux.RDMA_NLDEV_ATTR_DEV_INDEX, Length: linux.NetlinkAttrHeaderSize + 4})
			}
			ms := nlmsg.NewMessageSet(0, 0)
			err := portGet(data, msg, ms)
			if len(ms.Messages) != 0 {
				t.Errorf("%s device, flags %#x: got %d replies, want none", name, flags, len(ms.Messages))
			}
			if flags == 0 {
				if err != syserr.ErrInvalidArgument || ms.Multi || ms.DumpStatus != 0 {
					t.Errorf("%s device: got err=%v, Multi=%t, DumpStatus=%d, want direct EINVAL", name, err, ms.Multi, ms.DumpStatus)
				}
			} else if err != nil || !ms.Multi || ms.DumpStatus != -errno.EINVAL {
				t.Errorf("%s device, flags %#x: got err=%v, Multi=%t, DumpStatus=%d, want dump with -EINVAL", name, flags, err, ms.Multi, ms.DumpStatus)
			}
		}
	}
}

func TestReadPortState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	for _, tc := range []struct {
		input string
		want  uint8
		ok    bool
	}{
		{"4: ACTIVE\n", 4, true},
		{"5: LinkUp\n", 5, true},
		{"ACTIVE", 0, false},
		{"256: overflow", 0, false},
	} {
		if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}
		if got, ok := readPortState(path); ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("readPortState(%q) = (%d, %t), want (%d, %t)", tc.input, got, ok, tc.want, tc.ok)
		}
	}
}
