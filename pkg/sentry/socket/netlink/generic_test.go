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

package netlink_test

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/genetlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func getFamilyRequest(name string, flags uint16) []byte {
	const (
		ctrlCmdGetFamily   = 3
		ctrlAttrFamilyName = 2
	)
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: genetlink.ControllerID, Flags: flags, Seq: 42})
	m.Put(primitive.AsByteSlice([]byte{ctrlCmdGetFamily, 2, 0, 0}))
	m.PutAttrString(ctrlAttrFamilyName, name)
	return m.Finalize()
}

func readSingleReply(t *testing.T, s *netlink.Socket) *nlmsg.Message {
	t.Helper()
	var buf [512]byte
	n, err := s.Read(context.Background(), usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	msg, rest, ok := nlmsg.ParseMessage(buf[:n])
	if !ok || len(rest) != 0 || s.Readiness(waiter.EventIn) != 0 {
		t.Fatalf("expected a single reply, got datagram %x and readiness %v", buf[:n], s.Readiness(waiter.EventIn))
	}
	return msg
}

func TestGetFamilyWithoutRequestFlag(t *testing.T) {
	ctx := context.Background()
	p := &genetlink.Protocol{}
	s := netlink.NewTestSocket(t, p)
	if err := p.Receive(ctx, s, getFamilyRequest("nlctrl", 0)); err != nil {
		t.Fatalf("GETFAMILY: %v", err)
	}
	if s.Readiness(waiter.EventIn) != 0 {
		t.Fatal("GETFAMILY without NLM_F_REQUEST produced a reply")
	}
	req := getFamilyRequest("nlctrl", linux.NLM_F_ACK)
	if err := p.Receive(ctx, s, req); err != nil {
		t.Fatalf("GETFAMILY with NLM_F_ACK: %v", err)
	}
	msg := readSingleReply(t, s)
	var ack linux.NetlinkErrorMessage
	payload, ok := msg.GetData(&ack)
	hdr, _ := nlmsg.PeekHeader(req)
	if !ok || msg.Header().Type != linux.NLMSG_ERROR || msg.Header().Seq != hdr.Seq || ack.Error != 0 || ack.Header != hdr || len(payload) != 0 {
		t.Errorf("got %x, want a success ACK for %+v", msg.Buffer(), hdr)
	}
}
