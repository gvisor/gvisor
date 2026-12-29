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

package unix

import (
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// unwatchableEndpoint cannot register waiters. The first RecvMsg returns first.
type unwatchableEndpoint struct {
	transport.Endpoint
	first transport.RecvOutput
}

// RecvMsg implements transport.Endpoint.RecvMsg.
func (e *unwatchableEndpoint) RecvMsg(
	context.Context,
	[][]byte,
	transport.RecvArgs,
) (transport.RecvOutput, func(), *syserr.Error) {
	return e.first, nil, nil
}

// Passcred implements transport.Credentialer.Passcred.
func (*unwatchableEndpoint) Passcred() bool { return false }

// EventRegister implements waiter.Waitable.EventRegister.
func (*unwatchableEndpoint) EventRegister(*waiter.Entry) error { return unix.ENOSPC }

// TestRecvMsgWaitAllRegistrationError checks that a receive with MSG_WAITALL
// that cannot wait for the rest returns what it has received.
func TestRecvMsgWaitAllRegistrationError(t *testing.T) {
	for _, tc := range []struct {
		name  string
		first transport.RecvOutput
	}{
		{
			name: "Partial",
			first: transport.RecvOutput{
				RecvLen: 1,
				MsgLen:  1,
				Control: transport.ControlMessages{Rights: &transport.SCMRights{}},
				Source:  transport.Address{Addr: "source"},
			},
		},
		{name: "PeerClosed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Socket{ep: &unwatchableEndpoint{first: tc.first}, stype: linux.SOCK_STREAM}
			n, _, sender, _, control, err := s.RecvMsg(
				nil, /* t */
				usermem.BytesIOSequence(make([]byte, 2)),
				linux.MSG_WAITALL,
				false, /* haveDeadline */
				ktime.Time{},
				true, /* senderRequested */
				0,    /* controlDataLen */
			)
			if err != nil {
				t.Fatalf("RecvMsg: %v", err)
			}
			if want := int(tc.first.RecvLen); n != want {
				t.Errorf("got %d bytes, want %d", n, want)
			}
			if got, want := control.Unix, tc.first.Control; got != want {
				t.Errorf("got control messages %+v, want %+v", got, want)
			}
			if got, want := sender != nil, tc.first.Source.Addr != ""; got != want {
				t.Errorf("got a sender: %t, want %t", got, want)
			}
		})
	}
}
