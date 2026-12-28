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
	"gvisor.dev/gvisor/pkg/sentry/socket"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

const registrationError = unix.ENOSPC

// unwatchableEndpoint is an endpoint that transfers up to ready bytes, and then
// would block but cannot register a waiter.
type unwatchableEndpoint struct {
	transport.Endpoint
	ready int64

	// received is what RecvMsg returns apart from the length, if it does not
	// block.
	received transport.RecvOutput

	// peerClosed makes RecvMsg return no data instead of blocking.
	peerClosed bool
}

func (e *unwatchableEndpoint) transfer(bufs [][]byte) (n int64, blocked bool) {
	var size int64
	for _, buf := range bufs {
		size += int64(len(buf))
	}
	n = min(size, e.ready)
	e.ready -= n
	return n, n < size
}

// SendMsg implements transport.Endpoint.SendMsg.
func (e *unwatchableEndpoint) SendMsg(
	_ context.Context,
	bufs [][]byte,
	_ transport.ControlMessages,
	_ transport.BoundEndpoint,
) (int64, func(), *syserr.Error) {
	n, blocked := e.transfer(bufs)
	if blocked {
		return n, nil, syserr.ErrWouldBlock
	}
	return n, nil, nil
}

// RecvMsg implements transport.Endpoint.RecvMsg.
func (e *unwatchableEndpoint) RecvMsg(
	_ context.Context,
	bufs [][]byte,
	_ transport.RecvArgs,
) (transport.RecvOutput, func(), *syserr.Error) {
	n, _ := e.transfer(bufs)
	if n == 0 && !e.peerClosed {
		return transport.RecvOutput{}, nil, syserr.ErrWouldBlock
	}
	out := e.received
	out.RecvLen = n
	out.MsgLen = n
	return out, nil, nil
}

// Passcred implements transport.Credentialer.Passcred.
func (*unwatchableEndpoint) Passcred() bool { return false }

// EventRegister implements waiter.Waitable.EventRegister.
func (*unwatchableEndpoint) EventRegister(*waiter.Entry) error { return registrationError }

// TestBlockingSendRegistrationError checks that a blocking send that cannot
// register for events returns, because nothing would end its wait.
func TestBlockingSendRegistrationError(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ready int64
	}{
		{name: "Blocked", ready: 0},
		{name: "Partial", ready: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Socket{
				ep:    &unwatchableEndpoint{ready: tc.ready},
				stype: linux.SOCK_STREAM,
			}
			n, err := s.SendMsg(
				nil, /* t */
				usermem.BytesIOSequence(make([]byte, 2)),
				nil,   /* to */
				0,     /* flags */
				false, /* haveDeadline */
				ktime.Time{},
				socket.ControlMessages{},
			)
			if want := syserr.FromHost(registrationError); int64(n) != tc.ready || err != want {
				t.Errorf("got (%d, %v), want (%d, %v)", n, err, tc.ready, want)
			}
		})
	}
}

// TestBlockingRecvRegistrationError checks that a blocking receive that cannot
// register for events returns, because nothing would end its wait. If it has
// received something, it returns that and no error.
func TestBlockingRecvRegistrationError(t *testing.T) {
	received := transport.RecvOutput{
		Control:      transport.ControlMessages{Rights: &transport.SCMRights{}},
		ControlTrunc: true,
		Source:       transport.Address{Addr: "source"},
	}
	_, sourceLen := convertAddress(received.Source)
	type result struct {
		n         int
		flags     int
		senderLen uint32
		control   transport.ControlMessages
		err       *syserr.Error
	}
	for _, tc := range []struct {
		name string
		ep   unwatchableEndpoint
		want result
	}{
		{
			name: "Blocked",
			want: result{err: syserr.FromHost(registrationError)},
		},
		{
			name: "Partial",
			ep:   unwatchableEndpoint{ready: 1, received: received},
			want: result{
				n:         1,
				flags:     linux.MSG_CTRUNC,
				senderLen: sourceLen,
				control:   received.Control,
			},
		},
		{
			name: "PeerClosed",
			ep:   unwatchableEndpoint{peerClosed: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Socket{ep: &tc.ep, stype: linux.SOCK_STREAM}
			n, flags, _, senderLen, control, err := s.RecvMsg(
				nil, /* t */
				usermem.BytesIOSequence(make([]byte, 2)),
				linux.MSG_WAITALL,
				false, /* haveDeadline */
				ktime.Time{},
				true, /* senderRequested */
				0,    /* controlDataLen */
			)
			got := result{n, flags, senderLen, control.Unix, err}
			if got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}
