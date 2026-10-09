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

package transport

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/syserr"
)

// testIDs implements uniqueid.Provider.
type testIDs struct{ last uint64 }

// UniqueID implements uniqueid.Provider.UniqueID.
func (ids *testIDs) UniqueID() uint64 {
	ids.last++
	return ids.last
}

// TestRefusedConnect checks that a refused connection leaves both endpoints
// unlocked and unchanged.
func TestRefusedConnect(t *testing.T) {
	// wrapper hides the concrete type of an endpoint.
	type wrapper struct{ ConnectingEndpoint }
	for _, test := range []struct {
		name  string
		stype linux.SockType
		// connecting returns the endpoint to refuse.
		connecting func(client, server *connectionedEndpoint) ConnectingEndpoint
	}{
		{
			name:  "StreamWrongType",
			stype: linux.SOCK_STREAM,
			connecting: func(client, _ *connectionedEndpoint) ConnectingEndpoint {
				return wrapper{client}
			},
		},
		{
			name:  "StreamSelf",
			stype: linux.SOCK_STREAM,
			connecting: func(_, server *connectionedEndpoint) ConnectingEndpoint {
				return server
			},
		},
		{
			name:  "SeqpacketWrappedSelf",
			stype: linux.SOCK_SEQPACKET,
			connecting: func(_, server *connectionedEndpoint) ConnectingEndpoint {
				return wrapper{server}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			ids := &testIDs{}
			server := NewConnectioned(ctx, test.stype, ids).(*connectionedEndpoint)
			defer server.Close(ctx)
			if err := server.Bind(Address{Addr: "server"}); err != nil {
				t.Fatalf("Bind failed: %s", err)
			}
			if err := server.Listen(ctx, 1 /* backlog */); err != nil {
				t.Fatalf("Listen failed: %s", err)
			}
			client := NewConnectioned(ctx, test.stype, ids).(*connectionedEndpoint)
			defer client.Close(ctx)

			returnConnect := func(Receiver, Sender) { t.Error("the connection was made") }
			err := server.BidirectionalConnect(ctx, test.connecting(client, server), returnConnect)
			if want := syserr.ErrInvalidEndpointState; err != want {
				t.Errorf("BidirectionalConnect = %v, want %v", err, want)
			}
			// This needs both locks and the only place in the backlog.
			if err := client.Connect(ctx, server); err != nil {
				t.Errorf("Connect after the refused connection = %s", err)
			}
		})
	}
}
