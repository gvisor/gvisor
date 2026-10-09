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

// TestConnectWrongType checks that a stream endpoint refuses a connecting
// endpoint of another type, and that neither endpoint changes.
func TestConnectWrongType(t *testing.T) {
	ctx := context.Background()
	ids := &testIDs{}
	server := NewConnectioned(ctx, linux.SOCK_STREAM, ids).(*connectionedEndpoint)
	defer server.Close(ctx)
	if err := server.Bind(Address{Addr: "server"}); err != nil {
		t.Fatalf("Bind failed: %s", err)
	}
	if err := server.Listen(ctx, 1 /* backlog */); err != nil {
		t.Fatalf("Listen failed: %s", err)
	}
	client := NewConnectioned(ctx, linux.SOCK_STREAM, ids).(*connectionedEndpoint)
	defer client.Close(ctx)

	wrapped := struct{ ConnectingEndpoint }{client}
	returnConnect := func(Receiver, Sender) { t.Error("the connection was made") }
	if got, want := server.BidirectionalConnect(ctx, wrapped, returnConnect), syserr.ErrInvalidEndpointState; got != want {
		t.Errorf("BidirectionalConnect = %v, want %v", got, want)
	}
	// This needs both locks and the only place in the backlog.
	if err := client.Connect(ctx, server); err != nil {
		t.Errorf("Connect after the refused connection = %s", err)
	}
}
