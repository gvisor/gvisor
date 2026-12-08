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

package stateipc_test

import (
	"errors"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/state/stateipc"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
)

const openHandle = 37

// AsyncFileServer mimics an Open response whose packet window FD was lost.
// Its type name matches the service name used by the client.
type AsyncFileServer struct {
	closed   chan uint32
	closeErr error
}

func (s *AsyncFileServer) Open(_ *stateipc.OpenRequest, resp *stateipc.OpenResponse) error {
	resp.Handle = openHandle
	return nil
}

func (s *AsyncFileServer) Close(req *stateipc.CloseRequest, _ *stateipc.CloseResponse) error {
	select {
	case s.closed <- req.Handle:
		return s.closeErr
	default:
		return errors.New("duplicate Close")
	}
}

func TestOpenMissingFDClosesHandle(t *testing.T) {
	for _, tc := range []struct {
		name     string
		closeErr error
	}{
		{name: "rollback succeeds"},
		{name: "rollback fails", closeErr: errors.New("close failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := &AsyncFileServer{closed: make(chan uint32, 1), closeErr: tc.closeErr}
			server := urpc.NewServer()
			server.Register(service)

			clientSock, serverSock, err := unet.SocketPair(false /* packet */)
			if err != nil {
				t.Fatalf("creating socket pair: %v", err)
			}
			client, err := stateipc.NewAsyncFileClient(urpc.NewClient(clientSock))
			if err != nil {
				serverSock.Close()
				t.Fatalf("creating client: %v", err)
			}
			server.StartHandling(serverSock)
			defer server.Stop(0)
			defer client.DecRef()

			_, err = client.OpenWrite("state")
			if err == nil || !strings.Contains(err.Error(), "got 0 file descriptors, expected 1") {
				t.Fatalf("OpenWrite returned %v, want missing descriptor error", err)
			}
			select {
			case handle := <-service.closed:
				if handle != openHandle {
					t.Errorf("Close handle = %d, want %d", handle, openHandle)
				}
			default:
				t.Error("OpenWrite returned before closing the server handle")
			}
			if tc.closeErr != nil {
				var remote urpc.RemoteError
				if !errors.As(err, &remote) || remote.Message != tc.closeErr.Error() {
					t.Errorf("OpenWrite returned %v, want joined Close error %v", err, tc.closeErr)
				}
			}
		})
	}
}
