// Copyright 2020 The gVisor Authors.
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

package tools

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os/exec"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/test/testutil"
)

// TestHey runs hey against a server that answers the first requests in another
// way than the rest.
func TestHey(t *testing.T) {
	bin, err := testutil.FindFile("images/benchmarks/hey/hey")
	if err != nil {
		t.Fatal(err)
	}
	const (
		requests = 4
		// noResponse makes the server close the connection.
		noResponse = 0
	)
	for _, tc := range []struct {
		name string
		doc  string
		// The first firstCount requests get firstStatus, the rest get status.
		firstCount  int32
		firstStatus int
		status      int
		wantFailed  bool
	}{
		{name: "OK", status: http.StatusOK},
		{name: "OneNoResponse", firstCount: 1, firstStatus: noResponse, status: http.StatusOK, wantFailed: true},
		{name: "NoResponse", status: noResponse, wantFailed: true},
		{name: "OneInternalServerError", firstCount: 1, firstStatus: http.StatusInternalServerError, status: http.StatusOK, wantFailed: true},
		{name: "InternalServerError", status: http.StatusInternalServerError, wantFailed: true},
		{name: "NotFound", status: http.StatusNotFound, wantFailed: true},
		{name: "MissingDocNotFound", doc: MissingDoc, status: http.StatusNotFound},
		{name: "MissingDocOK", doc: MissingDoc, status: http.StatusOK, wantFailed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var served atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				status := tc.status
				if served.Add(1) <= tc.firstCount {
					status = tc.firstStatus
				}
				if status == noResponse {
					panic(http.ErrAbortHandler)
				}
				w.WriteHeader(status)
			}))
			defer server.Close()
			u, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			addr := netip.MustParseAddrPort(u.Host)

			hey := Hey{Requests: requests, Concurrency: 1, Doc: tc.doc}
			args := hey.MakeCmd(addr.Addr().String(), int(addr.Port()))
			output, err := exec.CommandContext(t.Context(), bin, args[1:]...).Output()
			if err != nil {
				t.Fatalf("%q failed: %v", args, err)
			}

			var failed bool
			result := testing.Benchmark(func(b *testing.B) {
				defer func() { failed = b.Failed() }()
				hey.Report(b, string(output))
			})
			if failed != tc.wantFailed {
				t.Fatalf("Report failed = %t, want %t, output: %s", failed, tc.wantFailed, output)
			}
			for _, metric := range []string{"requests_per_second.QPS", "average_latency.s"} {
				if got := result.Extra[metric]; (got > 0) == failed {
					t.Errorf("metric %q = %v with failed = %t, output: %s", metric, got, failed, output)
				}
			}
		})
	}
}
