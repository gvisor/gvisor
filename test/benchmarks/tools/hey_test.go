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

// heyReportResult returns whether hey.Report fails the benchmark, and the metrics
// that it reports.
func heyReportResult(hey Hey, output string) (failed bool, metrics map[string]float64) {
	result := testing.Benchmark(func(b *testing.B) {
		defer func() { failed = b.Failed() }()
		hey.Report(b, output)
	})
	return failed, result.Extra
}

// TestHey runs hey against a server that answers the first requests in another
// way than the rest.
func TestHey(t *testing.T) {
	bin, err := testutil.FindFile("images/benchmarks/hey/hey")
	if err != nil {
		t.Fatal(err)
	}
	const (
		// The workers do not divide the requests evenly.
		requests    = 5
		concurrency = 2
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
		// unsent is how many more requests Report expects than MakeCmd sends.
		unsent     int
		wantFailed bool
	}{
		{name: "OK", status: http.StatusOK},
		{name: "OneNoResponse", firstCount: 1, firstStatus: noResponse, status: http.StatusOK, wantFailed: true},
		{name: "NoResponse", status: noResponse, wantFailed: true},
		{name: "OneInternalServerError", firstCount: 1, firstStatus: http.StatusInternalServerError, status: http.StatusOK, wantFailed: true},
		{name: "InternalServerError", status: http.StatusInternalServerError, wantFailed: true},
		{name: "Unsent", status: http.StatusOK, unsent: concurrency, wantFailed: true},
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

			hey := Hey{Requests: requests, Concurrency: concurrency, Doc: tc.doc}
			args := hey.MakeCmd(addr.Addr().String(), int(addr.Port()))
			output, err := exec.CommandContext(t.Context(), bin, args[1:]...).Output()
			if err != nil {
				t.Fatalf("%q failed: %v", args, err)
			}

			hey.Requests += tc.unsent
			failed, metrics := heyReportResult(hey, string(output))
			if failed != tc.wantFailed {
				t.Fatalf("Report failed = %t, want %t, output: %s", failed, tc.wantFailed, output)
			}
			if failed {
				return
			}
			for _, metric := range []string{"ns/op", "requests_per_second.QPS", "average_latency.s"} {
				if got := metrics[metric]; got <= 0 {
					t.Errorf("metric %q = %v, want > 0, output: %s", metric, got, output)
				}
			}
		})
	}
}

func TestHeyWorkload(t *testing.T) {
	type workload struct{ runs, requests, workers int }
	for _, tc := range []struct {
		hey  Hey
		want workload
	}{
		{hey: Hey{Requests: 1, Concurrency: 1000}, want: workload{runs: 1, requests: 1, workers: 1}},
		{hey: Hey{Requests: 4, Concurrency: 2}, want: workload{runs: 1, requests: 4, workers: 2}},
		{hey: Hey{Requests: 5, Concurrency: 2}, want: workload{runs: 1, requests: 6, workers: 2}},
		{hey: Hey{Requests: 1_000_000, Concurrency: 1}, want: workload{runs: 1, requests: 1_000_000, workers: 1}},
		{hey: Hey{Requests: 1_000_001, Concurrency: 1}, want: workload{runs: 2, requests: 500_001, workers: 1}},
		// Rounding up in one run would exceed the limit.
		{hey: Hey{Requests: 1_000_000, Concurrency: 300}, want: workload{runs: 2, requests: 500_100, workers: 300}},
	} {
		runs, requests, workers := tc.hey.workload()
		if got := (workload{runs: runs, requests: requests, workers: workers}); got != tc.want {
			t.Errorf("%+v.workload() = %+v, want %+v", tc.hey, got, tc.want)
		}
	}
}

// TestHeyReportRuns checks reports of a workload that needs two runs of hey.
func TestHeyReportRuns(t *testing.T) {
	const (
		first  = `{"total_seconds": 1, "latency_sum_seconds": 500000, "status_codes": {"200": 1000000}, "errors": {}}`
		second = `{"total_seconds": 3, "latency_sum_seconds": 1500000, "status_codes": {"200": 1000000}, "errors": {}}`
		short  = `{"total_seconds": 3, "latency_sum_seconds": 1500000, "status_codes": {"200": 999999}, "errors": {}}`
	)
	hey := Hey{Requests: 2_000_000, Concurrency: 1}
	for _, tc := range []struct {
		name        string
		output      string
		wantFailed  bool
		wantMetrics map[string]float64
	}{
		{name: "Complete", output: first + second, wantMetrics: map[string]float64{"requests_per_second.QPS": 500_000, "average_latency.s": 1}},
		{name: "MissingRun", output: first, wantFailed: true},
		{name: "ShortRun", output: first + short, wantFailed: true},
		{name: "ExtraRun", output: first + second + second, wantFailed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failed, metrics := heyReportResult(hey, tc.output)
			if failed != tc.wantFailed {
				t.Errorf("Report failed = %t, want %t", failed, tc.wantFailed)
			}
			for metric, want := range tc.wantMetrics {
				if got := metrics[metric]; got != want {
					t.Errorf("metric %q = %v, want %v", metric, got, want)
				}
			}
		})
	}
}
