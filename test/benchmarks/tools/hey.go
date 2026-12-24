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
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"
)

// MissingDoc is a Hey.Doc that the server does not have, so its status is 404.
const MissingDoc = "notfound"

// heyMaxResponses is the largest number of responses that a run of hey reports
// the status codes of. It ignores the status codes of further responses. See
// https://github.com/rakyll/hey/blob/v0.1.5/requester/report.go#L30-L31.
const heyMaxResponses = 1_000_000

// heyTemplate makes a run of hey print a heyReport. AvgTotal is the sum of the
// latencies, not an average.
const heyTemplate = `{
  "total_seconds": {{.Total.Seconds}},
  "latency_sum_seconds": {{.AvgTotal}},
  "status_codes": {{jsonify .StatusCodeDist}},
  "errors": {{jsonify .ErrorDist}}
}`

type heyReport struct {
	TotalSeconds      float64 `json:"total_seconds"`
	LatencySumSeconds float64 `json:"latency_sum_seconds"`
	// StatusCodes has the number of responses with each HTTP status.
	StatusCodes map[int]int `json:"status_codes"`
	// Errors has the number of requests that got no response, by error.
	Errors map[string]int `json:"errors"`
}

// Hey is for the client application 'hey'. A successful run of hey does not mean
// that its requests succeeded:
//   - It exits with status 0 if requests get no response, or an error status, and
//     counts these requests in its request rate. Report fails the benchmark. See
//     https://github.com/rakyll/hey/issues/353.
//   - It does not report a response body that ends too early, so Report cannot
//     detect this. See https://github.com/rakyll/hey/pull/345.
type Hey struct {
	// Requests is the number of requests to send, at least 1. It is rounded up so
	// that all workers of all runs send the same number of requests.
	Requests int
	// Concurrency is the number of workers, from 1 to heyMaxResponses. It is
	// reduced to Requests if it is larger.
	Concurrency int
	Doc         string
}

// workload returns how many times to run hey, and the requests and the workers of
// each run. The requests of a run are a multiple of its workers, because hey does
// not send the remainder, and at most heyMaxResponses.
func (h *Hey) workload() (runs, requestsPerRun, workers int) {
	divRoundUp := func(a, b int) int { return (a + b - 1) / b }
	workers = min(h.Concurrency, h.Requests)
	requestsPerWorker := divRoundUp(h.Requests, workers)
	runs = divRoundUp(requestsPerWorker, heyMaxResponses/workers)
	return runs, divRoundUp(requestsPerWorker, runs) * workers, workers
}

// Runs returns how many times to run the command from MakeCmd.
func (h *Hey) Runs() int {
	runs, _, _ := h.workload()
	return runs
}

// MakeCmd returns a 'hey' command.
func (h *Hey) MakeCmd(host string, port int) []string {
	_, requestsPerRun, workers := h.workload()
	return []string{
		"hey",
		"-o", heyTemplate,
		"-n", fmt.Sprintf("%d", requestsPerRun),
		"-c", fmt.Sprintf("%d", workers),
		// No time limit. If a limit expires while hey reads a response body, hey
		// reports a success with a latency that ends at the limit. See
		// https://github.com/rakyll/hey/blob/v0.1.5/requester/requester.go#L254
		// and https://pkg.go.dev/net/http#Client.
		"-t", "0",
		fmt.Sprintf("http://%s:%d/%s", host, port, h.Doc),
	}
}

// Report parses the output of all runs of 'hey' and reports metrics. It fails the
// benchmark unless each request got a response with the expected status.
func (h *Hey) Report(b *testing.B, output string) {
	b.Helper()
	var totalSeconds, latencySumSeconds float64
	statusCodes := make(map[int]int)
	requestErrors := make(map[string]int)
	decoder := json.NewDecoder(strings.NewReader(output))
	for {
		var report heyReport
		if err := decoder.Decode(&report); err == io.EOF {
			break
		} else if err != nil {
			b.Fatalf("failed to parse hey output: %v\n%s", err, output)
		}
		totalSeconds += report.TotalSeconds
		latencySumSeconds += report.LatencySumSeconds
		for status, count := range report.StatusCodes {
			statusCodes[status] += count
		}
		for message, count := range report.Errors {
			requestErrors[message] += count
		}
	}

	wantStatus := http.StatusOK
	if h.Doc == MissingDoc {
		wantStatus = http.StatusNotFound
	}
	runs, requestsPerRun, _ := h.workload()
	requests := runs * requestsPerRun
	if want := map[int]int{wantStatus: requests}; len(requestErrors) != 0 || !maps.Equal(statusCodes, want) {
		b.Fatalf("hey got responses with status codes %v and errors %v, want status codes %v and no errors", statusCodes, requestErrors, want)
	}

	// The default divides by b.N, which can be less than the number of requests.
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(requests), "ns/op")
	ReportCustomMetric(b, float64(requests)/totalSeconds, "requests_per_second" /*metric name*/, "QPS" /*unit*/)
	ReportCustomMetric(b, latencySumSeconds/float64(requests), "average_latency" /*metric name*/, "s" /*unit*/)
}
