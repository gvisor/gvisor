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
	"net/http"
	"testing"
)

// MissingDoc is a Hey.Doc that the server does not have.
const MissingDoc = "notfound"

// heyTemplate makes hey print a heyReport. If all requests fail, the average is
// NaN, which is not valid JSON.
const heyTemplate = `{
  "requests_per_second": {{.Rps}},
  "average_latency_seconds": {{.Average}},
  "status_codes": {{jsonify .StatusCodeDist}},
  "errors": {{jsonify .ErrorDist}}
}`

type heyReport struct {
	RequestsPerSecond     float64 `json:"requests_per_second"`
	AverageLatencySeconds float64 `json:"average_latency_seconds"`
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
	Requests    int // Note: requests cannot be less than concurrency.
	Concurrency int
	Doc         string
}

// MakeCmd returns a 'hey' command.
func (h *Hey) MakeCmd(host string, port int) []string {
	c := h.Concurrency
	if c > h.Requests {
		c = h.Requests
	}
	return []string{
		"hey",
		"-o", heyTemplate,
		"-n", fmt.Sprintf("%d", h.Requests),
		"-c", fmt.Sprintf("%d", c),
		fmt.Sprintf("http://%s:%d/%s", host, port, h.Doc),
	}
}

// Report parses output from 'hey' and reports metrics. It fails the benchmark if
// a request got no response, or a response with an unexpected status.
func (h *Hey) Report(b *testing.B, output string) {
	b.Helper()
	var report heyReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		b.Fatalf("failed to parse hey output: %v\n%s", err, output)
	}
	if len(report.Errors) != 0 {
		b.Fatalf("hey requests got no response: %v", report.Errors)
	}
	wantStatus := http.StatusOK
	if h.Doc == MissingDoc {
		wantStatus = http.StatusNotFound
	}
	if len(report.StatusCodes) != 1 || report.StatusCodes[wantStatus] == 0 {
		b.Fatalf("hey got responses with status codes %v, want only %d", report.StatusCodes, wantStatus)
	}
	ReportCustomMetric(b, report.RequestsPerSecond, "requests_per_second" /*metric name*/, "QPS" /*unit*/)
	ReportCustomMetric(b, report.AverageLatencySeconds, "average_latency" /*metric name*/, "s" /*unit*/)
}
