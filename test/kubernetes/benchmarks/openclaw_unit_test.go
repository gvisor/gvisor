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

package openclaw

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/test/kubernetes/benchmetric"
)

func TestNextAdaptiveBatchSize(t *testing.T) {
	const gib = 1024 * 1024 * 1024
	tests := []struct {
		name            string
		bSize, pods     int
		avail, tot, mem int64
		canInc          bool
		wantSize        int
		wantCanInc      bool
	}{
		{"doubles_with_headroom", 1, 1, 100 * gib, 128 * gib, 1500 * 1024 * 1024, true, 2, true},
		{"keeps_step_when_double_exceeds_headroom", 2, 10, 10 * gib, 100 * gib, 15 * gib, true, 2, true},
		{"falls_back_to_one_when_headroom_low", 4, 100, 1 * gib, 100 * gib, 150 * gib, true, 1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotSize, gotCanInc := nextAdaptiveBatchSize(tc.bSize, tc.pods, 256, tc.avail, tc.tot, tc.mem, tc.canInc)
			if gotSize != tc.wantSize || gotCanInc != tc.wantCanInc {
				t.Errorf("nextAdaptiveBatchSize(%d, %d, 256, %d, %d, %d, %t) = (%d, %t), want (%d, %t)",
					tc.bSize, tc.pods, tc.avail, tc.tot, tc.mem, tc.canInc, gotSize, gotCanInc, tc.wantSize, tc.wantCanInc)
			}
		})
	}
}

func TestBatchWaitStopReason(t *testing.T) {
	waitStart := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	benchDeadline := waitStart.Add(maxBenchmarkDuration)
	tests := []struct {
		name                      string
		batchStart, batchEnd      int
		sinceStart, sinceProgress time.Duration
		deadline                  time.Time
		want                      string
	}{
		{"batch0_waits_before_stall", 0, 1, podStallTimeout - time.Second, podStallTimeout - time.Second, benchDeadline, ""},
		{"batch0_stalls_at_timeout", 0, 1, podStallTimeout, podStallTimeout, benchDeadline, "health-stall-batch-0-0"},
		{"later_batch_waits_before_stall", 1, 3, podStallTimeout - time.Second, podStallTimeout - time.Second, benchDeadline, ""},
		{"later_batch_stalls_at_timeout", 1, 3, podStallTimeout, podStallTimeout, benchDeadline, "health-stall-batch-1-2"},
		{"recent_progress_keeps_waiting", 1, 3, 9 * time.Minute, time.Minute, benchDeadline, ""},
		{"hard_timeout_despite_recent_progress", 1, 3, hardBatchTimeout, time.Minute, benchDeadline, "health-timeout-batch-1-2"},
		{"benchmark_deadline_takes_priority", 1, 3, hardBatchTimeout, podStallTimeout, waitStart.Add(time.Minute), "benchmark-timeout"},
		{"benchmark_deadline_exact", 1, 3, time.Minute, 0, waitStart.Add(time.Minute), "benchmark-timeout"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			now := waitStart.Add(tc.sinceStart)
			lastProgress := now.Add(-tc.sinceProgress)
			got, err := batchWaitStopReason(now, waitStart, lastProgress, tc.deadline, tc.batchStart, tc.batchEnd)
			if got != tc.want || (err != nil) != (tc.want != "") {
				t.Errorf("batchWaitStopReason(+%v, progress -%v, batch %d-%d) = (%q, %v), want (%q, error %t)",
					tc.sinceStart, tc.sinceProgress, tc.batchStart, tc.batchEnd, got, err, tc.want, tc.want != "")
			}
		})
	}
}

func TestLaunchFailureStopReason(t *testing.T) {
	deadline := time.Date(2026, 4, 1, 12, 40, 0, 0, time.UTC)
	tests := []struct {
		name string
		now  time.Time
		want string
	}{
		{"before_deadline", deadline.Add(-time.Second), "launch-failed-openclaw-maxpods-3"},
		{"at_deadline", deadline, "benchmark-timeout"},
		{"after_deadline", deadline.Add(time.Second), "benchmark-timeout"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := launchFailureStopReason("openclaw-maxpods-3", tc.now, deadline); got != tc.want {
				t.Errorf("launchFailureStopReason(%v, deadline %v) = %q, want %q", tc.now, deadline, got, tc.want)
			}
		})
	}
}

// podCheckResult is a scripted result of batchHealthChecks.checkPods. An empty
// stopReason means that no pod failed.
type podCheckResult struct {
	failedIdx  int
	stopReason string
}

// fakeBatchHealthChecks returns scripted client logs and pod check results.
// Each call returns the next entry, and the last entry repeats. The first
// failedLogReads log reads fail.
type fakeBatchHealthChecks struct {
	logs            []string
	failedLogReads  int
	podChecks       []podCheckResult
	logCalls        int
	podCalls        int
	diagnosticCalls int
}

func (f *fakeBatchHealthChecks) checks() batchHealthChecks {
	return batchHealthChecks{
		readClientLogs: func() (string, error) {
			if f.failedLogReads > 0 {
				f.failedLogReads--
				return "", errors.New("log read failure")
			}
			l := f.logs[min(f.logCalls, len(f.logs)-1)]
			f.logCalls++
			return l, nil
		},
		checkPods: func() (int, string, error) {
			r := f.podChecks[min(f.podCalls, len(f.podChecks)-1)]
			f.podCalls++
			if r.stopReason == "" {
				return -1, "", nil
			}
			return r.failedIdx, r.stopReason, errors.New(r.stopReason)
		},
		logDiagnostics: func(clientLogParseResult) {
			f.diagnosticCalls++
		},
	}
}

func TestPollBatchHealth(t *testing.T) {
	const (
		partialLogs = "CLIENT_READY\nSUCCESS 0: 100\nSUCCESS 1: 200\n"
		allLogs     = partialLogs + "SUCCESS 2: 300\n"
	)
	podsOK := podCheckResult{}
	pod0Failed := podCheckResult{0, "peer-failed-openclaw-maxpods-0"}
	type result struct {
		density         int
		stopReason      string
		failed          bool
		podCalls        int
		diagnosticCalls int
	}
	tests := []struct {
		name           string
		logs           []string
		failedLogReads int
		podChecks      []podCheckResult
		deadline       time.Duration
		want           result
	}{
		{
			name:      "all_success_accepted_after_pod_check",
			logs:      []string{allLogs},
			podChecks: []podCheckResult{podsOK},
			deadline:  time.Hour,
			want:      result{density: 3, podCalls: 1},
		},
		{
			name:      "first_poll_all_success_with_failed_peer",
			logs:      []string{allLogs},
			podChecks: []podCheckResult{pod0Failed},
			deadline:  time.Hour,
			want:      result{density: 2, stopReason: pod0Failed.stopReason, failed: true, podCalls: 1},
		},
		{
			// The second poll comes 200ms after the first pod check, so only the
			// check before accepting the batch can find the failed peer.
			name:      "later_all_success_rechecks_pods",
			logs:      []string{partialLogs, allLogs},
			podChecks: []podCheckResult{podsOK, pod0Failed},
			deadline:  time.Hour,
			want:      result{density: 2, stopReason: pod0Failed.stopReason, failed: true, podCalls: 2},
		},
		{
			name:      "dead_log_stops_before_pod_check",
			logs:      []string{partialLogs + "DEAD 0: 300 (status=000)\n"},
			podChecks: []podCheckResult{podsOK},
			deadline:  time.Hour,
			want:      result{density: 1, stopReason: "peer-died-0 (status=000)", failed: true},
		},
		{
			// A failed read must not reuse earlier logs to accept the batch.
			name:           "log_read_error_waits_for_next_poll",
			logs:           []string{allLogs},
			failedLogReads: 1,
			podChecks:      []podCheckResult{podsOK},
			deadline:       time.Hour,
			want:           result{density: 3, podCalls: 2},
		},
		{
			name:      "benchmark_deadline_skips_diagnostics",
			logs:      []string{"CLIENT_READY\nSUCCESS 0: 100\n"},
			podChecks: []podCheckResult{podsOK},
			deadline:  -time.Second,
			want:      result{density: 1, stopReason: "benchmark-timeout", failed: true, podCalls: 1},
		},
		{
			// Logs are read before the deadline check, so a batch that finishes
			// right at the deadline still counts.
			name:      "all_success_at_expired_deadline",
			logs:      []string{allLogs},
			podChecks: []podCheckResult{podsOK},
			deadline:  -time.Second,
			want:      result{density: 3, podCalls: 1},
		},
		{
			name:      "dead_log_at_expired_deadline",
			logs:      []string{partialLogs + "DEAD 0: 300 (status=000)\n"},
			podChecks: []podCheckResult{podsOK},
			deadline:  -time.Second,
			want:      result{density: 1, stopReason: "peer-died-0 (status=000)", failed: true},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeBatchHealthChecks{logs: tc.logs, failedLogReads: tc.failedLogReads, podChecks: tc.podChecks}

			density, stopReason, err := pollBatchHealth(t, 1, 3, time.Now().Add(tc.deadline), fake.checks())

			got := result{density, stopReason, err != nil, fake.podCalls, fake.diagnosticCalls}
			if got != tc.want {
				t.Errorf("pollBatchHealth(batch 1-2) = %+v (err %v), want %+v", got, err, tc.want)
			}
		})
	}
}

func TestParseMarginalMemory(t *testing.T) {
	const logs = "100:1000:900\n101:1000:800\n102:1000:700\n103:1000:600\n"
	tests := []struct {
		name                       string
		logs                       string
		startSec, afterSec, endSec int64
		want                       memorySample
	}{
		{"uses_first_sample_at_start_and_last_at_end", logs, 101, 101, 102, memorySample{100 * 1024, 700 * 1024, 1000 * 1024, 102}},
		{"end_after_last_sample_uses_latest", logs, 101, 0, 200, memorySample{200 * 1024, 600 * 1024, 1000 * 1024, 103}},
		{"negative_delta_clipped_to_zero", "100:1000:500\n101:1000:600\n", 100, 0, 101, memorySample{0, 600 * 1024, 1000 * 1024, 101}},
		{"skips_malformed_lines", "garbage\n100:1000:900\nx:1:2\n101:1000:800\n", 100, 0, 101, memorySample{100 * 1024, 800 * 1024, 1000 * 1024, 101}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseMarginalMemory(tc.logs, tc.startSec, tc.afterSec, tc.endSec)

			if err != nil || got != tc.want {
				t.Errorf("parseMarginalMemory(start %d, after %d, end %d) = (%+v, %v), want (%+v, nil)",
					tc.startSec, tc.afterSec, tc.endSec, got, err, tc.want)
			}
		})
	}
}

func TestParseMarginalMemoryErrors(t *testing.T) {
	const logs = "100:1000:900\n101:1000:800\n102:1000:700\n103:1000:600\n"
	tests := []struct {
		name                       string
		startSec, afterSec, endSec int64
		wantErr                    string
	}{
		// A stopped monitor keeps returning its old lines. The latest one (103)
		// is the sample already used for the previous batch.
		{"no_new_sample_from_stopped_monitor", 100, 103, 110, "no memory sample after 103 (latest at 103)"},
		{"no_sample_at_or_after_start", 200, 0, 210, "failed to find start or end memory samples"},
		{"no_sample_at_or_before_end", 100, 0, 99, "failed to find start or end memory samples"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseMarginalMemory(logs, tc.startSec, tc.afterSec, tc.endSec)

			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("parseMarginalMemory(start %d, after %d, end %d) error = %v, want error containing %q", tc.startSec, tc.afterSec, tc.endSec, err, tc.wantErr)
			}
		})
	}
}

func TestCheckClientLogs(t *testing.T) {
	tests := []struct {
		name                 string
		logs                 string
		batchStart, batchEnd int
		wantDensity          int
		wantReason           string
		wantErr              bool
	}{
		{"all_batch_pods_succeeded_out_of_order", "CLIENT_READY\nSUCCESS 0: 100\nSUCCESS 2: 200\nSUCCESS 1: 300\n", 1, 3, 3, "all-success", false},
		{"duplicate_success_counted_once", "SUCCESS 0: 100\nSUCCESS 0: 200\n", 1, 2, 1, "", false},
		{"ignores_successes_beyond_batch_end", "SUCCESS 0: 100\nSUCCESS 2: 200\nSUCCESS 5: 300\n", 1, 3, 2, "", false},
		{"dead_after_success_with_nested_parens", "SUCCESS 0: 100\nSUCCESS 2: 200\nDEAD 2: 300 (status=000, err=\"timeout (10000ms)\") (2026-04-01)\n", 1, 3, 1, `peer-died-2 (status=000, err="timeout (10000ms)")`, true},
		{"stops_at_first_dead", "SUCCESS 0: 100\nDEAD 0: 200 (first)\nSUCCESS 1: 300\nDEAD 1: 400 (second)\n", 0, 2, 0, "peer-died-0 (first)", true},
		{"dead_pod_never_succeeded", "SUCCESS 0: 100\nSUCCESS 2: 200\nDEAD 1: 300 (status=503)\n", 1, 3, 2, "peer-died-1 (status=503)", true},
		{"dead_with_unclosed_paren_has_empty_detail", "SUCCESS 0: 100\nDEAD 0: 200 (unclosed\n", 0, 1, 0, "peer-died-0 ()", true},
		{"ignores_malformed_and_negative_markers", "NOT_SUCCESS 1: 100\nSUCCESS 1 100\nSUCCESS -1: 100\nDEAD 1 200 (x)\nDEAD -1: 200 (x)\n", 1, 2, 0, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotDensity, gotReason, err := checkClientLogs(parseClientLogs(tc.logs), tc.batchStart, tc.batchEnd)
			if gotDensity != tc.wantDensity || gotReason != tc.wantReason || (err != nil) != tc.wantErr {
				t.Errorf("checkClientLogs(%q, %d, %d) = (%d, %q, %v), want (%d, %q, error %t)",
					tc.logs, tc.batchStart, tc.batchEnd, gotDensity, gotReason, err, tc.wantDensity, tc.wantReason, tc.wantErr)
			}
		})
	}
}

func TestStableDensity(t *testing.T) {
	tests := []struct {
		name                string
		logs                string
		failedIdx, batchEnd int
		want                int
	}{
		{"failed_pod_succeeded_earlier", "SUCCESS 0: 100\nSUCCESS 2: 200\n", 2, 3, 1},
		{"failed_pod_never_succeeded", "SUCCESS 0: 100\nSUCCESS 2: 200\n", 1, 3, 2},
		{"ignores_successes_beyond_batch_end", "SUCCESS 0: 100\nSUCCESS 1: 200\nSUCCESS 4: 300\n", 1, 2, 1},
		{"failed_pod_beyond_batch_end_not_subtracted", "SUCCESS 0: 100\nSUCCESS 1: 200\nSUCCESS 4: 300\n", 4, 2, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseClientLogs(tc.logs).stableDensity(tc.failedIdx, tc.batchEnd); got != tc.want {
				t.Errorf("stableDensity(%q, %d, %d) = %d, want %d", tc.logs, tc.failedIdx, tc.batchEnd, got, tc.want)
			}
		})
	}
}

type recordedCall struct {
	name   string
	values []string
}

type fakeRecorder struct {
	calls []recordedCall
	errOn string
}

func (f *fakeRecorder) Record(_ context.Context, name string, values ...benchmetric.MetricValue) error {
	if f.errOn == name {
		return errors.New("record failure")
	}
	var formatted []string
	for _, v := range values {
		formatted = append(formatted, v.ToBenchstat())
	}
	f.calls = append(f.calls, recordedCall{name: name, values: formatted})
	return nil
}

func (f *fakeRecorder) RecordIters(ctx context.Context, name string, _ int, values ...benchmetric.MetricValue) error {
	return f.Record(ctx, name, values...)
}

func TestRecordMetrics(t *testing.T) {
	density := func(n string) recordedCall {
		return recordedCall{name: "OpenClawMaxDensity", values: []string{n + "\tmax-healthy-pods-num"}}
	}
	tests := []struct {
		name         string
		successCount int
		marginalMem  int64
		memPodCount  int
		errOn        string
		wantCalls    []recordedCall
		wantErr      bool
	}{
		{
			name:         "zero_density_skips_uploads",
			successCount: 0,
			marginalMem:  1024,
			memPodCount:  1,
		},
		{
			name:         "matched_density_and_memory_count",
			successCount: 4,
			marginalMem:  4000,
			memPodCount:  4,
			wantCalls: []recordedCall{
				density("4.000000"),
				{name: "OpenClawMaxDensityMem", values: []string{"4000.000000\tmarginal-memory-B", "1000.000000\tmarginal-memory-per-pod-B"}},
			},
		},
		{
			name:         "divides_by_memory_sample_count",
			successCount: 2,
			marginalMem:  2200,
			memPodCount:  1,
			wantCalls: []recordedCall{
				density("2.000000"),
				{name: "OpenClawMaxDensityMem", values: []string{"2200.000000\tmarginal-memory-B", "2200.000000\tmarginal-memory-per-pod-B"}},
			},
		},
		{
			name:         "missing_memory_sample_skips_memory_metric",
			successCount: 2,
			marginalMem:  2200,
			memPodCount:  0,
			wantCalls:    []recordedCall{density("2.000000")},
		},
		{
			name:         "density_record_error_propagates",
			successCount: 2,
			marginalMem:  2200,
			memPodCount:  2,
			errOn:        "OpenClawMaxDensity",
			wantErr:      true,
		},
		{
			name:         "memory_record_error_propagates",
			successCount: 2,
			marginalMem:  2200,
			memPodCount:  2,
			errOn:        "OpenClawMaxDensityMem",
			wantCalls:    []recordedCall{density("2.000000")},
			wantErr:      true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := &fakeRecorder{errOn: tc.errOn}
			err := recordMetrics(benchmetric.WithRecorder(t.Context(), rec), tc.successCount, tc.marginalMem, tc.memPodCount)
			if (err != nil) != tc.wantErr {
				t.Fatalf("recordMetrics(%d, %d, %d) err = %v, wantErr %t", tc.successCount, tc.marginalMem, tc.memPodCount, err, tc.wantErr)
			}
			if len(rec.calls) != len(tc.wantCalls) {
				t.Fatalf("recordMetrics(%d, %d, %d) calls = %v, want %v", tc.successCount, tc.marginalMem, tc.memPodCount, rec.calls, tc.wantCalls)
			}
			for i := range tc.wantCalls {
				if rec.calls[i].name != tc.wantCalls[i].name || !slices.Equal(rec.calls[i].values, tc.wantCalls[i].values) {
					t.Errorf("recordMetrics(%d, %d, %d) call[%d] = %+v, want %+v", tc.successCount, tc.marginalMem, tc.memPodCount, i, rec.calls[i], tc.wantCalls[i])
				}
			}
		})
	}
}

func TestValidateBenchmarkDensity(t *testing.T) {
	tests := []struct {
		name         string
		successCount int
		stopReason   string
		wantErr      bool
	}{
		{"zero_density_fails", 0, "health-stall-batch-0-0", true},
		{"benchmark_timeout_fails", 40, "benchmark-timeout", true},
		{"positive_density_passes", 1, "unschedulable-openclaw-maxpods-1", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateBenchmarkDensity(tc.successCount, tc.stopReason); (err != nil) != tc.wantErr {
				t.Errorf("validateBenchmarkDensity(%d, %q) err = %v, wantErr %t", tc.successCount, tc.stopReason, err, tc.wantErr)
			}
		})
	}
}
