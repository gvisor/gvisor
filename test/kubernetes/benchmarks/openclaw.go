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

// Package openclaw benchmarks the maximum pod density and amortized memory
// footprint of OpenClaw Node.js gateways running inside sandboxed runtimes
// (such as gVisor and Kata microVMs) on GKE.
//
// Methodology:
//
//   - Density & Health Monitoring: Target pods are launched in adaptive batches on a
//     single dedicated test node. A client pod running on a separate client node polls
//     each pod's readyz endpoint via HTTP, while continuously checking that all previously
//     started neighbor pods remain responsive (pings successful) and are in the 'Running'
//     phase (not evicted or terminated by GKE). A single failure terminates the scaling loop.
//
//   - Memory Footprint: A background unsandboxed helper container logs host /proc/meminfo
//     throughout the benchmark run. At any timestamp, host Memory Used is calculated as:
//     Memory Used = MemTotal - MemAvailable.
//
//     We isolate the marginal memory footprint of the sandboxes by taking the delta between
//     the last fully healthy batch with a new memory sample (N pods) and baseline (0 pods):
//
//     Marginal Memory
//     = Memory Used (N pods) - Memory Used (Baseline)
//     = (MemTotal_N - MemAvailable_N) - (MemTotal_Baseline - MemAvailable_Baseline)
//
//     The footprint per pod is Marginal Memory / N.
package openclaw

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/test/kubernetes/benchmetric"
	"gvisor.dev/gvisor/test/kubernetes/k8sctx"
	"gvisor.dev/gvisor/test/kubernetes/testcluster"
	v13 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
)

const (
	// The container image used for the OpenClaw Node.js gateway targets.
	openclawImage = "ghcr.io/openclaw/openclaw:slim"
	// The container name used for the OpenClaw HTTP gateway.
	gatewayContainerName = "gateway"
	// The target port exposed by the OpenClaw HTTP gateway.
	openclawPort = 18789
	// The authentication bearer token configured for the OpenClaw readyz endpoints.
	gatewayToken = "benchmark-token"
	// The GKE Headless Service name used for target pod DNS routing.
	serviceName = "openclaw-svc"
	// The duration the client pinger sleeps between consecutive HTTP requests.
	clientPingIntervalSec = 0.5
	// Maximum time to wait without a new pod in the current batch becoming
	// healthy. It covers the first batch's image pull and first-time sandbox
	// startup.
	podStallTimeout = 5 * time.Minute
	// Maximum total time to wait for any single batch after scheduling completes.
	hardBatchTimeout = 10 * time.Minute
	// Maximum total wall time for the pod scaling loop. A run that reaches it
	// ends with a clear failure instead of running until the harness timeout.
	maxBenchmarkDuration = 40 * time.Minute
	// Maximum number of unready pods to inspect in detail on a batch stall or hard timeout.
	maxDiagnosticPods = 5
	// Number of tail lines to read from an unready target pod on a batch stall or hard timeout.
	diagnosticPodLogTailLines = 50
	// Maximum bytes read from an unready target pod's log tail.
	maxDiagnosticPodLogBytes = 64 * 1024
	// Per-request timeout for best-effort timeout diagnostic API calls.
	diagnosticCallTimeout = 10 * time.Second
	// Overall timeout for collecting batch timeout diagnostics.
	diagnosticTotalTimeout = 30 * time.Second
)

// Default to 256 because max number of pods per node allowed by GKE is 256.
// https://docs.cloud.google.com/kubernetes-engine/docs/how-to/flexible-pod-cidr#max_pods_default
var maxPodsTarget = flag.Int("openclaw-benchmark-max-pods", 256, "Target number of pods for MaxPods benchmark (acts as a cap)")

// Resource requirements for the target pods. Parameterizing these values allows
// dynamically testing node capacity under different VM sizing bounds and CPU/Memory constraints.
var targetCPURequest = flag.String("openclaw-target-cpu-request", "250m", "CPU request for target openclaw pods (e.g. 250m, 1)")
var targetMemRequest = flag.String("openclaw-target-mem-request", "256Mi", "Memory request for target openclaw pods (e.g. 256Mi, 1Gi)")
var targetCPULimit = flag.String("openclaw-target-cpu-limit", "4", "CPU limit for target openclaw pods")
var targetMemLimit = flag.String("openclaw-target-mem-limit", "16Gi", "Memory limit for target openclaw pods")
var clientPingTimeoutSec = flag.Int("openclaw-client-ping-timeout-sec", 10, "The client pinger's curl timeout limit for individual readyz HTTP requests")

// RunOpenClaw benchmarks OpenClaw.
func RunOpenClaw(ctx context.Context, t *testing.T, _ k8sctx.KubernetesContext, cluster *testcluster.TestCluster) {
	benchmarkNS := cluster.Namespace(testcluster.NamespaceBenchmark)
	if err := benchmarkNS.Reset(ctx); err != nil {
		t.Fatalf("cannot reset namespace: %v", err)
	}
	defer benchmarkNS.Cleanup(ctx)

	// Create ConfigMap for openclaw.json
	configMap := &v13.ConfigMap{
		ObjectMeta: v1.ObjectMeta{
			Name:      "openclaw-config",
			Namespace: benchmarkNS.Namespace,
		},
		Data: map[string]string{
			"openclaw.json": `{
				"gateway": {
					"mode": "local",
					"port": 18789,
					"bind": "lan",
					"auth": {
						"mode": "token",
						"token": "` + gatewayToken + `"
					}
				}
			}`,
		},
	}
	err := cluster.Do(ctx, func(ctx context.Context, client kubernetes.Interface) error {
		_, err := client.CoreV1().ConfigMaps(benchmarkNS.Namespace).Create(ctx, configMap, v1.CreateOptions{})
		return err
	})
	if err != nil {
		t.Fatalf("Failed to create ConfigMap: %v", err)
	}

	// Create Secret for gateway token
	secret := &v13.Secret{
		ObjectMeta: v1.ObjectMeta{
			Name:      "openclaw-secrets",
			Namespace: benchmarkNS.Namespace,
		},
		StringData: map[string]string{
			"OPENCLAW_GATEWAY_TOKEN": gatewayToken,
		},
	}
	err = cluster.Do(ctx, func(ctx context.Context, client kubernetes.Interface) error {
		_, err := client.CoreV1().Secrets(benchmarkNS.Namespace).Create(ctx, secret, v1.CreateOptions{})
		return err
	})
	if err != nil {
		t.Fatalf("Failed to create Secret: %v", err)
	}

	// Create Headless Service for DNS resolution of pods
	service := newOpenClawService(benchmarkNS, serviceName, true)
	service, err = cluster.CreateService(ctx, service)
	if err != nil {
		t.Fatalf("Failed to create service: %v", err)
	}
	defer cluster.DeleteService(ctx, service)

	t.Run("MaxPods", func(t *testing.T) {
		measureMaxPods(ctx, t, cluster, benchmarkNS)
	})
}

// measureMaxPods orchestrates the OpenClaw pod density test.
func measureMaxPods(ctx context.Context, t *testing.T, cluster *testcluster.TestCluster, ns *testcluster.Namespace) {
	maxPodsCap := *maxPodsTarget
	t.Logf("Testing max pods density (cap: %d)...", maxPodsCap)

	dnsNames, podNames := generatePodNames(ns, maxPodsCap)

	// 1. Start the memory monitor pod first to log host memory dynamically.
	memMonitor, err := startMemoryMonitor(ctx, cluster, ns.Namespace)
	if err != nil {
		t.Fatalf("Failed to start memory monitor pod: %v", err)
	}
	defer cluster.DeletePod(ctx, memMonitor)

	// 2. Setup the client pinger pod for health checking.
	clientPod, err := createClientPod(ctx, t, cluster, ns, dnsNames)
	if err != nil {
		t.Fatalf("Failed to setup client pod: %v", err)
	}
	defer cluster.DeletePod(ctx, clientPod)

	startSec := time.Now().Unix()

	// 3. Main loop: launch and verify pods in adaptive batches.
	res := launchAndVerifyTestPods(ctx, t, cluster, ns, podNames, clientPod, memMonitor, startSec)

	defer func() {
		t.Logf("Cleaning up %d OpenClaw pods...", len(res.pods))
		for _, p := range res.pods {
			if p != nil {
				cluster.DeletePod(ctx, p)
			}
		}
	}()

	// 4. Verify they all ended up on the same test node.
	verifySameNode(ctx, t, cluster, res.pods)

	// 5. Measure node memory usage, record to BigQuery, and print summary.
	recordAndPrintResults(ctx, t, cluster, res.successCount, res.lastGoodMem, res.lastGoodMemCount, res.stopReason)
}

// generatePodNames creates DNS and pod names for all possible openclaw pods.
func generatePodNames(ns *testcluster.Namespace, cap int) (dnsNames []string, podNames []string) {
	dnsNames = make([]string, cap)
	podNames = make([]string, cap)
	for i := 0; i < cap; i++ {
		podName := fmt.Sprintf("openclaw-maxpods-%d", i)
		podNames[i] = podName
		dnsNames[i] = fmt.Sprintf("%s.%s.%s.svc.cluster.local", podName, serviceName, ns.Namespace)
	}
	return
}

// createClientPod creates and configures the client pod, and waits for it to start running.
//
// The client pod script runs a persistent background loop for each DNS name. Once it
// connects successfully, it logs "SUCCESS". If a previously healthy pod fails to respond
// to a readyz check, it immediately logs "DEAD" and exits.
func createClientPod(ctx context.Context, t *testing.T, cluster *testcluster.TestCluster, ns *testcluster.Namespace, dnsNames []string) (*v13.Pod, error) {
	clientCmd := `
echo "CLIENT_READY"
i=0
for dns in $DNS_NAMES; do
	(
		active=0
		idx=$i
		err_file="/tmp/curl_err_${idx}"
		while true; do
			code=$(curl -s -S -o /dev/null -w "%{http_code}" -m $PING_TIMEOUT -H "Authorization: Bearer $GATEWAY_TOKEN" http://${dns}:${OPENCLAW_PORT}/readyz 2> $err_file)
			curl_status=$?
			if [ "$code" = "200" ] && [ $curl_status -eq 0 ]; then
				if [ $active -eq 0 ]; then
					end=$(($(date +%s) * 1000000000))
					echo "SUCCESS ${idx}: $end ($(date -u '+%Y-%m-%d %H:%M:%S'))"
					active=1
				fi
			else
				if [ $active -eq 1 ]; then
					dead_time=$(($(date +%s) * 1000000000))
					curl_err=$(cat $err_file 2>/dev/null || true)
					curl_err=$(echo $curl_err | tr '\n' ' ')
					echo "DEAD ${idx}: $dead_time (status=$code, curl=$curl_status, err=\"$curl_err\") ($(date -u '+%Y-%m-%d %H:%M:%S'))"
					rm -f $err_file
					exit 1
				fi
			fi
			sleep $PING_INTERVAL
		done
	) &
	i=$((i + 1))
done
wait
`

	clientPodName := "client-poll-maxpods"
	clientPod := &v13.Pod{
		ObjectMeta: v1.ObjectMeta{
			Name:      clientPodName,
			Namespace: ns.Namespace,
		},
		Spec: v13.PodSpec{
			Containers: []v13.Container{
				{
					Name:    "client",
					Image:   "curlimages/curl:latest",
					Command: []string{"/bin/sh", "-c", clientCmd},
					Env: []v13.EnvVar{
						{Name: "DNS_NAMES", Value: strings.Join(dnsNames, " ")},
						{Name: "PING_TIMEOUT", Value: strconv.Itoa(*clientPingTimeoutSec)},
						{Name: "GATEWAY_TOKEN", Value: gatewayToken},
						{Name: "OPENCLAW_PORT", Value: strconv.Itoa(openclawPort)},
						{Name: "PING_INTERVAL", Value: fmt.Sprintf("%.1f", clientPingIntervalSec)},
					},
				},
			},
			RestartPolicy: v13.RestartPolicyNever,
		},
	}
	clientPod, err := cluster.ConfigurePodForClientNodepool(ctx, clientPod)
	if err != nil {
		return nil, fmt.Errorf("failed to configure client pod: %w", err)
	}

	clientPod, err = cluster.CreatePod(ctx, clientPod)
	if err != nil {
		return nil, fmt.Errorf("failed to create client pod: %w", err)
	}

	// Wait for client pod to be running
	if err := cluster.WaitForPodRunning(ctx, clientPod); err != nil {
		cluster.DeletePod(ctx, clientPod)
		return nil, fmt.Errorf("client pod did not start running: %w", err)
	}

	return clientPod, nil
}

// nextAdaptiveBatchSize calculates the next batch size for adaptive scaling based on
// available host memory headroom and current per-pod memory usage.
// Returns the next batch size and whether adaptive step increases should remain enabled.
func nextAdaptiveBatchSize(currentBatchSize, currentPods, maxPods int, memAvail, memTotal, totalMarginalMem int64, canIncreaseStep bool) (int, bool) {
	if !canIncreaseStep || memTotal <= 0 {
		return 1, false
	}

	avgMemPerPod := 1.5 * 1024 * 1024 * 1024 // 1.5 GiB default estimate
	if currentPods > 0 && totalMarginalMem > 0 {
		avgMemPerPod = float64(totalMarginalMem) / float64(currentPods)
	}

	hasRoom := func(n int) bool {
		if n < 1 || (currentPods+n) > maxPods {
			return false
		}
		// Check if available memory can accommodate n pods (leaving 5% of host memory as safety margin).
		return (float64(n) * avgMemPerPod) <= float64(memAvail)-float64(memTotal)*0.05
	}

	if hasRoom(currentBatchSize * 2) {
		return currentBatchSize * 2, true
	} else if hasRoom(currentBatchSize) {
		return currentBatchSize, true
	} else if currentBatchSize >= 2 && hasRoom(currentBatchSize/2) {
		return currentBatchSize / 2, true
	}
	return 1, false
}

type densityRunResult struct {
	successCount     int
	pods             []*v13.Pod
	stopReason       string
	lastGoodMem      int64
	lastGoodMemCount int
}

// launchAndVerifyTestPods runs the adaptive batch launch loop, checking for
// scheduling issues and ensuring previously started pods remain responsive.
//
// To ensure density stability, the harness:
// 1. Checks GKE API once per second, and before accepting a batch, to verify all previous pods are in 'Running' phase and not Evicted.
// 2. Scans client logs to ensure no previous pod has reported "DEAD" (unresponsive due to CPU contention).
// 3. Stops the launch loop if any pod fails, a batch stalls or times out, or the overall benchmark duration limit is reached.
func launchAndVerifyTestPods(ctx context.Context, t *testing.T, cluster *testcluster.TestCluster, ns *testcluster.Namespace, podNames []string, clientPod *v13.Pod, memMonitor *v13.Pod, startSec int64) densityRunResult {
	maxPods := len(podNames)
	res := densityRunResult{stopReason: "reached-cap"}
	bSize := 1
	canIncreaseStep := true
	benchDeadline := time.Now().Add(maxBenchmarkDuration)
	pastDeadline := func() bool { return !time.Now().Before(benchDeadline) }
	var lastMemSec int64

	for i := 0; i < maxPods; {
		if pastDeadline() {
			t.Logf("Stopped sequence at pod %d due to benchmark duration limit (%v).", i, maxBenchmarkDuration)
			res.stopReason = "benchmark-timeout"
			break
		}

		batchEnd := min(i+bSize, maxPods)
		t.Logf("Launching batch of pods from %d to %d (batch size: %d)...", i, batchEnd-1, batchEnd-i)

		// Launch pods in this batch.
		var batchPods []*v13.Pod
		launchStopped := false
		for j := i; j < batchEnd; j++ {
			if pastDeadline() {
				t.Logf("Stopped sequence while launching pod %d due to benchmark duration limit (%v).", j, maxBenchmarkDuration)
				res.stopReason = "benchmark-timeout"
				launchStopped = true
				break
			}
			pod, err := launchTestPod(ctx, cluster, ns, podNames[j])
			if err != nil {
				t.Logf("Failed to launch pod %s: %v", podNames[j], err)
				res.stopReason = launchFailureStopReason(podNames[j], time.Now(), benchDeadline)
				launchStopped = true
				break
			}
			batchPods = append(batchPods, pod)
			res.pods = append(res.pods, pod)
		}
		if launchStopped {
			break
		}

		// Wait for scheduling of all pods in this batch.
		var schedFailed bool
		var scheduledCount int
		for _, pod := range batchPods {
			sReason, sErr := waitForPodScheduling(ctx, t, cluster, pod)
			if sErr != nil || sReason != "" {
				res.stopReason = sReason
				schedFailed = true
				break
			}
			scheduledCount++
		}
		if pastDeadline() {
			t.Logf("Stopped sequence after scheduling batch %d-%d due to benchmark duration limit (%v).", i, batchEnd-1, maxBenchmarkDuration)
			res.stopReason = "benchmark-timeout"
			break
		}

		// Verify health of all pods that scheduled successfully. The wait timer
		// starts here, after pod creation and scheduling finish.
		if scheduledCount > 0 {
			stableDensity, hReason, hErr := verifyBatchHealth(ctx, t, cluster, clientPod, res.pods, podNames, i, i+scheduledCount, benchDeadline)
			if hErr != nil {
				if stableDensity > res.successCount {
					res.successCount = stableDensity
				}
				res.stopReason = hReason
				break
			}
			res.successCount = stableDensity
		}

		if schedFailed {
			break
		}

		t.Logf("Batch %d to %d is healthy. Total healthy pods: %d", i, batchEnd-1, res.successCount)

		// Measure memory only after a fully healthy batch so the sample matches
		// the healthy pod count. The sample must be newer than the previous
		// batch's sample, so a stopped monitor does not repeat an old reading.
		nowSec := time.Now().Unix()
		mem, err := getMarginalMemory(ctx, cluster, memMonitor, startSec, lastMemSec, nowSec)
		if err == nil {
			lastMemSec = mem.timestamp
			if mem.marginal > 0 {
				res.lastGoodMem = mem.marginal
				res.lastGoodMemCount = res.successCount
			}
			t.Logf("Marginal memory at density %d: %d bytes (%.3f GiB)", res.successCount, mem.marginal, float64(mem.marginal)/(1024*1024*1024))
		} else {
			t.Logf("Warning: Failed to get memory progress at density %d: %v", res.successCount, err)
		}

		// Advance index i by the number of pods attempted in this batch
		i += bSize

		// Settle time
		time.Sleep(1 * time.Second)

		// Update the adaptive step size only when memory sampling succeeded so a
		// transient monitor read error does not permanently drop batching to 1.
		if err == nil && mem.total > 0 {
			memUsedPercent := (float64(mem.total-mem.available) / float64(mem.total)) * 100.0
			t.Logf("Host memory used: %.1f%% (%d MiB available / %d MiB total)", memUsedPercent, mem.available/(1024*1024), mem.total/(1024*1024))
			newBSize, stillCanIncrease := nextAdaptiveBatchSize(bSize, i, maxPods, mem.available, mem.total, mem.marginal, canIncreaseStep)
			if canIncreaseStep && !stillCanIncrease {
				t.Logf("Memory headroom low; reverting to step size 1 for remaining pods (adaptive increase disabled)")
			}
			bSize = newBSize
			canIncreaseStep = stillCanIncrease
		}
		t.Logf("Adaptive step size for next batch: %d", bSize)
	}

	return res
}

// launchFailureStopReason returns the stop reason for a pod that failed to
// launch at time now. A failure at or after benchDeadline is a benchmark
// timeout, because the run did not measure capacity in time.
func launchFailureStopReason(podName string, now, benchDeadline time.Time) string {
	if !now.Before(benchDeadline) {
		return "benchmark-timeout"
	}
	return fmt.Sprintf("launch-failed-%s", podName)
}

// launchTestPod configures and creates a new test pod target.
func launchTestPod(ctx context.Context, cluster *testcluster.TestCluster, ns *testcluster.Namespace, podName string) (*v13.Pod, error) {
	pod := newOpenClawPod(ns, podName, openclawImage, podName, serviceName)
	pod, err := cluster.ConfigurePodForRuntimeTestNodepool(ctx, pod)
	if err != nil {
		return nil, fmt.Errorf("failed to configure pod: %w", err)
	}
	pod, err = cluster.CreatePod(ctx, pod)
	if err != nil {
		return nil, fmt.Errorf("failed to create pod: %w", err)
	}
	return pod, nil
}

// waitForPodScheduling checks GKE API until NodeName is assigned or detects Unschedulable status.
func waitForPodScheduling(ctx context.Context, t *testing.T, cluster *testcluster.TestCluster, pod *v13.Pod) (stopReason string, err error) {
	podName := pod.Name
	startWait := time.Now()
	for time.Since(startWait) < 10*time.Second {
		p, err := cluster.GetPod(ctx, pod)
		if err != nil {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		isUnschedulable := false
		var unschedulableMessage string
		for _, cond := range p.Status.Conditions {
			if cond.Type == v13.PodScheduled && cond.Status == v13.ConditionFalse && cond.Reason == v13.PodReasonUnschedulable {
				isUnschedulable = true
				unschedulableMessage = cond.Message
				break
			}
		}
		if isUnschedulable {
			t.Logf("Pod %s is unschedulable: %s", podName, unschedulableMessage)

			return fmt.Sprintf("unschedulable-%s: %s", podName, unschedulableMessage), nil
		}
		if p.Spec.NodeName != "" {
			return "", nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("Pod %s failed to schedule (or was unschedulable)", podName)
	return fmt.Sprintf("schedule-timeout-%s", podName), fmt.Errorf("scheduling timeout")
}

// batchWaitStopReason returns a stop reason and error once the health wait for
// the batch [batchStart, batchEnd) must end, or "" and nil while it should
// continue. The stall timeout counts from lastProgress, the last time a new pod
// in the batch reported SUCCESS.
func batchWaitStopReason(now, waitStart, lastProgress, benchDeadline time.Time, batchStart, batchEnd int) (string, error) {
	switch {
	case !now.Before(benchDeadline):
		return "benchmark-timeout", fmt.Errorf("benchmark duration limit (%v) reached", maxBenchmarkDuration)
	case now.Sub(waitStart) >= hardBatchTimeout:
		return fmt.Sprintf("health-timeout-batch-%d-%d", batchStart, batchEnd-1), fmt.Errorf("batch health check hard timeout (%v)", hardBatchTimeout)
	case now.Sub(lastProgress) >= podStallTimeout:
		return fmt.Sprintf("health-stall-batch-%d-%d", batchStart, batchEnd-1), fmt.Errorf("no new healthy pods for %v", podStallTimeout)
	}
	return "", nil
}

// verifyBatchHealth polls client logs and the GKE API until all pods in
// [batchStart, batchEnd) respond successfully, a pod fails, the batch stalls or
// hits its hard timeout, or the benchmark deadline passes. See pollBatchHealth
// for the return values.
func verifyBatchHealth(ctx context.Context, t *testing.T, cluster *testcluster.TestCluster, clientPod *v13.Pod, pods []*v13.Pod, podNames []string, batchStart, batchEnd int, benchDeadline time.Time) (int, string, error) {
	hasReachedRunning := make(map[string]bool)
	return pollBatchHealth(t, batchStart, batchEnd, benchDeadline, batchHealthChecks{
		readClientLogs: func() (string, error) {
			return cluster.ReadPodLogs(ctx, clientPod)
		},
		checkPods: func() (int, string, error) {
			return checkTargetPodsAPI(ctx, t, cluster, pods, podNames, batchStart, batchEnd, hasReachedRunning)
		},
		logDiagnostics: func(res clientLogParseResult) {
			logBatchTimeoutDiagnostics(ctx, t, cluster, pods, podNames, res, batchStart, batchEnd)
		},
	})
}

// batchHealthChecks holds the cluster operations used to monitor a batch of
// target pods.
type batchHealthChecks struct {
	// readClientLogs returns the client pinger logs.
	readClientLogs func() (string, error)
	// checkPods returns the index of a failed target pod, a stop reason, and a
	// non-nil error, or -1, "", and nil if no target pod failed.
	checkPods func() (int, string, error)
	// logDiagnostics logs details about the unready pods of a stalled or
	// timed-out batch.
	logDiagnostics func(res clientLogParseResult)
}

// pollBatchHealth polls client logs and target pod state until all pods in
// [batchStart, batchEnd) respond successfully, a pod fails, the batch stalls or
// hits its hard timeout, or benchDeadline passes.
//
// Returns:
//   - stableDensity (int): The number of pods verified to be running stably.
//   - stopReason (string): Text describing the condition that stopped the benchmark.
//   - err (error): Non-nil error if the benchmark must stop due to a failure.
func pollBatchHealth(t *testing.T, batchStart, batchEnd int, benchDeadline time.Time, checks batchHealthChecks) (int, string, error) {
	waitStart := time.Now()
	lastProgress := waitStart
	maxBatchSuccesses := 0
	var lastPodCheck time.Time
	var logs string
	res := clientLogParseResult{failedPodIndex: -1}

	for {
		// 1. Read client logs and scan them for DEAD/SUCCESS pinger markers.
		allSuccess := false
		if l, err := checks.readClientLogs(); err == nil {
			logs = l
			res = parseClientLogs(logs)
			stableDensity, stopReason, err := checkClientLogs(res, batchStart, batchEnd)
			if err != nil {
				t.Logf("Pod %d reported DEAD in client logs: %s", res.failedPodIndex, res.failureDetail)
				return stableDensity, stopReason, err
			}
			allSuccess = stopReason == "all-success"
			if n := res.countSuccesses(batchStart, batchEnd); n > maxBatchSuccesses {
				t.Logf("Batch %d-%d progress: %d/%d pods healthy", batchStart, batchEnd-1, n, batchEnd-batchStart)
				maxBatchSuccesses = n
				lastProgress = time.Now()
			}
		}

		// 2. Check target pods in the GKE API once per second, and always before
		// accepting a fully healthy batch. The client logs SUCCESS once per pod
		// and can take up to its ping timeout to log DEAD, so a pod that failed
		// after its SUCCESS line may only be visible in the API.
		if allSuccess || lastPodCheck.IsZero() || time.Since(lastPodCheck) > time.Second {
			if failedIdx, stopReason, err := checks.checkPods(); err != nil {
				return res.stableDensity(failedIdx, batchEnd), stopReason, err
			}
			lastPodCheck = time.Now()
		}
		if allSuccess {
			return batchEnd, "", nil
		}

		// 3. Stop once a deadline passes. The logs are checked first, so a pod
		// that reports SUCCESS or DEAD right at the deadline is not missed.
		if stopReason, err := batchWaitStopReason(time.Now(), waitStart, lastProgress, benchDeadline, batchStart, batchEnd); err != nil {
			t.Logf("Stopped sequence at batch %d-%d: %v.", batchStart, batchEnd-1, err)
			t.Logf("Client logs on failure:\n%s", logs)
			if stopReason != "benchmark-timeout" {
				checks.logDiagnostics(res)
			}
			return res.countSuccesses(0, batchEnd), stopReason, err
		}

		time.Sleep(200 * time.Millisecond)
	}
}

// readPodLogTail returns up to tailLines of the gateway container's log.
func readPodLogTail(ctx context.Context, cluster *testcluster.TestCluster, pod *v13.Pod, tailLines int64) (string, error) {
	logCtx, cancel := context.WithTimeout(ctx, diagnosticCallTimeout)
	defer cancel()
	rdr, err := cluster.GetLogReader(logCtx, pod, v13.PodLogOptions{
		Container: gatewayContainerName,
		TailLines: &tailLines,
	})
	if err != nil {
		return "", err
	}
	defer rdr.Close()
	out, err := io.ReadAll(io.LimitReader(rdr, maxDiagnosticPodLogBytes))
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// logBatchTimeoutDiagnostics logs best-effort status, Kubernetes events, and
// gateway log tails for up to maxDiagnosticPods unready pods in [batchStart, batchEnd).
func logBatchTimeoutDiagnostics(ctx context.Context, t *testing.T, cluster *testcluster.TestCluster, pods []*v13.Pod, podNames []string, res clientLogParseResult, batchStart, batchEnd int) {
	if len(pods) == 0 || pods[0] == nil {
		return
	}
	diagCtx, cancel := context.WithTimeout(ctx, diagnosticTotalTimeout)
	defer cancel()

	listCtx, cancelList := context.WithTimeout(diagCtx, diagnosticCallTimeout)
	podList, err := cluster.ListPods(listCtx, pods[0].Namespace)
	cancelList()
	if err != nil {
		t.Logf("Warning: ListPods failed while collecting batch timeout diagnostics: %v", err)
		return
	}
	podMap := make(map[string]*v13.Pod, len(podList.Items))
	for i := range podList.Items {
		podMap[podList.Items[i].Name] = &podList.Items[i]
	}

	inspected := 0
	for j := batchStart; j < batchEnd && inspected < maxDiagnosticPods; j++ {
		if res.successes[j] {
			continue
		}
		inspected++
		p, ok := podMap[podNames[j]]
		if !ok {
			t.Logf("Unready pod %s: not found", podNames[j])
			continue
		}
		status := fmt.Sprintf("Phase=%v Node=%q Reason=%q", p.Status.Phase, p.Spec.NodeName, p.Status.Reason)
		for _, cs := range p.Status.ContainerStatuses {
			switch {
			case cs.State.Waiting != nil:
				status += fmt.Sprintf(" %s=Waiting(%s: %s)", cs.Name, cs.State.Waiting.Reason, cs.State.Waiting.Message)
			case cs.State.Terminated != nil:
				status += fmt.Sprintf(" %s=Terminated(exit %d, %s: %s)", cs.Name, cs.State.Terminated.ExitCode, cs.State.Terminated.Reason, cs.State.Terminated.Message)
			case cs.State.Running != nil:
				status += fmt.Sprintf(" %s=Running(since %s)", cs.Name, cs.State.Running.StartedAt.UTC().Format(time.RFC3339))
			}
		}
		t.Logf("Unready pod %s: %s", p.Name, status)

		// Skip RPCs once the diagnostic budget runs out, but keep logging the
		// already-fetched status of the remaining pods.
		if diagCtx.Err() != nil {
			continue
		}
		eventCtx, cancelEvents := context.WithTimeout(diagCtx, diagnosticCallTimeout)
		events, err := cluster.ListPodEvents(eventCtx, p)
		cancelEvents()
		if err != nil {
			t.Logf("  Events unavailable: %v", err)
		} else {
			for _, ev := range events.Items {
				// Kubelet events often leave EventTime unset and keep their
				// time and repeat count in the deprecated fields.
				ts := ev.EventTime.Time
				if ts.IsZero() {
					ts = ev.DeprecatedLastTimestamp.Time
				}
				when := ""
				if !ts.IsZero() {
					when = ts.UTC().Format(time.RFC3339) + " "
				}
				repeat := ""
				if ev.DeprecatedCount > 1 {
					repeat = fmt.Sprintf(" (x%d)", ev.DeprecatedCount)
				}
				t.Logf("  Event: %s[%s] %s%s: %s", when, ev.Type, ev.Reason, repeat, ev.Note)
			}
		}
		if podLogs, err := readPodLogTail(diagCtx, cluster, p, diagnosticPodLogTailLines); err != nil {
			t.Logf("  Gateway logs unavailable: %v", err)
		} else {
			t.Logf("  Gateway logs (last %d lines):\n%s", diagnosticPodLogTailLines, podLogs)
		}
	}
}

// checkTargetPodsAPI queries the GKE API for target pods to detect lifecycle failures:
// - Pod disappearance from GKE (NotFound)
// - Pod deletion in progress (DeletionTimestamp)
// - Previously running pods falling out of PodRunning state
// - New pods crashing during boot (PodFailed)
// - Container process terminations (Terminated state)
//
// Returns:
//   - failedIdx (int): Index of the failed pod if a failure is detected, -1 otherwise.
//   - stopReason (string): Descriptive failure reason if stopped, empty otherwise.
//   - err (error): Non-nil if a lifecycle failure was detected.
func checkTargetPodsAPI(ctx context.Context, t *testing.T, cluster *testcluster.TestCluster, pods []*v13.Pod, podNames []string, batchStart, batchEnd int, hasReachedRunning map[string]bool) (int, string, error) {
	if len(pods) == 0 || pods[0] == nil {
		return -1, "", nil
	}
	podList, err := cluster.ListPods(ctx, pods[0].Namespace)
	if err != nil {
		t.Logf("Warning: ListPods failed during health check: %v", err)
		return -1, "", nil
	}
	podMap := make(map[string]*v13.Pod, len(podList.Items))
	for i := range podList.Items {
		podMap[podList.Items[i].Name] = &podList.Items[i]
	}

	for j := 0; j < batchEnd; j++ {
		p, ok := podMap[podNames[j]]
		if !ok {
			// Failure 1: Pod has been completely deleted and removed from the API.
			t.Logf("Pod %d (%s) disappeared from GKE", j, podNames[j])
			return j, fmt.Sprintf("peer-not-found-%s", podNames[j]), fmt.Errorf("pod disappeared from GKE")
		}

		// Failure 2: Pod is undergoing graceful shutdown (DeletionTimestamp is set).
		if p.DeletionTimestamp != nil {
			t.Logf("Pod %d (%s) is being deleted (DeletionTimestamp: %v)", j, podNames[j], p.DeletionTimestamp)
			return j, fmt.Sprintf("peer-deleted-%s", podNames[j]), fmt.Errorf("pod is being deleted")
		}

		isPrevious := j < batchStart
		// Enforce PodRunning dynamically for all previous pods, and any current-batch pods that have already reached Running state.
		if isPrevious || hasReachedRunning[p.Name] {
			// Failure 3: Pod fell out of Running phase (e.g. rescheduling or eviction).
			if p.Status.Phase != v13.PodRunning {
				t.Logf("Pod %d (%s) fell out of Running phase (Phase: %s)", j, podNames[j], p.Status.Phase)
				return j, fmt.Sprintf("peer-unhealthy-%s", podNames[j]), fmt.Errorf("pod fell out of Running phase")
			}
		} else {
			// Lock in the Running status for current-batch pods once they transition.
			switch p.Status.Phase {
			case v13.PodRunning:
				hasReachedRunning[p.Name] = true
			case v13.PodFailed:
				// Failure 4: Newly launched pod crashed during startup.
				t.Logf("Current batch pod %d (%s) failed during startup (Phase: %s)", j, podNames[j], p.Status.Phase)
				return j, fmt.Sprintf("peer-failed-%s", podNames[j]), fmt.Errorf("pod failed during startup")
			}
		}

		// Failure 5: Individual container process exited (VMM or application crash).
		for _, cStatus := range p.Status.ContainerStatuses {
			if cStatus.State.Terminated != nil {
				exitCode := cStatus.State.Terminated.ExitCode
				t.Logf("Pod %d (%s) container %s terminated: ExitCode=%d, Reason=%s, Message=%s", j, podNames[j], cStatus.Name, exitCode, cStatus.State.Terminated.Reason, cStatus.State.Terminated.Message)
				return j, fmt.Sprintf("container-crashed-%s", podNames[j]), fmt.Errorf("container terminated unexpectedly")
			}
		}
	}
	return -1, "", nil
}

type clientLogParseResult struct {
	// failedPodIndex is the index from the first DEAD line, or -1 if none.
	failedPodIndex int
	failureDetail  string
	successes      map[int]bool
}

// countSuccesses returns the number of pods in [lo, hi) that reported SUCCESS.
func (r clientLogParseResult) countSuccesses(lo, hi int) int {
	n := 0
	for idx := range r.successes {
		if idx >= lo && idx < hi {
			n++
		}
	}
	return n
}

// stableDensity returns the number of pods below batchEnd that reported
// SUCCESS, excluding failedIdx.
func (r clientLogParseResult) stableDensity(failedIdx, batchEnd int) int {
	n := r.countSuccesses(0, batchEnd)
	if failedIdx < batchEnd && r.successes[failedIdx] {
		n--
	}
	return n
}

// parseIndexedLogLine parses a client log line of the form "<prefix><idx>: <rest>"
// and returns idx and rest.
func parseIndexedLogLine(line, prefix string) (int, string, bool) {
	rest, ok := strings.CutPrefix(line, prefix)
	if !ok {
		return 0, "", false
	}
	field, tail, _ := strings.Cut(rest, " ")
	idxStr, ok := strings.CutSuffix(field, ":")
	if !ok {
		return 0, "", false
	}
	idx, err := strconv.Atoi(idxStr)
	if err != nil || idx < 0 {
		return 0, "", false
	}
	return idx, tail, true
}

// extractFirstParenthesized returns the text inside the first balanced pair of
// parentheses in s, or "" if there is none.
func extractFirstParenthesized(s string) string {
	startIdx := strings.IndexByte(s, '(')
	if startIdx == -1 {
		return ""
	}
	openParens := 0
	for i := startIdx; i < len(s); i++ {
		switch s[i] {
		case '(':
			openParens++
		case ')':
			openParens--
			if openParens == 0 {
				return s[startIdx+1 : i]
			}
		}
	}
	return ""
}

// parseClientLogs scans client logs for unique SUCCESS events up to the first
// DEAD event, extracting failure details when a DEAD event is present.
func parseClientLogs(logs string) clientLogParseResult {
	res := clientLogParseResult{
		failedPodIndex: -1,
		successes:      make(map[int]bool),
	}

	for _, line := range strings.Split(logs, "\n") {
		if idx, _, ok := parseIndexedLogLine(line, "SUCCESS "); ok {
			res.successes[idx] = true
			continue
		}
		if idx, tail, ok := parseIndexedLogLine(line, "DEAD "); ok {
			res.failedPodIndex = idx
			res.failureDetail = extractFirstParenthesized(tail)
			return res
		}
	}
	return res
}

// checkClientLogs evaluates parsed client pinger logs for:
// - DEAD pinger reports (indicating readyz HTTP timeout or guest kernel panic)
// - Boot success markers (SUCCESS) for all pods in the current batch
//
// Returns:
//   - stableDensity (int): Last known stable density if a failure is detected,
//     batchEnd if all pods in the batch succeeded, or otherwise the number of
//     pods below batchEnd that reported SUCCESS.
//   - stopReason (string): "all-success" if all batch pods are verified healthy,
//     or a failure description if a pod reported DEAD.
//   - err (error): Non-nil if a pod failure (DEAD) is found.
func checkClientLogs(res clientLogParseResult, batchStart, batchEnd int) (int, string, error) {
	if res.failedPodIndex >= 0 {
		return res.stableDensity(res.failedPodIndex, batchEnd), fmt.Sprintf("peer-died-%d (%s)", res.failedPodIndex, res.failureDetail), fmt.Errorf("pod died")
	}
	if res.countSuccesses(batchStart, batchEnd) == batchEnd-batchStart {
		return batchEnd, "all-success", nil
	}
	return res.countSuccesses(0, batchEnd), "", nil
}

// verifySameNode logs all nodes where the pods were scheduled and issues a warning
// if they ended up on multiple nodes.
func verifySameNode(ctx context.Context, t *testing.T, cluster *testcluster.TestCluster, pods []*v13.Pod) {
	nodeNames := make(map[string]struct{})
	if len(pods) == 0 || pods[0] == nil {
		return
	}
	podList, err := cluster.ListPods(ctx, pods[0].Namespace)
	if err != nil {
		t.Logf("Warning: ListPods failed in verifySameNode: %v", err)
		return
	}
	for _, p := range podList.Items {
		if p.Spec.NodeName != "" && strings.HasPrefix(p.Name, "openclaw-maxpods-") {
			nodeNames[p.Spec.NodeName] = struct{}{}
		}
	}
	t.Logf("Pods scheduled on nodes: %v", nodeNames)
	if len(nodeNames) > 1 {
		t.Errorf("WARNING: Pods are scheduled on multiple nodes: %v, want 1 node", nodeNames)
	}
}

// recordMetrics records density and marginal memory metrics when at least one
// pod became healthy. It skips recording when successCount <= 0 so failed runs
// do not publish 0-density metrics, and computes amortized memory using the
// pod count at which marginalMem was sampled (memPodCount).
func recordMetrics(ctx context.Context, successCount int, marginalMem int64, memPodCount int) error {
	if successCount <= 0 {
		return nil
	}

	recorder, err := benchmetric.GetRecorder(ctx)
	if err != nil {
		return fmt.Errorf("getting recorder: %w", err)
	}

	// Record metrics: Max Density (success count) to BigQuery.
	if err := recorder.Record(ctx, "OpenClawMaxDensity",
		benchmetric.Count(uint64(successCount), "max-healthy-pods"),
	); err != nil {
		return fmt.Errorf("recording density metric: %w", err)
	}

	if marginalMem > 0 && memPodCount > 0 {
		avgMem := float64(marginalMem) / float64(memPodCount)
		// Record memory metrics to BigQuery.
		// Metric names are 'marginal-memory-B' and 'marginal-memory-per-pod-B'.
		if err := recorder.Record(ctx, "OpenClawMaxDensityMem",
			benchmetric.SpecificBytes(float64(marginalMem), "marginal-memory"),
			benchmetric.SpecificBytes(avgMem, "marginal-memory-per-pod"),
		); err != nil {
			return fmt.Errorf("recording memory metrics: %w", err)
		}
	}
	return nil
}

// validateBenchmarkDensity returns an error if the benchmark hit the overall
// duration limit before reaching capacity or achieved 0 healthy pods.
func validateBenchmarkDensity(successCount int, stopReason string) error {
	if stopReason == "benchmark-timeout" {
		return fmt.Errorf("OpenClaw benchmark hit the %v duration limit before reaching capacity (healthy pods: %d)", maxBenchmarkDuration, successCount)
	}
	if successCount <= 0 {
		return fmt.Errorf("OpenClaw benchmark achieved 0 healthy pods (stop reason: %s)", stopReason)
	}
	return nil
}

// recordAndPrintResults prints the BENCHMARK SUMMARY, records density and
// marginal memory metrics to BigQuery for completed measurements, and fails the
// test if 0 pods became healthy or the run hit the overall duration limit.
func recordAndPrintResults(ctx context.Context, t *testing.T, cluster *testcluster.TestCluster, successCount int, marginalMem int64, memPodCount int, stopReason string) {
	// Print nicely formatted summary before metric upload so results remain
	// visible even if recording fails.
	t.Logf("==================================================")
	t.Logf("  BENCHMARK SUMMARY")
	t.Logf("==================================================")
	logNodeAllocatableResources(ctx, t, cluster)
	t.Logf("  Max Density:            %d pods", successCount)
	t.Logf("  Stop Reason:            %s", stopReason)
	if successCount > 0 {
		if marginalMem > 0 && memPodCount > 0 {
			avgMem := float64(marginalMem) / float64(memPodCount)
			if memPodCount != successCount {
				t.Logf("  Marginal Memory Used (at %d pods): %d bytes (%.3f GiB)", memPodCount, marginalMem, float64(marginalMem)/(1024*1024*1024))
			} else {
				t.Logf("  Marginal Memory Used:        %d bytes (%.3f GiB)", marginalMem, float64(marginalMem)/(1024*1024*1024))
			}
			t.Logf("  Amortized Marginal Memory:   %.0f bytes (%.3f GiB)", avgMem, avgMem/(1024*1024*1024))
		} else {
			t.Logf("  Memory Usage:            N/A (metrics missing)")
		}
	}
	t.Logf("==================================================")

	if err := validateBenchmarkDensity(successCount, stopReason); err != nil {
		t.Fatalf("%v", err)
	}
	if err := recordMetrics(ctx, successCount, marginalMem, memPodCount); err != nil {
		t.Fatalf("Failed to record metrics: %v", err)
	}
}

// startMemoryMonitor provisions a persistent unsandboxed pod on the test nodepool
// to periodically log host node memory statistics from /proc/meminfo.
func startMemoryMonitor(ctx context.Context, cluster *testcluster.TestCluster, namespace string) (*v13.Pod, error) {
	pod := &v13.Pod{
		ObjectMeta: v1.ObjectMeta{
			Name:      "mem-monitor",
			Namespace: namespace,
		},
		Spec: v13.PodSpec{
			Containers: []v13.Container{
				{
					Name:    "monitor",
					Image:   "alpine:latest",
					Command: []string{"/bin/sh", "-c", "while true; do echo \"$(date +%s):$(grep MemTotal /proc/meminfo | awk '{print $2}'):$(grep MemAvailable /proc/meminfo | awk '{print $2}')\"; sleep 1; done"},
					Resources: v13.ResourceRequirements{
						Requests: v13.ResourceList{
							v13.ResourceCPU:    resource.MustParse("10m"),
							v13.ResourceMemory: resource.MustParse("32Mi"),
						},
						Limits: v13.ResourceList{
							v13.ResourceCPU:    resource.MustParse("100m"),
							v13.ResourceMemory: resource.MustParse("128Mi"),
						},
					},
				},
			},
			RestartPolicy: v13.RestartPolicyNever,
		},
	}
	pod, err := cluster.ConfigurePodForRuntimeTestNodepool(ctx, pod)
	if err != nil {
		return nil, fmt.Errorf("failed to configure monitor pod: %w", err)
	}
	pod.Spec.RuntimeClassName = nil // Run unsandboxed (runc) to read host /proc/meminfo
	// Tolerate gVisor node taint if running on a gVisor cluster.
	pod.Spec.Tolerations = append(pod.Spec.Tolerations, v13.Toleration{
		Key:      "sandbox.gke.io/runtime",
		Operator: v13.TolerationOpEqual,
		Value:    "gvisor",
		Effect:   v13.TaintEffectNoSchedule,
	})

	pod, err = cluster.CreatePod(ctx, pod)
	if err != nil {
		return nil, fmt.Errorf("failed to create monitor pod: %w", err)
	}

	if err := cluster.WaitForPodRunning(ctx, pod); err != nil {
		cluster.DeletePod(ctx, pod)
		return nil, fmt.Errorf("monitor pod failed to start running: %w", err)
	}

	return pod, nil
}

// memorySample is a host memory reading from the memory monitor.
type memorySample struct {
	// marginal is the memory used since the baseline in bytes, or 0 if usage
	// dropped.
	marginal int64
	// available is MemAvailable in bytes.
	available int64
	// total is MemTotal in bytes.
	total int64
	// timestamp is the Unix time of the monitor line that the sample is from.
	timestamp int64
}

// getMarginalMemory reads the logs of the background monitor pod and returns
// the result of parseMarginalMemory.
func getMarginalMemory(ctx context.Context, cluster *testcluster.TestCluster, monitorPod *v13.Pod, startSec, afterSec, endSec int64) (memorySample, error) {
	logs, err := cluster.ReadPodLogs(ctx, monitorPod)
	if err != nil {
		return memorySample{}, err
	}
	return parseMarginalMemory(logs, startSec, afterSec, endSec)
}

// parseMarginalMemory returns the last memory monitor sample at or before
// endSec, with its marginal memory relative to the first sample at or after
// startSec. It returns an error if that sample is not newer than afterSec,
// for example because the monitor stopped.
func parseMarginalMemory(logs string, startSec, afterSec, endSec int64) (memorySample, error) {
	var startAvail, endAvail, endTotal, endTime int64
	var startFound, endFound bool

	// Parse log lines: "timestamp:total:available"
	for _, line := range strings.Split(logs, "\n") {
		parts := strings.Split(line, ":")
		if len(parts) < 3 {
			continue
		}
		ts, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			continue
		}
		total, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			continue
		}
		avail, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil {
			continue
		}

		// Capture the first available sample at or after startSec
		if ts >= startSec && !startFound {
			startAvail = avail
			startFound = true
		}
		// Capture the last available sample at or before endSec
		if ts <= endSec {
			endAvail = avail
			endTotal = total
			endTime = ts
			endFound = true
		}
	}

	if !startFound || !endFound {
		return memorySample{}, fmt.Errorf("failed to find start or end memory samples in monitor logs")
	}
	if endTime <= afterSec {
		return memorySample{}, fmt.Errorf("no memory sample after %d (latest at %d)", afterSec, endTime)
	}

	// Return values in bytes (meminfo values are in KB)
	usedKb := startAvail - endAvail
	if usedKb < 0 {
		usedKb = 0 // Guard against noise
	}
	return memorySample{
		marginal:  usedKb * 1024,
		available: endAvail * 1024,
		total:     endTotal * 1024,
		timestamp: endTime,
	}, nil
}

func newOpenClawPod(namespace *testcluster.Namespace, name, image, hostname, subdomain string) *v13.Pod {
	pod := &v13.Pod{
		TypeMeta: v1.TypeMeta{
			Kind:       "Pod",
			APIVersion: "v1",
		},
		ObjectMeta: v1.ObjectMeta{
			Name:      name,
			Namespace: namespace.Namespace,
			Labels:    map[string]string{"app": "openclaw-benchmark"},
		},
		Spec: v13.PodSpec{
			Hostname:  hostname,
			Subdomain: subdomain,
			Containers: []v13.Container{
				{
					Name:    gatewayContainerName,
					Image:   image,
					Command: []string{"node", "/app/dist/index.js", "gateway", "run"},
					Ports: []v13.ContainerPort{
						{
							Name:          gatewayContainerName,
							ContainerPort: openclawPort,
						},
					},
					Env: []v13.EnvVar{
						{
							Name:  "HOME",
							Value: "/home/node",
						},
						{
							Name:  "OPENCLAW_CONFIG_DIR",
							Value: "/home/node/.openclaw",
						},
						{
							Name:  "NODE_ENV",
							Value: "production",
						},
						{
							Name: "OPENCLAW_GATEWAY_TOKEN",
							ValueFrom: &v13.EnvVarSource{
								SecretKeyRef: &v13.SecretKeySelector{
									LocalObjectReference: v13.LocalObjectReference{
										Name: "openclaw-secrets",
									},
									Key: "OPENCLAW_GATEWAY_TOKEN",
								},
							},
						},
					},
					VolumeMounts: []v13.VolumeMount{
						{
							Name:      "config-volume",
							MountPath: "/home/node/.openclaw/openclaw.json",
							SubPath:   "openclaw.json",
						},
						{
							Name:      "tmp-volume",
							MountPath: "/tmp",
						},
					},
					Resources: v13.ResourceRequirements{
						Requests: v13.ResourceList{
							v13.ResourceCPU:    resource.MustParse(*targetCPURequest),
							v13.ResourceMemory: resource.MustParse(*targetMemRequest),
						},
						Limits: v13.ResourceList{
							v13.ResourceCPU:    resource.MustParse(*targetCPULimit),
							v13.ResourceMemory: resource.MustParse(*targetMemLimit),
						},
					},
				},
			},
			Volumes: []v13.Volume{
				{
					Name: "config-volume",
					VolumeSource: v13.VolumeSource{
						ConfigMap: &v13.ConfigMapVolumeSource{
							LocalObjectReference: v13.LocalObjectReference{
								Name: "openclaw-config",
							},
						},
					},
				},
				{
					Name: "tmp-volume",
					VolumeSource: v13.VolumeSource{
						EmptyDir: &v13.EmptyDirVolumeSource{},
					},
				},
			},
			RestartPolicy: v13.RestartPolicyNever,
		},
	}
	return pod
}

func newOpenClawService(namespace *testcluster.Namespace, name string, headless bool) *v13.Service {
	spec := v13.ServiceSpec{
		Selector: map[string]string{"app": "openclaw-benchmark"},
		Ports: []v13.ServicePort{
			{
				Name:       gatewayContainerName,
				Protocol:   v13.ProtocolTCP,
				Port:       openclawPort,
				TargetPort: intstr.IntOrString{Type: intstr.Int, IntVal: openclawPort},
			},
		},
	}
	if headless {
		spec.ClusterIP = "None"
	}
	return namespace.GetService(name, spec)
}

// logNodeAllocatableResources queries and logs the test node's allocatable capacity and running pods.
func logNodeAllocatableResources(ctx context.Context, t *testing.T, cluster *testcluster.TestCluster) {
	err := cluster.Do(ctx, func(ctx context.Context, client kubernetes.Interface) error {
		nodes, err := client.CoreV1().Nodes().List(ctx, v1.ListOptions{
			LabelSelector: fmt.Sprintf("%s=%s", testcluster.NodePoolTypeKey, testcluster.TestRuntimeNodepoolName),
		})
		if err != nil {
			return err
		}
		if len(nodes.Items) == 0 {
			return fmt.Errorf("no nodes found in test nodepool")
		}
		node := nodes.Items[0]

		cpu := node.Status.Allocatable[v13.ResourceCPU]
		mem := node.Status.Allocatable[v13.ResourceMemory]
		pods := node.Status.Allocatable[v13.ResourcePods]

		t.Logf("  Node Allocatable:")
		t.Logf("    CPU:     %s", cpu.String())
		t.Logf("    Memory:  %s", mem.String())
		t.Logf("    Pods:    %s", pods.String())

		return nil
	})
	if err != nil {
		t.Logf("  Warning: Could not determine Node Allocatable resources: %v", err)
	}
}
