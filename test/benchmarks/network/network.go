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

// Package network holds benchmarks around raw network performance.
package network

import (
	"context"
	"errors"
	"testing"

	"gvisor.dev/gvisor/pkg/test/dockerutil"
	"gvisor.dev/gvisor/test/benchmarks/harness"
	"gvisor.dev/gvisor/test/benchmarks/tools"
	"gvisor.dev/gvisor/test/metricsviz"
)

// runStaticServer runs static serving workloads (httpd, nginx).
func runStaticServer(b *testing.B, serverOpts dockerutil.RunOpts, serverCmd []string, port int, hey *tools.Hey) {
	ctx := context.Background()

	// Get two machines: a client and server.
	clientMachine, err := harness.GetMachine()
	if err != nil {
		b.Fatalf("failed to get machine: %v", err)
	}
	defer clientMachine.CleanUp()

	serverMachine, err := harness.GetMachine()
	if err != nil {
		b.Fatalf("failed to get machine: %v", err)
	}
	defer serverMachine.CleanUp()

	// Make the containers.
	client := clientMachine.GetNativeContainer(ctx, b)
	defer client.CleanUp(ctx)
	server := serverMachine.GetContainer(ctx, b)
	defer server.CleanUp(ctx)
	defer metricsviz.FromContainerLogs(ctx, b, server)

	// Set CPU affinity if not already explicitly configured.
	if serverOpts.CpusetCpus == "" {
		serverOpts.CpusetCpus = harness.ServerCPUSet()
	}

	// Start the server.
	if err := server.Spawn(ctx, serverOpts, serverCmd...); err != nil {
		b.Fatalf("failed to start server: %v", err)
	}

	if err := harness.WaitUntilContainerServing(ctx, clientMachine, server, port); err != nil {
		b.Fatalf("waiting for %s on port %d: %v", serverOpts.Image, port, err)
	}

	runHTTPBenchmark(ctx, b, client, server, port, hey)
}

// runHTTPBenchmark runs hey in client against port of server, and reports its
// results. The benchmark timer covers the time from the start of the hey
// container to its exit, for each run of hey. The output of the container has
// the output of all runs.
func runHTTPBenchmark(
	ctx context.Context,
	b *testing.B,
	client, server *dockerutil.Container,
	port int,
	hey *tools.Hey,
) {
	b.Helper()
	if err := client.Create(ctx, dockerutil.RunOpts{
		Image:      "benchmarks/hey",
		Links:      []string{server.MakeLink("server")},
		CpusetCpus: harness.ClientCPUSet(),
	}, hey.MakeCmd("server", port)...); err != nil {
		b.Fatalf("failed to create the hey container: %v", err)
	}
	b.ResetTimer()
	runErr := func() error {
		for range hey.Runs() {
			if err := client.Start(ctx); err != nil {
				return err
			}
			if err := client.Wait(ctx); err != nil {
				return err
			}
		}
		return nil
	}()
	b.StopTimer()
	stdout, stderr, outputErr := client.OutputStreams(ctx)
	if stderr != "" {
		b.Logf("hey stderr: %s", stderr)
	}
	if err := errors.Join(runErr, outputErr); err != nil {
		b.Fatalf("hey failed: %v\nstdout: %s", err, stdout)
	}
	hey.Report(b, stdout)
}
