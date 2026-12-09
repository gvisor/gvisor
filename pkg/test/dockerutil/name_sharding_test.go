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

package dockerutil_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/test/dockerutil"
)

const (
	// shardedContainerMakerEnv selects the mode of TestShardedContainerMaker.
	// The test does nothing when the variable is not set.
	shardedContainerMakerEnv = "DOCKERUTIL_SHARDED_CONTAINER_MAKER"

	// keepNameSharding and disableNameSharding are the values of
	// shardedContainerMakerEnv.
	keepNameSharding    = "keep"
	disableNameSharding = "disable"

	// returnedPrefix starts each line that a subtest of TestShardedContainerMaker
	// prints after its container constructor returns.
	returnedPrefix = "CONSTRUCTOR-RETURNED "

	// totalShards is the number of shards that the tests simulate.
	totalShards = 8
)

// constructors are the functions that apply the sharding by test name.
var constructors = []struct {
	name string
	call func(ctx context.Context, t *testing.T)
}{
	{
		name: "MakeContainer",
		call: func(ctx context.Context, t *testing.T) { dockerutil.MakeContainer(ctx, t) },
	},
	{
		name: "MakeContainerWithRuntime",
		call: func(ctx context.Context, t *testing.T) { dockerutil.MakeContainerWithRuntime(ctx, t, "-suffix") },
	},
	{
		name: "MakeNativeContainer",
		call: func(ctx context.Context, t *testing.T) { dockerutil.MakeNativeContainer(ctx, t) },
	},
}

// TestShardedContainerMaker calls each container constructor in a subtest, and
// prints the name of each constructor that does not skip its subtest. It does
// this only in the child processes that runShards starts.
func TestShardedContainerMaker(t *testing.T) {
	mode := os.Getenv(shardedContainerMakerEnv)
	switch mode {
	case "":
		return
	case keepNameSharding:
	case disableNameSharding:
		dockerutil.DisableNameSharding()
	default:
		t.Fatalf("invalid %s: %q", shardedContainerMakerEnv, mode)
	}
	for _, c := range constructors {
		t.Run(c.name, func(t *testing.T) {
			c.call(context.Background(), t)
			fmt.Printf("\n%s%s\n", returnedPrefix, c.name)
		})
	}
}

// runShards runs TestShardedContainerMaker in the given mode one time for each
// shard. It returns the number of shards in which each constructor returned.
func runShards(t *testing.T, mode string) map[string]int {
	t.Helper()
	returned := make(map[string]int)
	for shard := 1; shard <= totalShards; shard++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestShardedContainerMaker$", "-test.v")
		cmd.Env = append(os.Environ(),
			shardedContainerMakerEnv+"="+mode,
			fmt.Sprintf("PARTITION=%d", shard),
			fmt.Sprintf("TOTAL_PARTITIONS=%d", totalShards),
			// The constructors only make a client. This socket does not exist,
			// so they cannot reach a Docker daemon.
			"DOCKER_HOST=unix://"+t.TempDir()+"/docker.sock",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("shard %d of %d failed: %v\n%s", shard, totalShards, err, out)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if name, ok := strings.CutPrefix(line, returnedPrefix); ok {
				returned[name]++
			}
		}
	}
	return returned
}

// TestNameSharding checks that each constructor keeps its test on exactly one
// shard by default.
func TestNameSharding(t *testing.T) {
	returned := runShards(t, keepNameSharding)
	for _, c := range constructors {
		if got := returned[c.name]; got != 1 {
			t.Errorf("%s returned on %d of %d shards, want 1", c.name, got, totalShards)
		}
	}
}

// TestDisableNameSharding checks that each constructor keeps its test on all
// shards after a call to DisableNameSharding.
func TestDisableNameSharding(t *testing.T) {
	returned := runShards(t, disableNameSharding)
	for _, c := range constructors {
		if got := returned[c.name]; got != totalShards {
			t.Errorf("%s returned on %d of %d shards, want %d", c.name, got, totalShards, totalShards)
		}
	}
}
