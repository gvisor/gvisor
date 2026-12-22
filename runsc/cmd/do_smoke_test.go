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

package cmd

import (
	"os"
	"os/exec"
	"testing"

	"gvisor.dev/gvisor/pkg/test/testutil"
)

func TestDoSmoke(t *testing.T) {
	release, ok := os.LookupEnv("GVISOR_SMOKE_RELEASE")
	if !ok {
		t.Fatal("GVISOR_SMOKE_RELEASE is missing")
	}
	runsc, err := testutil.FindFile(release + "/runsc")
	if err != nil {
		t.Fatal(err)
	}
	sidecars, err := testutil.FindFile(release + "/gvisor-bin")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GVISOR_SIDECAR_BINARIES_DIR", sidecars)
	app, err := testutil.FindFile("test/cmd/test_app/test_app")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), runsc, "--root="+t.TempDir(),
		"--alsologtostderr", "--network=none", "--debug", "--TESTONLY-unsafe-nonroot=true",
		"--gvisor-marker-file", "--rootless", "do", "--cwd=/", app, "gvisor-detect")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("runsc do failed: %v\n%s", err, output)
	}
}
