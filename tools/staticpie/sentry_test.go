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

package main

import (
	"debug/elf"
	"os"
	"os/exec"
	"testing"

	"gvisor.dev/gvisor/pkg/test/testutil"
)

// TestSentry checks that the entry point of //pkg/staticpie can start
// gvisor_sentry, which is a static PIE.
func TestSentry(t *testing.T) {
	path, err := testutil.FindFile("runsc/cmd/sentry/gvisor_sentry")
	if err != nil {
		t.Fatalf("cannot find gvisor_sentry: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read gvisor_sentry: %v", err)
	}
	f, interp, err := validate(data)
	if err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	if interp >= 0 {
		t.Errorf("got PT_INTERP")
	}
	if align := arches[f.Machine].loadAlign; align != 0 {
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && p.Align != align {
				t.Errorf("PT_LOAD at %#x: got alignment %#x, want %#x", p.Vaddr, p.Align, align)
			}
		}
	}
	if out, err := exec.Command(path, "--version").CombinedOutput(); err != nil {
		t.Errorf("gvisor_sentry --version failed: %v, output: %s", err, out)
	}
}
