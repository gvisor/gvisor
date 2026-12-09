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
	"strings"
	"testing"

	"gvisor.dev/gvisor/tools/licensecheck"
)

func TestRenderDriverPolicy(t *testing.T) {
	const first = "nvidia_driver_535_129_03"
	const second = "nvidia_driver_535_183_06"
	const template = "    license: &nvidia_driver_licenses MIT\n    exception_rationale: &nvidia_driver_rationale Headers only.\n"
	const alias = "    license: *nvidia_driver_licenses\n    exception_rationale: *nvidia_driver_rationale\n"
	const surrounding = "exceptions:\n"
	text := surrounding + policyStart + "  - dependency: " + first + "\n" + template + policyEnd
	license := licensecheck.Licenses{"MIT"}
	archives := []licensecheck.Entry{
		{Dependency: first, License: license},
		{Dependency: second, License: license},
	}
	got, err := renderDriverPolicy(text, archives)
	want := surrounding + policyStart + "  - dependency: " + first + "\n" + template +
		"  - dependency: " + second + "\n" + alias + policyEnd
	if err != nil || got != want {
		t.Fatalf("renderDriverPolicy = %q, %v, want %q", got, err, want)
	}
	got, err = renderDriverPolicy(got, archives[1:])
	want = surrounding + policyStart + "  - dependency: " + second + "\n" + template + policyEnd
	if err != nil || got != want {
		t.Fatalf("renderDriverPolicy after removal = %q, %v, want %q", got, err, want)
	}
	manual := strings.Replace(want, policyEnd, "  - dependency: unrelated\n    license: MIT\n    exception_rationale: Keep.\n"+policyEnd, 1)
	if _, err := renderDriverPolicy(manual, archives); err == nil {
		t.Error("renderDriverPolicy would discard a manual exception")
	}
	renamedAnchors := strings.ReplaceAll(text, "nvidia_driver_licenses", "other_licenses")
	if _, err := renderDriverPolicy(renamedAnchors, archives); err == nil {
		t.Error("renderDriverPolicy accepted undefined aliases in the generated policy")
	}
	archives[1].License = licensecheck.Licenses{"GPL-2.0-only"}
	if _, err := renderDriverPolicy(text, archives); err == nil {
		t.Error("renderDriverPolicy accepted changed license terms")
	}
}
