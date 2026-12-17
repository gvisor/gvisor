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

package platforms

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/seccomp"
)

// TestRegistrationWithAlignmentFirstMmap runs the registration test under
// QEMU user mode's mmap semantics. Filter generators import the platforms but
// cannot probe native address bounds when alignment is checked first.
func TestRegistrationWithAlignmentFirstMmap(t *testing.T) {
	const child = "GVISOR_TEST_MMAP_PROBE"
	var errno unix.Errno
	switch os.Getenv(child) {
	case "EINVAL":
		errno = unix.EINVAL
	case "EPERM":
		errno = unix.EPERM
	default:
		for _, name := range []string{"EINVAL", "EPERM"} {
			t.Run(name, func(t *testing.T) {
				cmd := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.run=^TestRegistrationWithAlignmentFirstMmap$")
				cmd.Env = append(os.Environ(), child+"="+name)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("platform registration with mmap returning %s: %v\n%s", name, err, out)
				}
			})
		}
		return
	}

	// Both misaligned addresses in the native bounds probe are odd. The
	// child must exec again so the restriction applies during package init.
	p := seccomp.Program{
		RuleSets: []seccomp.RuleSet{{
			Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
				unix.SYS_MMAP: seccomp.PerArg{seccomp.MaskedEqual(1, 1)},
			}),
			Action: seccomp.ReturnError.Code(uint16(errno)),
		}},
		Options: seccomp.ProgramOptions{DefaultAction: seccomp.Allow},
	}
	if err := p.Install(nil); err != nil {
		t.Fatal(err)
	}
	if err := unix.Exec("/proc/self/exe", []string{os.Args[0], "-test.run=^TestDescs$"}, os.Environ()); err != nil {
		t.Fatal(err)
	}
}
