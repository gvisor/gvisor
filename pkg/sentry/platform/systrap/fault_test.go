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

package systrap

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// TestInjectedSyscallFault checks that an injected system call fails, instead
// of retrying forever, if the stub thread faults.
func TestInjectedSyscallFault(t *testing.T) {
	th := newTestStub(t)
	regs := createSyscallRegs(&th.initRegs, unix.SYS_GETPID)
	// Nothing is mapped at address 0.
	regs.SetInstructionPointer(0)
	if _, _, err := th.syscall(&regs); !errors.Is(err, errStubFault) {
		t.Errorf("injected system call at address 0: got error %v, want %v", err, errStubFault)
	}
}

// TestNewSubprocessReleasesResources checks that newSubprocess leaves nothing
// behind if it fails after it created the stub.
func TestNewSubprocessReleasesResources(t *testing.T) {
	for _, tc := range []struct {
		name string
		// sabotage makes a later step of newSubprocess fail with wantErr. It
		// returns the function that creates the stub.
		sabotage func(t *testing.T) func() (*thread, error)
		wantErr  error
	}{
		{
			name: "initSyscallThread",
			sabotage: func(*testing.T) func() (*thread, error) {
				return func() (*thread, error) {
					stub, err := globalPool.source.createStub()
					if err != nil {
						return nil, err
					}
					// Nothing is mapped at address 0, so injected
					// system calls fault.
					stub.initRegs.SetInstructionPointer(0)
					return stub, nil
				}
			},
			wantErr: errStubFault,
		},
		{
			name: "initSysmsgClone",
			sabotage: func(t *testing.T) func() (*thread, error) {
				// The syscall thread takes the only stack ID.
				setForTest(t, &maxChildThreads, 1)
				return globalPool.source.createStub
			},
			wantErr: errNoSysmsgStack,
		},
		{
			name: "startSysmsgThread",
			sabotage: func(t *testing.T) func() (*thread, error) {
				// Only sysmsg threads install these rules, and the stub
				// filters allow no other address.
				setForTest(t, &stubSysmsgRules, 0)
				return globalPool.source.createStub
			},
			wantErr: errStubSeccompRejected,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newSystrapTest(t)
			mf, err := createMemoryFile()
			if err != nil {
				t.Fatalf("cannot create the memory file: %v", err)
			}
			defer mf.Destroy()
			// Make mf map its first chunk now, so that newSubprocess does
			// not add this mapping.
			fr, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.System})
			if err != nil {
				t.Fatalf("cannot allocate from the memory file: %v", err)
			}
			mf.DecRef(fr)
			// Become the parent of processes that outlive their stub, as a
			// Sentry does that is the init process of its PID namespace.
			setChildSubreaper(t, 1)
			defer setChildSubreaper(t, 0)
			create := tc.sabotage(t)
			children := childPIDs(t)
			listeners := numSeccompNotifyFDs()
			mappings := numMappings(t, mf)

			if _, err := newSubprocess(
				create,
				mf,
				true, /* seccompNotify */
				true, /* disablePatching */
			); !errors.Is(err, tc.wantErr) {
				t.Fatalf("newSubprocess: got error %v, want %v", err, tc.wantErr)
			}

			if got := childPIDs(t); !slices.Equal(got, children) {
				t.Errorf("child processes after newSubprocess: got %v, want %v", got, children)
			}
			if got := numSeccompNotifyFDs(); got != listeners {
				t.Errorf("owned seccomp listener FDs: got %d, want %d", got, listeners)
			}
			if got := numMappings(t, mf); got != mappings {
				t.Errorf("mappings of the memory file in this process: got %d, want %d", got, mappings)
			}
			// Each allocation of newSubprocess has at least the size of the
			// syscall message.
			step := uint64(syscallThreadMessageSize)
			for start := uint64(0); start < mf.TotalSize(); start += step {
				if fr := (memmap.FileRange{Start: start, End: start + uint64(hostarch.PageSize)}); !isFreed(mf, fr) {
					t.Fatalf("memory file range %v is still in use", fr)
				}
			}
		})
	}
}

// setForTest sets *p to v until the end of the test.
func setForTest[T any](t *testing.T, p *T, v T) {
	old := *p
	t.Cleanup(func() { *p = old })
	*p = v
}

// setChildSubreaper sets the child subreaper attribute of this process.
func setChildSubreaper(t *testing.T, v uintptr) {
	t.Helper()
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, v, 0, 0, 0); err != nil {
		t.Fatalf("cannot set the child subreaper attribute to %d: %v", v, err)
	}
}

// childPIDs returns the sorted PIDs of the child processes, including zombies.
func childPIDs(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("/proc/self/task/*/children")
	if err != nil {
		t.Fatal(err)
	}
	var pids []string
	for _, file := range files {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("cannot read child processes: %v", err)
		}
		pids = append(pids, strings.Fields(string(b))...)
	}
	// newSystrapTest created a stub, so an empty list is wrong.
	if len(pids) == 0 {
		t.Fatalf("no child processes in %v", files)
	}
	slices.Sort(pids)
	return pids
}

// numMappings returns the number of mappings of mf in this process.
func numMappings(t *testing.T, mf *pgalloc.MemoryFile) int {
	t.Helper()
	var stat unix.Stat_t
	if err := unix.Fstat(mf.FD(), &stat); err != nil {
		t.Fatalf("cannot stat the memory file: %v", err)
	}
	inode := fmt.Sprint(stat.Ino)
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatalf("cannot read the mappings of this process: %v", err)
	}
	n := 0
	for line := range strings.Lines(string(maps)) {
		// The fields are address, perms, offset, dev, inode and path.
		if fields := strings.Fields(line); fields[4] == inode && strings.Contains(line, "/memfd:") {
			n++
		}
	}
	if n == 0 {
		t.Fatal("no mapping of the memory file, want at least one")
	}
	return n
}

// numSeccompNotifyFDs returns the number of seccomp listener FDs that have an
// owner.
func numSeccompNotifyFDs() int {
	seccompNotifyFDs.mu.Lock()
	defer seccompNotifyFDs.mu.Unlock()
	return len(seccompNotifyFDs.owned)
}
