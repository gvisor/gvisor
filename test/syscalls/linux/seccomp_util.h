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

#ifndef GVISOR_TEST_SYSCALLS_LINUX_SECCOMP_UTIL_H_
#define GVISOR_TEST_SYSCALLS_LINUX_SECCOMP_UTIL_H_

#include <sys/syscall.h>

#include <cstdint>

namespace gvisor {
namespace testing {

// A syscall not implemented by Linux that we don't expect to be called.
#ifdef __x86_64__
constexpr uint32_t kFilteredSyscall = SYS_vserver;
#elif __aarch64__
// ARM64 leaves the architecture-specific range (244-259) unassigned.
// https://github.com/torvalds/linux/blob/7d0a66e4b/scripts/syscall.tbl#L291-L305
constexpr uint32_t kFilteredSyscall = 259;
#endif

// The path of the seccomp_exec_workload binary, relative to the workspace
// root. The binary calls kFilteredSyscall with kExecWorkloadArg as the first
// argument. Its exit code is 0 if the syscall returns kExecWorkloadResult, and
// 1 if not.
constexpr char kExecWorkload[] = "test/syscalls/linux/seccomp_exec_workload";
constexpr long kExecWorkloadArg = 3;
constexpr long kExecWorkloadResult = 4;

// Calls seccomp(SECCOMP_SET_MODE_FILTER, flags) with a seccomp-bpf filter that
// returns `filtered_result` for `sysno` and allows all other syscalls. Returns
// the result of seccomp(2). Does not set the no_new_privs attribute.
// Async-signal-safe.
int SeccompSetModeFilter(uint32_t sysno, uint32_t filtered_result,
                         uint32_t flags);

// Applies a seccomp-bpf filter that returns `filtered_result` for
// `sysno` and allows all other syscalls. Async-signal-safe.
void ApplySeccompFilter(uint32_t sysno, uint32_t filtered_result,
                        uint32_t flags = 0);

}  // namespace testing
}  // namespace gvisor

#endif  // GVISOR_TEST_SYSCALLS_LINUX_SECCOMP_UTIL_H_
