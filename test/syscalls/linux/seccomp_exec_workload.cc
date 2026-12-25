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

#include <sys/syscall.h>
#include <unistd.h>

#include "test/syscalls/linux/seccomp_util.h"

// Calls kFilteredSyscall with kExecWorkloadArg as the first argument. The exit
// code is 0 if the syscall returns kExecWorkloadResult, and 1 if not.
int main() {
  const long ret = syscall(gvisor::testing::kFilteredSyscall,
                           gvisor::testing::kExecWorkloadArg);
  return ret == gvisor::testing::kExecWorkloadResult ? 0 : 1;
}
