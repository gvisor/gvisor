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

#include "test/syscalls/linux/seccomp_util.h"

#include <linux/audit.h>
#include <linux/bpf_common.h>
#include <linux/filter.h>
#include <linux/prctl.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstdint>
#include <iterator>

#include "test/util/logging.h"
#include "test/util/save_util.h"

namespace gvisor {
namespace testing {

namespace {

// Installs a seccomp-bpf filter that returns `filtered_result` for `sysno` and
// allows all other syscalls. Calls prctl(PR_SET_SECCOMP) if `use_prctl` is
// true, and seccomp(SECCOMP_SET_MODE_FILTER, flags) if not. Returns the result
// of that call. Async-signal-safe.
int InstallFilter(uint32_t sysno, uint32_t filtered_result, bool use_prctl,
                  uint32_t flags) {
  struct sock_filter filter[] = {
      // A = seccomp_data.arch
      BPF_STMT(BPF_LD | BPF_ABS | BPF_W, 4),
#if defined(__x86_64__)
      // if (A != AUDIT_ARCH_X86_64) goto kill
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 4),
#elif defined(__aarch64__)
      // if (A != AUDIT_ARCH_AARCH64) goto kill
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 4),
#else
#error "Unknown architecture"
#endif
      // A = seccomp_data.nr
      BPF_STMT(BPF_LD | BPF_ABS | BPF_W, 0),
      // if (A != sysno) goto allow
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, sysno, 0, 1),
      // return filtered_result
      BPF_STMT(BPF_RET | BPF_K, filtered_result),
      // allow: return SECCOMP_RET_ALLOW
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
      // kill: return SECCOMP_RET_KILL
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL),
  };
  struct sock_fprog prog;
  prog.len = std::size(filter);
  prog.filter = filter;
  if (use_prctl) {
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0);
  }
  return syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
}

}  // namespace

int SeccompSetModeFilter(uint32_t sysno, uint32_t filtered_result,
                         uint32_t flags) {
  return InstallFilter(sysno, filtered_result, /*use_prctl=*/false, flags);
}

void ApplySeccompFilter(uint32_t sysno, uint32_t filtered_result,
                        uint32_t flags) {
  // "Prior to [PR_SET_SECCOMP], the task must call prctl(PR_SET_NO_NEW_PRIVS,
  // 1) or run with CAP_SYS_ADMIN privileges in its namespace." -
  // Documentation/prctl/seccomp_filter.txt
  //
  // prctl(PR_SET_NO_NEW_PRIVS, 1) may be called repeatedly; calls after the
  // first are no-ops.
  TEST_PCHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
  MaybeSave();

  if (flags) {
    TEST_CHECK(
        InstallFilter(sysno, filtered_result, /*use_prctl=*/false, flags) == 0);
  } else {
    TEST_PCHECK(InstallFilter(sysno, filtered_result, /*use_prctl=*/true,
                              /*flags=*/0) == 0);
  }
  MaybeSave();
}

}  // namespace testing
}  // namespace gvisor
