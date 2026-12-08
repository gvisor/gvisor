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

#include "test/util/signal_util.h"

#include <signal.h>
#include <sys/ucontext.h>

#include "gtest/gtest.h"
#include "test/util/cleanup.h"
#include "test/util/posix_error.h"

namespace gvisor {
namespace testing {

namespace {

volatile sig_atomic_t fault_count = 0;
void* volatile fault_address = nullptr;

void FixupHandler(int /*sig*/, siginfo_t* info, void* context) {
  fault_count = fault_count + 1;
  if (fault_count > 1) {
    // FixupFault did not skip the faulting instruction. Let the next fault
    // kill the process instead of faulting again forever.
    signal(SIGSEGV, SIG_DFL);
    return;
  }
  fault_address = info->si_addr;
  FixupFault(static_cast<ucontext_t*>(context));
}

TEST(SignalUtilTest, FixupFaultSkipsFault) {
  struct sigaction sa = {};
  sa.sa_sigaction = FixupHandler;
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);
  const Cleanup cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGSEGV, sa));

  fault_count = 0;
  fault_address = nullptr;
  Fault();

  // Execution continues here only if FixupFault moved the program counter past
  // the faulting instruction.
  EXPECT_EQ(fault_count, 1);
  EXPECT_EQ(fault_address, nullptr);
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
