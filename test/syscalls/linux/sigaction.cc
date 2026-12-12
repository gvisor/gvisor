// Copyright 2018 The gVisor Authors.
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

#include <signal.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/cleanup.h"
#include "test/util/posix_error.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

TEST(SigactionTest, GetLessThanOrEqualToZeroFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(-1, nullptr, &act), SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(sigaction(0, nullptr, &act), SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, SetLessThanOrEqualToZeroFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(0, &act, nullptr), SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(sigaction(0, &act, nullptr), SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, GetGreaterThanMaxFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(SIGRTMAX + 1, nullptr, &act),
              SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, SetGreaterThanMaxFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(SIGRTMAX + 1, &act, nullptr),
              SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, SetSigkillFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(SIGKILL, nullptr, &act), SyscallSucceeds());
  ASSERT_THAT(sigaction(SIGKILL, &act, nullptr), SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, SetSigstopFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(SIGSTOP, nullptr, &act), SyscallSucceeds());
  ASSERT_THAT(sigaction(SIGSTOP, &act, nullptr), SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, BadSigsetFails) {
  constexpr size_t kWrongSigSetSize = 43;

  struct sigaction act = {};

  // The syscall itself (rather than the libc wrapper) takes the sigset_t size.
  ASSERT_THAT(
      syscall(SYS_rt_sigaction, SIGTERM, nullptr, &act, kWrongSigSetSize),
      SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(
      syscall(SYS_rt_sigaction, SIGTERM, &act, nullptr, kWrongSigSetSize),
      SyscallFailsWithErrno(EINVAL));
}

// File-local state for SigactionTest.UcontextStackFlags. Handlers and the test
// body all run on the same thread: signals are sent to self with tgkill(), so
// these globals communicate handler observations back to the test body.
volatile sig_atomic_t ucontext_altstack_ss_flags = -1;
volatile sig_atomic_t ucontext_altstack_handler_ran = 0;
volatile sig_atomic_t ucontext_altstack_sp_on_altstack = 0;
volatile sig_atomic_t ucontext_nested_ss_flags = -1;
volatile sig_atomic_t ucontext_nested_handler_ran = 0;
volatile sig_atomic_t ucontext_nested_sp_on_altstack = 0;
volatile sig_atomic_t ucontext_nested_sigaltstack_ret = -1;
volatile sig_atomic_t ucontext_nested_sigaltstack_ss_flags = -1;
volatile sig_atomic_t ucontext_plain_ss_flags = -1;
volatile sig_atomic_t ucontext_plain_handler_ran = 0;
volatile sig_atomic_t ucontext_plain_sp_on_altstack = 0;
volatile sig_atomic_t ucontext_send_nested = 0;
volatile std::uintptr_t ucontext_altstack_begin = 0;
volatile std::uintptr_t ucontext_altstack_end = 0;

bool ucontext_sp_on_altstack() {
  char marker = 0;
  const std::uintptr_t sp = reinterpret_cast<std::uintptr_t>(&marker);
  return sp >= ucontext_altstack_begin && sp < ucontext_altstack_end;
}

void ucontext_altstack_handler(int, siginfo_t*, void* arg) {
  ucontext_t* uc = static_cast<ucontext_t*>(arg);
  ucontext_altstack_ss_flags = uc->uc_stack.ss_flags;
  ucontext_altstack_sp_on_altstack = ucontext_sp_on_altstack() ? 1 : 0;
  ucontext_altstack_handler_ran = 1;
  if (ucontext_send_nested) {
    // Deliver a nested signal while running on the alternate stack.
    tgkill(getpid(), gettid(), SIGUSR2);
  }
}

void ucontext_nested_handler(int, siginfo_t*, void* arg) {
  ucontext_t* uc = static_cast<ucontext_t*>(arg);
  ucontext_nested_ss_flags = uc->uc_stack.ss_flags;
  ucontext_nested_sp_on_altstack = ucontext_sp_on_altstack() ? 1 : 0;
  stack_t cur = {};
  ucontext_nested_sigaltstack_ret = sigaltstack(nullptr, &cur);
  if (ucontext_nested_sigaltstack_ret == 0) {
    ucontext_nested_sigaltstack_ss_flags = cur.ss_flags;
  }
  ucontext_nested_handler_ran = 1;
}

void ucontext_plain_handler(int, siginfo_t*, void* arg) {
  ucontext_t* uc = static_cast<ucontext_t*>(arg);
  ucontext_plain_ss_flags = uc->uc_stack.ss_flags;
  ucontext_plain_sp_on_altstack = ucontext_sp_on_altstack() ? 1 : 0;
  ucontext_plain_handler_ran = 1;
}

TEST(SigactionTest, UcontextStackFlags) {
  constexpr size_t kAltStackSize = 64 * 1024;
  std::vector<char> altstack(kAltStackSize);
  ucontext_altstack_begin =
      reinterpret_cast<std::uintptr_t>(altstack.data());
  ucontext_altstack_end = ucontext_altstack_begin + altstack.size();

  stack_t stack = {};
  stack.ss_sp = altstack.data();
  stack.ss_size = altstack.size();
  stack.ss_flags = 0;
  stack_t old_stack = {};
  ASSERT_THAT(sigaltstack(&stack, &old_stack), SyscallSucceeds());
  // Cleanups run in reverse declaration order, so the handlers installed
  // below are restored before the alternate stack.
  Cleanup restore_altstack([old_stack] {
    EXPECT_THAT(sigaltstack(&old_stack, nullptr), SyscallSucceeds());
  });

  struct sigaction altstack_action = {};
  altstack_action.sa_sigaction = ucontext_altstack_handler;
  sigemptyset(&altstack_action.sa_mask);
  altstack_action.sa_flags = SA_ONSTACK | SA_SIGINFO;
  auto restore_usr1 =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR1, altstack_action));

  struct sigaction nested_action = {};
  nested_action.sa_sigaction = ucontext_nested_handler;
  sigemptyset(&nested_action.sa_mask);
  nested_action.sa_flags = SA_ONSTACK | SA_SIGINFO;
  auto restore_usr2 =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR2, nested_action));

  // (a) A signal delivered on the normal stack to a SA_ONSTACK handler runs
  // on the alternate stack, but its ucontext describes the interrupted
  // (normal) stack, so SS_ONSTACK is clear.
  ucontext_send_nested = 0;
  ucontext_altstack_handler_ran = 0;
  ucontext_altstack_ss_flags = -1;
  ucontext_altstack_sp_on_altstack = 0;
  ASSERT_THAT(tgkill(getpid(), gettid(), SIGUSR1), SyscallSucceeds());
  EXPECT_EQ(ucontext_altstack_handler_ran, 1);
  EXPECT_EQ(ucontext_altstack_sp_on_altstack, 1);
  EXPECT_EQ(ucontext_altstack_ss_flags & SS_ONSTACK, 0);

  // (b) A nested signal delivered while running on the alternate stack
  // interrupts altstack execution and itself runs on the alternate
  // stack. sigaltstack() queried inside the handler reports
  // SS_ONSTACK set, but the handler's ucontext does not:
  // uc_stack.ss_flags has SS_ONSTACK clear, even though the
  // interrupted context was on the alternate stack.
  ucontext_send_nested = 1;
  ucontext_altstack_handler_ran = 0;
  ucontext_nested_handler_ran = 0;
  ucontext_nested_ss_flags = -1;
  ucontext_nested_sp_on_altstack = 0;
  ucontext_nested_sigaltstack_ret = -1;
  ucontext_nested_sigaltstack_ss_flags = -1;
  ASSERT_THAT(tgkill(getpid(), gettid(), SIGUSR1), SyscallSucceeds());
  EXPECT_EQ(ucontext_altstack_handler_ran, 1);
  EXPECT_EQ(ucontext_nested_handler_ran, 1);
  EXPECT_EQ(ucontext_nested_sp_on_altstack, 1);
  EXPECT_EQ(ucontext_nested_ss_flags & SS_ONSTACK, 0);
  EXPECT_EQ(ucontext_nested_sigaltstack_ret, 0);
  EXPECT_NE(ucontext_nested_sigaltstack_ss_flags & SS_ONSTACK, 0);

  // (c) Without SA_ONSTACK, a signal runs on the normal stack even though an
  // alternate stack is installed, and SS_ONSTACK is clear.
  ucontext_send_nested = 0;
  struct sigaction plain_action = {};
  plain_action.sa_sigaction = ucontext_plain_handler;
  sigemptyset(&plain_action.sa_mask);
  plain_action.sa_flags = SA_SIGINFO;
  auto restore_plain_usr1 =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR1, plain_action));
  ucontext_plain_handler_ran = 0;
  ucontext_plain_ss_flags = -1;
  ucontext_plain_sp_on_altstack = 0;
  ASSERT_THAT(tgkill(getpid(), gettid(), SIGUSR1), SyscallSucceeds());
  EXPECT_EQ(ucontext_plain_handler_ran, 1);
  EXPECT_EQ(ucontext_plain_sp_on_altstack, 0);
  EXPECT_EQ(ucontext_plain_ss_flags & SS_ONSTACK, 0);
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
