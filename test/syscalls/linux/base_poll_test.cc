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

#include "test/syscalls/linux/base_poll_test.h"

#include <signal.h>
#include <sys/types.h>
#include <unistd.h>

#include <functional>
#include <future>  // NOLINT: std::promise

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/logging.h"
#include "test/util/proc_util.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

static volatile sig_atomic_t signal_handled = 0;
static void SigAlarmHandler(int, siginfo_t*, void*) { signal_handled = 1; }

BasePollTest::BasePollTest() {
  signal_handled = 0;
  // Register our SIGALRM handler, but save the original so we can restore in
  // the destructor.
  struct sigaction sa = {};
  sa.sa_sigaction = SigAlarmHandler;
  sigfillset(&sa.sa_mask);
  TEST_PCHECK(sigaction(SIGALRM, &sa, &original_alarm_sa_) == 0);
}

BasePollTest::~BasePollTest() {
  TEST_PCHECK(sigaction(SIGALRM, &original_alarm_sa_, nullptr) == 0);
}

void BasePollTest::SignalOnceBlocked(std::function<void()> f) {
  // A save restarts the blocked call, so the signal could arrive while the
  // thread is not blocked.
  const DisableSave ds;
  std::promise<pid_t> tid;
  const auto thread = StartBlockedThread([&] {
    tid.set_value(gettid());
    f();
  });
  EXPECT_THAT(tgkill(getpid(), tid.get_future().get(), SIGALRM),
              SyscallSucceeds());
}

bool BasePollTest::SignalHandled() const { return signal_handled != 0; }

}  // namespace testing
}  // namespace gvisor
