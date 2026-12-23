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
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <syscall.h>
#include <time.h>
#include <unistd.h>

#include <memory>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/functional/function_ref.h"
#include "absl/memory/memory.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

static volatile int timer_fired = 0;
static void SigAlarmHandler(int, siginfo_t*, void*) { timer_fired = 1; }

BasePollTest::BasePollTest() {
  // Register our SIGALRM handler, but save the original so we can restore in
  // the destructor.
  struct sigaction sa = {};
  sa.sa_sigaction = SigAlarmHandler;
  sigfillset(&sa.sa_mask);
  TEST_PCHECK(sigaction(SIGALRM, &sa, &original_alarm_sa_) == 0);
}

BasePollTest::~BasePollTest() {
  ClearTimer();
  TEST_PCHECK(sigaction(SIGALRM, &original_alarm_sa_, nullptr) == 0);
}

void BasePollTest::SetTimer(absl::Duration duration) {
  pid_t tgid = getpid();
  pid_t tid = gettid();
  ClearTimer();

  // Create a new timer thread.
  timer_ = std::make_unique<TimerThread>(absl::Now() + duration, tgid, tid);
}

bool BasePollTest::TimerFired() const { return timer_fired; }

void BasePollTest::ClearTimer() {
  timer_.reset();
  timer_fired = 0;
}

void TimerExpiresAtTimeoutTest(
    clockid_t clock,
    absl::FunctionRef<int(const FileDescriptor& tfd, absl::Duration timeout)>
        wait) {
  constexpr int kIterations = 25;
  constexpr absl::Duration kTimeout = absl::Milliseconds(1);
  const bool realtime = clock == CLOCK_REALTIME;
  const DisableSave ds;  // Timing-related.
  const Cleanup unpin = ASSERT_NO_ERRNO_AND_VALUE(PinToCurrentCPU());
  const FileDescriptor tfd(timerfd_create(clock, 0));
  ASSERT_THAT(tfd.get(), SyscallSucceeds());
  for (int i = 0; i < kIterations; i++) {
    struct timespec realtime_start, monotonic_start;
    ASSERT_THAT(clock_gettime(CLOCK_REALTIME, &realtime_start),
                SyscallSucceeds());
    ASSERT_THAT(clock_gettime(CLOCK_MONOTONIC, &monotonic_start),
                SyscallSucceeds());
    const struct itimerspec its = {
        .it_value = realtime
                        ? absl::ToTimespec(
                              absl::TimeFromTimespec(realtime_start) + kTimeout)
                        : absl::ToTimespec(kTimeout),
    };
    ASSERT_THAT(timerfd_settime(tfd.get(), realtime ? TFD_TIMER_ABSTIME : 0,
                                &its, nullptr),
                SyscallSucceeds());
    int ret;
    ASSERT_THAT(ret = wait(tfd, kTimeout), SyscallSucceeds());
    if (ret == 0 && realtime) {
      // CLOCK_REALTIME can go backwards, or advance slower than the clock of
      // the timeout. Then the timer can be due after the timeout. The interval
      // on CLOCK_REALTIME contains the one on CLOCK_MONOTONIC, so it is shorter
      // only in this case.
      struct timespec realtime_end, monotonic_end;
      ASSERT_THAT(clock_gettime(CLOCK_MONOTONIC, &monotonic_end),
                  SyscallSucceeds());
      ASSERT_THAT(clock_gettime(CLOCK_REALTIME, &realtime_end),
                  SyscallSucceeds());
      if (absl::TimeFromTimespec(realtime_end) -
              absl::TimeFromTimespec(realtime_start) <
          absl::TimeFromTimespec(monotonic_end) -
              absl::TimeFromTimespec(monotonic_start)) {
        continue;
      }
    }
    ASSERT_EQ(ret, 1) << "iteration " << i;
  }
}

}  // namespace testing
}  // namespace gvisor
