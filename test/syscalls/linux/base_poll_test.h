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

#ifndef GVISOR_TEST_SYSCALLS_BASE_POLL_TEST_H_
#define GVISOR_TEST_SYSCALLS_BASE_POLL_TEST_H_

#include <signal.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <syscall.h>
#include <time.h>
#include <unistd.h>

#include <memory>
#include <string>

#include "gtest/gtest.h"
#include "absl/functional/function_ref.h"
#include "absl/synchronization/mutex.h"
#include "absl/time/time.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/signal_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

// TimerThread is a cancelable timer.
class TimerThread {
 public:
  TimerThread(absl::Time deadline, pid_t tgid, pid_t tid)
      : thread_([=] {
          mu_.lock();
          mu_.AwaitWithDeadline(absl::Condition(&cancel_), deadline);
          if (!cancel_) {
            TEST_PCHECK(tgkill(tgid, tid, SIGALRM) == 0);
          }
          mu_.unlock();
        }) {}

  ~TimerThread() { Cancel(); }

  void Cancel() {
    absl::MutexLock ml(mu_);
    cancel_ = true;
  }

 private:
  mutable absl::Mutex mu_;
  bool cancel_ ABSL_GUARDED_BY(mu_) = false;

  // Must be last to ensure that the destructor for the thread is run before
  // any other member of the object is destroyed.
  ScopedThread thread_;
};

// Base test fixture for poll, select, ppoll, and pselect tests.
//
// This fixture makes use of SIGALRM. The handler is saved in SetUp() and
// restored in TearDown().
class BasePollTest : public ::testing::Test {
 protected:
  BasePollTest();
  ~BasePollTest() override;

  // Sets a timer that will send a signal to the calling thread after
  // `duration`.
  void SetTimer(absl::Duration duration);

  // Returns true if the timer has fired.
  bool TimerFired() const;

  // Stops the pending timer (if any) and clear the "fired" state.
  void ClearTimer();

 private:
  // Thread that implements the timer. If the timer is stopped, timer_ is null.
  //
  // We have to use a thread for this purpose because tests using this fixture
  // expect to be interrupted by the timer signal, but itimers/alarm(2) send
  // thread-group-directed signals, which may be handled by any thread in the
  // test process.
  std::unique_ptr<TimerThread> timer_;

  // The original SIGALRM handler, to restore in destructor.
  struct sigaction original_alarm_sa_;
};

// A clock of a timer fd.
struct TimerClock {
  const char* name;
  clockid_t id;
};

constexpr TimerClock kTimerClocks[] = {
    {
        .name = "Monotonic",
        .id = CLOCK_MONOTONIC,
    },
    {
        .name = "Boottime",
        .id = CLOCK_BOOTTIME,
    },
    {
        .name = "Realtime",
        .id = CLOCK_REALTIME,
    },
};

// Fixture for tests parameterized by the clock of a timer fd.
class TimerClockTest : public ::testing::TestWithParam<TimerClock> {
 public:
  static std::string Name(const ::testing::TestParamInfo<ParamType>& info) {
    return info.param.name;
  }
};

// Many times: arms a timer fd on the given clock to expire after a timeout,
// then calls wait(tfd, timeout) with the timer fd and the same timeout. The
// expiration time is absolute on CLOCK_REALTIME, and relative on other clocks.
// wait waits for the timer fd to become readable, and returns the number of
// ready fds, or -1 and sets errno. The timeout of wait starts after the timer,
// so the timer expires no later than the timeout, and wait must report it. The
// calling thread stays on one CPU: on Linux, timers that are armed on different
// CPUs can expire out of order.
void TimerExpiresAtTimeoutTest(
    clockid_t clock,
    absl::FunctionRef<int(const FileDescriptor& tfd, absl::Duration timeout)>
        wait);

}  // namespace testing
}  // namespace gvisor

#endif  // GVISOR_TEST_SYSCALLS_BASE_POLL_TEST_H_
