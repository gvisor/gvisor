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

#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <memory>
#include <set>
#include <tuple>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/flags/flag.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "benchmark/benchmark.h"
#include "test/util/cleanup.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"
#include "test/util/timer_util.h"

ABSL_FLAG(bool, timers_test_sleep, false,
          "If true, sleep forever instead of running tests.");
ABSL_FLAG(bool, timers_test_expect_one_queued_signal, false,
          "If true, exit with status 0 if exactly one SIGRTMIN with si_code "
          "SI_QUEUE and value 42 is pending, and abort otherwise, instead of "
          "running tests.");
ABSL_FLAG(bool, timers_test_expect_no_signal, false,
          "If true, exit with status 0 if no SIGUSR1 is pending and a "
          "SIGUSR1 sent to self is then received, and abort otherwise, instead "
          "of running tests.");

using ::testing::_;
using ::testing::AnyOf;

namespace gvisor {
namespace testing {
namespace {

#ifndef CPUCLOCK_PROF
#define CPUCLOCK_PROF 0
#endif  // CPUCLOCK_PROF

clockid_t ProcessCPUClock(pid_t pid) {
  // Use pid-specific CPUCLOCK_PROF, which is the clock used to enforce
  // RLIMIT_CPU.
  return (~static_cast<clockid_t>(pid) << 3) | CPUCLOCK_PROF;
}

PosixErrorOr<absl::Duration> ProcessCPUTime(pid_t pid) {
  struct timespec ts;
  int ret = clock_gettime(ProcessCPUClock(pid), &ts);
  if (ret < 0) {
    return PosixError(errno, "clock_gettime failed");
  }

  return absl::DurationFromTimespec(ts);
}

void NoopSignalHandler(int signo) {
  TEST_CHECK_MSG(SIGXCPU == signo,
                 "NoopSigHandler did not receive expected signal");
}

void UninstallingSignalHandler(int signo) {
  TEST_CHECK_MSG(SIGXCPU == signo,
                 "UninstallingSignalHandler did not receive expected signal");
  struct sigaction rev_action;
  rev_action.sa_handler = SIG_DFL;
  rev_action.sa_flags = 0;
  sigemptyset(&rev_action.sa_mask);
  sigaction(SIGXCPU, &rev_action, nullptr);
}

TEST(TimerTest, ProcessKilledOnCPUSoftLimit) {
  constexpr absl::Duration kSoftLimit = absl::Seconds(1);
  constexpr absl::Duration kHardLimit = absl::Seconds(3);

  struct rlimit cpu_limits;
  cpu_limits.rlim_cur = absl::ToInt64Seconds(kSoftLimit);
  cpu_limits.rlim_max = absl::ToInt64Seconds(kHardLimit);

  int pid = fork();
  MaybeSave();
  if (pid == 0) {
    TEST_PCHECK(setrlimit(RLIMIT_CPU, &cpu_limits) == 0);
    MaybeSave();
    for (;;) {
      int x = 0;
      benchmark::DoNotOptimize(x);  // Don't optimize this loop away.
    }
  }
  ASSERT_THAT(pid, SyscallSucceeds());
  auto c = Cleanup([pid] {
    int status;
    EXPECT_THAT(waitpid(pid, &status, 0), SyscallSucceedsWithValue(pid));
    EXPECT_TRUE(WIFSIGNALED(status));
    EXPECT_EQ(WTERMSIG(status), SIGXCPU);
  });

  // Wait for the child to exit, but do not reap it. This will allow us to check
  // its CPU usage while it is zombied.
  EXPECT_THAT(waitid(P_PID, pid, nullptr, WEXITED | WNOWAIT),
              SyscallSucceeds());

  // Assert that the child spent 1s of CPU before getting killed.
  //
  // We must be careful to use CPUCLOCK_PROF, the same clock used for RLIMIT_CPU
  // enforcement, to get correct results. Note that this is slightly different
  // from rusage-reported CPU usage:
  //
  // RLIMIT_CPU, CPUCLOCK_PROF use kernel/sched/cputime.c:thread_group_cputime.
  // rusage uses kernel/sched/cputime.c:thread_group_cputime_adjusted.
  absl::Duration cpu = ASSERT_NO_ERRNO_AND_VALUE(ProcessCPUTime(pid));
  EXPECT_GE(cpu, kSoftLimit);

  // Child did not make it to the hard limit.
  //
  // Linux sends SIGXCPU synchronously with CPU tick updates. See
  // kernel/time/timer.c:update_process_times:
  //   => account_process_tick  // update task CPU usage.
  //   => run_posix_cpu_timers  // enforce RLIMIT_CPU, sending signal.
  //
  // Thus, only chance for this to flake is if the system time required to
  // deliver the signal exceeds 2s.
  EXPECT_LT(cpu, kHardLimit);
}

TEST(TimerTest, ProcessPingedRepeatedlyAfterCPUSoftLimit) {
  struct sigaction new_action;
  new_action.sa_handler = UninstallingSignalHandler;
  new_action.sa_flags = 0;
  sigemptyset(&new_action.sa_mask);

  constexpr absl::Duration kSoftLimit = absl::Seconds(1);
  constexpr absl::Duration kHardLimit = absl::Seconds(10);

  struct rlimit cpu_limits;
  cpu_limits.rlim_cur = absl::ToInt64Seconds(kSoftLimit);
  cpu_limits.rlim_max = absl::ToInt64Seconds(kHardLimit);

  int pid = fork();
  MaybeSave();
  if (pid == 0) {
    TEST_PCHECK(sigaction(SIGXCPU, &new_action, nullptr) == 0);
    MaybeSave();
    TEST_PCHECK(setrlimit(RLIMIT_CPU, &cpu_limits) == 0);
    MaybeSave();
    for (;;) {
      int x = 0;
      benchmark::DoNotOptimize(x);  // Don't optimize this loop away.
    }
  }
  ASSERT_THAT(pid, SyscallSucceeds());
  auto c = Cleanup([pid] {
    int status;
    EXPECT_THAT(waitpid(pid, &status, 0), SyscallSucceedsWithValue(pid));
    EXPECT_TRUE(WIFSIGNALED(status));
    EXPECT_EQ(WTERMSIG(status), SIGXCPU);
  });

  // Wait for the child to exit, but do not reap it. This will allow us to check
  // its CPU usage while it is zombied.
  EXPECT_THAT(waitid(P_PID, pid, nullptr, WEXITED | WNOWAIT),
              SyscallSucceeds());

  absl::Duration cpu = ASSERT_NO_ERRNO_AND_VALUE(ProcessCPUTime(pid));
  // Following signals come every CPU second.
  EXPECT_GE(cpu, kSoftLimit + absl::Seconds(1));

  // Child did not make it to the hard limit.
  //
  // As above, should not flake.
  EXPECT_LT(cpu, kHardLimit);
}

TEST(TimerTest, ProcessKilledOnCPUHardLimit) {
  struct sigaction new_action;
  new_action.sa_handler = NoopSignalHandler;
  new_action.sa_flags = 0;
  sigemptyset(&new_action.sa_mask);

  constexpr absl::Duration kSoftLimit = absl::Seconds(1);
  constexpr absl::Duration kHardLimit = absl::Seconds(3);

  struct rlimit cpu_limits;
  cpu_limits.rlim_cur = absl::ToInt64Seconds(kSoftLimit);
  cpu_limits.rlim_max = absl::ToInt64Seconds(kHardLimit);

  int pid = fork();
  MaybeSave();
  if (pid == 0) {
    TEST_PCHECK(sigaction(SIGXCPU, &new_action, nullptr) == 0);
    MaybeSave();
    TEST_PCHECK(setrlimit(RLIMIT_CPU, &cpu_limits) == 0);
    MaybeSave();
    for (;;) {
      int x = 0;
      benchmark::DoNotOptimize(x);  // Don't optimize this loop away.
    }
  }
  ASSERT_THAT(pid, SyscallSucceeds());
  auto c = Cleanup([pid] {
    int status;
    EXPECT_THAT(waitpid(pid, &status, 0), SyscallSucceedsWithValue(pid));
    EXPECT_TRUE(WIFSIGNALED(status));
    EXPECT_EQ(WTERMSIG(status), SIGKILL);
  });

  // Wait for the child to exit, but do not reap it. This will allow us to check
  // its CPU usage while it is zombied.
  EXPECT_THAT(waitid(P_PID, pid, nullptr, WEXITED | WNOWAIT),
              SyscallSucceeds());

  absl::Duration cpu = ASSERT_NO_ERRNO_AND_VALUE(ProcessCPUTime(pid));
  EXPECT_GE(cpu, kHardLimit);
}

TEST(TimerTest, RlimitCpuInheritedAcrossFork) {
  pid_t child_pid = fork();
  MaybeSave();
  if (child_pid == 0) {
    // Ignore SIGXCPU from the RLIMIT_CPU soft limit.
    struct sigaction new_action;
    new_action.sa_handler = NoopSignalHandler;
    new_action.sa_flags = 0;
    sigemptyset(&new_action.sa_mask);
    TEST_PCHECK(sigaction(SIGXCPU, &new_action, nullptr) == 0);

    constexpr int kDelaySeconds = 2;
    struct timespec ts;
    TEST_PCHECK(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) == 0);
    struct rlimit cpu_limits;
    // Set soft limit to 0 to expire immediately. This should cause
    // a SIGXCPU to be sent to the grandchild immediately on fork.
    cpu_limits.rlim_cur = 0;
    // Set hard limit to expire a short time from now. (Since we
    // may not be able to raise RLIMIT_CPU again, this must happen in a
    // disposable child of the test process.)
    // +1 to round up, presuming that ts.tv_nsec > 0.
    cpu_limits.rlim_max = ts.tv_sec + kDelaySeconds + 1;
    TEST_PCHECK(setrlimit(RLIMIT_CPU, &cpu_limits) == 0);
    MaybeSave();

    pid_t grandchild_pid = fork();
    MaybeSave();
    if (grandchild_pid == 0) {
      int pipefd[2];
      TEST_PCHECK(pipe(pipefd) == 0);
      struct pollfd pfd;
      pfd.fd = pipefd[0];
      pfd.events = POLLIN;
      struct timespec timeout;
      timeout.tv_sec = 0;
      timeout.tv_nsec = 1000;

      // Burn CPU.
      uint64_t x = 0;
      for (;;) {
        x++;
        benchmark::DoNotOptimize(x);  // Don't optimize this loop away.
        // Periodically block to ensure that child_pid gets a chance to run and
        // block in waitid().
        // TODO: b/315388929 - remove this
        if (x % 16384 == 0) {
          TEST_PCHECK(RetryEINTR(ppoll)(&pfd, 1, &timeout, nullptr) == 0);
        }
      }
    }
    TEST_PCHECK(grandchild_pid > 0);

    // Wait for the grandchild to exit, but do not reap it. This will allow us
    // to check its CPU usage while it is zombied.
    TEST_PCHECK(waitid(P_PID, grandchild_pid, nullptr, WEXITED | WNOWAIT) == 0);
    MaybeSave();
    TEST_PCHECK(clock_gettime(ProcessCPUClock(grandchild_pid), &ts) == 0);
    TEST_CHECK(ts.tv_sec >= static_cast<long>(cpu_limits.rlim_max));
    // Reap the grandchild and check that it was SIGKILLed by the RLIMIT_CPU
    // hard limit.
    int status;
    TEST_PCHECK(waitpid(grandchild_pid, &status, 0) == grandchild_pid);
    TEST_CHECK(WIFSIGNALED(status) && (WTERMSIG(status) == SIGKILL));
    _exit(0);
  }

  int status;
  ASSERT_THAT(waitpid(child_pid, &status, 0),
              SyscallSucceedsWithValue(child_pid));
  EXPECT_TRUE(WIFEXITED(status) && (WEXITSTATUS(status) == 0))
      << "status = " << status;
}

// See timerfd.cc:TimerSlack() for rationale.
constexpr absl::Duration kTimerSlack = absl::Milliseconds(500);

absl::Duration MonotonicNow() {
  struct timespec ts;
  TEST_PCHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
  return absl::DurationFromTimespec(ts);
}

// Waits until timer has expired at least n times. timer is a CLOCK_MONOTONIC
// timer that was armed before armed_by, with an initial expiration and an
// interval of period. timer_gettime brings the timer's expirations up to date.
// Because the timer was armed no later than armed_by, and now is read before
// timer_gettime, the count of expirations computed below is never more than
// the actual count.
void WaitForExpirations(const IntervalTimer& timer, absl::Duration armed_by,
                        absl::Duration period, int64_t n) {
  for (;;) {
    const absl::Duration now = MonotonicNow();
    const struct itimerspec its = ASSERT_NO_ERRNO_AND_VALUE(timer.Get());
    // The next expiration is the next one after the expirations so far.
    const absl::Duration next = now + absl::DurationFromTimespec(its.it_value);
    absl::Duration rem;
    if (absl::IDivDuration(next - armed_by - period, period, &rem) >= n) {
      return;
    }
    absl::SleepFor(period);
  }
}

// WaitForPendingSignal waits until signo is pending.
void WaitForPendingSignal(int signo) {
  for (;;) {
    sigset_t pending;
    ASSERT_THAT(sigpending(&pending), SyscallSucceeds());
    if (sigismember(&pending, signo)) {
      return;
    }
    absl::SleepFor(absl::Milliseconds(10));
  }
}

// WaitForOneShotExpiration waits until timer, a one-shot timer, has expired.
// The expiration queues the timer's signal.
void WaitForOneShotExpiration(const IntervalTimer& timer) {
  for (;;) {
    const struct itimerspec its = ASSERT_NO_ERRNO_AND_VALUE(timer.Get());
    if (its.it_value.tv_sec == 0 && its.it_value.tv_nsec == 0) {
      return;
    }
    sched_yield();
  }
}

// WaitForOneShotSignal waits until timer, a one-shot timer, has expired, and
// checks that its signal signo is pending.
void WaitForOneShotSignal(const IntervalTimer& timer, int signo) {
  ASSERT_NO_FATAL_FAILURE(WaitForOneShotExpiration(timer));
  sigset_t pending;
  ASSERT_THAT(sigpending(&pending), SyscallSucceeds());
  ASSERT_TRUE(sigismember(&pending, signo));
}

// QueueTimerSignal creates a timer that sends signo as notify specifies, waits
// until its signal is queued, and returns its ID. signo must be blocked.
//
// It is async-signal-safe, so that a forked child can call it.
int QueueTimerSignal(int notify, int signo) {
  struct sigevent sev = {};
  sev.sigev_notify = notify;
  sev.sigev_signo = signo;
  sev.sigev_notify_thread_id = syscall(SYS_gettid);
  int id;
  TEST_PCHECK(syscall(SYS_timer_create, CLOCK_MONOTONIC, &sev, &id) == 0);
  struct itimerspec its = {};
  its.it_value.tv_nsec = 1;
  TEST_PCHECK(syscall(SYS_timer_settime, id, 0, &its, nullptr) == 0);
  for (;;) {
    TEST_PCHECK(syscall(SYS_timer_gettime, id, &its) == 0);
    if (its.it_value.tv_sec == 0 && its.it_value.tv_nsec == 0) {
      return id;
    }
    sched_yield();
  }
}

// DequeueDropsChangedTimerSignal returns true if a timer's queued signal is
// dropped when it is dequeued after the timer was changed or deleted. Linux
// 6.13 and later drop the signal. Earlier versions deliver it.
PosixErrorOr<bool> DequeueDropsChangedTimerSignal() {
  if (IsRunningOnGvisor()) {
    return true;
  }
  ASSIGN_OR_RETURN_ERRNO(const KernelVersion version, GetKernelVersion());
  return version.major > 6 || (version.major == 6 && version.minor >= 13);
}

TEST(IntervalTimerTest, IsInitiallyStopped) {
  struct sigevent sev = {};
  sev.sigev_notify = SIGEV_NONE;
  const auto timer =
      ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));
  const struct itimerspec its = ASSERT_NO_ERRNO_AND_VALUE(timer.Get());
  EXPECT_EQ(0, its.it_value.tv_sec);
  EXPECT_EQ(0, its.it_value.tv_nsec);
}

// Kernel can create multiple timers without issue.
//
// Regression test for gvisor.dev/issue/1738.
TEST(IntervalTimerTest, MultipleTimers) {
  struct sigevent sev = {};
  sev.sigev_notify = SIGEV_NONE;
  const auto timer1 =
      ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));
  const auto timer2 =
      ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));
}

TEST(IntervalTimerTest, SingleShotSilent) {
  struct sigevent sev = {};
  sev.sigev_notify = SIGEV_NONE;
  const auto timer =
      ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));

  constexpr absl::Duration kDelay = absl::Seconds(1);
  struct itimerspec its = {};
  its.it_value = absl::ToTimespec(kDelay);
  ASSERT_NO_ERRNO(timer.Set(0, its));

  // The timer should count down to 0 and stop since the interval is zero. No
  // overruns should be counted.
  absl::SleepFor(kDelay + kTimerSlack);
  its = ASSERT_NO_ERRNO_AND_VALUE(timer.Get());
  EXPECT_EQ(0, its.it_value.tv_sec);
  EXPECT_EQ(0, its.it_value.tv_nsec);
  EXPECT_THAT(timer.Overruns(), IsPosixErrorOkAndHolds(0));
}

TEST(IntervalTimerTest, PeriodicSilent) {
  struct sigevent sev = {};
  sev.sigev_notify = SIGEV_NONE;
  const auto timer =
      ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));

  constexpr absl::Duration kPeriod = absl::Seconds(1);
  struct itimerspec its = {};
  its.it_value = its.it_interval = absl::ToTimespec(kPeriod);
  ASSERT_NO_ERRNO(timer.Set(0, its));

  absl::SleepFor(kPeriod * 3 + kTimerSlack);

  // The timer should still be running.
  its = ASSERT_NO_ERRNO_AND_VALUE(timer.Get());
  EXPECT_TRUE(its.it_value.tv_nsec != 0 || its.it_value.tv_sec != 0);

  // Timer expirations are not counted as overruns under SIGEV_NONE.
  EXPECT_THAT(timer.Overruns(), IsPosixErrorOkAndHolds(0));
}

std::atomic<int> counted_signals;

void IntervalTimerCountingSignalHandler(int sig, siginfo_t* info,
                                        void* ucontext) {
  counted_signals.fetch_add(1 + info->si_overrun);
}

TEST(IntervalTimerTest, PeriodicGroupDirectedSignal) {
  constexpr int kSigno = SIGUSR1;
  constexpr int kSigvalue = 42;

  // Install our signal handler.
  counted_signals.store(0);
  struct sigaction sa = {};
  sa.sa_sigaction = IntervalTimerCountingSignalHandler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO;
  const auto scoped_sigaction =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(kSigno, sa));

  // Ensure that kSigno is unblocked on at least one thread.
  const auto scoped_sigmask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_UNBLOCK, kSigno));

  struct sigevent sev = {};
  sev.sigev_notify = SIGEV_SIGNAL;
  sev.sigev_signo = kSigno;
  sev.sigev_value.sival_int = kSigvalue;
  auto timer = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));

  constexpr absl::Duration kPeriod = absl::Seconds(1);
  constexpr int kCycles = 3;
  struct itimerspec its = {};
  its.it_value = its.it_interval = absl::ToTimespec(kPeriod);
  ASSERT_NO_ERRNO(timer.Set(0, its));

  while (counted_signals.load() < kCycles) {
    absl::SleepFor(kPeriod);
  }
}

TEST(IntervalTimerTest, PeriodicThreadDirectedSignal) {
  constexpr int kSigno = SIGUSR1;
  constexpr int kSigvalue = 42;

  // Block kSigno so that we can accumulate overruns.
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, kSigno);
  const auto scoped_sigmask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, mask));

  struct sigevent sev = {};
  sev.sigev_notify = SIGEV_THREAD_ID;
  sev.sigev_signo = kSigno;
  sev.sigev_value.sival_int = kSigvalue;
  sev.sigev_notify_thread_id = gettid();
  auto timer = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));

  constexpr absl::Duration kPeriod = absl::Seconds(1);
  constexpr int kCycles = 3;
  struct itimerspec its = {};
  its.it_value = its.it_interval = absl::ToTimespec(kPeriod);
  ASSERT_NO_ERRNO(timer.Set(0, its));
  const absl::Duration armed_by = MonotonicNow();
  ASSERT_NO_FATAL_FAILURE(
      WaitForExpirations(timer, armed_by, kPeriod, kCycles));

  // At least kCycles expirations have occurred, resulting in kCycles-1
  // overruns (the first expiration sent the signal successfully).
  siginfo_t si;
  struct timespec zero_ts = absl::ToTimespec(absl::ZeroDuration());
  ASSERT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallSucceedsWithValue(kSigno));
  EXPECT_EQ(si.si_signo, kSigno);
  EXPECT_EQ(si.si_code, SI_TIMER);
  EXPECT_EQ(si.si_timerid, timer.get());
  EXPECT_GE(si.si_overrun, kCycles - 1);
  EXPECT_EQ(si.si_int, kSigvalue);

  // Kill the timer, then drain any additional signal it may have enqueued. We
  // can't do this before the preceding sigtimedwait because stopping or
  // deleting the timer drops the signal or resets its si_overrun to 0.
  timer.reset();
  sigtimedwait(&mask, &si, &zero_ts);
}

// A relative CLOCK_REALTIME timer measures its duration with CLOCK_MONOTONIC,
// so that changes to the realtime clock, such as when the sandbox is
// checkpointed and restored while the timer is armed, do not affect it.
TEST(IntervalTimerTest, RelativeClockRealtimeMeasuresMonotonicTime) {
  constexpr int kSigno = SIGUSR1;
  constexpr absl::Duration kDelay = absl::Seconds(2);

  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, kSigno);
  const auto scoped_sigmask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, mask));

  struct sigevent sev = {};
  sev.sigev_notify = SIGEV_THREAD_ID;
  sev.sigev_signo = kSigno;
  sev.sigev_notify_thread_id = gettid();
  auto timer = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_REALTIME, sev));

  struct timespec before, after;
  ASSERT_THAT(clock_gettime(CLOCK_MONOTONIC, &before), SyscallSucceeds());
  struct itimerspec its = {};
  its.it_value = absl::ToTimespec(kDelay);
  // This also checkpoints and restores while the timer is armed, if
  // save/restore is enabled.
  ASSERT_NO_ERRNO(timer.Set(0, its));

  siginfo_t si;
  ASSERT_THAT(RetryEINTR(sigwaitinfo)(&mask, &si),
              SyscallSucceedsWithValue(kSigno));
  ASSERT_THAT(clock_gettime(CLOCK_MONOTONIC, &after), SyscallSucceeds());
  EXPECT_EQ(si.si_code, SI_TIMER);
  EXPECT_GE(absl::TimeFromTimespec(after) - absl::TimeFromTimespec(before),
            kDelay);
}

TEST(IntervalTimerTest, OtherThreadGroup) {
  constexpr int kSigno = SIGUSR1;

  // Create a subprocess that does nothing until killed.
  pid_t child_pid;
  const auto sp = ASSERT_NO_ERRNO_AND_VALUE(ForkAndExec(
      "/proc/self/exe", ExecveArray({"timers", "--timers_test_sleep"}),
      ExecveArray(), &child_pid, nullptr));

  // Verify that we can't create a timer that would send signals to it.
  struct sigevent sev = {};
  sev.sigev_notify = SIGEV_THREAD_ID;
  sev.sigev_signo = kSigno;
  sev.sigev_notify_thread_id = child_pid;
  EXPECT_THAT(TimerCreate(CLOCK_MONOTONIC, sev), PosixErrorIs(EINVAL, _));
}

TEST(IntervalTimerTest, RealTimeSignalsAreNotDuplicated) {
  const int kSigno = SIGRTMIN;
  constexpr int kSigvalue = 42;

  // Block signo so that we can accumulate overruns.
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, kSigno);
  const auto scoped_sigmask = ScopedSignalMask(SIG_BLOCK, mask);

  struct sigevent sev = {};
  sev.sigev_notify = SIGEV_THREAD_ID;
  sev.sigev_signo = kSigno;
  sev.sigev_value.sival_int = kSigvalue;
  sev.sigev_notify_thread_id = gettid();
  const auto timer =
      ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));

  constexpr absl::Duration kPeriod = absl::Seconds(1);
  constexpr int kCycles = 3;
  struct itimerspec its = {};
  its.it_value = its.it_interval = absl::ToTimespec(kPeriod);
  ASSERT_NO_ERRNO(timer.Set(0, its));
  const absl::Duration armed_by = MonotonicNow();
  ASSERT_NO_FATAL_FAILURE(
      WaitForExpirations(timer, armed_by, kPeriod, kCycles));

  struct timespec zero_ts = absl::ToTimespec(absl::ZeroDuration());
  siginfo_t si;
  ASSERT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallSucceedsWithValue(kSigno));
  EXPECT_EQ(si.si_signo, kSigno);
  EXPECT_EQ(si.si_code, SI_TIMER);
  EXPECT_EQ(si.si_timerid, timer.get());
  // More expirations can occur before sigtimedwait, so the count has only a
  // lower bound. A timer that queued a signal for each expiration would report
  // si_overrun 0 here.
  EXPECT_GE(si.si_overrun, kCycles - 1);
  EXPECT_EQ(si.si_int, kSigvalue);

  // Stop the timer after it queues its signal again.
  ASSERT_NO_FATAL_FAILURE(WaitForPendingSignal(kSigno));
  its.it_value = its.it_interval = zero_ts;
  ASSERT_NO_ERRNO(timer.Set(0, its));

  if (!ASSERT_NO_ERRNO_AND_VALUE(DequeueDropsChangedTimerSignal())) {
    // The dequeue delivers the signal that the timer queued before it stopped.
    ASSERT_THAT(sigtimedwait(&mask, &si, &zero_ts),
                SyscallSucceedsWithValue(kSigno));
    EXPECT_EQ(si.si_code, SI_TIMER);
    EXPECT_EQ(si.si_timerid, timer.get());
  }

  // The timer queued only a single signal, even though the kernel supports
  // queueing of multiple RT signals.
  EXPECT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallFailsWithErrno(EAGAIN));
}

// How a test changes a timer after the timer's signal is queued.
enum class TimerChange { kDisarm, kRearm, kDelete };

// ApplyChange applies change to timer.
void ApplyChange(IntervalTimer& timer, TimerChange change) {
  struct itimerspec its = {};
  switch (change) {
    case TimerChange::kDisarm:
      ASSERT_NO_ERRNO(timer.Set(0, its));
      return;
    case TimerChange::kRearm:
      its.it_value.tv_sec = 1000;
      ASSERT_NO_ERRNO(timer.Set(0, its));
      return;
    case TimerChange::kDelete:
      timer.reset();
      return;
  }
}

// TimerChangeTest skips where the dequeue delivers a changed timer's signal.
class TimerChangeTest
    : public ::testing::TestWithParam<std::tuple<TimerChange, int>> {
 protected:
  void SetUp() override {
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(DequeueDropsChangedTimerSignal()));
  }

  TimerChange change() const { return std::get<0>(GetParam()); }
  int notify() const { return std::get<1>(GetParam()); }
};

// PendingTimerSignalTest sets up a timer whose signal is queued.
class PendingTimerSignalTest : public TimerChangeTest {
 protected:
  static constexpr int kSigno = SIGUSR1;

  void SetUp() override {
    ASSERT_NO_FATAL_FAILURE(TimerChangeTest::SetUp());
    if (IsSkipped()) {
      return;
    }
    sigemptyset(&mask_);
    sigaddset(&mask_, kSigno);
    scoped_sigmask_ = std::make_unique<Cleanup>(
        ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, mask_)));

    struct sigevent sev = {};
    sev.sigev_notify = notify();
    sev.sigev_signo = kSigno;
    sev.sigev_notify_thread_id = gettid();
    timer_ = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));
    struct itimerspec its = {};
    its.it_value.tv_nsec = 1;
    ASSERT_NO_ERRNO(timer_.Set(0, its));
    ASSERT_NO_FATAL_FAILURE(WaitForOneShotSignal(timer_, kSigno));
  }

  bool SignalPending() {
    sigset_t pending;
    TEST_PCHECK(sigpending(&pending) == 0);
    return sigismember(&pending, kSigno);
  }

  sigset_t mask_;
  std::unique_ptr<Cleanup> scoped_sigmask_;
  IntervalTimer timer_;
};

// The signal stays pending until a dequeue drops it.
TEST_P(PendingTimerSignalTest, DequeueDropsSignal) {
  ASSERT_NO_FATAL_FAILURE(ApplyChange(timer_, change()));
  EXPECT_TRUE(SignalPending());

  struct timespec zero_ts = {};
  siginfo_t si;
  EXPECT_THAT(sigtimedwait(&mask_, &si, &zero_ts),
              SyscallFailsWithErrno(EAGAIN));
  EXPECT_FALSE(SignalPending());
}

// A standard signal sent while the timer's signal is pending is merged into it,
// and the dequeue drops both.
TEST_P(PendingTimerSignalTest, MergedSignalIsDropped) {
  ASSERT_NO_FATAL_FAILURE(ApplyChange(timer_, change()));
  if (notify() == SIGEV_THREAD_ID) {
    ASSERT_THAT(tgkill(getpid(), gettid(), kSigno), SyscallSucceeds());
  } else {
    ASSERT_THAT(kill(getpid(), kSigno), SyscallSucceeds());
  }

  struct timespec zero_ts = {};
  siginfo_t si;
  EXPECT_THAT(sigtimedwait(&mask_, &si, &zero_ts),
              SyscallFailsWithErrno(EAGAIN));
}

// The dequeue drops only the timer's signal, not other queued signals with the
// same number.
TEST_P(TimerChangeTest, DequeueKeepsOtherSignals) {
  // Use a realtime signal, so that the queue holds both signals.
  const int signo = SIGRTMIN;
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, signo);
  const auto scoped_sigmask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, mask));

  struct sigevent sev = {};
  sev.sigev_notify = notify();
  sev.sigev_signo = signo;
  sev.sigev_notify_thread_id = gettid();
  auto timer = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));
  struct itimerspec its = {};
  its.it_value.tv_nsec = 1;
  ASSERT_NO_ERRNO(timer.Set(0, its));
  ASSERT_NO_FATAL_FAILURE(WaitForOneShotSignal(timer, signo));

  // Queue a second signal behind the timer's signal, in the same queue.
  constexpr int kSigvalue = 42;
  siginfo_t uinfo = {};
  uinfo.si_signo = signo;
  uinfo.si_code = SI_QUEUE;
  uinfo.si_pid = getpid();
  uinfo.si_uid = getuid();
  uinfo.si_value.sival_int = kSigvalue;
  if (notify() == SIGEV_THREAD_ID) {
    ASSERT_THAT(
        syscall(SYS_rt_tgsigqueueinfo, getpid(), gettid(), signo, &uinfo),
        SyscallSucceeds());
  } else {
    ASSERT_THAT(syscall(SYS_rt_sigqueueinfo, getpid(), signo, &uinfo),
                SyscallSucceeds());
  }

  ASSERT_NO_FATAL_FAILURE(ApplyChange(timer, change()));

  struct timespec zero_ts = {};
  siginfo_t si;
  ASSERT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallSucceedsWithValue(signo));
  EXPECT_EQ(si.si_code, SI_QUEUE);
  EXPECT_EQ(si.si_value.sival_int, kSigvalue);
  EXPECT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallFailsWithErrno(EAGAIN));
}

// A dropped signal does not take the place of another timer's signal.
TEST_P(TimerChangeTest, DequeueKeepsOtherTimerSignal) {
  // Use a standard signal, so that a queue that holds a signal from each
  // timer is not merely the realtime queue at work.
  const int signo = SIGUSR1;
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, signo);
  const auto scoped_sigmask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, mask));

  struct sigevent sev = {};
  sev.sigev_notify = notify();
  sev.sigev_signo = signo;
  sev.sigev_notify_thread_id = gettid();
  auto changed = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));
  auto other = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));
  const int other_id = other.get();
  struct itimerspec its = {};
  its.it_value.tv_nsec = 1;
  ASSERT_NO_ERRNO(changed.Set(0, its));
  ASSERT_NO_FATAL_FAILURE(WaitForOneShotSignal(changed, signo));
  ASSERT_NO_FATAL_FAILURE(ApplyChange(changed, change()));

  // The other timer's signal arrives while the dropped signal is queued.
  ASSERT_NO_ERRNO(other.Set(0, its));
  ASSERT_NO_FATAL_FAILURE(WaitForOneShotExpiration(other));

  struct timespec zero_ts = {};
  siginfo_t si;
  ASSERT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallSucceedsWithValue(signo));
  EXPECT_EQ(si.si_code, SI_TIMER);
  EXPECT_EQ(si.si_timerid, other_id);
  EXPECT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallFailsWithErrno(EAGAIN));
}

// A dropped signal queued after another timer's signal keeps the signal
// pending after the other timer's signal is dequeued.
TEST_P(TimerChangeTest, LaterDroppedSignalStaysPending) {
  const int signo = SIGUSR1;
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, signo);
  const auto scoped_sigmask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, mask));

  struct sigevent sev = {};
  sev.sigev_notify = notify();
  sev.sigev_signo = signo;
  sev.sigev_notify_thread_id = gettid();
  auto first = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));
  auto changed = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));
  const int first_id = first.get();
  struct itimerspec its = {};
  its.it_value.tv_nsec = 1;
  ASSERT_NO_ERRNO(first.Set(0, its));
  ASSERT_NO_FATAL_FAILURE(WaitForOneShotExpiration(first));
  ASSERT_NO_ERRNO(changed.Set(0, its));
  ASSERT_NO_FATAL_FAILURE(WaitForOneShotExpiration(changed));
  ASSERT_NO_FATAL_FAILURE(ApplyChange(changed, change()));

  struct timespec zero_ts = {};
  siginfo_t si;
  ASSERT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallSucceedsWithValue(signo));
  EXPECT_EQ(si.si_code, SI_TIMER);
  EXPECT_EQ(si.si_timerid, first_id);

  sigset_t pending;
  ASSERT_THAT(sigpending(&pending), SyscallSucceeds());
  EXPECT_TRUE(sigismember(&pending, signo));

  // A standard signal sent now is merged into the dropped signal.
  if (notify() == SIGEV_THREAD_ID) {
    ASSERT_THAT(tgkill(getpid(), gettid(), signo), SyscallSucceeds());
  } else {
    ASSERT_THAT(kill(getpid(), signo), SyscallSucceeds());
  }
  EXPECT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallFailsWithErrno(EAGAIN));
  ASSERT_THAT(sigpending(&pending), SyscallSucceeds());
  EXPECT_FALSE(sigismember(&pending, signo));
}

// Each timer queues its own signal, even for a standard signal.
class TimerStandardSignalTest : public ::testing::TestWithParam<int> {};

TEST_P(TimerStandardSignalTest, TimersQueueSameSignal) {
  const int signo = SIGUSR1;
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, signo);
  const auto scoped_sigmask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, mask));

  struct sigevent sev = {};
  sev.sigev_notify = GetParam();
  sev.sigev_signo = signo;
  sev.sigev_notify_thread_id = gettid();
  auto first = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));
  auto second = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));
  struct itimerspec its = {};
  its.it_value.tv_nsec = 1;
  ASSERT_NO_ERRNO(first.Set(0, its));
  ASSERT_NO_ERRNO(second.Set(0, its));
  // Both signals must be queued before the first dequeue, or a queue with room
  // for one signal would be enough.
  ASSERT_NO_FATAL_FAILURE(WaitForOneShotExpiration(first));
  ASSERT_NO_FATAL_FAILURE(WaitForOneShotExpiration(second));

  struct timespec zero_ts = {};
  std::set<int> ids;
  for (int i = 0; i < 2; i++) {
    siginfo_t si;
    ASSERT_THAT(sigtimedwait(&mask, &si, &zero_ts),
                SyscallSucceedsWithValue(signo));
    EXPECT_EQ(si.si_code, SI_TIMER);
    ids.insert(si.si_timerid);
  }
  EXPECT_EQ(ids, (std::set<int>{first.get(), second.get()}));

  siginfo_t si;
  EXPECT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallFailsWithErrno(EAGAIN));
}

INSTANTIATE_TEST_SUITE_P(All, TimerStandardSignalTest,
                         ::testing::Values(SIGEV_THREAD_ID, SIGEV_SIGNAL));

INSTANTIATE_TEST_SUITE_P(
    All, TimerChangeTest,
    ::testing::Combine(::testing::Values(TimerChange::kDisarm,
                                         TimerChange::kRearm,
                                         TimerChange::kDelete),
                       ::testing::Values(SIGEV_THREAD_ID, SIGEV_SIGNAL)));

INSTANTIATE_TEST_SUITE_P(
    All, PendingTimerSignalTest,
    ::testing::Combine(::testing::Values(TimerChange::kDisarm,
                                         TimerChange::kRearm,
                                         TimerChange::kDelete),
                       ::testing::Values(SIGEV_THREAD_ID, SIGEV_SIGNAL)));

class RearmedTimerSignalTest : public PendingTimerSignalTest {};

// An expiration after a change makes the pending signal describe the new
// setting, so the dequeue delivers it once.
TEST_P(RearmedTimerSignalTest, ExpirationRestoresSignal) {
  ASSERT_NO_FATAL_FAILURE(ApplyChange(timer_, change()));
  struct itimerspec its = {};
  its.it_value.tv_nsec = 1;
  ASSERT_NO_ERRNO(timer_.Set(0, its));
  ASSERT_NO_FATAL_FAILURE(WaitForOneShotExpiration(timer_));

  struct timespec zero_ts = {};
  siginfo_t si;
  ASSERT_THAT(sigtimedwait(&mask_, &si, &zero_ts),
              SyscallSucceedsWithValue(kSigno));
  EXPECT_EQ(si.si_code, SI_TIMER);
  EXPECT_EQ(si.si_timerid, timer_.get());
  EXPECT_EQ(si.si_overrun, 0);
  EXPECT_THAT(sigtimedwait(&mask_, &si, &zero_ts),
              SyscallFailsWithErrno(EAGAIN));
}

INSTANTIATE_TEST_SUITE_P(
    All, RearmedTimerSignalTest,
    ::testing::Combine(::testing::Values(TimerChange::kDisarm,
                                         TimerChange::kRearm),
                       ::testing::Values(SIGEV_THREAD_ID, SIGEV_SIGNAL)));

class ExecTimerSignalTest : public ::testing::TestWithParam<int> {};

// execve deletes the process's timers, and the new image receives no signal
// that they queued.
TEST_P(ExecTimerSignalTest, ExecDropsSignal) {
  const int notify = GetParam();
  pid_t child;
  int execve_errno;
  auto kill_child = ASSERT_NO_ERRNO_AND_VALUE(ForkAndExec(
      "/proc/self/exe",
      ExecveArray({"timers", "--timers_test_expect_no_signal"}), ExecveArray(),
      [notify] {
        // The signal mask is kept across execve.
        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, SIGUSR1);
        TEST_PCHECK(sigprocmask(SIG_BLOCK, &mask, nullptr) == 0);
        QueueTimerSignal(notify, SIGUSR1);
      },
      &child, &execve_errno));
  ASSERT_EQ(execve_errno, 0);

  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  kill_child.Release();
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

INSTANTIATE_TEST_SUITE_P(All, ExecTimerSignalTest,
                         ::testing::Values(SIGEV_THREAD_ID, SIGEV_SIGNAL));

// The dequeue that drops the timer's signal returns the next pending
// signal with a different number.
TEST_P(TimerChangeTest, DequeueReturnsHigherSignal) {
  const int signo = SIGRTMIN;
  const int other = SIGRTMIN + 1;
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, signo);
  sigaddset(&mask, other);
  const auto scoped_sigmask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, mask));

  struct sigevent sev = {};
  sev.sigev_notify = notify();
  sev.sigev_signo = signo;
  sev.sigev_notify_thread_id = gettid();
  auto timer = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));
  struct itimerspec its = {};
  its.it_value.tv_nsec = 1;
  ASSERT_NO_ERRNO(timer.Set(0, its));
  ASSERT_NO_FATAL_FAILURE(WaitForOneShotSignal(timer, signo));
  if (notify() == SIGEV_THREAD_ID) {
    ASSERT_THAT(tgkill(getpid(), gettid(), other), SyscallSucceeds());
  } else {
    ASSERT_THAT(kill(getpid(), other), SyscallSucceeds());
  }
  ASSERT_NO_FATAL_FAILURE(ApplyChange(timer, change()));

  struct timespec zero_ts = {};
  siginfo_t si;
  ASSERT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallSucceedsWithValue(other));
  EXPECT_NE(si.si_code, SI_TIMER);
  EXPECT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallFailsWithErrno(EAGAIN));
}

// A signal with the same number in the other queue (thread vs.
// process) is delivered.
TEST_P(PendingTimerSignalTest, OtherQueueSignalIsDelivered) {
  ASSERT_NO_FATAL_FAILURE(ApplyChange(timer_, change()));
  if (notify() == SIGEV_THREAD_ID) {
    ASSERT_THAT(kill(getpid(), kSigno), SyscallSucceeds());
  } else {
    ASSERT_THAT(tgkill(getpid(), gettid(), kSigno), SyscallSucceeds());
  }
  struct timespec zero_ts = {};
  siginfo_t si;
  ASSERT_THAT(sigtimedwait(&mask_, &si, &zero_ts),
              SyscallSucceedsWithValue(kSigno));
  EXPECT_NE(si.si_code, SI_TIMER);
  EXPECT_THAT(sigtimedwait(&mask_, &si, &zero_ts),
              SyscallFailsWithErrno(EAGAIN));
}

std::atomic<int> handler_calls;

// Unblocking the signal does not run its handler.
TEST_P(PendingTimerSignalTest, UnblockDoesNotRunHandler) {
  handler_calls = 0;
  struct sigaction sa = {};
  sa.sa_handler = +[](int) { handler_calls++; };
  const auto scoped_sa = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(kSigno, sa));
  ASSERT_NO_FATAL_FAILURE(ApplyChange(timer_, change()));
  ASSERT_THAT(sigprocmask(SIG_UNBLOCK, &mask_, nullptr), SyscallSucceeds());
  EXPECT_EQ(handler_calls, 0);
  EXPECT_FALSE(SignalPending());
}

// Unblocking the signal with its default (terminating) action does
// not terminate the process.
TEST_P(TimerChangeTest, UnblockDoesNotTerminate) {
  const int notify_value = notify();
  const TimerChange change_value = change();
  const int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([=] {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    TEST_PCHECK(sigprocmask(SIG_BLOCK, &mask, nullptr) == 0);
    const int id = QueueTimerSignal(notify_value, SIGUSR1);
    struct itimerspec change_its = {};
    switch (change_value) {
      case TimerChange::kDisarm:
        TEST_PCHECK(syscall(SYS_timer_settime, id, 0, &change_its, nullptr) ==
                    0);
        break;
      case TimerChange::kRearm:
        change_its.it_value.tv_sec = 1000;
        TEST_PCHECK(syscall(SYS_timer_settime, id, 0, &change_its, nullptr) ==
                    0);
        break;
      case TimerChange::kDelete:
        TEST_PCHECK(syscall(SYS_timer_delete, id) == 0);
        break;
    }
    TEST_PCHECK(sigprocmask(SIG_UNBLOCK, &mask, nullptr) == 0);
    _exit(0);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

// After the dequeue drops the signal, the timer can queue a new one.
TEST_P(RearmedTimerSignalTest, TimerSignalsAgainAfterDrop) {
  ASSERT_NO_FATAL_FAILURE(ApplyChange(timer_, change()));
  struct timespec zero_ts = {};
  siginfo_t si;
  ASSERT_THAT(sigtimedwait(&mask_, &si, &zero_ts),
              SyscallFailsWithErrno(EAGAIN));

  struct itimerspec its = {};
  its.it_value.tv_nsec = 1;
  ASSERT_NO_ERRNO(timer_.Set(0, its));
  ASSERT_NO_FATAL_FAILURE(WaitForOneShotExpiration(timer_));
  ASSERT_THAT(sigtimedwait(&mask_, &si, &zero_ts),
              SyscallSucceedsWithValue(kSigno));
  EXPECT_EQ(si.si_code, SI_TIMER);
  EXPECT_EQ(si.si_timerid, timer_.get());
  EXPECT_EQ(si.si_overrun, 0);
}

// ExpiredPeriodicSetting returns a TIMER_ABSTIME setting whose first expiration
// is 10 intervals in the past, so that it has expired 11 times when it is set.
PosixErrorOr<struct itimerspec> ExpiredPeriodicSetting() {
  constexpr absl::Duration kInterval = absl::Milliseconds(1);
  const absl::Duration value = MonotonicNow() - 10 * kInterval;
  // A zero it_value would disarm the timer.
  if (value <= absl::ZeroDuration()) {
    return PosixError(EINVAL, "CLOCK_MONOTONIC is less than 10 intervals");
  }
  return itimerspec{
      .it_interval = absl::ToTimespec(kInterval),
      .it_value = absl::ToTimespec(value),
  };
}

// An expiration of a re-armed periodic timer whose earlier signal is
// still pending counts the new setting's overruns.
TEST_P(RearmedTimerSignalTest, ExpirationCountsNewOverruns) {
  ASSERT_NO_FATAL_FAILURE(ApplyChange(timer_, change()));
  const struct itimerspec its =
      ASSERT_NO_ERRNO_AND_VALUE(ExpiredPeriodicSetting());
  ASSERT_NO_ERRNO(timer_.Set(TIMER_ABSTIME, its));

  // Either the pending signal now describes the new setting, or the dequeue
  // drops it and waits for the next one; both report the same overruns.
  siginfo_t si;
  ASSERT_THAT(RetryEINTR(sigtimedwait)(&mask_, &si, nullptr),
              SyscallSucceedsWithValue(kSigno));
  EXPECT_EQ(si.si_code, SI_TIMER);
  EXPECT_GE(si.si_overrun, 10);
  EXPECT_THAT(syscall(SYS_timer_getoverrun, timer_.get()),
              SyscallSucceedsWithValue(si.si_overrun));
}

// The overruns of an earlier setting do not count for the new one.
TEST_P(RearmedTimerSignalTest, ExpirationDropsOldOverruns) {
  const struct itimerspec periodic =
      ASSERT_NO_ERRNO_AND_VALUE(ExpiredPeriodicSetting());
  ASSERT_NO_ERRNO(timer_.Set(TIMER_ABSTIME, periodic));
  ASSERT_NO_FATAL_FAILURE(ApplyChange(timer_, change()));

  struct itimerspec its = {};
  its.it_value.tv_nsec = 1;
  ASSERT_NO_ERRNO(timer_.Set(0, its));
  ASSERT_NO_FATAL_FAILURE(WaitForOneShotExpiration(timer_));

  struct timespec zero_ts = {};
  siginfo_t si;
  ASSERT_THAT(sigtimedwait(&mask_, &si, &zero_ts),
              SyscallSucceedsWithValue(kSigno));
  EXPECT_EQ(si.si_code, SI_TIMER);
  EXPECT_EQ(si.si_overrun, 0);
}

// execve removes the signals that timers queued before and after another signal
// with the same number, and keeps the other signal.
TEST_P(ExecTimerSignalTest, ExecKeepsOtherSignals) {
  const int notify = GetParam();
  const int signo = SIGRTMIN;
  pid_t child;
  int execve_errno;
  auto kill_child = ASSERT_NO_ERRNO_AND_VALUE(ForkAndExec(
      "/proc/self/exe",
      ExecveArray({"timers", "--timers_test_expect_one_queued_signal"}),
      ExecveArray(),
      [notify, signo] {
        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, signo);
        TEST_PCHECK(sigprocmask(SIG_BLOCK, &mask, nullptr) == 0);
        QueueTimerSignal(notify, signo);
        siginfo_t uinfo = {};
        uinfo.si_signo = signo;
        uinfo.si_code = SI_QUEUE;
        uinfo.si_pid = getpid();
        uinfo.si_uid = getuid();
        uinfo.si_value.sival_int = 42;
        if (notify == SIGEV_THREAD_ID) {
          TEST_PCHECK(syscall(SYS_rt_tgsigqueueinfo, getpid(),
                              syscall(SYS_gettid), signo, &uinfo) == 0);
        } else {
          TEST_PCHECK(syscall(SYS_rt_sigqueueinfo, getpid(), signo, &uinfo) ==
                      0);
        }
        QueueTimerSignal(notify, signo);
        QueueTimerSignal(notify, signo);
      },
      &child, &execve_errno));
  ASSERT_EQ(execve_errno, 0);
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  kill_child.Release();
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

TEST(IntervalTimerTest, AlreadyPendingSignal) {
  constexpr int kSigno = SIGUSR1;
  constexpr int kSigvalue = 42;

  // Block kSigno so that we can accumulate overruns.
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, kSigno);
  const auto scoped_sigmask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, mask));

  // Send ourselves a signal. The timer queues its own signal behind it.
  ASSERT_THAT(tgkill(getpid(), gettid(), kSigno), SyscallSucceeds());

  struct sigevent sev = {};
  sev.sigev_notify = SIGEV_THREAD_ID;
  sev.sigev_signo = kSigno;
  sev.sigev_value.sival_int = kSigvalue;
  sev.sigev_notify_thread_id = gettid();
  auto timer = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));

  constexpr absl::Duration kPeriod = absl::Seconds(1);
  constexpr int kCycles = 3;
  struct itimerspec its = {};
  its.it_value = its.it_interval = absl::ToTimespec(kPeriod);
  ASSERT_NO_ERRNO(timer.Set(0, its));
  const absl::Duration armed_by = MonotonicNow();
  ASSERT_NO_FATAL_FAILURE(
      WaitForExpirations(timer, armed_by, kPeriod, kCycles));

  // Dequeue the first signal, which we sent to ourselves with tgkill.
  siginfo_t si;
  struct timespec zero_ts = absl::ToTimespec(absl::ZeroDuration());
  ASSERT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallSucceedsWithValue(kSigno));
  EXPECT_EQ(si.si_signo, kSigno);
  // glibc sigtimedwait silently replaces SI_TKILL with SI_USER:
  // sysdeps/unix/sysv/linux/sigtimedwait.c:__sigtimedwait(). This isn't
  // documented, so we don't depend on it.
  EXPECT_THAT(si.si_code, AnyOf(SI_USER, SI_TKILL));

  // At least kCycles expirations have occurred, resulting in kCycles-1
  // overruns (the first expiration sent the signal successfully).
  ASSERT_THAT(sigtimedwait(&mask, &si, &zero_ts),
              SyscallSucceedsWithValue(kSigno));
  EXPECT_EQ(si.si_signo, kSigno);
  EXPECT_EQ(si.si_code, SI_TIMER);
  EXPECT_EQ(si.si_timerid, timer.get());
  EXPECT_GE(si.si_overrun, kCycles - 1);
  EXPECT_EQ(si.si_int, kSigvalue);

  // Kill the timer, then drain any additional signal it may have enqueued. We
  // can't do this before the preceding sigtimedwait because stopping or
  // deleting the timer drops the signal or resets its si_overrun to 0.
  timer.reset();
  sigtimedwait(&mask, &si, &zero_ts);
}

TEST(IntervalTimerTest, NegativeInterval) {
  struct sigevent sev = {};
  sev.sigev_notify = SIGEV_NONE;
  const auto timer =
      ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_PROCESS_CPUTIME_ID, sev));

  struct itimerspec new_value = {};
  new_value.it_interval.tv_nsec = -2;
  new_value.it_value.tv_nsec = 1000000;
  EXPECT_THAT(timer.Set(0, new_value), PosixErrorIs(EINVAL, _));
}

}  // namespace
}  // namespace testing
}  // namespace gvisor

int main(int argc, char** argv) {
  gvisor::testing::TestInit(&argc, &argv);

  if (absl::GetFlag(FLAGS_timers_test_expect_one_queued_signal)) {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGRTMIN);
    struct timespec zero_ts = {};
    siginfo_t si;
    TEST_PCHECK(sigtimedwait(&mask, &si, &zero_ts) == SIGRTMIN);
    TEST_CHECK(si.si_code == SI_QUEUE);
    TEST_CHECK(si.si_value.sival_int == 42);
    // sigtimedwait would drop a stale timer signal without reporting it, but
    // sigpending reports it.
    sigset_t pending;
    TEST_PCHECK(sigpending(&pending) == 0);
    TEST_CHECK(!sigismember(&pending, SIGRTMIN));
    return 0;
  }
  if (absl::GetFlag(FLAGS_timers_test_expect_no_signal)) {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    sigset_t pending;
    TEST_PCHECK(sigpending(&pending) == 0);
    TEST_CHECK(!sigismember(&pending, SIGUSR1));
    // A stale timer signal must not take the queue slot of a new SIGUSR1.
    TEST_PCHECK(kill(getpid(), SIGUSR1) == 0);
    struct timespec zero_ts = {};
    siginfo_t si;
    TEST_PCHECK(sigtimedwait(&mask, &si, &zero_ts) == SIGUSR1);
    TEST_CHECK(si.si_code == SI_USER);
    TEST_CHECK_ERRNO(sigtimedwait(&mask, &si, &zero_ts), EAGAIN);
    return 0;
  }

  if (absl::GetFlag(FLAGS_timers_test_sleep)) {
    while (true) {
      absl::SleepFor(absl::Seconds(10));
    }
  }

  return gvisor::testing::RunAllTests();
}
