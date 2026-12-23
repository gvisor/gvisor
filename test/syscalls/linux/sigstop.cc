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
#include <stdlib.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <memory>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/flags/flag.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

ABSL_FLAG(bool, sigstop_test_child, false,
          "If true, run the SigstopTest child workload.");

namespace gvisor {
namespace testing {

namespace {

constexpr absl::Duration kChildStartupDelay = absl::Seconds(5);
constexpr absl::Duration kChildMainThreadDelay = absl::Seconds(10);
constexpr absl::Duration kChildExtraThreadDelay = absl::Seconds(15);
constexpr absl::Duration kPostSIGSTOPDelay = absl::Seconds(20);

// Comparisons on absl::Duration aren't yet constexpr (2017-07-14), so we
// can't just use static_assert.
TEST(SigstopTest, TimesAreRelativelyConsistent) {
  EXPECT_LT(kChildStartupDelay, kChildMainThreadDelay)
      << "Child process will exit before the parent process attempts to stop "
         "it";
  EXPECT_LT(kChildMainThreadDelay, kChildExtraThreadDelay)
      << "Secondary thread in child process will exit before main thread, "
         "causing it to exit with the wrong code";
  EXPECT_LT(kChildExtraThreadDelay, kPostSIGSTOPDelay)
      << "Parent process stops waiting before child process may exit if "
         "improperly stopped, rendering the test ineffective";
}

// Exit codes communicated from the child workload to the parent test process.
constexpr int kChildMainThreadExitCode = 10;
constexpr int kChildExtraThreadExitCode = 11;

TEST(SigstopTest, Correctness) {
  pid_t child_pid = -1;
  int execve_errno = 0;
  auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(
      ForkAndExec("/proc/self/exe", {"/proc/self/exe", "--sigstop_test_child"},
                  {}, nullptr, &child_pid, &execve_errno));

  ASSERT_GT(child_pid, 0);
  ASSERT_EQ(execve_errno, 0);

  // Wait for the child subprocess to start the second thread before stopping
  // it.
  absl::SleepFor(kChildStartupDelay);
  ASSERT_THAT(kill(child_pid, SIGSTOP), SyscallSucceeds());
  int status;
  EXPECT_THAT(RetryEINTR(waitpid)(child_pid, &status, WUNTRACED),
              SyscallSucceedsWithValue(child_pid));
  EXPECT_TRUE(WIFSTOPPED(status));
  EXPECT_EQ(SIGSTOP, WSTOPSIG(status));

  // Sleep for longer than either of the sleeps in the child subprocess,
  // expecting the child to stay alive because it's stopped.
  absl::SleepFor(kPostSIGSTOPDelay);
  ASSERT_THAT(RetryEINTR(waitpid)(child_pid, &status, WNOHANG),
              SyscallSucceedsWithValue(0));

  // Resume the child.
  ASSERT_THAT(kill(child_pid, SIGCONT), SyscallSucceeds());

  EXPECT_THAT(RetryEINTR(waitpid)(child_pid, &status, WCONTINUED),
              SyscallSucceedsWithValue(child_pid));
  EXPECT_TRUE(WIFCONTINUED(status));

  // Expect it to die.
  ASSERT_THAT(RetryEINTR(waitpid)(child_pid, &status, 0), SyscallSucceeds());
  ASSERT_TRUE(WIFEXITED(status));
  ASSERT_EQ(WEXITSTATUS(status), kChildMainThreadExitCode);
}

TEST(SigstopTest, WaitidCorrectness) {
  pid_t child_pid = -1;
  int execve_errno = 0;

  auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(
      ForkAndExec("/proc/self/exe", {"/proc/self/exe", "--sigstop_test_child"},
                  {}, nullptr, &child_pid, &execve_errno));

  ASSERT_GT(child_pid, 0);
  ASSERT_EQ(execve_errno, 0);
  absl::SleepFor(kChildStartupDelay);

  ASSERT_THAT(kill(child_pid, SIGSTOP), SyscallSucceeds());

  siginfo_t info = {};
  EXPECT_THAT(RetryEINTR(waitid)(P_PID, child_pid, &info, WSTOPPED),
              SyscallSucceedsWithValue(0));

  EXPECT_EQ(info.si_signo, SIGCHLD);
  EXPECT_EQ(info.si_code, CLD_STOPPED);
  EXPECT_EQ(info.si_status, SIGSTOP);
  EXPECT_EQ(info.si_pid, child_pid);

  ASSERT_THAT(kill(child_pid, SIGCONT), SyscallSucceeds());
  EXPECT_THAT(RetryEINTR(waitid)(P_PID, child_pid, &info, WCONTINUED),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(info.si_code, CLD_CONTINUED);

  ASSERT_THAT(kill(child_pid, SIGKILL), SyscallSucceeds());
  EXPECT_THAT(RetryEINTR(waitid)(P_PID, child_pid, &info, WEXITED),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(info.si_code, CLD_KILLED);
}

TEST(SigstopTest, SIGCONTAbortsSIGSTOP) {
  DisableSave ds;  // Forks a lot across many threads.
  constexpr size_t kIterCount = 10;
  std::array<std::unique_ptr<ScopedThread>, 100> threads;
  std::atomic<bool> failed{false};

  // The race takes a while to manifest, hence we use many threads.
  for (size_t i = 0; i < threads.size(); ++i) {
    threads[i] = std::make_unique<ScopedThread>([&failed] {
      for (size_t j = 0; j < kIterCount; ++j) {
        if (failed.load(std::memory_order_relaxed)) {
          return;
        }

        int pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
          // Child just sits and waits for signals.
          // pause() is async-signal-safe and blocks until any signal arrives.
          while (true) pause();
        }

        ASSERT_THAT(kill(pid, SIGSTOP), SyscallSucceeds());
        ASSERT_THAT(kill(pid, SIGCONT), SyscallSucceeds());

        // Fire a SIGTERM:
        // - If the child is STOPPED, SIGTERM is queued.
        // - If the child is RUNNING, it dies.
        // Either way the waitpid below should not hang.
        ASSERT_THAT(kill(pid, SIGTERM), SyscallSucceeds());

        int status;
        EXPECT_THAT(RetryEINTR(waitpid)(pid, &status, WSTOPPED),
                    SyscallSucceeds());
        if (WIFSTOPPED(status)) {
          failed.store(true, std::memory_order_relaxed);
          // Clean up: kill and reap the stuck child.
          kill(pid, SIGKILL);
          RetryEINTR(waitpid)(pid, &status, 0);
          break;  // Test failed, don't continue this thread.
        } else {
          EXPECT_TRUE(WIFSIGNALED(status));
          EXPECT_EQ(WTERMSIG(status), SIGTERM);
        }
      }
    });
  }

  for (const auto& t : threads) {
    t->Join();
  }
  EXPECT_FALSE(failed.load(std::memory_order_relaxed));
}

// Like base:SleepFor, but tries to avoid counting time spent stopped due to a
// stop signal toward the sleep.
//
// This is required due to an inconsistency in how nanosleep(2) and stop signals
// interact on Linux. When nanosleep is interrupted, it writes the remaining
// time back to its second timespec argument, so that if nanosleep is
// interrupted by a signal handler then userspace can immediately call nanosleep
// again with that timespec. However, if nanosleep is automatically restarted
// (because it's interrupted by a signal that is not delivered to a handler,
// such as a stop signal), it's restarted based on the timer's former *absolute*
// expiration time (via ERESTART_RESTARTBLOCK => SYS_restart_syscall =>
// hrtimer_nanosleep_restart). This means that time spent stopped is effectively
// counted as time spent sleeping, resulting in less time spent sleeping than
// expected.
//
// Dividing the sleep into multiple smaller sleeps limits the impact of this
// effect to the length of each sleep during which a stop occurs; for example,
// if a sleeping process is only stopped once, SleepIgnoreStopped can
// under-sleep by at most 100ms.
void SleepIgnoreStopped(absl::Duration d) {
  absl::Duration const max_sleep = absl::Milliseconds(100);
  while (d > absl::ZeroDuration()) {
    absl::Duration to_sleep = std::min(d, max_sleep);
    absl::SleepFor(to_sleep);
    d -= to_sleep;
  }
}

// A stop does not make nanosleep(2) longer: the sleep neither starts again nor
// excludes the time of the stop.
TEST(SigstopTest, RestartSyscall) {
  constexpr absl::Duration kSleep = absl::Seconds(1);
  const DisableSave ds;  // Timing-related.

  // Delays in the test can also make the sleep longer, so repeat it until it
  // is short enough once. A sleep that the stop makes longer never is.
  while (true) {
    int fds[2];
    ASSERT_THAT(pipe(fds), SyscallSucceeds());
    const FileDescriptor reader(fds[0]);
    FileDescriptor writer(fds[1]);
    const pid_t pid = fork();
    if (pid == 0) {
      const struct timespec sleep = absl::ToTimespec(kSleep);
      struct timespec times[2];
      TEST_PCHECK(clock_gettime(CLOCK_MONOTONIC, &times[0]) == 0);
      TEST_PCHECK(nanosleep(&sleep, nullptr) == 0);
      TEST_PCHECK(clock_gettime(CLOCK_MONOTONIC, &times[1]) == 0);
      TEST_PCHECK(write(writer.get(), times, sizeof(times)) == sizeof(times));
      _exit(0);
    }
    ASSERT_THAT(pid, SyscallSucceeds());
    writer.reset();

    // Let the child start to sleep, then stop it for a part of its sleep.
    absl::SleepFor(kSleep / 4);
    ASSERT_THAT(kill(pid, SIGSTOP), SyscallSucceeds());
    int status;
    ASSERT_THAT(RetryEINTR(waitpid)(pid, &status, WUNTRACED),
                SyscallSucceedsWithValue(pid));
    const bool stopped = WIFSTOPPED(status);
    struct timespec stop_begin, stop_end;
    ASSERT_THAT(clock_gettime(CLOCK_MONOTONIC, &stop_begin), SyscallSucceeds());
    absl::SleepFor(kSleep / 2);
    ASSERT_THAT(clock_gettime(CLOCK_MONOTONIC, &stop_end), SyscallSucceeds());
    if (stopped) {
      ASSERT_THAT(kill(pid, SIGCONT), SyscallSucceeds());
      ASSERT_THAT(RetryEINTR(waitpid)(pid, &status, 0),
                  SyscallSucceedsWithValue(pid));
    }
    ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;

    struct timespec times[2];
    ASSERT_THAT(ReadFd(reader.get(), times, sizeof(times)),
                SyscallSucceedsWithValue(sizeof(times)));
    const absl::Time start = absl::TimeFromTimespec(times[0]);
    const absl::Time finish = absl::TimeFromTimespec(times[1]);
    ASSERT_GE(finish - start, kSleep);
    const absl::Time stopped_by = absl::TimeFromTimespec(stop_begin);
    const absl::Time resumed = absl::TimeFromTimespec(stop_end);
    // Count only a sleep that the stop interrupted. With start <= stopped_by, a
    // sleep that begins after SIGCONT is too long to pass, because it ends at
    // resumed + kSleep or later.
    if (stopped && start <= stopped_by && finish > resumed &&
        finish - start < kSleep + (resumed - stopped_by)) {
      break;
    }
  }
}

// SIGKILL discards a continue that wait(2) has not reported.
TEST(SigstopTest, KillDiscardsUnreportedContinue) {
  pid_t const child = fork();
  if (child == 0) {
    TEST_PCHECK(raise(SIGSTOP) == 0);
    while (true) {
      pause();
    }
  }
  ASSERT_THAT(child, SyscallSucceeds());
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, WUNTRACED),
              SyscallSucceedsWithValue(child));
  ASSERT_TRUE(WIFSTOPPED(status)) << "status " << status;
  ASSERT_THAT(kill(child, SIGCONT), SyscallSucceeds());
  ASSERT_THAT(kill(child, SIGKILL), SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, WCONTINUED),
              SyscallSucceedsWithValue(child));
  EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL)
      << "status " << status;
}

void RunChild() {
  // Start another thread that attempts to call exit_group with a different
  // error code, in order to verify that SIGSTOP stops this thread as well.
  ScopedThread t([] {
    SleepIgnoreStopped(kChildExtraThreadDelay);
    exit(kChildExtraThreadExitCode);
  });
  SleepIgnoreStopped(kChildMainThreadDelay);
  exit(kChildMainThreadExitCode);
}

}  // namespace

}  // namespace testing
}  // namespace gvisor

int main(int argc, char** argv) {
  gvisor::testing::TestInit(&argc, &argv);

  if (absl::GetFlag(FLAGS_sigstop_test_child)) {
    gvisor::testing::RunChild();
    return 1;
  }

  return gvisor::testing::RunAllTests();
}
