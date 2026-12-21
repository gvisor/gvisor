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

#include <sched.h>
#include <semaphore.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <future>  // NOLINT(build/c++11)
#include <iostream>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/base/attributes.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"
#include "test/util/timer_util.h"

namespace gvisor {
namespace testing {
namespace {

constexpr char kSIGALRMToMainThread[] = "--itimer_sigarlm_to_main_thread";
constexpr char kSIGPROFFairnessActive[] = "--itimer_sigprof_fairness_active";
constexpr char kSIGPROFFairnessIdle[] = "--itimer_sigprof_fairness_idle";
constexpr char kSIGPROFPeriodic[] = "--itimer_sigprof_periodic";

// Time after which an itimer expires. This is much longer than gVisor's CPU
// clock tick (10ms), because a thread can be charged for one more tick after it
// blocks.
constexpr absl::Duration kDelay = absl::Milliseconds(50);
// Number of signals that each thread under test is expected to handle.
constexpr int kNumSignals = 50;

TEST(ItimerTest, ItimervalUpdatedBeforeExpiration) {
  constexpr int kSleepSecs = 10;
  constexpr int kAlarmSecs = 15;
  static_assert(
      kSleepSecs < kAlarmSecs,
      "kSleepSecs must be less than kAlarmSecs for the test to be meaningful");
  constexpr int kMaxRemainingSecs = kAlarmSecs - kSleepSecs;

  // Install a no-op handler for SIGALRM.
  struct sigaction sa = {};
  sigfillset(&sa.sa_mask);
  sa.sa_handler = +[](int signo) {};
  auto const cleanup_sa =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGALRM, sa));

  // Set an itimer-based alarm for kAlarmSecs from now.
  struct itimerval itv = {};
  itv.it_value.tv_sec = kAlarmSecs;
  auto const cleanup_itimer =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedItimer(ITIMER_REAL, itv));

  // After sleeping for kSleepSecs, the itimer value should reflect the elapsed
  // time even if it hasn't expired.
  absl::SleepFor(absl::Seconds(kSleepSecs));
  ASSERT_THAT(getitimer(ITIMER_REAL, &itv), SyscallSucceeds());
  EXPECT_TRUE(
      itv.it_value.tv_sec < kMaxRemainingSecs ||
      (itv.it_value.tv_sec == kMaxRemainingSecs && itv.it_value.tv_usec == 0))
      << "Remaining time: " << itv.it_value.tv_sec << " seconds + "
      << itv.it_value.tv_usec << " microseconds";
}

// Number of signals that this thread handled.
ABSL_CONST_INIT static thread_local std::atomic_int signal_test_num_handled(0);
// Posted each time a thread handles a signal.
static sem_t signal_test_handled;

void SignalTestSignalHandler(int /*signum*/) {
  signal_test_num_handled++;
  TEST_PCHECK(sem_post(&signal_test_handled) == 0);
}

// Installs SignalTestSignalHandler for the rest of the life of the process.
void InstallSignalTestHandler(int signal) {
  TEST_PCHECK(sem_init(&signal_test_handled, /*pshared=*/0, /*value=*/0) == 0);
  struct sigaction sa = {};
  sa.sa_handler = &SignalTestSignalHandler;
  sa.sa_flags = SA_RESTART;
  sigemptyset(&sa.sa_mask);
  TEST_PCHECK(sigaction(signal, &sa, nullptr) == 0);
}

// Starts an itimer that expires once. A test starts it again only after a
// thread has handled the signal, so there is only one signal at a time. Thus
// the expected thread is not busy with an earlier signal when the kernel
// selects the thread that handles the signal, however long the host delays the
// process.
void StartItimer(int which, absl::Duration delay) {
  const struct itimerval timer = {.it_value = absl::ToTimeval(delay)};
  TEST_PCHECK(setitimer(which, &timer, nullptr) == 0);
}

// Returns true if num_handled is at least 80% of kNumSignals. The kernel does
// not guarantee which thread handles a signal. If it ignored what the threads
// do, each of the three threads would handle approximately a third.
bool IsMostSignals(int num_handled) {
  return num_handled * 5 >= kNumSignals * 4;
}

int TestSIGALRMToMainThread() {
  InstallSignalTestHandler(SIGALRM);

  // The other threads can handle the signals too: one uses the CPU, and one is
  // blocked.
  std::atomic_bool stop(false);
  ScopedThread running([&] {
    while (!stop.load()) {
    }
  });
  std::promise<void> unblock;
  ScopedThread blocked([&] { unblock.get_future().wait(); });

  const absl::Time start = Now(CLOCK_MONOTONIC);
  for (int i = 0; i < kNumSignals; i++) {
    StartItimer(ITIMER_REAL, kDelay);
    while (sem_wait(&signal_test_handled) != 0) {
      TEST_PCHECK(errno == EINTR);
    }
  }
  const absl::Duration elapsed = Now(CLOCK_MONOTONIC) - start;
  const int num_handled = signal_test_num_handled.load();
  stop = true;
  unblock.set_value();

  std::cerr << "main thread handled " << num_handled << " of " << kNumSignals
            << " signals in " << elapsed << std::endl;

  // Linux only guarantees timers will never expire before the requested time.
  TEST_CHECK(elapsed >= kNumSignals * kDelay);

  // ITIMER_REAL-generated SIGALRMs prefer to deliver to the thread group leader
  // (but don't guarantee it).
  TEST_CHECK_MSG(IsMostSignals(num_handled),
                 "main thread handled too few signals");

  return 0;
}

// Runs this program in a child process with mode as its only argument, and
// checks that it exits with status 0.
void RunChild(absl::string_view mode) {
  pid_t child;
  int execve_errno;
  auto kill = ASSERT_NO_ERRNO_AND_VALUE(ForkAndExec(
      "/proc/self/exe", {"/proc/self/exe", mode}, {}, &child, &execve_errno));
  ASSERT_EQ(execve_errno, 0);

  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));

  // The child has been reaped, so its PID can be reused.
  kill.Release();

  ASSERT_TRUE(WIFEXITED(status))
      << "child killed by signal " << WTERMSIG(status);
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

// Random save/restore is disabled as it introduces additional latency and
// unpredictable distribution patterns.
TEST(ItimerTest, DeliversSIGALRMToMainThread) {
  RunChild(kSIGALRMToMainThread);
}

// Waits until all other threads of this process are blocked. A blocked thread
// uses no CPU time.
void WaitUntilOtherThreadsBlock() {
  const std::string self = absl::StrCat(gettid());
  for (const std::string& tid : TEST_CHECK_NO_ERRNO_AND_VALUE(
           ListDir("/proc/self/task", /*skipdots=*/true))) {
    if (tid == self) {
      continue;
    }
    while (true) {
      const std::string stat = TEST_CHECK_NO_ERRNO_AND_VALUE(
          GetContents(absl::StrCat("/proc/self/task/", tid, "/stat")));
      // The state follows the name of the thread, which is in parentheses.
      const size_t name_end = stat.rfind(") ");
      TEST_CHECK(name_end != std::string::npos);
      if (stat.at(name_end + 2) == 'S') {
        break;
      }
      sched_yield();
    }
  }
}

enum class Receiver {
  // The signal came before the worker found that all other threads were
  // blocked, so any thread was allowed to handle it.
  kUnknown,
  kWorker,
  kOtherThread,
};

// A thread that uses CPU time until a signal is handled, each time that the
// main thread tells it to. It is blocked at all other times.
class Worker {
 public:
  // sleep indicates how long to sleep before using CPU time, to make the entire
  // process idle.
  explicit Worker(absl::Duration sleep)
      : sleep_(sleep), thread_([this] { Run(); }) {}

  // The end of file stops the thread, which thread_ then joins.
  ~Worker() { sockets_.main.reset(); }

  // Lets the thread use CPU time until a thread handles the signal of the
  // itimer, which the caller has started. Returns which thread handled it.
  Receiver WaitForSignal() {
    const char c = 0;
    TEST_PCHECK(write(sockets_.main.get(), &c, sizeof(c)) == sizeof(c));
    Receiver receiver;
    TEST_PCHECK(RetryEINTR(read)(sockets_.main.get(), &receiver,
                                 sizeof(receiver)) == sizeof(receiver));
    return receiver;
  }

 private:
  struct Sockets {
    Sockets() {
      int fds[2];
      TEST_PCHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
      main.reset(fds[0]);
      worker.reset(fds[1]);
    }

    FileDescriptor main;
    FileDescriptor worker;
  };

  void Run() {
    while (true) {
      char c;
      const ssize_t n = RetryEINTR(read)(sockets_.worker.get(), &c, sizeof(c));
      if (n == 0) {
        break;
      }
      TEST_PCHECK(n == sizeof(c));
      const Receiver receiver = UseCPUUntilSignal();
      TEST_PCHECK(RetryEINTR(write)(sockets_.worker.get(), &receiver,
                                    sizeof(receiver)) == sizeof(receiver));
    }
  }

  Receiver UseCPUUntilSignal() {
    WaitUntilOtherThreadsBlock();
    const int num_handled = signal_test_num_handled.load();
    if (sem_trywait(&signal_test_handled) == 0) {
      return Receiver::kUnknown;
    }
    TEST_PCHECK(errno == EAGAIN);

    absl::SleepFor(sleep_);
    while (sem_trywait(&signal_test_handled) != 0) {
      TEST_PCHECK(errno == EAGAIN);
    }
    return signal_test_num_handled.load() == num_handled
               ? Receiver::kOtherThread
               : Receiver::kWorker;
  }

  const absl::Duration sleep_;
  Sockets sockets_;
  ScopedThread thread_;
};

// SIGPROF goes to the thread that uses the CPU, not to the threads that wait or
// to the thread that started the itimer.
int TestSIGPROFFairness(absl::Duration sleep) {
  InstallSignalTestHandler(SIGPROF);

  Worker first(sleep);
  Worker second(sleep);

  const auto count_handled = [](Worker& worker) {
    // If the signal comes too early, the host is slow. Start the itimer again
    // with more time for the other threads to block.
    for (absl::Duration delay = kDelay;; delay *= 2) {
      StartItimer(ITIMER_PROF, delay);
      const Receiver receiver = worker.WaitForSignal();
      if (receiver != Receiver::kUnknown) {
        return receiver == Receiver::kWorker ? 1 : 0;
      }
    }
  };
  int first_handled = 0;
  int second_handled = 0;
  for (int i = 0; i < kNumSignals; i++) {
    first_handled += count_handled(first);
    second_handled += count_handled(second);
  }

  std::cerr << "workers handled " << first_handled << " and " << second_handled
            << " of " << kNumSignals << " signals each" << std::endl;

  TEST_CHECK_MSG(IsMostSignals(first_handled),
                 "first worker handled too few signals while it used the CPU");
  TEST_CHECK_MSG(IsMostSignals(second_handled),
                 "second worker handled too few signals while it used the CPU");

  return 0;
}

// Random save/restore is disabled as it introduces additional latency and
// unpredictable distribution patterns.
TEST(ItimerTest, DeliversSIGPROFToThreadsRoughlyFairlyActive) {
  // These checks are not verified on SlimVM.
  SKIP_IF(GvisorPlatform() == Platform::kSlimVM);

  RunChild(kSIGPROFFairnessActive);
}

// Random save/restore is disabled as it introduces additional latency and
// unpredictable distribution patterns.
TEST(ItimerTest, DeliversSIGPROFToThreadsRoughlyFairlyIdle) {
  // See comment in DeliversSIGPROFToThreadsRoughlyFairlyActive.
  SKIP_IF(GvisorPlatform() == Platform::kSlimVM);

  RunChild(kSIGPROFFairnessIdle);
}

int TestSIGPROFPeriodic() {
  // CPU time to wait for each signal. A slow host cannot use it up: the itimer
  // counts CPU time too, and a signal that is pending when the clock is read is
  // handled before the read returns.
  const absl::Duration max_cpu_time = 200 * kDelay;
  constexpr int kNumPeriodicSignals = 2;

  InstallSignalTestHandler(SIGPROF);
  const struct itimerval timer = {.it_interval = absl::ToTimeval(kDelay),
                                  .it_value = absl::ToTimeval(kDelay)};
  TEST_PCHECK(setitimer(ITIMER_PROF, &timer, nullptr) == 0);

  for (int i = 0; i < kNumPeriodicSignals; i++) {
    const absl::Time start = Now(CLOCK_PROCESS_CPUTIME_ID);
    while (true) {
      // Read the clock before looking for the signal, so that a delay between
      // the two cannot hide a signal that came in time.
      const absl::Duration elapsed = Now(CLOCK_PROCESS_CPUTIME_ID) - start;
      if (sem_trywait(&signal_test_handled) == 0) {
        break;
      }
      TEST_PCHECK(errno == EAGAIN);
      if (elapsed >= max_cpu_time) {
        std::cerr << "periodic ITIMER_PROF with an interval of " << kDelay
                  << " sent " << i << " signals, want " << kNumPeriodicSignals
                  << "; no signal in the last " << elapsed << " of CPU time"
                  << std::endl;
        return 1;
      }
    }
  }
  return 0;
}

TEST(ItimerTest, DeliversSIGPROFPeriodically) { RunChild(kSIGPROFPeriodic); }

}  // namespace
}  // namespace testing
}  // namespace gvisor

namespace {
void MaskSIGPIPE() {
  // Always mask SIGPIPE as it's common and tests aren't expected to handle it.
  // We don't take the TestInit() path so we must do this manually.
  struct sigaction sa = {};
  sa.sa_handler = SIG_IGN;
  TEST_CHECK(sigaction(SIGPIPE, &sa, nullptr) == 0);
}
}  // namespace

int main(int argc, char** argv) {
  // These tests require no background threads, so check for them before
  // TestInit.
  for (int i = 0; i < argc; i++) {
    absl::string_view arg(argv[i]);

    if (arg == gvisor::testing::kSIGALRMToMainThread) {
      MaskSIGPIPE();
      return gvisor::testing::TestSIGALRMToMainThread();
    }
    if (arg == gvisor::testing::kSIGPROFFairnessActive) {
      MaskSIGPIPE();
      return gvisor::testing::TestSIGPROFFairness(absl::ZeroDuration());
    }
    if (arg == gvisor::testing::kSIGPROFFairnessIdle) {
      MaskSIGPIPE();
      // Sleep time > ClockTick (10ms) exercises sleeping gVisor's
      // kernel.cpuClockTicker.
      return gvisor::testing::TestSIGPROFFairness(absl::Milliseconds(25));
    }
    if (arg == gvisor::testing::kSIGPROFPeriodic) {
      MaskSIGPIPE();
      return gvisor::testing::TestSIGPROFPeriodic();
    }
  }

  gvisor::testing::TestInit(&argc, &argv);
  return gvisor::testing::RunAllTests();
}
