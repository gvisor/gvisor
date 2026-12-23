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

#include <linux/prctl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <ctime>
#include <functional>
#include <future>  // NOLINT
#include <initializer_list>
#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_cat.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/proc_util.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"
#include "test/util/timer_util.h"

namespace gvisor {
namespace testing {

namespace {

// N.B. main() blocks SIGALRM and SIGCHLD on all threads.

constexpr int kAlarmSecs = 12;

// Some tests block kMarker, and wait for it in sigtimedwait(2) together with
// the signals that they test. Once a thread does not block kMarker, it is in
// sigtimedwait(2). A kMarker sent after another signal ends the wait if the
// other signal does not. If both are pending, sigtimedwait(2) returns the other
// signal, because its number is lower.
constexpr int kMarker = SIGUSR2;

void NoopHandler(int sig, siginfo_t* info, void* context) {}

sigset_t SignalSet(std::initializer_list<int> sigs) {
  sigset_t set;
  sigemptyset(&set);
  for (int const sig : sigs) {
    sigaddset(&set, sig);
  }
  return set;
}

TEST(SigtimedwaitTest, InvalidTimeout) {
  sigset_t mask;
  sigemptyset(&mask);
  struct timespec timeout = {0, 1000000001};
  EXPECT_THAT(sigtimedwait(&mask, nullptr, &timeout),
              SyscallFailsWithErrno(EINVAL));
  timeout = {-1, 0};
  EXPECT_THAT(sigtimedwait(&mask, nullptr, &timeout),
              SyscallFailsWithErrno(EINVAL));
  timeout = {0, -1};
  EXPECT_THAT(sigtimedwait(&mask, nullptr, &timeout),
              SyscallFailsWithErrno(EINVAL));
}

// No random save as the test relies on alarm timing. Cooperative save tests
// already cover the save between alarm and wait.
TEST(SigtimedwaitTest, AlarmReturnsAlarm) {
  struct itimerval itv = {};
  itv.it_value.tv_sec = kAlarmSecs;
  const auto itimer_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedItimer(ITIMER_REAL, itv));

  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGALRM);
  siginfo_t info = {};
  EXPECT_THAT(RetryEINTR(sigtimedwait)(&mask, &info, nullptr),
              SyscallSucceedsWithValue(SIGALRM));
  EXPECT_EQ(SIGALRM, info.si_signo);
}

TEST(SigtimedwaitTest, NullTimeoutReturnsEINTR) {
  constexpr int kSigno = SIGUSR1;
  // A save also interrupts sigtimedwait with EINTR.
  const DisableSave ds;

  // The handler makes kMarker pending, so a sigtimedwait that wrongly continues
  // after the handler returns kMarker.
  struct sigaction sa = {};
  sa.sa_handler = +[](int) { TEST_PCHECK(raise(kMarker) == 0); };
  const auto action_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(kSigno, sa));
  const auto marker_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, kMarker));
  const auto mask_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_UNBLOCK, kSigno));

  const pid_t tid = gettid();
  ScopedThread sender([&] {
    EXPECT_NO_ERRNO(WaitForTask(getpid(), tid, kMarker, /*state=*/""));
    EXPECT_THAT(tgkill(getpid(), tid, kSigno), SyscallSucceeds());
  });

  const sigset_t marker = SignalSet({kMarker});
  EXPECT_THAT(sigtimedwait(&marker, nullptr, nullptr),
              SyscallFailsWithErrno(EINTR));
  sender.Join();

  // Remove kMarker before marker_cleanup unblocks it.
  const struct timespec zero = {};
  EXPECT_THAT(sigtimedwait(&marker, nullptr, &zero),
              SyscallSucceedsWithValue(kMarker));
}

TEST(SigtimedwaitTest, LegitTimeoutReturnsEAGAIN) {
  sigset_t mask;
  sigemptyset(&mask);
  struct timespec timeout = {1, 0};  // 1 second
  EXPECT_THAT(RetryEINTR(sigtimedwait)(&mask, nullptr, &timeout),
              SyscallFailsWithErrno(EAGAIN));
}

TEST(SigtimedwaitTest, ZeroTimeoutReturnsEAGAIN) {
  sigset_t mask;
  sigemptyset(&mask);
  struct timespec timeout = {0, 0};  // 0 second
  EXPECT_THAT(sigtimedwait(&mask, nullptr, &timeout),
              SyscallFailsWithErrno(EAGAIN));
}

TEST(SigtimedwaitTest, KillGeneratedSIGCHLD) {
  EXPECT_THAT(kill(getpid(), SIGCHLD), SyscallSucceeds());

  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGCHLD);
  struct timespec ts = {5, 0};
  EXPECT_THAT(RetryEINTR(sigtimedwait)(&mask, nullptr, &ts),
              SyscallSucceedsWithValue(SIGCHLD));
}

TEST(SigtimedwaitTest, ChildExitGeneratedSIGCHLD) {
  pid_t pid = fork();
  if (pid == 0) {
    _exit(0);
  }
  ASSERT_THAT(pid, SyscallSucceeds());

  int status;
  EXPECT_THAT(waitpid(pid, &status, 0), SyscallSucceedsWithValue(pid));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;

  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGCHLD);
  struct timespec ts = {5, 0};
  EXPECT_THAT(RetryEINTR(sigtimedwait)(&mask, nullptr, &ts),
              SyscallSucceedsWithValue(SIGCHLD));
}

TEST(SigtimedwaitTest, ChildExitGeneratedSIGCHLDWithHandler) {
  // Setup handler for SIGCHLD, but don't unblock it.
  struct sigaction sa;
  sa.sa_sigaction = NoopHandler;
  sigfillset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO;
  const auto action_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGCHLD, sa));

  pid_t pid = fork();
  if (pid == 0) {
    _exit(0);
  }
  ASSERT_THAT(pid, SyscallSucceeds());

  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGCHLD);
  struct timespec ts = {5, 0};
  EXPECT_THAT(RetryEINTR(sigtimedwait)(&mask, nullptr, &ts),
              SyscallSucceedsWithValue(SIGCHLD));

  int status;
  EXPECT_THAT(waitpid(pid, &status, 0), SyscallSucceedsWithValue(pid));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

// sigtimedwait cannot catch SIGKILL.
TEST(SigtimedwaitTest, SIGKILLUncaught) {
  // This is a regression test for sigtimedwait dequeuing SIGKILLs, thus
  // preventing the task from exiting.
  //
  // The explanation below is specific to behavior in gVisor. The Linux behavior
  // here is irrelevant because without a bug that prevents delivery of SIGKILL,
  // none of this behavior is visible (in Linux or gVisor).
  //
  // SIGKILL is rather intrusive. Simply sending the SIGKILL marks
  // ThreadGroup.exitStatus as exiting with SIGKILL, before the SIGKILL is even
  // delivered.
  //
  // As a result, we cannot simply exit the child with a different exit code if
  // it survives and expect to see that code in waitpid because:
  //   1. PrepareGroupExit will override Task.exitStatus with
  //      ThreadGroup.exitStatus.
  //   2. waitpid(2) will always return ThreadGroup.exitStatus rather than
  //      Task.exitStatus.
  //
  // We could use exit(2) to set Task.exitStatus without override, and a SIGCHLD
  // handler to receive Task.exitStatus in the parent, but with that much
  // test complexity, it is cleaner to simply use a pipe to notify the parent
  // that we survived.

  // The child inherits this signal mask.
  const auto marker_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, kMarker));

  int pipe_fds[2];
  ASSERT_THAT(pipe(pipe_fds), SyscallSucceeds());
  FileDescriptor rfd(pipe_fds[0]);
  FileDescriptor wfd(pipe_fds[1]);

  pid_t pid = fork();
  if (pid == 0) {
    rfd.CloseSignalSafe();

    const sigset_t mask = SignalSet({SIGKILL, kMarker});
    RetryEINTR(sigtimedwait)(&mask, nullptr, nullptr);

    // Survived.
    char c = 'a';
    TEST_PCHECK(WriteFd(wfd.get(), &c, 1) == 1);
    _exit(1);
  }
  ASSERT_THAT(pid, SyscallSucceeds());

  wfd.reset();

  // Wait for child to block in sigtimedwait, then kill it.
  EXPECT_NO_ERRNO(WaitForTask(pid, pid, kMarker, /*state=*/""));

  // Sending SIGKILL will attempt to enqueue the signal twice: once in the
  // normal signal sending path, and once to all Tasks in the ThreadGroup when
  // applying SIGKILL side-effects.
  //
  // If we use kill(2), the former will be on the ThreadGroup signal queue and
  // the latter will be on the Task signal queue. sigtimedwait can only dequeue
  // one signal, so the other would kill the Task, masking bugs.
  //
  // If we use tkill(2), the former will be on the Task signal queue and the
  // latter will be dropped as a duplicate. Then sigtimedwait can theoretically
  // dequeue the single SIGKILL.
  EXPECT_THAT(syscall(SYS_tkill, pid, SIGKILL), SyscallSucceeds());

  int status;
  EXPECT_THAT(RetryEINTR(waitpid)(pid, &status, 0),
              SyscallSucceedsWithValue(pid));
  EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) << status;

  // Child shouldn't have survived.
  char c;
  EXPECT_THAT(ReadFd(rfd.get(), &c, 1), SyscallSucceedsWithValue(0));
}

// The parameter is true if the thread blocks the signal outside of
// sigtimedwait(2).
class IgnoredSignalTest : public ::testing::TestWithParam<bool> {};

// An ignored signal that arrives during sigtimedwait(2) is queued, and
// sigtimedwait(2) returns it, only if the thread normally blocks the signal.
// Otherwise, the signal is discarded.
TEST_P(IgnoredSignalTest, DuringWait) {
  const bool blocked = GetParam();
  constexpr int kSigno = SIGUSR1;

  struct sigaction sa = {};
  sa.sa_handler = SIG_IGN;
  const auto action_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(kSigno, sa));
  const auto marker_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, kMarker));
  const auto mask_cleanup = ASSERT_NO_ERRNO_AND_VALUE(
      ScopedSignalMask(blocked ? SIG_BLOCK : SIG_UNBLOCK, kSigno));

  const pid_t tid = gettid();
  ScopedThread sender([&] {
    EXPECT_NO_ERRNO(WaitForTask(getpid(), tid, kMarker, /*state=*/""));
    EXPECT_THAT(tgkill(getpid(), tid, kSigno), SyscallSucceeds());
    EXPECT_THAT(tgkill(getpid(), tid, kMarker), SyscallSucceeds());
  });

  const sigset_t mask = SignalSet({kSigno, kMarker});
  const int received = RetryEINTR(sigtimedwait)(&mask, nullptr, nullptr);
  EXPECT_THAT(received, SyscallSucceedsWithValue(blocked ? kSigno : kMarker));
  sender.Join();

  if (received != kMarker) {
    // Remove kMarker before marker_cleanup unblocks it.
    const struct timespec zero = {};
    EXPECT_THAT(RetryEINTR(sigtimedwait)(&mask, nullptr, &zero),
                SyscallSucceedsWithValue(kMarker));
  }
}

INSTANTIATE_TEST_SUITE_P(SigtimedwaitTest, IgnoredSignalTest, ::testing::Bool(),
                         [](const ::testing::TestParamInfo<bool>& info) {
                           return info.param ? "Blocked" : "Unblocked";
                         });

// Sets the default action of SIGTERM for the process, and unblocks SIGTERM on
// the calling thread.
void ResetSigterm() {
  struct sigaction sa = {};
  sa.sa_handler = SIG_DFL;
  TEST_PCHECK(sigaction(SIGTERM, &sa, nullptr) == 0);
  sigset_t const term = SignalSet({SIGTERM});
  TEST_CHECK(pthread_sigmask(SIG_UNBLOCK, &term, nullptr) == 0);
}

// Handles SIGUSR1 with a function that does nothing.
void HandleSigusr1() {
  struct sigaction sa = {};
  sa.sa_handler = +[](int) {};
  TEST_PCHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);
}

bool KilledBySigterm(int status) {
  return WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM;
}

bool ExitedWithZero(int status) {
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// The threads of a VforkParent process.
struct VforkTids {
  // The thread that waits for the vfork(2) child.
  pid_t parent;
  // The other thread that the process reports, or 0.
  pid_t sibling;
};

// A child process with a thread that waits for a vfork(2) child. The vfork(2)
// child runs until ReleaseVforkChild is called, so it can outlive the process.
//
// Create a VforkParent only in a process made by InForkedProcess: that process
// becomes a subreaper, so that it can reap the vfork(2) child.
class VforkParent {
 public:
  // Waits for a new vfork(2) child on the calling thread. sibling is the TID
  // of another thread to report to the test, or 0.
  using VforkFn = std::function<void(pid_t sibling)>;

  // Runs fn in the new process. fn must cause one call of its argument, and
  // must not return.
  explicit VforkParent(const std::function<void(const VforkFn&)>& fn) {
    TEST_PCHECK(prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
    int ready_fds[2];
    TEST_PCHECK(pipe(ready_fds) == 0);
    int release_fds[2];
    TEST_PCHECK(pipe(release_fds) == 0);
    pid_ = fork();
    if (pid_ == 0) {
      TEST_PCHECK(close(ready_fds[0]) == 0);
      TEST_PCHECK(close(release_fds[1]) == 0);
      fn([&](pid_t sibling) {
        VforkTids const tids = {.parent = gettid(), .sibling = sibling};
        pid_t const vfork_child = vfork();
        if (vfork_child == 0) {
          if (write(ready_fds[1], &tids, sizeof(tids)) != sizeof(tids)) {
            _exit(1);
          }
          char c;
          _exit(read(release_fds[0], &c, 1) == 0 ? 0 : 1);
        }
        TEST_PCHECK(vfork_child > 0);
      });
      _exit(1);
    }
    TEST_PCHECK(pid_ > 0);
    TEST_PCHECK(close(ready_fds[1]) == 0);
    TEST_PCHECK(close(release_fds[0]) == 0);
    ready_fd_ = FileDescriptor(ready_fds[0]);
    release_fd_ = FileDescriptor(release_fds[1]);
  }

  pid_t pid() const { return pid_; }

  // Waits until the vfork(2) child runs, and its parent is in the vfork(2)
  // wait and does not block SIGTERM.
  VforkTids WaitForVfork() const {
    VforkTids tids;
    TEST_PCHECK(ReadFd(ready_fd_.get(), &tids, sizeof(tids)) == sizeof(tids));
    TEST_CHECK_NO_ERRNO(WaitForTask(pid_, tids.parent, SIGTERM, "D"));
    return tids;
  }

  // Calls waitpid(2) for the process, and returns its wait status.
  int Wait(int options) const {
    int status;
    TEST_PCHECK(RetryEINTR(waitpid)(pid_, &status, options) == pid_);
    return status;
  }

  // Lets the vfork(2) child exit.
  void ReleaseVforkChild() { TEST_PCHECK(close(release_fd_.release()) == 0); }

  // Reaps the vfork(2) child. The process must have been reaped before.
  void ReapVforkChild() const {
    int status;
    TEST_PCHECK(RetryEINTR(waitpid)(-1, &status, 0) > 0);
    TEST_CHECK(ExitedWithZero(status));
  }

 private:
  pid_t pid_;
  FileDescriptor ready_fd_;
  FileDescriptor release_fd_;
};

// The parameter is true if another thread waits for SIGTERM in sigtimedwait(2).
class FatalSignalToVforkParentTest : public ::testing::TestWithParam<bool> {};

// A process-directed signal whose default action terminates the process
// terminates it if the thread that kill(2) targets does not block the signal,
// even if another thread waits for the signal in sigtimedwait(2). The targeted
// thread here waits for a vfork(2) child, which only a fatal signal
// interrupts.
TEST_P(FatalSignalToVforkParentTest, Kills) {
  bool const sibling_waits = GetParam();
  auto const ret = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    VforkParent process([&](const VforkParent::VforkFn& wait_for_vfork_child) {
      sigset_t const term = SignalSet({SIGTERM});
      // The waiter inherits this signal mask, so it blocks SIGTERM outside of
      // sigtimedwait(2).
      TEST_CHECK(pthread_sigmask(SIG_BLOCK, &term, nullptr) == 0);
      std::promise<pid_t> waiter_tid;
      std::optional<ScopedThread> waiter;
      if (sibling_waits) {
        waiter.emplace([&] {
          waiter_tid.set_value(gettid());
          // A checkpoint interrupts sigtimedwait(2) with EINTR.
          RetryEINTR(sigtimedwait)(&term, nullptr, nullptr);
          // The waiter must not dequeue the signal.
          _exit(1);
        });
      }
      pid_t const sibling = sibling_waits ? waiter_tid.get_future().get() : 0;
      ResetSigterm();
      wait_for_vfork_child(sibling);
      _exit(2);
    });
    VforkTids const tids = process.WaitForVfork();
    if (sibling_waits) {
      // Once the waiter does not block SIGTERM, it is in sigtimedwait(2).
      TEST_CHECK_NO_ERRNO(
          WaitForTask(process.pid(), tids.sibling, SIGTERM, /*state=*/""));
    }
    TEST_PCHECK(kill(process.pid(), SIGTERM) == 0);
    TEST_CHECK(KilledBySigterm(process.Wait(0)));
    process.ReleaseVforkChild();
    process.ReapVforkChild();
  }));
  EXPECT_EQ(ret, 0);
}

INSTANTIATE_TEST_SUITE_P(ProcessSignalTest, FatalSignalToVforkParentTest,
                         ::testing::Bool(),
                         [](const ::testing::TestParamInfo<bool>& info) {
                           return info.param ? "SiblingWaits" : "NoSibling";
                         });

// A process-directed signal whose default action terminates the process does
// not kill a single-threaded process at once if the process waits for a
// vfork(2) child and has not yet handled an earlier signal: the process takes
// the signal only after the vfork(2) child exits. Here the handler of the
// earlier signal ignores SIGTERM, so the process survives.
TEST(ProcessSignalTest, FatalSignalToVforkParentWithPendingSignal) {
  // A save interrupts the threads of the forked process, so a signal could
  // arrive while they do not wait for it.
  const DisableSave ds;
  auto const ret = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
    VforkParent process([](const VforkParent::VforkFn& wait_for_vfork_child) {
      ResetSigterm();
      struct sigaction sa = {};
      sa.sa_handler = +[](int) {
        struct sigaction ign = {};
        ign.sa_handler = SIG_IGN;
        TEST_PCHECK(sigaction(SIGTERM, &ign, nullptr) == 0);
      };
      sa.sa_mask = SignalSet({SIGTERM});
      TEST_PCHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);
      sigset_t const usr1 = SignalSet({SIGUSR1});
      TEST_PCHECK(sigprocmask(SIG_UNBLOCK, &usr1, nullptr) == 0);
      wait_for_vfork_child(0);
      _exit(0);
    });
    process.WaitForVfork();
    TEST_PCHECK(kill(process.pid(), SIGUSR1) == 0);
    TEST_PCHECK(kill(process.pid(), SIGTERM) == 0);
    process.ReleaseVforkChild();
    TEST_CHECK(ExitedWithZero(process.Wait(0)));
    process.ReapVforkChild();
  }));
  EXPECT_EQ(ret, 0);
}

// The parameter is true if the signal before SIGTERM is process-directed, and
// false if it is thread-directed.
class SearchStartTest : public ::testing::TestWithParam<bool> {};

// When the thread that kill(2) targets blocks a process-directed signal, the
// search for a thread to receive it starts at the thread that received the
// previous process-directed signal. A thread-directed signal does not change
// where the search starts.
//
// The process has three threads, in this order:
//
//   - The main thread blocks SIGTERM and SIGUSR1.
//   - The vfork(2) parent does not block SIGTERM. It waits for a vfork(2)
//     child.
//   - The waiter handles SIGUSR1, then waits for SIGTERM in sigtimedwait(2),
//     and exits the process with status 0 if it dequeues SIGTERM.
//
// If SIGUSR1 is process-directed, the search for a receiver of SIGTERM starts
// at the waiter, so the waiter dequeues SIGTERM. Otherwise, the search starts
// at the main thread, so the vfork(2) parent receives SIGTERM, and SIGTERM
// terminates the process.
TEST_P(SearchStartTest, SigtermAfterSigusr1) {
  // A save interrupts the threads of the forked process, so a signal could
  // arrive while they do not wait for it.
  const DisableSave ds;
  bool const process_directed = GetParam();
  auto const ret = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    VforkParent process([](const VforkParent::VforkFn& wait_for_vfork_child) {
      HandleSigusr1();
      // The other threads inherit this signal mask.
      sigset_t const both = SignalSet({SIGTERM, SIGUSR1});
      TEST_CHECK(pthread_sigmask(SIG_BLOCK, &both, nullptr) == 0);
      std::promise<pid_t> waiter_tid;
      ScopedThread vfork_parent([&] {
        ResetSigterm();
        wait_for_vfork_child(waiter_tid.get_future().get());
        _exit(2);
      });
      ScopedThread waiter([&] {
        waiter_tid.set_value(gettid());
        sigset_t const term = SignalSet({SIGTERM});
        // Wait for SIGUSR1, and run its handler.
        TEST_CHECK_ERRNO(sigsuspend(&term), EINTR);
        int const sig = RetryEINTR(sigtimedwait)(&term, nullptr, nullptr);
        _exit(sig == SIGTERM ? 0 : 3);
      });
      while (true) {
        pause();
      }
    });
    pid_t const pid = process.pid();
    VforkTids const tids = process.WaitForVfork();
    // Once the waiter does not block SIGUSR1, it is in sigsuspend(2).
    TEST_CHECK_NO_ERRNO(WaitForTask(pid, tids.sibling, SIGUSR1, /*state=*/""));
    if (process_directed) {
      TEST_PCHECK(kill(pid, SIGUSR1) == 0);
    } else {
      TEST_PCHECK(tgkill(pid, tids.sibling, SIGUSR1) == 0);
    }
    // Once the waiter does not block SIGTERM, it is in sigtimedwait(2).
    TEST_CHECK_NO_ERRNO(WaitForTask(pid, tids.sibling, SIGTERM, /*state=*/""));
    TEST_PCHECK(kill(pid, SIGTERM) == 0);

    int const status = process.Wait(0);
    if (process_directed) {
      TEST_CHECK(ExitedWithZero(status));
    } else {
      TEST_CHECK(KilledBySigterm(status));
    }
    process.ReleaseVforkChild();
    process.ReapVforkChild();
  }));
  EXPECT_EQ(ret, 0);
}

INSTANTIATE_TEST_SUITE_P(ProcessSignalTest, SearchStartTest, ::testing::Bool(),
                         [](const ::testing::TestParamInfo<bool>& info) {
                           return info.param ? "ProcessDirected"
                                             : "ThreadDirected";
                         });

// The main thread waits for a vfork(2) child when another thread enters a
// group stop, so the main thread has a pending group stop. A SIGTERM sent to
// the process then has no thread to receive it, and does not terminate the
// process until SIGCONT ends the group stop.
TEST(ProcessSignalTest, FatalSignalWaitsForPendingGroupStop) {
  auto const ret = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
    VforkParent process([](const VforkParent::VforkFn& wait_for_vfork_child) {
      ResetSigterm();
      std::promise<pid_t> stopper_tid;
      ScopedThread stopper([&] {
        stopper_tid.set_value(gettid());
        while (true) {
          pause();
        }
      });
      wait_for_vfork_child(stopper_tid.get_future().get());
      while (true) {
        pause();
      }
    });
    pid_t const pid = process.pid();
    VforkTids const tids = process.WaitForVfork();

    // The stopper enters a group stop. The main thread cannot stop until the
    // vfork(2) child exits.
    TEST_PCHECK(tgkill(pid, tids.sibling, SIGSTOP) == 0);
    TEST_CHECK_NO_ERRNO(WaitForTask(pid, tids.sibling, SIGTERM, "T"));
    TEST_PCHECK(kill(pid, SIGTERM) == 0);

    // The main thread stops when the vfork(2) child exits, which completes the
    // group stop.
    process.ReleaseVforkChild();
    int const status = process.Wait(WUNTRACED);
    TEST_CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
    TEST_PCHECK(kill(pid, SIGCONT) == 0);
    TEST_CHECK(KilledBySigterm(process.Wait(0)));
    process.ReapVforkChild();
  }));
  EXPECT_EQ(ret, 0);
}

// Repeatedly runs fn in a child process that does not block SIGTERM, sends
// signals to the process once fn calls its argument, and tests that SIGTERM
// terminates the process. fn must not return.
void TestKilledBySigterm(
    int iterations, std::initializer_list<int> signals,
    const std::function<void(const std::function<void()>&)>& fn) {
  // Saves make the many iterations too slow.
  DisableSave ds;
  for (int i = 0; i < iterations; i++) {
    int ready_fds[2];
    ASSERT_THAT(pipe(ready_fds), SyscallSucceeds());
    FileDescriptor const ready_read(ready_fds[0]);
    FileDescriptor ready_write(ready_fds[1]);
    pid_t const child = fork();
    if (child == 0) {
      ResetSigterm();
      fn([&] {
        char const c = 0;
        TEST_PCHECK(WriteFd(ready_write.get(), &c, 1) == 1);
      });
      _exit(1);
    }
    ASSERT_THAT(child, SyscallSucceeds());
    ASSERT_THAT(close(ready_write.release()), SyscallSucceeds());
    char c;
    ASSERT_THAT(ReadFd(ready_read.get(), &c, 1), SyscallSucceedsWithValue(1));
    for (int const sig : signals) {
      ASSERT_THAT(kill(child, sig), SyscallSucceeds());
    }
    int status;
    ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
                SyscallSucceedsWithValue(child));
    EXPECT_TRUE(KilledBySigterm(status))
        << "iteration " << i << ": status " << status;
  }
}

// The main thread handles SIGUSR1, blocks SIGTERM, and runs. Another thread
// blocks neither signal and waits in pause(2). SIGUSR1 and then SIGTERM are
// sent to the process. SIGTERM must terminate the process, also when the main
// thread receives SIGUSR1 and has not handled it when SIGTERM is sent.
TEST(ProcessSignalTest, FatalSignalAfterHandledSignalWithIdleSibling) {
  TestKilledBySigterm(
      100, {SIGUSR1, SIGTERM}, [](const std::function<void()>& ready) {
        HandleSigusr1();
        sigset_t const usr1 = SignalSet({SIGUSR1});
        TEST_CHECK(pthread_sigmask(SIG_UNBLOCK, &usr1, nullptr) == 0);
        ScopedThread idle([] {
          while (true) {
            pause();
          }
        });
        sigset_t const term = SignalSet({SIGTERM});
        TEST_CHECK(pthread_sigmask(SIG_BLOCK, &term, nullptr) == 0);
        ready();
        volatile uint64_t n = 0;
        while (true) {
          n = n + 1;
        }
      });
}

// A process whose thread faults in pages when SIGTERM arrives terminates with
// SIGTERM, not with a signal from a page fault that the kill interrupts.
TEST(ProcessSignalTest, FatalSignalDuringPageFaults) {
  TestKilledBySigterm(20, {SIGTERM}, [](const std::function<void()>& ready) {
    constexpr size_t kSize = 64 << 20;
    void* const addr = mmap(nullptr, kSize, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(addr != MAP_FAILED);
    ScopedThread faulter([&] {
      ready();
      while (true) {
        for (size_t off = 0; off < kSize; off += kPageSize) {
          static_cast<volatile char*>(addr)[off] = 1;
        }
        TEST_PCHECK(madvise(addr, kSize, MADV_DONTNEED) == 0);
      }
    });
    while (true) {
      pause();
    }
  });
}

// After the thread that received the previous process-directed signal exits,
// a process-directed signal that the main thread blocks reaches another thread
// that does not block it. The search for a receiver starts at the thread that
// received the previous signal, so this checks the search start after that
// thread is reaped.
TEST(ProcessSignalTest, ReceiverAfterPreviousReceiverExits) {
  auto const ret = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
    HandleSigusr1();
    // The other threads inherit this signal mask.
    sigset_t const usr1 = SignalSet({SIGUSR1});
    TEST_CHECK(pthread_sigmask(SIG_BLOCK, &usr1, nullptr) == 0);

    // The first thread receives the first signal. The second thread blocks
    // SIGUSR1 until the first thread exits, and then receives the second
    // signal. In both, sigsuspend(2) returns only after the thread itself
    // handles a signal.
    sigset_t const none = SignalSet({});
    std::promise<pid_t> first_tid_promise;
    ScopedThread first([&] {
      first_tid_promise.set_value(gettid());
      TEST_CHECK_ERRNO(sigsuspend(&none), EINTR);
    });
    std::promise<pid_t> second_tid_promise;
    std::promise<void> first_reaped;
    ScopedThread second([&] {
      second_tid_promise.set_value(gettid());
      first_reaped.get_future().wait();
      TEST_CHECK_ERRNO(sigsuspend(&none), EINTR);
    });
    pid_t const pid = getpid();
    pid_t const first_tid = first_tid_promise.get_future().get();
    pid_t const second_tid = second_tid_promise.get_future().get();

    // Wait until the first thread is in sigsuspend(2).
    TEST_CHECK_NO_ERRNO(WaitForTask(pid, first_tid, SIGUSR1, /*state=*/""));
    TEST_PCHECK(kill(pid, SIGUSR1) == 0);
    first.Join();
    // Wait until the first thread is reaped.
    std::string const task_path = absl::StrCat("/proc/self/task/", first_tid);
    while (access(task_path.c_str(), F_OK) == 0) {
      sched_yield();
    }
    TEST_PCHECK(errno == ENOENT);

    first_reaped.set_value();
    // Wait until the second thread is in sigsuspend(2).
    TEST_CHECK_NO_ERRNO(WaitForTask(pid, second_tid, SIGUSR1, /*state=*/""));
    TEST_PCHECK(kill(pid, SIGUSR1) == 0);
    second.Join();
  }));
  EXPECT_EQ(ret, 0);
}

}  // namespace

}  // namespace testing
}  // namespace gvisor

int main(int argc, char** argv) {
  // These tests depend on delivering SIGALRM/SIGCHLD to the main thread or in
  // sigtimedwait. Block them so that any other threads created by TestInit will
  // also have them blocked.
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGALRM);
  sigaddset(&set, SIGCHLD);
  TEST_PCHECK(sigprocmask(SIG_BLOCK, &set, nullptr) == 0);

  gvisor::testing::TestInit(&argc, &argv);
  return gvisor::testing::RunAllTests();
}
