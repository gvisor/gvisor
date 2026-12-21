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

#include <fcntl.h>
#include <linux/prctl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/flags/flag.h"
#include "absl/strings/str_cat.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

ABSL_FLAG(int32_t, sigstop_test_child_fd, -1,
          "If nonnegative, run the SigstopTest child workload, which uses this "
          "socket to talk to the test.");

namespace gvisor {
namespace testing {

namespace {

// Exit code of the child workload.
constexpr int kChildExitCode = 10;

// The time between reads of a task's state.
constexpr absl::Duration kPollInterval = absl::Milliseconds(1);

// Returns the state character of thread tid of process pid, as shown in
// /proc/[pid]/task/[tid]/stat, or 'X' if there is no such thread. This does not
// use the file helpers in test/util, because they can save in save tests and
// the callers poll.
char TaskState(pid_t pid, pid_t tid) {
  std::string const path = absl::StrCat("/proc/", pid, "/task/", tid, "/stat");
  int const fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0 && (errno == ENOENT || errno == ESRCH)) {
    return 'X';
  }
  TEST_PCHECK(fd >= 0);
  char buf[512];
  ssize_t const n = ReadFd(fd, buf, sizeof(buf) - 1);
  bool const reaped = n < 0 && errno == ESRCH;
  TEST_PCHECK(n > 0 || reaped);
  TEST_PCHECK(close(fd) == 0);
  if (reaped) {
    return 'X';
  }
  buf[n] = '\0';
  // The state follows the command name, which is in parentheses.
  char const* const paren = strrchr(buf, ')');
  TEST_CHECK(paren != nullptr && paren[1] == ' ' && paren[2] != '\0');
  return paren[2];
}

// Waits until pid sleeps, and returns true. Returns false if pid is stopped or
// exits first.
bool WaitUntilSleeping(pid_t pid) {
  while (true) {
    char const state = TaskState(pid, pid);
    if (state == 'S') {
      return true;
    }
    if (state == 'T' || state == 'Z' || state == 'X') {
      return false;
    }
    absl::SleepFor(kPollInterval);
  }
}

// Waits until thread tid of process pid is stopped, and returns true. Returns
// false if the thread sleeps or exits: when a wait reports that a process
// stopped, each of its threads is stopped or about to stop.
bool WaitUntilStopped(pid_t pid, pid_t tid) {
  while (true) {
    char const state = TaskState(pid, tid);
    if (state == 'T') {
      return true;
    }
    if (state == 'S' || state == 'Z' || state == 'X') {
      return false;
    }
    absl::SleepFor(kPollInterval);
  }
}

// Returns a Cleanup that kills and reaps the child pid, unless a wait already
// reaped it: a wait for a stop or a continue also reaps a child that exited.
Cleanup KillAndReap(pid_t pid) {
  return Cleanup([pid] {
    siginfo_t info;
    if (waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT) < 0 &&
        errno == ECHILD) {
      return;
    }
    EXPECT_THAT(kill(pid, SIGKILL), SyscallSucceeds());
    EXPECT_THAT(RetryEINTR(waitpid)(pid, nullptr, 0),
                SyscallSucceedsWithValue(pid));
  });
}

// A child process that runs RunChild.
struct Child {
  pid_t pid;
  // The thread ID of the child's second thread.
  pid_t tid;
  // Connected to the child's second thread.
  FileDescriptor sock;
  // Kills and reaps the child.
  Cleanup cleanup;
};

// Starts a child process that runs RunChild, and waits until its second thread
// runs.
PosixErrorOr<Child> StartChild() {
  int fds[2];
  RETURN_ERROR_IF_SYSCALL_FAIL(
      socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds));
  FileDescriptor sock(fds[0]);
  FileDescriptor child_sock(fds[1]);
  // The child inherits only its own end.
  RETURN_ERROR_IF_SYSCALL_FAIL(fcntl(child_sock.get(), F_SETFD, 0));

  pid_t pid = -1;
  int execve_errno = 0;
  ASSIGN_OR_RETURN_ERRNO(
      Cleanup cleanup,
      ForkAndExec("/proc/self/exe",
                  {"/proc/self/exe",
                   absl::StrCat("--sigstop_test_child_fd=", child_sock.get())},
                  {}, nullptr, &pid, &execve_errno));
  if (execve_errno != 0) {
    return PosixError(execve_errno, "execve");
  }
  // KillAndReap replaces the Cleanup from ForkAndExec, which signals pid even
  // after it is reaped.
  cleanup.Release();
  cleanup = KillAndReap(pid);
  child_sock.reset();

  pid_t tid;
  ssize_t const n = ReadFd(sock.get(), &tid, sizeof(tid));
  RETURN_ERROR_IF_SYSCALL_FAIL(n);
  if (n != sizeof(tid)) {
    return PosixError(EPIPE, "child exited before it reported its thread ID");
  }
  return Child{pid, tid, std::move(sock), std::move(cleanup)};
}

// Runs in the child process that StartChild starts. The second thread reports
// its thread ID, echoes one byte, then exits the process when it receives a
// second byte. The main thread sleeps.
void RunChild(int fd) {
  ScopedThread t([fd] {
    pid_t const tid = gettid();
    TEST_PCHECK(WriteFd(fd, &tid, sizeof(tid)) == sizeof(tid));
    char c;
    TEST_PCHECK(ReadFd(fd, &c, 1) == 1);
    TEST_PCHECK(WriteFd(fd, &c, 1) == 1);
    TEST_PCHECK(ReadFd(fd, &c, 1) == 1);
    exit(kChildExitCode);
  });
  while (true) {
    pause();
  }
}

TEST(SigstopTest, Correctness) {
  Child child = ASSERT_NO_ERRNO_AND_VALUE(StartChild());

  ASSERT_THAT(kill(child.pid, SIGSTOP), SyscallSucceeds());
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child.pid, &status, WUNTRACED),
              SyscallSucceedsWithValue(child.pid));
  ASSERT_TRUE(WIFSTOPPED(status)) << status;
  ASSERT_EQ(SIGSTOP, WSTOPSIG(status));

  // SIGSTOP stops all threads in the process.
  ASSERT_TRUE(WaitUntilStopped(child.pid, child.pid));
  ASSERT_TRUE(WaitUntilStopped(child.pid, child.tid));

  // The second thread cannot echo the byte while it is stopped.
  constexpr char kByte = 'x';
  ASSERT_THAT(WriteFd(child.sock.get(), &kByte, 1),
              SyscallSucceedsWithValue(1));
  struct pollfd pfd = {.fd = child.sock.get(), .events = POLLIN};
  EXPECT_THAT(RetryEINTR(poll)(&pfd, 1, 0), SyscallSucceedsWithValue(0));
  EXPECT_THAT(RetryEINTR(waitpid)(child.pid, &status, WNOHANG),
              SyscallSucceedsWithValue(0));

  // Resume the child.
  ASSERT_THAT(kill(child.pid, SIGCONT), SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(waitpid)(child.pid, &status, WCONTINUED),
              SyscallSucceedsWithValue(child.pid));
  ASSERT_TRUE(WIFCONTINUED(status)) << status;

  // SIGCONT resumes all threads in the process.
  ASSERT_TRUE(WaitUntilSleeping(child.pid));

  // The second thread echoes the byte. After the second byte, the child exits.
  char c;
  ASSERT_THAT(ReadFd(child.sock.get(), &c, 1), SyscallSucceedsWithValue(1));
  EXPECT_EQ(c, kByte);
  ASSERT_THAT(WriteFd(child.sock.get(), &kByte, 1),
              SyscallSucceedsWithValue(1));
  ASSERT_THAT(RetryEINTR(waitpid)(child.pid, &status, 0),
              SyscallSucceedsWithValue(child.pid));
  child.cleanup.Release();
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kChildExitCode)
      << status;
}

TEST(SigstopTest, WaitidCorrectness) {
  Child child = ASSERT_NO_ERRNO_AND_VALUE(StartChild());

  ASSERT_THAT(kill(child.pid, SIGSTOP), SyscallSucceeds());

  siginfo_t info;
  ASSERT_THAT(RetryEINTR(waitid)(P_PID, child.pid, &info, WSTOPPED),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(info.si_signo, SIGCHLD);
  EXPECT_EQ(info.si_code, CLD_STOPPED);
  EXPECT_EQ(info.si_status, SIGSTOP);
  EXPECT_EQ(info.si_pid, child.pid);

  ASSERT_THAT(kill(child.pid, SIGCONT), SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(waitid)(P_PID, child.pid, &info, WCONTINUED),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(info.si_code, CLD_CONTINUED);

  ASSERT_THAT(kill(child.pid, SIGKILL), SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(waitid)(P_PID, child.pid, &info, WEXITED),
              SyscallSucceedsWithValue(0));
  child.cleanup.Release();
  EXPECT_EQ(info.si_code, CLD_KILLED);
}

// Blocks until a signal kills the process. Runs in a process that shares the
// test's address space and thread pointer, so it must not use libc functions
// that write to thread-local storage. syscall(2) writes errno only on failure,
// and ppoll returns only after a signal handler runs; there are none.
int BlockUntilKilled(void*) {
  while (true) {
    syscall(SYS_ppoll, nullptr, 0, nullptr, nullptr, 0);
  }
}

TEST(SigstopTest, SIGCONTAbortsSIGSTOP) {
  DisableSave ds;  // Creates many processes across many threads.
  constexpr size_t kIterCount = 10;
  // Longer than kPollInterval, to limit the load from many threads.
  static constexpr absl::Duration kChildPollInterval = absl::Milliseconds(10);
  std::array<std::unique_ptr<ScopedThread>, 100> threads;
  std::atomic<bool> failed{false};

  // The race takes a while to manifest, hence we use many threads.
  for (auto& thread : threads) {
    thread = std::make_unique<ScopedThread>([&failed] {
      // The children share the test's address space because fork(2) is slow
      // here: the parent and the child copy each page that they write after
      // the fork, and the libc wrapper writes to every malloc arena while it
      // holds a lock that serializes the threads. Each child is dead before
      // the next one uses the stack.
      alignas(16) char stack[4 << 10];
      void* const stack_top = stack + sizeof(stack);
      for (size_t j = 0; j < kIterCount; ++j) {
        if (failed.load(std::memory_order_relaxed)) {
          return;
        }

        pid_t const pid =
            clone(BlockUntilKilled, stack_top, CLONE_VM | SIGCHLD, nullptr);
        ASSERT_THAT(pid, SyscallSucceeds());
        Cleanup cleanup = KillAndReap(pid);

        ASSERT_THAT(kill(pid, SIGSTOP), SyscallSucceeds());
        ASSERT_THAT(kill(pid, SIGCONT), SyscallSucceeds());

        // SIGTERM kills the child if it runs, but stays pending if it is
        // stopped. After SIGCONT is sent, the child must never be stopped. If
        // it is, a wait does not always report the stop, so also check the
        // state of the child.
        ASSERT_THAT(kill(pid, SIGTERM), SyscallSucceeds());
        int status;
        pid_t waited;
        while (true) {
          waited = waitpid(pid, &status, WUNTRACED | WNOHANG);
          ASSERT_THAT(waited, SyscallSucceeds());
          if (waited == pid || TaskState(pid, pid) == 'T') {
            break;
          }
          absl::SleepFor(kChildPollInterval);
        }
        if (waited == 0 || WIFSTOPPED(status)) {
          failed.store(true, std::memory_order_relaxed);
          return;
        }
        // Another thread's child can now get the same PID.
        cleanup.Release();
        EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM)
            << status;
      }
    });
  }

  for (auto& thread : threads) {
    thread->Join();
  }
  EXPECT_FALSE(failed.load(std::memory_order_relaxed));
}

absl::Duration MonotonicNow() {
  struct timespec ts;
  TEST_PCHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
  return absl::DurationFromTimespec(ts);
}

// The result of a nanosleep(2) in a child process.
struct SleepResult {
  int ret;
  int err;
  // The remaining time that nanosleep reports, if a signal interrupts it.
  struct timespec rem;
  // The time after nanosleep returned.
  struct timespec finish;
};

// Runs in a child process. Sleeps for the given duration, writes a SleepResult
// to fd, and exits.
[[noreturn]] void SleepInChild(int fd, absl::Duration duration) {
  // Do not outlive the test.
  TEST_PCHECK(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0);
  // On Linux, the remaining time includes the timer slack, which is inherited.
  // gVisor has no timer slack.
  if (!IsRunningOnGvisor()) {
    TEST_PCHECK(prctl(PR_SET_TIMERSLACK, 1) == 0);
  }
  // SIGUSR1 interrupts the sleep.
  struct sigaction sa = {};
  sa.sa_handler = +[](int) {};
  TEST_PCHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);
  struct timespec const ts = absl::ToTimespec(duration);
  struct timespec rem;
  // libc can implement nanosleep with clock_nanosleep(2).
  int const ret = syscall(SYS_nanosleep, &ts, &rem);
  int const err = errno;
  struct timespec finish;
  TEST_PCHECK(clock_gettime(CLOCK_MONOTONIC, &finish) == 0);
  SleepResult r = {.ret = ret, .err = err, .finish = finish};
  if (ret == -1 && err == EINTR) {
    r.rem = rem;
  }
  TEST_PCHECK(WriteFd(fd, &r, sizeof(r)) == sizeof(r));
  _exit(0);
}

// When a stop signal interrupts nanosleep(2), the sleep restarts with its
// original absolute expiration time: time spent stopped counts toward the
// sleep.
TEST(SigstopTest, RestartSyscall) {
  // Long enough that the sleep does not expire.
  constexpr absl::Duration kSleep = absl::Hours(1);
  constexpr absl::Duration kStop = absl::Seconds(1);
  // The largest difference between the clocks and timers that the child's
  // sleep and the test use.
  constexpr absl::Duration kTimerSlack = absl::Milliseconds(1);

  const DisableSave ds;  // Timing-related.

  int fds[2];
  ASSERT_THAT(pipe2(fds, O_CLOEXEC), SyscallSucceeds());
  FileDescriptor const read_fd(fds[0]);
  FileDescriptor write_fd(fds[1]);
  absl::Duration const started = MonotonicNow();
  pid_t const pid = fork();
  if (pid == 0) {
    SleepInChild(write_fd.get(), kSleep);
  }
  ASSERT_THAT(pid, SyscallSucceeds());
  Cleanup cleanup = KillAndReap(pid);
  write_fd.reset();

  // The child blocks only in nanosleep.
  ASSERT_TRUE(WaitUntilSleeping(pid));
  ASSERT_THAT(kill(pid, SIGSTOP), SyscallSucceeds());
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(pid, &status, WUNTRACED),
              SyscallSucceedsWithValue(pid));
  ASSERT_TRUE(WIFSTOPPED(status)) << status;
  ASSERT_EQ(SIGSTOP, WSTOPSIG(status));

  absl::Duration const stopped = MonotonicNow();
  absl::SleepFor(kStop);
  ASSERT_THAT(RetryEINTR(waitpid)(pid, &status, WNOHANG),
              SyscallSucceedsWithValue(0));
  absl::Duration const continued = MonotonicNow();

  ASSERT_THAT(kill(pid, SIGCONT), SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(waitpid)(pid, &status, WCONTINUED),
              SyscallSucceedsWithValue(pid));
  ASSERT_TRUE(WIFCONTINUED(status)) << status;

  // The sleep restarts. Interrupt it to get the remaining time.
  ASSERT_TRUE(WaitUntilSleeping(pid));
  ASSERT_THAT(kill(pid, SIGUSR1), SyscallSucceeds());
  SleepResult r;
  ASSERT_THAT(ReadFd(read_fd.get(), &r, sizeof(r)),
              SyscallSucceedsWithValue(sizeof(r)));
  ASSERT_EQ(r.ret, -1);
  ASSERT_EQ(r.err, EINTR);
  // The sleep began before the stop and was interrupted after the continue.
  EXPECT_LE(absl::DurationFromTimespec(r.rem),
            kSleep - (continued - stopped) + kTimerSlack);
  // The sleep began after the fork and was interrupted before the child read
  // the clock.
  EXPECT_GE(
      absl::DurationFromTimespec(r.rem),
      kSleep - (absl::DurationFromTimespec(r.finish) - started) - kTimerSlack);

  ASSERT_THAT(RetryEINTR(waitpid)(pid, &status, 0),
              SyscallSucceedsWithValue(pid));
  cleanup.Release();
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

// When a sleep expires while the process is stopped, nanosleep(2) returns 0
// after the process continues.
TEST(SigstopTest, RestartedSleepCompletes) {
  constexpr absl::Duration kSleep = absl::Milliseconds(500);

  const DisableSave ds;  // Timing-related.

  // Try again if the sleep ends before the child stops.
  while (true) {
    int fds[2];
    ASSERT_THAT(pipe2(fds, O_CLOEXEC), SyscallSucceeds());
    FileDescriptor const read_fd(fds[0]);
    FileDescriptor write_fd(fds[1]);
    pid_t const pid = fork();
    if (pid == 0) {
      SleepInChild(write_fd.get(), kSleep);
    }
    ASSERT_THAT(pid, SyscallSucceeds());
    Cleanup cleanup = KillAndReap(pid);
    write_fd.reset();

    // If the child already exited, the waitpid below reports that.
    WaitUntilSleeping(pid);
    ASSERT_THAT(kill(pid, SIGSTOP), SyscallSucceeds());
    int status;
    ASSERT_THAT(RetryEINTR(waitpid)(pid, &status, WUNTRACED),
                SyscallSucceedsWithValue(pid));
    if (WIFEXITED(status)) {
      cleanup.Release();
      ASSERT_EQ(WEXITSTATUS(status), 0);
      continue;
    }
    ASSERT_TRUE(WIFSTOPPED(status)) << status;
    absl::Duration const stopped = MonotonicNow();
    absl::SleepFor(kSleep);
    ASSERT_THAT(kill(pid, SIGCONT), SyscallSucceeds());

    SleepResult r;
    ASSERT_THAT(ReadFd(read_fd.get(), &r, sizeof(r)),
                SyscallSucceedsWithValue(sizeof(r)));
    EXPECT_EQ(r.ret, 0) << r.err;
    ASSERT_THAT(RetryEINTR(waitpid)(pid, &status, 0),
                SyscallSucceedsWithValue(pid));
    cleanup.Release();
    ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
    if (absl::DurationFromTimespec(r.finish) >= stopped) {
      return;
    }
  }
}

}  // namespace

}  // namespace testing
}  // namespace gvisor

int main(int argc, char** argv) {
  gvisor::testing::TestInit(&argc, &argv);

  int const fd = absl::GetFlag(FLAGS_sigstop_test_child_fd);
  if (fd >= 0) {
    gvisor::testing::RunChild(fd);
  }

  return gvisor::testing::RunAllTests();
}
