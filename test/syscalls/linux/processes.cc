// Copyright 2021 The gVisor Authors.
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
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/prctl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstring>
#include <iostream>
#include <memory>
#include <ostream>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/flags/flag.h"
#include "absl/strings/str_format.h"
#include "absl/strings/string_view.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

ABSL_FLAG(bool, processes_test_exec_swap, false,
          "If true, run the ExecSwap function.");
ABSL_FLAG(int, processes_test_exec_swap_pre_clone_pid, -1,
          "Process ID from before clone; required when using "
          "--processes_test_exec_swap.");
ABSL_FLAG(int, processes_test_exec_swap_pre_clone_tid, -1,
          "Thread ID from before clone; required when using "
          "--processes_test_exec_swap.");
ABSL_FLAG(int, processes_test_exec_swap_pre_exec_pid, -1,
          "Process ID from before exec; required when using "
          "--processes_test_exec_swap.");
ABSL_FLAG(int, processes_test_exec_swap_pre_exec_tid, -1,
          "Thread ID from before exec; required when using "
          "--processes_test_exec_swap.");
ABSL_FLAG(int, processes_test_exec_swap_pipe_fd, -1,
          "File descriptor to write data to; required when using "
          "--processes_test_exec_swap.");

namespace gvisor {
namespace testing {

int testSetPGIDOfZombie(void* arg) {
  int p[2];

  TEST_PCHECK(pipe(p) == 0);

  pid_t pid = fork();
  if (pid == 0) {
    pid = fork();
    // Create a second child to repeat one of syzkaller reproducers.
    if (pid == 0) {
      pid = getpid();
      TEST_PCHECK(setpgid(pid, 0) == 0);
      TEST_PCHECK(WriteFd(p[1], &pid, sizeof(pid)) == sizeof(pid));
      _exit(0);
    }
    TEST_PCHECK(pid > 0);
    _exit(0);
  }
  close(p[1]);
  TEST_PCHECK(pid > 0);

  // Get PID of the second child.
  pid_t cpid;
  TEST_PCHECK(ReadFd(p[0], &cpid, sizeof(cpid)) == sizeof(cpid));

  // Wait for both pipe writers to close.
  int c;
  TEST_PCHECK(ReadFd(p[0], &c, sizeof(c)) == 0);

  // Pipe EOF can precede reparenting the second child. Wait for the first child
  // to exit, but leave its zombie available for setpgid below.
  siginfo_t info;
  TEST_PCHECK(RetryEINTR(waitid)(P_PID, pid, &info, WEXITED | WNOWAIT) == 0);

  // Wait the second child process to collect its zombie.
  int status;
  TEST_PCHECK(RetryEINTR(waitpid)(cpid, &status, 0) == cpid);

  // Set the child's group.
  TEST_PCHECK(setpgid(pid, pid) == 0);

  TEST_PCHECK(RetryEINTR(waitpid)(-pid, &status, 0) == pid);

  TEST_PCHECK(status == 0);
  _exit(0);
}

TEST(Processes, SetPGIDOfZombie) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // Fork a test process in a new PID namespace, because it needs to manipulate
  // with reparented processes.
  struct clone_arg {
    // Reserve some space for clone() to locate arguments and retcode in this
    // place.
    char stack[128] __attribute__((aligned(16)));
    char stack_ptr[0];
  } ca;
  pid_t pid;
  ASSERT_THAT(pid = clone(testSetPGIDOfZombie, ca.stack_ptr,
                          CLONE_NEWPID | SIGCHLD, &ca),
              SyscallSucceeds());

  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(pid, &status, 0),
              SyscallSucceedsWithValue(pid));
  EXPECT_EQ(status, 0);
}

// Sibling thread group C for SetsidOrphansSharedSignalHandlers below: it shares
// its creator's signal handlers and idles in the process group until killed.
int idleUntilKilled(void* arg) {
  while (true) {
    pause();
  }
  return 0;
}

// Runs as process B: create sibling C, a distinct thread group that shares B's
// signal handlers (clone(CLONE_VM|CLONE_SIGHAND) without CLONE_THREAD) and
// stays in B's process group, then call setsid(2).
void setsidWithSharedSignalHandlersSibling() {
  char stack[4096] __attribute__((aligned(16)));
  pid_t c = clone(idleUntilKilled, stack + sizeof(stack),
                  CLONE_VM | CLONE_SIGHAND | SIGCHLD, nullptr);
  TEST_PCHECK(c > 0);

  // setsid(2) moves B into a new session, orphaning its old process group while
  // C, which shares B's signal handlers (and thus the signal mutex), remains in
  // it. This previously self-deadlocked the sentry in
  // ProcessGroup.handleOrphan.
  int r = setsid();

  // Reap C regardless of the outcome.
  TEST_PCHECK(kill(c, SIGKILL) == 0);
  int status;
  TEST_PCHECK(RetryEINTR(waitpid)(c, &status, 0) == c);

  TEST_PCHECK(r != -1);
  _exit(0);
}

// Regression test: setsid(2) must not deadlock when it orphans a process group
// that still contains a thread group sharing the caller's signal handlers.
TEST(Processes, SetsidOrphansSharedSignalHandlers) {
  pid_t a = fork();
  if (a == 0) {
    // Process A: create a fresh session so its process group has no ancestors
    // (i.e. is an orphan), then fork B into it.
    TEST_PCHECK(setsid() != -1);
    pid_t b = fork();
    if (b == 0) {
      setsidWithSharedSignalHandlersSibling();
      _exit(1);  // Unreachable.
    }
    TEST_PCHECK(b > 0);
    int status;
    TEST_PCHECK(RetryEINTR(waitpid)(b, &status, 0) == b);
    TEST_PCHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    _exit(0);
  }
  ASSERT_THAT(a, SyscallSucceeds());

  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(a, &status, 0), SyscallSucceedsWithValue(a));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << "process A exited with status " << status;
}

// Forks a member of the caller's process group that stops itself and idles.
// SIGHUP kills it, even if the test runner ignores SIGHUP: it restores the
// default before stopping, so no SIGHUP can arrive while it is still ignored.
pid_t forkStoppedMember() {
  pid_t s = fork();
  if (s == 0) {
    TEST_PCHECK(signal(SIGHUP, SIG_DFL) != SIG_ERR);
    TEST_PCHECK(raise(SIGSTOP) == 0);
    while (true) {
      pause();
    }
  }
  TEST_PCHECK(s > 0);
  int status;
  TEST_PCHECK(RetryEINTR(waitpid)(s, &status, WUNTRACED) == s);
  TEST_PCHECK(WIFSTOPPED(status));
  return s;
}

// A member exiting from a process group that was already orphaned does not
// orphan it, so its stopped members must not get SIGHUP and SIGCONT.
TEST(Processes, ExitFromOrphanedGroupDoesNotSignalStoppedMembers) {
  pid_t a = fork();
  if (a == 0) {
    // A new session's group is orphaned from the start.
    TEST_PCHECK(setsid() != -1);
    pid_t s = forkStoppedMember();

    sigset_t hup;
    sigemptyset(&hup);
    sigaddset(&hup, SIGHUP);
    TEST_PCHECK(sigprocmask(SIG_BLOCK, &hup, nullptr) == 0);

    pid_t e = fork();
    if (e == 0) {
      _exit(0);
    }
    TEST_PCHECK(e > 0);
    int status;
    TEST_PCHECK(RetryEINTR(waitpid)(e, &status, 0) == e);

    sigset_t pending;
    TEST_PCHECK(sigpending(&pending) == 0);
    bool signaled = sigismember(&pending, SIGHUP);
    absl::SleepFor(absl::Milliseconds(100));
    signaled |= RetryEINTR(waitpid)(s, &status, WNOHANG) == s;

    TEST_PCHECK(kill(s, SIGKILL) == 0 || errno == ESRCH);
    RetryEINTR(waitpid)(s, &status, 0);
    _exit(signaled ? 1 : 0);
  }
  ASSERT_THAT(a, SyscallSucceeds());

  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(a, &status, 0), SyscallSucceedsWithValue(a));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << "the exit sent SIGHUP to an already orphaned group; status " << status;
}

// The exit that orphans a process group with a stopped member still sends it
// SIGHUP, which kills it.
TEST(Processes, ExitThatOrphansGroupSignalsStoppedMembers) {
  int p[2];
  ASSERT_THAT(pipe(p), SyscallSucceeds());

  pid_t m = fork();
  if (m == 0) {
    // M's own session, so that once A exits, S's new parent is in another
    // session and nothing outside the group keeps it from being orphaned.
    TEST_PCHECK(setsid() != -1);
    pid_t a = fork();
    if (a == 0) {
      // A leads group G, linked to M's group in the same session.
      TEST_PCHECK(setpgid(0, 0) == 0);
      pid_t s = forkStoppedMember();
      TEST_PCHECK(WriteFd(p[1], &s, sizeof(s)) == sizeof(s));
      _exit(0);
    }
    TEST_PCHECK(a > 0);
    close(p[1]);
    int status;
    TEST_PCHECK(RetryEINTR(waitpid)(a, &status, 0) == a);
    _exit(WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1);
  }
  ASSERT_THAT(m, SyscallSucceeds());
  ASSERT_THAT(close(p[1]), SyscallSucceeds());

  pid_t s;
  ASSERT_THAT(ReadFd(p[0], &s, sizeof(s)), SyscallSucceedsWithValue(sizeof(s)));
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(m, &status, 0), SyscallSucceedsWithValue(m));
  ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);

  // S holds the pipe's last write end, so EOF means SIGHUP killed it.
  struct pollfd pfd = {.fd = p[0], .events = POLLIN};
  int n = RetryEINTR(poll)(&pfd, 1, 10000);
  if (n != 1) {
    kill(s, SIGKILL);
  }
  ASSERT_EQ(n, 1) << "stopped member was not signaled when its group became "
                     "orphaned";
  char c;
  EXPECT_THAT(ReadFd(p[0], &c, 1), SyscallSucceedsWithValue(0));
  close(p[0]);
}

namespace {

constexpr int kOrphanTimeoutMs = 10000;

void SignalPipe(int fd) {
  char b = 1;
  TEST_PCHECK(WriteFd(fd, &b, 1) == 1);
  close(fd);
}

bool WaitPipe(int fd) {
  char b = 0;
  bool ok = ReadFd(fd, &b, 1) == 1;
  close(fd);
  return ok;
}

void WaitPipeEOF(int fd) {
  char b = 0;
  TEST_PCHECK(ReadFd(fd, &b, 1) == 0);
  close(fd);
}

bool WaitExitedZero(pid_t pid) {
  int st = 0;
  TEST_PCHECK(RetryEINTR(waitpid)(pid, &st, 0) == pid);
  return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

bool WaitSignaled(pid_t pid, int sig) {
  int st = 0;
  TEST_PCHECK(RetryEINTR(waitpid)(pid, &st, 0) == pid);
  return WIFSIGNALED(st) && WTERMSIG(st) == sig;
}

bool ReapAllExitedZero() {
  int count = 0;
  bool ok = true;
  int st = 0;
  while (RetryEINTR(waitpid)(-1, &st, 0) > 0) {
    count++;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
      ok = false;
    }
  }
  TEST_PCHECK(errno == ECHILD);
  return count > 0 && ok;
}

// Runs fn in a forked session leader configured as a child subreaper and
// returns its raw wait status (0 when fn returns true).
PosixErrorOr<int> RunInSubreaperSession(bool (*fn)()) {
  pid_t r = fork();
  if (r < 0) {
    return PosixError(errno, "fork");
  }
  if (r == 0) {
    TEST_PCHECK(setsid() != -1);
    TEST_PCHECK(prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
    _exit(fn() ? 0 : 1);
  }
  MaybeSave();
  int status = 0;
  if (RetryEINTR(waitpid)(r, &status, 0) != r) {
    return PosixError(errno, "waitpid");
  }
  MaybeSave();
  return status;
}

// Blocks SIGHUP and restores its default disposition so pending SIGHUP is
// queued even if the test runner ignores it.
void BlockSighup() {
  sigset_t hup;
  sigemptyset(&hup);
  sigaddset(&hup, SIGHUP);
  TEST_PCHECK(sigprocmask(SIG_BLOCK, &hup, nullptr) == 0);
  TEST_PCHECK(signal(SIGHUP, SIG_DFL) != SIG_ERR);
}

bool IsSighupPending() {
  sigset_t pending;
  TEST_PCHECK(sigpending(&pending) == 0);
  return sigismember(&pending, SIGHUP) == 1;
}

// Forks a child that exits 0 immediately (optionally in its own process group)
// and waits until it is an unreaped zombie.
pid_t ForkZombie(bool own_pg = false) {
  pid_t z = fork();
  if (z == 0) {
    if (own_pg) {
      TEST_PCHECK(setpgid(0, 0) == 0);
    }
    _exit(0);
  }
  TEST_PCHECK(z > 0);
  siginfo_t info = {};
  TEST_PCHECK(RetryEINTR(waitid)(P_PID, z, &info, WEXITED | WNOWAIT) == 0);
  TEST_CHECK(info.si_code == CLD_EXITED && info.si_status == 0);
  return z;
}

// Forks a member of the current process group that blocks SIGHUP, stops
// itself, and once continued exits 1 if SIGHUP is pending or 0 otherwise.
pid_t ForkStoppedSighupProbe() {
  pid_t s = fork();
  if (s == 0) {
    BlockSighup();
    TEST_PCHECK(raise(SIGSTOP) == 0);
    _exit(IsSighupPending() ? 1 : 0);
  }
  TEST_PCHECK(s > 0);
  int status = 0;
  TEST_PCHECK(RetryEINTR(waitpid)(s, &status, WUNTRACED) == s);
  TEST_CHECK(WIFSTOPPED(status));
  return s;
}

// Reaps a child created by ForkStoppedSighupProbe and returns true if it
// stayed stopped with no pending SIGHUP before being continued here.
bool ProbeStayedStoppedWithoutSighup(pid_t s) {
  int st = 0;
  pid_t w = RetryEINTR(waitpid)(s, &st, WNOHANG | WCONTINUED);
  TEST_PCHECK(w >= 0);
  if (w != 0) {
    if (!WIFEXITED(st) && !WIFSIGNALED(st)) {
      TEST_PCHECK(kill(s, SIGKILL) == 0 || errno == ESRCH);
      RetryEINTR(waitpid)(s, &st, 0);
    }
    return false;
  }
  TEST_PCHECK(kill(s, SIGCONT) == 0);
  return WaitExitedZero(s);
}

// Forks a child in a new process group with a stopped probe and SIGHUP blocked,
// waits until it is ready, and returns its PID. Once signaled on check_pipe[0],
// the child verifies neither it nor its stopped probe received SIGHUP.
pid_t ForkProbeGroup(int check_pipe[2], int extra_close_fd = -1) {
  int ready[2];
  TEST_PCHECK(pipe(ready) == 0);
  pid_t c = fork();
  if (c == 0) {
    close(ready[0]);
    close(check_pipe[1]);
    if (extra_close_fd >= 0) {
      close(extra_close_fd);
    }
    TEST_PCHECK(setpgid(0, 0) == 0);
    pid_t s = ForkStoppedSighupProbe();
    BlockSighup();
    SignalPipe(ready[1]);

    bool got_check = WaitPipe(check_pipe[0]);
    bool got_hup = IsSighupPending();
    bool s_ok = ProbeStayedStoppedWithoutSighup(s);
    _exit(got_check && !got_hup && s_ok ? 0 : 1);
  }
  TEST_PCHECK(c > 0);
  close(ready[1]);
  TEST_CHECK(WaitPipe(ready[0]));
  return c;
}

// Waits up to timeout_ms for fd to become readable or hit EOF, leaving fd open.
bool WaitForPipeReadable(int fd, int timeout_ms) {
  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  return RetryEINTR(poll)(&pfd, 1, timeout_ms) == 1;
}

// Waits up to timeout_ms for EOF on fd, leaving fd open (unlike WaitPipeEOF).
bool WaitForPipeEOF(int fd, int timeout_ms) {
  if (!WaitForPipeReadable(fd, timeout_ms)) {
    return false;
  }
  char c = 0;
  return ReadFd(fd, &c, 1) == 0;
}

// Forks a member of the current process group that blocks SIGHUP, stops
// itself, and once continued writes 1 (if SIGHUP is pending) or 0 to
// report_write_fd and pauses until killed. Staying alive keeps WCONTINUED
// observable without racing child exit.
pid_t ForkStoppedPersistentProbeTo(int report_write_fd) {
  pid_t s = fork();
  if (s == 0) {
    BlockSighup();
    TEST_PCHECK(raise(SIGSTOP) == 0);
    char hup = IsSighupPending() ? 1 : 0;
    TEST_PCHECK(WriteFd(report_write_fd, &hup, 1) == 1);
    close(report_write_fd);
    while (true) {
      pause();
    }
  }
  TEST_PCHECK(s > 0);
  int st = 0;
  TEST_PCHECK(RetryEINTR(waitpid)(s, &st, WUNTRACED) == s);
  TEST_CHECK(WIFSTOPPED(st));
  return s;
}

pid_t ForkStoppedPersistentProbe(int* report_fd) {
  int p[2];
  TEST_PCHECK(pipe(p) == 0);
  pid_t s = ForkStoppedPersistentProbeTo(p[1]);
  close(p[1]);
  *report_fd = p[0];
  return s;
}

bool CheckPersistentProbeStopped(pid_t s, bool* reaped) {
  int st = 0;
  pid_t w = RetryEINTR(waitpid)(s, &st, WNOHANG | WCONTINUED);
  TEST_PCHECK(w >= 0);
  if (w == s && (WIFEXITED(st) || WIFSIGNALED(st))) {
    *reaped = true;
  }
  return w == 0;
}

bool ReapPersistentProbe(pid_t s, int report_fd, bool reaped,
                         bool check_sighup) {
  bool ok = false;
  if (check_sighup && !reaped &&
      WaitForPipeReadable(report_fd, kOrphanTimeoutMs)) {
    char hup = 0;
    ok = ReadFd(report_fd, &hup, 1) == 1 && hup == 1;
  }
  if (!reaped) {
    TEST_PCHECK(kill(s, SIGKILL) == 0 || errno == ESRCH);
    int st = 0;
    RetryEINTR(waitpid)(s, &st, 0);
  }
  close(report_fd);
  return ok;
}

// Polls task pid's own /proc stat entry for zombie state using bounded short
// relative sleeps so a save/resume pause consumes at most one iteration.
bool WaitForTaskZombie(pid_t pid) {
  char path[64];
  int len =
      absl::SNPrintF(path, sizeof(path), "/proc/%d/task/%d/stat", pid, pid);
  TEST_CHECK(len > 0 && len < static_cast<int>(sizeof(path)));
  constexpr int kAttempts = kOrphanTimeoutMs / 2;
  for (int i = 0; i <= kAttempts; ++i) {
    int fd = RetryEINTR(open)(path, O_RDONLY);
    if (fd >= 0) {
      char buf[256];
      int n = ReadFd(fd, buf, sizeof(buf) - 1);
      close(fd);
      if (n > 0) {
        buf[n] = '\0';
        const char* rparen = std::strrchr(buf, ')');
        if (rparen != nullptr && rparen + 2 < buf + n && rparen[1] == ' ' &&
            rparen[2] == 'Z') {
          return true;
        }
      }
    }
    if (i < kAttempts) {
      absl::SleepFor(absl::Milliseconds(2));
    }
  }
  return false;
}

// Forks a child P that creates a stopped child S in the current process group,
// moves into a new session (leaving S behind), waits for a byte on go_fd, and
// exits 0 iff S dies from SIGHUP within kOrphanTimeoutMs.
pid_t ForkDetachedStoppedWatcher(int go_fd, int close_fd) {
  int ready[2];
  TEST_PCHECK(pipe(ready) == 0);
  pid_t p = fork();
  if (p == 0) {
    close(ready[0]);
    if (close_fd >= 0) {
      close(close_fd);
    }
    int s_eof[2];
    TEST_PCHECK(pipe(s_eof) == 0);
    pid_t s = forkStoppedMember();
    close(s_eof[1]);
    if (setsid() == -1) {
      kill(s, SIGKILL);
      int st = 0;
      RetryEINTR(waitpid)(s, &st, 0);
      _exit(2);
    }
    SignalPipe(ready[1]);

    bool got_go = WaitPipe(go_fd);
    bool eof = got_go && WaitForPipeEOF(s_eof[0], kOrphanTimeoutMs);
    close(s_eof[0]);
    if (!eof) {
      kill(s, SIGKILL);
    }
    bool s_hup = WaitSignaled(s, SIGHUP);
    _exit(eof && s_hup ? 0 : 1);
  }
  TEST_PCHECK(p > 0);
  close(ready[1]);
  TEST_CHECK(WaitPipe(ready[0]));
  return p;
}

// Forks a short-lived child that joins pgid and exits 0.
void JoinGroupAndExit(pid_t pgid) {
  pid_t e = fork();
  if (e == 0) {
    TEST_PCHECK(setpgid(0, pgid) == 0);
    _exit(0);
  }
  TEST_PCHECK(e > 0);
  TEST_CHECK(WaitExitedZero(e));
}

}  // namespace

// A member reparented to a parent in another process group of the same session
// keeps the group non-orphaned. When that reparented member exits, the group
// must still stay non-orphaned if another member has a same-session parent.
TEST(Processes, ReparentedMemberExitDoesNotOrphanGroup) {
  auto res = RunInSubreaperSession([] {
    int p_done[2];
    TEST_PCHECK(pipe(p_done) == 0);

    pid_t a = fork();
    if (a == 0) {
      close(p_done[1]);
      TEST_PCHECK(setpgid(0, 0) == 0);
      pid_t s = ForkStoppedSighupProbe();
      BlockSighup();

      // P forks C in G and exits so C is reparented to R.
      int p_c[2];
      TEST_PCHECK(pipe(p_c) == 0);
      pid_t p = fork();
      if (p == 0) {
        close(p_c[0]);
        pid_t c = fork();
        if (c == 0) {
          close(p_c[1]);
          while (true) {
            pause();
          }
        }
        TEST_PCHECK(c > 0);
        TEST_PCHECK(WriteFd(p_c[1], &c, sizeof(c)) == sizeof(c));
        close(p_c[1]);
        _exit(0);
      }
      TEST_PCHECK(p > 0);
      close(p_c[1]);
      pid_t c = 0;
      TEST_PCHECK(ReadFd(p_c[0], &c, sizeof(c)) == sizeof(c));
      close(p_c[0]);
      TEST_CHECK(WaitExitedZero(p));

      // Kill C and wait for R to reap it. A still has parent R in
      // another group of the same session, so G stays non-orphaned.
      TEST_PCHECK(kill(c, SIGKILL) == 0);
      bool got_done = WaitPipe(p_done[0]);
      bool a_got_hup = IsSighupPending();
      bool s_ok = ProbeStayedStoppedWithoutSighup(s);
      _exit(got_done && !a_got_hup && s_ok ? 0 : 1);
    }
    TEST_PCHECK(a > 0);
    close(p_done[0]);

    bool got_a = false;
    bool a_ok = false;
    bool notified = false;
    int st = 0;
    while (true) {
      siginfo_t info = {};
      if (RetryEINTR(waitid)(P_ALL, 0, &info, WEXITED | WNOWAIT) < 0) {
        break;
      }
      pid_t w = info.si_pid;
      if (w == a) {
        got_a = true;
        a_ok = info.si_code == CLD_EXITED && info.si_status == 0;
        if (!a_ok) {
          // Kill any stranded descendants in A's group before reaping A.
          kill(-a, SIGKILL);
        }
      }
      TEST_PCHECK(RetryEINTR(waitpid)(w, &st, 0) == w);
      if (w != a && !notified && !got_a) {
        notified = true;
        SignalPipe(p_done[1]);
      }
    }
    TEST_PCHECK(errno == ECHILD);
    if (!notified) {
      close(p_done[1]);
    }
    return got_a && a_ok;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "reparented member exit sent SIGHUP or failed";
}

// When a member of group G is reparented out of G's session (its parent in
// another group of the same session exits), G becomes orphaned and its members
// receive SIGHUP and SIGCONT when a member is stopped, even before the parent
// is reaped.
TEST(Processes, ReparentingToDifferentSessionOrphansGroup) {
  auto res = RunInSubreaperSession([] {
    int p_ready[2];
    int p_pids[2];
    TEST_PCHECK(pipe(p_ready) == 0);
    TEST_PCHECK(pipe(p_pids) == 0);

    pid_t m = fork();
    if (m == 0) {
      close(p_ready[1]);
      close(p_pids[0]);
      TEST_PCHECK(setsid() != -1);
      pid_t a = fork();
      if (a == 0) {
        close(p_ready[0]);
        TEST_PCHECK(signal(SIGHUP, SIG_DFL) != SIG_ERR);
        TEST_PCHECK(setpgid(0, 0) == 0);
        pid_t s = forkStoppedMember();
        pid_t pids[2] = {getpid(), s};
        TEST_PCHECK(WriteFd(p_pids[1], pids, sizeof(pids)) == sizeof(pids));
        // Keep p_pids[1] open in A and S so R sees EOF once both exit.
        while (true) {
          pause();
        }
      }
      TEST_PCHECK(a > 0);
      close(p_pids[1]);
      TEST_CHECK(WaitPipe(p_ready[0]));
      _exit(0);
    }
    TEST_PCHECK(m > 0);
    close(p_ready[0]);
    close(p_pids[1]);

    pid_t pids[2] = {};
    TEST_PCHECK(ReadFd(p_pids[0], pids, sizeof(pids)) == sizeof(pids));

    // Tell M to exit so A is reparented to R in a different session.
    SignalPipe(p_ready[1]);
    siginfo_t info = {};
    TEST_PCHECK(RetryEINTR(waitid)(P_PID, m, &info, WEXITED | WNOWAIT) == 0);

    // A and S hold the last write ends of p_pids, so EOF means both exited.
    bool eof = WaitForPipeEOF(p_pids[0], kOrphanTimeoutMs);
    close(p_pids[0]);
    if (!eof) {
      kill(pids[0], SIGKILL);
      kill(pids[1], SIGKILL);
    }

    bool m_ok = WaitExitedZero(m);
    bool a_hup = WaitSignaled(pids[0], SIGHUP);
    bool s_hup = WaitSignaled(pids[1], SIGHUP);
    return eof && m_ok && a_hup && s_hup;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "reparenting out of session did not SIGHUP both A and S";
}

// When a parent exits and orphans several child process groups at once, a
// singleton stopped group and a multi-member group with a stopped member both
// receive SIGHUP, while a multi-member group with only running members does
// not.
TEST(Processes, ReparentingMultipleGroupsOrphansOnlyStopped) {
  auto res = RunInSubreaperSession([] {
    int p_eof[2];
    int p_pids[2];
    int p_check3[2];
    TEST_PCHECK(pipe(p_eof) == 0);
    TEST_PCHECK(pipe(p_pids) == 0);
    TEST_PCHECK(pipe(p_check3) == 0);

    pid_t m = fork();
    if (m == 0) {
      close(p_eof[0]);
      close(p_pids[0]);
      close(p_check3[1]);
      TEST_PCHECK(setsid() != -1);

      // G1: singleton stopped member holding p_eof[1].
      pid_t s1 = fork();
      if (s1 == 0) {
        close(p_pids[1]);
        close(p_check3[0]);
        TEST_PCHECK(setpgid(0, 0) == 0);
        TEST_PCHECK(signal(SIGHUP, SIG_DFL) != SIG_ERR);
        TEST_PCHECK(raise(SIGSTOP) == 0);
        while (true) {
          pause();
        }
      }
      TEST_PCHECK(s1 > 0);
      int st = 0;
      TEST_PCHECK(RetryEINTR(waitpid)(s1, &st, WUNTRACED) == s1);
      TEST_CHECK(WIFSTOPPED(st));

      auto fork_stopped_group = [&](int num_stopped, pid_t* stopped_out) {
        int p_s[2];
        TEST_PCHECK(pipe(p_s) == 0);
        pid_t leader = fork();
        if (leader == 0) {
          close(p_pids[1]);
          close(p_check3[0]);
          close(p_s[0]);
          TEST_PCHECK(setpgid(0, 0) == 0);
          TEST_PCHECK(signal(SIGHUP, SIG_DFL) != SIG_ERR);
          for (int i = 0; i < num_stopped; ++i) {
            stopped_out[i] = forkStoppedMember();
          }
          int bytes = num_stopped * static_cast<int>(sizeof(pid_t));
          TEST_PCHECK(WriteFd(p_s[1], stopped_out, bytes) == bytes);
          close(p_s[1]);
          while (true) {
            pause();
          }
        }
        TEST_PCHECK(leader > 0);
        close(p_s[1]);
        int bytes = num_stopped * static_cast<int>(sizeof(pid_t));
        TEST_PCHECK(ReadFd(p_s[0], stopped_out, bytes) == bytes);
        close(p_s[0]);
        return leader;
      };

      // G2: running A2 and two stopped members, all holding p_eof[1].
      pid_t s2[2] = {};
      pid_t a2 = fork_stopped_group(2, s2);

      // G4: running A4 and one stopped member, both holding p_eof[1].
      pid_t s4 = 0;
      pid_t a4 = fork_stopped_group(1, &s4);

      // G3: running A3 and running C3 with SIGHUP blocked.
      int p_a3_ready[2];
      TEST_PCHECK(pipe(p_a3_ready) == 0);
      pid_t a3 = fork();
      if (a3 == 0) {
        close(p_eof[1]);
        close(p_pids[1]);
        close(p_a3_ready[0]);
        TEST_PCHECK(setpgid(0, 0) == 0);
        BlockSighup();
        pid_t c3 = fork();
        if (c3 == 0) {
          close(p_a3_ready[1]);
          WaitPipeEOF(p_check3[0]);
          _exit(IsSighupPending() ? 1 : 0);
        }
        TEST_PCHECK(c3 > 0);
        SignalPipe(p_a3_ready[1]);
        WaitPipeEOF(p_check3[0]);
        bool a3_hup = IsSighupPending();
        bool c3_ok = WaitExitedZero(c3);
        _exit(!a3_hup && c3_ok ? 0 : 1);
      }
      TEST_PCHECK(a3 > 0);
      close(p_a3_ready[1]);
      TEST_CHECK(WaitPipe(p_a3_ready[0]));

      close(p_eof[1]);
      close(p_check3[0]);
      pid_t pids[7] = {s1, a2, s2[0], s2[1], a4, s4, a3};
      TEST_PCHECK(WriteFd(p_pids[1], pids, sizeof(pids)) == sizeof(pids));
      close(p_pids[1]);
      _exit(0);
    }
    TEST_PCHECK(m > 0);
    close(p_eof[1]);
    close(p_pids[1]);
    close(p_check3[0]);

    pid_t pids[7] = {};
    TEST_PCHECK(ReadFd(p_pids[0], pids, sizeof(pids)) == sizeof(pids));
    close(p_pids[0]);

    bool m_ok = WaitExitedZero(m);
    bool eof = WaitForPipeEOF(p_eof[0], kOrphanTimeoutMs);
    close(p_eof[0]);
    if (!eof) {
      for (int i = 0; i < 6; ++i) {
        kill(pids[i], SIGKILL);
      }
    }
    bool all_hup = true;
    for (int i = 0; i < 6; ++i) {
      all_hup = WaitSignaled(pids[i], SIGHUP) && all_hup;
    }
    close(p_check3[1]);
    bool a3_ok = WaitExitedZero(pids[6]);
    return m_ok && eof && all_hup && a3_ok;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "reparenting multiple groups mishandled orphan signaling";
}

// Reparenting a group's sole externally parented member back into its own
// process group orphans the group and signals its members when one is stopped.
TEST(Processes, ReparentingIntoOwnGroupOrphansGroup) {
  auto res = RunInSubreaperSession([] {
    pid_t r_pid = getpid();
    BlockSighup();
    int report_fd = -1;
    pid_t s = ForkStoppedPersistentProbe(&report_fd);

    int p_c[2];
    int p_c_done[2];
    TEST_PCHECK(pipe(p_c) == 0);
    TEST_PCHECK(pipe(p_c_done) == 0);

    pid_t m = fork();
    if (m == 0) {
      close(report_fd);
      close(p_c[0]);
      close(p_c_done[1]);
      TEST_PCHECK(setpgid(0, 0) == 0);
      int p_ready[2];
      TEST_PCHECK(pipe(p_ready) == 0);
      pid_t c = fork();
      if (c == 0) {
        close(p_c[1]);
        close(p_ready[0]);
        TEST_PCHECK(setpgid(0, r_pid) == 0);
        SignalPipe(p_ready[1]);
        WaitPipeEOF(p_c_done[0]);
        _exit(IsSighupPending() ? 0 : 1);
      }
      TEST_PCHECK(c > 0);
      close(p_ready[1]);
      close(p_c_done[0]);
      TEST_CHECK(WaitPipe(p_ready[0]));
      TEST_PCHECK(WriteFd(p_c[1], &c, sizeof(c)) == sizeof(c));
      close(p_c[1]);
      _exit(0);
    }
    TEST_PCHECK(m > 0);
    close(p_c[1]);
    close(p_c_done[0]);

    pid_t c = 0;
    TEST_PCHECK(ReadFd(p_c[0], &c, sizeof(c)) == sizeof(c));
    close(p_c[0]);
    bool m_ok = WaitExitedZero(m);
    bool r_hup = IsSighupPending();
    bool s_ok = ReapPersistentProbe(s, report_fd, /*reaped=*/false, r_hup);
    close(p_c_done[1]);
    bool c_ok = WaitExitedZero(c);
    return m_ok && r_hup && s_ok && c_ok;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "reparenting into own group did not orphan and signal group";
}

// When B (in group G, with parent R in another group of the same session) has a
// stopped child S in G and calls setpgid(0, 0) to leave G, S still has a
// parent in another group of the same session. G must remain non-orphaned and
// must not receive SIGHUP, including when B later exits and S is reparented
// to R.
TEST(Processes, SetPGIDWithChildDoesNotOrphanOldGroup) {
  auto res = RunInSubreaperSession([] {
    int p_b[2];
    int p_pids[2];
    TEST_PCHECK(pipe(p_b) == 0);
    TEST_PCHECK(pipe(p_pids) == 0);

    pid_t a = fork();
    if (a == 0) {
      TEST_PCHECK(setpgid(0, 0) == 0);
      pid_t b = fork();
      if (b == 0) {
        close(p_b[1]);
        close(p_pids[0]);
        // Wait until A has exited and B is reparented to R.
        TEST_CHECK(WaitPipe(p_b[0]));

        pid_t s = ForkStoppedSighupProbe();
        pid_t pids[2] = {getpid(), s};
        TEST_PCHECK(WriteFd(p_pids[1], pids, sizeof(pids)) == sizeof(pids));
        close(p_pids[1]);

        // Leave G for a new same-session group, then exit with S still
        // stopped so S is reparented from B's new group to R.
        TEST_PCHECK(setpgid(0, 0) == 0);
        _exit(0);
      }
      TEST_PCHECK(b > 0);
      close(p_b[0]);
      close(p_b[1]);
      close(p_pids[0]);
      close(p_pids[1]);
      _exit(0);
    }
    TEST_PCHECK(a > 0);
    close(p_b[0]);
    close(p_pids[1]);
    TEST_CHECK(WaitExitedZero(a));
    SignalPipe(p_b[1]);

    pid_t pids[2] = {};
    TEST_PCHECK(ReadFd(p_pids[0], pids, sizeof(pids)) == sizeof(pids));
    close(p_pids[0]);

    bool b_ok = WaitExitedZero(pids[0]);
    bool s_ok = ProbeStayedStoppedWithoutSighup(pids[1]);
    return b_ok && s_ok;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "setpgid(0, 0) wrongly orphaned old group";
}

// When the sole member of group G with a same-session parent in another group
// leaves G via setpgid(0, 0), G becomes orphaned without receiving SIGHUP; a
// later member joining and exiting G then triggers SIGHUP.
TEST(Processes, SetPGIDLeavingGroupDropsOldAncestor) {
  auto res = RunInSubreaperSession([] {
    int p_s[2];
    int p_report[2];
    int p_b_left[2];
    int p_m_go[2];
    TEST_PCHECK(pipe(p_s) == 0);
    TEST_PCHECK(pipe(p_report) == 0);
    TEST_PCHECK(pipe(p_b_left) == 0);
    TEST_PCHECK(pipe(p_m_go) == 0);

    pid_t m = fork();
    if (m == 0) {
      close(p_s[0]);
      close(p_report[0]);
      close(p_b_left[0]);
      close(p_m_go[1]);
      TEST_PCHECK(setsid() != -1);

      int p_a_ready[2];
      int p_a_go[2];
      TEST_PCHECK(pipe(p_a_ready) == 0);
      TEST_PCHECK(pipe(p_a_go) == 0);
      pid_t a = fork();
      if (a == 0) {
        close(p_b_left[1]);
        close(p_m_go[0]);
        close(p_a_ready[0]);
        close(p_a_go[1]);
        TEST_PCHECK(setpgid(0, 0) == 0);
        pid_t s = ForkStoppedPersistentProbeTo(p_report[1]);
        close(p_report[1]);
        TEST_PCHECK(WriteFd(p_s[1], &s, sizeof(s)) == sizeof(s));
        close(p_s[1]);
        SignalPipe(p_a_ready[1]);
        WaitPipeEOF(p_a_go[0]);
        _exit(0);
      }
      TEST_PCHECK(a > 0);
      close(p_s[1]);
      close(p_report[1]);
      close(p_a_ready[1]);
      close(p_a_go[0]);
      TEST_CHECK(WaitPipe(p_a_ready[0]));

      int p_b_joined[2];
      int p_b_leave[2];
      TEST_PCHECK(pipe(p_b_joined) == 0);
      TEST_PCHECK(pipe(p_b_leave) == 0);
      pid_t b = fork();
      if (b == 0) {
        close(p_b_left[1]);
        close(p_m_go[0]);
        close(p_a_go[1]);
        close(p_b_joined[0]);
        close(p_b_leave[1]);
        TEST_PCHECK(setpgid(0, a) == 0);
        SignalPipe(p_b_joined[1]);
        TEST_CHECK(WaitPipe(p_b_leave[0]));
        TEST_PCHECK(setpgid(0, 0) == 0);
        _exit(0);
      }
      TEST_PCHECK(b > 0);
      close(p_b_joined[1]);
      close(p_b_leave[0]);
      TEST_CHECK(WaitPipe(p_b_joined[0]));

      // Exit A so S is reparented to R (other session) and B alone
      // anchors G, then have B leave G via setpgid(0, 0).
      close(p_a_go[1]);
      TEST_CHECK(WaitExitedZero(a));
      SignalPipe(p_b_leave[1]);
      TEST_CHECK(WaitExitedZero(b));
      SignalPipe(p_b_left[1]);

      if (WaitPipe(p_m_go[0])) {
        JoinGroupAndExit(a);
      }
      _exit(0);
    }
    TEST_PCHECK(m > 0);
    close(p_s[1]);
    close(p_report[1]);
    close(p_b_left[1]);
    close(p_m_go[0]);

    pid_t s = 0;
    TEST_PCHECK(ReadFd(p_s[0], &s, sizeof(s)) == sizeof(s));
    close(p_s[0]);
    bool got_left = WaitPipe(p_b_left[0]);
    bool reaped = false;
    bool stayed_stopped = got_left && CheckPersistentProbeStopped(s, &reaped);
    if (stayed_stopped) {
      SignalPipe(p_m_go[1]);
    } else {
      close(p_m_go[1]);
    }
    bool m_ok = WaitExitedZero(m);
    bool s_hup =
        ReapPersistentProbe(s, p_report[0], reaped, stayed_stopped && m_ok);
    return stayed_stopped && m_ok && s_hup;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "setpgid(0, 0) leaving old group mishandled orphan state";
}

// Reparenting a member from one non-member group to another non-member group
// in the same session must keep the group non-orphaned throughout. This is
// preventive coverage for increment-before-decrement ordering so reparenting
// does not emit a transient orphan signal.
TEST(Processes, ReparentBetweenSameSessionGroupsDoesNotOrphan) {
  auto res = RunInSubreaperSession([] {
    int p_check[2];
    TEST_PCHECK(pipe(p_check) == 0);

    pid_t m = fork();
    if (m == 0) {
      TEST_PCHECK(setpgid(0, 0) == 0);
      ForkProbeGroup(p_check);
      close(p_check[0]);
      close(p_check[1]);
      _exit(0);
    }
    TEST_PCHECK(m > 0);
    close(p_check[0]);
    TEST_CHECK(WaitExitedZero(m));
    SignalPipe(p_check[1]);
    return ReapAllExitedZero();
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "same-session reparenting wrongly orphaned group";
}

// Reparenting a zombie child to a subreaper ignoring SIGCHLD auto-reaps the
// zombie; the subreaper can then create a new session and exit cleanly.
TEST(Processes, ReparentZombieToAutoReapingSubreaper) {
  pid_t r = fork();
  if (r == 0) {
    TEST_PCHECK(prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
    TEST_PCHECK(signal(SIGCHLD, SIG_IGN) != SIG_ERR);

    int p_ack[2];
    TEST_PCHECK(pipe(p_ack) == 0);
    pid_t p = fork();
    if (p == 0) {
      close(p_ack[0]);
      TEST_PCHECK(signal(SIGCHLD, SIG_DFL) != SIG_ERR);
      ForkZombie(/*own_pg=*/true);
      SignalPipe(p_ack[1]);
      _exit(0);
    }
    TEST_PCHECK(p > 0);
    close(p_ack[1]);
    // SIG_IGN discards P's exit status, so require an explicit ack from P.
    TEST_CHECK(WaitPipe(p_ack[0]));
    int st = 0;
    TEST_PCHECK(RetryEINTR(waitpid)(-1, &st, 0) == -1 && errno == ECHILD);
    TEST_PCHECK(setsid() != -1);
    _exit(0);
  }
  ASSERT_THAT(r, SyscallSucceeds());
  int status = 0;
  ASSERT_THAT(RetryEINTR(waitpid)(r, &status, 0), SyscallSucceedsWithValue(r));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << "auto-reaped zombie subreaper exit failed; status " << status;
}

// Calling setsid() with a child in another group of the old session (holding a
// stopped grandchild) does not send SIGHUP, and leaves that group orphaned so a
// later same-session member joining and exiting it triggers SIGHUP.
TEST(Processes, SetsidWithChildInOtherGroupDoesNotSignal) {
  auto res = RunInSubreaperSession([] {
    int p_c[2];
    int p_ok1[2];
    int p_check2[2];
    TEST_PCHECK(pipe(p_c) == 0);
    TEST_PCHECK(pipe(p_ok1) == 0);
    TEST_PCHECK(pipe(p_check2) == 0);

    pid_t b = fork();
    if (b == 0) {
      close(p_c[0]);
      close(p_ok1[0]);
      close(p_check2[1]);

      int p_ready[2];
      int p_check1[2];
      TEST_PCHECK(pipe(p_ready) == 0);
      TEST_PCHECK(pipe(p_check1) == 0);
      pid_t c = fork();
      if (c == 0) {
        close(p_c[1]);
        close(p_ready[0]);
        close(p_check1[1]);
        TEST_PCHECK(setpgid(0, 0) == 0);
        int report_fd = -1;
        pid_t s = ForkStoppedPersistentProbe(&report_fd);
        BlockSighup();
        SignalPipe(p_ready[1]);

        if (!WaitPipe(p_check1[0])) {
          close(p_ok1[1]);
          close(p_check2[0]);
          ReapPersistentProbe(s, report_fd, /*reaped=*/false,
                              /*check_sighup=*/false);
          _exit(1);
        }
        bool reaped = false;
        bool ok1 =
            !IsSighupPending() && CheckPersistentProbeStopped(s, &reaped);
        SignalPipe(p_ok1[1]);

        bool got2 = WaitPipe(p_check2[0]);
        bool ok2 = got2 && IsSighupPending();
        bool s_ok2 = ReapPersistentProbe(s, report_fd, reaped, ok1 && ok2);
        _exit(ok1 && ok2 && s_ok2 ? 0 : 1);
      }
      TEST_PCHECK(c > 0);
      close(p_ok1[1]);
      close(p_check2[0]);
      close(p_ready[1]);
      close(p_check1[0]);
      TEST_CHECK(WaitPipe(p_ready[0]));

      TEST_PCHECK(setsid() != -1);
      TEST_PCHECK(WriteFd(p_c[1], &c, sizeof(c)) == sizeof(c));
      close(p_c[1]);
      SignalPipe(p_check1[1]);
      _exit(WaitExitedZero(c) ? 0 : 1);
    }
    TEST_PCHECK(b > 0);
    close(p_c[1]);
    close(p_ok1[1]);
    close(p_check2[0]);

    pid_t c = 0;
    TEST_PCHECK(ReadFd(p_c[0], &c, sizeof(c)) == sizeof(c));
    close(p_c[0]);
    TEST_CHECK(WaitPipe(p_ok1[0]));
    JoinGroupAndExit(c);
    SignalPipe(p_check2[1]);
    return ReapAllExitedZero();
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "setsid() mishandled child group orphan signaling";
}

// Joining a child's process group via setpgid() does not send SIGHUP even when
// it leaves the target group with no same-session parent in another group.
TEST(Processes, JoinPGIDWithChildInTargetGroupDoesNotSignal) {
  auto res = RunInSubreaperSession([] {
    int p_go[2];
    TEST_PCHECK(pipe(p_go) == 0);

    pid_t b = fork();
    if (b == 0) {
      TEST_PCHECK(setsid() != -1);
      pid_t d = fork();
      if (d == 0) {
        close(p_go[1]);
        int p_c_check[2];
        TEST_PCHECK(pipe(p_c_check) == 0);
        pid_t c = ForkProbeGroup(p_c_check, p_go[0]);
        close(p_c_check[0]);

        // Wait until B exits so D is reparented to R (other
        // session).
        TEST_CHECK(WaitPipe(p_go[0]));
        BlockSighup();

        // D joins C's group, removing its only same-session parent
        // in another group, then rejoins its current group as a
        // non-leader no-op.
        TEST_PCHECK(setpgid(0, c) == 0);
        TEST_PCHECK(setpgid(0, getpgid(0)) == 0);

        bool d_got_hup = IsSighupPending();
        SignalPipe(p_c_check[1]);
        bool c_ok = WaitExitedZero(c);
        _exit(!d_got_hup && c_ok ? 0 : 1);
      }
      TEST_PCHECK(d > 0);
      close(p_go[0]);
      close(p_go[1]);
      _exit(0);
    }
    TEST_PCHECK(b > 0);
    close(p_go[0]);
    TEST_CHECK(WaitExitedZero(b));
    SignalPipe(p_go[1]);
    return ReapAllExitedZero();
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "setpgid() wrongly signaled joined group";
}

// An unreaped zombie adopted by a same-session subreaper does not keep its
// process group non-orphaned; stopped members receive SIGHUP when the last live
// member with a same-session parent in another group exits, before the zombie
// is reaped.
TEST(Processes, AdoptedZombieDoesNotDelayOrphanSignal) {
  auto res = RunInSubreaperSession([] {
    int p_pids[2];
    int p_watcher_go[2];
    TEST_PCHECK(pipe(p_pids) == 0);
    TEST_PCHECK(pipe(p_watcher_go) == 0);

    pid_t a = fork();
    if (a == 0) {
      close(p_pids[0]);
      close(p_watcher_go[1]);
      TEST_PCHECK(setpgid(0, 0) == 0);

      pid_t z = ForkZombie();
      pid_t p = ForkDetachedStoppedWatcher(p_watcher_go[0], p_pids[1]);
      close(p_watcher_go[0]);

      pid_t pids[2] = {z, p};
      TEST_PCHECK(WriteFd(p_pids[1], pids, sizeof(pids)) == sizeof(pids));
      close(p_pids[1]);
      _exit(0);
    }
    TEST_PCHECK(a > 0);
    close(p_pids[1]);
    close(p_watcher_go[0]);

    pid_t pids[2] = {};
    TEST_PCHECK(ReadFd(p_pids[0], pids, sizeof(pids)) == sizeof(pids));
    close(p_pids[0]);

    // Reap A while leaving adopted zombie Z unreaped.
    TEST_CHECK(WaitExitedZero(a));
    SignalPipe(p_watcher_go[1]);

    bool p_ok = WaitExitedZero(pids[1]);
    bool z_ok = WaitExitedZero(pids[0]);
    return p_ok && z_ok;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "adopted zombie delayed orphan SIGHUP";
}

// A thread group whose leader is a zombie but still has a live sibling thread
// keeps its process group non-orphaned when adopted by a same-session
// subreaper, and orphans the group once the last live thread exits (before
// being reaped).
TEST(Processes, AdoptedZombieLeaderWithLiveThreadKeepsGroupNonOrphaned) {
  auto res = RunInSubreaperSession([] {
    int p_pids[2];
    int p_t2_go[2];
    int p_check1[2];
    int p_ok1[2];
    int p_check2[2];
    TEST_PCHECK(pipe(p_pids) == 0);
    TEST_PCHECK(pipe(p_t2_go) == 0);
    TEST_PCHECK(pipe(p_check1) == 0);
    TEST_PCHECK(pipe(p_ok1) == 0);
    TEST_PCHECK(pipe(p_check2) == 0);

    pid_t a = fork();
    if (a == 0) {
      close(p_pids[0]);
      close(p_t2_go[1]);
      close(p_check1[1]);
      close(p_ok1[0]);
      close(p_check2[1]);
      TEST_PCHECK(setpgid(0, 0) == 0);

      pid_t m = fork();
      if (m == 0) {
        close(p_pids[1]);
        close(p_check1[0]);
        close(p_ok1[1]);
        close(p_check2[0]);
        BlockSighup();
        int go_fd = p_t2_go[0];
        ScopedThread t2([go_fd] {
          bool got_go = WaitPipe(go_fd);
          syscall(SYS_exit, (got_go && !IsSighupPending()) ? 0 : 1);
        });
        // Exit only the leader thread; t2 stays alive and keeps the stack
        // holding ScopedThread mapped.
        syscall(SYS_exit, 0);
      }
      TEST_PCHECK(m > 0);
      close(p_t2_go[0]);
      TEST_CHECK(WaitForTaskZombie(m));

      int p_ready[2];
      TEST_PCHECK(pipe(p_ready) == 0);
      pid_t p = fork();
      if (p == 0) {
        close(p_pids[1]);
        close(p_ready[0]);
        int report_fd = -1;
        pid_t s = ForkStoppedPersistentProbe(&report_fd);
        if (setsid() == -1) {
          ReapPersistentProbe(s, report_fd, /*reaped=*/false,
                              /*check_sighup=*/false);
          _exit(2);
        }
        SignalPipe(p_ready[1]);

        if (!WaitPipe(p_check1[0])) {
          close(p_ok1[1]);
          close(p_check2[0]);
          ReapPersistentProbe(s, report_fd, /*reaped=*/false,
                              /*check_sighup=*/false);
          _exit(1);
        }
        bool reaped = false;
        bool ok1 = CheckPersistentProbeStopped(s, &reaped);
        SignalPipe(p_ok1[1]);

        bool got2 = WaitPipe(p_check2[0]);
        bool ok2 = ReapPersistentProbe(s, report_fd, reaped, ok1 && got2);
        _exit(ok1 && ok2 ? 0 : 1);
      }
      TEST_PCHECK(p > 0);
      close(p_ready[1]);
      close(p_check1[0]);
      close(p_ok1[1]);
      close(p_check2[0]);
      TEST_CHECK(WaitPipe(p_ready[0]));

      pid_t pids[2] = {m, p};
      TEST_PCHECK(WriteFd(p_pids[1], pids, sizeof(pids)) == sizeof(pids));
      close(p_pids[1]);
      _exit(0);
    }
    TEST_PCHECK(a > 0);
    close(p_pids[1]);
    close(p_t2_go[0]);
    close(p_check1[0]);
    close(p_ok1[1]);
    close(p_check2[0]);

    pid_t pids[2] = {};
    TEST_PCHECK(ReadFd(p_pids[0], pids, sizeof(pids)) == sizeof(pids));
    close(p_pids[0]);
    pid_t m = pids[0];
    pid_t p = pids[1];

    TEST_CHECK(WaitExitedZero(a));
    // Confirm S stayed stopped while t2 is still alive, then release t2.
    SignalPipe(p_check1[1]);
    TEST_CHECK(WaitPipe(p_ok1[0]));
    SignalPipe(p_t2_go[1]);

    // Wait for M to become fully exited without reaping it.
    siginfo_t info = {};
    TEST_PCHECK(RetryEINTR(waitid)(P_PID, m, &info, WEXITED | WNOWAIT) == 0);
    SignalPipe(p_check2[1]);

    bool p_ok = WaitExitedZero(p);
    bool m_ok = WaitExitedZero(m);
    return p_ok && m_ok;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "adopted zombie leader with live thread mishandled orphaning";
}

// Moving an unreaped zombie into or out of a process group via setpgid() does
// not keep that group non-orphaned when its last live member with a
// same-session parent in another group exits.
TEST(Processes, SetPGIDOfZombieDoesNotPreventOrphanSignal) {
  auto res = RunInSubreaperSession([] {
    pid_t m = fork();
    if (m == 0) {
      TEST_PCHECK(setsid() != -1);
      pid_t z = ForkZombie();

      int p_s[2];
      int p_go[2];
      TEST_PCHECK(pipe(p_s) == 0);
      TEST_PCHECK(pipe(p_go) == 0);
      pid_t a = fork();
      if (a == 0) {
        close(p_s[0]);
        close(p_go[1]);
        TEST_PCHECK(setpgid(0, 0) == 0);
        pid_t s = forkStoppedMember();
        TEST_PCHECK(WriteFd(p_s[1], &s, sizeof(s)) == sizeof(s));
        close(p_s[1]);
        WaitPipeEOF(p_go[0]);
        _exit(0);
      }
      TEST_PCHECK(a > 0);
      close(p_s[1]);
      close(p_go[0]);

      pid_t s = 0;
      TEST_PCHECK(ReadFd(p_s[0], &s, sizeof(s)) == sizeof(s));
      bool moved_in = setpgid(z, a) == 0;
      int move_err = errno;
      close(p_go[1]);

      bool a_ok = WaitExitedZero(a);
      bool eof = moved_in && a_ok && WaitForPipeEOF(p_s[0], kOrphanTimeoutMs);
      close(p_s[0]);
      if (!eof) {
        kill(s, SIGKILL);
      }
      if (!moved_in) {
        WaitExitedZero(z);
        errno = move_err;
        TEST_PCHECK(moved_in);
      }
      TEST_PCHECK(setpgid(z, getpid()) == 0);
      bool z_ok = WaitExitedZero(z);
      _exit(eof && z_ok ? 0 : 1);
    }
    TEST_PCHECK(m > 0);
    bool m_ok = WaitExitedZero(m);
    int s_st = 0;
    pid_t w = RetryEINTR(waitpid)(-1, &s_st, 0);
    return m_ok && w > 0 && WIFSIGNALED(s_st) && WTERMSIG(s_st) == SIGHUP;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "setpgid() of zombie prevented orphan SIGHUP";
}

// A process group kept alive solely by an unreaped zombie can still be joined,
// and a live member joining and exiting it orphans the group before either
// zombie is reaped.
TEST(Processes, JoinZombieOnlyGroupOrphansOnExit) {
  auto res = RunInSubreaperSession([] {
    pid_t m = fork();
    if (m == 0) {
      TEST_PCHECK(setsid() != -1);
      pid_t z = ForkZombie(/*own_pg=*/true);

      int p_s[2];
      TEST_PCHECK(pipe(p_s) == 0);
      pid_t b = fork();
      if (b == 0) {
        close(p_s[0]);
        TEST_PCHECK(setpgid(0, z) == 0);
        pid_t s = forkStoppedMember();
        TEST_PCHECK(WriteFd(p_s[1], &s, sizeof(s)) == sizeof(s));
        close(p_s[1]);
        _exit(0);
      }
      TEST_PCHECK(b > 0);
      close(p_s[1]);

      pid_t s = 0;
      TEST_PCHECK(ReadFd(p_s[0], &s, sizeof(s)) == sizeof(s));
      siginfo_t info = {};
      TEST_PCHECK(RetryEINTR(waitid)(P_PID, b, &info, WEXITED | WNOWAIT) == 0);
      bool eof = WaitForPipeEOF(p_s[0], kOrphanTimeoutMs);
      close(p_s[0]);
      if (!eof) {
        kill(s, SIGKILL);
      }
      bool b_ok = WaitExitedZero(b);
      bool z_ok = WaitExitedZero(z);
      _exit(eof && b_ok && z_ok ? 0 : 1);
    }
    TEST_PCHECK(m > 0);
    bool m_ok = WaitExitedZero(m);
    int s_st = 0;
    pid_t w = RetryEINTR(waitpid)(-1, &s_st, 0);
    return m_ok && w > 0 && WIFSIGNALED(s_st) && WTERMSIG(s_st) == SIGHUP;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "joining and exiting zombie-only group did not deliver orphan SIGHUP";
}

// A parent leaving a process group via setpgid(0, 0) while holding an unreaped
// zombie child in the old group does not keep the old group non-orphaned.
TEST(Processes, SetPGIDWithZombieChildDoesNotPreventOrphanSignal) {
  auto res = RunInSubreaperSession([] {
    pid_t m = fork();
    if (m == 0) {
      TEST_PCHECK(setsid() != -1);
      int p_s[2];
      int p_b_done[2];
      TEST_PCHECK(pipe(p_s) == 0);
      TEST_PCHECK(pipe(p_b_done) == 0);

      pid_t a = fork();
      if (a == 0) {
        close(p_s[0]);
        close(p_b_done[1]);
        TEST_PCHECK(setpgid(0, 0) == 0);

        int p_b_ready[2];
        TEST_PCHECK(pipe(p_b_ready) == 0);
        pid_t b = fork();
        if (b == 0) {
          close(p_s[1]);
          close(p_b_ready[0]);
          pid_t z = ForkZombie();
          TEST_PCHECK(setpgid(0, 0) == 0);
          SignalPipe(p_b_ready[1]);
          WaitPipeEOF(p_b_done[0]);
          _exit(WaitExitedZero(z) ? 0 : 1);
        }
        TEST_PCHECK(b > 0);
        close(p_b_ready[1]);
        close(p_b_done[0]);
        TEST_CHECK(WaitPipe(p_b_ready[0]));

        pid_t s = forkStoppedMember();
        TEST_PCHECK(WriteFd(p_s[1], &s, sizeof(s)) == sizeof(s));
        close(p_s[1]);
        _exit(0);
      }
      TEST_PCHECK(a > 0);
      close(p_s[1]);
      close(p_b_done[0]);

      pid_t s = 0;
      TEST_PCHECK(ReadFd(p_s[0], &s, sizeof(s)) == sizeof(s));
      bool a_ok = WaitExitedZero(a);
      bool eof = a_ok && WaitForPipeEOF(p_s[0], kOrphanTimeoutMs);
      close(p_s[0]);
      if (!eof) {
        kill(s, SIGKILL);
      }
      close(p_b_done[1]);
      _exit(eof ? 0 : 1);
    }
    TEST_PCHECK(m > 0);
    bool m_ok = WaitExitedZero(m);
    int hup_count = 0;
    int exit_zero_count = 0;
    int other_count = 0;
    int st = 0;
    while (RetryEINTR(waitpid)(-1, &st, 0) > 0) {
      if (WIFSIGNALED(st) && WTERMSIG(st) == SIGHUP) {
        hup_count++;
      } else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        exit_zero_count++;
      } else {
        other_count++;
      }
    }
    TEST_PCHECK(errno == ECHILD);
    return m_ok && hup_count == 1 && exit_zero_count == 1 && other_count == 0;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "setpgid() with zombie child prevented orphan SIGHUP";
}

// When a stopped group leader is killed with SIGKILL and orphans a group whose
// only remaining member is running, the killed leader does not count as a
// stopped job and the running member must not receive SIGHUP.
TEST(Processes, StoppedKilledLeaderDoesNotSignalRunningMember) {
  auto res = RunInSubreaperSession([] {
    pid_t m = fork();
    if (m == 0) {
      TEST_PCHECK(setsid() != -1);
      int p_ready[2];
      int p_check[2];
      TEST_PCHECK(pipe(p_ready) == 0);
      TEST_PCHECK(pipe(p_check) == 0);

      pid_t a = fork();
      if (a == 0) {
        close(p_ready[0]);
        close(p_check[1]);
        TEST_PCHECK(setpgid(0, 0) == 0);

        pid_t c = fork();
        if (c == 0) {
          BlockSighup();
          SignalPipe(p_ready[1]);
          bool got_check = WaitPipe(p_check[0]);
          _exit(got_check && !IsSighupPending() ? 0 : 1);
        }
        TEST_PCHECK(c > 0);
        close(p_ready[1]);
        close(p_check[0]);
        while (true) {
          pause();
        }
      }
      TEST_PCHECK(a > 0);
      close(p_ready[1]);
      close(p_check[0]);
      TEST_CHECK(WaitPipe(p_ready[0]));

      int st = 0;
      TEST_PCHECK(kill(a, SIGSTOP) == 0);
      TEST_PCHECK(RetryEINTR(waitpid)(a, &st, WUNTRACED) == a);
      TEST_CHECK(WIFSTOPPED(st));
      TEST_PCHECK(kill(a, SIGKILL) == 0);
      TEST_CHECK(WaitSignaled(a, SIGKILL));
      SignalPipe(p_check[1]);
      _exit(0);
    }
    TEST_PCHECK(m > 0);
    return ReapAllExitedZero();
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "stopped-then-killed leader signaled running member";
}

// When a stopped multithreaded group leader is killed by a sibling thread's
// PR_SET_PDEATHSIG SIGKILL as its parent exits and orphans the group, a running
// member of the group must not receive SIGHUP.
TEST(Processes, StoppedLeaderKilledBySiblingPdeathsigDoesNotSignalRunning) {
  auto res = RunInSubreaperSession([] {
    int p_a[2];
    int p_check[2];
    TEST_PCHECK(pipe(p_a) == 0);
    TEST_PCHECK(pipe(p_check) == 0);

    pid_t m = fork();
    if (m == 0) {
      close(p_a[0]);
      close(p_check[1]);
      TEST_PCHECK(setsid() != -1);

      int p_ready[2];
      TEST_PCHECK(pipe(p_ready) == 0);
      pid_t a = fork();
      if (a == 0) {
        close(p_ready[0]);
        TEST_PCHECK(setpgid(0, 0) == 0);
        BlockSighup();

        pid_t c = fork();
        if (c == 0) {
          close(p_a[1]);
          close(p_ready[1]);
          bool got_check = WaitPipe(p_check[0]);
          _exit(got_check && !IsSighupPending() ? 0 : 1);
        }
        TEST_PCHECK(c > 0);
        close(p_check[0]);

        int ready_fd = p_ready[1];
        ScopedThread t2([ready_fd] {
          TEST_PCHECK(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0);
          SignalPipe(ready_fd);
          while (true) {
            pause();
          }
        });
        // Keep p_a[1] open so R observes EOF once A exits.
        while (true) {
          pause();
        }
      }
      TEST_PCHECK(a > 0);
      close(p_ready[1]);
      close(p_check[0]);
      TEST_CHECK(WaitPipe(p_ready[0]));

      int st = 0;
      TEST_PCHECK(kill(a, SIGSTOP) == 0);
      TEST_PCHECK(RetryEINTR(waitpid)(a, &st, WUNTRACED) == a);
      TEST_CHECK(WIFSTOPPED(st));
      TEST_PCHECK(WriteFd(p_a[1], &a, sizeof(a)) == sizeof(a));
      close(p_a[1]);
      _exit(0);
    }
    TEST_PCHECK(m > 0);
    close(p_a[1]);
    close(p_check[0]);

    pid_t a = 0;
    TEST_PCHECK(ReadFd(p_a[0], &a, sizeof(a)) == sizeof(a));
    bool m_ok = WaitExitedZero(m);
    bool eof = WaitForPipeEOF(p_a[0], kOrphanTimeoutMs);
    close(p_a[0]);
    if (!eof) {
      kill(a, SIGKILL);
    }
    bool a_killed = WaitSignaled(a, SIGKILL);
    SignalPipe(p_check[1]);
    bool c_ok = ReapAllExitedZero();
    return m_ok && eof && a_killed && c_ok;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "stopped leader killed by sibling PR_SET_PDEATHSIG signaled running "
         "member";
}

// When a stopped singleton multithreaded process group is continued by a
// sibling thread's PR_SET_PDEATHSIG SIGCONT as its parent exits and orphans the
// group, it resumes without receiving SIGHUP.
TEST(Processes, StoppedSingletonContinuedBySiblingPdeathsigDoesNotGetSighup) {
  auto res = RunInSubreaperSession([] {
    for (int i = 0; i < 16; ++i) {
      int p_a[2];
      int p_go[2];
      TEST_PCHECK(pipe(p_a) == 0);
      TEST_PCHECK(pipe(p_go) == 0);

      pid_t m = fork();
      if (m == 0) {
        close(p_a[0]);
        close(p_go[1]);
        TEST_PCHECK(setsid() != -1);

        int p_ready[2];
        TEST_PCHECK(pipe(p_ready) == 0);
        pid_t a = fork();
        if (a == 0) {
          close(p_ready[0]);
          TEST_PCHECK(setpgid(0, 0) == 0);
          BlockSighup();

          int ready_fd = p_ready[1];
          ScopedThread t2([ready_fd] {
            TEST_PCHECK(prctl(PR_SET_PDEATHSIG, SIGCONT) == 0);
            SignalPipe(ready_fd);
            while (true) {
              pause();
            }
          });
          // Keep p_a[1] open until exit so R observes EOF once A resumes.
          WaitPipeEOF(p_go[0]);
          _exit(IsSighupPending() ? 1 : 0);
        }
        TEST_PCHECK(a > 0);
        close(p_ready[1]);
        close(p_go[0]);
        TEST_CHECK(WaitPipe(p_ready[0]));

        int st = 0;
        TEST_PCHECK(kill(a, SIGSTOP) == 0);
        TEST_PCHECK(RetryEINTR(waitpid)(a, &st, WUNTRACED) == a);
        TEST_CHECK(WIFSTOPPED(st));
        TEST_PCHECK(WriteFd(p_a[1], &a, sizeof(a)) == sizeof(a));
        close(p_a[1]);
        _exit(0);
      }
      TEST_PCHECK(m > 0);
      close(p_a[1]);
      close(p_go[0]);

      pid_t a = 0;
      TEST_PCHECK(ReadFd(p_a[0], &a, sizeof(a)) == sizeof(a));
      bool m_ok = WaitExitedZero(m);
      close(p_go[1]);
      bool eof = WaitForPipeEOF(p_a[0], kOrphanTimeoutMs);
      close(p_a[0]);
      if (!eof) {
        kill(a, SIGKILL);
      }
      bool a_ok = WaitExitedZero(a);
      if (!m_ok || !eof || !a_ok) {
        return false;
      }
    }
    return true;
  });
  EXPECT_THAT(res, IsPosixErrorOkAndHolds(0))
      << "stopped singleton continued by sibling PR_SET_PDEATHSIG got SIGHUP";
}

// setpgid(2) refuses to move a session leader into another process group, and
// still moves a child that leads no session.
TEST(Processes, SetPGIDOfSessionLeader) {
  pid_t leader = fork();
  if (leader == 0) {
    TEST_PCHECK(setsid() != -1);
    int p[2];
    TEST_PCHECK(pipe(p) == 0);
    pid_t child = fork();
    if (child == 0) {
      TEST_PCHECK(close(p[1]) == 0);
      char buf;
      TEST_PCHECK(ReadFd(p[0], &buf, 1) == 0);
      _exit(0);
    }
    TEST_PCHECK(child > 0);
    TEST_PCHECK(setpgid(child, child) == 0);
    TEST_CHECK_ERRNO(setpgid(0, child), EPERM);
    TEST_PCHECK(getpgid(0) == getpid());
    TEST_PCHECK(setpgid(child, getpid()) == 0);
    TEST_PCHECK(getpgid(child) == getpid());
    TEST_PCHECK(close(p[1]) == 0);
    int status;
    TEST_PCHECK(RetryEINTR(waitpid)(child, &status, 0) == child);
    TEST_PCHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    _exit(0);
  }
  ASSERT_THAT(leader, SyscallSucceeds());

  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(leader, &status, 0),
              SyscallSucceedsWithValue(leader));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << "session leader exited with status " << status;
}

void WritePIDToPipe(int* pipe_fds) {
  pid_t child_pid;
  TEST_PCHECK(child_pid = getpid());
  TEST_PCHECK(child_pid != gettid());
  TEST_PCHECK(WriteFd(pipe_fds[1], &child_pid, sizeof(child_pid)) ==
              sizeof(child_pid));
}

TEST(Processes, TheadSharesSamePID) {
  int pipe_fds[2];
  ASSERT_THAT(pipe(pipe_fds), SyscallSucceeds());
  pid_t test_pid;
  ASSERT_THAT(test_pid = getpid(), SyscallSucceeds());
  EXPECT_NE(test_pid, 0);
  ScopedThread([&pipe_fds]() { WritePIDToPipe(pipe_fds); }).Join();
  ASSERT_THAT(close(pipe_fds[1]), SyscallSucceeds());
  pid_t pid_from_child;
  TEST_PCHECK(ReadFd(pipe_fds[0], &pid_from_child, sizeof(pid_from_child)) ==
              sizeof(pid_from_child));
  int buf;
  TEST_PCHECK(ReadFd(pipe_fds[0], &buf, sizeof(buf)) ==
              0);  // Wait for cloned thread to exit
  ASSERT_THAT(close(pipe_fds[0]), SyscallSucceeds());
  EXPECT_EQ(test_pid, pid_from_child);
}

TEST(Processes, ThousandsOfThreads) {
  const DisableSave ds;  // Too many syscalls.
  const int kThreadCount = 1000;
  const int kSyscallsPerThread = 1000;
  std::unique_ptr<ScopedThread> threads[kThreadCount];
  int pipe_fds[2];
  ASSERT_THAT(pipe(pipe_fds), SyscallSucceeds());

  for (int i = 0; i < kThreadCount; i++) {
    threads[i] = std::make_unique<ScopedThread>([&pipe_fds]() {
      char c;
      EXPECT_THAT(ReadFd(pipe_fds[0], &c, 1), SyscallSucceedsWithValue(0));
      for (int j = 0; j < kSyscallsPerThread; j++) {
        syscall(SYS_close, -1);
      }
    });
  }
  close(pipe_fds[1]);
  for (int i = 0; i < kThreadCount; i++) {
    threads[i]->Join();
  }
}

// ExecSwapResult is used to carry PIDs and TIDs in ExecSwapThreadGroupLeader.
struct ExecSwapResult {
  int pipe_fd;  // FD to write result data to.

  // PID and TID before we call clone().
  pid_t pre_clone_pid;
  pid_t pre_clone_tid;

  // PID and TID before the clone calls execv().
  pid_t pre_exec_pid;
  pid_t pre_exec_tid;

  // PID and TID after the execv().
  pid_t post_exec_pid;
  pid_t post_exec_tid;
};

// The number of elements in ExecSwapArg.execve_array.
constexpr int kExecveArraySize = 7;

// The size of the preallocated elements of execve_array that are populated
// in ExecSwapPreExec. Should be large enough to hold any flag string.
constexpr int kExecveArrayComponentsSize = 256;

// ExecSwapArg is passed as argument to ExecSwapPreExec.
struct ExecSwapArg {
  // The pipe FD to write results to.
  int pipe_fd;

  // Data from prior to cloning.
  pid_t pre_clone_pid;
  pid_t pre_clone_tid;

  // Pre-allocated array to use in execve, so that we can use it without doing
  // allocations in ExecSwapPreExec.
  char* execve_array[kExecveArraySize];
};

// ExecSwapPostExec is the third part of the ExecSwapThreadGroupLeader test.
// It is called after the test has fork()'d, clone()'d, and exec()'d into
// this. It writes all the PIDs and TIDs from each part of the test to a pipe.
int ExecSwapPostExec() {
  std::cerr << "Test exec'd." << std::endl;
  pid_t pid;
  TEST_PCHECK(pid = getpid());
  pid_t tid;
  TEST_PCHECK(tid = gettid());
  ExecSwapResult result;
  result.pipe_fd = absl::GetFlag(FLAGS_processes_test_exec_swap_pipe_fd);
  result.pre_clone_pid =
      absl::GetFlag(FLAGS_processes_test_exec_swap_pre_clone_pid);
  result.pre_clone_tid =
      absl::GetFlag(FLAGS_processes_test_exec_swap_pre_clone_tid);
  result.pre_exec_pid =
      absl::GetFlag(FLAGS_processes_test_exec_swap_pre_exec_pid);
  result.pre_exec_tid =
      absl::GetFlag(FLAGS_processes_test_exec_swap_pre_exec_tid);
  result.post_exec_pid = pid;
  result.post_exec_tid = tid;
  std::cerr << "Test writing results to pipe FD." << std::endl;
  TEST_PCHECK(WriteFd(result.pipe_fd, &result, sizeof(result)) ==
              sizeof(result));
  if (close(result.pipe_fd) != 0) {
    std::cerr << "Failed to close pipe FD: " << errno << std::endl;
  }
  std::cerr << "Test results written out." << std::endl;
  return 0;
}

// ExecSwapPreExec is the second part of the ExecSwapThreadGroupLeader test.
// It is called after the test has fork()'d and clone()'d.
// It calls exec() with flags that cause the test binary to run
// ExecSwapPostExec.
[[noreturn]] int ExecSwapPreExec(void* void_arg) {
  ExecSwapArg* arg = reinterpret_cast<ExecSwapArg*>(void_arg);
  pid_t pid = getpid();
  TEST_PCHECK(pid > 0);
  pid_t tid = gettid();
  TEST_PCHECK(tid > 0);

  strncpy(arg->execve_array[0], "/proc/self/exe", kExecveArrayComponentsSize);
  strncpy(arg->execve_array[1], "--processes_test_exec_swap",
          kExecveArrayComponentsSize);
  absl::SNPrintF(arg->execve_array[2], kExecveArrayComponentsSize,
                 "--processes_test_exec_swap_pre_clone_pid=%d",
                 arg->pre_clone_pid);
  absl::SNPrintF(arg->execve_array[3], kExecveArrayComponentsSize,
                 "--processes_test_exec_swap_pre_clone_tid=%d",
                 arg->pre_clone_tid);
  absl::SNPrintF(arg->execve_array[4], kExecveArrayComponentsSize,
                 "--processes_test_exec_swap_pre_exec_pid=%d", pid);
  absl::SNPrintF(arg->execve_array[5], kExecveArrayComponentsSize,
                 "--processes_test_exec_swap_pre_exec_tid=%d", tid);
  absl::SNPrintF(arg->execve_array[6], kExecveArrayComponentsSize,
                 "--processes_test_exec_swap_pipe_fd=%d", arg->pipe_fd);
  std::cerr << "Test exec'ing:" << std::endl;
  for (int i = 0; i < kExecveArraySize; ++i) {
    std::cerr << "  execve_array[" << i << "] = " << arg->execve_array[i]
              << std::endl;
  }
  TEST_PCHECK(execv("/proc/self/exe", arg->execve_array) == 0);
  _exit(1);  // Should be unreachable.
}

// ExecSwapPreClone is the first part of the ExecSwapThreadGroupLeader test.
// It is called after the test has fork()'d.
// It calls clone() to run ExecSwapPreExec.
// We need to disable HWASan, for this, because we cannot tag the stack region
// used by the clone() call.
[[noreturn]] __attribute__((no_sanitize("hwaddress"))) void ExecSwapPreClone(
    ExecSwapArg* exec_swap_arg) {
  pid_t pid = getpid();
  TEST_PCHECK(pid > 0);
  pid_t tid = gettid();
  TEST_PCHECK(tid > 0);
  struct clone_arg {
    char stack[4096] __attribute__((aligned(16)));
    char stack_ptr[0];
  } ca;
  exec_swap_arg->pre_clone_pid = pid;
  exec_swap_arg->pre_clone_tid = tid;
  std::cerr << "Test cloning." << std::endl;
  TEST_PCHECK(clone(ExecSwapPreExec, ca.stack_ptr,
                    CLONE_THREAD | CLONE_SIGHAND | CLONE_VM | CLONE_FS,
                    exec_swap_arg) > 0);
  // The clone thread will call exec, so just sit around here until it does.
  while (true) {
    absl::SleepFor(absl::Milliseconds(500));
  }
}

TEST(Processes, ExecSwapThreadGroupLeader) {
  // This test verifies that a non-leading thread calling exec() replaces the
  // former leader of its thread group and adopts its thread ID.
  // This is the zeroth part of this test, which calls fork() to run
  // ExecSwapPreClone in a separate thread group.

  int pipe_fds[2];
  ASSERT_THAT(pipe(pipe_fds), SyscallSucceeds());
  pid_t test_pid;
  ASSERT_THAT(test_pid = getpid(), SyscallSucceeds());
  pid_t test_tid;
  ASSERT_THAT(test_tid = gettid(), SyscallSucceeds());

  // Preallocate ExecSwapArg ahead of fork().
  // This uses shared memory because we use it after fork()+clone().
  ExecSwapArg* exec_swap_arg =
      (ExecSwapArg*)mmap(NULL, sizeof(ExecSwapArg), PROT_READ | PROT_WRITE,
                         MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  ASSERT_NE(exec_swap_arg, MAP_FAILED);
  exec_swap_arg->pipe_fd = pipe_fds[1];
  char* execve_array_component;
  for (int i = 0; i < kExecveArraySize; ++i) {
    execve_array_component =
        (char*)mmap(NULL, kExecveArrayComponentsSize * sizeof(char),
                    PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    ASSERT_NE(execve_array_component, MAP_FAILED);
    exec_swap_arg->execve_array[i] = execve_array_component;
  }

  std::cerr << "Test forking." << std::endl;
  pid_t fork_pid = fork();
  if (fork_pid == 0) {
    ExecSwapPreClone(exec_swap_arg);
  }
  ASSERT_THAT(close(pipe_fds[1]), SyscallSucceeds());

  std::cerr << "Waiting for test results." << std::endl;
  ExecSwapResult result;
  TEST_PCHECK(ReadFd(pipe_fds[0], &result, sizeof(result)) == sizeof(result));

  std::cerr << "ExecSwap results:" << std::endl;
  std::cerr << "  Parent test process PID / TID:" << test_pid << " / "
            << test_tid << std::endl;
  std::cerr << "  Parent test child PID, as seen by parent:" << fork_pid
            << std::endl;
  std::cerr << "  Pre-clone PID / TID: " << result.pre_clone_pid << " / "
            << result.pre_clone_tid << std::endl;
  std::cerr << "  Pre-exec  PID / TID: " << result.pre_exec_pid << " / "
            << result.pre_exec_tid << std::endl;
  std::cerr << "  Post-exec PID / TID: " << result.post_exec_pid << " / "
            << result.post_exec_tid << std::endl;

  ASSERT_THAT(close(pipe_fds[0]), SyscallSucceeds());

  // Test starts out as the thread group leader of itself.
  EXPECT_EQ(test_pid, test_tid);

  // The child is a different thread group altogether.
  EXPECT_NE(test_pid, fork_pid);
  EXPECT_EQ(fork_pid, result.pre_clone_pid);  // Sanity check.

  // Before cloning, PID == TID, the child thread is leader of its thread
  // group.
  EXPECT_EQ(result.pre_clone_pid, result.pre_clone_tid);

  // PID should not change with clone.
  EXPECT_EQ(result.pre_clone_pid, result.pre_exec_pid);

  // But TID should change with clone.
  EXPECT_NE(result.pre_clone_tid, result.pre_exec_tid);

  // So we now have PID != TID.
  EXPECT_NE(result.pre_exec_pid, result.pre_exec_tid);

  // exec'ing does not change the PID, even when done from non-leader thread.
  EXPECT_EQ(result.pre_exec_pid, result.post_exec_pid);

  // After exec, the PID is back to matching TID.
  EXPECT_EQ(result.post_exec_pid, result.post_exec_tid);

  // The TID matches the one from before clone.
  EXPECT_EQ(result.post_exec_tid, result.pre_clone_tid);
}

}  // namespace testing
}  // namespace gvisor

int main(int argc, char** argv) {
  gvisor::testing::TestInit(&argc, &argv);

  if (absl::GetFlag(FLAGS_processes_test_exec_swap)) {
    return gvisor::testing::ExecSwapPostExec();
  }
  return gvisor::testing::RunAllTests();
}
