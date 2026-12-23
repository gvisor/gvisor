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
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <new>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/flags/flag.h"
#include "absl/strings/str_cat.h"
#include "absl/time/time.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"
#include "test/util/time_util.h"

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

ABSL_FLAG(int32_t, vfork_test_child_fd, -1,
          "If not -1, run the VforkTest child workload, which exits once it "
          "reads from this file descriptor.");

namespace gvisor {
namespace testing {

namespace {

// We don't test with raw CLONE_VFORK to avoid interacting with glibc's use of
// TLS.
//
// Even with vfork(2), we must be careful to do little more in the child than
// call execve(2). The children below make only simple system calls and store
// to a shared atomic, though this is still precarious, as we're officially
// only allowed to call execve(2) and _exit(2).

// How long a vfork child waits before it records that it is done. A parent
// that is wrongly not stopped runs in this time and sees that the child is not
// done. A delay can only make the test detect such a bug less reliably, so it
// cannot make a correct implementation fail.
constexpr absl::Duration kBrokenParentDelay = absl::Seconds(1);

// Exit code for successful child subprocesses. We don't want to use 0 since
// it's too common, and an execve(2) failure causes the child to exit with the
// errno, so kChildExitCode is chosen to be an unlikely errno:
constexpr int kChildExitCode = 118;  // ENOTNAM: Not a XENIX named type file

std::atomic<uint64_t> sigchld_count = 0;

void SigchldCountingHandler(int signo, siginfo_t* siginfo, void* uc) {
  if (signo == SIGCHLD) {
    sigchld_count.fetch_add(1, std::memory_order_relaxed);
  }
}

// Returns an atomic in shared memory, so that a vfork child's store is visible
// to the parent even if vfork copies the address space.
std::atomic<int>* SharedFlag() {
  void* const addr = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  TEST_PCHECK(addr != MAP_FAILED);
  return new (addr) std::atomic<int>(0);
}

struct ReleasePipe {
  FileDescriptor r;
  FileDescriptor w;
};

// Returns a pipe whose write end is closed on execve(2).
ReleasePipe NewReleasePipe() {
  int fds[2];
  TEST_PCHECK(pipe(fds) == 0);
  TEST_PCHECK(fcntl(fds[1], F_SETFD, FD_CLOEXEC) == 0);
  return {FileDescriptor(fds[0]), FileDescriptor(fds[1])};
}

// Waits until the process that pidfd refers to exits. Safe to call in a vfork
// child.
void WaitForExit(int pidfd) {
  struct pollfd pfd = {.fd = pidfd, .events = POLLIN};
  while (poll(&pfd, 1, -1) < 0) {
    if (errno != EINTR) {
      _exit(errno);
    }
  }
}

int PidfdOpen(pid_t pid) {
  const int pidfd = syscall(SYS_pidfd_open, pid, 0);
  TEST_PCHECK(pidfd >= 0);
  return pidfd;
}

TEST(VforkTest, ParentStopsUntilChildExits) {
  const auto test = [] {
    // N.B. Run the test in a single-threaded subprocess because
    // vfork is not safe in a multi-threaded process.
    std::atomic<int>* const child_done = SharedFlag();

    pid_t pid = vfork();
    if (pid == 0) {
      SleepSafe(kBrokenParentDelay);
      child_done->store(1);
      _exit(kChildExitCode);
    }
    TEST_PCHECK_MSG(pid > 0, "vfork failed");
    MaybeSave();

    // The parent resumes only once the child has exited.
    TEST_CHECK(child_done->load() == 1);

    int status = 0;
    TEST_PCHECK(RetryEINTR(waitpid)(pid, &status, 0));
    TEST_CHECK(WIFEXITED(status));
    TEST_CHECK(WEXITSTATUS(status) == kChildExitCode);
  };

  EXPECT_THAT(InForkedProcess(test), IsPosixErrorOkAndHolds(0));
}

TEST(VforkTest, ParentStopsUntilChildExecves) {
  const ReleasePipe release = NewReleasePipe();
  const std::string fd_flag =
      absl::StrCat("--vfork_test_child_fd=", release.r.get());
  ExecveArray const owned_child_argv = {"/proc/self/exe", fd_flag};
  char* const* const child_argv = owned_child_argv.get();

  const auto test = [&] {
    std::atomic<int>* const child_done = SharedFlag();

    pid_t pid = vfork();
    if (pid == 0) {
      SleepSafe(kBrokenParentDelay);
      child_done->store(1);
      execve(child_argv[0], child_argv, /* envp = */ nullptr);
      _exit(errno);
    }
    TEST_PCHECK_MSG(pid > 0, "vfork failed");
    MaybeSave();

    // The parent resumes only once the child has called execve.
    TEST_CHECK(child_done->load() == 1);

    // The post-execve child exits only after the parent resumes, so a parent
    // that waits for the child to exit instead of execve hangs here.
    TEST_PCHECK(write(release.w.get(), "x", 1) == 1);

    int status = 0;
    TEST_PCHECK(RetryEINTR(waitpid)(pid, &status, 0));
    TEST_CHECK(WIFEXITED(status));
    TEST_CHECK(WEXITSTATUS(status) == kChildExitCode);
  };

  EXPECT_THAT(InForkedProcess(test), IsPosixErrorOkAndHolds(0));
}

// A vfork child does not unstop the parent a second time when it exits after
// exec.
TEST(VforkTest, ExecedChildExitDoesntUnstopParent) {
  const ReleasePipe release = NewReleasePipe();
  const std::string fd_flag =
      absl::StrCat("--vfork_test_child_fd=", release.r.get());
  ExecveArray const owned_child_argv = {"/proc/self/exe", fd_flag};
  char* const* const child_argv = owned_child_argv.get();

  const auto test = [&] {
    std::atomic<int>* const child_done = SharedFlag();

    pid_t pid1 = vfork();
    if (pid1 == 0) {
      execve(child_argv[0], child_argv, /* envp = */ nullptr);
      _exit(errno);
    }
    TEST_PCHECK_MSG(pid1 > 0, "vfork failed");
    MaybeSave();

    // pid1 has exec'd and waits for release.w.
    const int pidfd1 = PidfdOpen(pid1);

    pid_t pid2 = vfork();
    if (pid2 == 0) {
      // Make pid1 exit while the parent is stopped for this child.
      if (write(release.w.get(), "x", 1) != 1) {
        _exit(errno);
      }
      WaitForExit(pidfd1);
      SleepSafe(kBrokenParentDelay);
      child_done->store(1);
      _exit(kChildExitCode);
    }
    TEST_PCHECK_MSG(pid2 > 0, "vfork failed");
    MaybeSave();

    // The parent resumes only once pid2 has exited, not when pid1 exits.
    TEST_CHECK(child_done->load() == 1);

    int status = 0;
    TEST_PCHECK(RetryEINTR(waitpid)(pid1, &status, 0));
    TEST_CHECK(WIFEXITED(status));
    TEST_CHECK(WEXITSTATUS(status) == kChildExitCode);

    TEST_PCHECK(RetryEINTR(waitpid)(pid2, &status, 0));
    TEST_CHECK(WIFEXITED(status));
    TEST_CHECK(WEXITSTATUS(status) == kChildExitCode);
  };

  EXPECT_THAT(InForkedProcess(test), IsPosixErrorOkAndHolds(0));
}

TEST(VforkTest, SigchldReceivedDuringVforkIsDelivered) {
  const auto test = [&] {
    struct sigaction sa = {};
    sa.sa_sigaction = SigchldCountingHandler;
    sigfillset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    const auto cleanup_sigaction =
        TEST_CHECK_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGCHLD, sa));
    const auto cleanup_sigmask =
        TEST_CHECK_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_UNBLOCK, SIGCHLD));

    const auto sigchld_count_before =
        sigchld_count.load(std::memory_order_relaxed);
    std::atomic_signal_fence(std::memory_order_seq_cst);

    // Create a non-vfork child that exits once it reads from the pipe.
    int release[2];
    TEST_PCHECK(pipe(release) == 0);
    const pid_t pid1 = fork();
    if (pid1 == 0) {
      close(release[1]);
      char c;
      TEST_PCHECK(RetryEINTR(read)(release[0], &c, 1) == 1);
      _exit(kChildExitCode);
    }
    TEST_PCHECK_MSG(pid1 > 0, "fork failed");
    MaybeSave();
    close(release[0]);
    const int pidfd1 = PidfdOpen(pid1);

    // Create a vfork child that makes the first child exit and waits for it,
    // so that SIGCHLD is sent for the first child while the parent is stopped
    // for vfork.
    const pid_t pid2 = vfork();
    if (pid2 == 0) {
      if (write(release[1], "x", 1) != 1) {
        _exit(errno);
      }
      WaitForExit(pidfd1);
      _exit(kChildExitCode);
    }
    TEST_PCHECK_MSG(pid2 > 0, "vfork failed");
    MaybeSave();

    int status = 0;
    TEST_PCHECK(RetryEINTR(waitpid)(pid1, &status, 0));
    TEST_CHECK(WIFEXITED(status));
    TEST_CHECK(WEXITSTATUS(status) == kChildExitCode);

    TEST_PCHECK(RetryEINTR(waitpid)(pid2, &status, 0));
    TEST_CHECK(WIFEXITED(status));
    TEST_CHECK(WEXITSTATUS(status) == kChildExitCode);

    // Check that at least one SIGCHLD was delivered (two child processes died,
    // but one SIGCHLD may have been deduplicated.)
    std::atomic_signal_fence(std::memory_order_seq_cst);
    const auto sigchld_count_after =
        sigchld_count.load(std::memory_order_relaxed);
    TEST_CHECK(sigchld_count_before < sigchld_count_after);
  };

  EXPECT_THAT(InForkedProcess(test), IsPosixErrorOkAndHolds(0));
}

// Exits once it reads a byte from fd.
int RunChild(int fd) {
  char c;
  if (RetryEINTR(read)(fd, &c, 1) != 1) {
    return 1;
  }
  return kChildExitCode;
}

}  // namespace

}  // namespace testing
}  // namespace gvisor

int main(int argc, char** argv) {
  gvisor::testing::TestInit(&argc, &argv);

  const int child_fd = absl::GetFlag(FLAGS_vfork_test_child_fd);
  if (child_fd != -1) {
    return gvisor::testing::RunChild(child_fd);
  }

  return gvisor::testing::RunAllTests();
}
