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
#include <linux/futex.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cstdint>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/flags/flag.h"
#include "absl/time/time.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/memory_util.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"
#include "test/util/time_util.h"

ABSL_FLAG(bool, test_child, false,
          "If true, run the ExitAllThreads child workload.");

namespace gvisor {
namespace testing {

namespace {

void TestExit(int code) {
  pid_t pid = fork();
  if (pid == 0) {
    _exit(code);
  }

  ASSERT_THAT(pid, SyscallSucceeds());

  int status;
  EXPECT_THAT(RetryEINTR(waitpid)(pid, &status, 0), SyscallSucceeds());
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == code) << status;
}

TEST(ExitTest, Success) { TestExit(0); }

TEST(ExitTest, Failure) { TestExit(1); }

// This test ensures that a process's file descriptors are closed when it calls
// exit(). In order to test this, the parent tries to read from a pipe whose
// write end is held by the child. While the read is blocking, the child exits,
// which should cause the parent to read 0 bytes due to EOF.
TEST(ExitTest, CloseFds) {
  int pipe_fds[2];
  ASSERT_THAT(pipe(pipe_fds), SyscallSucceeds());

  FileDescriptor read_fd(pipe_fds[0]);
  FileDescriptor write_fd(pipe_fds[1]);

  pid_t pid = fork();
  if (pid == 0) {
    read_fd.CloseSignalSafe();

    SleepSafe(absl::Seconds(10));

    _exit(0);
  }

  EXPECT_THAT(pid, SyscallSucceeds());

  write_fd.reset();

  char buf[10];
  EXPECT_THAT(ReadFd(read_fd.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(0));
}

TEST(ExitTest, ExitAllThreads) {
  pid_t child_pid = -1;
  int execve_errno = 0;
  auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(
      ForkAndExec("/proc/self/exe", {"/proc/self/exe", "--test_child"}, {},
                  nullptr, &child_pid, &execve_errno));
  ASSERT_GT(child_pid, 0);
  ASSERT_EQ(execve_errno, 0);

  int status;
  EXPECT_THAT(RetryEINTR(waitpid)(child_pid, &status, 0), SyscallSucceeds());
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

void RunChild() {
  ScopedThread t([] { _exit(0); });
  t.Join();
  // Should not be reached
  abort();
}

// SIGKILL of zombied thread group does not change exit status.
TEST(ExitTest, SigkillZombieGroup) {
  int pipe_fds[2];
  ASSERT_THAT(pipe(pipe_fds), SyscallSucceeds());

  FileDescriptor read_fd(pipe_fds[0]);
  FileDescriptor write_fd(pipe_fds[1]);

  pid_t pid = fork();
  if (pid == 0) {
    read_fd.CloseSignalSafe();

    _exit(0);
  }

  EXPECT_THAT(pid, SyscallSucceeds());
  write_fd.reset();

  // Wait for pipe to automatically close to indicate that the child is zombied.
  char buf[10];
  EXPECT_THAT(ReadFd(read_fd.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(0));

  EXPECT_THAT(kill(pid, SIGKILL), SyscallSucceeds());

  // SIGKILL did not change exit status.
  int status;
  EXPECT_THAT(RetryEINTR(waitpid)(pid, &status, 0), SyscallSucceeds());
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

// Variant of SigkillZombieGroup using exit(2) instead of exit_group(2).
TEST(ExitTest, SigkillZombieThread) {
  int pipe_fds[2];
  ASSERT_THAT(pipe(pipe_fds), SyscallSucceeds());

  FileDescriptor read_fd(pipe_fds[0]);
  FileDescriptor write_fd(pipe_fds[1]);

  pid_t pid = fork();
  if (pid == 0) {
    read_fd.CloseSignalSafe();

    syscall(SYS_exit, 0);
  }

  EXPECT_THAT(pid, SyscallSucceeds());
  write_fd.reset();

  // Wait for pipe to automatically close to indicate that the child is zombied.
  char buf[10];
  EXPECT_THAT(ReadFd(read_fd.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(0));

  EXPECT_THAT(kill(pid, SIGKILL), SyscallSucceeds());

  // SIGKILL did not change exit status.
  int status;
  EXPECT_THAT(RetryEINTR(waitpid)(pid, &status, 0), SyscallSucceeds());
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

TEST(ExitTest, ClearTidOnlyWhenSharingMemory) {
  const auto expect_exit_zero = [](pid_t child) {
    int status = 0;
    ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
                SyscallSucceedsWithValue(child));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
  };

  Mapping shared_page = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED));
  auto* tid_word = reinterpret_cast<uint32_t*>(shared_page.ptr());

  // Unshared address space + exit_group(0): clear_child_tid is not written.
  __atomic_store_n(tid_word, 0x12345678u, __ATOMIC_RELEASE);
  pid_t pid = fork();
  if (pid == 0) {
    syscall(SYS_set_tid_address, tid_word);
    _exit(0);
  }
  ASSERT_THAT(pid, SyscallSucceeds());
  expect_exit_zero(pid);
  EXPECT_EQ(__atomic_load_n(tid_word, __ATOMIC_ACQUIRE), 0x12345678u);

  // Unshared address space + SYS_exit(0): clear_child_tid is not written.
  __atomic_store_n(tid_word, 0x12345678u, __ATOMIC_RELEASE);
  pid = fork();
  if (pid == 0) {
    syscall(SYS_set_tid_address, tid_word);
    syscall(SYS_exit, 0);
  }
  ASSERT_THAT(pid, SyscallSucceeds());
  expect_exit_zero(pid);
  EXPECT_EQ(__atomic_load_n(tid_word, __ATOMIC_ACQUIRE), 0x12345678u);

  // Shared address space (CLONE_VM) + CLONE_CHILD_CLEARTID: clear_child_tid is
  // zeroed and futex-woken on exit. Isolated in a forked process so the
  // CLONE_VM child cannot touch gtest TLS/stack state on failure or save.
  __atomic_store_n(tid_word, 0x12345678u, __ATOMIC_RELEASE);
  EXPECT_THAT(
      InForkedProcess([&] {
        void* child_stack = MmapSafe(nullptr, 64 * 1024, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        TEST_PCHECK(child_stack != MAP_FAILED);
        void* stack_end = reinterpret_cast<char*>(child_stack) + 64 * 1024;

        int pipe_raw[2];
        TEST_PCHECK(pipe(pipe_raw) == 0);
        FileDescriptor p_read(pipe_raw[0]);
        FileDescriptor p_write(pipe_raw[1]);
        pid_t child = clone(
            +[](void* arg) -> int {
              int fd = static_cast<int>(reinterpret_cast<uintptr_t>(arg));
              char ch = 0;
              if (syscall(SYS_read, fd, &ch, 1) != 1) {
                syscall(SYS_exit, 1);
              }
              syscall(SYS_exit, 0);
              return 0;
            },
            stack_end, CLONE_VM | CLONE_CHILD_CLEARTID | SIGCHLD,
            reinterpret_cast<void*>(static_cast<uintptr_t>(p_read.get())),
            nullptr, nullptr, tid_word);
        TEST_PCHECK(child > 0);
        p_read.reset();

        MaybeSave();
        TEST_PCHECK(WriteFd(p_write.get(), "G", 1) == 1);
        p_write.reset();

        struct timespec ts = {30, 0};
        while (__atomic_load_n(tid_word, __ATOMIC_ACQUIRE) == 0x12345678u) {
          int ret = syscall(SYS_futex, tid_word, FUTEX_WAIT, 0x12345678u, &ts,
                            nullptr, 0);
          if (ret == 0) {
            break;
          }
          if (errno != EAGAIN && errno != EINTR) {
            int saved_errno = errno;
            kill(child, SIGKILL);
            RetryEINTR(waitpid)(child, nullptr, 0);
            errno = saved_errno;
            TEST_PCHECK_MSG(false, "futex wait failed");
          }
        }
        int status = 0;
        TEST_PCHECK(RetryEINTR(waitpid)(child, &status, 0) == child);
        TEST_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        TEST_CHECK(__atomic_load_n(tid_word, __ATOMIC_ACQUIRE) == 0u);
      }),
      IsPosixErrorOkAndHolds(0));
  EXPECT_EQ(__atomic_load_n(tid_word, __ATOMIC_ACQUIRE), 0u);

  Mapping child_stack = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(64 * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE));

  // set_tid_address(0) clears an active clear_child_tid.
  __atomic_store_n(tid_word, 0x12345678u, __ATOMIC_RELEASE);
  pid = clone(
      +[](void*) -> int {
        syscall(SYS_set_tid_address, 0);
        syscall(SYS_exit, 0);
        return 0;
      },
      child_stack.endptr(), CLONE_VM | CLONE_CHILD_CLEARTID | SIGCHLD, nullptr,
      nullptr, nullptr, tid_word);
  ASSERT_THAT(pid, SyscallSucceeds());
  expect_exit_zero(pid);
  EXPECT_EQ(__atomic_load_n(tid_word, __ATOMIC_ACQUIRE), 0x12345678u);

  // Unmapped clear_child_tid with shared address space exits cleanly.
  {
    Mapping unmapped = ASSERT_NO_ERRNO_AND_VALUE(
        MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
    void* unmapped_addr = unmapped.ptr();
    unmapped.reset();
    pid = clone(
        +[](void*) -> int {
          syscall(SYS_exit, 0);
          return 0;
        },
        child_stack.endptr(), CLONE_VM | CLONE_CHILD_CLEARTID | SIGCHLD,
        nullptr, nullptr, nullptr, unmapped_addr);
    ASSERT_THAT(pid, SyscallSucceeds());
    expect_exit_zero(pid);
  }

  // Read-only clear_child_tid with shared address space is left untouched.
  {
    Mapping ro_page = ASSERT_NO_ERRNO_AND_VALUE(
        MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED));
    auto* ro_word = reinterpret_cast<uint32_t*>(ro_page.ptr());
    __atomic_store_n(ro_word, 0x12345678u, __ATOMIC_RELEASE);
    ASSERT_THAT(mprotect(ro_page.ptr(), kPageSize, PROT_READ),
                SyscallSucceeds());
    pid = clone(
        +[](void*) -> int {
          syscall(SYS_exit, 0);
          return 0;
        },
        child_stack.endptr(), CLONE_VM | CLONE_CHILD_CLEARTID | SIGCHLD,
        nullptr, nullptr, nullptr, ro_word);
    ASSERT_THAT(pid, SyscallSucceeds());
    expect_exit_zero(pid);
    EXPECT_EQ(__atomic_load_n(ro_word, __ATOMIC_ACQUIRE), 0x12345678u);
  }
}

}  // namespace

}  // namespace testing
}  // namespace gvisor

int main(int argc, char** argv) {
  gvisor::testing::TestInit(&argc, &argv);

  if (absl::GetFlag(FLAGS_test_child)) {
    gvisor::testing::RunChild();
    return 1;
  }

  return gvisor::testing::RunAllTests();
}
