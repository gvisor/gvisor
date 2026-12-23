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
#include <linux/falloc.h>
#include <pthread.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <syscall.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <ctime>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/syscalls/linux/file_base.h"
#include "test/util/cleanup.h"
#include "test/util/eventfd_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/logging.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/socket_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {
namespace {

int fallocate(int fd, int mode, off_t offset, off_t len) {
  return RetryEINTR(syscall)(__NR_fallocate, fd, mode, offset, len);
}

class AllocateTest : public FileTest {
  void SetUp() override { FileTest::SetUp(); }
};

TEST_F(AllocateTest, Fallocate) {
  // Check that it starts at size zero.
  struct stat buf;
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 0);

  // Grow to ten bytes.
  ASSERT_THAT(fallocate(test_file_fd_.get(), 0, 0, 10), SyscallSucceeds());
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 10);

  // Allocate to a smaller size should be noop.
  ASSERT_THAT(fallocate(test_file_fd_.get(), 0, 0, 5), SyscallSucceeds());
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 10);

  // Grow again.
  ASSERT_THAT(fallocate(test_file_fd_.get(), 0, 0, 20), SyscallSucceeds());
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 20);

  // Grow with offset.
  ASSERT_THAT(fallocate(test_file_fd_.get(), 0, 10, 20), SyscallSucceeds());
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 30);

  // Grow with offset beyond EOF.
  ASSERT_THAT(fallocate(test_file_fd_.get(), 0, 39, 1), SyscallSucceeds());
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 40);

  // Given length 0 should fail with EINVAL.
  ASSERT_THAT(fallocate(test_file_fd_.get(), 0, 50, 0),
              SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 40);
}

TEST_F(AllocateTest, FallocateFromNonzeroOffset) {
  struct stat buf;
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 0);
  // Grow file starting from offset 5 with length 1.
  ASSERT_THAT(fallocate(test_file_fd_.get(), 0, 5, 1), SyscallSucceeds());
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 6);
}

TEST_F(AllocateTest, FallocateTimestamps) {
  SKIP_IF(IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(IsTmpfs(test_file_name_)));

  struct stat before;
  ASSERT_THAT(fstat(test_file_fd_.get(), &before), SyscallSucceeds());

  absl::SleepFor(absl::Milliseconds(10));

  ASSERT_THAT(fallocate(test_file_fd_.get(), 0, 0, 10), SyscallSucceeds());

  struct stat after;
  ASSERT_THAT(fstat(test_file_fd_.get(), &after), SyscallSucceeds());
  EXPECT_EQ(after.st_size, 10);

  const auto ts_gt = [](const struct timespec& a, const struct timespec& b) {
    return (a.tv_sec > b.tv_sec) ||
           (a.tv_sec == b.tv_sec && a.tv_nsec > b.tv_nsec);
  };
  EXPECT_TRUE(ts_gt(after.st_mtim, before.st_mtim));
  EXPECT_TRUE(ts_gt(after.st_ctim, before.st_ctim));
}

TEST_F(AllocateTest, FallocateKeepSize) {
  if (IsRunningOnGvisor()) {
    EXPECT_THAT(fallocate(test_file_fd_.get(), FALLOC_FL_KEEP_SIZE, 0, 10),
                SyscallFailsWithErrno(EOPNOTSUPP));
    return;
  }

  struct stat before;
  ASSERT_THAT(fstat(test_file_fd_.get(), &before), SyscallSucceeds());
  EXPECT_EQ(before.st_size, 0);

  absl::SleepFor(absl::Milliseconds(10));

  int ret = fallocate(test_file_fd_.get(), FALLOC_FL_KEEP_SIZE, 0, 10);
  if (ret != 0 && errno == EOPNOTSUPP) {
    GTEST_SKIP()
        << "FALLOC_FL_KEEP_SIZE not supported by underlying filesystem";
  }
  ASSERT_THAT(ret, SyscallSucceeds());

  struct stat after;
  ASSERT_THAT(fstat(test_file_fd_.get(), &after), SyscallSucceeds());
  EXPECT_EQ(after.st_size, 0);

  const auto ts_gt = [](const struct timespec& a, const struct timespec& b) {
    return (a.tv_sec > b.tv_sec) ||
           (a.tv_sec == b.tv_sec && a.tv_nsec > b.tv_nsec);
  };
  // Linux updates both ctime and mtime on fallocate even with
  // FALLOC_FL_KEEP_SIZE.
  EXPECT_TRUE(ts_gt(after.st_ctim, before.st_ctim));
  EXPECT_TRUE(ts_gt(after.st_mtim, before.st_mtim));
}

TEST_F(AllocateTest, FallocateInvalid) {
  // Invalid FD
  EXPECT_THAT(fallocate(-1, 0, 0, 10), SyscallFailsWithErrno(EBADF));

  // Negative offset and size.
  EXPECT_THAT(fallocate(test_file_fd_.get(), 0, -1, 10),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(fallocate(test_file_fd_.get(), 0, 0, -1),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(fallocate(test_file_fd_.get(), 0, -1, -1),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(AllocateTest, FallocateReadonly) {
  auto file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDONLY));
  EXPECT_THAT(fallocate(fd.get(), 0, 0, 10), SyscallFailsWithErrno(EBADF));
}

TEST_F(AllocateTest, FallocateWithOpath) {
  auto file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_PATH));
  EXPECT_THAT(fallocate(fd.get(), 0, 0, 10), SyscallFailsWithErrno(EBADF));
}

TEST_F(AllocateTest, FallocatePipe) {
  int pipes[2];
  EXPECT_THAT(pipe(pipes), SyscallSucceeds());
  auto cleanup = Cleanup([&pipes] {
    EXPECT_THAT(close(pipes[0]), SyscallSucceeds());
    EXPECT_THAT(close(pipes[1]), SyscallSucceeds());
  });

  EXPECT_THAT(fallocate(pipes[1], 0, 0, 10), SyscallFailsWithErrno(ESPIPE));
}

TEST_F(AllocateTest, FallocateChar) {
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/null", O_RDWR));
  EXPECT_THAT(fallocate(fd.get(), 0, 0, 10), SyscallFailsWithErrno(ENODEV));
}

TEST_F(AllocateTest, FallocateRlimit) {
  // Get the current rlimit and restore after test run.
  struct rlimit initial_lim;
  ASSERT_THAT(getrlimit(RLIMIT_FSIZE, &initial_lim), SyscallSucceeds());
  auto cleanup = Cleanup([&initial_lim] {
    EXPECT_THAT(setrlimit(RLIMIT_FSIZE, &initial_lim), SyscallSucceeds());
  });

  // Try growing past the file size limit.
  sigset_t new_mask;
  sigemptyset(&new_mask);
  sigaddset(&new_mask, SIGXFSZ);
  sigprocmask(SIG_BLOCK, &new_mask, nullptr);

  struct rlimit setlim = {};
  setlim.rlim_cur = 1024;
  setlim.rlim_max = RLIM_INFINITY;
  ASSERT_THAT(setrlimit(RLIMIT_FSIZE, &setlim), SyscallSucceeds());

  EXPECT_THAT(fallocate(test_file_fd_.get(), 0, 0, 1025),
              SyscallFailsWithErrno(EFBIG));

  struct timespec timelimit = {};
  timelimit.tv_sec = 10;
  EXPECT_EQ(sigtimedwait(&new_mask, nullptr, &timelimit), SIGXFSZ);
  ASSERT_THAT(sigprocmask(SIG_UNBLOCK, &new_mask, nullptr), SyscallSucceeds());
}

TEST_F(AllocateTest, FallocateOtherFDs) {
  int fd;
  ASSERT_THAT(fd = timerfd_create(CLOCK_MONOTONIC, 0), SyscallSucceeds());
  auto timer_fd = FileDescriptor(fd);
  EXPECT_THAT(fallocate(timer_fd.get(), 0, 0, 10),
              SyscallFailsWithErrno(ENODEV));

  sigset_t mask;
  sigemptyset(&mask);
  ASSERT_THAT(fd = signalfd(-1, &mask, 0), SyscallSucceeds());
  auto sfd = FileDescriptor(fd);
  EXPECT_THAT(fallocate(sfd.get(), 0, 0, 10), SyscallFailsWithErrno(ENODEV));

  auto efd =
      ASSERT_NO_ERRNO_AND_VALUE(NewEventFD(0, EFD_NONBLOCK | EFD_SEMAPHORE));
  EXPECT_THAT(fallocate(efd.get(), 0, 0, 10), SyscallFailsWithErrno(ENODEV));

  auto sockfd = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  EXPECT_THAT(fallocate(sockfd.get(), 0, 0, 10), SyscallFailsWithErrno(ENODEV));

  int socks[2];
  ASSERT_THAT(socketpair(AF_UNIX, SOCK_STREAM, PF_UNIX, socks),
              SyscallSucceeds());
  auto sock0 = FileDescriptor(socks[0]);
  auto sock1 = FileDescriptor(socks[1]);
  EXPECT_THAT(fallocate(sock0.get(), 0, 0, 10), SyscallFailsWithErrno(ENODEV));

  int pipefds[2];
  ASSERT_THAT(pipe(pipefds), SyscallSucceeds());
  EXPECT_THAT(fallocate(pipefds[1], 0, 0, 10), SyscallFailsWithErrno(ESPIPE));
  close(pipefds[0]);
  close(pipefds[1]);
}

// Long enough that a signal can arrive while fallocate(2) runs.
constexpr off_t kSignalTestLength = 8 << 20;

// Caught signals do not interrupt fallocate(2) on tmpfs, even if their default
// action terminates the process.
TEST(FallocateSignalTest, TmpfsNotInterruptedByCaughtSignal) {
  if (!IsRunningOnGvisor()) {
    // Linux before 6.11 fails with EINTR for any pending signal.
    const KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    SKIP_IF(version.major < 6 || (version.major == 6 && version.minor < 11));
  }

  const FileDescriptor fd(memfd_create("fallocate", MFD_CLOEXEC));
  ASSERT_THAT(fd.get(), SyscallSucceeds());

  // The value of each signal points to this struct.
  struct Handled {
    // The signal handler writes to this eventfd.
    const FileDescriptor event;
    // The number of handled signals. Only this thread, which runs the signal
    // handler, accesses it.
    volatile sig_atomic_t count;
  };
  Handled handled = {
      .event = ASSERT_NO_ERRNO_AND_VALUE(NewEventFD()),
      .count = 0,
  };
  struct sigaction sa = {};
  sa.sa_flags = SA_SIGINFO;
  sa.sa_sigaction = +[](int, siginfo_t* info, void*) {
    Handled& handled = *static_cast<Handled*>(info->si_value.sival_ptr);
    handled.count = handled.count + 1;
    const uint64_t val = 1;
    TEST_PCHECK(write(handled.event.get(), &val, sizeof(val)) == sizeof(val));
  };
  const auto cleanup_sa =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGTERM, sa));
  const auto cleanup_mask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_UNBLOCK, SIGTERM));

  // Send signals to this thread while it calls fallocate(2). Send each signal
  // only after the handler ran for the previous one, so that the signals do
  // not keep this thread from making progress.
  const pthread_t target = pthread_self();
  std::atomic<bool> done(false);
  ScopedThread signaler([&] {
    while (!done.load()) {
      const sigval value = {.sival_ptr = &handled};
      TEST_CHECK(pthread_sigqueue(target, SIGTERM, value) == 0);
      uint64_t val;
      TEST_PCHECK(ReadFd(handled.event.get(), &val, sizeof(val)) ==
                  sizeof(val));
    }
  });
  const auto cleanup_signaler = Cleanup([&] {
    done.store(true);
    signaler.Join();
  });

  // Count only the calls during which the handler ran: the signaler can send
  // any number of signals between calls. Save/restore tests save after each
  // successful call, so require fewer calls there.
  const int min_signaled_calls = IsRunningWithSaveRestore() ? 5 : 20;
  for (int signaled_calls = 0; signaled_calls < min_signaled_calls;) {
    const sig_atomic_t count_before = handled.count;
    // Do not retry on EINTR: that is the failure that this test checks for.
    const auto ret = syscall(__NR_fallocate, fd.get(), 0, 0, kSignalTestLength);
    // Read the count before SyscallSucceeds(), which can save: signals that are
    // handled during a save do not count.
    const sig_atomic_t count_after = handled.count;
    ASSERT_THAT(ret, SyscallSucceeds());
    if (count_after != count_before) {
      signaled_calls++;
    }
    ASSERT_THAT(ftruncate(fd.get(), 0), SyscallSucceeds());
  }
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
