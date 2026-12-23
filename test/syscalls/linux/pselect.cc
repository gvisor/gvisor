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
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <ctime>
#include <future>  // NOLINT: std::promise

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/time/time.h"
#include "test/syscalls/linux/base_poll_test.h"
#include "test/util/file_descriptor.h"
#include "test/util/posix_error.h"
#include "test/util/proc_util.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {
namespace {

struct MaskWithSize {
  sigset_t* mask;
  size_t mask_size;
};

// Linux and glibc have a different idea of the sizeof sigset_t. When calling
// the syscall directly, use what the kernel expects.
unsigned kSigsetSize = SIGRTMAX / 8;

// Linux pselect(2) differs from the glibc wrapper function in that Linux
// updates the timeout with the amount of time remaining. In order to test this
// behavior we need to use the syscall directly.
int syscallPselect6(int nfds, fd_set* readfds, fd_set* writefds,
                    fd_set* exceptfds, struct timespec* timeout,
                    const MaskWithSize* mask_with_size) {
  return syscall(SYS_pselect6, nfds, readfds, writefds, exceptfds, timeout,
                 mask_with_size);
}

class PselectTest : public BasePollTest {
 protected:
  void SetUp() override { BasePollTest::SetUp(); }
  void TearDown() override { BasePollTest::TearDown(); }
};

// See that when there are no FD sets, pselect behaves like sleep.
TEST_F(PselectTest, NullFds) {
  struct timespec timeout = absl::ToTimespec(absl::Milliseconds(10));
  ASSERT_THAT(syscallPselect6(0, nullptr, nullptr, nullptr, &timeout, nullptr),
              SyscallSucceeds());
  EXPECT_EQ(timeout.tv_sec, 0);
  EXPECT_EQ(timeout.tv_nsec, 0);

  timeout = absl::ToTimespec(absl::Milliseconds(10));
  ASSERT_THAT(syscallPselect6(1, nullptr, nullptr, nullptr, &timeout, nullptr),
              SyscallSucceeds());
  EXPECT_EQ(timeout.tv_sec, 0);
  EXPECT_EQ(timeout.tv_nsec, 0);
}

TEST_F(PselectTest, ClosedFds) {
  fd_set read_set;
  FD_ZERO(&read_set);
  int fd;
  ASSERT_THAT(fd = dup(1), SyscallSucceeds());
  ASSERT_THAT(close(fd), SyscallSucceeds());
  FD_SET(fd, &read_set);
  struct timespec timeout = absl::ToTimespec(absl::Milliseconds(10));
  EXPECT_THAT(
      syscallPselect6(fd + 1, &read_set, nullptr, nullptr, &timeout, nullptr),
      SyscallFailsWithErrno(EBADF));
}

TEST_F(PselectTest, ZeroTimeout) {
  struct timespec timeout = {};
  ASSERT_THAT(syscallPselect6(1, nullptr, nullptr, nullptr, &timeout, nullptr),
              SyscallSucceeds());
  EXPECT_EQ(timeout.tv_sec, 0);
  EXPECT_EQ(timeout.tv_nsec, 0);
}

// If random S/R interrupts the pselect, SIGALRM may be delivered before pselect
// restarts, causing the pselect to hang forever.
TEST_F(PselectTest, NoTimeout) {
  // When there's no timeout, only a signal ends the call.
  SignalOnceBlocked([&] {
    EXPECT_THAT(syscallPselect6(1, nullptr, nullptr, nullptr, nullptr, nullptr),
                SyscallFailsWithErrno(EINTR));
    EXPECT_TRUE(SignalHandled());
  });
}

TEST_F(PselectTest, InvalidTimeoutNegative) {
  struct timespec timeout = absl::ToTimespec(absl::Seconds(-1));
  ASSERT_THAT(syscallPselect6(1, nullptr, nullptr, nullptr, &timeout, nullptr),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_EQ(timeout.tv_sec, -1);
  EXPECT_EQ(timeout.tv_nsec, 0);
}

TEST_F(PselectTest, InvalidTimeoutNotNormalized) {
  struct timespec timeout = {0, 1000000001};
  ASSERT_THAT(syscallPselect6(1, nullptr, nullptr, nullptr, &timeout, nullptr),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_EQ(timeout.tv_sec, 0);
  EXPECT_EQ(timeout.tv_nsec, 1000000001);
}

TEST_F(PselectTest, EmptySigMaskInvalidMaskSize) {
  struct timespec timeout = {};
  MaskWithSize invalid = {nullptr, 7};
  EXPECT_THAT(syscallPselect6(0, nullptr, nullptr, nullptr, &timeout, &invalid),
              SyscallSucceeds());
}

TEST_F(PselectTest, EmptySigMaskValidMaskSize) {
  struct timespec timeout = {};
  MaskWithSize invalid = {nullptr, 8};
  EXPECT_THAT(syscallPselect6(0, nullptr, nullptr, nullptr, &timeout, &invalid),
              SyscallSucceeds());
}

TEST_F(PselectTest, InvalidMaskSize) {
  struct timespec timeout = {};
  sigset_t sigmask;
  ASSERT_THAT(sigemptyset(&sigmask), SyscallSucceeds());
  MaskWithSize invalid = {&sigmask, 7};
  EXPECT_THAT(syscallPselect6(1, nullptr, nullptr, nullptr, &timeout, &invalid),
              SyscallFailsWithErrno(EINVAL));
}

// Verify that signals blocked by the pselect mask (that would otherwise be
// allowed) do not interrupt pselect.
TEST_F(PselectTest, SignalMaskBlocksSignal) {
  int fds[2];
  ASSERT_THAT(pipe(fds), SyscallSucceeds());
  const FileDescriptor rfd(fds[0]);
  const FileDescriptor wfd(fds[1]);

  sigset_t mask;
  ASSERT_THAT(sigprocmask(0, nullptr, &mask), SyscallSucceeds());
  ASSERT_THAT(sigaddset(&mask, SIGALRM), SyscallSucceeds());
  const MaskWithSize mask_with_size = {&mask, kSigsetSize};

  // A save restarts the blocked call, and the restart can run the handler
  // early.
  const DisableSave ds;
  std::promise<pid_t> tid_promise;
  const auto thread = StartBlockedThread([&] {
    tid_promise.set_value(gettid());
    fd_set read_set;
    FD_ZERO(&read_set);
    FD_SET(rfd.get(), &read_set);
    EXPECT_THAT(syscallPselect6(rfd.get() + 1, &read_set, nullptr, nullptr,
                                /*timeout=*/nullptr, &mask_with_size),
                SyscallSucceedsWithValue(1));
    // The return from pselect restores the mask, which allows the signal.
    EXPECT_TRUE(SignalHandled());
  });
  const pid_t tid = tid_promise.get_future().get();
  EXPECT_THAT(tgkill(getpid(), tid, SIGALRM), SyscallSucceeds());

  // The signal must not end the call. If it does, this usually sees that the
  // thread has exited.
  EXPECT_NO_ERRNO(WaitUntilInterruptibleSleep(getpid(), tid));
  EXPECT_FALSE(SignalHandled());

  // Only data ends the call.
  EXPECT_THAT(WriteFd(wfd.get(), "a", 1), SyscallSucceedsWithValue(1));
}

// Verify that a pending signal that the pselect mask blocks does not end
// pselect before its timeout.
TEST_F(PselectTest, SignalMaskBlocksPendingSignal) {
  {
    // Block SIGALRM, so that it stays pending.
    const auto cleanup =
        ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, SIGALRM));
    ASSERT_THAT(tgkill(getpid(), gettid(), SIGALRM), SyscallSucceeds());

    sigset_t mask;
    ASSERT_THAT(sigprocmask(0, nullptr, &mask), SyscallSucceeds());
    const MaskWithSize mask_with_size = {&mask, kSigsetSize};
    struct timespec timeout = absl::ToTimespec(absl::Milliseconds(10));
    ASSERT_THAT(syscallPselect6(1, nullptr, nullptr, nullptr, &timeout,
                                &mask_with_size),
                SyscallSucceedsWithValue(0));
    EXPECT_FALSE(SignalHandled());
    EXPECT_EQ(absl::DurationFromTimespec(timeout), absl::ZeroDuration());
  }
  EXPECT_TRUE(SignalHandled());
}

// Verify that signals allowed by the pselect mask (that would otherwise be
// blocked) interrupt pselect.
TEST_F(PselectTest, SignalMaskAllowsSignal) {
  sigset_t mask;
  ASSERT_THAT(sigprocmask(0, nullptr, &mask), SyscallSucceeds());

  // Block SIGALRM. The thread below inherits this mask.
  const auto cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, SIGALRM));

  // Call with a mask that unblocks SIGALRM. See that pselect is interrupted.
  const MaskWithSize mask_with_size = {&mask, kSigsetSize};
  struct timespec timeout = absl::ToTimespec(kNeverExpires);
  SignalOnceBlocked([&] {
    EXPECT_FALSE(SignalHandled());
    EXPECT_THAT(syscallPselect6(1, nullptr, nullptr, nullptr, &timeout,
                                &mask_with_size),
                SyscallFailsWithErrno(EINTR));
    EXPECT_TRUE(SignalHandled());
  });
  EXPECT_GT(absl::DurationFromTimespec(timeout), absl::ZeroDuration());
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
