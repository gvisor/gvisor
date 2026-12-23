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

#include <poll.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <ctime>
#include <future>  // NOLINT: std::promise

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/time/time.h"
#include "test/syscalls/linux/base_poll_test.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/posix_error.h"
#include "test/util/proc_util.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {
namespace {

// Linux and glibc have a different idea of the sizeof sigset_t. When calling
// the syscall directly, use what the kernel expects.
unsigned kSigsetSize = SIGRTMAX / 8;

// Linux ppoll(2) differs from the glibc wrapper function in that Linux updates
// the timeout with the amount of time remaining. In order to test this behavior
// we need to use the syscall directly.
int syscallPpoll(struct pollfd* fds, nfds_t nfds, struct timespec* timeout_ts,
                 const sigset_t* sigmask, unsigned mask_size) {
  return syscall(SYS_ppoll, fds, nfds, timeout_ts, sigmask, mask_size);
}

class PpollTest : public BasePollTest {
 protected:
  void SetUp() override { BasePollTest::SetUp(); }
  void TearDown() override { BasePollTest::TearDown(); }
};

TEST_F(PpollTest, InvalidFds) {
  // fds is invalid because it's null, but we tell ppoll the length is non-zero.
  struct timespec timeout = {};
  sigset_t sigmask;
  TEST_PCHECK(sigemptyset(&sigmask) == 0);
  EXPECT_THAT(syscallPpoll(nullptr, 1, &timeout, &sigmask, kSigsetSize),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(syscallPpoll(nullptr, -1, &timeout, &sigmask, kSigsetSize),
              SyscallFailsWithErrno(EINVAL));
}

// See that when fds is null, ppoll behaves like sleep.
TEST_F(PpollTest, NullFds) {
  struct timespec timeout = absl::ToTimespec(absl::Milliseconds(10));
  ASSERT_THAT(syscallPpoll(nullptr, 0, &timeout, nullptr, 0),
              SyscallSucceeds());
  EXPECT_EQ(timeout.tv_sec, 0);
  EXPECT_EQ(timeout.tv_nsec, 0);
}

TEST_F(PpollTest, ZeroTimeout) {
  struct timespec timeout = {};
  ASSERT_THAT(syscallPpoll(nullptr, 0, &timeout, nullptr, 0),
              SyscallSucceeds());
  EXPECT_EQ(timeout.tv_sec, 0);
  EXPECT_EQ(timeout.tv_nsec, 0);
}

// If random S/R interrupts the ppoll, SIGALRM may be delivered before ppoll
// restarts, causing the ppoll to hang forever.
TEST_F(PpollTest, NoTimeout) {
  // When there's no timeout, only a signal ends the call.
  SignalOnceBlocked([&] {
    EXPECT_THAT(syscallPpoll(nullptr, 0, nullptr, nullptr, 0),
                SyscallFailsWithErrno(EINTR));
    EXPECT_TRUE(SignalHandled());
  });
}

TEST_F(PpollTest, InvalidTimeoutNegative) {
  struct timespec timeout = absl::ToTimespec(absl::Nanoseconds(-1));
  EXPECT_THAT(syscallPpoll(nullptr, 0, &timeout, nullptr, 0),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(PpollTest, InvalidTimeoutNotNormalized) {
  struct timespec timeout = {0, 1000000001};
  EXPECT_THAT(syscallPpoll(nullptr, 0, &timeout, nullptr, 0),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(PpollTest, InvalidMaskSize) {
  struct timespec timeout = {};
  sigset_t sigmask;
  TEST_PCHECK(sigemptyset(&sigmask) == 0);
  EXPECT_THAT(syscallPpoll(nullptr, 0, &timeout, &sigmask, 128),
              SyscallFailsWithErrno(EINVAL));
}

// Verify that signals blocked by the ppoll mask (that would otherwise be
// allowed) do not interrupt ppoll.
TEST_F(PpollTest, SignalMaskBlocksSignal) {
  int fds[2];
  ASSERT_THAT(pipe(fds), SyscallSucceeds());
  const FileDescriptor rfd(fds[0]);
  const FileDescriptor wfd(fds[1]);

  sigset_t mask;
  ASSERT_THAT(sigprocmask(0, nullptr, &mask), SyscallSucceeds());
  ASSERT_THAT(sigaddset(&mask, SIGALRM), SyscallSucceeds());

  // A save restarts the blocked call, and the restart can run the handler
  // early.
  const DisableSave ds;
  std::promise<pid_t> tid_promise;
  const auto thread = StartBlockedThread([&] {
    tid_promise.set_value(gettid());
    struct pollfd poll_fd = {.fd = rfd.get(), .events = POLLIN};
    EXPECT_THAT(syscallPpoll(&poll_fd, /*nfds=*/1, /*timeout_ts=*/nullptr,
                             &mask, kSigsetSize),
                SyscallSucceedsWithValue(1));
    // The return from ppoll restores the mask, which allows the signal.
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

// Verify that a pending signal that the ppoll mask blocks does not end ppoll
// before its timeout.
TEST_F(PpollTest, SignalMaskBlocksPendingSignal) {
  {
    // Block SIGALRM, so that it stays pending.
    const auto cleanup =
        ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, SIGALRM));
    ASSERT_THAT(tgkill(getpid(), gettid(), SIGALRM), SyscallSucceeds());

    sigset_t mask;
    ASSERT_THAT(sigprocmask(0, nullptr, &mask), SyscallSucceeds());
    struct timespec timeout = absl::ToTimespec(absl::Milliseconds(10));
    ASSERT_THAT(syscallPpoll(nullptr, 0, &timeout, &mask, kSigsetSize),
                SyscallSucceedsWithValue(0));
    EXPECT_FALSE(SignalHandled());
    EXPECT_EQ(absl::DurationFromTimespec(timeout), absl::ZeroDuration());
  }
  EXPECT_TRUE(SignalHandled());
}

// Verify that signals allowed by the ppoll mask (that would otherwise be
// blocked) interrupt ppoll.
TEST_F(PpollTest, SignalMaskAllowsSignal) {
  sigset_t mask;
  ASSERT_THAT(sigprocmask(0, nullptr, &mask), SyscallSucceeds());

  // Block SIGALRM. The thread below inherits this mask.
  const auto cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, SIGALRM));

  // Call with a mask that unblocks SIGALRM. See that ppoll is interrupted.
  struct timespec timeout = absl::ToTimespec(kNeverExpires);
  SignalOnceBlocked([&] {
    EXPECT_FALSE(SignalHandled());
    EXPECT_THAT(syscallPpoll(nullptr, 0, &timeout, &mask, kSigsetSize),
                SyscallFailsWithErrno(EINTR));
    EXPECT_TRUE(SignalHandled());
  });
  EXPECT_GT(absl::DurationFromTimespec(timeout), absl::ZeroDuration());
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
