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
#include <poll.h>
#include <sched.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <tuple>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_cat.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/epoll_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

// Wrapper around timerfd_create(2) that returns a FileDescriptor.
PosixErrorOr<FileDescriptor> TimerfdCreate(int clockid, int flags) {
  int fd = timerfd_create(clockid, flags);
  MaybeSave();
  if (fd < 0) {
    return PosixError(errno, "timerfd_create failed");
  }
  return FileDescriptor(fd);
}

// In tests that race a timerfd with a sleep, some slack is required because:
//
// - Timerfd expirations are asynchronous with respect to nanosleeps.
//
// - Because clock_gettime(CLOCK_MONOTONIC) is implemented through the VDSO,
// it technically uses a closely-related, but distinct, time domain from the
// CLOCK_MONOTONIC used to trigger timerfd expirations. The same applies to
// CLOCK_BOOTTIME.
absl::Duration TimerSlack() { return absl::Milliseconds(500); }

class TimerfdTest : public ::testing::TestWithParam<int> {};

TEST_P(TimerfdTest, IsInitiallyStopped) {
  auto const tfd = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), 0));
  struct itimerspec its = {};
  ASSERT_THAT(timerfd_gettime(tfd.get(), &its), SyscallSucceeds());
  EXPECT_EQ(0, its.it_value.tv_sec);
  EXPECT_EQ(0, its.it_value.tv_nsec);
}

TEST_P(TimerfdTest, SingleShot) {
  constexpr absl::Duration kDelay = absl::Seconds(1);

  auto const tfd = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), 0));
  struct itimerspec its = {};
  its.it_value = absl::ToTimespec(kDelay);
  ASSERT_THAT(timerfd_settime(tfd.get(), /* flags = */ 0, &its, nullptr),
              SyscallSucceeds());

  // The timer should fire exactly once since the interval is zero.
  absl::SleepFor(kDelay + TimerSlack());
  uint64_t val = 0;
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallSucceedsWithValue(sizeof(uint64_t)));
  EXPECT_EQ(1, val);
}

TEST_P(TimerfdTest, Periodic) {
  constexpr absl::Duration kDelay = absl::Seconds(1);
  constexpr int kPeriods = 3;

  auto const tfd = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), 0));
  struct itimerspec its = {};
  its.it_value = absl::ToTimespec(kDelay);
  its.it_interval = absl::ToTimespec(kDelay);
  ASSERT_THAT(timerfd_settime(tfd.get(), /* flags = */ 0, &its, nullptr),
              SyscallSucceeds());

  // Expect to see at least kPeriods expirations. More may occur due to the
  // timer slack, or due to delays from scheduling or save/restore.
  absl::SleepFor(kPeriods * kDelay + TimerSlack());
  uint64_t val = 0;
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallSucceedsWithValue(sizeof(uint64_t)));
  EXPECT_GE(val, kPeriods);
}

TEST_P(TimerfdTest, BlockingRead) {
  constexpr absl::Duration kDelay = absl::Seconds(3);

  auto const tfd = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), 0));
  struct itimerspec its = {};
  its.it_value.tv_sec = absl::ToInt64Seconds(kDelay);
  auto const start_time = absl::Now();
  ASSERT_THAT(timerfd_settime(tfd.get(), /* flags = */ 0, &its, nullptr),
              SyscallSucceeds());

  // read should block until the timer fires.
  uint64_t val = 0;
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallSucceedsWithValue(sizeof(uint64_t)));
  auto const end_time = absl::Now();
  EXPECT_EQ(1, val);
  EXPECT_GE((end_time - start_time) + TimerSlack(), kDelay);
}

TEST_P(TimerfdTest, NonblockingRead) {
  constexpr absl::Duration kDelay = absl::Seconds(5);

  auto const tfd =
      ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), TFD_NONBLOCK));

  // Since the timer is initially disabled and has never fired, read should
  // return EAGAIN.
  uint64_t val = 0;
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallFailsWithErrno(EAGAIN));

  DisableSave ds;  // Timing-sensitive.

  // Arm the timer.
  struct itimerspec its = {};
  its.it_value.tv_sec = absl::ToInt64Seconds(kDelay);
  ASSERT_THAT(timerfd_settime(tfd.get(), /* flags = */ 0, &its, nullptr),
              SyscallSucceeds());

  // Since the timer has not yet fired, read should return EAGAIN.
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallFailsWithErrno(EAGAIN));

  ds.reset();  // No longer timing-sensitive.

  // After the timer fires, read should indicate 1 expiration.
  absl::SleepFor(kDelay + TimerSlack());
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallSucceedsWithValue(sizeof(uint64_t)));
  EXPECT_EQ(1, val);

  // The successful read should have reset the number of expirations.
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_P(TimerfdTest, BlockingPoll_SetTimeResetsExpirations) {
  constexpr absl::Duration kDelay = absl::Seconds(3);

  auto const tfd =
      ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), TFD_NONBLOCK));
  struct itimerspec its = {};
  its.it_value.tv_sec = absl::ToInt64Seconds(kDelay);
  auto const start_time = absl::Now();
  ASSERT_THAT(timerfd_settime(tfd.get(), /* flags = */ 0, &its, nullptr),
              SyscallSucceeds());

  // poll should block until the timer fires.
  struct pollfd pfd = {};
  pfd.fd = tfd.get();
  pfd.events = POLLIN;
  ASSERT_THAT(poll(&pfd, /* nfds = */ 1,
                   /* timeout = */ 2 * absl::ToInt64Seconds(kDelay) * 1000),
              SyscallSucceedsWithValue(1));
  auto const end_time = absl::Now();
  EXPECT_EQ(POLLIN, pfd.revents);
  EXPECT_GE((end_time - start_time) + TimerSlack(), kDelay);

  // Call timerfd_settime again with a value of 0. This should reset the number
  // of expirations to 0, causing read to return EAGAIN since the timerfd is
  // non-blocking.
  its.it_value.tv_sec = 0;
  ASSERT_THAT(timerfd_settime(tfd.get(), /* flags = */ 0, &its, nullptr),
              SyscallSucceeds());
  uint64_t val = 0;
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_P(TimerfdTest, SetAbsoluteTime) {
  constexpr absl::Duration kDelay = absl::Seconds(3);

  // Use a non-blocking timerfd so that if TFD_TIMER_ABSTIME is incorrectly
  // non-functional, we get EAGAIN rather than a test timeout.
  auto const tfd =
      ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), TFD_NONBLOCK));
  struct itimerspec its = {};
  ASSERT_THAT(clock_gettime(GetParam(), &its.it_value), SyscallSucceeds());
  its.it_value.tv_sec += absl::ToInt64Seconds(kDelay);
  ASSERT_THAT(timerfd_settime(tfd.get(), TFD_TIMER_ABSTIME, &its, nullptr),
              SyscallSucceeds());

  absl::SleepFor(kDelay + TimerSlack());
  uint64_t val = 0;
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallSucceedsWithValue(sizeof(uint64_t)));
  EXPECT_EQ(1, val);
}

TEST_P(TimerfdTest, SetToPastExpiresEventually) {
  auto const tfd = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), 0));
  struct itimerspec its = {};
  its.it_value.tv_nsec = 1;
  ASSERT_THAT(timerfd_settime(tfd.get(), TFD_TIMER_ABSTIME, &its, nullptr),
              SyscallSucceeds());

  uint64_t val = 0;
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallSucceedsWithValue(sizeof(uint64_t)));
  ASSERT_EQ(val, 1);
}

TEST_P(TimerfdTest, IllegalSeek) {
  // TODO: b/298787679 - this test fails on 6.0+ kernels.
  SKIP_IF(!IsRunningOnGvisor());

  auto const tfd = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), 0));
  EXPECT_THAT(lseek(tfd.get(), 0, SEEK_SET), SyscallFailsWithErrno(ESPIPE));
}

TEST_P(TimerfdTest, IllegalPread) {
  auto const tfd = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), 0));
  int val;
  EXPECT_THAT(pread(tfd.get(), &val, sizeof(val), 0),
              SyscallFailsWithErrno(ESPIPE));
}

TEST_P(TimerfdTest, IllegalPwrite) {
  auto const tfd = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), 0));
  EXPECT_THAT(pwrite(tfd.get(), "x", 1, 0), SyscallFailsWithErrno(ESPIPE));
}

TEST_P(TimerfdTest, IllegalWrite) {
  auto const tfd =
      ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), TFD_NONBLOCK));
  uint64_t val = 0;
  EXPECT_THAT(write(tfd.get(), &val, sizeof(val)),
              SyscallFailsWithErrno(EINVAL));
}

std::string PrintClockId(::testing::TestParamInfo<int> info) {
  switch (info.param) {
    case CLOCK_MONOTONIC:
      return "CLOCK_MONOTONIC";
    case CLOCK_BOOTTIME:
      return "CLOCK_BOOTTIME";
    case CLOCK_REALTIME:
      return "CLOCK_REALTIME";
    default:
      return absl::StrCat(info.param);
  }
}

INSTANTIATE_TEST_SUITE_P(AllTimerTypes, TimerfdTest,
                         ::testing::Values(CLOCK_MONOTONIC, CLOCK_BOOTTIME),
                         PrintClockId);

// Fixture for tests that check when an expiration becomes visible. The calling
// thread stays on one CPU: on Linux, timers that are armed on different CPUs
// can expire out of order.
class TimerfdExpirationTest : public ::testing::Test {
 protected:
  void SetUp() override {
    cpu_set_t old_cpus;
    ASSERT_THAT(sched_getaffinity(/*pid=*/0, sizeof(old_cpus), &old_cpus),
                SyscallSucceeds());
    const int cpu = sched_getcpu();
    ASSERT_THAT(cpu, SyscallSucceeds());
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    CPU_SET(cpu, &cpus);
    ASSERT_THAT(sched_setaffinity(/*pid=*/0, sizeof(cpus), &cpus),
                SyscallSucceeds());
    old_cpus_ = old_cpus;
  }

  void TearDown() override {
    if (old_cpus_.has_value()) {
      ASSERT_THAT(sched_setaffinity(/*pid=*/0, sizeof(*old_cpus_), &*old_cpus_),
                  SyscallSucceeds());
    }
  }

 private:
  // Set if SetUp changed the CPUs of the calling thread.
  std::optional<cpu_set_t> old_cpus_;
};

PosixErrorOr<absl::Duration> Now(int clock) {
  struct timespec now;
  RETURN_ERROR_IF_SYSCALL_FAIL(clock_gettime(clock, &now));
  return absl::DurationFromTimespec(now);
}

// Arms tfd to expire after delay, and returns the time of the expiration. The
// time is absolute, because a relative CLOCK_REALTIME timer runs on
// CLOCK_MONOTONIC.
PosixErrorOr<absl::Duration> Arm(const FileDescriptor& tfd, int clock,
                                 absl::Duration delay) {
  ASSIGN_OR_RETURN_ERRNO(const absl::Duration now, Now(clock));
  const absl::Duration expiration = now + delay;
  const struct itimerspec its = {.it_value = absl::ToTimespec(expiration)};
  RETURN_ERROR_IF_SYSCALL_FAIL(timerfd_settime(tfd.get(), TFD_TIMER_ABSTIME,
                                               &its, /*old_value=*/nullptr));
  return expiration;
}

// Arms tfd to expire soon, and returns after the expiration.
void WaitUntilExpired(const FileDescriptor& tfd, int clock) {
  const absl::Duration expiration =
      ASSERT_NO_ERRNO_AND_VALUE(Arm(tfd, clock, absl::Microseconds(50)));
  // Do not sleep until the expiration: the wakeup would give the kernel more
  // time to handle it.
  while (ASSERT_NO_ERRNO_AND_VALUE(Now(clock)) < expiration) {
  }
  // The interrupt of the timer can come later than the time that clock_gettime
  // reports. A sleep until the same time ends after it, even if it starts late.
  const struct timespec request = absl::ToTimespec(expiration);
  ASSERT_EQ(clock_nanosleep(clock, TIMER_ABSTIME, &request, /*remain=*/nullptr),
            0);
}

class TimerfdExpiredTest : public TimerfdExpirationTest,
                           public ::testing::WithParamInterface<int> {
 protected:
  static constexpr int kIterations = 1000;
};

TEST_P(TimerfdExpiredTest, NonblockingRead) {
  const FileDescriptor tfd =
      ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), TFD_NONBLOCK));
  const DisableSave ds;  // Timing-related.
  for (int i = 0; i < kIterations; i++) {
    ASSERT_NO_FATAL_FAILURE(WaitUntilExpired(tfd, GetParam()));
    uint64_t val;
    ASSERT_THAT(read(tfd.get(), &val, sizeof(val)),
                SyscallSucceedsWithValue(sizeof(val)))
        << "iteration " << i;
    ASSERT_EQ(val, 1);
  }
}

TEST_P(TimerfdExpiredTest, NonblockingPoll) {
  const FileDescriptor tfd =
      ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), /*flags=*/0));
  const DisableSave ds;  // Timing-related.
  for (int i = 0; i < kIterations; i++) {
    ASSERT_NO_FATAL_FAILURE(WaitUntilExpired(tfd, GetParam()));
    struct pollfd pfd = {.fd = tfd.get(), .events = POLLIN};
    ASSERT_THAT(poll(&pfd, /*nfds=*/1, /*timeout=*/0),
                SyscallSucceedsWithValue(1))
        << "iteration " << i;
  }
}

INSTANTIATE_TEST_SUITE_P(AllClocks, TimerfdExpiredTest,
                         ::testing::Values(CLOCK_MONOTONIC, CLOCK_BOOTTIME,
                                           CLOCK_REALTIME),
                         PrintClockId);

// Fixture with a periodic timer fd that an edge-triggered epoll instance
// watches.
class TimerfdEdgeTest : public ::testing::TestWithParam<int> {
 protected:
  static constexpr absl::Duration kPeriod = absl::Milliseconds(1);

  void SetUp() override {
    tfd_ = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(GetParam(), /*flags=*/0));
    epoll_ = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
    ASSERT_NO_ERRNO(RegisterEpollFD(epoll_.get(), tfd_.get(), EPOLLIN | EPOLLET,
                                    /*data=*/0));
    const struct itimerspec its = {
        .it_interval = absl::ToTimespec(kPeriod),
        .it_value = absl::ToTimespec(kPeriod),
    };
    ASSERT_THAT(
        timerfd_settime(tfd_.get(), /*flags=*/0, &its, /*old_value=*/nullptr),
        SyscallSucceeds());
  }

  int EpollWait(int timeout) {
    struct epoll_event event;
    return epoll_wait(epoll_.get(), &event, /*maxevents=*/1, timeout);
  }

  // Restore reports each registered file again.
  const DisableSave ds_;
  FileDescriptor tfd_;
  FileDescriptor epoll_;
};

constexpr int kInfiniteTimeout = -1;

// All expirations until the next read are one edge.
TEST_P(TimerfdEdgeTest, Read) {
  for (int i = 0; i < 3; i++) {
    ASSERT_THAT(EpollWait(kInfiniteTimeout), SyscallSucceedsWithValue(1));
    absl::SleepFor(5 * kPeriod);
    ASSERT_THAT(EpollWait(/*timeout=*/0), SyscallSucceedsWithValue(0));
    uint64_t val;
    ASSERT_THAT(read(tfd_.get(), &val, sizeof(val)),
                SyscallSucceedsWithValue(sizeof(val)));
    EXPECT_GT(val, 1);
  }
}

// The next expiration after timerfd_gettime is a new edge, even if nobody reads
// the timer fd.
TEST_P(TimerfdEdgeTest, Gettime) {
  for (int i = 0; i < 3; i++) {
    ASSERT_THAT(EpollWait(kInfiniteTimeout), SyscallSucceedsWithValue(1));
    struct itimerspec its;
    ASSERT_THAT(timerfd_gettime(tfd_.get(), &its), SyscallSucceeds());
  }
}

INSTANTIATE_TEST_SUITE_P(AllTimerTypes, TimerfdEdgeTest,
                         ::testing::Values(CLOCK_MONOTONIC, CLOCK_BOOTTIME),
                         PrintClockId);

// The fds that a WaitOp can wait for.
struct WaitFds {
  FileDescriptor timer;
  FileDescriptor epoll;  // Watches timer.
  // Watch epoll, since before and since after it watches timer.
  FileDescriptor early_nested_epoll;
  FileDescriptor late_nested_epoll;
};

// A syscall that waits until a timer fd is readable, directly or through epoll
// instances, and returns the number of ready fds.
struct WaitOp {
  const char* name;
  int (*call)(const WaitFds& fds, absl::Duration timeout);
};

int Poll(const FileDescriptor& fd, absl::Duration timeout) {
  struct pollfd pfd = {.fd = fd.get(), .events = POLLIN};
  return poll(&pfd, /*nfds=*/1, absl::ToInt64Milliseconds(timeout));
}

int EpollWait(const FileDescriptor& fd, absl::Duration timeout) {
  struct epoll_event event;
  return epoll_wait(fd.get(), &event, /*maxevents=*/1,
                    absl::ToInt64Milliseconds(timeout));
}

constexpr WaitOp kWaitOps[] = {
    {
        .name = "Poll",
        .call = [](const WaitFds& fds,
                   absl::Duration timeout) { return Poll(fds.timer, timeout); },
    },
    {
        .name = "Select",
        .call =
            [](const WaitFds& fds, absl::Duration timeout) {
              fd_set read_fds;
              FD_ZERO(&read_fds);
              FD_SET(fds.timer.get(), &read_fds);
              struct timeval tv = absl::ToTimeval(timeout);
              return select(fds.timer.get() + 1, &read_fds,
                            /*writefds=*/nullptr, /*exceptfds=*/nullptr, &tv);
            },
    },
    {
        .name = "EpollWait",
        .call =
            [](const WaitFds& fds, absl::Duration timeout) {
              return EpollWait(fds.epoll, timeout);
            },
    },
    {
        .name = "PollEpoll",
        .call = [](const WaitFds& fds,
                   absl::Duration timeout) { return Poll(fds.epoll, timeout); },
    },
    {
        .name = "EpollWaitEarlyNested",
        .call =
            [](const WaitFds& fds, absl::Duration timeout) {
              return EpollWait(fds.early_nested_epoll, timeout);
            },
    },
    {
        .name = "EpollWaitLateNested",
        .call =
            [](const WaitFds& fds, absl::Duration timeout) {
              return EpollWait(fds.late_nested_epoll, timeout);
            },
    },
    {
        .name = "PollEarlyNestedEpoll",
        .call =
            [](const WaitFds& fds, absl::Duration timeout) {
              return Poll(fds.early_nested_epoll, timeout);
            },
    },
    {
        .name = "PollLateNestedEpoll",
        .call =
            [](const WaitFds& fds, absl::Duration timeout) {
              return Poll(fds.late_nested_epoll, timeout);
            },
    },
};

class TimerfdTimeoutTest
    : public TimerfdExpirationTest,
      public ::testing::WithParamInterface<std::tuple<int, WaitOp>> {
 public:
  static std::string Name(const ::testing::TestParamInfo<ParamType>& info) {
    const auto& [clock, op] = info.param;
    return absl::StrCat(PrintClockId({clock, info.index}), "_", op.name);
  }

 protected:
  static PosixErrorOr<WaitFds> MakeWaitFds(int clock) {
    ASSIGN_OR_RETURN_ERRNO(FileDescriptor timer,
                           TimerfdCreate(clock, /*flags=*/0));
    ASSIGN_OR_RETURN_ERRNO(FileDescriptor epoll, NewEpollFD());
    ASSIGN_OR_RETURN_ERRNO(FileDescriptor early_nested_epoll, NewEpollFD());
    ASSIGN_OR_RETURN_ERRNO(FileDescriptor late_nested_epoll, NewEpollFD());
    RETURN_IF_ERRNO(RegisterEpollFD(early_nested_epoll.get(), epoll.get(),
                                    EPOLLIN, /*data=*/0));
    RETURN_IF_ERRNO(
        RegisterEpollFD(epoll.get(), timer.get(), EPOLLIN, /*data=*/0));
    RETURN_IF_ERRNO(RegisterEpollFD(late_nested_epoll.get(), epoll.get(),
                                    EPOLLIN, /*data=*/0));
    return WaitFds{
        .timer = std::move(timer),
        .epoll = std::move(epoll),
        .early_nested_epoll = std::move(early_nested_epoll),
        .late_nested_epoll = std::move(late_nested_epoll),
    };
  }
};

// The timeout starts after the time that the expiration is based on, so the
// timer expires no later than the timeout.
TEST_P(TimerfdTimeoutTest, ExpiresAtTimeout) {
  constexpr int kIterations = 50;
  constexpr absl::Duration kDelay = absl::Milliseconds(1);
  const auto& [clock, op] = GetParam();
  const WaitFds fds = ASSERT_NO_ERRNO_AND_VALUE(MakeWaitFds(clock));
  const DisableSave ds;  // Timing-related.
  for (int i = 0; i < kIterations; i++) {
    const absl::Duration expiration =
        ASSERT_NO_ERRNO_AND_VALUE(Arm(fds.timer, clock, kDelay));
    const int ready = op.call(fds, kDelay);
    if (clock == CLOCK_REALTIME && ready == 0) {
      // The timeout does not run on CLOCK_REALTIME, which can be set back.
      const absl::Duration now = ASSERT_NO_ERRNO_AND_VALUE(Now(clock));
      ASSERT_LT(now, expiration)
          << "iteration " << i << ": the expired timer fd was not reported";
      continue;
    }
    ASSERT_THAT(ready, SyscallSucceedsWithValue(1)) << "iteration " << i;
  }
}

INSTANTIATE_TEST_SUITE_P(AllClocksAndOps, TimerfdTimeoutTest,
                         ::testing::Combine(::testing::Values(CLOCK_MONOTONIC,
                                                              CLOCK_BOOTTIME,
                                                              CLOCK_REALTIME),
                                            ::testing::ValuesIn(kWaitOps)),
                         TimerfdTimeoutTest::Name);

TEST(TimerfdClockRealtimeTest, ClockRealtime) {
  // Since CLOCK_REALTIME can, by definition, change, we can't make any
  // non-flaky assertions about the amount of time it takes for a
  // CLOCK_REALTIME-based timer to expire. Just check that it expires at all,
  // and hope it happens before the test times out.
  constexpr int kDelaySecs = 1;

  auto const tfd = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(CLOCK_REALTIME, 0));
  struct itimerspec its = {};
  its.it_value.tv_sec = kDelaySecs;
  ASSERT_THAT(timerfd_settime(tfd.get(), /* flags = */ 0, &its, nullptr),
              SyscallSucceeds());

  uint64_t val = 0;
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallSucceedsWithValue(sizeof(uint64_t)));
  EXPECT_EQ(1, val);
}

// A relative CLOCK_REALTIME timer measures its duration with CLOCK_MONOTONIC,
// so that changes to the realtime clock, such as when the sandbox is
// checkpointed and restored while the timer is armed, do not affect it.
TEST(TimerfdClockRealtimeTest, RelativeClockRealtimeMeasuresMonotonicTime) {
  constexpr absl::Duration kDelay = absl::Seconds(2);

  auto const tfd = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(CLOCK_REALTIME, 0));
  struct timespec before, after;
  ASSERT_THAT(clock_gettime(CLOCK_MONOTONIC, &before), SyscallSucceeds());
  struct itimerspec its = {};
  its.it_value = absl::ToTimespec(kDelay);
  ASSERT_THAT(timerfd_settime(tfd.get(), /* flags = */ 0, &its, nullptr),
              SyscallSucceeds());
  MaybeSave();

  uint64_t val = 0;
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallSucceedsWithValue(sizeof(uint64_t)));
  ASSERT_THAT(clock_gettime(CLOCK_MONOTONIC, &after), SyscallSucceeds());
  EXPECT_EQ(1, val);
  EXPECT_GE(absl::TimeFromTimespec(after) - absl::TimeFromTimespec(before),
            kDelay);
}

// Same as the above ClockRealtime test but expresses the input as an absolute
// time value rather than an interval.
TEST(TimerfdClockRealtimeTest, ClockAbsoluteRealtime) {
  constexpr int kDelaySecs = 1;

  struct itimerspec its = {};
  ASSERT_EQ(0, clock_gettime(CLOCK_REALTIME, &its.it_value));
  its.it_value.tv_sec += kDelaySecs;

  auto const tfd = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(CLOCK_REALTIME, 0));
  ASSERT_THAT(timerfd_settime(tfd.get(), TFD_TIMER_ABSTIME, &its, nullptr),
              SyscallSucceeds());

  uint64_t val = 0;
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallSucceedsWithValue(sizeof(uint64_t)));
  EXPECT_EQ(1, val);
}

// Same as the above ClockAbsoluteRealtime test but passes
// TFD_TIMER_CANCEL_ON_SET to verify it behaves as it does without the flag.
TEST(TimerfdClockRealtimeTest, ClockAbsoluteRealtimeCancelOnSet) {
  // Skip on native Linux since we can't guarantee there
  // will be no clock jumps causing ECANCELED
  SKIP_IF(GvisorPlatform() == Platform::kNative);

  constexpr int kDelaySecs = 1;

  struct itimerspec its = {};
  ASSERT_EQ(0, clock_gettime(CLOCK_REALTIME, &its.it_value));
  its.it_value.tv_sec += kDelaySecs;

  auto const tfd = ASSERT_NO_ERRNO_AND_VALUE(TimerfdCreate(CLOCK_REALTIME, 0));
  ASSERT_THAT(
      timerfd_settime(tfd.get(), TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET,
                      &its, nullptr),
      SyscallSucceeds());

  uint64_t val = 0;
  ASSERT_THAT(ReadFd(tfd.get(), &val, sizeof(uint64_t)),
              SyscallSucceedsWithValue(sizeof(uint64_t)));
  EXPECT_EQ(1, val);
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
