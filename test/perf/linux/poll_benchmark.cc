// Copyright 2023 The gVisor Authors.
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

#include <sys/epoll.h>
#include <sys/poll.h>
#include <sys/timerfd.h>
#include <time.h>

#include <cstdint>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "benchmark/benchmark.h"
#include "test/util/epoll_util.h"
#include "test/util/eventfd_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/posix_error.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

void Setup(int count, std::vector<FileDescriptor>& event_fds,
           std::vector<pollfd>& poll_fds) {
  for (int i = 0; i < count; ++i) {
    FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NewEventFD());
    poll_fds.push_back(pollfd{.fd = fd.get(), .events = POLLIN});
    event_fds.push_back(std::move(fd));
  }
}

void BM_PollTimeout(benchmark::State& state) {
  const int fds_per_poll = state.range(1);
  std::vector<FileDescriptor> event_fds;
  std::vector<pollfd> poll_fds;
  ASSERT_NO_FATAL_FAILURE(Setup(fds_per_poll, event_fds, poll_fds));

  const int timeout_ms = state.range(0);
  for (auto _ : state) {
    EXPECT_EQ(poll(poll_fds.data(), poll_fds.size(), timeout_ms), 0);
  }
}

BENCHMARK(BM_PollTimeout)
    ->Args({0, 3})
    ->Args({1, 3})
    ->Args({8, 3})
    ->Args({1, 256})
    ->Args({1, 1000})
    ->UseRealTime();

void BM_PollAllEvents(benchmark::State& state) {
  const int fds_per_poll = state.range(0);
  std::vector<FileDescriptor> event_fds;
  std::vector<pollfd> poll_fds;
  ASSERT_NO_FATAL_FAILURE(Setup(fds_per_poll, event_fds, poll_fds));

  constexpr uint64_t kEventVal = 5;
  for (const auto& eventfd : event_fds) {
    ASSERT_THAT(WriteFd(eventfd.get(), &kEventVal, sizeof(kEventVal)),
                SyscallSucceedsWithValue(sizeof(kEventVal)));
  }

  constexpr int kTimeoutMs = 0;
  for (auto _ : state) {
    EXPECT_EQ(poll(poll_fds.data(), poll_fds.size(), kTimeoutMs), fds_per_poll);
  }
}

BENCHMARK(BM_PollAllEvents)->Range(/*start=*/2, /*limit=*/1024);

// Polls state.range(1) timer fds that are disarmed (state.range(0) == 0), or
// armed to expire in one hour, with a relative expiration time on
// CLOCK_MONOTONIC (state.range(0) == 1) or an absolute expiration time on
// CLOCK_REALTIME (state.range(0) == 2). The timeout is state.range(2) ns.
//
// A call that times out checks the timer fds once more, but a call with a
// timeout of 0 does not. The other timeout is 1 ns, not the 1 ms that poll
// allows, so that the wait does not hide the cost of that check.
void BM_PollTimerfd(benchmark::State& state) {
  const int fds_per_poll = state.range(1);
  const bool realtime = state.range(0) == 2;
  const int clock = realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC;
  const int flags = realtime ? TFD_TIMER_ABSTIME : 0;
  struct itimerspec its = {.it_value = {.tv_sec = 3600}};
  if (realtime) {
    struct timespec now;
    ASSERT_THAT(clock_gettime(CLOCK_REALTIME, &now), SyscallSucceeds());
    its.it_value.tv_sec += now.tv_sec;
    its.it_value.tv_nsec = now.tv_nsec;
  }
  std::vector<FileDescriptor> timer_fds;
  std::vector<pollfd> poll_fds;
  for (int i = 0; i < fds_per_poll; ++i) {
    FileDescriptor tfd(timerfd_create(clock, 0));
    ASSERT_THAT(tfd.get(), SyscallSucceeds());
    if (state.range(0) != 0) {
      ASSERT_THAT(timerfd_settime(tfd.get(), flags, &its, nullptr),
                  SyscallSucceeds());
    }
    poll_fds.push_back(pollfd{.fd = tfd.get(), .events = POLLIN});
    timer_fds.push_back(std::move(tfd));
  }
  const struct timespec timeout = {.tv_nsec = state.range(2)};
  for (auto _ : state) {
    EXPECT_EQ(ppoll(poll_fds.data(), poll_fds.size(), &timeout,
                    /*sigmask=*/nullptr),
              0);
  }
}

BENCHMARK(BM_PollTimerfd)
    ->ArgsProduct({{0, 1, 2}, {2, 64, 1024}, {0, 1}})
    ->UseRealTime();

// Polls an epoll instance state.range(0) times in one call, with a timeout of
// 1 ns. The epoll instance watches 1024 timer fds that expire in one hour.
void BM_PollRepeatedEpoll(benchmark::State& state) {
  constexpr int kTimerFds = 1024;
  const FileDescriptor epollfd = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  std::vector<FileDescriptor> timer_fds;
  for (int i = 0; i < kTimerFds; ++i) {
    FileDescriptor tfd(timerfd_create(CLOCK_MONOTONIC, 0));
    ASSERT_THAT(tfd.get(), SyscallSucceeds());
    const struct itimerspec its = {.it_value = {.tv_sec = 3600}};
    ASSERT_THAT(timerfd_settime(tfd.get(), 0, &its, nullptr),
                SyscallSucceeds());
    ASSERT_NO_ERRNO(RegisterEpollFD(epollfd.get(), tfd.get(), EPOLLIN, 0));
    timer_fds.push_back(std::move(tfd));
  }
  std::vector<pollfd> poll_fds(state.range(0),
                               pollfd{.fd = epollfd.get(), .events = POLLIN});
  const struct timespec timeout = {.tv_nsec = 1};
  for (auto _ : state) {
    EXPECT_EQ(ppoll(poll_fds.data(), poll_fds.size(), &timeout,
                    /*sigmask=*/nullptr),
              0);
  }
}

BENCHMARK(BM_PollRepeatedEpoll)->Arg(1)->Arg(64)->Arg(1024)->UseRealTime();

// Polls a timer fd state.range(0) times in one call, with a timeout of 1 ns.
// The timer fd expires every nanosecond, so it is due whenever it is checked.
// The poll waits for no event, so it times out.
void BM_PollRepeatedTimerfd(benchmark::State& state) {
  const FileDescriptor tfd(timerfd_create(CLOCK_MONOTONIC, 0));
  ASSERT_THAT(tfd.get(), SyscallSucceeds());
  const struct itimerspec its = {
      .it_interval = {.tv_nsec = 1},
      .it_value = {.tv_nsec = 1},
  };
  ASSERT_THAT(timerfd_settime(tfd.get(), 0, &its, nullptr), SyscallSucceeds());
  std::vector<pollfd> poll_fds(state.range(0), pollfd{.fd = tfd.get()});
  const struct timespec timeout = {.tv_nsec = 1};
  for (auto _ : state) {
    EXPECT_EQ(ppoll(poll_fds.data(), poll_fds.size(), &timeout,
                    /*sigmask=*/nullptr),
              0);
  }
}

BENCHMARK(BM_PollRepeatedTimerfd)->Arg(1)->Arg(64)->Arg(1024)->UseRealTime();

}  // namespace

}  // namespace testing
}  // namespace gvisor
