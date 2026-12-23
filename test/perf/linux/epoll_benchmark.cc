// Copyright 2020 The gVisor Authors.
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
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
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

#ifndef SYS_epoll_pwait2
#define SYS_epoll_pwait2 441
#endif

// Also stolen from epoll.cc unit tests.
void BM_EpollTimeout(benchmark::State& state) {
  constexpr int kFDsPerEpoll = 3;
  auto epollfd = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());

  std::vector<FileDescriptor> eventfds;
  for (int i = 0; i < kFDsPerEpoll; i++) {
    eventfds.push_back(ASSERT_NO_ERRNO_AND_VALUE(NewEventFD()));
    ASSERT_NO_ERRNO(
        RegisterEpollFD(epollfd.get(), eventfds[i].get(), EPOLLIN, 0));
  }

  struct epoll_event result[kFDsPerEpoll];
  int timeout_ms = state.range(0);

  for (auto _ : state) {
    EXPECT_EQ(0, epoll_wait(epollfd.get(), result, kFDsPerEpoll, timeout_ms));
  }
}

BENCHMARK(BM_EpollTimeout)->Range(0, 8);

// Also stolen from epoll.cc unit tests.
void BM_EpollAllEvents(benchmark::State& state) {
  auto epollfd = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  const int fds_per_epoll = state.range(0);
  constexpr uint64_t kEventVal = 5;

  std::vector<FileDescriptor> eventfds;
  for (int i = 0; i < fds_per_epoll; i++) {
    eventfds.push_back(ASSERT_NO_ERRNO_AND_VALUE(NewEventFD()));
    ASSERT_NO_ERRNO(
        RegisterEpollFD(epollfd.get(), eventfds[i].get(), EPOLLIN, 0));

    ASSERT_THAT(WriteFd(eventfds[i].get(), &kEventVal, sizeof(kEventVal)),
                SyscallSucceedsWithValue(sizeof(kEventVal)));
  }

  std::vector<struct epoll_event> result(fds_per_epoll);

  for (auto _ : state) {
    EXPECT_EQ(fds_per_epoll,
              epoll_wait(epollfd.get(), result.data(), fds_per_epoll, 0));
  }
}

BENCHMARK(BM_EpollAllEvents)->Range(2, 1024);

// Calls epoll_pwait2 on an epoll instance that watches state.range(1) timer
// fds, with a timeout of state.range(2) ns. The timer fds are disarmed if
// state.range(0) is 0, and armed to expire in one hour otherwise.
//
// A call that times out checks the timer fds once more, but a call with a
// timeout of 0 does not. The other timeout is 1 ns, not the 1 ms that
// epoll_wait allows, so that the wait does not hide the cost of that check.
void BM_EpollTimerfd(benchmark::State& state) {
  const FileDescriptor epollfd = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  std::vector<FileDescriptor> timerfds;
  for (int i = 0; i < state.range(1); i++) {
    FileDescriptor tfd(timerfd_create(CLOCK_MONOTONIC, 0));
    ASSERT_THAT(tfd.get(), SyscallSucceeds());
    if (state.range(0) != 0) {
      const struct itimerspec its = {.it_value = {.tv_sec = 3600}};
      ASSERT_THAT(timerfd_settime(tfd.get(), 0, &its, nullptr),
                  SyscallSucceeds());
    }
    ASSERT_NO_ERRNO(RegisterEpollFD(epollfd.get(), tfd.get(), EPOLLIN, 0));
    timerfds.push_back(std::move(tfd));
  }

  const struct timespec timeout = {.tv_nsec = state.range(2)};
  struct epoll_event result;
  // The C library may not have a wrapper for epoll_pwait2.
  const auto wait = [&] {
    return syscall(SYS_epoll_pwait2, epollfd.get(), &result, /*maxevents=*/1,
                   &timeout, /*sigmask=*/nullptr, /*sigsetsize=*/0);
  };
  if (!IsRunningOnGvisor() && wait() == -1 && errno == ENOSYS) {
    state.SkipWithMessage("the host does not support epoll_pwait2");
    return;
  }
  for (auto _ : state) {
    EXPECT_EQ(0, wait());
  }
}

BENCHMARK(BM_EpollTimerfd)
    ->ArgsProduct({{0, 1}, {1, 64, 1024}, {0, 1}})
    ->UseRealTime();

}  // namespace

}  // namespace testing
}  // namespace gvisor
