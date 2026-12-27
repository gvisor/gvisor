// Copyright 2026 The gVisor Authors.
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
#include <sys/timerfd.h>
#include <time.h>

#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "benchmark/benchmark.h"
#include "test/util/file_descriptor.h"
#include "test/util/posix_error.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

constexpr struct itimerspec kOneHour = {.it_value = {.tv_sec = 3600}};
constexpr struct itimerspec kHalfMinute = {.it_value = {.tv_sec = 30}};
constexpr struct itimerspec kOneMinute = {.it_value = {.tv_sec = 60}};

PosixErrorOr<FileDescriptor> ArmedTimerfd(const struct itimerspec& its) {
  FileDescriptor tfd(timerfd_create(CLOCK_MONOTONIC, /*flags=*/0));
  RETURN_ERROR_IF_SYSCALL_FAIL(tfd.get());
  RETURN_ERROR_IF_SYSCALL_FAIL(
      timerfd_settime(tfd.get(), /*flags=*/0, &its, /*old_value=*/nullptr));
  return tfd;
}

// Polls state.range(0) armed timer fds with a timeout of 0.
void BM_TimerfdPoll(benchmark::State& state) {
  std::vector<FileDescriptor> timer_fds;
  std::vector<struct pollfd> poll_fds;
  for (int i = 0; i < state.range(0); i++) {
    timer_fds.push_back(ASSERT_NO_ERRNO_AND_VALUE(ArmedTimerfd(kOneHour)));
    poll_fds.push_back({.fd = timer_fds.back().get(), .events = POLLIN});
  }
  for (auto _ : state) {
    EXPECT_THAT(poll(poll_fds.data(), poll_fds.size(), /*timeout=*/0),
                SyscallSucceedsWithValue(0));
  }
}

BENCHMARK(BM_TimerfdPoll)->Arg(2)->Arg(64)->Arg(1024)->UseRealTime();

// Each thread arms its own timer fd, by turns with a later and an earlier
// expiration than before, while state.range(0) other timer fds that expire
// later are armed.
void BM_TimerfdSettime(benchmark::State& state) {
  std::vector<FileDescriptor> others;
  if (state.thread_index() == 0) {
    for (int i = 0; i < state.range(0); i++) {
      others.push_back(ASSERT_NO_ERRNO_AND_VALUE(ArmedTimerfd(kOneHour)));
    }
  }
  const FileDescriptor tfd =
      ASSERT_NO_ERRNO_AND_VALUE(ArmedTimerfd(kOneMinute));
  bool earlier = true;
  for (auto _ : state) {
    EXPECT_THAT(timerfd_settime(tfd.get(), /*flags=*/0,
                                earlier ? &kHalfMinute : &kOneMinute,
                                /*old_value=*/nullptr),
                SyscallSucceeds());
    earlier = !earlier;
  }
}

BENCHMARK(BM_TimerfdSettime)
    ->Arg(0)
    ->Arg(1024)
    ->ThreadRange(1, 16)
    ->UseRealTime();

}  // namespace

}  // namespace testing
}  // namespace gvisor
