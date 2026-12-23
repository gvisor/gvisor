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
#include <sys/time.h>
#include <time.h>

#include <csignal>
#include <cstdint>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/posix_error.h"
#include "test/util/proc_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

#if defined(__x86_64__) || defined(__i386__)
// Mimics the time(2) wrapper from glibc prior to 2.15.
time_t vsyscall_time(time_t* t) {
  constexpr uint64_t kVsyscallTimeEntry = 0xffffffffff600400;
  return reinterpret_cast<time_t (*)(time_t*)>(kVsyscallTimeEntry)(t);
}

TEST(TimeTest, VsyscallTime_Succeeds) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(IsVsyscallEnabled()));

  time_t t1, t2, t3;
  EXPECT_THAT(time(&t1), SyscallSucceeds());
  EXPECT_THAT(vsyscall_time(&t2), SyscallSucceeds());
  EXPECT_THAT(time(&t3), SyscallSucceeds());

  // The vsyscall reads the same clock, between the two time(2) calls.
  EXPECT_LE(static_cast<long>(t1), static_cast<long>(t2));
  EXPECT_LE(static_cast<long>(t2), static_cast<long>(t3));
}

TEST(TimeTest, VsyscallTime_InvalidAddressSIGSEGV) {
  EXPECT_EXIT(vsyscall_time(reinterpret_cast<time_t*>(0x1)),
              ::testing::KilledBySignal(SIGSEGV), "");
}

// Mimics the gettimeofday(2) wrapper from the Go runtime <= 1.2.
int vsyscall_gettimeofday(struct timeval* tv, struct timezone* tz) {
  constexpr uint64_t kVsyscallGettimeofdayEntry = 0xffffffffff600000;
  return reinterpret_cast<int (*)(struct timeval*, struct timezone*)>(
      kVsyscallGettimeofdayEntry)(tv, tz);
}

TEST(TimeTest, VsyscallGettimeofday_Succeeds) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(IsVsyscallEnabled()));

  struct timeval tv1, tv2, tv3;
  struct timezone tz1, tz2, tz3;
  EXPECT_THAT(gettimeofday(&tv1, &tz1), SyscallSucceeds());
  EXPECT_THAT(vsyscall_gettimeofday(&tv2, &tz2), SyscallSucceeds());
  EXPECT_THAT(gettimeofday(&tv3, &tz3), SyscallSucceeds());

  // See above.
  const auto usec = [](const struct timeval& tv) {
    return int64_t{tv.tv_sec} * 1000000 + tv.tv_usec;
  };
  EXPECT_LE(usec(tv1), usec(tv2));
  EXPECT_LE(usec(tv2), usec(tv3));
}

TEST(TimeTest, VsyscallGettimeofday_InvalidAddressSIGSEGV) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(IsVsyscallEnabled()));

  EXPECT_EXIT(vsyscall_gettimeofday(reinterpret_cast<struct timeval*>(0x1),
                                    reinterpret_cast<struct timezone*>(0x1)),
              ::testing::KilledBySignal(SIGSEGV), "");
}
#endif

}  // namespace

}  // namespace testing
}  // namespace gvisor
