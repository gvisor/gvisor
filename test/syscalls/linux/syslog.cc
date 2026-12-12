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
#include <linux/capability.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/linux_capability_util.h"
#include "test/util/capability_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

constexpr int SYSLOG_ACTION_READ_ALL = 3;
constexpr int SYSLOG_ACTION_SIZE_UNREAD = 9;
constexpr int SYSLOG_ACTION_SIZE_BUFFER = 10;

int Syslog(int type, char* buf, int len) {
  return syscall(__NR_syslog, type, buf, len);
}

TEST(Syslog, Size) {
  const int size = Syslog(SYSLOG_ACTION_SIZE_BUFFER, nullptr, 0);
  SKIP_IF(!IsRunningOnGvisor() && size == -1 && errno == EPERM);
  EXPECT_GT(size, 0);
}

TEST(Syslog, ReadAllRejectsInvalidArguments) {
  const int size = Syslog(SYSLOG_ACTION_SIZE_BUFFER, nullptr, 0);
  SKIP_IF(!IsRunningOnGvisor() && size == -1 && errno == EPERM);
  ASSERT_GT(size, 0);
  char byte;
  EXPECT_THAT(Syslog(SYSLOG_ACTION_READ_ALL, nullptr, 1),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(Syslog(SYSLOG_ACTION_READ_ALL, &byte, -1),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(Syslog(SYSLOG_ACTION_READ_ALL, &byte, 0),
              SyscallSucceedsWithValue(0));
}

TEST(Syslog, UnprivilegedCallerCannotUseConsumptiveStream) {
  AutoCapability drop_syslog_cap(CAP_SYSLOG, /*enable=*/false);
  AutoCapability drop_sys_admin_cap(CAP_SYS_ADMIN, /*enable=*/false);
  EXPECT_THAT(Syslog(SYSLOG_ACTION_SIZE_UNREAD, nullptr, 0),
              SyscallFailsWithErrno(EPERM));
}

TEST(Syslog, SandboxBootRecordsAreAvailableWithoutAWriter) {
  SKIP_IF(!IsRunningOnGvisor());
  char buf[1024];
  const int n = Syslog(SYSLOG_ACTION_READ_ALL, buf, sizeof(buf));
  ASSERT_GT(n, 0);
  const std::string records(buf, n);
  EXPECT_THAT(records, ::testing::HasSubstr("Starting gVisor..."));
  EXPECT_THAT(records, ::testing::HasSubstr("Kernel initialized"));
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
