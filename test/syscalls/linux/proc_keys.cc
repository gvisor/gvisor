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

#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/prctl.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/numbers.h"
#include "absl/strings/str_cat.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {
namespace {

constexpr char kMaxKeysPath[] = "/proc/sys/kernel/keys/maxkeys";

TEST(ProcSysKernelKeysMax, Exists) {
  const std::string maxkeys =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kMaxKeysPath));
  int32_t value;
  ASSERT_TRUE(absl::SimpleAtoi(maxkeys, &value));
  EXPECT_GT(value, 0);
  if (IsRunningOnGvisor()) {
    // Each sandbox initializes its own limit; Linux's host policy may differ.
    EXPECT_EQ(value, 200);
  }
}

// Returns true if the caller can write to the /proc/sys/kernel/keys/*
// sysctls. On Linux, sysctl file permissions ignore capabilities and only
// allow the global root user to write to these files (see test_perm() in
// fs/proc/proc_sysctl.c).
PosixErrorOr<bool> CanSetKeySysctl() {
  ASSIGN_OR_RETURN_ERRNO(bool have_sys_admin, HaveCapability(CAP_SYS_ADMIN));
  ASSIGN_OR_RETURN_ERRNO(bool in_init_userns, InInitialUserNamespace());
  return have_sys_admin && in_init_userns && geteuid() == 0;
}

TEST(ProcSysKernelKeysMax, RejectsOversizedIOBeforeCopy) {
  const long page = sysconf(_SC_PAGESIZE);
  ASSERT_GT(page, 0);
  const int max_order = page == 65536 ? 13 : (page == 16384 ? 11 : 10);
  const auto limit = page << max_order;
  void* data = mmap(nullptr, limit, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS,
                    -1, 0);
  ASSERT_NE(data, MAP_FAILED);
  auto unmap = Cleanup([data, limit] {
    EXPECT_THAT(munmap(data, limit), SyscallSucceeds());
  });

  const auto reader = ASSERT_NO_ERRNO_AND_VALUE(Open(kMaxKeysPath, O_RDONLY));
  EXPECT_THAT(pread(reader.get(), data, limit, 1),
              SyscallFailsWithErrno(ENOMEM));
  if (ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl())) {
    const auto writer = ASSERT_NO_ERRNO_AND_VALUE(Open(kMaxKeysPath, O_WRONLY));
    EXPECT_THAT(pwrite(writer.get(), data, limit, 0),
                SyscallFailsWithErrno(ENOMEM));
    EXPECT_THAT(pwrite(writer.get(), data, limit, 1),
                SyscallFailsWithErrno(ENOMEM));
    if (IsRunningOnGvisor() || page == 4096) {
      EXPECT_THAT(pwrite(writer.get(), data, limit - 1, 1),
                  SyscallFailsWithErrno(EFAULT));
    }
  }
}

TEST(ProcSysKernelKeysMax, InvalidMaxKeysValue) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kMaxKeysPath));
  auto cleanup = Cleanup([before] {
    EXPECT_NO_ERRNO(SetContents(kMaxKeysPath, before));
    EXPECT_THAT(GetContents(kMaxKeysPath), IsPosixErrorOkAndHolds(before));
  });
  ASSERT_THAT(SetContents(kMaxKeysPath, "-1"), PosixErrorIs(EINVAL));
  EXPECT_THAT(GetContents(kMaxKeysPath), IsPosixErrorOkAndHolds(before));
}

TEST(ProcSysKernelKeysMax, SetMaxKeys) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kMaxKeysPath));
  int32_t value;
  ASSERT_TRUE(absl::SimpleAtoi(before, &value));
  ASSERT_GT(value, 0);
  auto cleanup = Cleanup([before] {
    EXPECT_NO_ERRNO(SetContents(kMaxKeysPath, before));
    EXPECT_THAT(GetContents(kMaxKeysPath), IsPosixErrorOkAndHolds(before));
  });
  // Change the limit even when the host already uses a nondefault policy.
  const int32_t updated =
      value == std::numeric_limits<int32_t>::max() ? value - 1 : value + 1;
  ASSERT_NO_ERRNO(SetContents(kMaxKeysPath, absl::StrCat(updated)));
  const std::string maxkeys =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kMaxKeysPath));
  int32_t actual;
  ASSERT_TRUE(absl::SimpleAtoi(maxkeys, &actual));
  EXPECT_EQ(actual, updated);
}

constexpr char kMaxBytesPath[] = "/proc/sys/kernel/keys/maxbytes";
constexpr char kRootMaxKeysPath[] = "/proc/sys/kernel/keys/root_maxkeys";
constexpr char kRootMaxBytesPath[] = "/proc/sys/kernel/keys/root_maxbytes";

// Reads the integer value of the sysctl at `path`, failing the current test
// if the file cannot be read or does not contain a valid integer.
void GetIntSysctlValue(const char* path, int32_t* value) {
  *value = 0;
  const std::string contents = ASSERT_NO_ERRNO_AND_VALUE(GetContents(path));
  ASSERT_TRUE(absl::SimpleAtoi(contents, value));
}

// Verifies that the key sysctl at `path` exists, contains a positive
// integer, and, when running on gVisor, contains the default value
// initialized for each sandbox.
void TestKeySysctlExists(const char* path, int32_t expected_value_on_gvisor) {
  int32_t value;
  GetIntSysctlValue(path, &value);
  EXPECT_GT(value, 0);
  if (IsRunningOnGvisor()) {
    // Each sandbox initializes its own limit; Linux's host policy may differ.
    EXPECT_EQ(value, expected_value_on_gvisor);
  }
}

// Verifies that writing -1 to the key sysctl at `path` is rejected with
// EINVAL and leaves the value unchanged. The caller must first check that
// CanSetKeySysctl() returns true.
void TestKeySysctlInvalidValue(const char* path) {
  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(path));
  auto cleanup = Cleanup([path, before] {
    EXPECT_NO_ERRNO(SetContents(path, before));
    EXPECT_THAT(GetContents(path), IsPosixErrorOkAndHolds(before));
  });
  ASSERT_THAT(SetContents(path, "-1"), PosixErrorIs(EINVAL));
  EXPECT_THAT(GetContents(path), IsPosixErrorOkAndHolds(before));
}

// Verifies that the key sysctl at `path` can be changed and that the new
// value is persisted, restoring the original value on exit. The caller must
// first check that CanSetKeySysctl() returns true.
void TestKeySysctlSetValue(const char* path) {
  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(path));
  int32_t value;
  ASSERT_TRUE(absl::SimpleAtoi(before, &value));
  ASSERT_GT(value, 0);
  auto cleanup = Cleanup([path, before] {
    EXPECT_NO_ERRNO(SetContents(path, before));
    EXPECT_THAT(GetContents(path), IsPosixErrorOkAndHolds(before));
  });
  // Change the limit even when the host already uses a nondefault policy.
  const int32_t updated =
      value == std::numeric_limits<int32_t>::max() ? value - 1 : value + 1;
  ASSERT_NO_ERRNO(SetContents(path, absl::StrCat(updated)));
  int32_t actual;
  GetIntSysctlValue(path, &actual);
  EXPECT_EQ(actual, updated);
}

TEST(ProcSysKernelKeysMaxBytes, Exists) {
  TestKeySysctlExists(kMaxBytesPath, 20000);
}

TEST(ProcSysKernelKeysMaxBytes, InvalidValue) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  TestKeySysctlInvalidValue(kMaxBytesPath);
}

TEST(ProcSysKernelKeysMaxBytes, SetValue) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  TestKeySysctlSetValue(kMaxBytesPath);
}

TEST(ProcSysKernelKeysRootMaxKeys, Exists) {
  TestKeySysctlExists(kRootMaxKeysPath, 1000000);
}

TEST(ProcSysKernelKeysRootMaxKeys, InvalidValue) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  TestKeySysctlInvalidValue(kRootMaxKeysPath);
}

TEST(ProcSysKernelKeysRootMaxKeys, SetValue) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  TestKeySysctlSetValue(kRootMaxKeysPath);
}

TEST(ProcSysKernelKeysRootMaxBytes, Exists) {
  TestKeySysctlExists(kRootMaxBytesPath, 25000000);
}

TEST(ProcSysKernelKeysRootMaxBytes, InvalidValue) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  TestKeySysctlInvalidValue(kRootMaxBytesPath);
}

TEST(ProcSysKernelKeysRootMaxBytes, SetValue) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  TestKeySysctlSetValue(kRootMaxBytesPath);
}

TEST(ProcSysKernelKeysRootMaxKeys, NestedUserNamespaceCannotWrite) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kRootMaxKeysPath));
  auto cleanup = Cleanup([before] {
    EXPECT_NO_ERRNO(SetContents(kRootMaxKeysPath, before));
  });
  EXPECT_THAT(InForkedProcess([] {
    if (setuid(65534) != 0 || geteuid() != 65534 ||
        unshare(CLONE_NEWUSER) != 0) {
      _exit(2);
    }
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct caps[2] = {};
    if (syscall(SYS_capget, &header, caps) != 0 ||
        (caps[0].effective & (1U << CAP_SYS_ADMIN)) == 0) {
      _exit(3);
    }
    const int rfd = open(kRootMaxKeysPath, O_RDONLY);
    char value[32];
    if (rfd < 0 || read(rfd, value, sizeof(value)) <= 0) {
      _exit(4);
    }
    close(rfd);
    const int wfd = open(kRootMaxKeysPath, O_WRONLY);
    _exit(wfd < 0 && errno == EACCES ? 0 : 5);
  }), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(GetContents(kRootMaxKeysPath), IsPosixErrorOkAndHolds(before));
}

TEST(ProcSysKernelKeysRootMaxKeys, OpenAndWriteRecheckEffectiveKuid) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_DAC_OVERRIDE)));
  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kRootMaxKeysPath));
  auto cleanup = Cleanup([before] {
    EXPECT_NO_ERRNO(SetContents(kRootMaxKeysPath, before));
  });
  const auto fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kRootMaxKeysPath, O_WRONLY));
  EXPECT_THAT(InForkedProcess([] {
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 || setuid(65534) != 0 ||
        geteuid() != 65534) {
      _exit(2);
    }
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct caps[2] = {};
    if (syscall(SYS_capget, &header, caps) != 0) {
      _exit(3);
    }
    caps[0].effective = 1U << CAP_DAC_OVERRIDE;
    if (syscall(SYS_capset, &header, caps) != 0) {
      _exit(4);
    }
    const int opened = open(kRootMaxKeysPath, O_WRONLY);
    _exit(opened < 0 && errno == EACCES ? 0 : 5);
  }), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(InForkedProcess([wfd = fd.get()] {
    if (setuid(65534) != 0 || geteuid() != 65534) {
      _exit(2);
    }
    _exit(write(wfd, "5", 1) == -1 && errno == EPERM ? 0 : 3);
  }), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(GetContents(kRootMaxKeysPath), IsPosixErrorOkAndHolds(before));
}

TEST(ProcSysKernelKeysRootMaxBytes, ScalarWriteConsumesOneNumber) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kRootMaxBytesPath));
  auto cleanup = Cleanup([before] {
    EXPECT_NO_ERRNO(SetContents(kRootMaxBytesPath, before));
  });
  const struct {
    std::string_view input;
    int consumed;
    const char* value;
  } cases[] = {
      {"010", 3, "8\n"},
      {"\t0x10\n", 6, "16\n"},
      {"9 \t\n11", 4, "9\n"},
      {"2147483647", 10, "2147483647\n"},
  };
  for (const auto& test : cases) {
    SCOPED_TRACE(test.input);
    const auto fd =
        ASSERT_NO_ERRNO_AND_VALUE(Open(kRootMaxBytesPath, O_WRONLY));
    ASSERT_THAT(write(fd.get(), test.input.data(), test.input.size()),
                SyscallSucceedsWithValue(test.consumed));
    EXPECT_THAT(GetContents(kRootMaxBytesPath),
                IsPosixErrorOkAndHolds(test.value));
  }
  for (std::string_view invalid : {"-1", "+1", "0", "2147483648", "09",
                                   "0b1", "0o1", "5\r", "5a", "  \t",
                                   "000000000000000000001"}) {
    SCOPED_TRACE(invalid);
    const auto fd =
        ASSERT_NO_ERRNO_AND_VALUE(Open(kRootMaxBytesPath, O_WRONLY));
    EXPECT_THAT(write(fd.get(), invalid.data(), invalid.size()),
                SyscallFailsWithErrno(EINVAL));
    EXPECT_THAT(GetContents(kRootMaxBytesPath),
                IsPosixErrorOkAndHolds("2147483647\n"));
  }
}

TEST(ProcSysKernelKeysRootMaxKeys, NonzeroOffsetConsumesWithoutUpdating) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kRootMaxKeysPath));
  auto cleanup = Cleanup([before] {
    EXPECT_NO_ERRNO(SetContents(kRootMaxKeysPath, before));
  });
  const auto fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kRootMaxKeysPath, O_WRONLY));
  ASSERT_THAT(write(fd.get(), "17", 2), SyscallSucceedsWithValue(2));
  ASSERT_THAT(write(fd.get(), "invalid", 7), SyscallSucceedsWithValue(7));
  EXPECT_THAT(GetContents(kRootMaxKeysPath), IsPosixErrorOkAndHolds("17\n"));
}

TEST(ProcSysKernelKeysRootMaxKeys, ReadStopsAtNonzeroOffset) {
  const auto fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kRootMaxKeysPath, O_RDONLY));
  char byte;
  ASSERT_THAT(pread(fd.get(), &byte, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_THAT(pread(fd.get(), &byte, 1, 1), SyscallSucceedsWithValue(0));
  ASSERT_THAT(read(fd.get(), &byte, 1), SyscallSucceedsWithValue(1));
  EXPECT_THAT(read(fd.get(), &byte, 1), SyscallSucceedsWithValue(0));
}

TEST(ProcSysKernelKeysRootMaxKeys, WriteIgnoresRegularFileSizeLimit) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kRootMaxKeysPath));
  auto cleanup = Cleanup([before] {
    EXPECT_NO_ERRNO(SetContents(kRootMaxKeysPath, before));
  });
  const auto fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kRootMaxKeysPath, O_WRONLY));
  ASSERT_THAT(InForkedProcess([wfd = fd.get()] {
    const struct rlimit limit = {1, 1};
    if (setrlimit(RLIMIT_FSIZE, &limit) != 0) {
      _exit(2);
    }
    _exit(write(wfd, "42", 2) == 2 ? 0 : 3);
  }), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(GetContents(kRootMaxKeysPath), IsPosixErrorOkAndHolds("42\n"));
}

TEST(ProcSysKernelKeysRootMaxKeys, WriteChecksUnreadableInputBeforeParsing) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kRootMaxKeysPath));
  auto cleanup = Cleanup([before] {
    EXPECT_NO_ERRNO(SetContents(kRootMaxKeysPath, before));
  });
  ASSERT_NO_ERRNO(SetContents(kRootMaxKeysPath, "31"));

  const long page = sysconf(_SC_PAGESIZE);
  ASSERT_GT(page, 0);
  auto* data = static_cast<char*>(mmap(nullptr, 2 * page,
                                        PROT_READ | PROT_WRITE,
                                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  ASSERT_NE(data, MAP_FAILED);
  auto unmap = Cleanup([data, page] {
    EXPECT_THAT(munmap(data, 2 * page), SyscallSucceeds());
  });
  std::memset(data, ' ', page);
  std::memcpy(data, "42\n", 3);
  ASSERT_THAT(mprotect(data + page, page, PROT_NONE), SyscallSucceeds());

  const auto fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kRootMaxKeysPath, O_WRONLY));
  EXPECT_THAT(write(fd.get(), data, page + 1), SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(pwrite(fd.get(), data + page, 1, 1), SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(GetContents(kRootMaxKeysPath), IsPosixErrorOkAndHolds("31\n"));
}

TEST(ProcSysKernelKeysRootMaxBytes, LargeWriteSubtractsParserRemainder) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));
  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kRootMaxBytesPath));
  auto cleanup = Cleanup([before] {
    EXPECT_NO_ERRNO(SetContents(kRootMaxBytesPath, before));
  });
  const long page = sysconf(_SC_PAGESIZE);
  ASSERT_GT(page, 0);
  std::string input(page + 32, 'x');
  input.replace(0, 3, "42\n");
  const auto fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kRootMaxBytesPath, O_WRONLY));
  // The parser stops after "42\n" in its first PAGE_SIZE-1 bytes,
  // then Linux subtracts those unparsed bytes from the original count.
  ASSERT_THAT(write(fd.get(), input.data(), input.size()),
              SyscallSucceedsWithValue(36));
  EXPECT_THAT(GetContents(kRootMaxBytesPath), IsPosixErrorOkAndHolds("42\n"));
}

// RootEuidWritesWithoutSysAdmin verifies the other half of Linux's rule:
// test_perm() grants write to GLOBAL_ROOT_UID regardless of capabilities, so
// a task with euid 0 but CAP_SYS_ADMIN dropped from its effective set must
// still be able to write. This guards against reintroducing a capability
// requirement that Linux does not have.
TEST(ProcSysKernelKeysRootMaxKeys, RootEuidWritesWithoutSysAdmin) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanSetKeySysctl()));

  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kRootMaxKeysPath));
  auto value_cleanup = Cleanup([before] {
    EXPECT_NO_ERRNO(SetContents(kRootMaxKeysPath, before));
  });
  // Drop CAP_SYS_ADMIN from the effective set; it stays permitted so it can be
  // restored. euid remains 0 throughout.
  ASSERT_NO_ERRNO(SetCapability(CAP_SYS_ADMIN, false));
  auto cap_cleanup = Cleanup([] {
    EXPECT_NO_ERRNO(SetCapability(CAP_SYS_ADMIN, true));
  });

  ASSERT_NO_ERRNO(SetContents(kRootMaxKeysPath, "42"));
  EXPECT_THAT(GetContents(kRootMaxKeysPath),
              IsPosixErrorOkAndHolds("42\n"));
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
