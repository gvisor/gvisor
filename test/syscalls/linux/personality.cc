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

#include <linux/capability.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <functional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

constexpr uint64_t kGetPersonality = 0xffffffff;

constexpr char kWorkload[] = "test/syscalls/linux/personality_workload";

constexpr int kUnprivilegedUid = 12345;

// RunWorkload executes the workload at path in a child process with the given
// personality, and returns the output of the workload. If setup is not null,
// the child calls it before it sets the personality. setup must only make
// async-signal-safe calls, and must exit the process if it fails.
PosixErrorOr<std::string> RunWorkload(
    const std::string& path, uint32_t persona,
    const std::function<void()>& setup = nullptr) {
  int pipe_fds[2];
  if (pipe(pipe_fds) < 0) {
    return PosixError(errno, "pipe");
  }
  FileDescriptor read_fd(pipe_fds[0]);
  FileDescriptor write_fd(pipe_fds[1]);
  char* const argv[] = {const_cast<char*>(path.c_str()), nullptr};
  char* const envp[] = {nullptr};

  pid_t pid = fork();
  if (pid < 0) {
    return PosixError(errno, "fork");
  }
  if (pid == 0) {
    TEST_PCHECK(dup2(write_fd.get(), STDOUT_FILENO) == STDOUT_FILENO);
    if (setup) {
      setup();
    }
    TEST_PCHECK(personality(persona) != -1);
    execve(path.c_str(), argv, envp);
    TEST_PCHECK_MSG(false, "execve failed");
  }
  write_fd.reset();

  std::string output;
  char buf[4096];
  ssize_t n;
  while ((n = read(read_fd.get(), buf, sizeof(buf))) > 0) {
    output.append(buf, n);
  }
  if (n < 0) {
    return PosixError(errno, "read");
  }
  int status;
  if (waitpid(pid, &status, 0) != pid) {
    return PosixError(errno, "waitpid");
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    return PosixError(EINVAL, absl::StrCat("workload failed with status ",
                                           status, ", output: ", output));
  }
  return output;
}

std::string PersonalityLine(uint32_t persona) {
  return absl::StrCat("personality=", absl::Hex(persona), "\n");
}

// Maps returns the /proc/self/maps part of the output of the workload.
std::string Maps(const std::string& output) {
  return output.substr(output.find('\n') + 1);
}

// SetUnprivilegedUid sets all user IDs of the calling process to
// kUnprivilegedUid.
void SetUnprivilegedUid() {
  // Use the raw syscall: the libc wrapper is not async-signal-safe.
  TEST_PCHECK(syscall(SYS_setresuid, kUnprivilegedUid, kUnprivilegedUid,
                      kUnprivilegedUid) == 0);
}

// IsAslrDisabled returns true if address space layout randomization is
// disabled for the whole system.
PosixErrorOr<bool> IsAslrDisabled() {
  std::string randomize_va_space;
  RETURN_IF_ERRNO(
      GetContents("/proc/sys/kernel/randomize_va_space", &randomize_va_space));
  return absl::StartsWith(randomize_va_space, "0");
}

// DropSetpcap removes CAP_SETPCAP from all capability sets of the calling
// process.
void DropSetpcap() {
  struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct caps[_LINUX_CAPABILITY_U32S_3] = {};
  TEST_PCHECK(syscall(SYS_capget, &header, &caps) == 0);
  caps[CAP_TO_INDEX(CAP_SETPCAP)].permitted &= ~CAP_TO_MASK(CAP_SETPCAP);
  caps[CAP_TO_INDEX(CAP_SETPCAP)].effective &= ~CAP_TO_MASK(CAP_SETPCAP);
  caps[CAP_TO_INDEX(CAP_SETPCAP)].inheritable &= ~CAP_TO_MASK(CAP_SETPCAP);
  TEST_PCHECK(syscall(SYS_capset, &header, &caps) == 0);
}

// CreateWorkloadCopy creates a copy of the workload in /tmp with the given
// mode. Unlike the test temporary directory, kUnprivilegedUid can access /tmp.
PosixErrorOr<TempPath> CreateWorkloadCopy(mode_t mode) {
  std::string contents;
  RETURN_IF_ERRNO(GetContents(RunfilePath(kWorkload), &contents));
  return TempPath::CreateFileWith("/tmp", contents, mode);
}

TEST(PersonalityTest, DefaultPersonality) {
  EXPECT_THAT(personality(kGetPersonality),
              SyscallSucceedsWithValue(PER_LINUX));
}

TEST(PersonalityTest, SetLinux) {
  EXPECT_THAT(personality(kGetPersonality),
              SyscallSucceedsWithValue(PER_LINUX));
  EXPECT_THAT(InForkedProcess([&] {
                TEST_CHECK(personality(PER_LINUX) == PER_LINUX);
                TEST_CHECK(personality(kGetPersonality) == PER_LINUX);
                TEST_CHECK(personality(kGetPersonality) == PER_LINUX);
              }),
              IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(personality(kGetPersonality),
              SyscallSucceedsWithValue(PER_LINUX));
}

TEST(PersonalityTest, SetBSD) {
  EXPECT_THAT(personality(kGetPersonality),
              SyscallSucceedsWithValue(PER_LINUX));
  EXPECT_THAT(InForkedProcess([&] {
                TEST_CHECK(personality(PER_BSD) == PER_LINUX);
                TEST_CHECK(personality(kGetPersonality) == PER_BSD);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(PersonalityTest, PersonalityIsInheritable) {
  EXPECT_THAT(
      InForkedProcess([&] {
        TEST_CHECK(personality(PER_BSD) == PER_LINUX);
        TEST_CHECK(personality(kGetPersonality) == PER_BSD);
        TEST_CHECK(
            InForkedProcess([&] {
              TEST_CHECK(personality(kGetPersonality) == PER_BSD);
              TEST_CHECK(InForkedProcess([&] {
                           TEST_CHECK(personality(kGetPersonality) == PER_BSD);
                         }).ok());
              TEST_CHECK(personality(PER_HPUX) == PER_BSD);
              TEST_CHECK(InForkedProcess([&] {
                           TEST_CHECK(personality(kGetPersonality) == PER_HPUX);
                         }).ok());
              TEST_CHECK(personality(PER_BSD) == PER_HPUX);
              TEST_CHECK(InForkedProcess([&] {
                           TEST_CHECK(personality(kGetPersonality) == PER_BSD);
                         }).ok());
              TEST_CHECK(personality(kGetPersonality) == PER_BSD);
            }).ok());
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST(PersonalityTest, ChildPersonalityDoesNotAffectParent) {
  EXPECT_THAT(
      InForkedProcess([&] {
        TEST_CHECK(personality(PER_BSD) == PER_LINUX);
        TEST_CHECK(personality(kGetPersonality) == PER_BSD);
        TEST_CHECK(InForkedProcess([&] {
                     TEST_CHECK(personality(PER_HPUX) == PER_BSD);
                     TEST_CHECK(personality(kGetPersonality) == PER_HPUX);
                   }).ok());
        TEST_CHECK(personality(kGetPersonality) == PER_BSD);
      }),
      IsPosixErrorOkAndHolds(0));
  TEST_CHECK(personality(kGetPersonality) == PER_LINUX);
}

TEST(PersonalityTest, SetShortInode) {
  EXPECT_THAT(InForkedProcess([&] {
                TEST_CHECK(personality(SHORT_INODE) == PER_LINUX);
                TEST_CHECK(personality(kGetPersonality) == SHORT_INODE);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(PersonalityTest, SetWholeSeconds) {
  EXPECT_THAT(InForkedProcess([&] {
                TEST_CHECK(personality(WHOLE_SECONDS) == PER_LINUX);
                TEST_CHECK(personality(kGetPersonality) == WHOLE_SECONDS);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(PersonalityTest, SetMultiple) {
  EXPECT_THAT(InForkedProcess([&] {
                TEST_CHECK(personality(PER_BSD | SHORT_INODE | WHOLE_SECONDS) ==
                           PER_LINUX);
                TEST_CHECK(personality(kGetPersonality) ==
                           (PER_BSD | SHORT_INODE | WHOLE_SECONDS));
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(PersonalityTest, SetThenUnset) {
  EXPECT_THAT(
      InForkedProcess([&] {
        TEST_CHECK(personality(PER_BSD | SHORT_INODE) == PER_LINUX);
        TEST_CHECK(personality(WHOLE_SECONDS | SHORT_INODE) ==
                   (PER_BSD | SHORT_INODE));
        TEST_CHECK(personality(PER_BSD) == (WHOLE_SECONDS | SHORT_INODE));
        TEST_CHECK(personality(kGetPersonality) == PER_BSD);
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST(PersonalityTest, UnsupportedPersonalityBitsAreRejected) {
  SKIP_IF(!IsRunningOnGvisor());
  EXPECT_THAT(personality(kGetPersonality),
              SyscallSucceedsWithValue(PER_LINUX));
  EXPECT_THAT(personality(MMAP_PAGE_ZERO), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(ADDR_LIMIT_3GB), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(ADDR_LIMIT_32BIT), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(ADDR_COMPAT_LAYOUT), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(READ_IMPLIES_EXEC), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(STICKY_TIMEOUTS), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(UNAME26), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(FDPIC_FUNCPTRS), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(PER_LINUX32), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(PER_LINUX32_3GB), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(PER_LINUX_32BIT), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(PER_LINUX_FDPIC), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(PER_RISCOS), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(PER_SOLARIS), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(personality(kGetPersonality),
              SyscallSucceedsWithValue(PER_LINUX));
}

TEST(PersonalityTest, SetAddrNoRandomize) {
  EXPECT_THAT(InForkedProcess([&] {
                TEST_CHECK(personality(ADDR_NO_RANDOMIZE) == PER_LINUX);
                TEST_CHECK(personality(kGetPersonality) == ADDR_NO_RANDOMIZE);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(PersonalityTest, AddrNoRandomizeFixesLayout) {
  const std::string first = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(RunfilePath(kWorkload), ADDR_NO_RANDOMIZE));
  const std::string second = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(RunfilePath(kWorkload), ADDR_NO_RANDOMIZE));
  EXPECT_TRUE(absl::StartsWith(first, PersonalityLine(ADDR_NO_RANDOMIZE)))
      << first;
  EXPECT_EQ(first, second);
}

TEST(PersonalityTest, LayoutIsRandomizedByDefault) {
  SKIP_IF(ASSERT_NO_ERRNO_AND_VALUE(IsAslrDisabled()));

  // The stack alone has more than 20 bits of entropy, so the chance that two
  // randomized layouts are equal is negligible.
  const std::string first =
      ASSERT_NO_ERRNO_AND_VALUE(RunWorkload(RunfilePath(kWorkload), PER_LINUX));
  const std::string second =
      ASSERT_NO_ERRNO_AND_VALUE(RunWorkload(RunfilePath(kWorkload), PER_LINUX));
  EXPECT_TRUE(absl::StartsWith(first, PersonalityLine(PER_LINUX))) << first;
  EXPECT_NE(first, second);
}

TEST(PersonalityTest, AddrNoRandomizeIsKeptAcrossInterpreterScript) {
  // Use a copy of the workload with a short path: the interpreter path in a
  // script has a maximum length.
  const TempPath workload = ASSERT_NO_ERRNO_AND_VALUE(CreateWorkloadCopy(0755));
  const TempPath script = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
      "/tmp", absl::StrCat("#!", workload.path(), "\n"), 0755));
  const std::string first =
      ASSERT_NO_ERRNO_AND_VALUE(RunWorkload(script.path(), ADDR_NO_RANDOMIZE));
  const std::string second =
      ASSERT_NO_ERRNO_AND_VALUE(RunWorkload(script.path(), ADDR_NO_RANDOMIZE));
  EXPECT_TRUE(absl::StartsWith(first, PersonalityLine(ADDR_NO_RANDOMIZE)))
      << first;
  EXPECT_EQ(first, second);
}

TEST(PersonalityTest, AddrNoRandomizeFixesBottomUpLayout) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));
  // An unlimited stack size selects the bottom-up mmap layout.
  const auto setup = [] {
    struct rlimit rlim = {RLIM_INFINITY, RLIM_INFINITY};
    TEST_PCHECK(syscall(SYS_setrlimit, RLIMIT_STACK, &rlim) == 0);
  };
  const std::string first = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(RunfilePath(kWorkload), ADDR_NO_RANDOMIZE, setup));
  const std::string second = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(RunfilePath(kWorkload), ADDR_NO_RANDOMIZE, setup));
  EXPECT_EQ(first, second);
}

TEST(PersonalityTest, FailedExecKeepsPersonality) {
  SKIP_IF(ASSERT_NO_ERRNO_AND_VALUE(IsNosuid("/tmp")));
  // The file has the ELF magic, so execve fails only after it reads the file
  // privileges.
  const TempPath bad_elf = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith("/tmp",
                               std::string("\x7f"
                                           "ELF",
                                           4) +
                                   std::string(60, 'x'),
                               0755 | S_ISUID));
  EXPECT_THAT(InForkedProcess([&] {
                TEST_PCHECK(personality(ADDR_NO_RANDOMIZE) != -1);
                char* const argv[] = {const_cast<char*>(bad_elf.path().c_str()),
                                      nullptr};
                char* const envp[] = {nullptr};
                TEST_CHECK(execve(bad_elf.path().c_str(), argv, envp) == -1);
                TEST_CHECK(errno == ENOEXEC);
                TEST_CHECK(personality(kGetPersonality) == ADDR_NO_RANDOMIZE);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(PersonalityTest, AddrNoRandomizeIsKeptOnExecWithDifferentRealUid) {
  // The real and effective user IDs differ before and after execve, but the
  // file does not give privileges.
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(geteuid() != 0);
  const auto setup = [] {
    TEST_PCHECK(syscall(SYS_setresuid, kUnprivilegedUid, 0, 0) == 0);
  };
  const std::string first = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(RunfilePath(kWorkload), ADDR_NO_RANDOMIZE, setup));
  const std::string second = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(RunfilePath(kWorkload), ADDR_NO_RANDOMIZE, setup));
  EXPECT_TRUE(absl::StartsWith(first, PersonalityLine(ADDR_NO_RANDOMIZE)))
      << first;
  EXPECT_EQ(first, second);
}

TEST(PersonalityTest, AddrNoRandomizeIsClearedOnSetuidExec) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(ASSERT_NO_ERRNO_AND_VALUE(IsNosuid("/tmp")));
  SKIP_IF(ASSERT_NO_ERRNO_AND_VALUE(IsAslrDisabled()));
  const TempPath workload =
      ASSERT_NO_ERRNO_AND_VALUE(CreateWorkloadCopy(0755 | S_ISUID));

  // Other personality bits are kept, and the layout is randomized.
  const std::string first = ASSERT_NO_ERRNO_AND_VALUE(RunWorkload(
      workload.path(), ADDR_NO_RANDOMIZE | SHORT_INODE, SetUnprivilegedUid));
  const std::string second = ASSERT_NO_ERRNO_AND_VALUE(RunWorkload(
      workload.path(), ADDR_NO_RANDOMIZE | SHORT_INODE, SetUnprivilegedUid));
  EXPECT_TRUE(absl::StartsWith(first, PersonalityLine(SHORT_INODE))) << first;
  EXPECT_NE(Maps(first), Maps(second));
}

TEST(PersonalityTest, AddrNoRandomizeIsClearedOnSetuidExecWithoutIDChange) {
  // The setuid workload is owned by the euid, so the IDs do not change.
  SKIP_IF(ASSERT_NO_ERRNO_AND_VALUE(IsNosuid("/tmp")));
  const TempPath workload =
      ASSERT_NO_ERRNO_AND_VALUE(CreateWorkloadCopy(0755 | S_ISUID));
  const std::string output = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(workload.path(), ADDR_NO_RANDOMIZE));
  EXPECT_TRUE(absl::StartsWith(output, PersonalityLine(PER_LINUX))) << output;
}

TEST(PersonalityTest, AddrNoRandomizeIsClearedOnSetgidExec) {
  SKIP_IF(ASSERT_NO_ERRNO_AND_VALUE(IsNosuid("/tmp")));
  SKIP_IF(ASSERT_NO_ERRNO_AND_VALUE(IsAslrDisabled()));
  const TempPath workload =
      ASSERT_NO_ERRNO_AND_VALUE(CreateWorkloadCopy(0755 | S_ISGID));
  const std::string first = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(workload.path(), ADDR_NO_RANDOMIZE));
  const std::string second = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(workload.path(), ADDR_NO_RANDOMIZE));
  EXPECT_TRUE(absl::StartsWith(first, PersonalityLine(PER_LINUX))) << first;
  EXPECT_NE(Maps(first), Maps(second));
}

TEST(PersonalityTest, AddrNoRandomizeIsKeptOnSetuidExecWithNoNewPrivs) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(ASSERT_NO_ERRNO_AND_VALUE(IsNosuid("/tmp")));
  const TempPath workload =
      ASSERT_NO_ERRNO_AND_VALUE(CreateWorkloadCopy(0755 | S_ISUID));
  const std::string output = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(workload.path(), ADDR_NO_RANDOMIZE, [] {
        SetUnprivilegedUid();
        TEST_PCHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
      }));
  EXPECT_TRUE(absl::StartsWith(output, PersonalityLine(ADDR_NO_RANDOMIZE)))
      << output;
}

TEST(PersonalityTest, AddrNoRandomizeIsClearedOnCapabilityGain) {
  // A root process that execs any program gains all capabilities.
  SKIP_IF(geteuid() != 0);
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETPCAP)));
  SKIP_IF(prctl(PR_CAPBSET_READ, CAP_SETPCAP, 0, 0, 0) != 1);
  SKIP_IF(ASSERT_NO_ERRNO_AND_VALUE(IsAslrDisabled()));
  const std::string first = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(RunfilePath(kWorkload), ADDR_NO_RANDOMIZE, DropSetpcap));
  const std::string second = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(RunfilePath(kWorkload), ADDR_NO_RANDOMIZE, DropSetpcap));
  EXPECT_TRUE(absl::StartsWith(first, PersonalityLine(PER_LINUX))) << first;
  EXPECT_NE(Maps(first), Maps(second));
}

TEST(PersonalityTest, AddrNoRandomizeIsClearedOnCapabilityGainWithNoNewPrivs) {
  SKIP_IF(geteuid() != 0);
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETPCAP)));
  SKIP_IF(prctl(PR_CAPBSET_READ, CAP_SETPCAP, 0, 0, 0) != 1);
  const std::string output = ASSERT_NO_ERRNO_AND_VALUE(
      RunWorkload(RunfilePath(kWorkload), ADDR_NO_RANDOMIZE, [] {
        DropSetpcap();
        TEST_PCHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
      }));
  EXPECT_TRUE(absl::StartsWith(output, PersonalityLine(PER_LINUX))) << output;
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
