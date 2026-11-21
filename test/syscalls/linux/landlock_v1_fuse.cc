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

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <functional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_cat.h"
#include "test/syscalls/linux/landlock_util.h"
#include "test/util/cleanup.h"
#include "test/util/fs_util.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

TEST(LandlockV1FuseTest, WhiteoutLinkAndRenameRequireMakeReg) {
  SKIP_IF(LandlockAbiVersion() < 1);
  const bool erratum4 = IsRunningOnGvisor() || LandlockErratumFixed(4);
  if (IsRunningOnGvisor()) {
    EXPECT_TRUE(LandlockErratumFixed(4));
  }

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string whiteout = JoinPath(dir.path(), "whiteout");
  SKIP_IF(mknod(whiteout.c_str(), S_IFCHR | 0600, makedev(0, 0)) != 0);

  constexpr uint64_t kHandled = LANDLOCK_ACCESS_FS_MAKE_REG |
                                LANDLOCK_ACCESS_FS_MAKE_CHAR |
                                LANDLOCK_ACCESS_FS_REMOVE_FILE;

  auto check_link_and_rename = [&](const std::string& src, uint64_t want_right,
                                   uint64_t other_right) {
    const std::string linked = src + "_linked";
    const std::string moved = src + "_moved";
    auto run_op = [&](uint64_t allowed_access, auto op) {
      return InForkedProcess([&] {
        ApplyFsPolicy(kHandled, dir.path(), allowed_access);
        _exit(ClassifyFs(op()));
      });
    };

    int status = ASSERT_NO_ERRNO_AND_VALUE(
        run_op(other_right, [&] { return link(src.c_str(), linked.c_str()); }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kDenied)
        << "exit status " << status;
    unlink(linked.c_str());

    status = ASSERT_NO_ERRNO_AND_VALUE(
        run_op(want_right, [&] { return link(src.c_str(), linked.c_str()); }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
        << "exit status " << status;
    unlink(linked.c_str());

    status = ASSERT_NO_ERRNO_AND_VALUE(
        run_op(LANDLOCK_ACCESS_FS_REMOVE_FILE | other_right,
               [&] { return rename(src.c_str(), moved.c_str()); }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kDenied)
        << "exit status " << status;
    if (WIFEXITED(status) && WEXITSTATUS(status) == kAllowed) {
      ASSERT_THAT(rename(moved.c_str(), src.c_str()), SyscallSucceeds());
    }

    status = ASSERT_NO_ERRNO_AND_VALUE(
        run_op(LANDLOCK_ACCESS_FS_REMOVE_FILE | want_right,
               [&] { return rename(src.c_str(), moved.c_str()); }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
        << "exit status " << status;
  };

  check_link_and_rename(
      whiteout,
      erratum4 ? LANDLOCK_ACCESS_FS_MAKE_REG : LANDLOCK_ACCESS_FS_MAKE_CHAR,
      erratum4 ? LANDLOCK_ACCESS_FS_MAKE_CHAR : LANDLOCK_ACCESS_FS_MAKE_REG);

  const std::string chrdev = JoinPath(dir.path(), "null");
  if (mknod(chrdev.c_str(), S_IFCHR | 0600, makedev(1, 3)) == 0) {
    struct stat st = {};
    ASSERT_THAT(lstat(chrdev.c_str(), &st), SyscallSucceeds());
    EXPECT_EQ(st.st_rdev, makedev(1, 3));
    check_link_and_rename(chrdev, LANDLOCK_ACCESS_FS_MAKE_CHAR,
                          LANDLOCK_ACCESS_FS_MAKE_REG);
  }
}

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif

// Returns where the FUSE server of the gVisor FUSE test setup keeps a file
// directly in the test temporary directory, so that a test can create it
// there without the sandbox looking it up through /tmp. Natively, that's the
// file itself.
bool OnFuseMount() {
  const char* fuse = getenv("GVISOR_FUSE_TEST");
  return fuse != nullptr && strcmp(fuse, "TRUE") == 0;
}

std::string BehindFuseMount(const std::string& path) {
  if (!OnFuseMount()) {
    return path;
  }
  return JoinPath("/fuse", Basename(path));
}

TEST(LandlockV1FuseTest, CreateOverNameNotYetLookedUpReportsEexist) {
  SKIP_IF(LandlockAbiVersion() < 1);

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath src =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir.path()));
  const std::string backing_dir = BehindFuseMount(dir.path());

  struct Op {
    const char* name;
    std::function<int(const char*)> fn;
  };
  const Op ops[] = {
      {"mkdir", [](const char* p) { return mkdir(p, 0755); }},
      {"mknod", [](const char* p) { return mknod(p, S_IFIFO | 0644, 0); }},
      {"symlink", [](const char* p) { return symlink("target", p); }},
      {"link", [&](const char* p) { return link(src.path().c_str(), p); }},
      {"rename_noreplace",
       [&](const char* p) {
         return static_cast<int>(syscall(SYS_renameat2, AT_FDCWD,
                                         src.path().c_str(), AT_FDCWD, p,
                                         RENAME_NOREPLACE));
       }},
  };
  for (const Op& op : ops) {
    // A fresh name for each operation, created behind the sandbox's back.
    const std::string name = absl::StrCat("existing_", op.name);
    const int fd = open(JoinPath(backing_dir, name).c_str(),
                        O_WRONLY | O_CREAT | O_EXCL, 0644);
    ASSERT_THAT(fd, SyscallSucceeds());
    close(fd);
    const std::string path = JoinPath(dir.path(), name);

    int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
      ApplyFsPolicyDenyingAll(kFsAccessV1);
      _exit(ClassifyErrno(op.fn(path.c_str())));
    }));
    // gVisor supports RENAME_NOREPLACE only on filesystems that can check the
    // new name atomically: FUSE does, but a gofer in shared mode fails the
    // flag with EINVAL, as in RenameTest.
    if (IsRunningOnGvisor() && !OnFuseMount() &&
        strcmp(op.name, "rename_noreplace") == 0 && WIFEXITED(status) &&
        WEXITSTATUS(status) == kErrInval) {
      unlink(path.c_str());
      continue;
    }
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kErrExist)
        << op.name << ": exit status " << status;
    unlink(path.c_str());
  }
}

TEST(LandlockV1FuseTest, RenameOverNameNotYetLookedUpNeedsRemoveFile) {
  SKIP_IF(LandlockAbiVersion() < 1);

  const TempPath from_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath to_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath src =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(from_dir.path()));
  const int fd =
      open(JoinPath(BehindFuseMount(to_dir.path()), "existing").c_str(),
           O_WRONLY | O_CREAT | O_EXCL, 0644);
  ASSERT_THAT(fd, SyscallSucceeds());
  close(fd);
  const std::string dst = JoinPath(to_dir.path(), "existing");
  auto cleanup = Cleanup([&] { unlink(dst.c_str()); });

  // Replacing "existing" needs REMOVE_FILE on to_dir, which is not granted, so
  // the rename fails with EACCES rather than the EXDEV of a reparenting
  // rename onto a missing name.
  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    int ruleset = CreateRuleset(LANDLOCK_ACCESS_FS_MAKE_REG |
                                LANDLOCK_ACCESS_FS_REMOVE_FILE);
    AddPathRule(ruleset, from_dir.path(), LANDLOCK_ACCESS_FS_REMOVE_FILE);
    AddPathRule(ruleset, to_dir.path(), LANDLOCK_ACCESS_FS_MAKE_REG);
    EnforceOrDie(ruleset);
    _exit(ClassifyErrno(rename(src.path().c_str(), dst.c_str())));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kErrAcces)
      << "exit status " << status;
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
