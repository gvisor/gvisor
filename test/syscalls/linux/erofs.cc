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

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/prctl.h>
#include <sched.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/mount_util.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

using ::testing::UnorderedElementsAreArray;

constexpr uid_t kUnprivilegedUid = 65534;
constexpr int kSuidDumpDisable = 0;

// Returns the expected dumpability after gaining file capabilities at execve:
// gVisor uses SUID_DUMP_DISABLE while Linux uses /proc/sys/fs/suid_dumpable.
PosixErrorOr<int> WantNonDumpable() {
  if (IsRunningOnGvisor()) {
    return kSuidDumpDisable;
  }
  std::string contents;
  RETURN_IF_ERRNO(GetContents("/proc/sys/fs/suid_dumpable", &contents));
  return atoi(contents.c_str());
}

// Splits a NUL-separated listxattr buffer into individual attribute names.
PosixErrorOr<std::vector<std::string>> SplitXattrList(const char* buf,
                                                      ssize_t len) {
  std::vector<std::string> names;
  ssize_t pos = 0;
  while (pos < len) {
    const char* name = buf + pos;
    size_t n = strnlen(name, static_cast<size_t>(len - pos));
    if (pos + static_cast<ssize_t>(n) >= len) {
      return PosixError(EINVAL, "unterminated xattr name in list");
    }
    names.emplace_back(name, n);
    pos += static_cast<ssize_t>(n) + 1;
  }
  return names;
}

// Performs a two-pass xattr query (size query followed by value read).
template <typename Fn>
PosixErrorOr<std::string> ReadXattrBuf(Fn fn, const char* op) {
  ssize_t size = fn(nullptr, 0);
  if (size < 0) {
    return PosixError(errno, op);
  }
  std::string buf(size, '\0');
  if (size > 0) {
    ssize_t got = fn(buf.data(), buf.size());
    if (got < 0) {
      return PosixError(errno, op);
    }
    buf.resize(got);
  }
  return buf;
}

// Lists xattr names on path, optionally without following symlinks.
PosixErrorOr<std::vector<std::string>> ListXattrs(const std::string& path,
                                                  bool follow_links = true) {
  ASSIGN_OR_RETURN_ERRNO(std::string buf,
                         ReadXattrBuf(
                             [&](char* p, size_t n) {
                               return follow_links
                                          ? listxattr(path.c_str(), p, n)
                                          : llistxattr(path.c_str(), p, n);
                             },
                             "listxattr"));
  return SplitXattrList(buf.data(), static_cast<ssize_t>(buf.size()));
}

// Lists xattr names on open file descriptor fd.
PosixErrorOr<std::vector<std::string>> FListXattrs(int fd) {
  ASSIGN_OR_RETURN_ERRNO(
      std::string buf,
      ReadXattrBuf([&](char* p, size_t n) { return flistxattr(fd, p, n); },
                   "flistxattr"));
  return SplitXattrList(buf.data(), static_cast<ssize_t>(buf.size()));
}

// Reads the xattr value for name on path, optionally without following links.
PosixErrorOr<std::string> GetXattrString(const std::string& path,
                                         const char* name,
                                         bool follow_links = true) {
  return ReadXattrBuf(
      [&](char* p, size_t n) {
        return follow_links ? getxattr(path.c_str(), name, p, n)
                            : lgetxattr(path.c_str(), name, p, n);
      },
      "getxattr");
}

// Reads the xattr value for name on open file descriptor fd.
PosixErrorOr<std::string> FGetXattrString(int fd, const char* name) {
  return ReadXattrBuf(
      [&](char* p, size_t n) { return fgetxattr(fd, name, p, n); },
      "fgetxattr");
}

class ErofsTest : public ::testing::Test {
 protected:
  void SetUp() override {
    const char* dir = getenv("TEST_EROFS_DIR");
    SKIP_IF(dir == nullptr || *dir == '\0');
    erofs_dir_ = dir;
  }

  std::string ErofsPath(absl::string_view rel) const {
    return JoinPath(erofs_dir_, rel);
  }

  // Execs capbin as kUnprivilegedUid with empty permitted/effective/inheritable
  // sets and only CAP_NET_RAW in the bounding set, checking that capbin gains
  // exactly CAP_NET_RAW.
  void CheckCapBinExec(const std::string& path) {
    constexpr uint64_t kNetRaw = 1ULL << CAP_NET_RAW;
    const int want_dumpable = ASSERT_NO_ERRNO_AND_VALUE(WantNonDumpable());
    ScopedThread([&] {
      for (int cap = 0; cap <= CAP_LAST_CAP; ++cap) {
        if (cap == CAP_NET_RAW) {
          continue;
        }
        int ret = prctl(PR_CAPBSET_DROP, cap, 0, 0, 0);
        if (ret < 0 && errno == EINVAL) {
          break;
        }
        ASSERT_THAT(ret, SyscallSucceeds());
      }
      ASSERT_THAT(syscall(SYS_setresuid, kUnprivilegedUid, kUnprivilegedUid,
                          kUnprivilegedUid),
                  SyscallSucceeds());
      ASSERT_NO_ERRNO(SetCapabilitySets(/*cs=*/{}));

      const ExecveArray argv = {
          path,
          /*want_euid=*/absl::StrCat(kUnprivilegedUid),
          /*want_egid=*/absl::StrCat(getegid()),
          /*want_dumpability=*/absl::StrCat(want_dumpable),
          /*want_permitted=*/absl::StrCat(absl::Hex(kNetRaw)),
          /*want_effective=*/absl::StrCat(absl::Hex(kNetRaw)),
          /*want_ambient=*/"0",
      };
      pid_t child = -1;
      int execve_errno = 0;
      auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(ForkAndExec(
          path, argv, /*envv=*/{}, /*fn=*/nullptr, &child, &execve_errno));
      ASSERT_EQ(execve_errno, 0);
      int status = 0;
      ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
                  SyscallSucceedsWithValue(child));
      cleanup.Release();
      ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
          << "capbin exited with status " << status;
    });
  }

  std::string erofs_dir_;
};

TEST_F(ErofsTest, FileDataAndDirents) {
  EXPECT_THAT(GetContents(ErofsPath("reg")),
              IsPosixErrorOkAndHolds("inline-data"));
  EXPECT_THAT(GetContents(ErofsPath("noxattr")),
              IsPosixErrorOkAndHolds("plain"));
  EXPECT_THAT(ReadLink(ErofsPath("symlink")), IsPosixErrorOkAndHolds("reg"));

  DIR* dir = opendir(erofs_dir_.c_str());
  ASSERT_NE(dir, nullptr);
  Cleanup close_dir([dir] { closedir(dir); });
  std::map<std::string, unsigned char> types;
  while (struct dirent* ent = readdir(dir)) {
    types[ent->d_name] = ent->d_type;
  }
  EXPECT_EQ(types["capbin"], DT_REG);
  EXPECT_EQ(types["fifo"], DT_FIFO);
  EXPECT_EQ(types["noxattr"], DT_REG);
  EXPECT_EQ(types["opaque"], DT_DIR);
  EXPECT_EQ(types["reg"], DT_REG);
  EXPECT_EQ(types["shared"], DT_REG);
  EXPECT_EQ(types["symlink"], DT_LNK);
  EXPECT_EQ(types["unreadable"], DT_REG);
}

TEST_F(ErofsTest, ReadOnlyMutationsFailWithEROFS) {
  const std::string reg = ErofsPath("reg");
  EXPECT_THAT(setxattr(reg.c_str(), "user.new", "v", 1, /*flags=*/0),
              SyscallFailsWithErrno(EROFS));
  EXPECT_THAT(removexattr(reg.c_str(), "user.inline"),
              SyscallFailsWithErrno(EROFS));

  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(reg, O_RDONLY));
  EXPECT_THAT(fsetxattr(fd.get(), "user.new", "v", 1, /*flags=*/0),
              SyscallFailsWithErrno(EROFS));
  EXPECT_THAT(fremovexattr(fd.get(), "user.inline"),
              SyscallFailsWithErrno(EROFS));
}

TEST_F(ErofsTest, ListAndGetXattrs) {
  const bool can_trusted =
      ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)) &&
      ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace());

  EXPECT_THAT(GetXattrString(erofs_dir_, "user.dir"),
              IsPosixErrorOkAndHolds("dir-value"));

  const std::string reg = ErofsPath("reg");
  std::vector<std::string> want_reg = {
      "security.capability", "security.s",  "user.empty",
      "user.inline",         "user.shared",
  };
  if (can_trusted) {
    want_reg.push_back("trusted.t");
  }
  EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ListXattrs(reg)),
              UnorderedElementsAreArray(want_reg));

  EXPECT_THAT(GetXattrString(reg, "user.empty"), IsPosixErrorOkAndHolds(""));
  EXPECT_THAT(GetXattrString(reg, "user.inline"),
              IsPosixErrorOkAndHolds("inline-value"));
  EXPECT_THAT(GetXattrString(reg, "user.shared"),
              IsPosixErrorOkAndHolds("shared-value"));
  EXPECT_THAT(GetXattrString(reg, "security.s"),
              IsPosixErrorOkAndHolds("security-value"));

  if (can_trusted) {
    EXPECT_THAT(GetXattrString(reg, "trusted.t"),
                IsPosixErrorOkAndHolds("trusted-value"));
  } else {
    EXPECT_THAT(getxattr(reg.c_str(), "trusted.t", nullptr, 0),
                SyscallFailsWithErrno(ENODATA));
  }

  // Buffer-too-small checks on both getxattr and listxattr.
  char small[4] = {};
  EXPECT_THAT(getxattr(reg.c_str(), "user.inline", small, sizeof(small)),
              SyscallFailsWithErrno(ERANGE));
  EXPECT_THAT(listxattr(reg.c_str(), small, sizeof(small)),
              SyscallFailsWithErrno(ERANGE));

  // Missing attributes, unsupported namespaces, and system.* queries.
  EXPECT_THAT(getxattr(reg.c_str(), "user.missing", nullptr, 0),
              SyscallFailsWithErrno(ENODATA));
  EXPECT_THAT(getxattr(reg.c_str(), "security.missing", nullptr, 0),
              SyscallFailsWithErrno(ENODATA));
  EXPECT_THAT(getxattr(reg.c_str(), "system.posix_acl_access", nullptr, 0),
              SyscallFailsWithErrno(ENODATA));
  EXPECT_THAT(getxattr(reg.c_str(), "system.posix_acl_default", nullptr, 0),
              SyscallFailsWithErrno(ENODATA));
  EXPECT_THAT(getxattr(reg.c_str(), "system.other", nullptr, 0),
              SyscallFailsWithErrno(EOPNOTSUPP));
  EXPECT_THAT(getxattr(reg.c_str(), "foo.bar", nullptr, 0),
              SyscallFailsWithErrno(EOPNOTSUPP));
  EXPECT_THAT(getxattr(reg.c_str(), "user.", nullptr, 0),
              SyscallFailsWithErrno(EINVAL));

  // Extended inode with shared-only xattrs using two nonzero shared IDs.
  const std::string shared = ErofsPath("shared");
  EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ListXattrs(shared)),
              UnorderedElementsAreArray({"user.shared", "user.shared2"}));
  EXPECT_THAT(GetXattrString(shared, "user.shared"),
              IsPosixErrorOkAndHolds("shared-value"));
  EXPECT_THAT(GetXattrString(shared, "user.shared2"),
              IsPosixErrorOkAndHolds("shared-value-2"));

  // Inode with no xattr area.
  const std::string noxattr = ErofsPath("noxattr");
  EXPECT_THAT(listxattr(noxattr.c_str(), nullptr, 0),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(getxattr(noxattr.c_str(), "user.inline", nullptr, 0),
              SyscallFailsWithErrno(ENODATA));
  EXPECT_THAT(getxattr(noxattr.c_str(), "security.capability", nullptr, 0),
              SyscallFailsWithErrno(ENODATA));
  EXPECT_THAT(getxattr(noxattr.c_str(), "system.posix_acl_access", nullptr, 0),
              SyscallFailsWithErrno(ENODATA));
  EXPECT_THAT(getxattr(noxattr.c_str(), "user.", nullptr, 0),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(getxattr(noxattr.c_str(), "foo.bar", nullptr, 0),
              SyscallFailsWithErrno(EOPNOTSUPP));

  // v3 security.capability with rootid 0 reads back as v2 in the initial
  // user namespace.
  if (ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace())) {
    struct vfs_cap_data cap_v2 = {};
    ASSERT_THAT(
        getxattr(reg.c_str(), "security.capability", &cap_v2, sizeof(cap_v2)),
        SyscallSucceedsWithValue(XATTR_CAPS_SZ_2));
    EXPECT_EQ(cap_v2.magic_etc, VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE);
    EXPECT_EQ(cap_v2.data[0].permitted, 1U << CAP_NET_RAW);
  }
}

TEST_F(ErofsTest, SymlinkXattrs) {
  const bool can_trusted =
      ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)) &&
      ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace());

  const std::string sym = ErofsPath("symlink");
  std::vector<std::string> want = {"security.sym", "user.sym"};
  if (can_trusted) {
    want.push_back("trusted.sym");
  }
  EXPECT_THAT(
      ASSERT_NO_ERRNO_AND_VALUE(ListXattrs(sym, /*follow_links=*/false)),
      UnorderedElementsAreArray(want));
  EXPECT_THAT(lgetxattr(sym.c_str(), "user.sym", nullptr, 0),
              SyscallFailsWithErrno(ENODATA));
  EXPECT_THAT(lgetxattr(sym.c_str(), "system.posix_acl_access", nullptr, 0),
              SyscallFailsWithErrno(EOPNOTSUPP));
  EXPECT_THAT(GetXattrString(sym, "security.sym", /*follow_links=*/false),
              IsPosixErrorOkAndHolds("ssym"));
  if (can_trusted) {
    EXPECT_THAT(GetXattrString(sym, "trusted.sym", /*follow_links=*/false),
                IsPosixErrorOkAndHolds("tsym"));
  } else {
    EXPECT_THAT(lgetxattr(sym.c_str(), "trusted.sym", nullptr, 0),
                SyscallFailsWithErrno(ENODATA));
  }
}

TEST_F(ErofsTest, UnprivilegedPermissionsAndCheckOrder) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      IsIDMapped("/proc/self/uid_map", kUnprivilegedUid)));

  const std::string reg = ErofsPath("reg");
  const std::string unreadable = ErofsPath("unreadable");
  const std::string fifo = ErofsPath("fifo");

  ScopedThread([&] {
    ASSERT_THAT(syscall(SYS_setresuid, kUnprivilegedUid, kUnprivilegedUid,
                        kUnprivilegedUid),
                SyscallSucceeds());
    ASSERT_NO_ERRNO(SetCapabilitySets(/*cs=*/{}));

    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ListXattrs(reg)),
                UnorderedElementsAreArray({"security.capability", "security.s",
                                           "user.empty", "user.inline",
                                           "user.shared"}));
    EXPECT_THAT(getxattr(reg.c_str(), "trusted.t", nullptr, 0),
                SyscallFailsWithErrno(ENODATA));
    EXPECT_THAT(GetXattrString(reg, "user.inline"),
                IsPosixErrorOkAndHolds("inline-value"));
    EXPECT_THAT(getxattr(reg.c_str(), "foo.bar", nullptr, 0),
                SyscallFailsWithErrno(EOPNOTSUPP));

    // Regular file without read permission: user.* and unknown prefixes fail
    // with EACCES, trusted.* fails with ENODATA, security.* succeeds.
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ListXattrs(unreadable)),
                UnorderedElementsAreArray({"security.s", "user.u"}));
    EXPECT_THAT(getxattr(unreadable.c_str(), "user.u", nullptr, 0),
                SyscallFailsWithErrno(EACCES));
    EXPECT_THAT(getxattr(unreadable.c_str(), "trusted.t", nullptr, 0),
                SyscallFailsWithErrno(ENODATA));
    EXPECT_THAT(GetXattrString(unreadable, "security.s"),
                IsPosixErrorOkAndHolds("s"));
    EXPECT_THAT(getxattr(unreadable.c_str(), "foo.bar", nullptr, 0),
                SyscallFailsWithErrno(EACCES));

    // Unreadable FIFO: user.* namespace check runs before read DAC and returns
    // ENODATA, while unknown prefixes fail with EACCES.
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ListXattrs(fifo)),
                UnorderedElementsAreArray({"security.s", "user.u"}));
    EXPECT_THAT(getxattr(fifo.c_str(), "user.u", nullptr, 0),
                SyscallFailsWithErrno(ENODATA));
    EXPECT_THAT(getxattr(fifo.c_str(), "trusted.t", nullptr, 0),
                SyscallFailsWithErrno(ENODATA));
    EXPECT_THAT(GetXattrString(fifo, "security.s"),
                IsPosixErrorOkAndHolds("s"));
    EXPECT_THAT(getxattr(fifo.c_str(), "foo.bar", nullptr, 0),
                SyscallFailsWithErrno(EACCES));
  });
}

TEST_F(ErofsTest, FDXattrsUseCallerCredentials) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      IsIDMapped("/proc/self/uid_map", kUnprivilegedUid)));

  const FileDescriptor reg_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(ErofsPath("reg"), O_RDONLY));
  const FileDescriptor unreadable_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(ErofsPath("unreadable"), O_RDONLY));
  ScopedThread([&] {
    ASSERT_THAT(syscall(SYS_setresuid, kUnprivilegedUid, kUnprivilegedUid,
                        kUnprivilegedUid),
                SyscallSucceeds());
    ASSERT_NO_ERRNO(SetCapabilitySets(/*cs=*/{}));

    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(FListXattrs(reg_fd.get())),
                UnorderedElementsAreArray({"security.capability", "security.s",
                                           "user.empty", "user.inline",
                                           "user.shared"}));
    EXPECT_THAT(fgetxattr(reg_fd.get(), "trusted.t", nullptr, 0),
                SyscallFailsWithErrno(ENODATA));
    EXPECT_THAT(FGetXattrString(reg_fd.get(), "user.inline"),
                IsPosixErrorOkAndHolds("inline-value"));

    EXPECT_THAT(fgetxattr(unreadable_fd.get(), "user.u", nullptr, 0),
                SyscallFailsWithErrno(EACCES));
    EXPECT_THAT(FGetXattrString(unreadable_fd.get(), "security.s"),
                IsPosixErrorOkAndHolds("s"));
  });
}

TEST_F(ErofsTest, ChildUserNamespaceHidesTrustedAndTranslatesCapability) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));

  const std::string reg = ErofsPath("reg");
  constexpr uint32_t kChildUid = 1000;
  const uint32_t parent_uid = geteuid();
  const uint32_t parent_gid = getegid();
  const std::string uid_map = absl::StrCat(kChildUid, " ", parent_uid, " 1");
  const std::string gid_map = absl::StrCat(kChildUid, " ", parent_gid, " 1");
  const bool parent_has_cap_root =
      parent_uid == 0 &&
      getxattr(reg.c_str(), "security.capability", nullptr, 0) > 0;

  EXPECT_THAT(
      InForkedProcess([&] {
        TEST_PCHECK(unshare(CLONE_NEWUSER) == 0);

        int uid_fd = open("/proc/self/uid_map", O_WRONLY);
        TEST_PCHECK(uid_fd >= 0);
        TEST_PCHECK(write(uid_fd, uid_map.data(), uid_map.size()) ==
                    static_cast<ssize_t>(uid_map.size()));
        TEST_PCHECK(close(uid_fd) == 0);

        int setgroups_fd = open("/proc/self/setgroups", O_WRONLY);
        if (setgroups_fd >= 0) {
          TEST_PCHECK(write(setgroups_fd, "deny", 4) == 4);
          TEST_PCHECK(close(setgroups_fd) == 0);
        }
        int gid_fd = open("/proc/self/gid_map", O_WRONLY);
        if (gid_fd >= 0) {
          TEST_PCHECK(write(gid_fd, gid_map.data(), gid_map.size()) ==
                      static_cast<ssize_t>(gid_map.size()));
          TEST_PCHECK(close(gid_fd) == 0);
        }

        // The child holds CAP_SYS_ADMIN only in the child user namespace, so
        // trusted.* must be hidden and return ENODATA.
        TEST_CHECK_ERRNO(getxattr(reg.c_str(), "trusted.t", nullptr, 0),
                         ENODATA);
        char list_buf[256] = {};
        ssize_t n = listxattr(reg.c_str(), list_buf, sizeof(list_buf));
        TEST_CHECK_SUCCESS(n);
        TEST_CHECK_MSG(n > 0, "expected non-empty xattr list in child ns");
        bool saw_user_inline = false;
        bool saw_security_cap = false;
        for (ssize_t pos = 0; pos < n;) {
          const char* name = list_buf + pos;
          size_t len = strnlen(name, static_cast<size_t>(n - pos));
          TEST_CHECK_MSG(pos + static_cast<ssize_t>(len) < n,
                         "unterminated xattr name");
          TEST_CHECK_MSG(strcmp(name, "trusted.t") != 0,
                         "trusted.t leaked to child ns");
          if (strcmp(name, "user.inline") == 0) {
            saw_user_inline = true;
          } else if (strcmp(name, "security.capability") == 0) {
            saw_security_cap = true;
          }
          pos += static_cast<ssize_t>(len) + 1;
        }
        TEST_CHECK_MSG(saw_user_inline, "missing user.inline in child ns");
        TEST_CHECK_MSG(saw_security_cap,
                       "missing security.capability in child ns");

        // When host root (UID 0) is mapped to kChildUid in the child
        // namespace, security.capability translates rootid 0 to kChildUid.
        if (parent_has_cap_root) {
          struct vfs_ns_cap_data cap_v3 = {};
          ssize_t got = getxattr(reg.c_str(), "security.capability", &cap_v3,
                                 sizeof(cap_v3));
          TEST_CHECK_SUCCESS(got);
          TEST_CHECK_MSG(got == XATTR_CAPS_SZ_3, "expected v3 cap size");
          TEST_CHECK_MSG(cap_v3.magic_etc ==
                             (VFS_CAP_REVISION_3 | VFS_CAP_FLAGS_EFFECTIVE),
                         "expected v3 effective cap magic");
          TEST_CHECK_MSG(cap_v3.data[0].permitted == (1U << CAP_NET_RAW),
                         "expected CAP_NET_RAW permitted");
          TEST_CHECK_MSG(cap_v3.rootid == kChildUid, "expected mapped rootid");
        }
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST_F(ErofsTest, ExecFileCapability) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETPCAP)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      IsIDMapped("/proc/self/uid_map", kUnprivilegedUid)));
  SKIP_IF(prctl(PR_CAPBSET_READ, CAP_NET_RAW, 0, 0, 0) != 1);

  CheckCapBinExec(ErofsPath("capbin"));
}

TEST_F(ErofsTest, OverlayCopyUpAndOpaqueDir) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETPCAP)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETFCAP)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      IsIDMapped("/proc/self/uid_map", kUnprivilegedUid)));
  SKIP_IF(prctl(PR_CAPBSET_READ, CAP_NET_RAW, 0, 0, 0) != 1);

  // Place the mount root directly under /tmp (01777) so kUnprivilegedUid can
  // traverse it without altering /tmp's permissions.
  const TempPath base =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn("/tmp"));
  const Cleanup tmpfs_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("tmpfs", base.path(), "tmpfs", 0, "mode=0755", MNT_DETACH));

  const std::string lower2 = JoinPath(base.path(), "lower2");
  const std::string lower2_opaque = JoinPath(lower2, "opaque");
  const std::string upper = JoinPath(base.path(), "upper");
  const std::string work = JoinPath(base.path(), "work");
  const std::string merged = JoinPath(base.path(), "merged");
  ASSERT_NO_ERRNO(Mkdir(lower2, 0755));
  ASSERT_NO_ERRNO(Mkdir(lower2_opaque, 0755));
  ASSERT_NO_ERRNO(CreateWithContents(JoinPath(lower2, "visible"), "shown"));
  ASSERT_NO_ERRNO(
      CreateWithContents(JoinPath(lower2_opaque, "hidden"), "secret"));
  ASSERT_NO_ERRNO(Mkdir(upper, 0755));
  ASSERT_NO_ERRNO(Mkdir(work, 0755));
  ASSERT_NO_ERRNO(Mkdir(merged, 0755));

  const std::string opts = absl::StrCat("lowerdir=", erofs_dir_, ":", lower2,
                                        ",upperdir=", upper, ",workdir=", work);
  const Cleanup ovl_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("overlay", merged, "overlay", 0, opts, MNT_DETACH));

  // Verify lower2 is mounted and opaque exists, while the opaque directory in
  // the EROFS lower layer hides lower2/opaque/hidden.
  struct stat st = {};
  EXPECT_THAT(GetContents(JoinPath(merged, "visible")),
              IsPosixErrorOkAndHolds("shown"));
  ASSERT_THAT(stat(JoinPath(merged, "opaque").c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISDIR(st.st_mode));
  EXPECT_THAT(stat(JoinPath(merged, "opaque/hidden").c_str(), &st),
              SyscallFailsWithErrno(ENOENT));

  // Exec capbin through overlay before copy-up.
  const std::string merged_capbin = JoinPath(merged, "capbin");
  CheckCapBinExec(merged_capbin);

  // Trigger copy-up by setting atime (a write would clear security.capability)
  // and verify capbin appeared in upper.
  struct timespec times[2] = {{12345, 0}, {0, UTIME_OMIT}};
  ASSERT_THAT(utimensat(AT_FDCWD, merged_capbin.c_str(), times, 0),
              SyscallSucceeds());
  ASSERT_THAT(stat(merged_capbin.c_str(), &st), SyscallSucceeds());
  ASSERT_EQ(st.st_atime, 12345);
  ASSERT_THAT(stat(JoinPath(upper, "capbin").c_str(), &st), SyscallSucceeds());

  // Exec capbin again after copy-up.
  CheckCapBinExec(merged_capbin);

  // Copy up reg and confirm user.*, trusted.*, and security.capability xattrs
  // survive in both the merged view and the upper layer.
  const std::string merged_reg = JoinPath(merged, "reg");
  ASSERT_THAT(utimensat(AT_FDCWD, merged_reg.c_str(), times, 0),
              SyscallSucceeds());
  EXPECT_THAT(GetXattrString(merged_reg, "user.inline"),
              IsPosixErrorOkAndHolds("inline-value"));
  EXPECT_THAT(GetXattrString(merged_reg, "user.shared"),
              IsPosixErrorOkAndHolds("shared-value"));
  EXPECT_THAT(GetXattrString(merged_reg, "trusted.t"),
              IsPosixErrorOkAndHolds("trusted-value"));
  struct vfs_cap_data cap_v2 = {};
  ASSERT_THAT(getxattr(merged_reg.c_str(), "security.capability", &cap_v2,
                       sizeof(cap_v2)),
              SyscallSucceedsWithValue(XATTR_CAPS_SZ_2));
  EXPECT_EQ(cap_v2.magic_etc, VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE);
  EXPECT_EQ(cap_v2.data[0].permitted, 1U << CAP_NET_RAW);
  if (!IsRunningOnGvisor()) {
    // gVisor's tmpfs upper layer supports only security.capability in the
    // security.* namespace, so overlay copy-up drops other security.* xattrs.
    EXPECT_THAT(GetXattrString(merged_reg, "security.s"),
                IsPosixErrorOkAndHolds("security-value"));
  }

  const std::string upper_reg = JoinPath(upper, "reg");
  EXPECT_THAT(GetXattrString(upper_reg, "user.inline"),
              IsPosixErrorOkAndHolds("inline-value"));
  EXPECT_THAT(GetXattrString(upper_reg, "user.shared"),
              IsPosixErrorOkAndHolds("shared-value"));
  EXPECT_THAT(GetXattrString(upper_reg, "trusted.t"),
              IsPosixErrorOkAndHolds("trusted-value"));
  cap_v2 = {};
  ASSERT_THAT(getxattr(upper_reg.c_str(), "security.capability", &cap_v2,
                       sizeof(cap_v2)),
              SyscallSucceedsWithValue(XATTR_CAPS_SZ_2));
  EXPECT_EQ(cap_v2.magic_etc, VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE);
  EXPECT_EQ(cap_v2.data[0].permitted, 1U << CAP_NET_RAW);
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
