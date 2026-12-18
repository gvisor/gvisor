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
#include <fcntl.h>
#include <linux/capability.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <functional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_format.h"
#include "absl/strings/string_view.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/mount_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

TEST(MknodTest, RegularFile) {
  const std::string node0 = NewTempAbsPath();
  EXPECT_THAT(mknod(node0.c_str(), S_IFREG, 0), SyscallSucceeds());

  const std::string node1 = NewTempAbsPath();
  EXPECT_THAT(mknod(node1.c_str(), 0, 0), SyscallSucceeds());
}

TEST(MknodTest, RegularFilePermissions) {
  const std::string node = NewTempAbsPath();
  mode_t newUmask = 0077;
  umask(newUmask);

  // Attempt to open file with mode 0777. Not specifying file type should create
  // a regular file.
  mode_t perms = S_IRWXU | S_IRWXG | S_IRWXO;
  EXPECT_THAT(mknod(node.c_str(), perms, 0), SyscallSucceeds());

  // In the absence of a default ACL, the permissions of the created node are
  // (mode & ~umask).  -- mknod(2)
  mode_t wantPerms = perms & ~newUmask;
  struct stat st;
  ASSERT_THAT(stat(node.c_str(), &st), SyscallSucceeds());
  ASSERT_EQ(st.st_mode & 0777, wantPerms);

  // "Zero file type is equivalent to type S_IFREG." - mknod(2)
  ASSERT_EQ(st.st_mode & S_IFMT, S_IFREG);
}

TEST(MknodTest, MknodAtFIFO) {
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string fifo_relpath = NewTempRelPath();
  const std::string fifo = JoinPath(dir.path(), fifo_relpath);

  const FileDescriptor dirfd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(dir.path().c_str(), O_RDONLY));
  ASSERT_THAT(mknodat(dirfd.get(), fifo_relpath.c_str(), S_IFIFO | S_IRUSR, 0),
              SyscallSucceeds());

  struct stat st;
  ASSERT_THAT(stat(fifo.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISFIFO(st.st_mode));
}

#ifndef __Fuchsia__  // Fuchsia doesn't support caps.
// Test that mknod(S_IFCHR) requires CAP_MKNOD.
TEST(MknodTest, CharacterDeviceRequiresCapMknod) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_MKNOD)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const auto mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", dir.path(), "tmpfs", 0, "", 0));
  const std::string path = dir.path() + "/device";

  // With CAP_MKNOD: should succeed.
  ASSERT_THAT(mknod(path.c_str(), S_IFCHR | 0666, makedev(1, 3)),
              SyscallSucceeds());
  ASSERT_THAT(unlink(path.c_str()), SyscallSucceeds());

  // Drop CAP_MKNOD: should fail with EPERM.
  AutoCapability cap(CAP_MKNOD, false);
  EXPECT_THAT(mknod(path.c_str(), S_IFCHR | 0666, makedev(1, 3)),
              SyscallFailsWithErrno(EPERM));
}
#endif  // __Fuchsia__

#ifndef __Fuchsia__  // Fuchsia doesn't support caps.
// Test that mknod(S_IFBLK) requires CAP_MKNOD.
TEST(MknodTest, BlockDeviceRequiresCapMknod) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_MKNOD)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const auto mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", dir.path(), "tmpfs", 0, "", 0));
  const std::string path = dir.path() + "/device";

  // With CAP_MKNOD: should succeed.
  ASSERT_THAT(mknod(path.c_str(), S_IFBLK | 0666, makedev(7, 0)),
              SyscallSucceeds());
  ASSERT_THAT(unlink(path.c_str()), SyscallSucceeds());

  // Drop CAP_MKNOD: should fail with EPERM.
  AutoCapability cap(CAP_MKNOD, false);
  EXPECT_THAT(mknod(path.c_str(), S_IFBLK | 0666, makedev(7, 0)),
              SyscallFailsWithErrno(EPERM));
}
#endif  // __Fuchsia__

#ifndef __Fuchsia__  // Fuchsia doesn't support caps.
// Test that mknod(S_IFIFO) does NOT require CAP_MKNOD.
TEST(MknodTest, FifoDoesNotRequireCapMknod) {
  const std::string path = NewTempAbsPath();
  AutoCapability cap(CAP_MKNOD, false);
  EXPECT_THAT(mknod(path.c_str(), S_IFIFO | 0666, 0), SyscallSucceeds());
  EXPECT_THAT(unlink(path.c_str()), SyscallSucceeds());
}
#endif  // __Fuchsia__

TEST(MknodTest, MknodOnExistingPathFails) {
  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const TempPath slink = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateSymlinkTo(GetAbsoluteTestTmpdir(), file.path()));

  EXPECT_THAT(mknod(file.path().c_str(), S_IFREG, 0),
              SyscallFailsWithErrno(EEXIST));
  EXPECT_THAT(mknod(file.path().c_str(), S_IFIFO, 0),
              SyscallFailsWithErrno(EEXIST));
  EXPECT_THAT(mknod(slink.path().c_str(), S_IFREG, 0),
              SyscallFailsWithErrno(EEXIST));
  EXPECT_THAT(mknod(slink.path().c_str(), S_IFIFO, 0),
              SyscallFailsWithErrno(EEXIST));
}

TEST(MknodTest, Socket) {
  ASSERT_THAT(chdir(GetAbsoluteTestTmpdir().c_str()), SyscallSucceeds());

  auto filename = NewTempRelPath();

  ASSERT_THAT(mknod(filename.c_str(), S_IFSOCK | S_IRUSR | S_IWUSR, 0),
              SyscallSucceeds());

  int sk;
  ASSERT_THAT(sk = socket(AF_UNIX, SOCK_SEQPACKET, 0), SyscallSucceeds());
  FileDescriptor fd(sk);

  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  absl::SNPrintF(addr.sun_path, sizeof(addr.sun_path), "%s", filename.c_str());
  ASSERT_THAT(connect(sk, (struct sockaddr*)&addr, sizeof(addr)),
              SyscallFailsWithErrno(ECONNREFUSED));
  ASSERT_THAT(unlink(filename.c_str()), SyscallSucceeds());
}

TEST(MknodTest, MknodAtEmptyPath) {
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(dir.path(), O_RDONLY | O_DIRECTORY, 0666));
  EXPECT_THAT(mknodat(fd.get(), "", S_IFREG | 0777, 0),
              SyscallFailsWithErrno(ENOENT));
}

// Races create() against open(O_CREAT | extra_open_flags) on the same new name,
// for many names. create() makes a file of type created_type at the given
// path, and fails with errno exists_errno if the path exists. Exactly one of
// the two calls must create the file.
void RaceCreateWithOpenCreate(const std::function<int(const char*)>& create,
                              mode_t created_type, int exists_errno,
                              int extra_open_flags) {
  // The gVisor FUSE implementation cannot open FIFOs and socket files.
  SKIP_IF(absl::NullSafeStringView(getenv("GVISOR_FUSE_TEST")) == "TRUE");

  constexpr int kNames = 300;

  // Use relative paths, because an absolute path may be too long for a Unix
  // socket address.
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(chdir(dir.path().c_str()), SyscallSucceeds());
  auto restore_cwd = Cleanup([] {
    EXPECT_THAT(chdir(GetAbsoluteTestTmpdir().c_str()), SyscallSucceeds());
  });

  // A save after each system call makes the test much slower.
  const DisableSave disable_save;
  for (int i = 0; i < kNames; i++) {
    const std::string name = absl::StrFormat("f%d", i);
    std::atomic<bool> opener_ready(false);
    std::atomic<bool> start(false);
    int open_fd = -1;
    int open_errno = 0;
    ScopedThread opener([&] {
      opener_ready.store(true);
      while (!start.load()) {
      }
      open_fd = open(name.c_str(),
                     O_CREAT | O_WRONLY | O_NONBLOCK | extra_open_flags, 0644);
      open_errno = errno;
    });
    while (!opener_ready.load()) {
    }
    start.store(true);
    const int create_ret = create(name.c_str());
    const int create_errno = errno;
    opener.Join();
    FileDescriptor fd(open_fd);

    struct stat st;
    ASSERT_THAT(stat(name.c_str(), &st), SyscallSucceeds()) << name;
    if (create_ret == 0) {
      // open() found the file that create() made. With O_EXCL, that is an
      // error. Otherwise, opening a FIFO without a reader, or a socket file,
      // for writing fails with ENXIO.
      EXPECT_EQ(open_fd, -1) << name;
      EXPECT_EQ(open_errno, (extra_open_flags & O_EXCL) ? EEXIST : ENXIO)
          << name;
      EXPECT_EQ(st.st_mode & S_IFMT, created_type) << name;
    } else {
      // open() created a regular file before create() ran.
      EXPECT_EQ(create_errno, exists_errno) << name;
      EXPECT_GE(open_fd, 0) << name << ": errno " << open_errno;
      EXPECT_EQ(st.st_mode & S_IFMT, S_IFREG) << name;
    }
    ASSERT_THAT(unlink(name.c_str()), SyscallSucceeds()) << name;
  }
}

int Mkfifo(const char* path) { return mkfifo(path, 0644); }

// Binds a new Unix socket to path.
int BindUnixSocket(const char* path) {
  int sk = socket(AF_UNIX, SOCK_STREAM, 0);
  TEST_PCHECK(sk >= 0);
  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  absl::SNPrintF(addr.sun_path, sizeof(addr.sun_path), "%s", path);
  const int ret = bind(sk, (struct sockaddr*)&addr, sizeof(addr));
  const int bind_errno = errno;
  close(sk);
  errno = bind_errno;
  return ret;
}

TEST(MknodTest, FifoRacesWithOpenCreate) {
  RaceCreateWithOpenCreate(Mkfifo, S_IFIFO, EEXIST, 0);
}

TEST(MknodTest, FifoRacesWithOpenCreateExclusive) {
  RaceCreateWithOpenCreate(Mkfifo, S_IFIFO, EEXIST, O_EXCL);
}

TEST(MknodTest, SocketBindRacesWithOpenCreate) {
  RaceCreateWithOpenCreate(BindUnixSocket, S_IFSOCK, EADDRINUSE, 0);
}

TEST(MknodTest, SocketBindRacesWithOpenCreateExclusive) {
  RaceCreateWithOpenCreate(BindUnixSocket, S_IFSOCK, EADDRINUSE, O_EXCL);
}

#ifndef __Fuchsia__  // Fuchsia doesn't support caps.
TEST(MknodTest, CharacterDeviceOnGofer) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_MKNOD)));
  SKIP_IF(!IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));
  SKIP_IF(IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(IsGoferfs(GetAbsoluteTestTmpdir())));

  const std::string null_path = NewTempAbsPath();
  ASSERT_THAT(mknod(null_path.c_str(), S_IFCHR | 0666, makedev(1, 3)),
              SyscallSucceeds());

  struct stat st;
  ASSERT_THAT(stat(null_path.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISCHR(st.st_mode));
  EXPECT_EQ(st.st_rdev, makedev(1, 3));

  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(null_path, O_RDWR));
  constexpr char kData[] = "hello";
  EXPECT_THAT(WriteFd(fd.get(), kData, sizeof(kData) - 1),
              SyscallSucceedsWithValue(sizeof(kData) - 1));
  ASSERT_THAT(unlink(null_path.c_str()), SyscallSucceeds());

  // Opening an unregistered character device must fail with ENXIO.
  const std::string bogus_path = NewTempAbsPath();
  ASSERT_THAT(mknod(bogus_path.c_str(), S_IFCHR | 0666, makedev(1, 255)),
              SyscallSucceeds());
  EXPECT_THAT(open(bogus_path.c_str(), O_RDWR), SyscallFailsWithErrno(ENXIO));
  ASSERT_THAT(unlink(bogus_path.c_str()), SyscallSucceeds());

  // Dropping CAP_MKNOD must reject character device creation with EPERM.
  AutoCapability cap(CAP_MKNOD, false);
  EXPECT_THAT(mknod(null_path.c_str(), S_IFCHR | 0666, makedev(1, 3)),
              SyscallFailsWithErrno(EPERM));
}

TEST(MknodTest, CharacterDeviceOnGoferNoDev) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_MKNOD)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(!IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));
  SKIP_IF(IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(IsGoferfs(GetAbsoluteTestTmpdir())));

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const auto mnt = ASSERT_NO_ERRNO_AND_VALUE(
      Mount(dir.path(), dir.path(), "", MS_BIND, "", MNT_DETACH));
  ASSERT_THAT(
      mount("", dir.path().c_str(), "", MS_BIND | MS_REMOUNT | MS_NODEV, ""),
      SyscallSucceeds());

  const std::string dev = JoinPath(dir.path(), "null");
  ASSERT_THAT(mknod(dev.c_str(), S_IFCHR | 0666, makedev(1, 3)),
              SyscallSucceeds());
  // Metadata-only O_PATH open must still succeed on a nodev mount.
  const FileDescriptor opath_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(dev, O_PATH));
  struct stat st;
  ASSERT_THAT(fstat(opath_fd.get(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISCHR(st.st_mode));
  // Opening for I/O must fail with EACCES on a nodev mount.
  EXPECT_THAT(open(dev.c_str(), O_RDWR), SyscallFailsWithErrno(EACCES));
  ASSERT_THAT(unlink(dev.c_str()), SyscallSucceeds());
}

TEST(MknodTest, CharacterDeviceOnGoferSetgid) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_MKNOD)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_CHOWN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETGID)));
  SKIP_IF(!IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));
  SKIP_IF(IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(IsGoferfs(GetAbsoluteTestTmpdir())));

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(chown(dir.path().c_str(), 0, 0), SyscallSucceeds());
  ASSERT_THAT(chmod(dir.path().c_str(), S_ISGID | 0777), SyscallSucceeds());

  const std::string dev = JoinPath(dir.path(), "null");
  ScopedThread([&] {
    ASSERT_THAT(syscall(SYS_setresgid, -1, 42, -1), SyscallSucceeds());
    ASSERT_THAT(mknod(dev.c_str(), S_IFCHR | 0660, makedev(1, 3)),
                SyscallSucceeds());
  }).Join();

  struct stat st;
  ASSERT_THAT(stat(dev.c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_gid, 0);
  ASSERT_THAT(unlink(dev.c_str()), SyscallSucceeds());
}

TEST(MknodTest, CharacterDeviceOnGoferLinkAndRename) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_MKNOD)));
  SKIP_IF(!IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));
  SKIP_IF(IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(IsGoferfs(GetAbsoluteTestTmpdir())));

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string first = JoinPath(dir.path(), "first");
  const std::string second = JoinPath(dir.path(), "second");
  const std::string reg = JoinPath(dir.path(), "reg");

  ASSERT_THAT(mknod(first.c_str(), S_IFCHR | 0666, makedev(1, 3)),
              SyscallSucceeds());
  struct stat st_before;
  ASSERT_THAT(stat(first.c_str(), &st_before), SyscallSucceeds());
  usleep(20000);
  ASSERT_THAT(link(first.c_str(), second.c_str()), SyscallSucceeds());

  struct stat st;
  ASSERT_THAT(stat(first.c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_nlink, 2);
  EXPECT_TRUE(st.st_ctim.tv_sec > st_before.st_ctim.tv_sec ||
              (st.st_ctim.tv_sec == st_before.st_ctim.tv_sec &&
               st.st_ctim.tv_nsec > st_before.st_ctim.tv_nsec));

  // Ordinary rename between two hard links to the same inode is a no-op.
  ASSERT_THAT(rename(first.c_str(), second.c_str()), SyscallSucceeds());
  ASSERT_THAT(stat(first.c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_nlink, 2);
  ASSERT_THAT(stat(second.c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_nlink, 2);

  // Replacing one link with a regular file must decrement st_nlink.
  const FileDescriptor reg_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(reg, O_CREAT | O_RDWR, 0666));
  ASSERT_THAT(rename(reg.c_str(), second.c_str()), SyscallSucceeds());
  ASSERT_THAT(stat(first.c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_nlink, 1);

  // Holding an O_PATH fd across the last unlink must report st_nlink == 0.
  const FileDescriptor opath_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(first, O_PATH));
  ASSERT_THAT(unlink(first.c_str()), SyscallSucceeds());
  ASSERT_THAT(fstat(opath_fd.get(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_nlink, 0);
}

TEST(MknodTest, CharacterDeviceOnGoferRenameExchange) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_MKNOD)));
  SKIP_IF(!IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));
  SKIP_IF(IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(IsGoferfs(GetAbsoluteTestTmpdir())));

  constexpr unsigned int kRenameExchange = 1 << 1;
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string dev = JoinPath(dir.path(), "dev");
  const std::string reg = JoinPath(dir.path(), "reg");

  ASSERT_THAT(mknod(dev.c_str(), S_IFCHR | 0666, makedev(1, 3)),
              SyscallSucceeds());
  ASSERT_NO_ERRNO(CreateWithContents(reg, "payload", 0666));

  // Exchange with synthetic device as source and host-backed file as target.
  ASSERT_THAT(syscall(SYS_renameat2, AT_FDCWD, dev.c_str(), AT_FDCWD,
                      reg.c_str(), kRenameExchange),
              SyscallSucceeds());
  struct stat st;
  ASSERT_THAT(stat(reg.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISCHR(st.st_mode));
  EXPECT_EQ(st.st_rdev, makedev(1, 3));
  ASSERT_THAT(stat(dev.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISREG(st.st_mode));
  EXPECT_THAT(GetContents(dev), IsPosixErrorOkAndHolds("payload"));

  // Exchange back with host-backed file as source and synthetic device as
  // target.
  ASSERT_THAT(syscall(SYS_renameat2, AT_FDCWD, dev.c_str(), AT_FDCWD,
                      reg.c_str(), kRenameExchange),
              SyscallSucceeds());
  ASSERT_THAT(stat(dev.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISCHR(st.st_mode));
  EXPECT_EQ(st.st_rdev, makedev(1, 3));
  ASSERT_THAT(stat(reg.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISREG(st.st_mode));
  EXPECT_THAT(GetContents(reg), IsPosixErrorOkAndHolds("payload"));
}

TEST(MknodTest, CharacterDeviceOnOverlayNoDev) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_MKNOD)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(!IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));
  SKIP_IF(IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(IsGoferfs(GetAbsoluteTestTmpdir())));

  const TempPath lower = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath upper = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath work = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath merged = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  const std::string opts =
      absl::StrFormat("lowerdir=%s,upperdir=%s,workdir=%s", lower.path(),
                      upper.path(), work.path());
  const auto mnt = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("overlay", merged.path(), "overlay", MS_NODEV, opts, MNT_DETACH));

  const std::string dev = JoinPath(merged.path(), "null");
  ASSERT_THAT(mknod(dev.c_str(), S_IFCHR | 0666, makedev(1, 3)),
              SyscallSucceeds());
  // Metadata-only O_PATH open must still succeed on a nodev overlay mount.
  const FileDescriptor opath_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(dev, O_PATH));
  struct stat st;
  ASSERT_THAT(fstat(opath_fd.get(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISCHR(st.st_mode));
  // I/O open must fail with EACCES on the nodev overlay mount even though the
  // gofer upper mount does not have MS_NODEV.
  EXPECT_THAT(open(dev.c_str(), O_RDWR), SyscallFailsWithErrno(EACCES));
  ASSERT_THAT(unlink(dev.c_str()), SyscallSucceeds());
}
#endif  // __Fuchsia__

}  // namespace

}  // namespace testing
}  // namespace gvisor
