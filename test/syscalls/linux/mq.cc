// Copyright 2021 The gVisor Authors.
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
#include <linux/capability.h>
#include <mqueue.h>
#include <sched.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/poll.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <ostream>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/flags/flag.h"
#include "absl/strings/str_format.h"
#include "test/util/capability_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/mount_util.h"
#include "test/util/posix_error.h"
#include "test/util/rlimit_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

#define NAME_MAX 255

ABSL_FLAG(int32_t, scratch_uid, 65534, "scratch UID");

namespace gvisor {
namespace testing {
namespace {

using ::testing::ElementsAre;
using ::testing::Gt;
using ::testing::IsEmpty;
using ::testing::UnorderedElementsAre;

struct InotifyEvent {
  int wd;
  uint32_t mask;
  std::string name;

  bool operator==(const InotifyEvent& other) const {
    return wd == other.wd && mask == other.mask && name == other.name;
  }
};

void PrintTo(const InotifyEvent& ev, std::ostream* os) {
  *os << absl::StrFormat("{wd=%d, mask=0x%x, name=%s}", ev.wd, ev.mask,
                         ev.name);
}

PosixErrorOr<std::vector<InotifyEvent>> ReadInotifyEvents(int fd) {
  std::vector<InotifyEvent> events;
  alignas(struct inotify_event) char buf[4096];
  for (;;) {
    ssize_t n = RetryEINTR(read)(fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EAGAIN) {
        return events;
      }
      return PosixError(errno, "read(inotify)");
    }
    if (n == 0) {
      return events;
    }
    for (const char* p = buf; p < buf + n;) {
      const auto* ev = reinterpret_cast<const struct inotify_event*>(p);
      std::string name;
      if (ev->len > 0) {
        name = std::string(ev->name);
      }
      events.push_back(InotifyEvent{ev->wd, ev->mask, name});
      p += sizeof(*ev) + ev->len;
    }
  }
}

// PosixQueue is a RAII class used to automatically clean POSIX message queues.
class PosixQueue {
 public:
  PosixQueue(mqd_t fd, std::string name) : fd_(fd), name_(std::string(name)) {}
  PosixQueue(const PosixQueue&) = delete;
  PosixQueue& operator=(const PosixQueue&) = delete;

  // Move constructor.
  PosixQueue(PosixQueue&& q) {
    fd_ = q.fd_;
    name_ = q.name_;
    // Call PosixQueue::release, to prevent the object being released from
    // unlinking the underlying queue.
    q.release();
  }

  ~PosixQueue() {
    if (fd_ != -1) {
      EXPECT_THAT(mq_close(fd_), SyscallSucceeds());
      EXPECT_THAT(mq_unlink(name_.c_str()), SyscallSucceeds());
    }
  }

  mqd_t fd() { return fd_; }

  const char* name() { return name_.c_str(); }

  mqd_t release() {
    mqd_t old = fd_;
    fd_ = -1;
    return old;
  }

 private:
  mqd_t fd_;
  std::string name_;
};

// MqOpen wraps mq_open(3) using a given name.
PosixErrorOr<PosixQueue> MqOpen(std::string name, int oflag) {
  mqd_t fd = mq_open(name.c_str(), oflag);
  if (fd == -1) {
    return PosixError(errno, absl::StrFormat("mq_open(%s, %d)", name, oflag));
  }
  return PosixQueue(fd, name);
}

// MqOpen wraps mq_open(3) using a given name.
PosixErrorOr<PosixQueue> MqOpen(int oflag, mode_t mode, struct mq_attr* attr) {
  auto name = "/" + NextTempBasename();
  mqd_t fd = mq_open(name.c_str(), oflag, mode, attr);
  if (fd == -1) {
    return PosixError(errno, absl::StrFormat("mq_open(%d)", oflag));
  }
  return PosixQueue(fd, name);
}

// MqOpen wraps mq_open(3) using a generated name.
PosixErrorOr<PosixQueue> MqOpen(std::string name, int oflag, mode_t mode,
                                struct mq_attr* attr) {
  mqd_t fd = mq_open(name.c_str(), oflag, mode, attr);
  if (fd == -1) {
    return PosixError(errno, absl::StrFormat("mq_open(%d)", oflag));
  }
  return PosixQueue(fd, name);
}

// MqUnlink wraps mq_unlink(2).
PosixError MqUnlink(std::string name) {
  int err = mq_unlink(name.c_str());
  if (err == -1) {
    return PosixError(errno, absl::StrFormat("mq_unlink(%s)", name.c_str()));
  }
  return NoError();
}

// MqClose wraps mq_close(2).
PosixError MqClose(mqd_t fd) {
  int err = mq_close(fd);
  if (err == -1) {
    return PosixError(errno, absl::StrFormat("mq_close(%d)", fd));
  }
  return NoError();
}

// Test simple opening and closing of a message queue.
TEST(MqTest, Open) {
  ASSERT_NO_ERRNO(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));
}

TEST(MqTest, ModeWithFileType) {
  // S_IFIFO should be ignored.
  ASSERT_NO_ERRNO(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777 | S_IFIFO, nullptr));
}

// Test mq_open(2) after mq_unlink(2).
TEST(MqTest, OpenAfterUnlink) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  ASSERT_NO_ERRNO(MqUnlink(queue.name()));
  EXPECT_THAT(MqOpen(queue.name(), O_RDWR), PosixErrorIs(ENOENT));
  ASSERT_NO_ERRNO(MqClose(queue.release()));
}

// Test using invalid args with mq_open.
TEST(MqTest, OpenInvalidArgs) {
  // Name must start with a slash.
  EXPECT_THAT(MqOpen("test", O_RDWR), PosixErrorIs(EINVAL));

  // Name can't contain more that one slash.
  EXPECT_THAT(MqOpen("/test/name", O_RDWR), PosixErrorIs(EACCES));

  // Both "." and ".." can't be used as queue names.
  EXPECT_THAT(MqOpen(".", O_RDWR), PosixErrorIs(EINVAL));
  EXPECT_THAT(MqOpen("..", O_RDWR), PosixErrorIs(EINVAL));

  // mq_attr's mq_maxmsg and mq_msgsize must be > 0.
  struct mq_attr attr;
  attr.mq_maxmsg = -1;
  attr.mq_msgsize = 10;

  EXPECT_THAT(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, &attr),
              PosixErrorIs(EINVAL));

  attr.mq_maxmsg = 10;
  attr.mq_msgsize = -1;

  EXPECT_THAT(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, &attr),
              PosixErrorIs(EINVAL));

  // Names should be shorter than NAME_MAX.
  char max[NAME_MAX + 3];
  max[0] = '/';
  for (size_t i = 1; i < NAME_MAX + 2; i++) {
    max[i] = 'a';
  }
  max[NAME_MAX + 2] = '\0';

  EXPECT_THAT(MqOpen(std::string(max), O_RDWR | O_CREAT | O_EXCL, 0777, &attr),
              PosixErrorIs(ENAMETOOLONG));
}

// Test creating a queue that already exists.
TEST(MqTest, CreateAlreadyExists) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  EXPECT_THAT(MqOpen(queue.name(), O_RDWR | O_CREAT | O_EXCL, 0777, nullptr),
              PosixErrorIs(EEXIST));
}

// Test opening a queue that doesn't exists.
TEST(MqTest, NoQueueExists) {
  // Choose a name to pass that's unlikely to exist if the test is run locally.
  EXPECT_THAT(MqOpen("/gvisor-mq-test-nonexistent-queue", O_RDWR),
              PosixErrorIs(ENOENT));
}

TEST(MqTest, UnlinkOtherUserQueue) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0600, nullptr));

  // Change only this thread's credentials so the owner can clean up afterward.
  ScopedThread([&] {
    AutoCapability fowner(CAP_FOWNER, false);
    ASSERT_THAT(
        syscall(SYS_setresuid, -1, absl::GetFlag(FLAGS_scratch_uid), -1),
        SyscallSucceeds());
    EXPECT_THAT(MqUnlink(queue.name()), PosixErrorIs(EACCES));
  });
}

// Test trying to re-open a queue with invalid permissions.
TEST(MqTest, OpenNoAccess) {
  AutoCapability dacOverride(CAP_DAC_OVERRIDE, false);
  AutoCapability dacReadSearch(CAP_DAC_READ_SEARCH, false);
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0000, nullptr));

  EXPECT_THAT(MqOpen(queue.name(), O_RDONLY), PosixErrorIs(EACCES));
  EXPECT_THAT(MqOpen(queue.name(), O_WRONLY), PosixErrorIs(EACCES));
  EXPECT_THAT(MqOpen(queue.name(), O_RDWR), PosixErrorIs(EACCES));
}

TEST(MqTest, OpenWithDacOverride) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_DAC_OVERRIDE)));
  AutoCapability dacReadSearch(CAP_DAC_READ_SEARCH, false);
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0000, nullptr));

  for (int mode : {O_RDONLY, O_WRONLY, O_RDWR}) {
    FileDescriptor fd(mq_open(queue.name(), mode));
    ASSERT_THAT(fd.get(), SyscallSucceeds());
  }
}

TEST(MqTest, OpenWithDacReadSearch) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_DAC_READ_SEARCH)));
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0000, nullptr));
  AutoCapability dacOverride(CAP_DAC_OVERRIDE, false);

  FileDescriptor fd(mq_open(queue.name(), O_RDONLY));
  ASSERT_THAT(fd.get(), SyscallSucceeds());
  for (int mode : {O_WRONLY, O_RDWR}) {
    FileDescriptor write_fd(mq_open(queue.name(), mode));
    EXPECT_THAT(write_fd.get(), SyscallFailsWithErrno(EACCES));
  }
}

// Test trying to re-open a read-only queue for write.
TEST(MqTest, OpenReadAccess) {
  AutoCapability dacOverride(CAP_DAC_OVERRIDE, false);
  AutoCapability dacReadSearch(CAP_DAC_READ_SEARCH, false);
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0400, nullptr));

  EXPECT_THAT(MqOpen(queue.name(), O_WRONLY), PosixErrorIs(EACCES));
  EXPECT_NO_ERRNO(MqOpen(queue.name(), O_RDONLY));
  queue.release();
}

// Test trying to re-open a write-only queue for read.
TEST(MqTest, OpenWriteAccess) {
  AutoCapability dacOverride(CAP_DAC_OVERRIDE, false);
  AutoCapability dacReadSearch(CAP_DAC_READ_SEARCH, false);
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0200, nullptr));

  EXPECT_THAT(MqOpen(queue.name(), O_RDONLY), PosixErrorIs(EACCES));
  EXPECT_NO_ERRNO(MqOpen(queue.name(), O_WRONLY));
  queue.release();
}

// Test changing IPC namespace.
TEST(MqTest, ChangeIpcNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // When changing IPC namespaces, Linux doesn't invalidate or close the
  // previously opened file descriptions and allows operations to be performed
  // on them normally, until they're closed.
  //
  // To test this we create a new queue, use unshare(CLONE_NEWIPC) to change
  // into a new IPC namespace, and trying performing a read(2) on the queue.
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  // As mq_unlink(2) uses queue's name, it should fail after changing IPC
  // namespace. To clean the queue, we should unlink it now, this should not
  // cause a problem, as the queue persists until the last mq_close(2).
  ASSERT_NO_ERRNO(MqUnlink(queue.name()));

  ASSERT_THAT(unshare(CLONE_NEWIPC), SyscallSucceeds());

  const size_t msgSize = 60;
  char queueRead[msgSize];
  ASSERT_THAT(read(queue.fd(), &queueRead[0], msgSize - 1), SyscallSucceeds());

  ASSERT_NO_ERRNO(MqClose(queue.release()));

  // Unlinking should fail now after changing IPC namespace.
  EXPECT_THAT(MqUnlink(queue.name()), PosixErrorIs(ENOENT));
}

// Test mounting the mqueue filesystem.
TEST(MqTest, Mount) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_NO_ERRNO(Mount("none", dir.path(), "mqueue", 0, "", 0));
}

// Test mounting the mqueue filesystem to several places.
TEST(MqTest, MountSeveral) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  constexpr int numMounts = 3;

  // mountDirs should outlive mountCUs and queue so that its destructor succeeds
  // in unlinking the mountpoints and does not interfere with queue destruction.
  testing::TempPath mountDirs[numMounts];
  testing::Cleanup mountCUs[numMounts];
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  for (int i = 0; i < numMounts; ++i) {
    mountDirs[i] = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    mountCUs[i] = ASSERT_NO_ERRNO_AND_VALUE(
        Mount("none", mountDirs[i].path(), "mqueue", 0, "", 0));
  }

  // Ensure that queue is visible from all mounts.
  for (int i = 0; i < numMounts; ++i) {
    ASSERT_NO_ERRNO(Stat(JoinPath(mountDirs[i].path(), queue.name())));
  }
}

// Test mounting mqueue and opening a queue as normal file.
TEST(MqTest, OpenAsFile) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mnt =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("none", dir.path(), "mqueue", 0, "", 0));

  // Open queue using open(2).
  auto fd = ASSERT_NO_ERRNO_AND_VALUE(
      Open(JoinPath(dir.path(), queue.name()), O_RDONLY));

  const size_t msgSize = 60;
  char queueRead[msgSize];
  queueRead[msgSize - 1] = '\0';

  ASSERT_THAT(read(fd.get(), &queueRead[0], msgSize - 1), SyscallSucceeds());

  std::string want(
      "QSIZE:0          NOTIFY:0     SIGNO:0     NOTIFY_PID:0     ");
  std::string got(queueRead);
  EXPECT_EQ(got, want);
}

// Test removing a queue using unlink(2).
TEST(MqTest, UnlinkAsFile) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mnt =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("none", dir.path(), "mqueue", 0, "", 0));

  ASSERT_NO_ERRNO(
      UnlinkAt(FileDescriptor(), JoinPath(dir.path(), queue.name()), 0));

  // Trying to unlink again should fail.
  EXPECT_THAT(MqUnlink(queue.name()), PosixErrorIs(ENOENT));
  queue.release();
}

// Test that mq_unlink(2) removes the queue file from a mounted mqueue
// filesystem, and that a new queue with the same name replaces it.
TEST(MqTest, MqUnlinkRemovesFile) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mnt =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("none", dir.path(), "mqueue", 0, "", 0));

  const std::string name = "/" + NextTempBasename();
  const std::string path = JoinPath(dir.path(), name);

  PosixQueue queue1 = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(name, O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));
  const struct stat stat1 = ASSERT_NO_ERRNO_AND_VALUE(Stat(path));
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY));
  ASSERT_NO_ERRNO(MqClose(queue1.release()));
  ASSERT_NO_ERRNO(MqUnlink(name));
  EXPECT_THAT(Stat(path), PosixErrorIs(ENOENT));

  // A file descriptor that open(2) returned stays usable after mq_unlink(2).
  char buf[64];
  EXPECT_THAT(read(fd.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(Gt(0)));

  PosixQueue queue2 = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(name, O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));
  const struct stat stat2 = ASSERT_NO_ERRNO_AND_VALUE(Stat(path));
  EXPECT_NE(stat1.st_ino, stat2.st_ino);

  // unlink(2) of the file removes the new queue.
  ASSERT_NO_ERRNO(UnlinkAt(FileDescriptor(), path, 0));
  EXPECT_THAT(MqUnlink(name), PosixErrorIs(ENOENT));
  ASSERT_NO_ERRNO(MqClose(queue2.release()));
}

// Test that mq_unlink(2) fails with EBUSY if the queue file is a mount point,
// and that it does not change the queue or the mount.
TEST(MqTest, MqUnlinkMountPoint) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mnt =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("none", dir.path(), "mqueue", 0, "", 0));

  const std::string name = "/" + NextTempBasename();
  const std::string path = JoinPath(dir.path(), name);

  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(name, O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));
  auto const file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const struct stat file_stat = ASSERT_NO_ERRNO_AND_VALUE(Stat(file.path()));
  {
    auto const bind =
        ASSERT_NO_ERRNO_AND_VALUE(Mount(file.path(), path, "", MS_BIND, "", 0));
    EXPECT_THAT(MqUnlink(name), PosixErrorIs(EBUSY));

    // The queue and the bind mount stay.
    PosixQueue queue2 = ASSERT_NO_ERRNO_AND_VALUE(MqOpen(name, O_RDWR));
    ASSERT_NO_ERRNO(MqClose(queue2.release()));
    const struct stat path_stat = ASSERT_NO_ERRNO_AND_VALUE(Stat(path));
    EXPECT_EQ(path_stat.st_dev, file_stat.st_dev);
    EXPECT_EQ(path_stat.st_ino, file_stat.st_ino);
  }

  // After umount(2), mq_unlink(2) removes the queue and its file.
  ASSERT_NO_ERRNO(MqClose(queue.release()));
  ASSERT_NO_ERRNO(MqUnlink(name));
  EXPECT_THAT(Stat(path), PosixErrorIs(ENOENT));
}

// Test that unlinking a queue keeps an inotify watch on the queue file alive
// while any queue descriptor or file descriptor remains open, and tears the
// watch down on final close.
TEST(MqTest, MqUnlinkPreservesWatchWhileOpen) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mnt =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("none", dir.path(), "mqueue", 0, "", 0));

  // mq_unlink(2) with a live mq_open(2) descriptor.
  {
    const std::string base = NextTempBasename();
    const std::string name = "/" + base;
    const std::string path = JoinPath(dir.path(), name);

    PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
        MqOpen(name, O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));
    FileDescriptor ifd(inotify_init1(IN_NONBLOCK));
    ASSERT_THAT(ifd.get(), SyscallSucceeds());
    int dir_wd =
        inotify_add_watch(ifd.get(), dir.path().c_str(), IN_ALL_EVENTS);
    ASSERT_THAT(dir_wd, SyscallSucceeds());
    int wd = inotify_add_watch(ifd.get(), path.c_str(), IN_ALL_EVENTS);
    ASSERT_THAT(wd, SyscallSucceeds());

    // A failed exclusive mq_open(2) must not emit inotify events.
    EXPECT_THAT(MqOpen(name, O_RDWR | O_CREAT | O_EXCL, 0777, nullptr),
                PosixErrorIs(EEXIST));
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
                IsEmpty());

    ASSERT_NO_ERRNO(MqUnlink(name));
    EXPECT_THAT(Stat(path), PosixErrorIs(ENOENT));
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
                UnorderedElementsAre(InotifyEvent{wd, IN_ATTRIB, ""},
                                     InotifyEvent{dir_wd, IN_DELETE, base}));

    ASSERT_NO_ERRNO(MqClose(queue.release()));
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
                ElementsAre(InotifyEvent{dir_wd, IN_CLOSE_WRITE, base},
                            InotifyEvent{wd, IN_CLOSE_WRITE, ""},
                            InotifyEvent{wd, IN_DELETE_SELF, ""},
                            InotifyEvent{wd, IN_IGNORED, ""}));
  }

  // mq_unlink(2) with both an mq_open(2) descriptor and an open(2) fd.
  {
    const std::string name = "/" + NextTempBasename();
    const std::string path = JoinPath(dir.path(), name);

    PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
        MqOpen(name, O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));
    FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY));
    FileDescriptor ifd(inotify_init1(IN_NONBLOCK));
    ASSERT_THAT(ifd.get(), SyscallSucceeds());
    int wd = inotify_add_watch(ifd.get(), path.c_str(), IN_ALL_EVENTS);
    ASSERT_THAT(wd, SyscallSucceeds());

    ASSERT_NO_ERRNO(MqUnlink(name));
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
                ElementsAre(InotifyEvent{wd, IN_ATTRIB, ""}));

    ASSERT_NO_ERRNO(MqClose(queue.release()));
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
                ElementsAre(InotifyEvent{wd, IN_CLOSE_WRITE, ""}));

    fd.reset();
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
                ElementsAre(InotifyEvent{wd, IN_CLOSE_NOWRITE, ""},
                            InotifyEvent{wd, IN_DELETE_SELF, ""},
                            InotifyEvent{wd, IN_IGNORED, ""}));
  }

  // mq_unlink(2) with both an open(2) fd and an mq_open(2) descriptor, closing
  // the open(2) fd first.
  {
    const std::string name = "/" + NextTempBasename();
    const std::string path = JoinPath(dir.path(), name);

    PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
        MqOpen(name, O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));
    FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY));
    FileDescriptor ifd(inotify_init1(IN_NONBLOCK));
    ASSERT_THAT(ifd.get(), SyscallSucceeds());
    int wd = inotify_add_watch(ifd.get(), path.c_str(), IN_ALL_EVENTS);
    ASSERT_THAT(wd, SyscallSucceeds());

    ASSERT_NO_ERRNO(MqUnlink(name));
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
                ElementsAre(InotifyEvent{wd, IN_ATTRIB, ""}));

    fd.reset();
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
                ElementsAre(InotifyEvent{wd, IN_CLOSE_NOWRITE, ""}));

    ASSERT_NO_ERRNO(MqClose(queue.release()));
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
                ElementsAre(InotifyEvent{wd, IN_CLOSE_WRITE, ""},
                            InotifyEvent{wd, IN_DELETE_SELF, ""},
                            InotifyEvent{wd, IN_IGNORED, ""}));
  }

  // unlink(2) on the queue file with a live mq_open(2) descriptor.
  {
    const std::string name = "/" + NextTempBasename();
    const std::string path = JoinPath(dir.path(), name);

    PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
        MqOpen(name, O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));
    FileDescriptor ifd(inotify_init1(IN_NONBLOCK));
    ASSERT_THAT(ifd.get(), SyscallSucceeds());
    int wd = inotify_add_watch(ifd.get(), path.c_str(), IN_ALL_EVENTS);
    ASSERT_THAT(wd, SyscallSucceeds());

    ASSERT_NO_ERRNO(UnlinkAt(FileDescriptor(), path, 0));
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
                ElementsAre(InotifyEvent{wd, IN_ATTRIB, ""}));

    ASSERT_NO_ERRNO(MqClose(queue.release()));
    EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
                ElementsAre(InotifyEvent{wd, IN_CLOSE_WRITE, ""},
                            InotifyEvent{wd, IN_DELETE_SELF, ""},
                            InotifyEvent{wd, IN_IGNORED, ""}));
  }
}

// Test that mq_unlink(2) tears down an inotify watch on the queue file when no
// descriptor is open on the queue.
TEST(MqTest, MqUnlinkRemovesWatchWhenClosed) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mnt =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("none", dir.path(), "mqueue", 0, "", 0));

  const std::string name = "/" + NextTempBasename();
  const std::string path = JoinPath(dir.path(), name);

  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(name, O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));
  ASSERT_NO_ERRNO(MqClose(queue.release()));

  FileDescriptor ifd(inotify_init1(IN_NONBLOCK));
  ASSERT_THAT(ifd.get(), SyscallSucceeds());
  int wd = inotify_add_watch(ifd.get(), path.c_str(), IN_ALL_EVENTS);
  ASSERT_THAT(wd, SyscallSucceeds());

  ASSERT_NO_ERRNO(MqUnlink(name));
  EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
              ElementsAre(InotifyEvent{wd, IN_ATTRIB, ""},
                          InotifyEvent{wd, IN_DELETE_SELF, ""},
                          InotifyEvent{wd, IN_IGNORED, ""}));
}

// Test that mq_open(2) of an existing queue that fails with EMFILE emits no
// inotify events, while closing an installed descriptor still does.
TEST(MqTest, OpenEMFILEEmitsNoEvents) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mnt =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("none", dir.path(), "mqueue", 0, "", 0));

  const std::string base = NextTempBasename();
  const std::string name = "/" + base;
  const std::string path = JoinPath(dir.path(), name);

  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(name, O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));
  FileDescriptor ifd(inotify_init1(IN_NONBLOCK));
  ASSERT_THAT(ifd.get(), SyscallSucceeds());
  int dir_wd = inotify_add_watch(ifd.get(), dir.path().c_str(), IN_ALL_EVENTS);
  ASSERT_THAT(dir_wd, SyscallSucceeds());
  int wd = inotify_add_watch(ifd.get(), path.c_str(), IN_ALL_EVENTS);
  ASSERT_THAT(wd, SyscallSucceeds());

  // Limit the FD table to the FDs below the lowest free FD.
  FileDescriptor probe = ASSERT_NO_ERRNO_AND_VALUE(ifd.Dup());
  const int next_fd = probe.get();
  probe.reset();
  {
    Cleanup reset_limit = ASSERT_NO_ERRNO_AND_VALUE(
        ScopedSetSoftRlimit(RLIMIT_NOFILE, static_cast<rlim_t>(next_fd)));
    for (int oflag : {O_RDWR, O_RDWR | O_CREAT}) {
      EXPECT_THAT(mq_open(name.c_str(), oflag, 0777, nullptr),
                  SyscallFailsWithErrno(EMFILE));
    }
  }
  EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
              IsEmpty());

  // Closing an installed descriptor emits a close event. Whether a successful
  // mq_open(2) emits IN_OPEN events depends on the kernel version, so drain
  // its events before the close.
  PosixQueue queue2 = ASSERT_NO_ERRNO_AND_VALUE(MqOpen(name, O_RDWR));
  ASSERT_NO_ERRNO(ReadInotifyEvents(ifd.get()));
  ASSERT_NO_ERRNO(MqClose(queue2.release()));
  EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadInotifyEvents(ifd.get())),
              ElementsAre(InotifyEvent{dir_wd, IN_CLOSE_WRITE, base},
                          InotifyEvent{wd, IN_CLOSE_WRITE, ""}));
}

// Test read(2) from an empty queue.
TEST(MqTest, ReadEmpty) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  const size_t msgSize = 60;
  char queueRead[msgSize];
  queueRead[msgSize - 1] = '\0';

  ASSERT_THAT(read(queue.fd(), &queueRead[0], msgSize - 1), SyscallSucceeds());

  std::string want(
      "QSIZE:0          NOTIFY:0     SIGNO:0     NOTIFY_PID:0     ");
  std::string got(queueRead);
  EXPECT_EQ(got, want);
}

// Test poll(2) on an empty queue.
TEST(MqTest, PollEmpty) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  struct pollfd pfd;
  pfd.fd = queue.fd();
  pfd.events = POLLOUT | POLLIN | POLLRDNORM | POLLWRNORM;

  ASSERT_THAT(poll(&pfd, 1, -1), SyscallSucceeds());
  ASSERT_EQ(pfd.revents, POLLOUT | POLLWRNORM);
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
