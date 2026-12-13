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
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <limits>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/memory_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {
namespace {

constexpr char kDevice[] = "/dev/kmsg";
constexpr char kProcKmsg[] = "/proc/kmsg";
constexpr char kDmesgRestrict[] = "/proc/sys/kernel/dmesg_restrict";
constexpr char kDevkmsgMode[] = "/proc/sys/kernel/printk_devkmsg";
constexpr char kPrintk[] = "/proc/sys/kernel/printk";
constexpr int kRead = 2;
constexpr int kReadAll = 3;
constexpr int kReadClear = 4;
constexpr int kClear = 5;
constexpr int kConsoleOff = 6;
constexpr int kConsoleOn = 7;
constexpr int kSizeUnread = 9;
constexpr int kSizeBuffer = 10;
constexpr off_t kMaxOffset = std::numeric_limits<off_t>::max();
constexpr int kRwfAppend = 0x10;
constexpr int kRwfNoAppend = 0x20;
constexpr int kRwfDontCache = 0x80;
constexpr int kRwfNoSignal = 0x100;

PosixErrorOr<std::string> ReadMarker(int fd, const std::string& marker) {
  for (int i = 0; i < 1024; ++i) {
    char line[8192];
    const ssize_t n = read(fd, line, sizeof(line));
    if (n < 0) {
      return PosixError(errno, "reading /dev/kmsg for " + marker);
    }
    std::string record(line, n);
    if (record.find(marker) != std::string::npos) {
      return record;
    }
  }
  return PosixError(ENOENT, "marker missing from /dev/kmsg: " + marker);
}

class KmsgTest : public ::testing::Test {
 protected:
  void SetUp() override {
    SKIP_IF(!IsRunningOnGvisor());
    reader_ = ASSERT_NO_ERRNO_AND_VALUE(
        Open(kDevice, O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    writer_ = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevice, O_WRONLY | O_CLOEXEC));
  }

  FileDescriptor reader_;
  FileDescriptor writer_;
};

TEST_F(KmsgTest, WriteNotifiesEpollAndPreservesIndependentCursors) {
  const FileDescriptor second =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kDevice, O_RDONLY | O_NONBLOCK));
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  ASSERT_THAT(lseek(second.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));

  FileDescriptor epoll(epoll_create1(EPOLL_CLOEXEC));
  ASSERT_THAT(epoll.get(), SyscallSucceeds());
  struct epoll_event event = {};
  event.events = EPOLLIN;
  event.data.u32 = 17;
  ASSERT_THAT(epoll_ctl(epoll.get(), EPOLL_CTL_ADD, reader_.get(), &event),
              SyscallSucceeds());

  const std::string marker = "gvisor-kmsg-marker-" + std::to_string(getpid());
  const std::string payload = "<2>" + marker + "\tend\nnext line\n";
  ASSERT_THAT(write(writer_.get(), payload.data(), payload.size()),
              SyscallSucceedsWithValue(payload.size()));
  MaybeSave();
  ASSERT_THAT(epoll_wait(epoll.get(), &event, 1, 1000),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(event.data.u32, 17);
  EXPECT_NE(event.events & EPOLLIN, 0);

  const std::string record =
      ASSERT_NO_ERRNO_AND_VALUE(ReadMarker(reader_.get(), marker));
  EXPECT_THAT(record, ::testing::StartsWith("10,"));
  EXPECT_THAT(record,
              ::testing::EndsWith(";" + marker + "\\x09end\\x0anext line\n"));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(ReadMarker(second.get(), marker)), record);
}

TEST_F(KmsgTest, RejectsInvalidSeeksAndSmallReadBuffer) {
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  EXPECT_THAT(lseek(reader_.get(), 1, SEEK_SET), SyscallFailsWithErrno(ESPIPE));
  EXPECT_THAT(lseek(reader_.get(), 0, SEEK_CUR), SyscallFailsWithErrno(EINVAL));
  char byte;
  EXPECT_THAT(read(reader_.get(), &byte, 1), SyscallFailsWithErrno(EAGAIN));
  ASSERT_THAT(write(writer_.get(), "kmsg short read\n", 16),
              SyscallSucceedsWithValue(16));
  EXPECT_THAT(read(reader_.get(), &byte, 1), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(read(reader_.get(), &byte, 1), SyscallFailsWithErrno(EAGAIN));
}

TEST_F(KmsgTest, SpliceChecksPipeBeforeConsumingRecord) {
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  FileDescriptor r(fds[0]);
  const FileDescriptor w(fds[1]);
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  constexpr char marker[] = "gvisor-kmsg-pipe\n";
  ASSERT_THAT(write(writer_.get(), marker, sizeof(marker) - 1),
              SyscallSucceedsWithValue(sizeof(marker) - 1));
  const int size = fcntl(w.get(), F_GETPIPE_SZ);
  ASSERT_GT(size, 0);
  std::string data(size, 'x');
  ASSERT_THAT(write(w.get(), data.data(), data.size()),
              SyscallSucceedsWithValue(size));
  EXPECT_THAT(splice(reader_.get(), nullptr, w.get(), nullptr, 4096, 0),
              SyscallFailsWithErrno(EAGAIN));
  ASSERT_THAT(read(r.get(), data.data(), data.size()),
              SyscallSucceedsWithValue(size));
  r.reset();
  EXPECT_THAT(splice(reader_.get(), nullptr, w.get(), nullptr, 4096, 0),
              SyscallFailsWithErrno(EPIPE));
  ASSERT_NO_ERRNO(ReadMarker(reader_.get(), marker));
}

TEST_F(KmsgTest, SpliceAndSendfileLeaveLogCursorsAndSourcesIntact) {
  int fds[2];
  ASSERT_THAT(pipe2(fds, O_NONBLOCK), SyscallSucceeds());
  const FileDescriptor r(fds[0]);
  const FileDescriptor w(fds[1]);
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  constexpr char marker[] = "gvisor-kmsg-splice\n";
  ASSERT_THAT(write(writer_.get(), marker, sizeof(marker) - 1),
              SyscallSucceedsWithValue(sizeof(marker) - 1));
  auto check_source = [&](int fd) {
    EXPECT_THAT(splice(fd, nullptr, w.get(), nullptr, 4096, 0),
                SyscallFailsWithErrno(EINVAL));
    EXPECT_THAT(sendfile(w.get(), fd, nullptr, 1),
                SyscallFailsWithErrno(EINVAL));
  };
  check_source(reader_.get());
  if (ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYSLOG))) {
    const FileDescriptor stream =
        ASSERT_NO_ERRNO_AND_VALUE(Open(kProcKmsg, O_RDONLY | O_NONBLOCK));
    const long unread = syscall(SYS_syslog, kSizeUnread, nullptr, 0);
    ASSERT_GT(unread, 0);
    check_source(stream.get());
    EXPECT_THAT(syscall(SYS_syslog, kSizeUnread, nullptr, 0),
                SyscallSucceedsWithValue(unread));
  }
  ASSERT_NO_ERRNO(ReadMarker(reader_.get(), marker));

  ASSERT_THAT(write(w.get(), "x\n", 2), SyscallSucceedsWithValue(2));
  EXPECT_THAT(splice(r.get(), nullptr, writer_.get(), nullptr, 2, 0),
              SyscallFailsWithErrno(EINVAL));
  char buf[4096];
  EXPECT_THAT(read(r.get(), buf, sizeof(buf)), SyscallSucceedsWithValue(2));
  const FileDescriptor file(syscall(SYS_memfd_create, "kmsg", 0));
  ASSERT_THAT(file.get(), SyscallSucceeds());
  ASSERT_THAT(write(file.get(), "y\n", 2), SyscallSucceedsWithValue(2));
  EXPECT_THAT(sendfile(writer_.get(), file.get(), nullptr, 1),
              SyscallSucceedsWithValue(0));
  ASSERT_THAT(lseek(file.get(), 0, SEEK_SET), SyscallSucceedsWithValue(0));
  EXPECT_THAT(sendfile(writer_.get(), file.get(), nullptr, 0),
              SyscallSucceedsWithValue(0));
  off_t offset = 2;
  EXPECT_THAT(sendfile(writer_.get(), file.get(), &offset, 1),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(offset, 2);
  EXPECT_THAT(sendfile(writer_.get(), file.get(), nullptr, 2),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(lseek(file.get(), 0, SEEK_CUR), SyscallSucceedsWithValue(0));
  EXPECT_THAT(read(reader_.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_F(KmsgTest, PositionedIOUsesTheOpenCursorRegardlessOfOffset) {
  ASSERT_THAT(lseek(writer_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  constexpr char marker[] = "gvisor-kmsg-positioned\n";
  ASSERT_THAT(pwrite(writer_.get(), marker, sizeof(marker) - 1, 37),
              SyscallSucceedsWithValue(sizeof(marker) - 1));
  char buf[8192];
  const ssize_t n = pread(reader_.get(), buf, sizeof(buf), 89);
  ASSERT_GT(n, 0);
  EXPECT_THAT(std::string(buf, n), ::testing::HasSubstr(marker));
  EXPECT_THAT(read(reader_.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_F(KmsgTest, ScalarValidationPrecedesPositionOverflow) {
  char byte = 'v';
  EXPECT_THAT(pread(-1, &byte, 1, -1), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(pwrite(-1, &byte, 1, -1), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(pread(writer_.get(), &byte, 1, kMaxOffset),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(pwrite(reader_.get(), &byte, 1, kMaxOffset),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(syscall(SYS_read, writer_.get(), MAP_FAILED, 1),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(syscall(SYS_write, reader_.get(), MAP_FAILED, 1),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(syscall(SYS_pread64, reader_.get(), MAP_FAILED, 1, kMaxOffset),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(syscall(SYS_pwrite64, writer_.get(), MAP_FAILED, 1, kMaxOffset),
              SyscallFailsWithErrno(EFAULT));

  const FileDescriptor path = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevice, O_PATH));
  EXPECT_THAT(syscall(SYS_read, path.get(), MAP_FAILED, 1),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(syscall(SYS_pread64, path.get(), MAP_FAILED, 1, kMaxOffset),
              SyscallFailsWithErrno(EBADF));

  int fds[2];
  ASSERT_THAT(pipe(fds), SyscallSucceeds());
  const FileDescriptor r(fds[0]);
  const FileDescriptor w(fds[1]);
  EXPECT_THAT(syscall(SYS_pread64, w.get(), MAP_FAILED, 1, kMaxOffset),
              SyscallFailsWithErrno(ESPIPE));
  EXPECT_THAT(syscall(SYS_pwrite64, r.get(), MAP_FAILED, 1, kMaxOffset),
              SyscallFailsWithErrno(ESPIPE));
}

TEST_F(KmsgTest, ScalarAccessChecksUseTheEntireUserRange) {
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kPrintk, O_RDWR));
  EXPECT_THAT(syscall(SYS_read, fd.get(), kPageSize, kMaxOffset),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(syscall(SYS_write, fd.get(), kPageSize, kMaxOffset),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(syscall(SYS_pread64, fd.get(), kPageSize, kMaxOffset, 1L),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(syscall(SYS_pwrite64, fd.get(), kPageSize, kMaxOffset, 1L),
              SyscallFailsWithErrno(EFAULT));
}

TEST_F(KmsgTest, PositionedVectorOverflowPreservesDeviceLogAndCursor) {
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  char marker[] = "vw";
  struct iovec src[] = {{marker, 1}, {marker + 1, 1}};
  EXPECT_THAT(syscall(SYS_pwritev2, -1, nullptr, 1, kMaxOffset, 0, 0),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(syscall(SYS_pwritev2, writer_.get(), nullptr, 1, kMaxOffset, 0, 0),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(pwritev(writer_.get(), src, 2, kMaxOffset - 1),
              SyscallFailsWithErrno(EINVAL));
  char buf[4096];
  EXPECT_THAT(read(reader_.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));

  ASSERT_THAT(pwritev(writer_.get(), src, 1, kMaxOffset - 1),
              SyscallSucceedsWithValue(1));
  ASSERT_THAT(write(writer_.get(), "w\n", 2), SyscallSucceedsWithValue(2));
  struct iovec dst = {buf, sizeof(buf)};
  EXPECT_THAT(preadv(reader_.get(), &dst, 1, kMaxOffset),
              SyscallFailsWithErrno(EINVAL));
  const ssize_t n = read(reader_.get(), buf, sizeof(buf));
  ASSERT_GT(n, 0);
  EXPECT_THAT(std::string(buf, n), ::testing::EndsWith(";v\n"));
}

TEST_F(KmsgTest, DeviceVectorFlagsProtectRecordsAndCursors) {
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  char marker[] = "vector\n";
  struct iovec src[] = {{marker, 3}, {marker + 3, 4}};
  struct iovec empty = {};
  EXPECT_THAT(syscall(SYS_pwritev2, writer_.get(), &empty, 1, kMaxOffset, 0,
                      RWF_NOWAIT),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(syscall(SYS_pwritev2, writer_.get(), src, 2, kMaxOffset, 0,
                      RWF_NOWAIT),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(syscall(SYS_pwritev2, writer_.get(), src, 2, -1L, 0, RWF_NOWAIT),
              SyscallFailsWithErrno(EOPNOTSUPP));
  char buf[4096];
  EXPECT_THAT(read(reader_.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));

  ASSERT_THAT(syscall(SYS_pwritev2, writer_.get(), src, 2, 37, 0, RWF_DSYNC),
              SyscallSucceedsWithValue(7));
  struct iovec dst = {buf, sizeof(buf)};
  EXPECT_THAT(syscall(SYS_preadv2, reader_.get(), &dst, 1, 37, 0, RWF_DSYNC),
              SyscallFailsWithErrno(EOPNOTSUPP));
  EXPECT_THAT(syscall(SYS_preadv2, reader_.get(), &dst, 1, -1L, 0, RWF_NOWAIT),
              SyscallFailsWithErrno(EOPNOTSUPP));
  const long n = syscall(SYS_preadv2, reader_.get(), &dst, 1, 37, 0, RWF_HIPRI);
  ASSERT_GT(n, 0);
  EXPECT_THAT(std::string(buf, n), ::testing::EndsWith(";vector\n"));
  EXPECT_THAT(read(reader_.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_F(KmsgTest, IteratorFlagsRespectLogHandlerCapabilities) {
  const FileDescriptor printk =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kPrintk, O_RDWR));
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  char text[] = "7\n";
  struct iovec src = {text, 2};
  for (int fd : {writer_.get(), printk.get()}) {
    EXPECT_THAT(syscall(SYS_pwritev2, fd, &src, 1, 37, 0, kRwfDontCache),
                SyscallFailsWithErrno(EOPNOTSUPP));
    EXPECT_THAT(syscall(SYS_pwritev2, fd, &src, 1, 37, 0,
                        kRwfDontCache | kRwfAppend | kRwfNoAppend),
                SyscallFailsWithErrno(EINVAL));
    ASSERT_THAT(syscall(SYS_pwritev2, fd, &src, 1, 37, 0, kRwfNoSignal),
                SyscallSucceedsWithValue(2));
  }
  char buf[4096];
  struct iovec dst = {buf, sizeof(buf)};
  EXPECT_THAT(syscall(SYS_preadv2, printk.get(), &dst, 1, 0, 0, kRwfNoSignal),
              SyscallSucceedsWithValue(::testing::Gt(0)));
  EXPECT_THAT(syscall(SYS_preadv2, reader_.get(), &dst, 1, 0, 0, kRwfNoSignal),
              SyscallFailsWithErrno(EOPNOTSUPP));
  const ssize_t n = read(reader_.get(), buf, sizeof(buf));
  ASSERT_GT(n, 0);
  EXPECT_THAT(std::string(buf, n), ::testing::EndsWith(";7\n"));
  EXPECT_THAT(read(reader_.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_F(KmsgTest, EscapedRecordFitsTheLinuxReadBuffer) {
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  const std::string payload =
      "gvisor-kmsg-escape-limit:" + std::string(990, '\\') + "\n";
  ASSERT_THAT(write(writer_.get(), payload.data(), payload.size()),
              SyscallSucceedsWithValue(payload.size()));
  char buf[4096];
  const ssize_t n = read(reader_.get(), buf, sizeof(buf));
  ASSERT_EQ(n, 2048);
  EXPECT_THAT(std::string(buf, n),
              ::testing::HasSubstr("gvisor-kmsg-escape-limit:\\x5c"));
}

TEST_F(KmsgTest, ProcKmsgRequiresLogPrivilege) {
  AutoCapability drop_syslog(CAP_SYSLOG, false);
  AutoCapability drop_admin(CAP_SYS_ADMIN, false);
  EXPECT_THAT(open(kProcKmsg, O_RDONLY | O_NONBLOCK),
              SyscallFailsWithErrno(EPERM));
}

TEST_F(KmsgTest, ProcKmsgSharesTheConsumptiveSyslogCursor) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYSLOG)));
  const FileDescriptor stream =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kProcKmsg, O_RDONLY | O_NONBLOCK));
  char buf[4096];
  const long initial = syscall(SYS_syslog, kSizeUnread, nullptr, 0);
  ASSERT_GE(initial, 0);
  ASSERT_LE(initial, static_cast<long>(sizeof(buf)));
  if (initial != 0) {
    ASSERT_THAT(read(stream.get(), buf, initial),
                SyscallSucceedsWithValue(initial));
  }
  EXPECT_THAT(read(stream.get(), buf, 0), SyscallFailsWithErrno(EAGAIN));
  struct iovec empty[2] = {};
  EXPECT_THAT(readv(stream.get(), nullptr, 0), SyscallSucceedsWithValue(0));
  EXPECT_THAT(preadv(stream.get(), empty, 2, 37), SyscallSucceedsWithValue(0));
  EXPECT_THAT(syscall(SYS_preadv2, stream.get(), empty, 2, -1L, 0, 0),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(writev(stream.get(), nullptr, 0), SyscallFailsWithErrno(EBADF));
  ASSERT_THAT(read(stream.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));
  ASSERT_THAT(syscall(SYS_syslog, kSizeUnread, nullptr, 0),
              SyscallSucceedsWithValue(0));
  const FileDescriptor epoll(epoll_create1(EPOLL_CLOEXEC));
  ASSERT_THAT(epoll.get(), SyscallSucceeds());
  struct epoll_event event = {};
  event.events = EPOLLIN;
  ASSERT_THAT(epoll_ctl(epoll.get(), EPOLL_CTL_ADD, stream.get(), &event),
              SyscallSucceeds());
  EXPECT_THAT(epoll_wait(epoll.get(), &event, 1, 0),
              SyscallSucceedsWithValue(0));
  constexpr char marker[] = "<2>gvisor-proc-kmsg\n";
  ASSERT_THAT(write(writer_.get(), marker, sizeof(marker) - 1),
              SyscallSucceedsWithValue(sizeof(marker) - 1));
  ASSERT_THAT(epoll_wait(epoll.get(), &event, 1, 1000),
              SyscallSucceedsWithValue(1));
  EXPECT_NE(event.events & EPOLLIN, 0);
  const long unread = syscall(SYS_syslog, kSizeUnread, nullptr, 0);
  ASSERT_GT(unread, 0);
  struct iovec dst = {buf, 1};
  EXPECT_THAT(preadv(stream.get(), &dst, 1, kMaxOffset),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(syscall(SYS_preadv2, stream.get(), empty, 2, kMaxOffset, 0,
                      RWF_NOWAIT),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(syscall(SYS_preadv2, stream.get(), &dst, 1, kMaxOffset, 0,
                      RWF_NOWAIT),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(syscall(SYS_preadv2, stream.get(), &dst, 1, 37, 0, RWF_NOWAIT),
              SyscallFailsWithErrno(EOPNOTSUPP));
  EXPECT_THAT(syscall(SYS_preadv2, stream.get(), &dst, 1, -1L, 0, RWF_SYNC),
              SyscallFailsWithErrno(EOPNOTSUPP));
  EXPECT_THAT(syscall(SYS_preadv2, stream.get(), &dst, 1, 37, 0, kRwfNoSignal),
              SyscallFailsWithErrno(EOPNOTSUPP));
  EXPECT_THAT(syscall(SYS_syslog, kSizeUnread, nullptr, 0),
              SyscallSucceedsWithValue(unread));
  ASSERT_THAT(read(stream.get(), buf, 4), SyscallSucceedsWithValue(4));
  EXPECT_EQ(std::string(buf, 4), "<10>");
  const long pending = syscall(SYS_syslog, kSizeUnread, nullptr, 0);
  ASSERT_GT(pending, 0);
  ASSERT_LE(pending, static_cast<long>(sizeof(buf)));
  ASSERT_THAT(syscall(SYS_syslog, kRead, buf, pending),
              SyscallSucceedsWithValue(pending));
  EXPECT_THAT(std::string(buf, pending), ::testing::StartsWith("["));
  EXPECT_THAT(std::string(buf, pending), ::testing::EndsWith("gvisor-proc-kmsg\n"));
  EXPECT_THAT(epoll_wait(epoll.get(), &event, 1, 0),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(read(stream.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));
  const std::string device_record =
      ASSERT_NO_ERRNO_AND_VALUE(ReadMarker(reader_.get(), "gvisor-proc-kmsg"));
  EXPECT_THAT(device_record, ::testing::StartsWith("10,"));
}

TEST_F(KmsgTest, ProcKmsgReadvStopsAtNullSegment) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYSLOG)));
  const FileDescriptor stream =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kProcKmsg, O_RDONLY | O_NONBLOCK));
  constexpr char marker[] = "gvisor-proc-kmsg-vector\n";
  ASSERT_THAT(write(writer_.get(), marker, sizeof(marker) - 1),
              SyscallSucceedsWithValue(sizeof(marker) - 1));
  const long unread = syscall(SYS_syslog, kSizeUnread, nullptr, 0);
  ASSERT_GT(unread, 1);
  std::string data(unread, '\0');
  struct iovec dst[] = {{data.data(), 1}, {nullptr, 1}};
  ASSERT_THAT(readv(stream.get(), dst, 2), SyscallSucceedsWithValue(1));
  EXPECT_THAT(syscall(SYS_syslog, kSizeUnread, nullptr, 0),
              SyscallSucceedsWithValue(unread - 1));
  ASSERT_THAT(syscall(SYS_syslog, kRead, data.data() + 1, unread - 1),
              SyscallSucceedsWithValue(unread - 1));
  EXPECT_THAT(data, ::testing::EndsWith(marker));
}

TEST_F(KmsgTest, BlockingReadvResumesAtTheSameSegment) {
  const DisableSave disable_save;
  for (bool positioned : {false, true}) {
    const FileDescriptor blocking =
        ASSERT_NO_ERRNO_AND_VALUE(Open(kDevice, O_RDONLY));
    ASSERT_THAT(lseek(blocking.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
    std::string first;
    if (positioned) {
      ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END),
                  SyscallSucceedsWithValue(0));
      ASSERT_THAT(write(writer_.get(), "first\n", 6), SyscallSucceedsWithValue(6));
      first = ASSERT_NO_ERRNO_AND_VALUE(ReadMarker(reader_.get(), "first"));
    }

    char buf[4096] = {};
    ASSERT_LT(first.size(), sizeof(buf));
    const pid_t child = fork();
    if (child == 0) {
      alarm(10);
      struct iovec dst[] = {{buf, first.size()}, {buf, 0}, {buf, 0},
                            {buf + first.size(), sizeof(buf) - first.size()}};
      if (positioned) {
        const ssize_t n = preadv(blocking.get(), dst, 4, 37);
        const bool ok = n >= static_cast<ssize_t>(first.size() + 6) &&
                        memcmp(buf, first.data(), first.size()) == 0 &&
                        memcmp(buf + n - 6, ";next\n", 6) == 0;
        _exit(ok ? 0 : 1);
      }
      const ssize_t n = readv(blocking.get(), dst + 2, 2);
      _exit(n == -1 && errno == EINVAL && buf[0] == 0 ? 0 : 1);
    }
    ASSERT_THAT(child, SyscallSucceeds());

    const std::string path = "/proc/" + std::to_string(child) + "/stat";
    bool blocked = false;
    while (true) {
      const auto stat = GetContents(path);
      if (!stat.ok()) {
        break;
      }
      const std::string& text = stat.ValueOrDie();
      const size_t end = text.rfind(')');
      if (end == std::string::npos || end + 2 >= text.size() ||
          text[end + 2] == 'Z') {
        break;
      }
      if (text[end + 2] == 'S') {
        blocked = true;
        break;
      }
      sched_yield();
    }
    EXPECT_TRUE(blocked);
    EXPECT_THAT(write(writer_.get(), "next\n", 5), SyscallSucceedsWithValue(5));
    int status;
    ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
                SyscallSucceedsWithValue(child));
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0) << "positioned = " << positioned;
    ASSERT_THAT(fcntl(blocking.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());
    EXPECT_THAT(read(blocking.get(), buf, sizeof(buf)),
                SyscallFailsWithErrno(EAGAIN));
  }
}

TEST_F(KmsgTest, DeviceReadvConsumesOneRecordPerSegment) {
  const FileDescriptor other =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kDevice, O_RDONLY | O_NONBLOCK));
  ASSERT_THAT(lseek(other.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  ASSERT_THAT(write(writer_.get(), "first\n", 6), SyscallSucceedsWithValue(6));
  ASSERT_THAT(write(writer_.get(), "second\n", 7), SyscallSucceedsWithValue(7));
  const std::string first =
      ASSERT_NO_ERRNO_AND_VALUE(ReadMarker(other.get(), "first"));
  char buf[4096];
  ASSERT_LT(first.size(), sizeof(buf));
  struct iovec dst[] = {{buf, first.size()}, {buf + first.size(), 1}};
  ASSERT_THAT(preadv(reader_.get(), dst, 2, 37),
              SyscallSucceedsWithValue(first.size()));
  EXPECT_EQ(std::string(buf, first.size()), first);
  EXPECT_THAT(read(reader_.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_F(KmsgTest, ProcKmsgEmptyWriteVectorsBypassScalarHandler) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_DAC_OVERRIDE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYSLOG)));
  const FileDescriptor stream =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kProcKmsg, O_WRONLY | O_NONBLOCK));
  struct iovec empty[2] = {};
  char byte = 'x';
  struct iovec src = {&byte, 1};
  EXPECT_THAT(pwritev(stream.get(), &src, 1, kMaxOffset),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(syscall(SYS_pwritev2, stream.get(), &src, 1, 37, 0, RWF_DSYNC),
              SyscallFailsWithErrno(EOPNOTSUPP));
  EXPECT_THAT(syscall(SYS_pwritev2, stream.get(), &src, 1, -1L, 0, RWF_NOWAIT),
              SyscallFailsWithErrno(EOPNOTSUPP));
  EXPECT_THAT(syscall(SYS_pwritev2, stream.get(), &src, 1, 37, 0, RWF_HIPRI),
              SyscallFailsWithErrno(EIO));
  EXPECT_THAT(write(stream.get(), "", 0), SyscallFailsWithErrno(EIO));
  EXPECT_THAT(writev(stream.get(), nullptr, 0), SyscallSucceedsWithValue(0));
  EXPECT_THAT(pwritev(stream.get(), empty, 2, 37), SyscallSucceedsWithValue(0));
  EXPECT_THAT(syscall(SYS_pwritev2, stream.get(), empty, 2, -1L, 0, 0),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(readv(stream.get(), nullptr, 0), SyscallFailsWithErrno(EBADF));
}

TEST_F(KmsgTest, SyslogSnapshotContainsDeviceWrites) {
  const long size = syscall(SYS_syslog, kSizeBuffer, nullptr, 0);
  ASSERT_THAT(size, SyscallSucceeds());
  const std::string marker = "gvisor-kmsg-snapshot-" + std::to_string(getpid());
  const std::string payload = "<2>" + marker + "\n" + marker + "-second\n";
  ASSERT_THAT(write(writer_.get(), payload.data(), payload.size()),
              SyscallSucceedsWithValue(payload.size()));
  char buf[8192];
  const long n = syscall(SYS_syslog, kReadAll, buf, sizeof(buf));
  ASSERT_GT(n, 0);
  const std::string snapshot(buf, n);
  EXPECT_THAT(snapshot, ::testing::HasSubstr(marker + "\n<10>"));
  EXPECT_THAT(snapshot, ::testing::HasSubstr(marker + "-second"));
}

TEST_F(KmsgTest, ReadClearDoesNotConsumeAnOpenDeviceCursor) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYSLOG)));
  constexpr char marker[] = "gvisor-kmsg-retained-after-clear\n";
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  ASSERT_THAT(write(writer_.get(), marker, sizeof(marker) - 1),
              SyscallSucceedsWithValue(sizeof(marker) - 1));
  char buf[8192];
  const long n = syscall(SYS_syslog, kReadClear, buf, sizeof(buf));
  ASSERT_GT(n, 0);
  EXPECT_THAT(std::string(buf, n), ::testing::HasSubstr(marker));
  EXPECT_THAT(syscall(SYS_syslog, kReadAll, buf, sizeof(buf)),
              SyscallSucceedsWithValue(0));
  ASSERT_NO_ERRNO(ReadMarker(reader_.get(), marker));
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_DATA), SyscallSucceedsWithValue(0));
  EXPECT_THAT(read(reader_.get(), buf, sizeof(buf)), SyscallFailsWithErrno(EAGAIN));
}

class SyslogCopyFaultTest : public KmsgTest,
                            public ::testing::WithParamInterface<int> {};

TEST_P(SyslogCopyFaultTest, StopsAtTheFaultingRecord) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYSLOG)));

  char buf[4096];
  if (GetParam() == kRead) {
    const long pending = syscall(SYS_syslog, kSizeUnread, nullptr, 0);
    ASSERT_GE(pending, 0);
    ASSERT_LE(pending, static_cast<long>(sizeof(buf)));
    if (pending != 0) {
      ASSERT_THAT(syscall(SYS_syslog, kRead, buf, pending),
                  SyscallSucceedsWithValue(pending));
    }
  }
  ASSERT_THAT(syscall(SYS_syslog, kClear, nullptr, 0), SyscallSucceeds());

  constexpr char first[] = "gvisor-syslog-first-record\n";
  constexpr char fault[] = "gvisor-syslog-faulting-record\n";
  constexpr char later[] = "gvisor-syslog-later-record\n";
  ASSERT_THAT(write(writer_.get(), first, sizeof(first) - 1),
              SyscallSucceedsWithValue(sizeof(first) - 1));
  const long first_size = syscall(SYS_syslog, kReadAll, buf, sizeof(buf));
  ASSERT_GT(first_size, 0);
  ASSERT_LT(first_size, kPageSize);
  const std::string first_record(buf, first_size);
  ASSERT_THAT(first_record, ::testing::HasSubstr(first));
  ASSERT_THAT(write(writer_.get(), fault, sizeof(fault) - 1),
              SyscallSucceedsWithValue(sizeof(fault) - 1));
  ASSERT_THAT(write(writer_.get(), later, sizeof(later) - 1),
              SyscallSucceedsWithValue(sizeof(later) - 1));

  const Mapping mem = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(2 * kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  char* const guard = static_cast<char*>(mem.ptr()) + kPageSize;
  ASSERT_THAT(mprotect(guard, kPageSize, PROT_NONE), SyscallSucceeds());
  char* const dst = guard - first_size;
  if (GetParam() == kRead) {
    EXPECT_THAT(syscall(SYS_syslog, kRead, dst, kPageSize),
                SyscallSucceedsWithValue(first_size));
    ASSERT_GT(syscall(SYS_syslog, kSizeUnread, nullptr, 0), 0);
    const long n = syscall(SYS_syslog, kRead, buf, sizeof(buf));
    ASSERT_GT(n, 0);
    const std::string unread(buf, n);
    EXPECT_THAT(unread, ::testing::HasSubstr(later));
    EXPECT_THAT(unread, ::testing::Not(::testing::HasSubstr(fault)));
  } else {
    EXPECT_THAT(syscall(SYS_syslog, kReadClear, dst, kPageSize),
                SyscallFailsWithErrno(EFAULT));
    const long n = syscall(SYS_syslog, kReadAll, buf, sizeof(buf));
    ASSERT_GT(n, 0);
    const std::string visible(buf, n);
    EXPECT_THAT(visible, ::testing::HasSubstr(fault));
    EXPECT_THAT(visible, ::testing::HasSubstr(later));
    EXPECT_THAT(visible, ::testing::Not(::testing::HasSubstr(first)));
  }
  EXPECT_EQ(std::string(dst, first_size), first_record);
}

INSTANTIATE_TEST_SUITE_P(
    Syslog, SyslogCopyFaultTest, ::testing::Values(kRead, kReadClear),
    [](const ::testing::TestParamInfo<int>& info) {
      return info.param == kRead ? "Read" : "ReadClear";
    });

TEST_F(KmsgTest, OffDeniesNewOpensAndSuppressesExistingWrites) {
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  ASSERT_NO_ERRNO(SetContents(kDevkmsgMode, "off\n"));
  const FileDescriptor mode = ASSERT_NO_ERRNO_AND_VALUE(Open(kDevkmsgMode, O_WRONLY));
  EXPECT_THAT(write(mode.get(), "invalid\n", 8), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(open(kDevice, O_RDONLY | O_NONBLOCK), SyscallFailsWithErrno(EPERM));
  ASSERT_THAT(write(writer_.get(), "suppressed\n", 11),
              SyscallSucceedsWithValue(11));
  ASSERT_NO_ERRNO(SetContents(kDevkmsgMode, "on\n"));
  ASSERT_NO_ERRNO(Open(kDevice, O_RDONLY | O_NONBLOCK));
  char buf[8192];
  EXPECT_THAT(read(reader_.get(), buf, sizeof(buf)), SyscallFailsWithErrno(EAGAIN));
}

TEST_F(KmsgTest, RateLimitSummaryNamesTheClosingTask) {
  const DisableSave disable_save;
  ASSERT_NO_ERRNO(SetContents(kDevkmsgMode, "ratelimit\n"));
  for (int i = 0; i < 11; ++i) {
    ASSERT_THAT(write(writer_.get(), "x\n", 2), SyscallSucceedsWithValue(2));
  }
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  char old_name[16];
  ASSERT_THAT(prctl(PR_GET_NAME, old_name), SyscallSucceeds());
  const Cleanup restore(
      [&] { EXPECT_THAT(prctl(PR_SET_NAME, old_name), SyscallSucceeds()); });
  ASSERT_THAT(prctl(PR_SET_NAME, "kmsg\ncloser"), SyscallSucceeds());
  writer_.reset();
  const std::string record = ASSERT_NO_ERRNO_AND_VALUE(
      ReadMarker(reader_.get(), "suppressed due to ratelimiting"));
  EXPECT_THAT(record, ::testing::StartsWith("4,"));
  EXPECT_THAT(record, ::testing::EndsWith(
                          ";kmsg\\x0acloser: 1 output lines suppressed due to "
                          "ratelimiting\n"));
}

TEST_F(KmsgTest, OnlyFinalizedRecordsReachReadersAndSeekEnd) {
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  const FileDescriptor epoll(epoll_create1(EPOLL_CLOEXEC));
  ASSERT_THAT(epoll.get(), SyscallSucceeds());
  struct epoll_event event = {};
  event.events = EPOLLIN;
  ASSERT_THAT(epoll_ctl(epoll.get(), EPOLL_CTL_ADD, reader_.get(), &event),
              SyscallSucceeds());

  ASSERT_THAT(write(writer_.get(), "x", 1), SyscallSucceedsWithValue(1));
  MaybeSave();
  char buf[4096];
  EXPECT_THAT(epoll_wait(epoll.get(), &event, 1, 0),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(read(reader_.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));

  const std::string text(1023, 'z');
  const std::string payload = text + "\n";
  ASSERT_THAT(write(writer_.get(), payload.data(), payload.size()),
              SyscallSucceedsWithValue(payload.size()));
  ASSERT_THAT(epoll_wait(epoll.get(), &event, 1, 0),
              SyscallSucceedsWithValue(1));
  const ssize_t first = read(reader_.get(), buf, sizeof(buf));
  ASSERT_GT(first, 0);
  EXPECT_THAT(std::string(buf, first), ::testing::EndsWith(";x\n"));
  EXPECT_THAT(read(reader_.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EAGAIN));

  ASSERT_THAT(write(writer_.get(), "end\n", 4), SyscallSucceedsWithValue(4));
  const ssize_t second = read(reader_.get(), buf, sizeof(buf));
  ASSERT_GT(second, 0);
  EXPECT_THAT(std::string(buf, second), ::testing::EndsWith(";" + text + "\n"));
  const ssize_t last = read(reader_.get(), buf, sizeof(buf));
  ASSERT_GT(last, 0);
  EXPECT_THAT(std::string(buf, last), ::testing::EndsWith(";end\n"));
}

TEST_F(KmsgTest, OverrunReportsEpipeOnceAndContinuesAtOldestRecord) {
  const std::string original =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kDevkmsgMode));
  const Cleanup restore(
      [&] { EXPECT_NO_ERRNO(SetContents(kDevkmsgMode, original)); });
  ASSERT_NO_ERRNO(SetContents(kDevkmsgMode, "on\n"));
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  const FileDescriptor epoll(epoll_create1(EPOLL_CLOEXEC));
  ASSERT_THAT(epoll.get(), SyscallSucceeds());
  struct epoll_event event = {};
  event.events = EPOLLIN | EPOLLPRI;
  ASSERT_THAT(epoll_ctl(epoll.get(), EPOLL_CTL_ADD, reader_.get(), &event),
              SyscallSucceeds());
  const std::string payload = std::string(31, 'z') + "\n";
  for (int i = 0; i < 3000; ++i) {
    ASSERT_THAT(write(writer_.get(), payload.data(), payload.size()),
                SyscallSucceedsWithValue(payload.size()));
  }
  MaybeSave();
  ASSERT_THAT(epoll_wait(epoll.get(), &event, 1, 0),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(event.events & (EPOLLIN | EPOLLERR | EPOLLPRI),
            EPOLLIN | EPOLLERR | EPOLLPRI);
  char buf[8192];
  EXPECT_THAT(read(reader_.get(), buf, sizeof(buf)),
              SyscallFailsWithErrno(EPIPE));
  ASSERT_THAT(epoll_wait(epoll.get(), &event, 1, 0),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(event.events & (EPOLLIN | EPOLLERR | EPOLLPRI), EPOLLIN);
  const ssize_t n = read(reader_.get(), buf, sizeof(buf));
  ASSERT_THAT(n, SyscallSucceeds());
  ASSERT_GT(n, 0);
  EXPECT_THAT(std::string(buf, n), ::testing::HasSubstr(payload));
}

TEST_F(KmsgTest, ConsoleOnDoesNotRestoreMinusOne) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYSLOG)));
  const std::string original = ASSERT_NO_ERRNO_AND_VALUE(GetContents(kPrintk));
  const Cleanup restore([&] { EXPECT_NO_ERRNO(SetContents(kPrintk, original)); });
  for (int level : {-1, 0}) {
    ASSERT_NO_ERRNO(SetContents(kPrintk, std::to_string(level) + " 4 1 7\n"));
    ASSERT_THAT(syscall(SYS_syslog, kConsoleOff, nullptr, 0), SyscallSucceeds());
    ASSERT_THAT(syscall(SYS_syslog, kConsoleOn, nullptr, 0), SyscallSucceeds());
    EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(kPrintk)),
              level == -1 ? "1\t4\t1\t7\n" : "0\t4\t1\t7\n");
  }
}

TEST_F(KmsgTest, PrintkSetsDefaultMessagePriority) {
  ASSERT_THAT(lseek(reader_.get(), 0, SEEK_END), SyscallSucceedsWithValue(0));
  ASSERT_NO_ERRNO(SetContents(kPrintk, "7 3\n"));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kPrintk, O_WRONLY));
  EXPECT_THAT(write(fd.get(), "7 invalid\n", 10),
              SyscallFailsWithErrno(EINVAL));
  const std::string marker = "gvisor-kmsg-default-priority\n";
  ASSERT_THAT(write(writer_.get(), marker.data(), marker.size()),
              SyscallSucceedsWithValue(marker.size()));
  const std::string record =
      ASSERT_NO_ERRNO_AND_VALUE(ReadMarker(reader_.get(), marker));
  EXPECT_THAT(record, ::testing::StartsWith("11,"));
}

TEST_F(KmsgTest, SysctlChecksScalarPositionBeforeTruncatingCount) {
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kPrintk, O_RDWR));
  const size_t limit = std::numeric_limits<int>::max() & ~(kPageSize - 1);
  const off_t offset = kMaxOffset - static_cast<off_t>(limit);
  ASSERT_THAT(lseek(fd.get(), offset, SEEK_SET),
              SyscallSucceedsWithValue(offset));
  void* buf = reinterpret_cast<void*>(kPageSize);
  EXPECT_THAT(syscall(SYS_read, fd.get(), buf, limit + 1),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(syscall(SYS_write, fd.get(), buf, limit + 1),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(syscall(SYS_pread64, fd.get(), buf, limit + 1, offset),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(syscall(SYS_pwrite64, fd.get(), buf, limit + 1, offset),
              SyscallFailsWithErrno(EINVAL));
  struct iovec iov = {buf, limit + 1};
  EXPECT_THAT(readv(fd.get(), &iov, 1), SyscallFailsWithErrno(ENOMEM));
  EXPECT_THAT(writev(fd.get(), &iov, 1), SyscallFailsWithErrno(ENOMEM));
  EXPECT_THAT(lseek(fd.get(), 0, SEEK_CUR), SyscallSucceedsWithValue(offset));
}

TEST_F(KmsgTest, SysctlWritesRecheckCurrentEffectiveUID) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  const FileDescriptor printk =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kPrintk, O_WRONLY));
  const FileDescriptor mode =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kDevkmsgMode, O_WRONLY));
  const FileDescriptor restriction =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kDmesgRestrict, O_WRONLY));

  const DisableSave disable_save;
  ASSERT_THAT(seteuid(65534), SyscallSucceeds());
  const Cleanup restore_root([] { EXPECT_THAT(seteuid(0), SyscallSucceeds()); });
  EXPECT_THAT(write(printk.get(), "3\n", 2), SyscallFailsWithErrno(EPERM));
  EXPECT_THAT(write(mode.get(), "off\n", 4), SyscallFailsWithErrno(EPERM));
  EXPECT_THAT(write(restriction.get(), "1\n", 2), SyscallFailsWithErrno(EPERM));
  const size_t limit = std::numeric_limits<int>::max() & ~(kPageSize - 1);
  const off_t offset = kMaxOffset - static_cast<off_t>(limit);
  ASSERT_THAT(lseek(printk.get(), offset, SEEK_SET),
              SyscallSucceedsWithValue(offset));
  EXPECT_THAT(syscall(SYS_write, printk.get(), kPageSize, limit + 1),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(KmsgTest, DmesgRestrictionChecksOpenerAndSyscallCredentials) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  AutoCapability no_syslog(CAP_SYSLOG, false);
  EXPECT_THAT(syscall(SYS_syslog, kSizeUnread, nullptr, 0),
              SyscallFailsWithErrno(EPERM));
  EXPECT_THAT(open(kProcKmsg, O_RDONLY | O_NONBLOCK),
              SyscallFailsWithErrno(EPERM));
  const std::string original =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kDmesgRestrict));
  const Cleanup restore(
      [&] { EXPECT_NO_ERRNO(SetContents(kDmesgRestrict, original)); });
  ASSERT_NO_ERRNO(SetContents(kDmesgRestrict, "1\n"));
  const FileDescriptor dmesg =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kDmesgRestrict, O_WRONLY));
  const Mapping unreadable =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));
  EXPECT_THAT(syscall(SYS_syslog, kSizeBuffer, nullptr, 0),
              SyscallFailsWithErrno(EPERM));
  EXPECT_THAT(open(kDevice, O_RDONLY | O_NONBLOCK), SyscallFailsWithErrno(EPERM));
  AutoCapability no_admin(CAP_SYS_ADMIN, false);
  EXPECT_THAT(write(dmesg.get(), unreadable.ptr(), 1),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(write(dmesg.get(), "0\n", 2), SyscallFailsWithErrno(EPERM));
  ASSERT_NO_ERRNO(Open(kDevice, O_WRONLY));
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
