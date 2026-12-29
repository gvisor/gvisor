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
#include <poll.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/types.h>
#include <unistd.h>

#include <atomic>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/synchronization/notification.h"
#include "absl/time/time.h"
#include "test/util/epoll_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

using HostPipeSaveTest = ::testing::TestWithParam<std::string>;

std::string IdlePipePath(const std::string& env) {
  const char* val = getenv(env.c_str());
  EXPECT_NE(val, nullptr);
  if (val == nullptr) {
    return "";
  }
  return JoinPath(val, "idle");
}

TEST_P(HostPipeSaveTest, PollAndEpollBufferedDataAfterSave) {
  const std::string path = IdlePipePath(GetParam());
  ASSERT_FALSE(path.empty());

  const FileDescriptor reader =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY | O_NONBLOCK));
  const FileDescriptor writer =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_WRONLY | O_NONBLOCK));

  const FileDescriptor ep_before = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  ASSERT_NO_ERRNO(RegisterEpollFD(ep_before.get(), reader.get(), EPOLLIN, 1));

  constexpr char kMsg[] = "hello";
  constexpr size_t kMsgLen = sizeof(kMsg) - 1;
  ASSERT_THAT(WriteFd(writer.get(), kMsg, kMsgLen),
              SyscallSucceedsWithValue(kMsgLen));

  MaybeSave();

  struct pollfd pfd = {.fd = reader.get(), .events = POLLIN};
  EXPECT_THAT(RetryEINTR(poll)(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLIN);

  struct epoll_event ev = {};
  EXPECT_THAT(RetryEINTR(epoll_wait)(ep_before.get(), &ev, 1, 0),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(ev.events, EPOLLIN);
  EXPECT_EQ(ev.data.u64, 1);

  const FileDescriptor ep_after = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  ASSERT_NO_ERRNO(RegisterEpollFD(ep_after.get(), reader.get(), EPOLLIN, 2));
  ev = {};
  EXPECT_THAT(RetryEINTR(epoll_wait)(ep_after.get(), &ev, 1, 0),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(ev.events, EPOLLIN);
  EXPECT_EQ(ev.data.u64, 2);

  // Reading part of the buffered data must leave the pipe readable.
  char buf[kMsgLen] = {};
  ASSERT_THAT(ReadFd(reader.get(), buf, 2), SyscallSucceedsWithValue(2));
  EXPECT_EQ(std::string(buf, 2), "he");

  pfd.revents = 0;
  EXPECT_THAT(RetryEINTR(poll)(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLIN);

  ev = {};
  EXPECT_THAT(RetryEINTR(epoll_wait)(ep_after.get(), &ev, 1, 0),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(ev.events, EPOLLIN);

  // Draining the remaining buffered data clears readability.
  ASSERT_THAT(ReadFd(reader.get(), buf + 2, kMsgLen - 2),
              SyscallSucceedsWithValue(kMsgLen - 2));
  EXPECT_EQ(std::string(buf, kMsgLen), kMsg);

  pfd.revents = 0;
  EXPECT_THAT(RetryEINTR(poll)(&pfd, 1, 0), SyscallSucceedsWithValue(0));
  EXPECT_THAT(RetryEINTR(epoll_wait)(ep_before.get(), &ev, 1, 0),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(RetryEINTR(epoll_wait)(ep_after.get(), &ev, 1, 0),
              SyscallSucceedsWithValue(0));
}

TEST_P(HostPipeSaveTest, BlockingReadReturnsBufferedDataAfterSave) {
  const std::string path = IdlePipePath(GetParam());
  ASSERT_FALSE(path.empty());

  const FileDescriptor reader =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY | O_NONBLOCK));
  FileDescriptor writer =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_WRONLY | O_NONBLOCK));
  ASSERT_THAT(fcntl(reader.get(), F_SETFL, 0), SyscallSucceeds());

  constexpr char kMsg[] = "hello";
  constexpr size_t kMsgLen = sizeof(kMsg) - 1;
  ASSERT_THAT(WriteFd(writer.get(), kMsg, kMsgLen),
              SyscallSucceedsWithValue(kMsgLen));

  MaybeSave();

  // Request more bytes than are buffered while the writer stays open. A
  // blocking read must return the buffered bytes without waiting for more data.
  absl::Notification done;
  std::atomic<bool> timed_out{false};
  ScopedThread watchdog([&] {
    if (!done.WaitForNotificationWithTimeout(absl::Seconds(5))) {
      timed_out.store(true);
      writer.reset();
    }
  });

  char buf[64] = {};
  const ssize_t n = RetryEINTR(read)(reader.get(), buf, sizeof(buf));
  done.Notify();
  watchdog.Join();

  EXPECT_FALSE(timed_out.load())
      << "blocking read() hung instead of returning buffered pipe data";
  ASSERT_THAT(n, SyscallSucceedsWithValue(kMsgLen));
  EXPECT_EQ(std::string(buf, n), kMsg);
}

TEST_P(HostPipeSaveTest, PollPreservesHupWithBufferedDataAfterSave) {
  const std::string path = IdlePipePath(GetParam());
  ASSERT_FALSE(path.empty());

  const FileDescriptor reader =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY | O_NONBLOCK));
  FileDescriptor writer =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_WRONLY | O_NONBLOCK));

  constexpr char kMsg[] = "hello";
  constexpr size_t kMsgLen = sizeof(kMsg) - 1;
  ASSERT_THAT(WriteFd(writer.get(), kMsg, kMsgLen),
              SyscallSucceedsWithValue(kMsgLen));

  MaybeSave();

  // Close the write end after save so the host pipe signals POLLHUP while
  // buffered bytes remain unread. Disable further saves here because reopening
  // a host FIFO on restore does not preserve prior writer-close state.
  const DisableSave ds;
  writer.reset();

  struct pollfd pfd = {.fd = reader.get(), .events = POLLIN};
  EXPECT_THAT(RetryEINTR(poll)(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLIN | POLLHUP);

  const FileDescriptor ep = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  ASSERT_NO_ERRNO(RegisterEpollFD(ep.get(), reader.get(), EPOLLIN, 1));
  struct epoll_event ev = {};
  EXPECT_THAT(RetryEINTR(epoll_wait)(ep.get(), &ev, 1, 0),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(ev.events, EPOLLIN | EPOLLHUP);

  char buf[kMsgLen] = {};
  ASSERT_THAT(ReadFd(reader.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(kMsgLen));
  EXPECT_EQ(std::string(buf, kMsgLen), kMsg);

  char eof = 0;
  EXPECT_THAT(ReadFd(reader.get(), &eof, 1), SyscallSucceedsWithValue(0));

  pfd.revents = 0;
  EXPECT_THAT(RetryEINTR(poll)(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLHUP);
}

TEST_P(HostPipeSaveTest, ReadSpansBufferedAndNewDataAfterSave) {
  const std::string path = IdlePipePath(GetParam());
  ASSERT_FALSE(path.empty());

  const FileDescriptor reader =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY | O_NONBLOCK));
  const FileDescriptor writer =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_WRONLY | O_NONBLOCK));

  ASSERT_THAT(WriteFd(writer.get(), "hello", 5), SyscallSucceedsWithValue(5));

  MaybeSave();

  // Another save would move "world" into the saved buffer too, and the read
  // would not combine buffered and host bytes.
  const DisableSave ds;
  ASSERT_THAT(WriteFd(writer.get(), "world", 5), SyscallSucceedsWithValue(5));

  struct pollfd pfd = {.fd = reader.get(), .events = POLLIN};
  EXPECT_THAT(RetryEINTR(poll)(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLIN);

  char buf[16] = {};
  ASSERT_THAT(RetryEINTR(read)(reader.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(10));
  EXPECT_EQ(std::string(buf, 10), "helloworld");

  pfd.revents = 0;
  EXPECT_THAT(RetryEINTR(poll)(&pfd, 1, 0), SyscallSucceedsWithValue(0));
}

INSTANTIATE_TEST_SUITE_P(Paths, HostPipeSaveTest,
                         // Test access via standard path and attach point.
                         ::testing::Values("TEST_FIFO_TREE",
                                           "TEST_FIFO_ATTACH_TREE"));

}  // namespace

}  // namespace testing
}  // namespace gvisor
