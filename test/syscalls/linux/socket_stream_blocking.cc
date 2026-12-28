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

#include "test/syscalls/linux/socket_stream_blocking.h"

#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/syscalls/linux/unix_domain_socket_test_util.h"
#include "test/util/posix_error.h"
#include "test/util/proc_util.h"
#include "test/util/save_util.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

TEST_P(BlockingStreamSocketPairTest, BlockPartialWriteClosed) {
  // FIXME(b/35921550): gVisor doesn't support SO_SNDBUF on UDS, nor does it
  // enforce any limit; it will write arbitrary amounts of data without
  // blocking.
  SKIP_IF(IsRunningOnGvisor());

  auto sockets = ASSERT_NO_ERRNO_AND_VALUE(NewSocketPair());

  // Set the send buffer size which will disable auto tuning and will block the
  // partial write while sending the data more than the send buffer size.
  constexpr int kSndBufSz = INT_MAX;
  ASSERT_THAT(setsockopt(sockets->first_fd(), SOL_SOCKET, SO_SNDBUF, &kSndBufSz,
                         sizeof(kSndBufSz)),
              SyscallSucceeds());

  int buffer_size;
  socklen_t length = sizeof(buffer_size);
  ASSERT_THAT(getsockopt(sockets->first_fd(), SOL_SOCKET, SO_SNDBUF,
                         &buffer_size, &length),
              SyscallSucceeds());

  // A save interrupts the blocked write.
  const DisableSave ds;
  int wfd = sockets->first_fd();
  ScopedThread t([wfd, buffer_size]() {
    std::vector<char> buf(2 * buffer_size);
    // Write more than fits in the buffer. Blocks then returns partial write
    // when the other end is closed. The next call returns EPIPE.
    //
    // N.B. writes occur in chunks, so we may see less than buffer_size from
    // the first call.
    ASSERT_THAT(write(wfd, buf.data(), buf.size()),
                SyscallSucceedsWithValue(::testing::AllOf(
                    ::testing::Gt(0), ::testing::Lt(buf.size()))));
    ASSERT_THAT(write(wfd, buf.data(), buf.size()),
                ::testing::AnyOf(SyscallFailsWithErrno(EPIPE),
                                 SyscallFailsWithErrno(ECONNRESET)));
  });

  // Wait for the first write to queue data, so that the close ends a partial
  // write. Without queued data, the close makes the write fail with EPIPE.
  // On a failure, stop waiting and close the peer, which ends the write; the
  // write thread cannot exit otherwise.
  while (true) {
    int queued;
    EXPECT_THAT(ioctl(sockets->second_fd(), FIONREAD, &queued),
                SyscallSucceeds());
    if (HasFailure() || queued != 0) {
      break;
    }
    absl::SleepFor(absl::Milliseconds(10));
  }

  ASSERT_THAT(close(sockets->release_second_fd()), SyscallSucceeds());
}

// Random save may interrupt the call to sendmsg() in SendLargeSendMsg(),
// causing the write to be incomplete and the test to hang.
TEST_P(BlockingStreamSocketPairTest, SendMsgTooLarge) {
  auto sockets = ASSERT_NO_ERRNO_AND_VALUE(NewSocketPair());

  int sndbuf;
  socklen_t length = sizeof(sndbuf);
  ASSERT_THAT(
      getsockopt(sockets->first_fd(), SOL_SOCKET, SO_SNDBUF, &sndbuf, &length),
      SyscallSucceeds());

  // Make the call too large to fit in the send buffer.
  const int buffer_size = 3 * sndbuf;

  EXPECT_THAT(SendLargeSendMsg(sockets, buffer_size, true /* reader */),
              SyscallSucceedsWithValue(buffer_size));
}

TEST_P(BlockingStreamSocketPairTest, RecvLessThanBuffer) {
  auto sockets = ASSERT_NO_ERRNO_AND_VALUE(NewSocketPair());

  char sent_data[100];
  RandomizeBuffer(sent_data, sizeof(sent_data));

  ASSERT_THAT(write(sockets->first_fd(), sent_data, sizeof(sent_data)),
              SyscallSucceedsWithValue(sizeof(sent_data)));

  char received_data[200];
  ASSERT_THAT(RetryEINTR(recv)(sockets->second_fd(), received_data,
                               sizeof(received_data), 0),
              SyscallSucceedsWithValue(sizeof(sent_data)));
}

// Test that MSG_WAITALL causes recv to block until all requested data is
// received.
TEST_P(BlockingStreamSocketPairTest, RecvLessThanBufferWaitAll) {
  auto sockets = ASSERT_NO_ERRNO_AND_VALUE(NewSocketPair());

  char sent[200];
  RandomizeBuffer(sent, sizeof(sent));
  constexpr size_t kFirst = sizeof(sent) / 2;
  constexpr size_t kSecond = sizeof(sent) - kFirst;

  ASSERT_THAT(write(sockets->first_fd(), sent, kFirst),
              SyscallSucceedsWithValue(kFirst));
  // Wait until the first chunk is queued, so that recv finds less than it
  // wants.
  struct pollfd pfd = {.fd = sockets->second_fd(), .events = POLLIN};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, /*nfds=*/1, kInfiniteTimeout),
              SyscallSucceedsWithValue(1));

  // A save interrupts the blocked recv, which then returns the first chunk.
  const DisableSave ds;
  const BlockedThread receiver = StartBlockedThread([&] {
    char received[sizeof(sent)];
    ASSERT_THAT(RetryEINTR(recv)(sockets->second_fd(), received,
                                 sizeof(received), MSG_WAITALL),
                SyscallSucceedsWithValue(sizeof(received)));
    EXPECT_EQ(memcmp(received, sent, sizeof(sent)), 0);
  });
  EXPECT_THAT(write(sockets->first_fd(), sent + kFirst, kSecond),
              SyscallSucceedsWithValue(kSecond));
}

TEST_P(BlockingStreamSocketPairTest, SendTimeout) {
  auto sockets = ASSERT_NO_ERRNO_AND_VALUE(NewSocketPair());

  struct timeval tv{.tv_sec = 0, .tv_usec = 10};
  EXPECT_THAT(
      setsockopt(sockets->first_fd(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)),
      SyscallSucceeds());

  std::vector<char> buf(kPageSize);
  // We don't know how much data the socketpair will buffer, so we may do an
  // arbitrarily large number of writes; saving after each write causes this
  // test's time to explode.
  const DisableSave ds;
  for (;;) {
    int ret;
    ASSERT_THAT(
        ret = RetryEINTR(send)(sockets->first_fd(), buf.data(), buf.size(), 0),
        ::testing::AnyOf(SyscallSucceeds(), SyscallFailsWithErrno(EAGAIN)));
    if (ret == -1) {
      break;
    }
  }
}

}  // namespace testing
}  // namespace gvisor
