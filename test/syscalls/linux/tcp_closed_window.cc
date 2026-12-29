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
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/file_descriptor.h"
#include "test/util/posix_error.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

// A connection whose receiver does not read.
struct ClosedWindow {
  FileDescriptor client;
  FileDescriptor server;
};

PosixErrorOr<ClosedWindow> CreateClosedWindow(int family) {
  sockaddr_storage addr = InetLoopbackAddr(family);
  socklen_t addrlen = sizeof(addr);
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor listener,
                         Socket(family, SOCK_STREAM, IPPROTO_TCP));
  RETURN_ERROR_IF_SYSCALL_FAIL(
      bind(listener.get(), AsSockAddr(&addr), addrlen));
  RETURN_ERROR_IF_SYSCALL_FAIL(listen(listener.get(), 1));
  RETURN_ERROR_IF_SYSCALL_FAIL(
      getsockname(listener.get(), AsSockAddr(&addr), &addrlen));
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor client,
                         Socket(family, SOCK_STREAM, IPPROTO_TCP));
  RETURN_ERROR_IF_SYSCALL_FAIL(
      RetryEINTR(connect)(client.get(), AsSockAddr(&addr), addrlen));
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor server,
                         Accept(listener.get(), nullptr, nullptr));

  // Send until nothing fits in the buffers of both sides anymore. The receive
  // buffer can grow, so try again after a moment.
  std::array<char, 16384> data = {};
  for (int full = 0; full < 5;) {
    int n = send(server.get(), data.data(), data.size(), MSG_DONTWAIT);
    if (n > 0) {
      full = 0;
      continue;
    }
    if (errno != EAGAIN) {
      return PosixError(errno, "send");
    }
    full++;
    absl::SleepFor(absl::Milliseconds(200));
  }
  return ClosedWindow{std::move(client), std::move(server)};
}

// If the sender closes its socket, the connection must not stay forever because
// the receiver does not read.
TEST(TcpClosedWindowTest, ClosedSenderGivesUp) {
  std::vector<ClosedWindow> conns;
  for (int family : {AF_INET, AF_INET6}) {
    conns.push_back(ASSERT_NO_ERRNO_AND_VALUE(CreateClosedWindow(family)));
  }
  for (ClosedWindow& c : conns) {
    c.server.reset();
  }

  // The sender probes the window with growing intervals before it gives up.
  absl::SleepFor(absl::Minutes(6));

  for (ClosedWindow& c : conns) {
    // The receiver now reads what it has, and this opens the window. The sender
    // does not know the connection anymore, so it does not send the rest of the
    // data, but a reset.
    std::array<char, 16384> data;
    int n;
    do {
      n = RetryEINTR(read)(c.client.get(), data.data(), data.size());
    } while (n > 0);
    EXPECT_THAT(n, SyscallFailsWithErrno(ECONNRESET));
  }
}

// If the sender does not close its socket, it waits for the receiver.
TEST(TcpClosedWindowTest, OpenSenderWaits) {
  std::vector<ClosedWindow> conns;
  for (int family : {AF_INET, AF_INET6}) {
    conns.push_back(ASSERT_NO_ERRNO_AND_VALUE(CreateClosedWindow(family)));
  }

  absl::SleepFor(absl::Minutes(6));

  for (ClosedWindow& c : conns) {
    ASSERT_THAT(shutdown(c.server.get(), SHUT_WR), SyscallSucceeds());
    std::array<char, 16384> data;
    int n;
    do {
      n = RetryEINTR(read)(c.client.get(), data.data(), data.size());
    } while (n > 0);
    EXPECT_THAT(n, SyscallSucceedsWithValue(0));
  }
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
