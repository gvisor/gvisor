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

#include <arpa/inet.h>
#include <fcntl.h>

#ifdef __linux__
#include <linux/capability.h>
#include <linux/filter.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/types.h>
#endif  // __linux__
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <functional>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <thread>  // NOLINT
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#ifdef __linux__
#include "test/util/memory_util.h"
#endif  // __linux__
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/socket_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"
#include "test/util/timer_util.h"

using ::testing::AnyOf;

namespace gvisor {
namespace testing {

namespace {

constexpr int kTimeoutMillis = 10000;

PosixErrorOr<sockaddr_storage> InetLoopbackAddrZeroPort(int family) {
  struct sockaddr_storage addr;
  memset(&addr, 0, sizeof(addr));
  addr.ss_family = family;
  switch (family) {
    case AF_INET: {
      auto& addr_in = reinterpret_cast<struct sockaddr_in&>(addr);
      addr_in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      break;
    }
    case AF_INET6: {
      auto& addr_in6 = reinterpret_cast<struct sockaddr_in6&>(addr);
      addr_in6.sin6_addr = in6addr_loopback;
      break;
    }
    default:
      return PosixError(EINVAL,
                        absl::StrCat("unknown socket family: ", family));
  }
  return addr;
}

// Gets the port number from the address, assuming it is an IPv4 or IPv6 socket
// address.
absl::StatusOr<uint16_t> GetPort(const sockaddr_storage& addr) {
  switch (addr.ss_family) {
    case AF_INET:
      return reinterpret_cast<const struct sockaddr_in&>(addr).sin_port;
    case AF_INET6:
      return reinterpret_cast<const struct sockaddr_in6&>(addr).sin6_port;
    default:
      return absl::InvalidArgumentError("not an IPv4 or IPv6 address");
  }
}

// Allocates a file descriptor that is bound to a local port but not listening.
// Sets `addr` and `addrlen` to the bound address.
PosixErrorOr<FileDescriptor> ReserveLocalPort(int family,
                                              sockaddr_storage& addr,
                                              socklen_t& addrlen) {
  // Reserve a port by binding to it but not listening.
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor reserving,
                         Socket(family, SOCK_STREAM, IPPROTO_TCP));
  if (int err = bind(reserving.get(), AsSockAddr(&addr), addrlen); err != 0) {
    return PosixError(err, "bind failed");
  }
  // Get the address with the reserved port because the port is chosen by the
  // stack.
  if (int err = getsockname(reserving.get(), AsSockAddr(&addr), &addrlen);
      err != 0) {
    return PosixError(err, "getsockname failed");
  }
  return reserving;
}

static void FillSocketBuffers(int sender, int receiver) {
  // Set the FD to O_NONBLOCK.
  int opts;
  int orig_opts;
  ASSERT_THAT(opts = fcntl(sender, F_GETFL), SyscallSucceeds());
  orig_opts = opts;
  opts |= O_NONBLOCK;
  ASSERT_THAT(fcntl(sender, F_SETFL, opts), SyscallSucceeds());

  // Set TCP_NODELAY, which will cause linux to fill the receive buffer from the
  // send buffer as quickly as possibly. This way we can fill up both buffers
  // faster.
  constexpr int tcp_nodelay_flag = 1;
  ASSERT_THAT(setsockopt(sender, IPPROTO_TCP, TCP_NODELAY, &tcp_nodelay_flag,
                         sizeof(tcp_nodelay_flag)),
              SyscallSucceeds());

  // Set a 256KB send/receive buffer.
  int buf_sz = 1 << 18;
  EXPECT_THAT(
      setsockopt(receiver, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz)),
      SyscallSucceedsWithValue(0));
  EXPECT_THAT(
      setsockopt(sender, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz)),
      SyscallSucceedsWithValue(0));

  // Create a large buffer that will be used for sending.
  std::vector<char> buf(buf_sz << 2);

  // Write until we receive an error.
  while (RetryEINTR(send)(sender, buf.data(), buf.size(), 0) != -1) {
    // Sleep to give linux a chance to move data from the send buffer to the
    // receive buffer.
    absl::SleepFor(absl::Milliseconds(200));  // 200ms.
  }
  // The last error should have been EWOULDBLOCK.
  ASSERT_EQ(errno, EWOULDBLOCK);

  // Restore the fcntl opts
  ASSERT_THAT(fcntl(sender, F_SETFL, orig_opts), SyscallSucceeds());
}

// Fixture for tests parameterized by the address family to use (AF_INET and
// AF_INET6) when creating sockets.
class TcpSocketTest : public ::testing::TestWithParam<int> {
 protected:
  // Creates three sockets that will be used by test cases -- a listener, one
  // that connects, and the accepted one.
  void SetUp() override;

  // Listening socket.
  FileDescriptor listener_;

  // Socket connected via connect().
  FileDescriptor connected_;

  // Socket connected via accept().
  FileDescriptor accepted_;

  // Initial size of the send buffer.
  int sendbuf_size_ = -1;
};

void TcpSocketTest::SetUp() {
  listener_ =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  connected_ =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  // Initialize address to the loopback one.
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  // Bind to some port then start listening.
  ASSERT_THAT(bind(listener_.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  ASSERT_THAT(listen(listener_.get(), SOMAXCONN), SyscallSucceeds());

  // Get the address we're listening on, then connect to it. We need to do this
  // because we're allowing the stack to pick a port for us.
  ASSERT_THAT(getsockname(listener_.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());

  ASSERT_THAT(RetryEINTR(connect)(connected_.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  // Get the initial send buffer size.
  socklen_t optlen = sizeof(sendbuf_size_);
  ASSERT_THAT(getsockopt(connected_.get(), SOL_SOCKET, SO_SNDBUF,
                         &sendbuf_size_, &optlen),
              SyscallSucceeds());

  // Accept the connection.
  accepted_ =
      ASSERT_NO_ERRNO_AND_VALUE(Accept(listener_.get(), nullptr, nullptr));
}

TEST_P(TcpSocketTest, ConnectedAcceptedPeerAndLocalAreReciprocals) {
  struct FdAndAddrs {
    int fd;
    sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    sockaddr_storage name;
    socklen_t name_len = sizeof(name);
  };

  FdAndAddrs connected{.fd = connected_.get()}, accepted{.fd = accepted_.get()};

  for (FdAndAddrs* fd_and_addrs : {&connected, &accepted}) {
    ASSERT_THAT(getpeername(fd_and_addrs->fd, AsSockAddr(&fd_and_addrs->peer),
                            &fd_and_addrs->peer_len),
                SyscallSucceeds());
    ASSERT_NE(fd_and_addrs->peer_len, 0);
    ASSERT_THAT(getsockname(fd_and_addrs->fd, AsSockAddr(&fd_and_addrs->name),
                            &fd_and_addrs->name_len),
                SyscallSucceeds());
    ASSERT_NE(fd_and_addrs->name_len, 0);
  }

  ASSERT_EQ(connected.peer_len, accepted.name_len);
  EXPECT_EQ(memcmp(&connected.peer, &accepted.name, connected.peer_len), 0);

  ASSERT_EQ(connected.name_len, accepted.peer_len);
  EXPECT_EQ(memcmp(&connected.name, &accepted.peer, connected.name_len), 0);
}

TEST_P(TcpSocketTest, ConnectOnEstablishedConnection) {
  sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  ASSERT_THAT(getpeername(connected_.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());

  ASSERT_THAT(RetryEINTR(connect)(
                  connected_.get(),
                  reinterpret_cast<const struct sockaddr*>(&addr), addrlen),
              SyscallFailsWithErrno(EISCONN));

  ASSERT_THAT(RetryEINTR(connect)(
                  accepted_.get(),
                  reinterpret_cast<const struct sockaddr*>(&addr), addrlen),
              SyscallFailsWithErrno(EISCONN));
}

TEST_P(TcpSocketTest, ShutdownWriteInTimeWait) {
  EXPECT_THAT(shutdown(accepted_.get(), SHUT_WR), SyscallSucceeds());
  EXPECT_THAT(shutdown(connected_.get(), SHUT_RDWR), SyscallSucceeds());
  absl::SleepFor(absl::Seconds(1));  // Wait to enter TIME_WAIT.
  EXPECT_THAT(shutdown(accepted_.get(), SHUT_WR),
              SyscallFailsWithErrno(ENOTCONN));
}

TEST_P(TcpSocketTest, ShutdownWriteInFinWait1) {
  EXPECT_THAT(shutdown(accepted_.get(), SHUT_WR), SyscallSucceeds());
  EXPECT_THAT(shutdown(accepted_.get(), SHUT_WR), SyscallSucceeds());
  absl::SleepFor(absl::Seconds(1));  // Wait to enter FIN-WAIT2.
  EXPECT_THAT(shutdown(accepted_.get(), SHUT_WR), SyscallSucceeds());
}

TEST_P(TcpSocketTest, DataCoalesced) {
  char buf[10];

  // Write in two steps.
  ASSERT_THAT(RetryEINTR(write)(connected_.get(), buf, sizeof(buf) / 2),
              SyscallSucceedsWithValue(sizeof(buf) / 2));
  ASSERT_THAT(RetryEINTR(write)(connected_.get(), buf, sizeof(buf) / 2),
              SyscallSucceedsWithValue(sizeof(buf) / 2));

  // Allow stack to process both packets.
  absl::SleepFor(absl::Seconds(1));

  // Read in one shot.
  EXPECT_THAT(RetryEINTR(recv)(accepted_.get(), buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(buf)));
}

TEST_P(TcpSocketTest, SenderAddressIgnored) {
  char buf[3];
  ASSERT_THAT(RetryEINTR(write)(connected_.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(sizeof(buf)));

  struct sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  memset(&addr, 0, sizeof(addr));

  ASSERT_THAT(RetryEINTR(recvfrom)(accepted_.get(), buf, sizeof(buf), 0,
                                   AsSockAddr(&addr), &addrlen),
              SyscallSucceedsWithValue(3));

  // Check that addr remains zeroed-out.
  const char* ptr = reinterpret_cast<char*>(&addr);
  for (size_t i = 0; i < sizeof(addr); i++) {
    EXPECT_EQ(ptr[i], 0);
  }
}

TEST_P(TcpSocketTest, SenderAddressIgnoredOnPeek) {
  char buf[3];
  ASSERT_THAT(RetryEINTR(write)(connected_.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(sizeof(buf)));

  struct sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  memset(&addr, 0, sizeof(addr));

  ASSERT_THAT(RetryEINTR(recvfrom)(accepted_.get(), buf, sizeof(buf), MSG_PEEK,
                                   AsSockAddr(&addr), &addrlen),
              SyscallSucceedsWithValue(3));

  // Check that addr remains zeroed-out.
  const char* ptr = reinterpret_cast<char*>(&addr);
  for (size_t i = 0; i < sizeof(addr); i++) {
    EXPECT_EQ(ptr[i], 0);
  }
}

TEST_P(TcpSocketTest, SendtoAddressIgnored) {
  struct sockaddr_storage addr;
  memset(&addr, 0, sizeof(addr));
  addr.ss_family = GetParam();  // FIXME(b/63803955)

  char data = '\0';
  EXPECT_THAT(RetryEINTR(sendto)(connected_.get(), &data, sizeof(data), 0,
                                 AsSockAddr(&addr), sizeof(addr)),
              SyscallSucceedsWithValue(1));
}

TEST_P(TcpSocketTest, WritevZeroIovec) {
  // 2 bytes just to be safe and have vecs[1] not point to something random
  // (even though length is 0).
  char buf[2];
  char recv_buf[1];

  // Construct a vec where the final vector is of length 0.
  iovec vecs[2] = {};
  vecs[0].iov_base = buf;
  vecs[0].iov_len = 1;
  vecs[1].iov_base = buf + 1;
  vecs[1].iov_len = 0;

  EXPECT_THAT(RetryEINTR(writev)(connected_.get(), vecs, 2),
              SyscallSucceedsWithValue(1));

  EXPECT_THAT(RetryEINTR(recv)(accepted_.get(), recv_buf, 1, 0),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(memcmp(recv_buf, buf, 1), 0);
}

TEST_P(TcpSocketTest, ZeroWriteAllowed) {
  char buf[3];
  // Send a zero length packet.
  ASSERT_THAT(RetryEINTR(write)(connected_.get(), buf, 0),
              SyscallSucceedsWithValue(0));
  // Verify that there is no packet available.
  EXPECT_THAT(RetryEINTR(recv)(accepted_.get(), buf, sizeof(buf), MSG_DONTWAIT),
              SyscallFailsWithErrno(EAGAIN));
}

// Test that a non-blocking write with a buffer that is larger than the send
// buffer size will not actually write the whole thing at once. Regression test
// for b/64438887.
TEST_P(TcpSocketTest, NonblockingLargeWrite) {
  // Set the FD to O_NONBLOCK.
  int opts;
  ASSERT_THAT(opts = fcntl(connected_.get(), F_GETFL), SyscallSucceeds());
  opts |= O_NONBLOCK;
  ASSERT_THAT(fcntl(connected_.get(), F_SETFL, opts), SyscallSucceeds());

  // Allocate a buffer three times the size of the send buffer. We do this with
  // a vector to avoid allocating on the stack.
  int size = 3 * sendbuf_size_;
  std::vector<char> buf(size);

  // Try to write the whole thing.
  int n;
  ASSERT_THAT(n = RetryEINTR(write)(connected_.get(), buf.data(), size),
              SyscallSucceeds());

  // We should have written something, but not the whole thing.
  EXPECT_GT(n, 0);
  EXPECT_LT(n, size);
}

// Test that a blocking write with a buffer that is larger than the send buffer
// will block until the entire buffer is sent.
TEST_P(TcpSocketTest, BlockingLargeWrite) {
  // Allocate a buffer three times the size of the send buffer on the heap. We
  // do this as a vector to avoid allocating on the stack.
  int size = 3 * sendbuf_size_;
  std::vector<char> writebuf(size);

  // Start reading the response in a loop.
  int read_bytes = 0;
  ScopedThread t([this, &read_bytes]() {
    // Avoid interrupting the blocking write in main thread.
    const DisableSave disable_save;

    // Take ownership of the FD so that we close it on failure. This will
    // unblock the blocking write below.
    FileDescriptor fd(std::move(accepted_));

    char readbuf[2500] = {};
    int n = -1;
    while (n != 0) {
      ASSERT_THAT(n = RetryEINTR(read)(fd.get(), &readbuf, sizeof(readbuf)),
                  SyscallSucceeds());
      read_bytes += n;
    }
  });

  // Try to write the whole thing.
  int n;
  ASSERT_THAT(n = WriteFd(connected_.get(), writebuf.data(), size),
              SyscallSucceeds());

  // We should have written the whole thing.
  EXPECT_EQ(n, size);
  EXPECT_THAT(close(connected_.release()), SyscallSucceedsWithValue(0));
  t.Join();

  // We should have read the whole thing.
  EXPECT_EQ(read_bytes, size);
}

// Test that a send with MSG_DONTWAIT flag and buffer that larger than the send
// buffer size will not write the whole thing.
TEST_P(TcpSocketTest, LargeSendDontWait) {
  // Allocate a buffer three times the size of the send buffer. We do this on
  // with a vector to avoid allocating on the stack.
  int size = 3 * sendbuf_size_;
  std::vector<char> buf(size);

  // Try to write the whole thing with MSG_DONTWAIT flag, which can
  // return a partial write.
  int n;
  ASSERT_THAT(
      n = RetryEINTR(send)(connected_.get(), buf.data(), size, MSG_DONTWAIT),
      SyscallSucceeds());

  // We should have written something, but not the whole thing.
  EXPECT_GT(n, 0);
  EXPECT_LT(n, size);
}

// Test that a send on a non-blocking socket with a buffer that larger than the
// send buffer will not write the whole thing at once.
TEST_P(TcpSocketTest, NonblockingLargeSend) {
  // Set the FD to O_NONBLOCK.
  int opts;
  ASSERT_THAT(opts = fcntl(connected_.get(), F_GETFL), SyscallSucceeds());
  opts |= O_NONBLOCK;
  ASSERT_THAT(fcntl(connected_.get(), F_SETFL, opts), SyscallSucceeds());

  // Allocate a buffer three times the size of the send buffer. We do this on
  // with a vector to avoid allocating on the stack.
  int size = 3 * sendbuf_size_;
  std::vector<char> buf(size);

  // Try to write the whole thing.
  int n;
  ASSERT_THAT(n = RetryEINTR(send)(connected_.get(), buf.data(), size, 0),
              SyscallSucceeds());

  // We should have written something, but not the whole thing.
  EXPECT_GT(n, 0);
  EXPECT_LT(n, size);
}

// Same test as above, but calls send instead of write.
TEST_P(TcpSocketTest, BlockingLargeSend) {
  // Allocate a buffer three times the size of the send buffer. We do this on
  // with a vector to avoid allocating on the stack.
  int size = 3 * sendbuf_size_;
  std::vector<char> writebuf(size);

  // Start reading the response in a loop.
  int read_bytes = 0;
  ScopedThread t([this, &read_bytes]() {
    // Avoid interrupting the blocking write in main thread.
    const DisableSave disable_save;

    // Take ownership of the FD so that we close it on failure. This will
    // unblock the blocking write below.
    FileDescriptor fd(std::move(accepted_));

    char readbuf[2500] = {};
    int n = -1;
    while (n != 0) {
      ASSERT_THAT(n = RetryEINTR(read)(fd.get(), &readbuf, sizeof(readbuf)),
                  SyscallSucceeds());
      read_bytes += n;
    }
  });

  // Try to send the whole thing.
  int n;
  ASSERT_THAT(n = SendFd(connected_.get(), writebuf.data(), size, 0),
              SyscallSucceeds());

  // We should have written the whole thing.
  EXPECT_EQ(n, size);
  EXPECT_THAT(close(connected_.release()), SyscallSucceedsWithValue(0));
  t.Join();

  // We should have read the whole thing.
  EXPECT_EQ(read_bytes, size);
}

#ifdef __linux__
// Test that send and recv work on a buffer split across more than UIO_MAXIOV
// mappings.
TEST_P(TcpSocketTest, FragmentedSendRecv) {
  const int size = (UIO_MAXIOV + 1) * kPageSize;
  Mapping m = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(size, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  // Alternate protections so that each page is its own mapping.
  for (int i = 0; i < size; i += 2 * kPageSize) {
    ASSERT_THAT(mprotect(static_cast<char*>(m.ptr()) + i, kPageSize,
                         PROT_READ | PROT_WRITE | PROT_EXEC),
                SyscallSucceeds());
  }

  ASSERT_THAT(RetryEINTR(send)(connected_.get(), m.ptr(), size, MSG_DONTWAIT),
              SyscallSucceeds());
  EXPECT_THAT(RetryEINTR(recv)(accepted_.get(), m.ptr(), size, 0),
              SyscallSucceeds());
}
#endif  // __linux__

// Test that polling on a socket with a full send buffer will block.
TEST_P(TcpSocketTest, PollWithFullBufferBlocks) {
  FillSocketBuffers(connected_.get(), accepted_.get());
  // Now polling on the FD with a timeout should return 0 corresponding to no
  // FDs ready.
  struct pollfd poll_fd = {connected_.get(), POLLOUT, 0};
  EXPECT_THAT(RetryEINTR(poll)(&poll_fd, 1, 10), SyscallSucceedsWithValue(0));
}

TEST_P(TcpSocketTest, ClosedWriteBlockingSocket) {
  FillSocketBuffers(connected_.get(), accepted_.get());
  constexpr int timeout = 3;
  struct timeval tv = {.tv_sec = timeout, .tv_usec = 0};
  EXPECT_THAT(
      setsockopt(connected_.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)),
      SyscallSucceeds());

  struct timespec begin;
  struct timespec end;
  const DisableSave disable_save;  // Timing-related.
  EXPECT_THAT(clock_gettime(CLOCK_MONOTONIC, &begin), SyscallSucceeds());

  ScopedThread send_thread([this]() {
    char send_byte;
    // Expect the send() to be blocked until receive timeout.
    ASSERT_THAT(
        RetryEINTR(send)(connected_.get(), &send_byte, sizeof(send_byte), 0),
        SyscallFailsWithErrno(EAGAIN));
  });

  // Wait for the thread to be blocked on write.
  absl::SleepFor(absl::Milliseconds(250));
  // Socket close does not have any effect on a blocked write.
  ASSERT_THAT(close(connected_.release()), SyscallSucceeds());

  send_thread.Join();

  EXPECT_THAT(clock_gettime(CLOCK_MONOTONIC, &end), SyscallSucceeds());
  // Check the lower bound on the timeout.  Checking for an upper bound is
  // fragile because Linux can overrun the timeout due to scheduling delays.
  EXPECT_GT(ms_elapsed(begin, end), timeout * 1000 - 1);
}

TEST_P(TcpSocketTest, ClosedReadBlockingSocket) {
  constexpr int timeout = 3;
  struct timeval tv = {.tv_sec = timeout, .tv_usec = 0};
  EXPECT_THAT(
      setsockopt(connected_.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)),
      SyscallSucceeds());

  struct timespec begin;
  struct timespec end;
  const DisableSave disable_save;  // Timing-related.
  EXPECT_THAT(clock_gettime(CLOCK_MONOTONIC, &begin), SyscallSucceeds());

  ScopedThread read_thread([this]() {
    char read_byte;
    // Expect the read() to be blocked until receive timeout.
    ASSERT_THAT(read(connected_.get(), &read_byte, sizeof(read_byte)),
                SyscallFailsWithErrno(EAGAIN));
  });

  // Wait for the thread to be blocked on read.
  absl::SleepFor(absl::Milliseconds(250));
  // Socket close does not have any effect on a blocked read.
  ASSERT_THAT(close(connected_.release()), SyscallSucceeds());

  read_thread.Join();

  EXPECT_THAT(clock_gettime(CLOCK_MONOTONIC, &end), SyscallSucceeds());
  // Check the lower bound on the timeout.  Checking for an upper bound is
  // fragile because Linux can overrun the timeout due to scheduling delays.
  EXPECT_GT(ms_elapsed(begin, end), timeout * 1000 - 1);
}

// Test that the exit of a process that holds the last reference to a socket
// with SO_LINGER set does not linger.
TEST_P(TcpSocketTest, NoLingerOnProcessExit) {
  // hostinet closes the host socket from a sentry thread that is not exiting,
  // so the host kernel lingers.
  SKIP_IF(IsRunningWithHostinet());

  constexpr int kLingerTimeout = 10;  // Seconds.
  struct linger sl = {
      .l_onoff = 1,
      .l_linger = kLingerTimeout,
  };
  ASSERT_THAT(
      setsockopt(connected_.get(), SOL_SOCKET, SO_LINGER, &sl, sizeof(sl)),
      SyscallSucceeds());
  // Fill the buffers, so that the peer cannot acknowledge the FIN.
  FillSocketBuffers(connected_.get(), accepted_.get());

  int pipe_fds[2];
  ASSERT_THAT(pipe(pipe_fds), SyscallSucceeds());
  FileDescriptor read_fd(pipe_fds[0]);
  FileDescriptor write_fd(pipe_fds[1]);

  const DisableSave disable_save;  // Timing-related.
  const pid_t child = fork();
  if (child == 0) {
    // Wait until the parent closes its copy of the socket, then exit with the
    // last reference to it.
    TEST_PCHECK(close(write_fd.get()) == 0);
    char c;
    TEST_PCHECK(RetryEINTR(read)(read_fd.get(), &c, sizeof(c)) == 0);
    _exit(0);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  read_fd.reset();
  connected_.reset();

  const absl::Time start = absl::Now();
  write_fd.reset();
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  EXPECT_LT(absl::Now() - start, absl::Seconds(kLingerTimeout) / 2);
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << "status " << status;

  // The close was still graceful: the peer reads all the data and then EOF,
  // not a reset.
  std::vector<char> buf(1 << 16);
  int n = -1;
  do {
    struct pollfd poll_fd = {accepted_.get(), POLLIN, 0};
    ASSERT_THAT(RetryEINTR(poll)(&poll_fd, 1, kTimeoutMillis),
                SyscallSucceedsWithValue(1));
    ASSERT_THAT(n = RetryEINTR(read)(accepted_.get(), buf.data(), buf.size()),
                SyscallSucceeds());
  } while (n > 0);
}

TEST_P(TcpSocketTest, MsgTrunc) {
  char sent_data[512];
  RandomizeBuffer(sent_data, sizeof(sent_data));
  ASSERT_THAT(
      RetryEINTR(send)(connected_.get(), sent_data, sizeof(sent_data), 0),
      SyscallSucceedsWithValue(sizeof(sent_data)));
  char received_data[sizeof(sent_data)] = {};
  ASSERT_THAT(RetryEINTR(recv)(accepted_.get(), received_data,
                               sizeof(received_data) / 2, MSG_TRUNC),
              SyscallSucceedsWithValue(sizeof(sent_data) / 2));

  // Check that we didn't get anything.
  char zeros[sizeof(received_data)] = {};
  EXPECT_EQ(0, memcmp(zeros, received_data, sizeof(received_data)));
}

// MSG_CTRUNC is a return flag but linux allows it to be set on input flags
// without returning an error.
TEST_P(TcpSocketTest, MsgTruncWithCtrunc) {
  char sent_data[512];
  RandomizeBuffer(sent_data, sizeof(sent_data));
  ASSERT_THAT(
      RetryEINTR(send)(connected_.get(), sent_data, sizeof(sent_data), 0),
      SyscallSucceedsWithValue(sizeof(sent_data)));
  char received_data[sizeof(sent_data)] = {};
  ASSERT_THAT(
      RetryEINTR(recv)(accepted_.get(), received_data,
                       sizeof(received_data) / 2, MSG_TRUNC | MSG_CTRUNC),
      SyscallSucceedsWithValue(sizeof(sent_data) / 2));

  // Check that we didn't get anything.
  char zeros[sizeof(received_data)] = {};
  EXPECT_EQ(0, memcmp(zeros, received_data, sizeof(received_data)));
}

// This test will verify that MSG_CTRUNC doesn't do anything when specified
// on input.
TEST_P(TcpSocketTest, MsgTruncWithCtruncOnly) {
  char sent_data[512];
  RandomizeBuffer(sent_data, sizeof(sent_data));
  ASSERT_THAT(
      RetryEINTR(send)(connected_.get(), sent_data, sizeof(sent_data), 0),
      SyscallSucceedsWithValue(sizeof(sent_data)));
  char received_data[sizeof(sent_data)] = {};
  ASSERT_THAT(RetryEINTR(recv)(accepted_.get(), received_data,
                               sizeof(received_data) / 2, MSG_CTRUNC),
              SyscallSucceedsWithValue(sizeof(sent_data) / 2));

  // Since MSG_CTRUNC here had no affect, it should not behave like MSG_TRUNC.
  EXPECT_EQ(0, memcmp(sent_data, received_data, sizeof(sent_data) / 2));
}

TEST_P(TcpSocketTest, MsgTruncLargeSize) {
  char sent_data[512];
  RandomizeBuffer(sent_data, sizeof(sent_data));
  ASSERT_THAT(
      RetryEINTR(send)(connected_.get(), sent_data, sizeof(sent_data), 0),
      SyscallSucceedsWithValue(sizeof(sent_data)));
  char received_data[sizeof(sent_data) * 2] = {};
  ASSERT_THAT(RetryEINTR(recv)(accepted_.get(), received_data,
                               sizeof(received_data), MSG_TRUNC),
              SyscallSucceedsWithValue(sizeof(sent_data)));

  // Check that we didn't get anything.
  char zeros[sizeof(received_data)] = {};
  EXPECT_EQ(0, memcmp(zeros, received_data, sizeof(received_data)));
}

TEST_P(TcpSocketTest, MsgTruncPeek) {
  char sent_data[512];
  RandomizeBuffer(sent_data, sizeof(sent_data));
  ASSERT_THAT(
      RetryEINTR(send)(connected_.get(), sent_data, sizeof(sent_data), 0),
      SyscallSucceedsWithValue(sizeof(sent_data)));
  char received_data[sizeof(sent_data)] = {};
  ASSERT_THAT(RetryEINTR(recv)(accepted_.get(), received_data,
                               sizeof(received_data) / 2, MSG_TRUNC | MSG_PEEK),
              SyscallSucceedsWithValue(sizeof(sent_data) / 2));

  // Check that we didn't get anything.
  char zeros[sizeof(received_data)] = {};
  EXPECT_EQ(0, memcmp(zeros, received_data, sizeof(received_data)));

  // Check that we can still get all of the data.
  ASSERT_THAT(RetryEINTR(recv)(accepted_.get(), received_data,
                               sizeof(received_data), 0),
              SyscallSucceedsWithValue(sizeof(sent_data)));
  EXPECT_EQ(0, memcmp(sent_data, received_data, sizeof(sent_data)));
}

TEST_P(TcpSocketTest, NoDelayDefault) {
  int get = -1;
  socklen_t get_len = sizeof(get);
  EXPECT_THAT(
      getsockopt(connected_.get(), IPPROTO_TCP, TCP_NODELAY, &get, &get_len),
      SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_len, sizeof(get));
  EXPECT_EQ(get, kSockOptOff);
}

TEST_P(TcpSocketTest, SetNoDelay) {
  ASSERT_THAT(setsockopt(connected_.get(), IPPROTO_TCP, TCP_NODELAY,
                         &kSockOptOn, sizeof(kSockOptOn)),
              SyscallSucceeds());

  int get = -1;
  socklen_t get_len = sizeof(get);
  EXPECT_THAT(
      getsockopt(connected_.get(), IPPROTO_TCP, TCP_NODELAY, &get, &get_len),
      SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_len, sizeof(get));
  EXPECT_EQ(get, kSockOptOn);

  ASSERT_THAT(setsockopt(connected_.get(), IPPROTO_TCP, TCP_NODELAY,
                         &kSockOptOff, sizeof(kSockOptOff)),
              SyscallSucceeds());

  EXPECT_THAT(
      getsockopt(connected_.get(), IPPROTO_TCP, TCP_NODELAY, &get, &get_len),
      SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_len, sizeof(get));
  EXPECT_EQ(get, kSockOptOff);
}

// Linux's do_tcp_getsockopt() clamps the user-supplied buflen with
// len = min_t(unsigned int, len, sizeof(int)) and copies that many bytes of
// the integer value to user space (see net/ipv4/tcp.c). Verify that gVisor
// truncates to the requested buflen for all integer TCP options instead of
// rejecting sub-int buffers with EINVAL.
TEST_P(TcpSocketTest, IntegerOptGetsockoptSmallBuffer) {
  struct {
    int optname;
    const char* name;
  } kOpts[] = {
      {TCP_NODELAY, "TCP_NODELAY"},   {TCP_CORK, "TCP_CORK"},
      {TCP_QUICKACK, "TCP_QUICKACK"}, {TCP_MAXSEG, "TCP_MAXSEG"},
      {TCP_KEEPIDLE, "TCP_KEEPIDLE"}, {TCP_KEEPINTVL, "TCP_KEEPINTVL"},
      {TCP_KEEPCNT, "TCP_KEEPCNT"},   {TCP_USER_TIMEOUT, "TCP_USER_TIMEOUT"},
      {TCP_LINGER2, "TCP_LINGER2"},   {TCP_DEFER_ACCEPT, "TCP_DEFER_ACCEPT"},
      {TCP_SYNCNT, "TCP_SYNCNT"},     {TCP_WINDOW_CLAMP, "TCP_WINDOW_CLAMP"},
  };
  constexpr socklen_t kBuflens[] = {1};

  for (const auto& opt : kOpts) {
    SCOPED_TRACE(opt.name);

    // Baseline: read the full 4-byte value.
    uint8_t full[sizeof(int)] = {};
    socklen_t full_len = sizeof(full);
    ASSERT_THAT(
        getsockopt(connected_.get(), IPPROTO_TCP, opt.optname, full, &full_len),
        SyscallSucceeds());
    ASSERT_EQ(full_len, sizeof(int));

    for (const socklen_t buflen : kBuflens) {
      SCOPED_TRACE(buflen);
      uint8_t buf[8];
      memset(buf, 0xcd, sizeof(buf));
      socklen_t outlen = buflen;
      EXPECT_THAT(
          getsockopt(connected_.get(), IPPROTO_TCP, opt.optname, buf, &outlen),
          SyscallSucceeds());
      const socklen_t want_outlen =
          buflen < sizeof(int) ? buflen : socklen_t{sizeof(int)};
      EXPECT_EQ(outlen, want_outlen);
      // The first want_outlen bytes must match the baseline.
      for (socklen_t i = 0; i < want_outlen; i++) {
        EXPECT_EQ(buf[i], full[i]) << "byte " << i;
      }
      // Bytes past want_outlen must not be written.
      for (socklen_t i = want_outlen; i < sizeof(buf); i++) {
        EXPECT_EQ(buf[i], 0xcd) << "byte " << i;
      }
    }
  }
}

#ifndef TCP_INQ
#define TCP_INQ 36
#endif

TEST_P(TcpSocketTest, TcpInqSetSockOpt) {
  char buf[1024];
  ASSERT_THAT(RetryEINTR(write)(connected_.get(), buf, sizeof(buf)),
              SyscallSucceedsWithValue(sizeof(buf)));

  // TCP_INQ is disabled by default.
  int val = -1;
  socklen_t slen = sizeof(val);
  EXPECT_THAT(getsockopt(accepted_.get(), SOL_TCP, TCP_INQ, &val, &slen),
              SyscallSucceedsWithValue(0));
  ASSERT_EQ(val, 0);

  // Try to set TCP_INQ.
  val = 1;
  EXPECT_THAT(setsockopt(accepted_.get(), SOL_TCP, TCP_INQ, &val, sizeof(val)),
              SyscallSucceedsWithValue(0));
  val = -1;
  slen = sizeof(val);
  EXPECT_THAT(getsockopt(accepted_.get(), SOL_TCP, TCP_INQ, &val, &slen),
              SyscallSucceedsWithValue(0));
  ASSERT_EQ(val, 1);

  // Try to unset TCP_INQ.
  val = 0;
  EXPECT_THAT(setsockopt(accepted_.get(), SOL_TCP, TCP_INQ, &val, sizeof(val)),
              SyscallSucceedsWithValue(0));
  val = -1;
  slen = sizeof(val);
  EXPECT_THAT(getsockopt(accepted_.get(), SOL_TCP, TCP_INQ, &val, &slen),
              SyscallSucceedsWithValue(0));
  ASSERT_EQ(val, 0);
}

TEST_P(TcpSocketTest, TcpInq) {
  char buf[1024];
  // Write more than one TCP segment.
  int size = sizeof(buf);
  int kChunk = sizeof(buf) / 4;
  for (int i = 0; i < size; i += kChunk) {
    ASSERT_THAT(RetryEINTR(write)(connected_.get(), buf, kChunk),
                SyscallSucceedsWithValue(kChunk));
  }

  int val = 1;
  kChunk = sizeof(buf) / 2;
  EXPECT_THAT(setsockopt(accepted_.get(), SOL_TCP, TCP_INQ, &val, sizeof(val)),
              SyscallSucceedsWithValue(0));

  // Wait when all data will be in the received queue.
  while (true) {
    ASSERT_THAT(ioctl(accepted_.get(), TIOCINQ, &size), SyscallSucceeds());
    if (size == sizeof(buf)) {
      break;
    }
    absl::SleepFor(absl::Milliseconds(10));
  }

  struct msghdr msg = {};
  std::vector<char> control(CMSG_SPACE(sizeof(int)));
  size = sizeof(buf);
  struct iovec iov;
  while (size != 0) {
    msg.msg_control = &control[0];
    msg.msg_controllen = control.size();

    iov.iov_base = buf;
    iov.iov_len = kChunk;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    ASSERT_THAT(RetryEINTR(recvmsg)(accepted_.get(), &msg, 0),
                SyscallSucceedsWithValue(kChunk));
    size -= kChunk;

    struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    ASSERT_NE(cmsg, nullptr);
    ASSERT_EQ(cmsg->cmsg_len, CMSG_LEN(sizeof(int)));
    ASSERT_EQ(cmsg->cmsg_level, SOL_TCP);
    ASSERT_EQ(cmsg->cmsg_type, TCP_INQ);

    int inq = 0;
    memcpy(&inq, CMSG_DATA(cmsg), sizeof(int));
    ASSERT_EQ(inq, size);
  }
}

TEST_P(TcpSocketTest, Tiocinq) {
  char buf[1024];
  int size = sizeof(buf);
  ASSERT_THAT(RetryEINTR(write)(connected_.get(), buf, size),
              SyscallSucceedsWithValue(size));

  uint32_t seed = time(nullptr);
  const size_t max_chunk = size / 10;
  while (size > 0) {
    size_t chunk = (rand_r(&seed) % max_chunk) + 1;
    ssize_t read =
        RetryEINTR(recvfrom)(accepted_.get(), buf, chunk, 0, nullptr, nullptr);
    ASSERT_THAT(read, SyscallSucceeds());
    size -= read;

    // The remaining data should end up in the receive queue.
    constexpr absl::Duration kSleepFor = absl::Milliseconds(10);
    int inq = 0;
    for (const auto start = absl::Now();
         absl::Now() <= start + absl::Milliseconds(kTimeoutMillis);) {
      ASSERT_THAT(ioctl(accepted_.get(), TIOCINQ, &inq), SyscallSucceeds());
      if (size == inq) {
        break;
      }
      absl::SleepFor(kSleepFor);
    }

    ASSERT_EQ(inq, size);
  }
}

TEST_P(TcpSocketTest, TcpSCMPriority) {
  // Enable socket options first so that when the data is sent, the appropriate
  // data is populated in the control buffer.
  int val = 1;
  EXPECT_THAT(setsockopt(accepted_.get(), SOL_TCP, TCP_INQ, &val, sizeof(val)),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(
      setsockopt(accepted_.get(), SOL_SOCKET, SO_TIMESTAMP, &val, sizeof(val)),
      SyscallSucceedsWithValue(0));

  // With CONFIG_JUMP_LABEL, Linux schedules netstamp_work to enable packet
  // timestamps, so setsockopt may return before activation:
  // https://github.com/torvalds/linux/blob/fd73f4a66/net/core/dev.c#L2395-L2424
  const auto deadline =
      Now(CLOCK_MONOTONIC) + absl::Milliseconds(kTimeoutMillis);
  for (;;) {
    char buf[1024] = {};
    ASSERT_THAT(RetryEINTR(write)(connected_.get(), buf, sizeof(buf)),
                SyscallSucceedsWithValue(sizeof(buf)));

    struct msghdr msg = {};
    std::vector<char> control(CMSG_SPACE(sizeof(struct timeval)) +
                              CMSG_SPACE(sizeof(int)));
    struct iovec iov = {};
    msg.msg_control = control.data();
    msg.msg_controllen = control.size();
    iov.iov_base = buf;
    iov.iov_len = sizeof(buf);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    // Consume the entire write before sending another payload.
    ASSERT_THAT(RetryEINTR(recvmsg)(accepted_.get(), &msg, 0),
                SyscallSucceedsWithValue(sizeof(buf)));
    ASSERT_EQ(msg.msg_flags, 0);

    struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    ASSERT_NE(cmsg, nullptr);
    const bool await_timestamp = !IsRunningOnGvisor() &&
                                 cmsg->cmsg_level == SOL_TCP &&
                                 cmsg->cmsg_type == TCP_INQ;
    // TODO(b/78348848): SO_TIMESTAMP isn't implemented for TCP sockets.
    if (!await_timestamp &&
        (!IsRunningOnGvisor() || cmsg->cmsg_level == SOL_SOCKET)) {
      ASSERT_EQ(cmsg->cmsg_level, SOL_SOCKET);
      ASSERT_EQ(cmsg->cmsg_type, SO_TIMESTAMP);
      ASSERT_EQ(cmsg->cmsg_len, CMSG_LEN(sizeof(struct timeval)));

      cmsg = CMSG_NXTHDR(&msg, cmsg);
      ASSERT_NE(cmsg, nullptr);
    }
    ASSERT_EQ(cmsg->cmsg_level, SOL_TCP);
    ASSERT_EQ(cmsg->cmsg_type, TCP_INQ);
    ASSERT_EQ(cmsg->cmsg_len, CMSG_LEN(sizeof(int)));

    int inq = 0;
    memcpy(&inq, CMSG_DATA(cmsg), sizeof(int));
    ASSERT_EQ(inq, 0);
    ASSERT_EQ(CMSG_NXTHDR(&msg, cmsg), nullptr);
    if (!await_timestamp) {
      break;
    }
    ASSERT_LT(Now(CLOCK_MONOTONIC), deadline)
        << "SO_TIMESTAMP did not become available";
  }
}

TEST_P(TcpSocketTest, TimeWaitPollHUP) {
  shutdown(connected_.get(), SHUT_RDWR);
  ScopedThread t([&]() {
    constexpr int16_t want_events = POLLHUP;
    struct pollfd pfd = {
        .fd = connected_.get(),
        .events = want_events,
    };
    ASSERT_THAT(poll(&pfd, 1, kTimeoutMillis), SyscallSucceedsWithValue(1));
  });
  shutdown(accepted_.get(), SHUT_RDWR);
  t.Join();
  // At this point first_fd should be in TIME-WAIT and polling for POLLHUP
  // should return with 1 FD.
  constexpr int16_t want_events = POLLHUP;
  struct pollfd pfd = {
      .fd = connected_.get(),
      .events = want_events,
  };
  ASSERT_THAT(poll(&pfd, 1, kTimeoutMillis), SyscallSucceedsWithValue(1));
}

// Tests that send will return EWOULDBLOCK initially with large buffer and will
// succeed after the send buffer size is increased.
TEST_P(TcpSocketTest, SendUnblocksOnSendBufferIncrease) {
  // Set the FD to O_NONBLOCK.
  int opts;
  ASSERT_THAT(opts = fcntl(connected_.get(), F_GETFL), SyscallSucceeds());
  opts |= O_NONBLOCK;
  ASSERT_THAT(fcntl(connected_.get(), F_SETFL, opts), SyscallSucceeds());

  // Get maximum buffer size by trying to set it to a large value.
  constexpr int kSndBufSz = 0xffffffff;
  ASSERT_THAT(setsockopt(connected_.get(), SOL_SOCKET, SO_SNDBUF, &kSndBufSz,
                         sizeof(kSndBufSz)),
              SyscallSucceeds());

  int max_buffer_sz = 0;
  socklen_t max_len = sizeof(max_buffer_sz);
  ASSERT_THAT(getsockopt(connected_.get(), SOL_SOCKET, SO_SNDBUF,
                         &max_buffer_sz, &max_len),
              SyscallSucceeds());

  int buffer_sz = max_buffer_sz >> 2;
  EXPECT_THAT(setsockopt(connected_.get(), SOL_SOCKET, SO_SNDBUF, &buffer_sz,
                         sizeof(buffer_sz)),
              SyscallSucceedsWithValue(0));

  // Create a large buffer that will be used for sending.
  std::vector<char> buffer(max_buffer_sz);

  // Write until we receive an error.
  while (RetryEINTR(send)(connected_.get(), buffer.data(), buffer.size(), 0) !=
         -1) {
    // Sleep to give linux a chance to move data from the send buffer to the
    // receive buffer.
    absl::SleepFor(absl::Milliseconds(10));  // 10ms.
  }

  // The last error should have been EWOULDBLOCK.
  ASSERT_EQ(errno, EWOULDBLOCK);

  ScopedThread send_thread([this]() {
    int flags = 0;
    ASSERT_THAT(flags = fcntl(connected_.get(), F_GETFL), SyscallSucceeds());
    EXPECT_THAT(fcntl(connected_.get(), F_SETFL, flags & ~O_NONBLOCK),
                SyscallSucceeds());

    // Expect the send() to succeed.
    char buffer;
    ASSERT_THAT(RetryEINTR(send)(connected_.get(), &buffer, sizeof(buffer), 0),
                SyscallSucceeds());
  });

  // Set SO_SNDBUF to maximum buffer size allowed.
  buffer_sz = max_buffer_sz >> 1;
  EXPECT_THAT(setsockopt(connected_.get(), SOL_SOCKET, SO_SNDBUF, &buffer_sz,
                         sizeof(buffer_sz)),
              SyscallSucceedsWithValue(0));

  send_thread.Join();
}

// Tests that a socket that holds a lot of unread data still processes the
// ACKs for the data it sends after SO_RCVBUF and SO_SNDBUF are made small.
TEST_P(TcpSocketTest, SendProgressesAfterRcvBufShrinkWithUnreadData) {
  // Queue unread data on the accepted socket.
  FillSocketBuffers(connected_.get(), accepted_.get());
  int unread = 0;
  ASSERT_THAT(ioctl(accepted_.get(), FIONREAD, &unread), SyscallSucceeds());
  ASSERT_GT(unread, 128 << 10);

  // Shrink the buffers of the accepted socket to their minimum values.
  int small = 1;
  ASSERT_THAT(
      setsockopt(accepted_.get(), SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)),
      SyscallSucceeds());
  ASSERT_THAT(
      setsockopt(accepted_.get(), SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)),
      SyscallSucceeds());

  // The accepted socket sends data to the connected socket, which reads it.
  // This requires the accepted socket to process the ACKs it receives.
  constexpr int kSendSize = 256 << 10;
  ScopedThread sender([this]() {
    std::vector<char> buf(kSendSize);
    int sent = 0;
    while (sent < kSendSize) {
      struct pollfd pfd = {.fd = accepted_.get(), .events = POLLOUT};
      int ret = RetryEINTR(poll)(&pfd, 1, kTimeoutMillis);
      if (ret <= 0) {
        ADD_FAILURE() << "sender: poll returned " << ret << " after " << sent
                      << " bytes";
        return;
      }
      int n = RetryEINTR(send)(accepted_.get(), buf.data() + sent,
                               kSendSize - sent, MSG_DONTWAIT);
      if (n < 0 && errno == EWOULDBLOCK) {
        continue;
      }
      ASSERT_GT(n, 0);
      sent += n;
    }
  });

  std::vector<char> rbuf(kSendSize);
  int received = 0;
  while (received < kSendSize) {
    struct pollfd pfd = {.fd = connected_.get(), .events = POLLIN};
    int ret = RetryEINTR(poll)(&pfd, 1, kTimeoutMillis);
    ASSERT_GT(ret, 0) << "receiver: no data after " << received << " bytes";
    int n = RetryEINTR(recv)(connected_.get(), rbuf.data(),
                             kSendSize - received, MSG_DONTWAIT);
    if (n < 0 && errno == EWOULDBLOCK) {
      continue;
    }
    ASSERT_GT(n, 0);
    received += n;
  }
  sender.Join();
}

INSTANTIATE_TEST_SUITE_P(AllInetTests, TcpSocketTest,
                         ::testing::Values(AF_INET, AF_INET6));

// Fixture for tests parameterized by address family that don't want the fixture
// to do things.
using SimpleTcpSocketTest = ::testing::TestWithParam<int>;

TEST_P(SimpleTcpSocketTest, SendUnconnected) {
  int fd;
  ASSERT_THAT(fd = socket(GetParam(), SOCK_STREAM, IPPROTO_TCP),
              SyscallSucceeds());
  FileDescriptor sock_fd(fd);

  char data = '\0';
  EXPECT_THAT(RetryEINTR(send)(fd, &data, sizeof(data), 0),
              SyscallFailsWithErrno(EPIPE));
}

TEST_P(SimpleTcpSocketTest, SendtoWithoutAddressUnconnected) {
  int fd;
  ASSERT_THAT(fd = socket(GetParam(), SOCK_STREAM, IPPROTO_TCP),
              SyscallSucceeds());
  FileDescriptor sock_fd(fd);

  char data = '\0';
  EXPECT_THAT(RetryEINTR(sendto)(fd, &data, sizeof(data), 0, nullptr, 0),
              SyscallFailsWithErrno(EPIPE));
}

TEST_P(SimpleTcpSocketTest, SendtoWithAddressUnconnected) {
  int fd;
  ASSERT_THAT(fd = socket(GetParam(), SOCK_STREAM, IPPROTO_TCP),
              SyscallSucceeds());
  FileDescriptor sock_fd(fd);

  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  char data = '\0';
  EXPECT_THAT(RetryEINTR(sendto)(fd, &data, sizeof(data), 0, AsSockAddr(&addr),
                                 sizeof(addr)),
              SyscallFailsWithErrno(EPIPE));
}

TEST_P(SimpleTcpSocketTest, GetPeerNameUnconnected) {
  int fd;
  ASSERT_THAT(fd = socket(GetParam(), SOCK_STREAM, IPPROTO_TCP),
              SyscallSucceeds());
  FileDescriptor sock_fd(fd);

  sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getpeername(fd, AsSockAddr(&addr), &addrlen),
              SyscallFailsWithErrno(ENOTCONN));
}

TEST_P(SimpleTcpSocketTest, GetSockNameUnbound) {
  int fd;
  ASSERT_THAT(fd = socket(GetParam(), SOCK_STREAM, IPPROTO_TCP),
              SyscallSucceeds());
  FileDescriptor sock_fd(fd);

  sockaddr_storage addr;
  // Ensure that any 0s we read later have been explicitly set by getsockname.
  memset(&addr, -1, sizeof(addr));
  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getsockname(fd, AsSockAddr(&addr), &addrlen), SyscallSucceeds());
  switch (GetParam()) {
    case AF_INET: {
      ASSERT_EQ(addrlen, sizeof(sockaddr_in));
      auto sock_addr_in = reinterpret_cast<const sockaddr_in*>(&addr);
      ASSERT_EQ(sock_addr_in->sin_addr.s_addr, 0);
      ASSERT_EQ(sock_addr_in->sin_port, 0);
      break;
    }
    case AF_INET6: {
      ASSERT_EQ(addrlen, sizeof(sockaddr_in6));
      auto sock_addr_in6 = reinterpret_cast<const sockaddr_in6*>(&addr);
      ASSERT_TRUE(IN6_IS_ADDR_UNSPECIFIED(&sock_addr_in6->sin6_addr));
      ASSERT_EQ(sock_addr_in6->sin6_port, 0);
      break;
    }
    default: {
      ADD_FAILURE() << "unreachable";
      break;
    }
  }
}

TEST_P(TcpSocketTest, FullBuffer) {
  // Set both FDs to be blocking.
  int flags = 0;
  ASSERT_THAT(flags = fcntl(connected_.get(), F_GETFL), SyscallSucceeds());
  EXPECT_THAT(fcntl(connected_.get(), F_SETFL, flags & ~O_NONBLOCK),
              SyscallSucceeds());
  flags = 0;
  ASSERT_THAT(flags = fcntl(accepted_.get(), F_GETFL), SyscallSucceeds());
  EXPECT_THAT(fcntl(accepted_.get(), F_SETFL, flags & ~O_NONBLOCK),
              SyscallSucceeds());

  // 2500 was chosen as a small value that can be set on Linux.
  int set_snd = 2500;
  EXPECT_THAT(setsockopt(connected_.get(), SOL_SOCKET, SO_SNDBUF, &set_snd,
                         sizeof(set_snd)),
              SyscallSucceedsWithValue(0));
  int get_snd = -1;
  socklen_t get_snd_len = sizeof(get_snd);
  EXPECT_THAT(getsockopt(connected_.get(), SOL_SOCKET, SO_SNDBUF, &get_snd,
                         &get_snd_len),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_snd_len, sizeof(get_snd));
  EXPECT_GT(get_snd, 0);

  // 2500 was chosen as a small value that can be set on Linux and gVisor.
  int set_rcv = 2500;
  EXPECT_THAT(setsockopt(accepted_.get(), SOL_SOCKET, SO_RCVBUF, &set_rcv,
                         sizeof(set_rcv)),
              SyscallSucceedsWithValue(0));
  int get_rcv = -1;
  socklen_t get_rcv_len = sizeof(get_rcv);
  EXPECT_THAT(getsockopt(accepted_.get(), SOL_SOCKET, SO_RCVBUF, &get_rcv,
                         &get_rcv_len),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_rcv_len, sizeof(get_rcv));
  EXPECT_GE(get_rcv, 2500);

  // Quick sanity test.
  EXPECT_LT(get_snd + get_rcv, 2500 * IOV_MAX);

  char data[2500] = {};
  std::vector<struct iovec> iovecs;
  for (int i = 0; i < IOV_MAX; i++) {
    struct iovec iov = {};
    iov.iov_base = data;
    iov.iov_len = sizeof(data);
    iovecs.push_back(iov);
  }
  ScopedThread t([this, &iovecs]() {
    int result = -1;
    EXPECT_THAT(result = RetryEINTR(writev)(connected_.get(), iovecs.data(),
                                            iovecs.size()),
                SyscallSucceeds());
    EXPECT_GT(result, 1);
    EXPECT_LT(result, sizeof(data) * iovecs.size());
  });

  char recv = 0;
  EXPECT_THAT(RetryEINTR(read)(accepted_.get(), &recv, 1),
              SyscallSucceedsWithValue(1));
  EXPECT_THAT(close(accepted_.release()), SyscallSucceedsWithValue(0));
}

TEST_P(TcpSocketTest, PollAfterShutdown) {
  ScopedThread client_thread([this]() {
    EXPECT_THAT(shutdown(connected_.get(), SHUT_WR),
                SyscallSucceedsWithValue(0));
    struct pollfd poll_fd = {connected_.get(), POLLIN | POLLERR | POLLHUP, 0};
    EXPECT_THAT(RetryEINTR(poll)(&poll_fd, 1, kTimeoutMillis),
                SyscallSucceedsWithValue(1));
  });

  EXPECT_THAT(shutdown(accepted_.get(), SHUT_WR), SyscallSucceedsWithValue(0));
  struct pollfd poll_fd = {accepted_.get(), POLLIN | POLLERR | POLLHUP, 0};
  EXPECT_THAT(RetryEINTR(poll)(&poll_fd, 1, kTimeoutMillis),
              SyscallSucceedsWithValue(1));
}

TEST_P(SimpleTcpSocketTest, PollAroundAccept) {
  const FileDescriptor listener =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  // Bind to some port.
  ASSERT_THAT(bind(listener.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());
  ASSERT_THAT(listen(listener.get(), SOMAXCONN), SyscallSucceeds());

  // Get the address we're bound to. We need to do this because we're allowing
  // the stack to pick a port for us.
  ASSERT_THAT(getsockname(listener.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());
  switch (GetParam()) {
    case AF_INET:
      ASSERT_EQ(addrlen, sizeof(sockaddr_in));
      break;
    case AF_INET6:
      ASSERT_EQ(addrlen, sizeof(sockaddr_in6));
      break;
  }

  // Before the listener socket receives a connection, it should not be eligible
  // for reading.
  struct pollfd poll_fd = {listener.get(), POLLIN, 0};
  EXPECT_THAT(RetryEINTR(poll)(&poll_fd, /* nfds */ 1, /* timeout */ 0),
              SyscallSucceedsWithValue(0));

  FileDescriptor connector =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(RetryEINTR(connect)(connector.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  // Now that a connection is pending, the listener is ready for a read.
  ASSERT_THAT(
      RetryEINTR(poll)(&poll_fd, /* nfds */ 1, /* infinite timeout */ -1),
      SyscallSucceedsWithValue(1));

  // Accept the connection. This should make the listener no longer ready for a
  // read.
  const FileDescriptor accepted =
      ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.get(), nullptr, nullptr));
  EXPECT_THAT(RetryEINTR(poll)(&poll_fd, /* nfds*/ 1, /* timeout */ 0),
              SyscallSucceedsWithValue(0));
}

TEST_P(SimpleTcpSocketTest, NonBlockingConnectRetry) {
  const FileDescriptor listener =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  // Initialize address to the loopback one.
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  // Bind to some port but don't listen yet.
  ASSERT_THAT(bind(listener.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  // Get the address we're bound to, then connect to it. We need to do this
  // because we're allowing the stack to pick a port for us.
  ASSERT_THAT(getsockname(listener.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());

  FileDescriptor connector =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  // Verify that connect fails.
  ASSERT_THAT(RetryEINTR(connect)(connector.get(), AsSockAddr(&addr), addrlen),
              SyscallFailsWithErrno(ECONNREFUSED));

  // Now start listening
  ASSERT_THAT(listen(listener.get(), SOMAXCONN), SyscallSucceeds());

  // TODO(gvisor.dev/issue/3828): Issuing connect() again on a socket that
  //   failed first connect should succeed.
  if (IsRunningOnGvisor()) {
    ASSERT_THAT(
        RetryEINTR(connect)(connector.get(), AsSockAddr(&addr), addrlen),
        SyscallFailsWithErrno(ECONNABORTED));
    return;
  }

  // Verify that connect now succeeds.
  ASSERT_THAT(RetryEINTR(connect)(connector.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  // Accept the connection.
  const FileDescriptor accepted =
      ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.get(), nullptr, nullptr));
}

// nonBlockingConnectNoListener returns a socket on which a connect that is
// expected to fail has been issued. The address to which the connect is issued
// is written to `addr` and `addrlen`.
PosixErrorOr<FileDescriptor> nonBlockingConnectNoListener(
    const int family, sockaddr_storage& addr, socklen_t& addrlen) {
  // We will first create a socket and bind to ensure we bind a port but will
  // not call listen on this socket.
  // Then we will create a new socket that will connect to the port bound by
  // the first socket and that should fail.
  constexpr int sock_type = SOCK_STREAM | SOCK_NONBLOCK;
  int b_sock;
  RETURN_ERROR_IF_SYSCALL_FAIL(b_sock = socket(family, sock_type, IPPROTO_TCP));
  FileDescriptor b(b_sock);
  EXPECT_THAT(bind(b.get(), AsSockAddr(&addr), addrlen), SyscallSucceeds());

  // Get the address bound by the listening socket.
  EXPECT_THAT(getsockname(b.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());

  // Now create another socket and issue a connect on this one. This connect
  // should fail as there is no listener.
  int c_sock;
  RETURN_ERROR_IF_SYSCALL_FAIL(c_sock = socket(family, sock_type, IPPROTO_TCP));
  FileDescriptor s(c_sock);

  // Now connect to the bound address and this should fail as nothing
  // is listening on the bound address.
  EXPECT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallFailsWithErrno(EINPROGRESS));

  // Wait for the connect to fail.
  struct pollfd poll_fd = {s.get(), POLLERR, 0};
  EXPECT_THAT(RetryEINTR(poll)(&poll_fd, 1, kTimeoutMillis),
              SyscallSucceedsWithValue(1));
  return std::move(s);
}

TEST_P(SimpleTcpSocketTest, NonBlockingConnectNoListener) {
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(
      nonBlockingConnectNoListener(GetParam(), addr, addrlen));
  ASSERT_NE(GetPort(addr).value(), 0);

  int err;
  socklen_t optlen = sizeof(err);
  ASSERT_THAT(getsockopt(s.get(), SOL_SOCKET, SO_ERROR, &err, &optlen),
              SyscallSucceeds());
  ASSERT_EQ(optlen, sizeof(err));
  EXPECT_EQ(err, ECONNREFUSED);

  unsigned char c;
  ASSERT_THAT(read(s.get(), &c, sizeof(c)), SyscallSucceedsWithValue(0));
  int opts;
  EXPECT_THAT(opts = fcntl(s.get(), F_GETFL), SyscallSucceeds());
  opts &= ~O_NONBLOCK;
  EXPECT_THAT(fcntl(s.get(), F_SETFL, opts), SyscallSucceeds());
  // Try connecting again.
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallFailsWithErrno(ECONNABORTED));
}

TEST_P(SimpleTcpSocketTest, ListenConnectParallel) {
  // TODO(b/171436815): Re-enable when S/R is fixed.
  const DisableSave disable_save;
  int family = GetParam();
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);
  constexpr int sock_type = SOCK_STREAM;

  FileDescriptor l =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(family, sock_type, IPPROTO_TCP));
  EXPECT_THAT(bind(l.get(), AsSockAddr(&addr), addrlen), SyscallSucceeds());

  // Get the address bound by the listening socket.
  EXPECT_THAT(getsockname(l.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());

  constexpr int num_threads = 100;
  ScopedThread t([&l]() {
    absl::SleepFor(absl::Microseconds(1000));
    EXPECT_THAT(listen(l.get(), num_threads), SyscallSucceeds());
  });

  // Initiate connects in a separate thread.
  std::vector<std::unique_ptr<ScopedThread>> threads;
  threads.reserve(num_threads);
  for (int i = 0; i < num_threads; i++) {
    threads.push_back(std::make_unique<ScopedThread>([&addr, &addrlen,
                                                      family]() {
      const FileDescriptor c = ASSERT_NO_ERRNO_AND_VALUE(
          Socket(family, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP));

      // Now connect to the bound address and this should fail as nothing
      // is listening on the bound address.
      EXPECT_THAT(RetryEINTR(connect)(c.get(), AsSockAddr(&addr), addrlen),
                  SyscallFailsWithErrno(EINPROGRESS));
      // Wait for the connect to fail or succeed as it can race with the
      // socket listening.
      struct pollfd poll_fd = {c.get(), POLLERR | POLLOUT, 0};
      const int timeout = GvisorPlatform() == Platform::kFuchsia ? -1 : 1000;
      EXPECT_THAT(RetryEINTR(poll)(&poll_fd, 1, timeout),
                  SyscallSucceedsWithValue(1));
    }));
  }
}

TEST_P(SimpleTcpSocketTest, NonBlockingConnectNoListenerRead) {
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(
      nonBlockingConnectNoListener(GetParam(), addr, addrlen));
  ASSERT_NE(GetPort(addr).value(), 0);

  unsigned char c;
  ASSERT_THAT(read(s.get(), &c, 1), SyscallFailsWithErrno(ECONNREFUSED));
  ASSERT_THAT(read(s.get(), &c, 1), SyscallSucceedsWithValue(0));
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallFailsWithErrno(ECONNABORTED));
}

TEST_P(SimpleTcpSocketTest, NonBlockingConnectNoListenerPeek) {
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(
      nonBlockingConnectNoListener(GetParam(), addr, addrlen));
  ASSERT_NE(GetPort(addr).value(), 0);

  unsigned char c;
  ASSERT_THAT(recv(s.get(), &c, 1, MSG_PEEK),
              SyscallFailsWithErrno(ECONNREFUSED));
  ASSERT_THAT(recv(s.get(), &c, 1, MSG_PEEK), SyscallSucceedsWithValue(0));
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallFailsWithErrno(ECONNABORTED));
}

TEST_P(SimpleTcpSocketTest, SelfConnectSendRecv) {
  // Initialize address to the loopback one.
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  ASSERT_THAT((bind)(s.get(), AsSockAddr(&addr), addrlen), SyscallSucceeds());
  // Get the bound port.
  ASSERT_THAT(getsockname(s.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  constexpr int kBufSz = 1 << 20;  // 1 MiB
  std::vector<char> writebuf(kBufSz);

  // Start reading the response in a loop.
  int read_bytes = 0;
  ScopedThread t([&s, &read_bytes]() {
    // Too many syscalls.
    const DisableSave disable_save;

    char readbuf[2500] = {};
    int n = -1;
    while (n != 0) {
      ASSERT_THAT(n = RetryEINTR(read)(s.get(), &readbuf, sizeof(readbuf)),
                  SyscallSucceeds());
      read_bytes += n;
    }
  });

  // Try to send the whole thing.
  int n;
  ASSERT_THAT(n = SendFd(s.get(), writebuf.data(), kBufSz, 0),
              SyscallSucceeds());

  // We should have written the whole thing.
  EXPECT_EQ(n, kBufSz);
  EXPECT_THAT(shutdown(s.get(), SHUT_WR), SyscallSucceedsWithValue(0));
  t.Join();

  // We should have read the whole thing.
  EXPECT_EQ(read_bytes, kBufSz);
}

TEST_P(SimpleTcpSocketTest, SelfConnectSend) {
  // Initialize address to the loopback one.
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  constexpr int max_seg = 256;
  ASSERT_THAT(
      setsockopt(s.get(), SOL_TCP, TCP_MAXSEG, &max_seg, sizeof(max_seg)),
      SyscallSucceeds());

  ASSERT_THAT(bind(s.get(), AsSockAddr(&addr), addrlen), SyscallSucceeds());
  // Get the bound port.
  ASSERT_THAT(getsockname(s.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  // Ensure the write buffer is large enough not to block on a single write.
  size_t write_size = 128 << 10;  // 128 KiB.
  EXPECT_THAT(setsockopt(s.get(), SOL_SOCKET, SO_SNDBUF, &write_size,
                         sizeof(write_size)),
              SyscallSucceedsWithValue(0));

  std::vector<char> writebuf(write_size);

  // Try to send the whole thing.
  int n;
  ASSERT_THAT(n = SendFd(s.get(), writebuf.data(), writebuf.size(), 0),
              SyscallSucceeds());

  // We should have written the whole thing.
  EXPECT_EQ(n, writebuf.size());
  EXPECT_THAT(shutdown(s.get(), SHUT_WR), SyscallSucceedsWithValue(0));
}

TEST_P(SimpleTcpSocketTest, SelfConnectSendShutdownWrite) {
  // Initialize address to the loopback one.
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  ASSERT_THAT(bind(s.get(), AsSockAddr(&addr), addrlen), SyscallSucceeds());
  // Get the bound port.
  ASSERT_THAT(getsockname(s.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  // Write enough data to fill send and receive buffers.
  size_t write_size = 24 << 20;  // 24 MiB.
  std::vector<char> writebuf(write_size);

  ScopedThread t([&s]() {
    absl::SleepFor(absl::Milliseconds(250));
    ASSERT_THAT(shutdown(s.get(), SHUT_WR), SyscallSucceeds());
  });

  // Try to send the whole thing.
  int n;
  ASSERT_THAT(n = SendFd(s.get(), writebuf.data(), writebuf.size(), 0),
              SyscallFailsWithErrno(EPIPE));
}

TEST_P(SimpleTcpSocketTest, SelfConnectRecvShutdownRead) {
  // Initialize address to the loopback one.
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  ASSERT_THAT(bind(s.get(), AsSockAddr(&addr), addrlen), SyscallSucceeds());
  // Get the bound port.
  ASSERT_THAT(getsockname(s.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  ScopedThread t([&s]() {
    absl::SleepFor(absl::Milliseconds(250));
    ASSERT_THAT(shutdown(s.get(), SHUT_RD), SyscallSucceeds());
  });

  char buf[1];
  EXPECT_THAT(recv(s.get(), buf, 0, 0), SyscallSucceedsWithValue(0));
}

void NonBlockingConnect(int family, int16_t pollMask) {
  const FileDescriptor listener =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(family, SOCK_STREAM, IPPROTO_TCP));

  // Initialize address to the loopback one.
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(family));
  socklen_t addrlen = sizeof(addr);

  // Bind to some port then start listening.
  ASSERT_THAT(bind(listener.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  ASSERT_THAT(listen(listener.get(), SOMAXCONN), SyscallSucceeds());

  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(family, SOCK_STREAM, IPPROTO_TCP));

  // Set the FD to O_NONBLOCK.
  int opts;
  ASSERT_THAT(opts = fcntl(s.get(), F_GETFL), SyscallSucceeds());
  opts |= O_NONBLOCK;
  ASSERT_THAT(fcntl(s.get(), F_SETFL, opts), SyscallSucceeds());

  ASSERT_THAT(getsockname(listener.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());

  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallFailsWithErrno(EINPROGRESS));

  int t;
  ASSERT_THAT(t = RetryEINTR(accept)(listener.get(), nullptr, nullptr),
              SyscallSucceeds());

  struct pollfd poll_fd = {s.get(), pollMask, 0};
  EXPECT_THAT(RetryEINTR(poll)(&poll_fd, 1, kTimeoutMillis),
              SyscallSucceedsWithValue(1));

  int err;
  socklen_t optlen = sizeof(err);
  ASSERT_THAT(getsockopt(s.get(), SOL_SOCKET, SO_ERROR, &err, &optlen),
              SyscallSucceeds());
  ASSERT_EQ(optlen, sizeof(err));

  EXPECT_EQ(err, 0);

  EXPECT_THAT(close(t), SyscallSucceeds());
}

TEST_P(SimpleTcpSocketTest, NonBlockingConnect_PollOut) {
  NonBlockingConnect(GetParam(), POLLOUT);
}

TEST_P(SimpleTcpSocketTest, NonBlockingConnect_PollWrNorm) {
  NonBlockingConnect(GetParam(), POLLWRNORM);
}

TEST_P(SimpleTcpSocketTest, NonBlockingConnect_PollWrNorm_PollOut) {
  NonBlockingConnect(GetParam(), POLLWRNORM | POLLOUT);
}

TEST_P(SimpleTcpSocketTest, NonBlockingConnectRemoteClose) {
  const FileDescriptor listener =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  // Initialize address to the loopback one.
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  // Bind to some port then start listening.
  ASSERT_THAT(bind(listener.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  ASSERT_THAT(listen(listener.get(), SOMAXCONN), SyscallSucceeds());

  FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(
      Socket(GetParam(), SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP));

  ASSERT_THAT(getsockname(listener.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());

  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallFailsWithErrno(EINPROGRESS));

  int t;
  ASSERT_THAT(t = RetryEINTR(accept)(listener.get(), nullptr, nullptr),
              SyscallSucceeds());

  EXPECT_THAT(close(t), SyscallSucceeds());

  // Now polling on the FD with a timeout should return 0 corresponding to no
  // FDs ready.
  struct pollfd poll_fd = {s.get(), POLLOUT, 0};
  EXPECT_THAT(RetryEINTR(poll)(&poll_fd, 1, kTimeoutMillis),
              SyscallSucceedsWithValue(1));

  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallFailsWithErrno(EISCONN));
}

// Test that we get an ECONNREFUSED with a blocking socket when no one is
// listening on the other end.
TEST_P(SimpleTcpSocketTest, BlockingConnectRefused) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  // Initialize address to the loopback one.
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  auto reservation = ReserveLocalPort(GetParam(), addr, addrlen);
  ASSERT_NE(GetPort(addr).value(), 0);

  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallFailsWithErrno(ECONNREFUSED));

  // Avoiding triggering save in destructor of s.
  EXPECT_THAT(close(s.release()), SyscallSucceeds());
}

// Test that connecting to a non-listening port and thus receiving a RST is
// handled appropriately by the socket - the port that the socket was bound to
// is released and the expected error is returned.
TEST_P(SimpleTcpSocketTest, CleanupOnConnectionRefused) {
  // Create a socket that is known to not be listening. As is it bound but not
  // listening, when another socket connects to the port, it will refuse..
  FileDescriptor bound_s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  sockaddr_storage bound_addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t bound_addrlen = sizeof(bound_addr);

  ASSERT_THAT(bind(bound_s.get(), AsSockAddr(&bound_addr), bound_addrlen),
              SyscallSucceeds());

  // Get the addresses the socket is bound to because the port is chosen by the
  // stack.
  ASSERT_THAT(
      getsockname(bound_s.get(), AsSockAddr(&bound_addr), &bound_addrlen),
      SyscallSucceeds());

  // Create, initialize, and bind the socket that is used to test connecting to
  // the non-listening port.
  FileDescriptor client_s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  // Initialize client address to the loopback one.
  sockaddr_storage client_addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t client_addrlen = sizeof(client_addr);

  ASSERT_THAT(bind(client_s.get(), AsSockAddr(&client_addr), client_addrlen),
              SyscallSucceeds());

  ASSERT_THAT(
      getsockname(client_s.get(), AsSockAddr(&client_addr), &client_addrlen),
      SyscallSucceeds());

  // Now the test: connect to the bound but not listening socket with the
  // client socket. The bound socket should return a RST and cause the client
  // socket to return an error and clean itself up immediately.
  // The error being ECONNREFUSED diverges with RFC 793, page 37, but does what
  // Linux does.
  ASSERT_THAT(
      RetryEINTR(connect)(client_s.get(),
                          reinterpret_cast<const struct sockaddr*>(&bound_addr),
                          bound_addrlen),
      SyscallFailsWithErrno(ECONNREFUSED));

  FileDescriptor new_s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  // Test binding to the address from the client socket. This should be okay
  // if it was dropped correctly.
  ASSERT_THAT(bind(new_s.get(), AsSockAddr(&client_addr), client_addrlen),
              SyscallSucceeds());

  // Attempt #2, with the new socket and reused addr our connect should fail in
  // the same way as before, not with an EADDRINUSE.
  //
  // TODO(gvisor.dev/issue/3828): 2nd connect on a socket which failed connect
  //   first time should succeed.
  // gVisor never issues the second connect and returns ECONNABORTED instead.
  // Linux actually sends a SYN again and gets a RST and correctly returns
  // ECONNREFUSED.
  if (IsRunningOnGvisor()) {
    ASSERT_THAT(RetryEINTR(connect)(
                    client_s.get(),
                    reinterpret_cast<const struct sockaddr*>(&bound_addr),
                    bound_addrlen),
                SyscallFailsWithErrno(ECONNABORTED));
    return;
  }
  ASSERT_THAT(
      RetryEINTR(connect)(client_s.get(),
                          reinterpret_cast<const struct sockaddr*>(&bound_addr),
                          bound_addrlen),
      SyscallFailsWithErrno(ECONNREFUSED));
}

// Test that we get an ECONNREFUSED with a nonblocking socket.
TEST_P(SimpleTcpSocketTest, NonBlockingConnectRefused) {
  FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(
      Socket(GetParam(), SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP));

  // Initialize address to the loopback one.
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);
  auto reservation = ReserveLocalPort(GetParam(), addr, addrlen);
  ASSERT_NE(GetPort(addr).value(), 0);

  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallFailsWithErrno(EINPROGRESS));

  // We don't need to specify any events to get POLLHUP or POLLERR as these
  // are added before the poll.
  struct pollfd poll_fd = {s.get(), /*events=*/0, 0};
  EXPECT_THAT(RetryEINTR(poll)(&poll_fd, 1, kTimeoutMillis),
              SyscallSucceedsWithValue(1));

  // The ECONNREFUSED should cause us to be woken up with POLLHUP.
  EXPECT_NE(poll_fd.revents & (POLLHUP | POLLERR), 0);

  // Avoiding triggering save in destructor of s.
  EXPECT_THAT(close(s.release()), SyscallSucceeds());
}

// Supported congestion controls can be selected before connecting and are
// inherited by accepted sockets.
TEST_P(SimpleTcpSocketTest, SetCongestionControlSucceedsForSupported) {
  // This is Linux's net/tcp.h TCP_CA_NAME_MAX.
  constexpr int kTcpCaNameMax = 16;

  for (const char* cc : {"reno", "cubic"}) {
    SCOPED_TRACE(cc);
    const FileDescriptor listener =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
    ASSERT_THAT(
        setsockopt(listener.get(), IPPROTO_TCP, TCP_CONGESTION, cc, strlen(cc)),
        SyscallSucceeds());
    const auto check_cc = [cc](int fd) {
      char got_cc[kTcpCaNameMax];
      memset(got_cc, '1', sizeof(got_cc));
      socklen_t optlen = sizeof(got_cc);
      ASSERT_THAT(getsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, got_cc, &optlen),
                  SyscallSucceeds());
      // Linux returns the buffer capacity rather than the algorithm name's
      // length. Compare the full name, including its terminating NUL.
      ASSERT_GE(optlen, strlen(cc) + 1);
      EXPECT_EQ(0, memcmp(got_cc, cc, strlen(cc) + 1));
    };
    ASSERT_NO_FATAL_FAILURE(check_cc(listener.get()));

    sockaddr_storage addr =
        ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
    socklen_t addrlen = sizeof(addr);
    ASSERT_THAT(bind(listener.get(), AsSockAddr(&addr), addrlen),
                SyscallSucceeds());
    ASSERT_THAT(listen(listener.get(), SOMAXCONN), SyscallSucceeds());
    ASSERT_THAT(getsockname(listener.get(), AsSockAddr(&addr), &addrlen),
                SyscallSucceeds());
    const FileDescriptor connector =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
    ASSERT_THAT(
        RetryEINTR(connect)(connector.get(), AsSockAddr(&addr), addrlen),
        SyscallSucceeds());
    const FileDescriptor accepted =
        ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.get(), nullptr, nullptr));
    ASSERT_NO_FATAL_FAILURE(check_cc(accepted.get()));
  }
}

// This test verifies that a getsockopt(...TCP_CONGESTION) behaviour is
// consistent between linux and gvisor when the passed in buffer is smaller than
// kTcpCaNameMax.
TEST_P(SimpleTcpSocketTest, SetGetTCPCongestionShortReadBuffer) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  {
    // Verify that getsockopt/setsockopt work with buffers smaller than
    // kTcpCaNameMax.
    const char kSetCC[] = "cubic";
    ASSERT_THAT(setsockopt(s.get(), IPPROTO_TCP, TCP_CONGESTION, &kSetCC,
                           strlen(kSetCC)),
                SyscallSucceedsWithValue(0));

    char got_cc[sizeof(kSetCC)];
    socklen_t optlen = sizeof(got_cc);
    ASSERT_THAT(
        getsockopt(s.get(), IPPROTO_TCP, TCP_CONGESTION, &got_cc, &optlen),
        SyscallSucceedsWithValue(0));
    EXPECT_EQ(sizeof(got_cc), optlen);
    EXPECT_EQ(0, memcmp(got_cc, kSetCC, sizeof(got_cc)));
  }
}

// This test verifies that a getsockopt(...TCP_CONGESTION) behaviour is
// consistent between linux and gvisor when the passed in buffer is larger than
// kTcpCaNameMax.
TEST_P(SimpleTcpSocketTest, SetGetTCPCongestionLargeReadBuffer) {
  // This is Linux's net/tcp.h TCP_CA_NAME_MAX.
  const int kTcpCaNameMax = 16;

  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  {
    // Verify that getsockopt works with buffers larger than
    // kTcpCaNameMax.
    const char kSetCC[] = "cubic";
    ASSERT_THAT(setsockopt(s.get(), IPPROTO_TCP, TCP_CONGESTION, &kSetCC,
                           strlen(kSetCC)),
                SyscallSucceedsWithValue(0));

    char got_cc[kTcpCaNameMax + 5];
    socklen_t optlen = sizeof(got_cc);
    ASSERT_THAT(
        getsockopt(s.get(), IPPROTO_TCP, TCP_CONGESTION, &got_cc, &optlen),
        SyscallSucceedsWithValue(0));
    // Linux copies the minimum of kTcpCaNameMax or the length of the passed in
    // buffer and sets optlen to the number of bytes actually copied
    // irrespective of the actual length of the congestion control name.
    EXPECT_EQ(kTcpCaNameMax, optlen);
    EXPECT_EQ(0, memcmp(got_cc, kSetCC, sizeof(kSetCC)));
  }
}

// Test that setting an unsupported congestion control algorithm fails for an
// unconnected TCP socket.
TEST_P(SimpleTcpSocketTest, SetCongestionControlFailsForUnsupported) {
  // This is Linux's net/tcp.h TCP_CA_NAME_MAX.
  const int kTcpCaNameMax = 16;

  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  char old_cc[kTcpCaNameMax];
  socklen_t optlen = sizeof(old_cc);
  ASSERT_THAT(
      getsockopt(s.get(), IPPROTO_TCP, TCP_CONGESTION, &old_cc, &optlen),
      SyscallSucceedsWithValue(0));

  const char kSetCC[] = "invalid_ca_kSetCC";
  ASSERT_THAT(
      setsockopt(s.get(), SOL_TCP, TCP_CONGESTION, &kSetCC, strlen(kSetCC)),
      SyscallFailsWithErrno(ENOENT));

  char got_cc[kTcpCaNameMax];
  ASSERT_THAT(
      getsockopt(s.get(), IPPROTO_TCP, TCP_CONGESTION, &got_cc, &optlen),
      SyscallSucceedsWithValue(0));
  // We ignore optlen here as the linux kernel sets optlen to the lower of the
  // size of the buffer passed in or kTcpCaNameMax and not the length of the
  // congestion control algorithm's actual name.
  EXPECT_EQ(0, memcmp(got_cc, old_cc, sizeof(kTcpCaNameMax)));
}

TEST_P(SimpleTcpSocketTest, MaxSegDefault) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  constexpr int kDefaultMSS = 536;
  int tcp_max_seg;
  socklen_t optlen = sizeof(tcp_max_seg);
  ASSERT_THAT(
      getsockopt(s.get(), IPPROTO_TCP, TCP_MAXSEG, &tcp_max_seg, &optlen),
      SyscallSucceedsWithValue(0));

  EXPECT_EQ(kDefaultMSS, tcp_max_seg);
  EXPECT_EQ(sizeof(tcp_max_seg), optlen);
}

TEST_P(SimpleTcpSocketTest, SetMaxSeg) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  constexpr int kDefaultMSS = 536;
  constexpr int kTCPMaxSeg = 1024;
  ASSERT_THAT(setsockopt(s.get(), IPPROTO_TCP, TCP_MAXSEG, &kTCPMaxSeg,
                         sizeof(kTCPMaxSeg)),
              SyscallSucceedsWithValue(0));

  int optval;
  socklen_t optlen = sizeof(optval);
  ASSERT_THAT(getsockopt(s.get(), IPPROTO_TCP, TCP_MAXSEG, &optval, &optlen),
              SyscallSucceedsWithValue(0));
  ASSERT_EQ(optlen, sizeof(optval));

  // In older Linux versions, user_mss value was never actually returned. Linux
  // would always return the default MSS value for an unconnected socket and
  // always return the actual current MSS for a connected one. However, the
  // behavior changed since 34dfde4ad87b ("tcp: Return user_mss for TCP_MAXSEG
  // in CLOSE/LISTEN state if user_mss set"). With this change, user_mss is
  // returned if set for unconnected sockets. So allow both.
  EXPECT_THAT(optval, AnyOf(kDefaultMSS, kTCPMaxSeg));

  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);
  const FileDescriptor listener =
      ASSERT_NO_ERRNO_AND_VALUE(ReserveLocalPort(GetParam(), addr, addrlen));
  ASSERT_THAT(setsockopt(listener.get(), IPPROTO_TCP, TCP_MAXSEG, &kTCPMaxSeg,
                         sizeof(kTCPMaxSeg)),
              SyscallSucceeds());
  ASSERT_THAT(listen(listener.get(), 1), SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());
  const FileDescriptor accepted =
      ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.get(), nullptr, nullptr));

  for (int fd : {s.get(), accepted.get()}) {
    SCOPED_TRACE(fd == s.get() ? "active" : "accepted");
    struct tcp_info info = {};
    socklen_t len = sizeof(info);
    ASSERT_THAT(getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len),
                SyscallSucceeds());
    // The effective send MSS can be smaller than the advertised MSS to
    // allow for TCP options.
    EXPECT_GT(info.tcpi_snd_mss, kDefaultMSS);
    EXPECT_LE(info.tcpi_snd_mss, kTCPMaxSeg);

    // Changing the preference does not renegotiate an established connection.
    constexpr int kNewMSS = 2048;
    ASSERT_THAT(
        setsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &kNewMSS, sizeof(kNewMSS)),
        SyscallSucceeds());
    optlen = sizeof(optval);
    ASSERT_THAT(getsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &optval, &optlen),
                SyscallSucceeds());
    EXPECT_EQ(optval, info.tcpi_snd_mss);
  }
}

TEST_P(SimpleTcpSocketTest, SetMaxSegFailsForInvalidMSSValues) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  {
    constexpr int tcp_max_seg = 10;
    ASSERT_THAT(setsockopt(s.get(), IPPROTO_TCP, TCP_MAXSEG, &tcp_max_seg,
                           sizeof(tcp_max_seg)),
                SyscallFailsWithErrno(EINVAL));
  }
  {
    constexpr int tcp_max_seg = 75000;
    ASSERT_THAT(setsockopt(s.get(), IPPROTO_TCP, TCP_MAXSEG, &tcp_max_seg,
                           sizeof(tcp_max_seg)),
                SyscallFailsWithErrno(EINVAL));
  }
}

TEST_P(SimpleTcpSocketTest, SetTCPUserTimeout) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  {
    constexpr int kTCPUserTimeout = -1;
    EXPECT_THAT(setsockopt(s.get(), IPPROTO_TCP, TCP_USER_TIMEOUT,
                           &kTCPUserTimeout, sizeof(kTCPUserTimeout)),
                SyscallFailsWithErrno(EINVAL));
  }

  // kTCPUserTimeout is in milliseconds.
  constexpr int kTCPUserTimeout = 100;
  ASSERT_THAT(setsockopt(s.get(), IPPROTO_TCP, TCP_USER_TIMEOUT,
                         &kTCPUserTimeout, sizeof(kTCPUserTimeout)),
              SyscallSucceedsWithValue(0));
  int get = -1;
  socklen_t get_len = sizeof(get);
  ASSERT_THAT(
      getsockopt(s.get(), IPPROTO_TCP, TCP_USER_TIMEOUT, &get, &get_len),
      SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_len, sizeof(get));
  EXPECT_EQ(get, kTCPUserTimeout);
}

TEST_P(SimpleTcpSocketTest, SetTCPDeferAcceptNeg) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  // -ve TCP_DEFER_ACCEPT is same as setting it to zero.
  constexpr int kNeg = -1;
  EXPECT_THAT(
      setsockopt(s.get(), IPPROTO_TCP, TCP_DEFER_ACCEPT, &kNeg, sizeof(kNeg)),
      SyscallSucceeds());
  int get = -1;
  socklen_t get_len = sizeof(get);
  ASSERT_THAT(
      getsockopt(s.get(), IPPROTO_TCP, TCP_DEFER_ACCEPT, &get, &get_len),
      SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_len, sizeof(get));
  EXPECT_EQ(get, 0);
}

TEST_P(SimpleTcpSocketTest, GetTCPDeferAcceptDefault) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  int get = -1;
  socklen_t get_len = sizeof(get);
  ASSERT_THAT(
      getsockopt(s.get(), IPPROTO_TCP, TCP_DEFER_ACCEPT, &get, &get_len),
      SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_len, sizeof(get));
  EXPECT_EQ(get, 0);
}

TEST_P(SimpleTcpSocketTest, SetTCPDeferAcceptGreaterThanZero) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  // kTCPDeferAccept is in seconds.
  // NOTE: linux translates seconds to # of retries and back from
  //   #of retries to seconds. Which means only certain values
  //   translate back exactly. That's why we use 3 here, a value of
  //   5 will result in us getting back 7 instead of 5 in the
  //   getsockopt.
  constexpr int kTCPDeferAccept = 3;
  ASSERT_THAT(setsockopt(s.get(), IPPROTO_TCP, TCP_DEFER_ACCEPT,
                         &kTCPDeferAccept, sizeof(kTCPDeferAccept)),
              SyscallSucceeds());
  int get = -1;
  socklen_t get_len = sizeof(get);
  ASSERT_THAT(
      getsockopt(s.get(), IPPROTO_TCP, TCP_DEFER_ACCEPT, &get, &get_len),
      SyscallSucceeds());
  EXPECT_EQ(get_len, sizeof(get));
  EXPECT_EQ(get, kTCPDeferAccept);
}

TEST_P(SimpleTcpSocketTest, RecvOnClosedSocket) {
  auto s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  char buf[1];
  EXPECT_THAT(recv(s.get(), buf, 0, 0), SyscallFailsWithErrno(ENOTCONN));
  EXPECT_THAT(recv(s.get(), buf, sizeof(buf), 0),
              SyscallFailsWithErrno(ENOTCONN));
}

TEST_P(SimpleTcpSocketTest, TCPConnectSoRcvBufRace) {
  auto s = ASSERT_NO_ERRNO_AND_VALUE(
      Socket(GetParam(), SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP));
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);
  auto reservation = ReserveLocalPort(GetParam(), addr, addrlen);
  ASSERT_NE(GetPort(addr).value(), 0);

  RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen);
  int buf_sz = 1 << 18;
  EXPECT_THAT(
      setsockopt(s.get(), SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz)),
      SyscallSucceedsWithValue(0));
}

TEST_P(SimpleTcpSocketTest, SetTCPSynCntLessThanOne) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  int get = -1;
  socklen_t get_len = sizeof(get);
  ASSERT_THAT(getsockopt(s.get(), IPPROTO_TCP, TCP_SYNCNT, &get, &get_len),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_len, sizeof(get));
  int default_syn_cnt = get;

  {
    // TCP_SYNCNT less than 1 should be rejected with an EINVAL.
    constexpr int kZero = 0;
    EXPECT_THAT(
        setsockopt(s.get(), IPPROTO_TCP, TCP_SYNCNT, &kZero, sizeof(kZero)),
        SyscallFailsWithErrno(EINVAL));

    // TCP_SYNCNT less than 1 should be rejected with an EINVAL.
    constexpr int kNeg = -1;
    EXPECT_THAT(
        setsockopt(s.get(), IPPROTO_TCP, TCP_SYNCNT, &kNeg, sizeof(kNeg)),
        SyscallFailsWithErrno(EINVAL));

    int get = -1;
    socklen_t get_len = sizeof(get);

    ASSERT_THAT(getsockopt(s.get(), IPPROTO_TCP, TCP_SYNCNT, &get, &get_len),
                SyscallSucceedsWithValue(0));
    EXPECT_EQ(get_len, sizeof(get));
    EXPECT_EQ(default_syn_cnt, get);
  }
}

TEST_P(SimpleTcpSocketTest, GetTCPSynCntDefault) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  int get = -1;
  socklen_t get_len = sizeof(get);
  constexpr int kDefaultSynCnt = 6;

  ASSERT_THAT(getsockopt(s.get(), IPPROTO_TCP, TCP_SYNCNT, &get, &get_len),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_len, sizeof(get));
  EXPECT_EQ(get, kDefaultSynCnt);
}

TEST_P(SimpleTcpSocketTest, SetTCPSynCntGreaterThanOne) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  constexpr int kTCPSynCnt = 20;
  ASSERT_THAT(setsockopt(s.get(), IPPROTO_TCP, TCP_SYNCNT, &kTCPSynCnt,
                         sizeof(kTCPSynCnt)),
              SyscallSucceeds());

  int get = -1;
  socklen_t get_len = sizeof(get);
  ASSERT_THAT(getsockopt(s.get(), IPPROTO_TCP, TCP_SYNCNT, &get, &get_len),
              SyscallSucceeds());
  EXPECT_EQ(get_len, sizeof(get));
  EXPECT_EQ(get, kTCPSynCnt);
}

TEST_P(SimpleTcpSocketTest, SetTCPSynCntAboveMax) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  int get = -1;
  socklen_t get_len = sizeof(get);
  ASSERT_THAT(getsockopt(s.get(), IPPROTO_TCP, TCP_SYNCNT, &get, &get_len),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_len, sizeof(get));
  int default_syn_cnt = get;
  {
    constexpr int kTCPSynCnt = 256;
    ASSERT_THAT(setsockopt(s.get(), IPPROTO_TCP, TCP_SYNCNT, &kTCPSynCnt,
                           sizeof(kTCPSynCnt)),
                SyscallFailsWithErrno(EINVAL));

    int get = -1;
    socklen_t get_len = sizeof(get);
    ASSERT_THAT(getsockopt(s.get(), IPPROTO_TCP, TCP_SYNCNT, &get, &get_len),
                SyscallSucceeds());
    EXPECT_EQ(get_len, sizeof(get));
    EXPECT_EQ(get, default_syn_cnt);
  }
}

TEST_P(SimpleTcpSocketTest, SetTCPWindowClampBelowMinRcvBuf) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  // Discover minimum receive buf by setting a really low value
  // for the receive buffer.
  constexpr int kZero = 0;
  EXPECT_THAT(setsockopt(s.get(), SOL_SOCKET, SO_RCVBUF, &kZero, sizeof(kZero)),
              SyscallSucceeds());

  // Now retrieve the minimum value for SO_RCVBUF as the set above should
  // have caused SO_RCVBUF for the socket to be set to the minimum.
  int get = -1;
  socklen_t get_len = sizeof(get);
  ASSERT_THAT(getsockopt(s.get(), SOL_SOCKET, SO_RCVBUF, &get, &get_len),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_len, sizeof(get));
  int min_so_rcvbuf = get;

  {
    // TCP_WINDOW_CLAMP less than min_so_rcvbuf/2 should be set to
    // min_so_rcvbuf/2.
    int below_half_min_rcvbuf = min_so_rcvbuf / 2 - 1;
    EXPECT_THAT(
        setsockopt(s.get(), IPPROTO_TCP, TCP_WINDOW_CLAMP,
                   &below_half_min_rcvbuf, sizeof(below_half_min_rcvbuf)),
        SyscallSucceeds());

    int get = -1;
    socklen_t get_len = sizeof(get);

    ASSERT_THAT(
        getsockopt(s.get(), IPPROTO_TCP, TCP_WINDOW_CLAMP, &get, &get_len),
        SyscallSucceedsWithValue(0));
    EXPECT_EQ(get_len, sizeof(get));
    EXPECT_EQ(min_so_rcvbuf / 2, get);
  }
}

TEST_P(SimpleTcpSocketTest, SetTCPWindowClampZeroClosedSocket) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  constexpr int kZero = 0;
  ASSERT_THAT(
      setsockopt(s.get(), IPPROTO_TCP, TCP_WINDOW_CLAMP, &kZero, sizeof(kZero)),
      SyscallSucceeds());

  int get = -1;
  socklen_t get_len = sizeof(get);
  ASSERT_THAT(
      getsockopt(s.get(), IPPROTO_TCP, TCP_WINDOW_CLAMP, &get, &get_len),
      SyscallSucceeds());
  EXPECT_EQ(get_len, sizeof(get));
  EXPECT_EQ(get, kZero);
}

TEST_P(SimpleTcpSocketTest, SetTCPWindowClampAboveHalfMinRcvBuf) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  // Discover minimum receive buf by setting a really low value
  // for the receive buffer.
  constexpr int kZero = 0;
  EXPECT_THAT(setsockopt(s.get(), SOL_SOCKET, SO_RCVBUF, &kZero, sizeof(kZero)),
              SyscallSucceeds());

  // Now retrieve the minimum value for SO_RCVBUF as the set above should
  // have caused SO_RCVBUF for the socket to be set to the minimum.
  int get = -1;
  socklen_t get_len = sizeof(get);
  ASSERT_THAT(getsockopt(s.get(), SOL_SOCKET, SO_RCVBUF, &get, &get_len),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(get_len, sizeof(get));
  int min_so_rcvbuf = get;

  {
    int above_half_min_rcv_buf = min_so_rcvbuf / 2 + 1;
    EXPECT_THAT(
        setsockopt(s.get(), IPPROTO_TCP, TCP_WINDOW_CLAMP,
                   &above_half_min_rcv_buf, sizeof(above_half_min_rcv_buf)),
        SyscallSucceeds());

    int get = -1;
    socklen_t get_len = sizeof(get);

    ASSERT_THAT(
        getsockopt(s.get(), IPPROTO_TCP, TCP_WINDOW_CLAMP, &get, &get_len),
        SyscallSucceedsWithValue(0));
    EXPECT_EQ(get_len, sizeof(get));
    EXPECT_EQ(above_half_min_rcv_buf, get);
  }
}

#ifdef __linux__

// TODO(gvisor.dev/2746): Support SO_ATTACH_FILTER/SO_DETACH_FILTER.
// gVisor currently silently ignores attaching a filter.
TEST_P(SimpleTcpSocketTest, SetSocketAttachDetachFilter) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  // Program generated using sudo tcpdump -i lo tcp and port 1234 -dd
  struct sock_filter code[] = {
      {0x28, 0, 0, 0x0000000c},  {0x15, 0, 6, 0x000086dd},
      {0x30, 0, 0, 0x00000014},  {0x15, 0, 15, 0x00000006},
      {0x28, 0, 0, 0x00000036},  {0x15, 12, 0, 0x000004d2},
      {0x28, 0, 0, 0x00000038},  {0x15, 10, 11, 0x000004d2},
      {0x15, 0, 10, 0x00000800}, {0x30, 0, 0, 0x00000017},
      {0x15, 0, 8, 0x00000006},  {0x28, 0, 0, 0x00000014},
      {0x45, 6, 0, 0x00001fff},  {0xb1, 0, 0, 0x0000000e},
      {0x48, 0, 0, 0x0000000e},  {0x15, 2, 0, 0x000004d2},
      {0x48, 0, 0, 0x00000010},  {0x15, 0, 1, 0x000004d2},
      {0x6, 0, 0, 0x00040000},   {0x6, 0, 0, 0x00000000},
  };
  struct sock_fprog bpf = {
      .len = std::size(code),
      .filter = code,
  };
  int ret =
      setsockopt(s.get(), SOL_SOCKET, SO_ATTACH_FILTER, &bpf, sizeof(bpf));
  if (ret < 0 && errno == EPERM) {
    // Linux 5d39580f68e6 ("tcp: restrict SO_ATTACH_FILTER to priv users")
    // requires CAP_NET_ADMIN over the socket's network namespace.
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  }
  ASSERT_THAT(ret, SyscallSucceeds());

  constexpr int val = 0;
  ASSERT_THAT(
      setsockopt(s.get(), SOL_SOCKET, SO_DETACH_FILTER, &val, sizeof(val)),
      SyscallSucceeds());
}

TEST_P(SimpleTcpSocketTest, SetSocketAttachFilterWithoutNetAdmin) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  struct sock_filter code[] = {{0x6, 0, 0, 0x00040000}};  // ret 0x40000
  struct sock_fprog bpf = {
      .len = std::size(code),
      .filter = code,
  };
  AutoCapability cap(CAP_NET_ADMIN, false);
  int ret =
      setsockopt(s.get(), SOL_SOCKET, SO_ATTACH_FILTER, &bpf, sizeof(bpf));
  if (!IsRunningOnGvisor() || IsRunningWithHostinet()) {
    // Only Linux 5d39580f68e6 ("tcp: restrict SO_ATTACH_FILTER to priv
    // users") and later requires CAP_NET_ADMIN, so this can succeed on
    // old kernels (including with hostinet on an old kernel).
    SKIP_IF(ret == 0);
  }
  EXPECT_THAT(ret, SyscallFailsWithErrno(EPERM));
}

#endif  // __linux__

TEST_P(SimpleTcpSocketTest, SetSocketDetachFilterNoInstalledFilter) {
  // TODO(gvisor.dev/2746): Support SO_ATTACH_FILTER/SO_DETACH_FILTER.
  SKIP_IF(IsRunningOnGvisor());
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  constexpr int val = 0;
  ASSERT_THAT(
      setsockopt(s.get(), SOL_SOCKET, SO_DETACH_FILTER, &val, sizeof(val)),
      SyscallFailsWithErrno(ENOENT));
}

TEST_P(SimpleTcpSocketTest, GetSocketDetachFilter) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  int val = 0;
  socklen_t val_len = sizeof(val);
  ASSERT_THAT(getsockopt(s.get(), SOL_SOCKET, SO_DETACH_FILTER, &val, &val_len),
              SyscallFailsWithErrno(ENOPROTOOPT));
}

TEST_P(SimpleTcpSocketTest, CloseNonConnectedLingerOption) {
  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  constexpr int kLingerTimeout = 10;  // Seconds.

  // Set the SO_LINGER option.
  struct linger sl = {
      .l_onoff = 1,
      .l_linger = kLingerTimeout,
  };
  ASSERT_THAT(setsockopt(s.get(), SOL_SOCKET, SO_LINGER, &sl, sizeof(sl)),
              SyscallSucceeds());

  struct pollfd poll_fd = {
      .fd = s.get(),
      .events = POLLHUP,
  };
  constexpr int kPollTimeoutMs = 0;
  ASSERT_THAT(RetryEINTR(poll)(&poll_fd, 1, kPollTimeoutMs),
              SyscallSucceedsWithValue(1));

  auto const start_time = absl::Now();
  EXPECT_THAT(close(s.release()), SyscallSucceeds());
  auto const end_time = absl::Now();

  // Close() should not linger and return immediately.
  ASSERT_LT((end_time - start_time), absl::Seconds(kLingerTimeout));
}

// Tests that SO_ACCEPTCONN returns non zero value for listening sockets.
TEST_P(TcpSocketTest, GetSocketAcceptConnListener) {
  int got = -1;
  socklen_t length = sizeof(got);
  ASSERT_THAT(
      getsockopt(listener_.get(), SOL_SOCKET, SO_ACCEPTCONN, &got, &length),
      SyscallSucceeds());
  ASSERT_EQ(length, sizeof(got));
  EXPECT_EQ(got, 1);
}

// Tests that SO_ACCEPTCONN returns zero value for not listening sockets.
TEST_P(TcpSocketTest, GetSocketAcceptConnNonListener) {
  int got = -1;
  socklen_t length = sizeof(got);
  ASSERT_THAT(
      getsockopt(connected_.get(), SOL_SOCKET, SO_ACCEPTCONN, &got, &length),
      SyscallSucceeds());
  ASSERT_EQ(length, sizeof(got));
  EXPECT_EQ(got, 0);

  ASSERT_THAT(
      getsockopt(accepted_.get(), SOL_SOCKET, SO_ACCEPTCONN, &got, &length),
      SyscallSucceeds());
  ASSERT_EQ(length, sizeof(got));
  EXPECT_EQ(got, 0);
}

TEST_P(TcpSocketTest, SetPMTUD) {
  // IP_PMTUDISC_WANT should be default.
  int got = -1;
  socklen_t length = sizeof(got);
  ASSERT_THAT(
      getsockopt(accepted_.get(), SOL_IP, IP_MTU_DISCOVER, &got, &length),
      SyscallSucceeds());
  EXPECT_EQ(got, IP_PMTUDISC_WANT);

  // Set and verify each valid PMTUD strategy.
  int strategies[] = {IP_PMTUDISC_DONT, IP_PMTUDISC_WANT, IP_PMTUDISC_DO,
                      IP_PMTUDISC_PROBE};
  for (int strategy : strategies) {
    ASSERT_THAT(
        setsockopt(accepted_.get(), SOL_IP, IP_MTU_DISCOVER, &strategy, length),
        SyscallSucceeds());
    ASSERT_THAT(
        getsockopt(accepted_.get(), SOL_IP, IP_MTU_DISCOVER, &got, &length),
        SyscallSucceeds());
    EXPECT_EQ(got, strategy);
  }

  // Invalid value should fail.
  int invalid = 99;
  EXPECT_THAT(
      setsockopt(accepted_.get(), SOL_IP, IP_MTU_DISCOVER, &invalid, length),
      SyscallFails());
}

TEST_P(SimpleTcpSocketTest, GetSocketAcceptConnWithShutdown) {
  // TODO(b/171345701): Fix the TCP state for listening socket on shutdown.
  SKIP_IF(IsRunningOnGvisor());

  FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  // Initialize address to the loopback one.
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);

  // Bind to some port then start listening.
  ASSERT_THAT(bind(s.get(), AsSockAddr(&addr), addrlen), SyscallSucceeds());

  ASSERT_THAT(listen(s.get(), SOMAXCONN), SyscallSucceeds());

  int got = -1;
  socklen_t length = sizeof(got);
  ASSERT_THAT(getsockopt(s.get(), SOL_SOCKET, SO_ACCEPTCONN, &got, &length),
              SyscallSucceeds());
  ASSERT_EQ(length, sizeof(got));
  EXPECT_EQ(got, 1);

  EXPECT_THAT(shutdown(s.get(), SHUT_RD), SyscallSucceeds());
  ASSERT_THAT(getsockopt(s.get(), SOL_SOCKET, SO_ACCEPTCONN, &got, &length),
              SyscallSucceeds());
  ASSERT_EQ(length, sizeof(got));
  EXPECT_EQ(got, 0);
}

void ShutdownConnectingSocket(int domain, int shutdown_mode) {
  FileDescriptor bound_s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(domain, SOCK_STREAM, IPPROTO_TCP));

  sockaddr_storage bound_addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(domain));
  socklen_t bound_addrlen = sizeof(bound_addr);

  ASSERT_THAT(bind(bound_s.get(), AsSockAddr(&bound_addr), bound_addrlen),
              SyscallSucceeds());

  // Start listening. Use a zero backlog to only allow one connection in the
  // accept queue.
  ASSERT_THAT(listen(bound_s.get(), 0), SyscallSucceeds());

  // Get the addresses the socket is bound to because the port is chosen by the
  // stack.
  ASSERT_THAT(
      getsockname(bound_s.get(), AsSockAddr(&bound_addr), &bound_addrlen),
      SyscallSucceeds());

  // Establish a connection. But do not accept it. That way, subsequent
  // connections will not get a SYN-ACK because the queue is full.
  FileDescriptor connected_s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(domain, SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(
      RetryEINTR(connect)(connected_s.get(),
                          reinterpret_cast<const struct sockaddr*>(&bound_addr),
                          bound_addrlen),
      SyscallSucceeds());

  FileDescriptor connecting_s = ASSERT_NO_ERRNO_AND_VALUE(
      Socket(domain, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP));
  ASSERT_THAT(
      RetryEINTR(connect)(connecting_s.get(),
                          reinterpret_cast<const struct sockaddr*>(&bound_addr),
                          bound_addrlen),
      SyscallFailsWithErrno(EINPROGRESS));

  // Now the test: when a connecting socket is shutdown, the socket should enter
  // an error state.
  EXPECT_THAT(shutdown(connecting_s.get(), shutdown_mode), SyscallSucceeds());

  // We don't need to specify any events to get POLLHUP or POLLERR because these
  // are always tracked.
  struct pollfd poll_fd = {
      .fd = connecting_s.get(),
  };

  EXPECT_THAT(RetryEINTR(poll)(&poll_fd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(poll_fd.revents, POLLHUP | POLLERR);
}

TEST_P(SimpleTcpSocketTest, ShutdownReadConnectingSocket) {
  // TODO(b/175409607): Fix this test for hostinet.
  SKIP_IF(IsRunningWithHostinet());
  ShutdownConnectingSocket(GetParam(), SHUT_RD);
}

TEST_P(SimpleTcpSocketTest, ShutdownWriteConnectingSocket) {
  // TODO(b/175409607): Fix this test for hostinet.
  SKIP_IF(IsRunningWithHostinet());
  ShutdownConnectingSocket(GetParam(), SHUT_WR);
}

TEST_P(SimpleTcpSocketTest, ShutdownReadWriteConnectingSocket) {
  // TODO(b/175409607): Fix this test for hostinet.
  SKIP_IF(IsRunningWithHostinet());
  ShutdownConnectingSocket(GetParam(), SHUT_RDWR);
}

// Tests that connecting to an unspecified address results in ECONNREFUSED.
TEST_P(SimpleTcpSocketTest, ConnectUnspecifiedAddress) {
  sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  memset(&addr, 0, addrlen);
  addr.ss_family = GetParam();
  auto do_connect = [&addr, addrlen]() {
    FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(
        Socket(addr.ss_family, SOCK_STREAM, IPPROTO_TCP));
    ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&addr), addrlen),
                SyscallFailsWithErrno(ECONNREFUSED));
  };
  do_connect();
  // Test the v4 mapped address as well.
  if (GetParam() == AF_INET6) {
    auto sin6 = reinterpret_cast<struct sockaddr_in6*>(&addr);
    sin6->sin6_addr.s6_addr[10] = sin6->sin6_addr.s6_addr[11] = 0xff;
    do_connect();
  }
}

TEST_P(SimpleTcpSocketTest, OnlyAcknowledgeBacklogConnections) {
  // TODO(b/171436815): Re-enable when S/R is fixed.
  const DisableSave disable_save;
  // TODO(b/175409607): Fix this test for hostinet.
  SKIP_IF(IsRunningWithHostinet());

  // At some point, there was a bug in gVisor where a connection could be
  // SYN-ACK'd by the server even if the accept queue was already full. This was
  // possible because once the listener would process an ACK, it would move the
  // new connection in the accept queue asynchronously. It created an
  // opportunity where the listener could process another SYN before completing
  // the delivery that would have filled the accept queue.
  //
  // This test checks that there is no such race on loopback. On other
  // interfaces, where delivery is not synchronous, it is possible for more
  // clients to be in the ESTABLISHED state than there are slots in the accept
  // queue.

  std::array<std::optional<ScopedThread>, 100> threads;
  for (auto& thread : threads) {
    thread.emplace([]() {
      FileDescriptor bound_s = ASSERT_NO_ERRNO_AND_VALUE(
          Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

      sockaddr_storage bound_addr =
          ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
      socklen_t bound_addrlen = sizeof(bound_addr);

      ASSERT_THAT(bind(bound_s.get(), AsSockAddr(&bound_addr), bound_addrlen),
                  SyscallSucceeds());

      // Start listening. Use a zero backlog to only allow one connection in the
      // accept queue.
      ASSERT_THAT(listen(bound_s.get(), 0), SyscallSucceeds());

      // Get the addresses the socket is bound to because the port is chosen by
      // the stack.
      ASSERT_THAT(
          getsockname(bound_s.get(), AsSockAddr(&bound_addr), &bound_addrlen),
          SyscallSucceeds());

      // Establish a connection, but do not accept it.
      FileDescriptor connected_s = ASSERT_NO_ERRNO_AND_VALUE(
          Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
      ASSERT_THAT(RetryEINTR(connect)(
                      connected_s.get(),
                      reinterpret_cast<const struct sockaddr*>(&bound_addr),
                      bound_addrlen),
                  SyscallSucceeds());

      // Immediately attempt to establish another connection. Use non blocking
      // socket because this is expected to timeout.
      FileDescriptor connecting_s = ASSERT_NO_ERRNO_AND_VALUE(
          Socket(GetParam(), SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP));
      ASSERT_THAT(RetryEINTR(connect)(
                      connecting_s.get(),
                      reinterpret_cast<const struct sockaddr*>(&bound_addr),
                      bound_addrlen),
                  SyscallFailsWithErrno(EINPROGRESS));

      struct pollfd poll_fd = {
          .fd = connecting_s.get(),
          .events = POLLOUT,
      };
      EXPECT_THAT(RetryEINTR(poll)(&poll_fd, 1, 10),
                  SyscallSucceedsWithValue(0));
    });
  }
}

TEST_P(SimpleTcpSocketTest, SynRcvdOnListenerShutdown) {
  // TODO(b/171436815): Re-enable when S/R is fixed.
  const DisableSave disable_save;
  FileDescriptor bound_s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));

  sockaddr_storage bound_addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t bound_addrlen = sizeof(bound_addr);

  ASSERT_THAT(bind(bound_s.get(), AsSockAddr(&bound_addr), bound_addrlen),
              SyscallSucceeds());

  // Get the addresses the socket is bound to because the port is chosen by the
  // stack.
  ASSERT_THAT(
      getsockname(bound_s.get(), AsSockAddr(&bound_addr), &bound_addrlen),
      SyscallSucceeds());

  // kBacklog connections are permitted to be in the SYNRCVD state. Select the
  // largest reasonable value; we want to create a situation where at least some
  // of the connections are still in SYNRCVD when we shut down the listener.
  constexpr int kBacklog = 256;
  ASSERT_THAT(listen(bound_s.get(), kBacklog), SyscallSucceeds());

  std::array<std::thread, kBacklog + 1> threads;
  for (auto& thread : threads) {
    FileDescriptor connecting_s = ASSERT_NO_ERRNO_AND_VALUE(
        Socket(GetParam(), SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP));
    ASSERT_THAT(RetryEINTR(connect)(
                    connecting_s.get(),
                    reinterpret_cast<const struct sockaddr*>(&bound_addr),
                    bound_addrlen),
                SyscallFailsWithErrno(EINPROGRESS));
    thread = std::thread([connecting_s = std::move(connecting_s)]() {
      struct pollfd poll_fd = {
          .fd = connecting_s.get(),
      };
      poll_fd.events = std::numeric_limits<decltype(poll_fd.events)>::max();
      ASSERT_THAT(RetryEINTR(poll)(&poll_fd, 1, 1000),
                  SyscallSucceedsWithValue(1));

      int err;
      socklen_t optlen = sizeof(err);
      ASSERT_THAT(
          getsockopt(connecting_s.get(), SOL_SOCKET, SO_ERROR, &err, &optlen),
          SyscallSucceeds());
      ASSERT_EQ(optlen, sizeof(err));

      if (err == 0) {
        EXPECT_EQ(poll_fd.revents, POLLOUT
        // TODO(https://fxbug.dev/42152810): Remove when POLLWRNORM is correctly
        // asserted in Fuchsia.
#if !defined(__Fuchsia__)
                                       | POLLWRNORM
#endif
        );
      } else {
        EXPECT_THAT(err, ::testing::AnyOf(::testing::Eq(ECONNRESET),
                                          ::testing::Eq(ECONNREFUSED)))
            << strerror(err);

        const int revents = poll_fd.revents;

        // It's possible the error arrived *after* poll returned. Fetch the
        // signals again - this time with a zero timeout.
        EXPECT_THAT(RetryEINTR(poll)(&poll_fd, 1, 0),
                    SyscallSucceedsWithValue(1));

        EXPECT_EQ(poll_fd.revents,
        // TODO(https://fxbug.dev/42156248): Remove when other signals are
        // asserted together with POLLERR in Fuchsia.
#if defined(__Fuchsia__)
                  POLLOUT
#else
                  []() {
                    const int expected_revents = POLLIN | POLLOUT | POLLHUP |
                                                 POLLRDNORM | POLLWRNORM |
                                                 POLLRDHUP;
                    // TODO(gvisor.dev/issue/6666): POLLERR is still present
                    // after getsockopt(..., SO_ERROR, ...) call (unless
                    // hostinet is used).
                    if (IsRunningOnGvisor() && !IsRunningWithHostinet()) {
                      return expected_revents | POLLPRI | POLLERR;
                    }
                    return expected_revents;
                  }()
#endif
        );

        EXPECT_THAT(
            // TODO(gvisor.dev/issue/6666): on Linux, POLLERR goes away
            // after the getsockopt(..., SO_ERROR, ...) call, but not on
            // gVisor (unless hostinet is used).
            revents,
            ::testing::AnyOf(
                // If the error arrived after poll returned.
                ::testing::Eq(POLLOUT | POLLWRNORM),
                ::testing::Eq([expected_revents = poll_fd.revents]() -> int {
                  if (IsRunningOnGvisor() && !IsRunningWithHostinet()) {
                    return expected_revents;
                  }
                  return expected_revents | POLLERR;
                }())));
      }
    });
  }

  EXPECT_THAT(shutdown(bound_s.get(), SHUT_RD), SyscallSucceeds());

  for (auto& thread : threads) {
    thread.join();
  }
}

// Fuchsia doesn't have epoll.
#ifdef __linux__

// Ensure that we can S/R when epoll is waiting on a listening socket.
// Regression test for b/280313827.
TEST_P(SimpleTcpSocketTest, EpollListeningSocket) {
  // Create the listening socket.
  int fd;
  ASSERT_THAT(fd = socket(GetParam(), SOCK_STREAM | SOCK_NONBLOCK, 0),
              SyscallSucceeds());
  FileDescriptor sockfd(fd);

  // Bind to some port.
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);
  ASSERT_THAT(bind(sockfd.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());

  // Listen and accept with the expectation that accept fails.
  ASSERT_THAT(listen(sockfd.get(), 2), SyscallSucceeds());
  ASSERT_THAT(accept(sockfd.get(), nullptr, nullptr),
              SyscallFailsWithErrno(EAGAIN));

  // Start a thread that waits a bit, then connects to the listening socket.
  ScopedThread save_and_connect_thread([&]() {
    // Give epoll a chance to start blocking.
    absl::SleepFor(absl::Seconds(1));

    // Save while epoll is blocking.
    MaybeSave();

    // Get the listener's address and connect to it.
    int fd;
    ASSERT_THAT(fd = socket(GetParam(), SOCK_STREAM, 0), SyscallSucceeds());
    FileDescriptor connfd(fd);
    ASSERT_THAT(getsockname(sockfd.get(), AsSockAddr(&addr), &addrlen),
                SyscallSucceeds());
    ASSERT_THAT(RetryEINTR(connect)(connfd.get(), AsSockAddr(&addr), addrlen),
                SyscallSucceeds());
  });

  // Epoll on sockfd.
  ASSERT_THAT(fd = epoll_create(1), SyscallSucceeds());
  FileDescriptor epollfd(fd);
  struct epoll_event event = {};
  event.events = EPOLLIN;
  ASSERT_THAT(epoll_ctl(epollfd.get(), EPOLL_CTL_ADD, sockfd.get(), &event),
              SyscallSucceeds());

  struct epoll_event results = {};
  ASSERT_THAT(RetryEINTR(epoll_wait)(epollfd.get(), &results, 1, 60000),
              SyscallSucceeds());

  save_and_connect_thread.Join();
}

TEST_P(SimpleTcpSocketTest, SetTCPCorkOff) {
  int fd;
  ASSERT_THAT(fd = socket(GetParam(), SOCK_STREAM, IPPROTO_TCP),
              SyscallSucceeds());

  ASSERT_THAT(
      setsockopt(fd, IPPROTO_TCP, TCP_CORK, &kSockOptOff, sizeof(kSockOptOff)),
      SyscallSucceeds());
}

#ifndef SOL_TLS
#define SOL_TLS 282
#endif

#ifndef TCP_ULP
#define TCP_ULP 31
#endif

TEST_P(TcpSocketTest, SetKTLSFails) {
  int opt = 1;
  EXPECT_THAT(
      setsockopt(connected_.get(), SOL_TLS, 1 /* TLS_TX */, &opt, sizeof(opt)),
      SyscallFailsWithErrno(ENOPROTOOPT));

  if (IsRunningOnGvisor()) {
    EXPECT_THAT(
        setsockopt(connected_.get(), SOL_TCP, TCP_ULP, "tls", sizeof("tls")),
        SyscallFailsWithErrno(ENOPROTOOPT));
  }
}
#endif  // __linux__

TEST_P(SimpleTcpSocketTest, SetUnsupportedPMTUDISC) {
  int fd;
  ASSERT_THAT(fd = socket(GetParam(), SOCK_STREAM, IPPROTO_TCP),
              SyscallSucceeds());

  int set = IP_PMTUDISC_INTERFACE;
  socklen_t length = sizeof(set);
  EXPECT_THAT(setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &set, length),
              SyscallSucceeds());
  set = IP_PMTUDISC_OMIT;
  EXPECT_THAT(setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &set, length),
              SyscallSucceeds());
}

// A receiver that is not reading must queue everything the peer sends within
// the advertised window, however small the segments are.
TEST_P(SimpleTcpSocketTest, SmallSegmentsQueuedWhileNotReading) {
  // Checks netstack's receive queue; hostinet uses the host's.
  SKIP_IF(IsRunningWithHostinet());
  const DisableSave ds;  // Too many syscalls.
  constexpr absl::string_view kMsg = "+PONG\r\n";
  constexpr int kMsgLen = kMsg.size();
  constexpr int kWrites = 3000;
  constexpr int kTotal = kWrites * kMsgLen;
  // Large enough to advertise a window for all kTotal bytes, small enough that
  // kWrites segments overflow it if each is charged its full overhead.
  constexpr int kRcvBuf = 64 << 10;
  constexpr absl::Duration kQueueTimeout = absl::Seconds(5);

  FileDescriptor listener =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  sockaddr_storage addr =
      ASSERT_NO_ERRNO_AND_VALUE(InetLoopbackAddrZeroPort(GetParam()));
  socklen_t addrlen = sizeof(addr);
  ASSERT_THAT(bind(listener.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());
  ASSERT_THAT(listen(listener.get(), 1), SyscallSucceeds());
  ASSERT_THAT(getsockname(listener.get(), AsSockAddr(&addr), &addrlen),
              SyscallSucceeds());

  FileDescriptor client =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(setsockopt(client.get(), SOL_SOCKET, SO_RCVBUF, &kRcvBuf,
                         sizeof(kRcvBuf)),
              SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(connect)(client.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());
  FileDescriptor server =
      ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.get(), nullptr, nullptr));
  constexpr int kOne = 1;
  ASSERT_THAT(
      setsockopt(server.get(), IPPROTO_TCP, TCP_NODELAY, &kOne, sizeof(kOne)),
      SyscallSucceeds());

  for (int i = 0; i < kWrites; i++) {
    ASSERT_THAT(RetryEINTR(write)(server.get(), kMsg.data(), kMsgLen),
                SyscallSucceedsWithValue(kMsgLen));
  }

  int queued = 0;
  const absl::Time deadline = absl::Now() + kQueueTimeout;
  while (absl::Now() < deadline) {
    ASSERT_THAT(ioctl(client.get(), FIONREAD, &queued), SyscallSucceeds());
    if (queued == kTotal) {
      break;
    }
    absl::SleepFor(absl::Milliseconds(5));
  }
  ASSERT_EQ(queued, kTotal);

  std::vector<char> received(kTotal);
  int received_len = 0;
  while (received_len < kTotal) {
    int n;
    ASSERT_THAT(
        n = RetryEINTR(read)(client.get(), received.data() + received_len,
                             kTotal - received_len),
        SyscallSucceeds());
    ASSERT_GT(n, 0);
    received_len += n;
  }
  const absl::string_view all(received.data(), kTotal);
  for (int i = 0; i < kWrites; i++) {
    ASSERT_EQ(all.substr(i * kMsgLen, kMsgLen), kMsg) << "message " << i;
  }
}

INSTANTIATE_TEST_SUITE_P(AllInetTests, SimpleTcpSocketTest,
                         ::testing::Values(AF_INET, AF_INET6));

// Disconnect disconnects a socket by connecting it to an AF_UNSPEC address.
int Disconnect(int fd) {
  sockaddr addr = {};
  addr.sa_family = AF_UNSPEC;
  return connect(fd, &addr, sizeof(addr));
}

int SocketError(int fd) {
  int err = -1;
  socklen_t len = sizeof(err);
  EXPECT_THAT(getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len),
              SyscallSucceeds());
  return err;
}

struct BoundSocket {
  FileDescriptor fd;
  sockaddr_storage addr;
  socklen_t addrlen;
};

// BindLoopback returns a socket that is bound to a loopback port chosen by the
// stack.
PosixErrorOr<BoundSocket> BindLoopback(int family) {
  BoundSocket s;
  ASSIGN_OR_RETURN_ERRNO(s.addr, InetLoopbackAddrZeroPort(family));
  s.addrlen = family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
  ASSIGN_OR_RETURN_ERRNO(s.fd, ReserveLocalPort(family, s.addr, s.addrlen));
  return s;
}

PosixErrorOr<BoundSocket> ListenLoopback(int family, int backlog) {
  ASSIGN_OR_RETURN_ERRNO(BoundSocket s, BindLoopback(family));
  RETURN_ERROR_IF_SYSCALL_FAIL(listen(s.fd.get(), backlog));
  return s;
}

// FillAcceptQueue fills the accept queue of a listener with a backlog of 0, so
// that further connections do not get a SYN-ACK.
void FillAcceptQueue(BoundSocket& listener, std::vector<FileDescriptor>* fds) {
  // Linux queues backlog + 1 connections. The sentry adds one to the backlog to
  // do the same, so with hostinet the host queues one more.
  const int count = IsRunningWithHostinet() ? 2 : 1;
  for (int i = 0; i < count; ++i) {
    fds->push_back(ASSERT_NO_ERRNO_AND_VALUE(
        Socket(listener.addr.ss_family, SOCK_STREAM, IPPROTO_TCP)));
    ASSERT_THAT(
        RetryEINTR(connect)(fds->back().get(), AsSockAddr(&listener.addr),
                            listener.addrlen),
        SyscallSucceeds());
  }
}

// SetTimeouts makes sure that a test fails, and does not hang, if a send or
// receive on fd is not unblocked.
void SetTimeouts(int fd) {
  constexpr timeval kTimeout = {.tv_sec = 20};
  ASSERT_THAT(
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &kTimeout, sizeof(kTimeout)),
      SyscallSucceeds());
  ASSERT_THAT(
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &kTimeout, sizeof(kTimeout)),
      SyscallSucceeds());
}

// WaitForSynSent waits until fd has sent a SYN and has no answer to it.
void WaitForSynSent(int fd) {
  const absl::Time deadline = absl::Now() + absl::Milliseconds(kTimeoutMillis);
  tcp_info info = {};
  while (info.tcpi_state != TCP_SYN_SENT) {
    ASSERT_LT(absl::Now(), deadline)
        << "state " << static_cast<int>(info.tcpi_state);
    socklen_t len = sizeof(info);
    ASSERT_THAT(getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len),
                SyscallSucceeds());
  }
}

// ConnectAndExchange connects fd to listener, and sends data both ways.
void ConnectAndExchange(int fd, BoundSocket& listener) {
  ASSERT_THAT(
      RetryEINTR(connect)(fd, AsSockAddr(&listener.addr), listener.addrlen),
      SyscallSucceeds());
  EXPECT_EQ(SocketError(fd), 0);
  const FileDescriptor accepted =
      ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.fd.get(), nullptr, nullptr));

  char buf[4] = {};
  ASSERT_THAT(WriteFd(fd, "abc", 3), SyscallSucceedsWithValue(3));
  ASSERT_THAT(ReadFd(accepted.get(), buf, 3), SyscallSucceedsWithValue(3));
  EXPECT_STREQ(buf, "abc");
  ASSERT_THAT(WriteFd(accepted.get(), "def", 3), SyscallSucceedsWithValue(3));
  ASSERT_THAT(ReadFd(fd, buf, 3), SyscallSucceedsWithValue(3));
  EXPECT_STREQ(buf, "def");

  pollfd pfd = {.fd = fd, .events = POLLIN | POLLOUT | POLLRDHUP};
  EXPECT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLOUT);
}

TEST_P(SimpleTcpSocketTest, DisconnectUnconnected) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  EXPECT_THAT(Disconnect(s.get()), SyscallSucceeds());
  EXPECT_THAT(Disconnect(s.get()), SyscallSucceeds());
  EXPECT_EQ(SocketError(s.get()), 0);
  ConnectAndExchange(s.get(), listener);
}

// A disconnect clears a shutdown of a socket that was not connected.
TEST_P(SimpleTcpSocketTest, DisconnectUnconnectedShutdown) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  for (const bool bound : {false, true}) {
    SCOPED_TRACE(bound ? "bound" : "not bound");
    BoundSocket s = ASSERT_NO_ERRNO_AND_VALUE(BindLoopback(GetParam()));
    if (!bound) {
      s.fd = ASSERT_NO_ERRNO_AND_VALUE(
          Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
    }
    ASSERT_THAT(shutdown(s.fd.get(), SHUT_WR), SyscallFailsWithErrno(ENOTCONN));
    ASSERT_THAT(Disconnect(s.fd.get()), SyscallSucceeds());
    ConnectAndExchange(s.fd.get(), listener);
    ASSERT_THAT(shutdown(s.fd.get(), SHUT_RD), SyscallSucceeds());
    EXPECT_THAT(RetryEINTR(send)(s.fd.get(), "x", 1, MSG_NOSIGNAL),
                SyscallSucceedsWithValue(1));
  }
}

// A disconnect resets a few options, also if there is no connection.
TEST_P(SimpleTcpSocketTest, DisconnectResetsOptions) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  enum class State { kUnbound, kBound, kListening, kConnected };
  for (const State state :
       {State::kUnbound, State::kBound, State::kListening, State::kConnected}) {
    SCOPED_TRACE(absl::StrCat("state ", static_cast<int>(state)));
    // The port is chosen by the stack, so a disconnect of a socket that is only
    // bound keeps it.
    BoundSocket s = ASSERT_NO_ERRNO_AND_VALUE(BindLoopback(GetParam()));
    if (state == State::kUnbound) {
      s.fd = ASSERT_NO_ERRNO_AND_VALUE(
          Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
    } else if (state == State::kListening) {
      ASSERT_THAT(listen(s.fd.get(), 1), SyscallSucceeds());
    } else if (state == State::kConnected) {
      ASSERT_THAT(RetryEINTR(connect)(s.fd.get(), AsSockAddr(&listener.addr),
                                      listener.addrlen),
                  SyscallSucceeds());
    }

    const auto set = [&](int option, int value) {
      ASSERT_THAT(
          setsockopt(s.fd.get(), IPPROTO_TCP, option, &value, sizeof(value)),
          SyscallSucceeds());
    };
    const auto get = [&](int option) {
      int value = -1;
      socklen_t len = sizeof(value);
      EXPECT_THAT(getsockopt(s.fd.get(), IPPROTO_TCP, option, &value, &len),
                  SyscallSucceeds());
      return value;
    };
    const int default_mss = get(TCP_MAXSEG);
    ASSERT_NO_FATAL_FAILURE(set(TCP_WINDOW_CLAMP, 10000));
    ASSERT_NO_FATAL_FAILURE(set(TCP_QUICKACK, 0));
    if (state != State::kConnected) {
      ASSERT_NO_FATAL_FAILURE(set(TCP_MAXSEG, 888));
    }

    ASSERT_THAT(Disconnect(s.fd.get()), SyscallSucceeds());
    EXPECT_EQ(get(TCP_WINDOW_CLAMP), 0);
    EXPECT_EQ(get(TCP_QUICKACK), 1);
    if (state != State::kConnected) {
      EXPECT_EQ(get(TCP_MAXSEG), default_mss);
    }
    if (state == State::kBound) {
      sockaddr_storage addr = {};
      socklen_t addrlen = sizeof(addr);
      ASSERT_THAT(getsockname(s.fd.get(), AsSockAddr(&addr), &addrlen),
                  SyscallSucceeds());
      ASSERT_EQ(addrlen, s.addrlen);
      EXPECT_EQ(memcmp(&addr, &s.addr, addrlen), 0);
    }
  }
}

TEST_P(SimpleTcpSocketTest, DisconnectEstablished) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(setsockopt(s.get(), IPPROTO_TCP, TCP_NODELAY, &kSockOptOn,
                         sizeof(kSockOptOn)),
              SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                  listener.addrlen),
              SyscallSucceeds());
  const FileDescriptor accepted =
      ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.fd.get(), nullptr, nullptr));

  // Leave data unread. The new connection must not return it.
  ASSERT_THAT(WriteFd(accepted.get(), "old", 3), SyscallSucceedsWithValue(3));
  pollfd pfd = {.fd = s.get(), .events = POLLIN};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kTimeoutMillis),
              SyscallSucceedsWithValue(1));

  ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());

  char c;
  EXPECT_THAT(ReadFd(accepted.get(), &c, 1), SyscallFailsWithErrno(ECONNRESET));
  EXPECT_EQ(SocketError(s.get()), ECONNRESET);
  EXPECT_EQ(SocketError(s.get()), 0);
  EXPECT_THAT(RetryEINTR(recv)(s.get(), &c, 1, MSG_DONTWAIT),
              SyscallFailsWithErrno(ENOTCONN));
  EXPECT_THAT(RetryEINTR(send)(s.get(), "x", 1, MSG_NOSIGNAL),
              SyscallFailsWithErrno(EPIPE));
  sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getpeername(s.get(), AsSockAddr(&addr), &addrlen),
              SyscallFailsWithErrno(ENOTCONN));

  int nodelay = 0;
  socklen_t optlen = sizeof(nodelay);
  EXPECT_THAT(getsockopt(s.get(), IPPROTO_TCP, TCP_NODELAY, &nodelay, &optlen),
              SyscallSucceeds());
  EXPECT_EQ(nodelay, kSockOptOn);

  // Disconnect once more, with an error that is not read.
  ConnectAndExchange(s.get(), listener);
  ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
  ConnectAndExchange(s.get(), listener);
}

TEST_P(SimpleTcpSocketTest, DisconnectConnecting) {
  BoundSocket full = ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 0));
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));

  std::vector<FileDescriptor> queued;
  ASSERT_NO_FATAL_FAILURE(FillAcceptQueue(full, &queued));

  const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(
      Socket(GetParam(), SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP));
  ASSERT_THAT(connect(s.get(), AsSockAddr(&full.addr), full.addrlen),
              SyscallFailsWithErrno(EINPROGRESS));
  ASSERT_NO_FATAL_FAILURE(WaitForSynSent(s.get()));

  ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
  EXPECT_EQ(SocketError(s.get()), ECONNRESET);

  int flags;
  ASSERT_THAT(flags = fcntl(s.get(), F_GETFL), SyscallSucceeds());
  ASSERT_THAT(fcntl(s.get(), F_SETFL, flags & ~O_NONBLOCK), SyscallSucceeds());
  ConnectAndExchange(s.get(), listener);
}

TEST_P(SimpleTcpSocketTest, DisconnectRefused) {
  BoundSocket bound = ASSERT_NO_ERRNO_AND_VALUE(BindLoopback(GetParam()));
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(
      RetryEINTR(connect)(s.get(), AsSockAddr(&bound.addr), bound.addrlen),
      SyscallFailsWithErrno(ECONNREFUSED));

  ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
  EXPECT_EQ(SocketError(s.get()), 0);
  ConnectAndExchange(s.get(), listener);
}

TEST_P(SimpleTcpSocketTest, DisconnectPeerReset) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                  listener.addrlen),
              SyscallSucceeds());
  FileDescriptor accepted =
      ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.fd.get(), nullptr, nullptr));
  constexpr linger kReset = {.l_onoff = 1, .l_linger = 0};
  ASSERT_THAT(setsockopt(accepted.get(), SOL_SOCKET, SO_LINGER, &kReset,
                         sizeof(kReset)),
              SyscallSucceeds());
  accepted.reset();
  pollfd pfd = {.fd = s.get(), .events = POLLIN};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kTimeoutMillis),
              SyscallSucceedsWithValue(1));

  ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
  EXPECT_EQ(SocketError(s.get()), ECONNRESET);
  ConnectAndExchange(s.get(), listener);
}

TEST_P(SimpleTcpSocketTest, DisconnectHalfClosed) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  for (const bool local : {true, false}) {
    SCOPED_TRACE(local ? "closed by the socket" : "closed by the peer");
    const FileDescriptor s =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
    ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                    listener.addrlen),
                SyscallSucceeds());
    const FileDescriptor accepted =
        ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.fd.get(), nullptr, nullptr));
    const int closer = local ? s.get() : accepted.get();
    const int reader = local ? accepted.get() : s.get();
    ASSERT_THAT(shutdown(closer, SHUT_WR), SyscallSucceeds());
    char c;
    ASSERT_THAT(ReadFd(reader, &c, 1), SyscallSucceedsWithValue(0));

    ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
    ConnectAndExchange(s.get(), listener);
  }
}

TEST_P(SimpleTcpSocketTest, DisconnectTimeWait) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                  listener.addrlen),
              SyscallSucceeds());
  const FileDescriptor accepted =
      ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.fd.get(), nullptr, nullptr));
  ASSERT_THAT(shutdown(s.get(), SHUT_WR), SyscallSucceeds());
  ASSERT_THAT(shutdown(accepted.get(), SHUT_WR), SyscallSucceeds());
  char c;
  ASSERT_THAT(ReadFd(s.get(), &c, 1), SyscallSucceedsWithValue(0));

  ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
  ConnectAndExchange(s.get(), listener);
}

// A port that was chosen by the caller of bind() is kept. A port that was
// chosen by the stack is not, but the address is.
TEST_P(SimpleTcpSocketTest, DisconnectKeepsBoundAddress) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  BoundSocket free = ASSERT_NO_ERRNO_AND_VALUE(BindLoopback(GetParam()));
  const uint16_t port =
      ASSERT_NO_ERRNO_AND_VALUE(AddrPort(GetParam(), free.addr));
  free.fd.reset();

  for (const uint16_t bind_port : {port, uint16_t{0}}) {
    SCOPED_TRACE(absl::StrCat("bind to port ", bind_port));
    const FileDescriptor s =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
    sockaddr_storage bound = free.addr;
    ASSERT_NO_ERRNO(SetAddrPort(GetParam(), &bound, bind_port));
    ASSERT_THAT(bind(s.get(), AsSockAddr(&bound), free.addrlen),
                SyscallSucceeds());

    for (int i = 0; i < 2; ++i) {
      ConnectAndExchange(s.get(), listener);
      ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
      sockaddr_storage local = {};
      socklen_t locallen = sizeof(local);
      ASSERT_THAT(getsockname(s.get(), AsSockAddr(&local), &locallen),
                  SyscallSucceeds());
      if (bind_port == 0) {
        // The port is only released. Linux still returns it.
        ASSERT_NO_ERRNO(SetAddrPort(GetParam(), &local, 0));
      }
      ASSERT_EQ(locallen, free.addrlen);
      EXPECT_EQ(memcmp(&local, &bound, locallen), 0);
    }
  }
}

TEST_P(SimpleTcpSocketTest, DisconnectListener) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  BoundSocket free = ASSERT_NO_ERRNO_AND_VALUE(BindLoopback(GetParam()));
  free.fd.reset();
  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(bind(s.get(), AsSockAddr(&free.addr), free.addrlen),
              SyscallSucceeds());
  ASSERT_THAT(listen(s.get(), 1), SyscallSucceeds());
  const FileDescriptor client =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(
      RetryEINTR(connect)(client.get(), AsSockAddr(&free.addr), free.addrlen),
      SyscallSucceeds());

  // The connection that was not accepted is reset.
  ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
  EXPECT_EQ(SocketError(s.get()), 0);
  char c;
  EXPECT_THAT(ReadFd(client.get(), &c, 1), SyscallFailsWithErrno(ECONNRESET));
  EXPECT_THAT(accept(s.get(), nullptr, nullptr), SyscallFailsWithErrno(EINVAL));

  // The socket can connect, and then listen on the same port again.
  ConnectAndExchange(s.get(), listener);
  ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
  ASSERT_THAT(listen(s.get(), 1), SyscallSucceeds());
  const FileDescriptor client2 =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(
      RetryEINTR(connect)(client2.get(), AsSockAddr(&free.addr), free.addrlen),
      SyscallSucceeds());
  EXPECT_NO_ERRNO(Accept(s.get(), nullptr, nullptr));
}

// The port of the socket stays reserved, also when another socket shares it.
TEST_P(SimpleTcpSocketTest, DisconnectKeepsSharedPort) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  BoundSocket free = ASSERT_NO_ERRNO_AND_VALUE(BindLoopback(GetParam()));
  free.fd.reset();
  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  const FileDescriptor other =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  for (const int fd : {s.get(), other.get()}) {
    ASSERT_THAT(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &kSockOptOn,
                           sizeof(kSockOptOn)),
                SyscallSucceeds());
  }
  ASSERT_THAT(bind(s.get(), AsSockAddr(&free.addr), free.addrlen),
              SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                  listener.addrlen),
              SyscallSucceeds());
  ASSERT_THAT(bind(other.get(), AsSockAddr(&free.addr), free.addrlen),
              SyscallSucceeds());
  ASSERT_THAT(listen(other.get(), 1), SyscallSucceeds());

  ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
  sockaddr_storage local = {};
  socklen_t locallen = sizeof(local);
  ASSERT_THAT(getsockname(s.get(), AsSockAddr(&local), &locallen),
              SyscallSucceeds());
  EXPECT_EQ(memcmp(&local, &free.addr, locallen), 0);
}

// A socket that is bound to an address, but not to a port, listens on that
// address after a disconnect.
TEST_P(SimpleTcpSocketTest, DisconnectListenKeepsAddress) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  BoundSocket s = ASSERT_NO_ERRNO_AND_VALUE(BindLoopback(GetParam()));
  ConnectAndExchange(s.fd.get(), listener);
  ASSERT_THAT(Disconnect(s.fd.get()), SyscallSucceeds());
  ASSERT_THAT(listen(s.fd.get(), 1), SyscallSucceeds());
  sockaddr_storage local = {};
  socklen_t locallen = sizeof(local);
  ASSERT_THAT(getsockname(s.fd.get(), AsSockAddr(&local), &locallen),
              SyscallSucceeds());
  ASSERT_NO_ERRNO(SetAddrPort(GetParam(), &local, 0));
  ASSERT_NO_ERRNO(SetAddrPort(GetParam(), &s.addr, 0));
  EXPECT_EQ(memcmp(&local, &s.addr, locallen), 0);
}

// A dual-stack socket that connected over IPv4 listens on both protocols after
// a disconnect.
TEST(TcpDisconnectTest, DualStack) {
  BoundSocket listener = ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(AF_INET, 1));
  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP));
  sockaddr_in6 addr = {};
  addr.sin6_family = AF_INET6;
  socklen_t addrlen = sizeof(addr);
  {
    // The port must be set by the caller of bind().
    const FileDescriptor free =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP));
    ASSERT_THAT(bind(free.get(), AsSockAddr(&addr), addrlen),
                SyscallSucceeds());
    ASSERT_THAT(getsockname(free.get(), AsSockAddr(&addr), &addrlen),
                SyscallSucceeds());
  }
  ASSERT_THAT(bind(s.get(), AsSockAddr(&addr), addrlen), SyscallSucceeds());

  sockaddr_in6 to = {};
  to.sin6_family = AF_INET6;
  to.sin6_port = reinterpret_cast<sockaddr_in*>(&listener.addr)->sin_port;
  ASSERT_EQ(inet_pton(AF_INET6, "::ffff:127.0.0.1", &to.sin6_addr), 1);
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&to), sizeof(to)),
              SyscallSucceeds());
  ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());

  // The port is in use for IPv4.
  sockaddr_in addr4 = {};
  addr4.sin_family = AF_INET;
  addr4.sin_port = addr.sin6_port;
  addr4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  const FileDescriptor other =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  EXPECT_THAT(bind(other.get(), AsSockAddr(&addr4), sizeof(addr4)),
              SyscallFailsWithErrno(EADDRINUSE));

  ASSERT_THAT(listen(s.get(), 2), SyscallSucceeds());
  const FileDescriptor client4 =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  EXPECT_THAT(
      RetryEINTR(connect)(client4.get(), AsSockAddr(&addr4), sizeof(addr4)),
      SyscallSucceeds());
  addr.sin6_addr = in6addr_loopback;
  const FileDescriptor client6 =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP));
  EXPECT_THAT(
      RetryEINTR(connect)(client6.get(), AsSockAddr(&addr), sizeof(addr)),
      SyscallSucceeds());
}

// A socket whose connect() failed because another socket already has that
// connection keeps its local address, and can listen or connect elsewhere.
TEST_P(SimpleTcpSocketTest, ListenAfterFailedConnect) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  const FileDescriptor first =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  const FileDescriptor second =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  sockaddr_storage addr = {};
  addr.ss_family = GetParam();
  socklen_t addrlen = listener.addrlen;
  for (const int fd : {first.get(), second.get()}) {
    ASSERT_THAT(
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &kSockOptOn, sizeof(int)),
        SyscallSucceeds());
    // The second socket gets the port of the first one.
    ASSERT_THAT(bind(fd, AsSockAddr(&addr), addrlen), SyscallSucceeds());
    ASSERT_THAT(getsockname(fd, AsSockAddr(&addr), &addrlen),
                SyscallSucceeds());
  }
  ASSERT_THAT(RetryEINTR(connect)(first.get(), AsSockAddr(&listener.addr),
                                  listener.addrlen),
              SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(connect)(second.get(), AsSockAddr(&listener.addr),
                                  listener.addrlen),
              SyscallFailsWithErrno(EADDRNOTAVAIL));

  sockaddr_storage got = {};
  socklen_t gotlen = sizeof(got);
  ASSERT_THAT(getsockname(second.get(), AsSockAddr(&got), &gotlen),
              SyscallSucceeds());
  EXPECT_EQ(memcmp(&got, &addr, addrlen), 0);

  ASSERT_THAT(Disconnect(second.get()), SyscallSucceeds());
  ASSERT_THAT(listen(second.get(), 1), SyscallSucceeds());
  // A connection to the wildcard address reaches the loopback address.
  const FileDescriptor client =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(RetryEINTR(connect)(client.get(), AsSockAddr(&addr), addrlen),
              SyscallSucceeds());
  EXPECT_NO_ERRNO(Accept(second.get(), nullptr, nullptr));
}

// A disconnected dual-stack socket does not take IPv4 connections on a port
// that another socket is bound to.
TEST(TcpDisconnectTest, DualStackPortInUse) {
  BoundSocket listener = ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(AF_INET6, 1));
  sockaddr_in6 addr = {};
  addr.sin6_family = AF_INET6;
  socklen_t addrlen = sizeof(addr);
  {
    // The port must be set by the caller of bind().
    const FileDescriptor free =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP));
    ASSERT_THAT(bind(free.get(), AsSockAddr(&addr), addrlen),
                SyscallSucceeds());
    ASSERT_THAT(getsockname(free.get(), AsSockAddr(&addr), &addrlen),
                SyscallSucceeds());
  }
  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(bind(s.get(), AsSockAddr(&addr), addrlen), SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                  listener.addrlen),
              SyscallSucceeds());

  sockaddr_in addr4 = {};
  addr4.sin_family = AF_INET;
  addr4.sin_port = addr.sin6_port;
  const FileDescriptor other =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  if (bind(other.get(), AsSockAddr(&addr4), sizeof(addr4)) != 0) {
    // Linux keeps the port for IPv4 while the socket is connected.
    EXPECT_EQ(errno, EADDRINUSE);
    return;
  }

  EXPECT_THAT(Disconnect(s.get()), SyscallFailsWithErrno(EADDRINUSE));
  // The socket is not bound any more, so this chooses another port.
  EXPECT_THAT(listen(s.get(), 1), SyscallSucceeds());
  ASSERT_THAT(listen(other.get(), 1), SyscallSucceeds());
  const FileDescriptor client =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  addr4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ASSERT_THAT(
      RetryEINTR(connect)(client.get(), AsSockAddr(&addr4), sizeof(addr4)),
      SyscallSucceeds());
  ASSERT_THAT(fcntl(other.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());
  pollfd pfd = {.fd = other.get(), .events = POLLIN};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kTimeoutMillis),
              SyscallSucceedsWithValue(1));
  ASSERT_NO_ERRNO(Accept(other.get(), nullptr, nullptr));
}

// Data that is not sent before the disconnect does not reach the next peer, and
// the first peer gets a reset.
TEST_P(SimpleTcpSocketTest, DisconnectUnsentData) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  for (const bool closing : {false, true}) {
    SCOPED_TRACE(closing ? "both sides closed" : "open");
    const FileDescriptor s =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
    ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                    listener.addrlen),
                SyscallSucceeds());
    const FileDescriptor accepted =
        ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.fd.get(), nullptr, nullptr));
    ASSERT_NO_FATAL_FAILURE(FillSocketBuffers(s.get(), accepted.get()));
    if (closing) {
      ASSERT_THAT(shutdown(accepted.get(), SHUT_WR), SyscallSucceeds());
      char c;
      ASSERT_THAT(ReadFd(s.get(), &c, 1), SyscallSucceedsWithValue(0));
      ASSERT_THAT(shutdown(s.get(), SHUT_WR), SyscallSucceeds());
    }
    ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
    EXPECT_EQ(SocketError(s.get()), ECONNRESET);
    pollfd pfd = {.fd = accepted.get()};
    EXPECT_THAT(RetryEINTR(poll)(&pfd, 1, kTimeoutMillis),
                SyscallSucceedsWithValue(1));
    EXPECT_NE(pfd.revents & POLLERR, 0);
    ConnectAndExchange(s.get(), listener);
  }
}

// Disconnect an accepted socket.
TEST_P(SimpleTcpSocketTest, DisconnectAccepted) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  BoundSocket listener2 =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  const FileDescriptor client =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  ASSERT_THAT(RetryEINTR(connect)(client.get(), AsSockAddr(&listener.addr),
                                  listener.addrlen),
              SyscallSucceeds());
  const FileDescriptor accepted =
      ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.fd.get(), nullptr, nullptr));
  ASSERT_THAT(Disconnect(accepted.get()), SyscallSucceeds());
  char c;
  EXPECT_THAT(ReadFd(client.get(), &c, 1), SyscallFailsWithErrno(ECONNRESET));

  // The listener was bound to an address, so the socket keeps it.
  sockaddr_storage local = {};
  socklen_t locallen = sizeof(local);
  ASSERT_THAT(getsockname(accepted.get(), AsSockAddr(&local), &locallen),
              SyscallSucceeds());
  // The port is only released. Linux still returns it.
  ASSERT_NO_ERRNO(SetAddrPort(GetParam(), &local, 0));
  sockaddr_storage want = listener.addr;
  ASSERT_NO_ERRNO(SetAddrPort(GetParam(), &want, 0));
  EXPECT_EQ(memcmp(&local, &want, locallen), 0);
  ConnectAndExchange(accepted.get(), listener2);
}

// WaitUntilBlocked waits until the given thread of this process sleeps.
void WaitUntilBlocked(pid_t tid) {
  const std::string path = absl::StrCat("/proc/self/task/", tid, "/stat");
  const absl::Time deadline = absl::Now() + absl::Seconds(20);
  std::string stat;
  do {
    ASSERT_LT(absl::Now(), deadline) << stat;
    ASSERT_NO_ERRNO(GetContents(path, &stat));
    // The state comes after the name, which is in parentheses.
  } while (!absl::StrContains(stat, ") S "));
}

// A disconnect ends the calls that are blocked on the socket. The errno of the
// blocked calls differs between Linux versions, but it is not the errno of a
// timeout.
TEST_P(SimpleTcpSocketTest, DisconnectUnblocksOtherThreads) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  BoundSocket full = ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 0));
  ASSERT_NO_FATAL_FAILURE(SetTimeouts(full.fd.get()));
  std::vector<FileDescriptor> queued;
  ASSERT_NO_FATAL_FAILURE(FillAcceptQueue(full, &queued));

  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  ASSERT_NO_FATAL_FAILURE(SetTimeouts(s.get()));
  const auto not_timeout = ::testing::Not(AnyOf(EAGAIN, EINPROGRESS));
  std::atomic<pid_t> tid = 0;
  const auto wait_until_blocked = [&] {
    while (tid == 0) {
    }
    WaitUntilBlocked(tid);
    tid = 0;
  };
  {
    ScopedThread connecting([&] {
      tid = gettid();
      EXPECT_THAT(connect(s.get(), AsSockAddr(&full.addr), full.addrlen),
                  SyscallFailsWithErrno(not_timeout));
    });
    ASSERT_NO_FATAL_FAILURE(WaitForSynSent(s.get()));
    ASSERT_NO_FATAL_FAILURE(wait_until_blocked());
    ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
  }

  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                  listener.addrlen),
              SyscallSucceeds());
  {
    ScopedThread reading([&] {
      tid = gettid();
      char c;
      EXPECT_THAT(ReadFd(s.get(), &c, 1), SyscallFailsWithErrno(not_timeout));
    });
    ASSERT_NO_FATAL_FAILURE(wait_until_blocked());
    ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
  }

  ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                  listener.addrlen),
              SyscallSucceeds());
  {
    ScopedThread writing([&] {
      tid = gettid();
      const std::vector<char> buf(1 << 20);
      ssize_t n;
      while ((n = send(s.get(), buf.data(), buf.size(), MSG_NOSIGNAL)) > 0) {
      }
      EXPECT_THAT(n, SyscallFailsWithErrno(not_timeout));
    });
    ASSERT_NO_FATAL_FAILURE(wait_until_blocked());
    ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
  }

  for (size_t i = 0; i < queued.size(); ++i) {
    ASSERT_NO_ERRNO(Accept(full.fd.get(), nullptr, nullptr));
  }
  ScopedThread accepting([&] {
    tid = gettid();
    EXPECT_THAT(accept(full.fd.get(), nullptr, nullptr),
                SyscallFailsWithErrno(EINVAL));
  });
  ASSERT_NO_FATAL_FAILURE(wait_until_blocked());
  ASSERT_THAT(Disconnect(full.fd.get()), SyscallSucceeds());
}

// A blocking connect() that starts just after another thread disconnected the
// socket waits for its own connection.
TEST_P(SimpleTcpSocketTest, DisconnectDuringConnect) {
  // With hostinet, a blocking connect() does not wait for a connection that is
  // already in progress.
  SKIP_IF(IsRunningWithHostinet());

  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  BoundSocket full = ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 0));
  std::vector<FileDescriptor> queued;
  ASSERT_NO_FATAL_FAILURE(FillAcceptQueue(full, &queued));

  for (int i = 0; i < 300; ++i) {
    const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(
        Socket(GetParam(), SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP));
    ASSERT_THAT(connect(s.get(), AsSockAddr(&full.addr), full.addrlen),
                SyscallFailsWithErrno(EINPROGRESS));
    int flags;
    ASSERT_THAT(flags = fcntl(s.get(), F_GETFL), SyscallSucceeds());
    ASSERT_THAT(fcntl(s.get(), F_SETFL, flags & ~O_NONBLOCK),
                SyscallSucceeds());

    std::atomic<bool> started = false;
    int error = 0;
    {
      ScopedThread connecting([&] {
        started = true;
        if (RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                listener.addrlen) != 0) {
          error = errno;
        }
      });
      while (!started) {
      }
      ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
    }
    if (error == 0) {
      ASSERT_NO_ERRNO(Accept(listener.fd.get(), nullptr, nullptr));
    } else {
      // The disconnect came later, and ended the connect(). The errno differs
      // between Linux versions.
      ASSERT_THAT(error, ::testing::Not(AnyOf(EALREADY, EINPROGRESS)));
    }
  }
}

// The next send or receive reports the connection that was ended, once.
TEST_P(SimpleTcpSocketTest, DisconnectErrorFromSendAndReceive) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  for (const bool sending : {false, true}) {
    const FileDescriptor s =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
    ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                    listener.addrlen),
                SyscallSucceeds());
    ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
    char c = 0;
    const auto call = [&] {
      return sending ? send(s.get(), &c, 1, MSG_NOSIGNAL)
                     : recv(s.get(), &c, 1, 0);
    };
    EXPECT_THAT(call(), SyscallFailsWithErrno(ECONNRESET));
    EXPECT_THAT(call(), SyscallFailsWithErrno(sending ? EPIPE : ENOTCONN));
    EXPECT_EQ(SocketError(s.get()), 0);
  }
}

// A call that blocks on one connection does not go on with the next one.
TEST_P(SimpleTcpSocketTest, DisconnectAndConnectDuringBlockedCall) {
  // With hostinet, the sentry calls the host again and does not know that the
  // socket has a new connection.
  SKIP_IF(IsRunningWithHostinet());
  if (!IsRunningOnGvisor()) {
    const KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    // Linux checks for this since 6.6.
    SKIP_IF(version.major < 6 || (version.major == 6 && version.minor < 6));
  }

  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  BoundSocket other_listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  // This does not fit in the socket buffers.
  std::vector<char> data(8 << 20, 'a');
  std::vector<char> received(1 << 10);
  int pipe_fds[2];
  ASSERT_THAT(pipe(pipe_fds), SyscallSucceeds());
  const FileDescriptor rfd(pipe_fds[0]), wfd(pipe_fds[1]);
  const TempPath path = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const FileDescriptor file =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path.path(), O_RDWR));
  ASSERT_THAT(ftruncate(file.get(), data.size()), SyscallSucceeds());

  struct {
    const char* name;
    bool sends;
    std::function<ssize_t(int)> call;
  } calls[] = {
      {"read", false,
       [&](int fd) { return read(fd, received.data(), received.size()); }},
      {"recv", false,
       [&](int fd) {
         return recv(fd, received.data(), received.size(), MSG_WAITALL);
       }},
      {"splice", false,
       [&](int fd) { return splice(fd, nullptr, wfd.get(), nullptr, 1, 0); }},
      {"write", true,
       [&](int fd) { return write(fd, data.data(), data.size()); }},
      {"send", true,
       [&](int fd) {
         return send(fd, data.data(), data.size(), MSG_NOSIGNAL);
       }},
      {"sendfile", true,
       [&](int fd) {
         off_t offset = 0;
         return sendfile(fd, file.get(), &offset, data.size());
       }},
  };
  for (const auto& call : calls) {
    SCOPED_TRACE(call.name);
    if (call.name == absl::string_view("sendfile") && !IsRunningOnGvisor()) {
      // Linux 6.8 sends the rest of the file on the new connection.
      continue;
    }
    for (int i = 0; i < 500; ++i) {
      const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(
          Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
      ASSERT_NO_FATAL_FAILURE(SetTimeouts(s.get()));
      ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                      listener.addrlen),
                  SyscallSucceeds());
      const FileDescriptor first = ASSERT_NO_ERRNO_AND_VALUE(
          Accept(listener.fd.get(), nullptr, nullptr));
      FileDescriptor second;
      {
        std::atomic<pid_t> tid = 0;
        ScopedThread blocked([&] {
          tid = gettid();
          const ssize_t n = call.call(s.get());
          if (!call.sends) {
            EXPECT_THAT(n, SyscallFailsWithErrno(EPIPE));
          }
        });
        while (tid == 0) {
        }
        ASSERT_NO_FATAL_FAILURE(WaitUntilBlocked(tid));
        ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
        ASSERT_THAT(
            RetryEINTR(connect)(s.get(), AsSockAddr(&other_listener.addr),
                                other_listener.addrlen),
            SyscallSucceeds());
        // Linux can delay the end of the handshake until there is data.
        ASSERT_THAT(RetryEINTR(send)(s.get(), "c", 1, MSG_NOSIGNAL),
                    SyscallSucceedsWithValue(1));
        second = ASSERT_NO_ERRNO_AND_VALUE(
            Accept(other_listener.fd.get(), nullptr, nullptr));
        if (!call.sends) {
          ASSERT_THAT(WriteFd(second.get(), "b", 1),
                      SyscallSucceedsWithValue(1));
        }
      }
      // The new connection still works, and has no data of the old one.
      char c;
      if (!call.sends) {
        ASSERT_THAT(RetryEINTR(recv)(s.get(), &c, 1, 0),
                    SyscallSucceedsWithValue(1));
        EXPECT_EQ(c, 'b');
      }
      ASSERT_THAT(RetryEINTR(recv)(second.get(), &c, 1, 0),
                  SyscallSucceedsWithValue(1));
      ASSERT_EQ(c, 'c');
      ASSERT_THAT(recv(second.get(), &c, 1, MSG_DONTWAIT),
                  SyscallFailsWithErrno(EAGAIN));
    }
  }
}

// A disconnected socket can be bound again, to another address.
TEST(TcpDisconnectTest, BindOtherAddress) {
  const auto address = [](const char* ip, uint16_t port) {
    sockaddr_in6 addr = {.sin6_family = AF_INET6, .sin6_port = port};
    TEST_CHECK(inet_pton(AF_INET6, ip, &addr.sin6_addr) == 1);
    return addr;
  };
  const auto bind_to = [](int fd, const sockaddr_in6& addr) {
    return bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
  };
  const auto expect_address = [](int fd, const sockaddr_in6& want) {
    sockaddr_in6 got = {};
    socklen_t len = sizeof(got);
    ASSERT_THAT(getsockname(fd, reinterpret_cast<sockaddr*>(&got), &len),
                SyscallSucceeds());
    EXPECT_EQ(memcmp(&got.sin6_addr, &want.sin6_addr, sizeof(in6_addr)), 0);
  };
  const auto v6only = [](int fd) {
    int value = -1;
    socklen_t len = sizeof(value);
    EXPECT_THAT(getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &value, &len),
                SyscallSucceeds());
    return value;
  };
  const auto set_v6only = [](int fd, int value) {
    return setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &value, sizeof(value));
  };
  const sockaddr_in6 v4 = address("::ffff:127.0.0.1", 0);
  const sockaddr_in6 v6 = address("::1", 0);
  // Returns a socket that is bound to addr, and then disconnected.
  const auto disconnected =
      [&](const sockaddr_in6& addr) -> PosixErrorOr<FileDescriptor> {
    ASSIGN_OR_RETURN_ERRNO(FileDescriptor s,
                           Socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP));
    if (bind_to(s.get(), addr) != 0 || listen(s.get(), 1) != 0 ||
        Disconnect(s.get()) != 0) {
      return PosixError(errno, "bind, listen or disconnect failed");
    }
    return s;
  };

  {
    const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(disconnected(v4));
    EXPECT_THAT(bind_to(s.get(), v6), SyscallSucceeds());
    ASSERT_NO_FATAL_FAILURE(expect_address(s.get(), v6));
  }
  {
    // The first bind() made the socket IPv6-only.
    const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(disconnected(v6));
    EXPECT_EQ(v6only(s.get()), 1);
    EXPECT_THAT(bind_to(s.get(), v4), SyscallFailsWithErrno(EINVAL));
    ASSERT_NO_FATAL_FAILURE(expect_address(s.get(), v6));

    // The caller can undo that.
    ASSERT_THAT(set_v6only(s.get(), 0), SyscallSucceeds());
    EXPECT_THAT(bind_to(s.get(), v4), SyscallSucceeds());
    ASSERT_NO_FATAL_FAILURE(expect_address(s.get(), v4));
  }
  {
    // The socket is still IPv6-only when it is bound to the wildcard address.
    const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(disconnected(v6));
    ASSERT_THAT(bind_to(s.get(), address("::", 0)), SyscallSucceeds());
    EXPECT_EQ(v6only(s.get()), 1);
    sockaddr_in6 bound = {};
    socklen_t len = sizeof(bound);
    ASSERT_THAT(getsockname(s.get(), AsSockAddr(&bound), &len),
                SyscallSucceeds());
    const FileDescriptor other =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    sockaddr_in any4 = {.sin_family = AF_INET, .sin_port = bound.sin6_port};
    EXPECT_THAT(bind(other.get(), AsSockAddr(&any4), sizeof(any4)),
                SyscallSucceeds());
  }
  {
    // The kept IPv6 address does not prevent a connection to an IPv4 address.
    const BoundSocket listener =
        ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(AF_INET, 1));
    const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(disconnected(v6));
    const sockaddr_in6 to =
        address("::ffff:127.0.0.1",
                reinterpret_cast<const sockaddr_in*>(&listener.addr)->sin_port);
    EXPECT_THAT(
        connect(s.get(), reinterpret_cast<const sockaddr*>(&to), sizeof(to)),
        SyscallFailsWithErrno(ENETUNREACH));
    ASSERT_THAT(set_v6only(s.get(), 0), SyscallSucceeds());
    EXPECT_THAT(
        RetryEINTR(connect)(s.get(), reinterpret_cast<const sockaddr*>(&to),
                            sizeof(to)),
        SyscallSucceeds());

    // The socket was bound to an address, so it keeps the address that this
    // connection selected. Linux can select another one than 127.0.0.1.
    sockaddr_in6 selected = {};
    socklen_t len = sizeof(selected);
    ASSERT_THAT(getsockname(s.get(), AsSockAddr(&selected), &len),
                SyscallSucceeds());
    EXPECT_TRUE(IN6_IS_ADDR_V4MAPPED(&selected.sin6_addr));
    ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
    ASSERT_NO_FATAL_FAILURE(expect_address(s.get(), selected));
    ASSERT_THAT(listen(s.get(), 1), SyscallSucceeds());
    ASSERT_NO_FATAL_FAILURE(expect_address(s.get(), selected));
  }
  {
    // That is also the case if it was bound to the wildcard address since.
    const BoundSocket listener =
        ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(AF_INET6, 1));
    const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(disconnected(v4));
    ASSERT_THAT(bind_to(s.get(), address("::", 0)), SyscallSucceeds());
    ASSERT_THAT(listen(s.get(), 1), SyscallSucceeds());
    ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
    ASSERT_NO_FATAL_FAILURE(expect_address(s.get(), address("::", 0)));
    ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                    listener.addrlen),
                SyscallSucceeds());
    ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
    ASSERT_NO_FATAL_FAILURE(expect_address(s.get(), v6));
  }
  {
    // listen() on the kept IPv6 address does not set IPV6_V6ONLY again.
    const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(disconnected(v6));
    ASSERT_THAT(set_v6only(s.get(), 0), SyscallSucceeds());
    ASSERT_THAT(listen(s.get(), 1), SyscallSucceeds());
    EXPECT_EQ(v6only(s.get()), 0);
    ASSERT_NO_FATAL_FAILURE(expect_address(s.get(), v6));
    ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
    EXPECT_EQ(v6only(s.get()), 0);
    EXPECT_THAT(bind_to(s.get(), v4), SyscallSucceeds());
  }
  for (const bool wildcard : {false, true}) {
    // The socket can listen again on the kept IPv4 address, but it does not
    // accept connections if it is IPv6-only.
    SCOPED_TRACE(absl::StrCat("wildcard ", wildcard));
    const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(
        disconnected(wildcard ? address("::ffff:0.0.0.0", 0) : v4));
    EXPECT_EQ(v6only(s.get()), 0);
    ASSERT_THAT(set_v6only(s.get(), 1), SyscallSucceeds());
    const auto connect_to_listener = [&](const char* ip) {
      sockaddr_in6 to = {};
      socklen_t len = sizeof(to);
      TEST_PCHECK(getsockname(s.get(), AsSockAddr(&to), &len) == 0);
      to = address(ip, to.sin6_port);
      const FileDescriptor client =
          Socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP).ValueOrDie();
      return RetryEINTR(connect)(client.get(), AsSockAddr(&to), sizeof(to));
    };
    for (int i = 0; i < 2; ++i) {
      ASSERT_THAT(listen(s.get(), 1), SyscallSucceeds());
      for (const char* ip : {"::ffff:127.0.0.1", "::1"}) {
        EXPECT_THAT(connect_to_listener(ip),
                    SyscallFailsWithErrno(ECONNREFUSED));
      }
      ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
      if (!wildcard) {
        ASSERT_NO_FATAL_FAILURE(expect_address(s.get(), v4));
      }
    }
    EXPECT_THAT(bind_to(s.get(), v4), SyscallFailsWithErrno(EINVAL));
    ASSERT_THAT(set_v6only(s.get(), 0), SyscallSucceeds());
    ASSERT_THAT(listen(s.get(), 1), SyscallSucceeds());
    EXPECT_THAT(connect_to_listener("::ffff:127.0.0.1"), SyscallSucceeds());
  }
  for (const char* ip : {"::ffff:0.0.0.0", "::ffff:127.0.0.1"}) {
    // A socket that is bound to an IPv4-mapped address cannot connect to an
    // IPv6 address, because its port is reserved only for IPv4.
    SCOPED_TRACE(ip);
    const BoundSocket listener4 =
        ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(AF_INET, 1));
    const BoundSocket listener6 =
        ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(AF_INET6, 1));
    const uint16_t port4 =
        reinterpret_cast<const sockaddr_in*>(&listener4.addr)->sin_port;
    const FileDescriptor s =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP));
    ASSERT_THAT(bind_to(s.get(), address(ip, 0)), SyscallSucceeds());
    for (int i = 0; i < 2; ++i) {
      EXPECT_THAT(
          connect(s.get(), AsSockAddr(&listener6.addr), listener6.addrlen),
          SyscallFailsWithErrno(EAFNOSUPPORT));
      // The unspecified address stands for the IPv4 loopback address.
      const sockaddr_in6 any = address("::", port4);
      ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&any), sizeof(any)),
                  SyscallSucceeds());
      sockaddr_in6 peer = {};
      socklen_t len = sizeof(peer);
      ASSERT_THAT(getpeername(s.get(), AsSockAddr(&peer), &len),
                  SyscallSucceeds());
      EXPECT_EQ(memcmp(&peer.sin6_addr, &v4.sin6_addr, sizeof(in6_addr)), 0);
      ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
      ASSERT_NO_FATAL_FAILURE(expect_address(s.get(), v4));
    }
  }
  {
    // A bind() that fails because of the port does not leave an address.
    const FileDescriptor other =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP));
    ASSERT_THAT(bind_to(other.get(), v6), SyscallSucceeds());
    sockaddr_in6 used;
    socklen_t len = sizeof(used);
    ASSERT_THAT(
        getsockname(other.get(), reinterpret_cast<sockaddr*>(&used), &len),
        SyscallSucceeds());
    const FileDescriptor unbound =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP));
    EXPECT_THAT(bind_to(unbound.get(), used),
                SyscallFailsWithErrno(EADDRINUSE));
    EXPECT_EQ(v6only(unbound.get()), 0);
    const FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(disconnected(v6));
    EXPECT_THAT(bind_to(s.get(), used), SyscallFailsWithErrno(EADDRINUSE));
    ASSERT_NO_FATAL_FAILURE(expect_address(s.get(), address("::", 0)));
    EXPECT_THAT(bind_to(s.get(), v6), SyscallSucceeds());
  }
}

// Disconnect sockets while the peer sends, so that segments arrive during and
// after the disconnect.
TEST_P(SimpleTcpSocketTest, DisconnectDuringTraffic) {
  BoundSocket listener =
      ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback(GetParam(), 1));
  const FileDescriptor s =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_STREAM, IPPROTO_TCP));
  for (int i = 0; i < 200; ++i) {
    ASSERT_THAT(RetryEINTR(connect)(s.get(), AsSockAddr(&listener.addr),
                                    listener.addrlen),
                SyscallSucceeds());
    const FileDescriptor accepted =
        ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.fd.get(), nullptr, nullptr));
    ASSERT_NO_FATAL_FAILURE(SetTimeouts(accepted.get()));
    ScopedThread sending([&] {
      const std::vector<char> buf(4096);
      while (RetryEINTR(send)(accepted.get(), buf.data(), buf.size(),
                              MSG_NOSIGNAL) > 0) {
      }
    });
    char c;
    ASSERT_THAT(ReadFd(s.get(), &c, 1), SyscallSucceedsWithValue(1));
    ASSERT_THAT(Disconnect(s.get()), SyscallSucceeds());
  }
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
