// Copyright 2019 The gVisor Authors.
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
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <tuple>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/epoll_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/signal_util.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"

// This file contains tests specific to connecting to host UDS managed outside
// the sandbox / test.
//
// A set of ultity sockets will be created externally in $TEST_UDS_TREE and
// $TEST_UDS_ATTACH_TREE for these tests to interact with.

namespace gvisor {
namespace testing {

namespace {

struct ProtocolSocket {
  int protocol;
  std::string name;
};

// An unprivileged identity with no group of its own on the sockets, so that
// only a supplementary group can grant access.
constexpr uid_t kUnprivilegedUid = 65534;
constexpr gid_t kUnprivilegedGid = 65534;

// The group of the echo-group socket. Must match echoGroupGID in
// test/uds/uds.go.
constexpr gid_t kEchoGroupGid = 65533;

// Parameter is (socket root dir, ProtocolSocket).
using GoferStreamSeqpacketTest =
    ::testing::TestWithParam<std::tuple<std::string, ProtocolSocket>>;

// Connect to a socket and verify that write/read work.
//
// An "echo" socket doesn't work for dgram sockets because our socket is
// unnamed. The server thus has no way to reply to us.
TEST_P(GoferStreamSeqpacketTest, Echo) {
  std::string env;
  ProtocolSocket proto;
  std::tie(env, proto) = GetParam();

  char* val = getenv(env.c_str());
  ASSERT_NE(val, nullptr);
  std::string root(val);

  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_UNIX, proto.protocol, 0));

  std::string socket_path = JoinPath(root, proto.name, "echo");

  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, socket_path.c_str(), socket_path.length());

  ASSERT_THAT(connect(sock.get(), reinterpret_cast<struct sockaddr*>(&addr),
                      sizeof(addr)),
              SyscallSucceeds());

  constexpr int kBufferSize = 64;
  char send_buffer[kBufferSize];
  memset(send_buffer, 'a', sizeof(send_buffer));

  ASSERT_THAT(WriteFd(sock.get(), send_buffer, sizeof(send_buffer)),
              SyscallSucceedsWithValue(sizeof(send_buffer)));

  char recv_buffer[kBufferSize];
  ASSERT_THAT(ReadFd(sock.get(), recv_buffer, sizeof(recv_buffer)),
              SyscallSucceedsWithValue(sizeof(recv_buffer)));
  ASSERT_EQ(0, memcmp(send_buffer, recv_buffer, sizeof(send_buffer)));
}

// It is not possible to connect to a bound but non-listening socket.
TEST_P(GoferStreamSeqpacketTest, NonListening) {
  std::string env;
  ProtocolSocket proto;
  std::tie(env, proto) = GetParam();

  char* val = getenv(env.c_str());
  ASSERT_NE(val, nullptr);
  std::string root(val);

  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_UNIX, proto.protocol, 0));

  std::string socket_path = JoinPath(root, proto.name, "nonlistening");

  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, socket_path.c_str(), socket_path.length());

  ASSERT_THAT(connect(sock.get(), reinterpret_cast<struct sockaddr*>(&addr),
                      sizeof(addr)),
              SyscallFailsWithErrno(ECONNREFUSED));
}

INSTANTIATE_TEST_SUITE_P(
    StreamSeqpacket, GoferStreamSeqpacketTest,
    ::testing::Combine(
        // Test access via standard path and attach point.
        ::testing::Values("TEST_UDS_TREE", "TEST_UDS_ATTACH_TREE"),
        ::testing::Values(ProtocolSocket{SOCK_STREAM, "stream"},
                          ProtocolSocket{SOCK_SEQPACKET, "seqpacket"})));

TEST(GoferDatagramEpollTest, WakesAfterHostDrain) {
  const char* root = getenv("TEST_UDS_TREE");
  ASSERT_NE(root, nullptr);
  auto connect_to = [&](int fd, const char* name) {
    const std::string path = JoinPath(root, name);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    ASSERT_LT(path.size(), sizeof(addr.sun_path));
    memcpy(addr.sun_path, path.data(), path.size());
    ASSERT_THAT(
        connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)),
        SyscallSucceeds());
  };
  const FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_UNIX, SOCK_DGRAM, 0));
  ASSERT_NO_FATAL_FAILURE(connect_to(sock.get(), "dgram/gated"));
  const FileDescriptor control =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_UNIX, SOCK_STREAM, 0));
  ASSERT_NO_FATAL_FAILURE(connect_to(control.get(), "dgram/gated-drain"));

  constexpr char kPayload = 'x';
  uint32_t sent = 0;
  while (true) {
    const ssize_t n =
        RetryEINTR(send)(sock.get(), &kPayload, sizeof(kPayload), MSG_DONTWAIT);
    if (n < 0) {
      ASSERT_THAT(n, SyscallFailsWithErrno(EAGAIN));
      break;
    }
    ASSERT_THAT(n, SyscallSucceedsWithValue(sizeof(kPayload)));
    sent += n;
  }
  ASSERT_GT(sent, 0u);

  // Request a signal for I/O events before the check that the socket is not
  // writable: Linux signals only if a check failed since the request. Its
  // default action is to ignore it, so an extra signal does no harm when it is
  // unblocked. The kernel keeps only the first one while it is blocked.
  constexpr int kSignal = SIGURG;
  const auto scoped_mask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_BLOCK, kSignal));
  ASSERT_THAT(fcntl(sock.get(), F_SETSIG, kSignal), SyscallSucceeds());
  ASSERT_THAT(fcntl(sock.get(), F_SETOWN, getpid()), SyscallSucceeds());
  const int flags = fcntl(sock.get(), F_GETFL);
  ASSERT_THAT(flags, SyscallSucceeds());
  ASSERT_THAT(fcntl(sock.get(), F_SETFL, flags | O_ASYNC), SyscallSucceeds());

  const FileDescriptor epoll_fd = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  ASSERT_NO_ERRNO(RegisterEpollFD(epoll_fd.get(), sock.get(), EPOLLOUT, 0));
  epoll_event event;
  ASSERT_THAT(RetryEINTR(epoll_wait)(epoll_fd.get(), &event, /*maxevents=*/1,
                                     /*timeout=*/0),
              SyscallSucceedsWithValue(0));

  // The host sends back the contents of the datagrams that it removes from the
  // full queue.
  const uint32_t count = htonl(sent);
  ASSERT_THAT(WriteFd(control.get(), &count, sizeof(count)),
              SyscallSucceedsWithValue(sizeof(count)));
  std::string reply(sent, '\0');
  ASSERT_THAT(ReadFd(control.get(), reply.data(), reply.size()),
              SyscallSucceedsWithValue(sent));
  ASSERT_EQ(reply, std::string(sent, kPayload));
  constexpr int kInfiniteTimeout = -1;
  ASSERT_THAT(RetryEINTR(epoll_wait)(epoll_fd.get(), &event, /*maxevents=*/1,
                                     kInfiniteTimeout),
              SyscallSucceedsWithValue(1));
  EXPECT_NE(event.events & EPOLLOUT, 0u);
  struct pollfd pfd = {.fd = sock.get(), .events = POLLOUT};
  EXPECT_THAT(RetryEINTR(poll)(&pfd, /*nfds=*/1, /*timeout=*/0),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLOUT);

  // The socket became writable, and never became readable.
  sigset_t signals;
  sigemptyset(&signals);
  sigaddset(&signals, kSignal);
  siginfo_t info;
  ASSERT_THAT(RetryEINTR(sigwaitinfo)(&signals, &info),
              SyscallSucceedsWithValue(kSignal));
  EXPECT_EQ(info.si_band & (POLLIN | POLLOUT), POLLOUT);
}

// Parameter is socket root dir.
using GoferDgramTest = ::testing::TestWithParam<std::string>;

// Connect to a socket and verify that write works.
//
// An "echo" socket doesn't work for dgram sockets because our socket is
// unnamed. The server thus has no way to reply to us.
TEST_P(GoferDgramTest, Null) {
  std::string env = GetParam();
  char* val = getenv(env.c_str());
  ASSERT_NE(val, nullptr);
  std::string root(val);

  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_UNIX, SOCK_DGRAM, 0));

  std::string socket_path = JoinPath(root, "dgram/null");

  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, socket_path.c_str(), socket_path.length());

  ASSERT_THAT(connect(sock.get(), reinterpret_cast<struct sockaddr*>(&addr),
                      sizeof(addr)),
              SyscallSucceeds());

  constexpr int kBufferSize = 64;
  char send_buffer[kBufferSize];
  memset(send_buffer, 'a', sizeof(send_buffer));

  ASSERT_THAT(WriteFd(sock.get(), send_buffer, sizeof(send_buffer)),
              SyscallSucceedsWithValue(sizeof(send_buffer)));
}

INSTANTIATE_TEST_SUITE_P(Dgram, GoferDgramTest,
                         // Test access via standard path and attach point.
                         ::testing::Values("TEST_UDS_TREE",
                                           "TEST_UDS_ATTACH_TREE"));

// Connect to a socket that only its group may reach, holding that group as a
// supplementary group, as a user in the docker group does for docker.sock.
TEST(GoferStreamTest, ConnectWithSupplementaryGroup) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETGID)));

  char* val = getenv("TEST_UDS_TREE");
  ASSERT_NE(val, nullptr);
  std::string socket_path = JoinPath(val, "stream", "echo-group");

  struct stat st;
  ASSERT_THAT(stat(socket_path.c_str(), &st), SyscallSucceeds());
  const gid_t group = st.st_gid;
  // Only the socket's group may reach it. The test runner gives it that group
  // only when running as root; a rootless runner's gofer cannot take on the
  // application's identity anyway (its user namespace maps only root).
  SKIP_IF((st.st_mode & 0777) != 0660 || group != kEchoGroupGid);

  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, socket_path.c_str(), socket_path.length());

  // With the socket's group as a supplementary group, connect succeeds.
  EXPECT_THAT(
      InForkedProcess([&] {
        TEST_PCHECK(setgroups(1, &group) == 0);
        TEST_PCHECK(setresgid(kUnprivilegedGid, kUnprivilegedGid,
                              kUnprivilegedGid) == 0);
        TEST_PCHECK(setresuid(kUnprivilegedUid, kUnprivilegedUid,
                              kUnprivilegedUid) == 0);
        int sock = socket(AF_UNIX, SOCK_STREAM, 0);
        TEST_PCHECK(sock >= 0);
        TEST_PCHECK(connect(sock, reinterpret_cast<struct sockaddr*>(&addr),
                            sizeof(addr)) == 0);
      }),
      IsPosixErrorOkAndHolds(0));

  // Without it, connect fails.
  EXPECT_THAT(InForkedProcess([&] {
                TEST_PCHECK(setgroups(0, nullptr) == 0);
                TEST_PCHECK(setresgid(kUnprivilegedGid, kUnprivilegedGid,
                                      kUnprivilegedGid) == 0);
                TEST_PCHECK(setresuid(kUnprivilegedUid, kUnprivilegedUid,
                                      kUnprivilegedUid) == 0);
                int sock = socket(AF_UNIX, SOCK_STREAM, 0);
                TEST_PCHECK(sock >= 0);
                TEST_CHECK_ERRNO(
                    connect(sock, reinterpret_cast<struct sockaddr*>(&addr),
                            sizeof(addr)),
                    EACCES);
              }),
              IsPosixErrorOkAndHolds(0));
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
