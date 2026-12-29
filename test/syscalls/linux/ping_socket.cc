// Copyright 2020 The gVisor Authors.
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
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <cctype>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/algorithm/container.h"
#include "absl/base/attributes.h"
#include "absl/strings/numbers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_join.h"
#include "absl/strings/str_split.h"
#include "absl/types/optional.h"
#include "test/syscalls/linux/ip_socket_test_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/memory_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"

// Note: These tests require /proc/sys/net/ipv4/ping_group_range to be
// configured to allow the tester to create ping sockets (see icmp(7)).

namespace gvisor {
namespace testing {
namespace {

// Returns the protocol of ping sockets of the given family.
int PingProtocol(int family) {
  return family == AF_INET ? static_cast<int>(IPPROTO_ICMP)
                           : static_cast<int>(IPPROTO_ICMPV6);
}

PosixErrorOr<FileDescriptor> PingSocket(int family) {
  return Socket(family, SOCK_DGRAM, PingProtocol(family));
}

// Returns whether the caller may create ping sockets of the given family.
PosixErrorOr<bool> PingSocketsAllowed(int family) {
  auto s = PingSocket(family);
  if (s.ok()) {
    return true;
  }
  const int errno_value = s.error().errno_value();
  if (errno_value == EACCES ||
      (family == AF_INET6 && errno_value == EAFNOSUPPORT)) {
    return false;
  }
  return s.error();
}

int Bind(int fd, const TestAddress& addr) {
  return bind(fd, AsSockAddr(&addr.addr), addr.addr_len);
}

int Connect(int fd, const TestAddress& addr) {
  return connect(fd, AsSockAddr(&addr.addr), addr.addr_len);
}

// Returns the identifier of the ping socket fd.
PosixErrorOr<uint16_t> Ident(int fd) {
  sockaddr_storage addr;
  socklen_t addrlen = sizeof(addr);
  RETURN_ERROR_IF_SYSCALL_FAIL(getsockname(fd, AsSockAddr(&addr), &addrlen));
  uint16_t port;
  ASSIGN_OR_RETURN_ERRNO(port, AddrPort(addr.ss_family, addr));
  return ntohs(port);
}

// Waits for the reply to an echo request with sequence number seq that the
// ping socket fd sent to a loopback address. If the reply can go to another
// socket by mistake, other_fd is that socket, and it has no unread datagrams.
void WaitForEchoReply(int fd, uint16_t seq, int other_fd = -1) {
  // Netstack delivers the reply before the send returns, so a reply that is
  // not there is lost. Linux can deliver it later, and has no event for a lost
  // reply, so wait until one of the sockets receives it.
  constexpr int kInfiniteTimeout = -1;
  const int timeout =
      IsRunningOnGvisor() && !IsRunningWithHostinet() ? 0 : kInfiniteTimeout;
  // poll ignores a negative file descriptor.
  pollfd pfds[] = {
      {.fd = fd, .events = POLLIN},
      {.fd = other_fd, .events = POLLIN},
  };
  ASSERT_THAT(RetryEINTR(poll)(pfds, std::size(pfds), timeout),
              SyscallSucceeds());
  ASSERT_EQ(pfds[0].revents, POLLIN)
      << "no reply with sequence number " << seq
      << "; events of the other socket: " << pfds[1].revents;
}

constexpr char kLoopbackDevice[] = "lo";

constexpr char kPortRangeFile[] = "/proc/sys/net/ipv4/ip_local_port_range";

// Narrows the ephemeral port range to at most ports ports until restore is
// destroyed, and sets first and last to the bounds of the range. Skips the test
// if it cannot change the range and the range is wider.
void NarrowPortRange(int ports, std::optional<Cleanup>& restore, int& first,
                     int& last) {
  const std::string range =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(kPortRangeFile));
  std::vector<std::string> bounds =
      absl::StrSplit(range, absl::ByAnyChar("\t \n"), absl::SkipEmpty());
  ASSERT_EQ(bounds.size(), 2) << range;
  ASSERT_TRUE(absl::SimpleAtoi(bounds[0], &first)) << range;
  ASSERT_TRUE(absl::SimpleAtoi(bounds[1], &last)) << range;
  if (last - first + 1 <= ports) {
    return;
  }
  const PosixError narrowed =
      SetContents(kPortRangeFile, absl::StrCat(first, " ", first + ports - 1));
  if (narrowed.ok()) {
    last = first + ports - 1;
    restore.emplace(
        [range] { EXPECT_NO_ERRNO(SetContents(kPortRangeFile, range)); });
    return;
  }
  // The sandbox's own network stack lets the test change the range.
  if (IsRunningOnGvisor() && !IsRunningWithHostinet()) {
    ASSERT_NO_ERRNO(narrowed);
  }
  ASSERT_THAT(narrowed.errno_value(), ::testing::AnyOf(EACCES, EPERM))
      << narrowed;
  GTEST_SKIP() << "cannot narrow the ephemeral port range";
}

// Closes holder, one of the sockets that use all the identifiers, and expects
// that a new socket gets an identifier when it connects.
void ExpectConnectAfterClose(FileDescriptor holder) {
  ASSERT_THAT(close(holder.release()), SyscallSucceeds());
  auto s = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(AF_INET));
  EXPECT_THAT(Connect(s.get(), V4Loopback()), SyscallSucceeds());
}

// Test ICMP port exhaustion returns EAGAIN, until a socket is closed.
//
// We disable both random/cooperative S/R for this test as it makes way too many
// syscalls.
TEST(PingSocket, ICMPPortExhaustion) {
  DisableSave ds;
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(PingSocketsAllowed(AF_INET)));

  // Netstack takes ICMP identifiers from the ephemeral port range. Narrow the
  // range so that the identifiers run out after few sockets.
  std::optional<Cleanup> restore;
  int first, last;
  NarrowPortRange(1000, restore, first, last);
  if (IsSkipped() || HasFatalFailure()) {
    return;
  }

  const TestAddress addr = V4Loopback();
  std::vector<FileDescriptor> sockets;
  constexpr int kSockets = 65536;
  for (int i = 0; i < kSockets; i++) {
    auto s = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(AF_INET));
    int ret = Connect(s.get(), addr);
    if (ret == 0) {
      sockets.push_back(std::move(s));
      continue;
    }
    ASSERT_THAT(ret, SyscallFailsWithErrno(EAGAIN));
    ASSERT_FALSE(sockets.empty());
    ExpectConnectAfterClose(std::move(sockets.back()));
    return;
  }
  // An identifier has 16 bits, and 0 is not used, so two sockets share one.
  FAIL() << kSockets << " sockets connected";
}

// A socket that connects without a bind gets an identifier that no other
// socket uses, whatever the address of the other socket.
TEST(PingSocket, AutobindSkipsIdentsInUse) {
  DisableSave ds;
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(PingSocketsAllowed(AF_INET)));

  std::optional<Cleanup> restore;
  int first, last;
  NarrowPortRange(10, restore, first, last);
  if (IsSkipped() || HasFatalFailure()) {
    return;
  }

  // Use all the identifiers of the range on the wildcard address.
  std::vector<FileDescriptor> holders;
  for (int ident = first; ident <= last; ident++) {
    auto s = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(AF_INET));
    ASSERT_THAT(Bind(s.get(), V4Any().WithPort(ident)), SyscallSucceeds());
    holders.push_back(std::move(s));
  }

  auto s = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(AF_INET));
  const int ret = Connect(s.get(), V4Loopback());
  if (ret != 0) {
    ASSERT_THAT(ret, SyscallFailsWithErrno(EAGAIN));
    // Netstack replaces the registration of the identifier when the socket
    // connects from another device. The identifier must be free after the close
    // all the same.
    FileDescriptor& holder = holders.back();
    ASSERT_THAT(setsockopt(holder.get(), SOL_SOCKET, SO_BINDTODEVICE,
                           kLoopbackDevice, sizeof(kLoopbackDevice)),
                SyscallSucceeds());
    ASSERT_THAT(Connect(holder.get(), V4Loopback()), SyscallSucceeds());
    ExpectConnectAfterClose(std::move(holder));
    return;
  }
  const uint16_t ident = ASSERT_NO_ERRNO_AND_VALUE(Ident(s.get()));
  EXPECT_FALSE(ident >= first && ident <= last) << ident;
}

// Returns the result of a bind to addr with identifier ident by a new ping
// socket that does not share identifiers (SO_REUSEADDR is 0). If device is not
// null, the socket is bound to device before the bind.
int ProbeBind(const TestAddress& addr, uint16_t ident, const char* device) {
  auto s = PingSocket(addr.family());
  if (!s.ok()) {
    ADD_FAILURE() << s.error();
    errno = s.error().errno_value();
    return -1;
  }
  const int fd = s.ValueOrDie().get();
  constexpr int kOff = 0;
  if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &kOff, sizeof(kOff)) != 0) {
    ADD_FAILURE() << "SO_REUSEADDR: " << strerror(errno);
    return -1;
  }
  if (device != nullptr && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, device,
                                      strlen(device) + 1) != 0) {
    ADD_FAILURE() << "SO_BINDTODEVICE: " << strerror(errno);
    return -1;
  }
  return Bind(fd, addr.WithPort(ident));
}

// Expects that the identifier ident of the ping socket s is in use on addr
// until s is closed, and that it is free after. While s is open, the probe
// binds to device (if not null): netstack finds a conflict only between
// sockets bound to the same device.
void ExpectIdentReleasedOnClose(FileDescriptor s, const TestAddress& addr,
                                uint16_t ident, const char* device) {
  EXPECT_THAT(ProbeBind(addr, ident, device),
              SyscallFailsWithErrno(EADDRINUSE));
  ASSERT_THAT(close(s.release()), SyscallSucceeds());
  EXPECT_THAT(ProbeBind(addr, ident, /*device=*/nullptr), SyscallSucceeds());
  EXPECT_THAT(ProbeBind(addr, ident, kLoopbackDevice), SyscallSucceeds());
}

// The parameter is the loopback address of the tested family.
class PingSocketIdentTest : public ::testing::TestWithParam<TestAddress> {
 protected:
  void SetUp() override {
    SKIP_IF(
        !ASSERT_NO_ERRNO_AND_VALUE(PingSocketsAllowed(GetParam().family())));
  }
};

// A second connect to the same address keeps the identifier.
TEST_P(PingSocketIdentTest, ConnectTwice) {
  const TestAddress& addr = GetParam();
  auto s = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(addr.family()));
  ASSERT_THAT(Connect(s.get(), addr), SyscallSucceeds());
  const uint16_t ident = ASSERT_NO_ERRNO_AND_VALUE(Ident(s.get()));
  ASSERT_THAT(Connect(s.get(), addr), SyscallSucceeds());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Ident(s.get())), ident);
}

// The identifier of a bound and connected socket is free after the socket is
// closed.
TEST_P(PingSocketIdentTest, BindConnectCloseReleasesIdent) {
  const TestAddress& addr = GetParam();
  auto s = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(addr.family()));
  ASSERT_THAT(Bind(s.get(), addr), SyscallSucceeds());
  const uint16_t ident = ASSERT_NO_ERRNO_AND_VALUE(Ident(s.get()));
  ASSERT_THAT(Connect(s.get(), addr), SyscallSucceeds());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Ident(s.get())), ident);
  ExpectIdentReleasedOnClose(std::move(s), addr, ident, /*device=*/nullptr);
}

// The identifier of a socket that is bound to a device after it is bound to an
// address is free after the socket is closed.
TEST_P(PingSocketIdentTest, BindToDeviceAfterBindCloseReleasesIdent) {
  const TestAddress& addr = GetParam();
  auto s = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(addr.family()));
  ASSERT_THAT(Bind(s.get(), addr), SyscallSucceeds());
  const uint16_t ident = ASSERT_NO_ERRNO_AND_VALUE(Ident(s.get()));
  ASSERT_THAT(setsockopt(s.get(), SOL_SOCKET, SO_BINDTODEVICE, kLoopbackDevice,
                         sizeof(kLoopbackDevice)),
              SyscallSucceeds());
  // Netstack applies the device to the registration of the identifier only at
  // the next bind or connect.
  ExpectIdentReleasedOnClose(std::move(s), addr, ident, /*device=*/nullptr);
}

// The same as BindToDeviceAfterBindCloseReleasesIdent, with a connect before
// the close.
TEST_P(PingSocketIdentTest, BindToDeviceAfterBindConnectCloseReleasesIdent) {
  const TestAddress& addr = GetParam();
  auto s = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(addr.family()));
  ASSERT_THAT(Bind(s.get(), addr), SyscallSucceeds());
  const uint16_t ident = ASSERT_NO_ERRNO_AND_VALUE(Ident(s.get()));
  ASSERT_THAT(setsockopt(s.get(), SOL_SOCKET, SO_BINDTODEVICE, kLoopbackDevice,
                         sizeof(kLoopbackDevice)),
              SyscallSucceeds());
  ASSERT_THAT(Connect(s.get(), addr), SyscallSucceeds());
  ExpectIdentReleasedOnClose(std::move(s), addr, ident, kLoopbackDevice);
}

INSTANTIATE_TEST_SUITE_P(IP, PingSocketIdentTest,
                         ::testing::Values(V4Loopback(), V6Loopback()),
                         [](const ::testing::TestParamInfo<TestAddress>& info) {
                           return info.param.description;
                         });

// The identifier of a socket that is connected to one address and then to
// another is free after the socket is closed.
TEST(PingSocket, ReconnectCloseReleasesIdent) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(PingSocketsAllowed(AF_INET)));

  const TestAddress addr = V4Loopback();
  auto s = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(AF_INET));
  ASSERT_THAT(Bind(s.get(), addr), SyscallSucceeds());
  const uint16_t ident = ASSERT_NO_ERRNO_AND_VALUE(Ident(s.get()));
  ASSERT_THAT(Connect(s.get(), addr), SyscallSucceeds());
  ASSERT_THAT(Connect(s.get(), V4AddrStr("other", "127.0.0.2")),
              SyscallSucceeds());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Ident(s.get())), ident);
  ExpectIdentReleasedOnClose(std::move(s), addr, ident, /*device=*/nullptr);
}

// The identifier of an ICMPv6 socket that is bound to the IPv6 wildcard address
// and connected to an IPv4-mapped address is free after the socket is closed.
TEST(PingSocket, DualStackConnectCloseReleasesIdent) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(PingSocketsAllowed(AF_INET6)));

  const TestAddress addr = V6Any();
  uint16_t ident;
  {
    auto s = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(AF_INET6));
    // Linux creates ICMPv6 ping sockets with IPV6_V6ONLY set.
    constexpr int kOff = 0;
    ASSERT_THAT(
        setsockopt(s.get(), IPPROTO_IPV6, IPV6_V6ONLY, &kOff, sizeof(kOff)),
        SyscallSucceeds());
    ASSERT_THAT(Bind(s.get(), addr), SyscallSucceeds());
    ident = ASSERT_NO_ERRNO_AND_VALUE(Ident(s.get()));
    ASSERT_THAT(Connect(s.get(), V4MappedLoopback()), SyscallSucceeds());
  }
  // There is no check while the socket is open: netstack registers the
  // identifier of the connected socket for ICMPv4, so an ICMPv6 probe does not
  // conflict with it.
  EXPECT_THAT(ProbeBind(addr, ident, /*device=*/nullptr), SyscallSucceeds());
}

// Sends an echo request with sequence number seq to addr.
PosixError SendEcho(int fd, const TestAddress& addr, uint16_t seq) {
  const icmphdr hdr = {
      .type = ICMP_ECHO,
      .un = {.echo = {.sequence = htons(seq)}},
  };
  RETURN_ERROR_IF_SYSCALL_FAIL(sendto(fd, &hdr, sizeof(hdr), /*flags=*/0,
                                      AsSockAddr(&addr.addr), addr.addr_len));
  return NoError();
}

// Expects that the ping socket fd receives an echo reply with sequence number
// seq from the address from. See WaitForEchoReply for other_fd.
void ExpectEchoReply(int fd, const TestAddress& from, uint16_t seq,
                     int other_fd = -1) {
  ASSERT_NO_FATAL_FAILURE(WaitForEchoReply(fd, seq, other_fd));
  icmphdr hdr;
  sockaddr_storage src;
  socklen_t srclen = sizeof(src);
  ASSERT_THAT(RetryEINTR(recvfrom)(fd, &hdr, sizeof(hdr), /*flags=*/0,
                                   AsSockAddr(&src), &srclen),
              SyscallSucceedsWithValue(sizeof(hdr)));
  EXPECT_EQ(hdr.type, ICMP_ECHOREPLY);
  EXPECT_EQ(ntohs(hdr.un.echo.id), ASSERT_NO_ERRNO_AND_VALUE(Ident(fd)));
  EXPECT_EQ(ntohs(hdr.un.echo.sequence), seq);
  ASSERT_EQ(srclen, from.addr_len);
  EXPECT_EQ(reinterpret_cast<const sockaddr_in*>(&src)->sin_addr.s_addr,
            reinterpret_cast<const sockaddr_in*>(&from.addr)->sin_addr.s_addr);
}

// The parameter is whether the socket is bound to the wildcard address before
// it is connected.
class PingSocketOtherAddressTest : public ::testing::TestWithParam<bool> {};

// A connected socket receives the reply to an echo request that it sends to
// another address.
TEST_P(PingSocketOtherAddressTest, ConnectedReceivesReply) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(PingSocketsAllowed(AF_INET)));

  auto s = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(AF_INET));
  if (GetParam()) {
    ASSERT_THAT(Bind(s.get(), V4Any()), SyscallSucceeds());
  }
  ASSERT_THAT(Connect(s.get(), V4Loopback()), SyscallSucceeds());
  const TestAddress other = V4AddrStr("other", "127.0.0.2");
  ASSERT_NO_ERRNO(SendEcho(s.get(), other, /*seq=*/1));
  ExpectEchoReply(s.get(), other, /*seq=*/1);
}

INSTANTIATE_TEST_SUITE_P(IP, PingSocketOtherAddressTest, ::testing::Bool(),
                         [](const ::testing::TestParamInfo<bool>& info) {
                           return info.param ? "Bound" : "Unbound";
                         });

// Each of two connected sockets receives the replies to its own echo requests.
TEST(PingSocket, ConnectedSocketsReceiveOwnReplies) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(PingSocketsAllowed(AF_INET)));

  const TestAddress addr = V4Loopback();
  auto unbound = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(AF_INET));
  ASSERT_THAT(Connect(unbound.get(), addr), SyscallSucceeds());
  auto bound = ASSERT_NO_ERRNO_AND_VALUE(PingSocket(AF_INET));
  ASSERT_THAT(Bind(bound.get(), V4Any()), SyscallSucceeds());
  ASSERT_THAT(Connect(bound.get(), addr), SyscallSucceeds());

  ASSERT_NO_ERRNO(SendEcho(unbound.get(), addr, /*seq=*/1));
  ASSERT_NO_FATAL_FAILURE(
      ExpectEchoReply(unbound.get(), addr, /*seq=*/1, bound.get()));
  ASSERT_NO_ERRNO(SendEcho(bound.get(), addr, /*seq=*/2));
  ExpectEchoReply(bound.get(), addr, /*seq=*/2, unbound.get());
}

class PingSocketPayloadTest : public ::testing::TestWithParam<int> {};

TEST_P(PingSocketPayloadTest, PayloadTooLarge) {
  const int family = GetParam();
  const int protocol = family == AF_INET ? static_cast<int>(IPPROTO_ICMP)
                                         : static_cast<int>(IPPROTO_ICMPV6);
  auto result = Socket(family, SOCK_DGRAM, protocol);
  if (!result.ok()) {
    ASSERT_EQ(result.error().errno_value(), EACCES);
    GTEST_SKIP() << "ping socket not supported";
  }
  const FileDescriptor& ping = result.ValueOrDie();
  const TestAddress addr = family == AF_INET ? V4Loopback() : V6Loopback();
  ASSERT_THAT(connect(ping.get(), AsSockAddr(&addr.addr), addr.addr_len),
              SyscallSucceeds());

  // An oversized ping must fail before accessing even the ICMP header. At the
  // size limit, the same inaccessible buffer must instead fail with EFAULT.
  constexpr size_t kOversized = 65536;
  auto inaccessible =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kOversized, PROT_NONE, MAP_PRIVATE));
  for (size_t length : {kOversized - 1, kOversized}) {
    SCOPED_TRACE(length);
    const int expected_errno = length == kOversized ? EMSGSIZE : EFAULT;
    EXPECT_THAT(sendto(ping.get(), inaccessible.ptr(), length, 0,
                       AsSockAddr(&addr.addr), addr.addr_len),
                SyscallFailsWithErrno(expected_errno));
    EXPECT_THAT(write(ping.get(), inaccessible.ptr(), length),
                SyscallFailsWithErrno(expected_errno));
  }
}

INSTANTIATE_TEST_SUITE_P(IP, PingSocketPayloadTest,
                         ::testing::Values(AF_INET, AF_INET6));

TEST(PingSocket, ReceiveTOS) {
  PosixErrorOr<FileDescriptor> result =
      Socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
  if (!result.ok()) {
    int errno_value = result.error().errno_value();
    ASSERT_EQ(errno_value, EACCES) << strerror(errno_value);
    GTEST_SKIP() << "ping socket not supported";
  }
  FileDescriptor& ping = result.ValueOrDie();

  const sockaddr_in kAddr = {
      .sin_family = AF_INET,
      .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)},
  };
  ASSERT_THAT(bind(ping.get(), reinterpret_cast<const sockaddr*>(&kAddr),
                   sizeof(kAddr)),
              SyscallSucceeds());

  constexpr int kArbitraryTOS = 42;
  ASSERT_THAT(setsockopt(ping.get(), IPPROTO_IP, IP_TOS, &kArbitraryTOS,
                         sizeof(kArbitraryTOS)),
              SyscallSucceeds());

  constexpr icmphdr kSendIcmp = {
      .type = ICMP_ECHO,
  };
  ASSERT_THAT(sendto(ping.get(), &kSendIcmp, sizeof(kSendIcmp), 0,
                     reinterpret_cast<const sockaddr*>(&kAddr), sizeof(kAddr)),
              SyscallSucceedsWithValue(sizeof(kSendIcmp)));

  // Register to receive TOS.
  ASSERT_THAT(setsockopt(ping.get(), IPPROTO_IP, IP_RECVTOS, &kSockOptOn,
                         sizeof(kSockOptOn)),
              SyscallSucceeds());

  icmphdr recv_buf;
  size_t recv_buf_len = sizeof(recv_buf);
  uint8_t received_tos;
  ASSERT_NO_FATAL_FAILURE(WaitForEchoReply(ping.get(), /*seq=*/0));
  ASSERT_NO_FATAL_FAILURE(RecvTOS(ping.get(),
                                  reinterpret_cast<char*>(&recv_buf),
                                  &recv_buf_len, &received_tos));
  ASSERT_EQ(recv_buf_len, sizeof(kSendIcmp));

  EXPECT_EQ(recv_buf.type, ICMP_ECHOREPLY);
  EXPECT_EQ(recv_buf.code, 0);

  EXPECT_EQ(received_tos, kArbitraryTOS);
}

TEST(PingSocket, ReceiveTClass) {
  PosixErrorOr<FileDescriptor> result =
      Socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
  if (!result.ok()) {
    int errno_value = result.error().errno_value();
    ASSERT_EQ(errno_value, EACCES) << strerror(errno_value);
    GTEST_SKIP() << "ping socket not supported";
  }
  FileDescriptor& ping = result.ValueOrDie();

  const sockaddr_in6 kAddr = {
      .sin6_family = AF_INET6,
      .sin6_addr = in6addr_loopback,
  };
  ASSERT_THAT(bind(ping.get(), reinterpret_cast<const sockaddr*>(&kAddr),
                   sizeof(kAddr)),
              SyscallSucceeds());

  constexpr int kArbitraryTClass = 42;
  ASSERT_THAT(setsockopt(ping.get(), IPPROTO_IPV6, IPV6_TCLASS,
                         &kArbitraryTClass, sizeof(kArbitraryTClass)),
              SyscallSucceeds());

  constexpr icmp6_hdr kSendIcmp = {
      .icmp6_type = ICMP6_ECHO_REQUEST,
  };
  ASSERT_THAT(sendto(ping.get(), &kSendIcmp, sizeof(kSendIcmp), 0,
                     reinterpret_cast<const sockaddr*>(&kAddr), sizeof(kAddr)),
              SyscallSucceedsWithValue(sizeof(kSendIcmp)));

  // Register to receive TCLASS.
  ASSERT_THAT(setsockopt(ping.get(), IPPROTO_IPV6, IPV6_RECVTCLASS, &kSockOptOn,
                         sizeof(kSockOptOn)),
              SyscallSucceeds());

  struct {
    icmp6_hdr icmpv6;

    // Add an extra byte to confirm we did not read unexpected bytes.
    char unused;
  } ABSL_ATTRIBUTE_PACKED recv_buf;
  size_t recv_buf_len = sizeof(recv_buf);
  int received_tclass;
  ASSERT_NO_FATAL_FAILURE(WaitForEchoReply(ping.get(), /*seq=*/0));
  ASSERT_NO_FATAL_FAILURE(RecvTClass(ping.get(),
                                     reinterpret_cast<char*>(&recv_buf),
                                     &recv_buf_len, &received_tclass));
  ASSERT_EQ(recv_buf_len, sizeof(kSendIcmp));

  EXPECT_EQ(recv_buf.icmpv6.icmp6_type, ICMP6_ECHO_REPLY);
  EXPECT_EQ(recv_buf.icmpv6.icmp6_code, 0);

  EXPECT_EQ(received_tclass, kArbitraryTClass);
}

TEST(PingSocket, ReceiveTTL) {
  PosixErrorOr<FileDescriptor> result =
      Socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
  if (!result.ok()) {
    int errno_value = result.error().errno_value();
    ASSERT_EQ(errno_value, EACCES) << strerror(errno_value);
    GTEST_SKIP() << "ping socket not supported";
  }
  FileDescriptor& ping = result.ValueOrDie();

  const sockaddr_in kAddr = {
      .sin_family = AF_INET,
      .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)},
  };
  ASSERT_THAT(bind(ping.get(), reinterpret_cast<const sockaddr*>(&kAddr),
                   sizeof(kAddr)),
              SyscallSucceeds());

  constexpr icmphdr kSendIcmp = {
      .type = ICMP_ECHO,
  };
  ASSERT_THAT(sendto(ping.get(), &kSendIcmp, sizeof(kSendIcmp), 0,
                     reinterpret_cast<const sockaddr*>(&kAddr), sizeof(kAddr)),
              SyscallSucceedsWithValue(sizeof(kSendIcmp)));

  // Register to receive TTL.
  constexpr int kOne = 1;
  ASSERT_THAT(
      setsockopt(ping.get(), IPPROTO_IP, IP_RECVTTL, &kOne, sizeof(kOne)),
      SyscallSucceeds());

  icmphdr recv_icmp;
  size_t recv_len = sizeof(recv_icmp);
  int received_ttl;
  ASSERT_NO_FATAL_FAILURE(WaitForEchoReply(ping.get(), /*seq=*/0));
  ASSERT_NO_FATAL_FAILURE(RecvTTL(ping.get(),
                                  reinterpret_cast<char*>(&recv_icmp),
                                  &recv_len, &received_ttl));
  ASSERT_EQ(recv_len, sizeof(kSendIcmp));

  EXPECT_EQ(recv_icmp.type, ICMP_ECHOREPLY);
  EXPECT_EQ(recv_icmp.code, 0);

  constexpr int kDefaultTTL = 64;
  EXPECT_EQ(received_ttl, kDefaultTTL);
}

TEST(PingSocket, ReceiveHopLimit) {
  PosixErrorOr<FileDescriptor> result =
      Socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
  if (!result.ok()) {
    int errno_value = result.error().errno_value();
    ASSERT_EQ(errno_value, EACCES) << strerror(errno_value);
    GTEST_SKIP() << "ping socket not supported";
  }
  FileDescriptor& ping = result.ValueOrDie();

  const sockaddr_in6 kAddr = {
      .sin6_family = AF_INET6,
      .sin6_addr = in6addr_loopback,
  };
  ASSERT_THAT(bind(ping.get(), reinterpret_cast<const sockaddr*>(&kAddr),
                   sizeof(kAddr)),
              SyscallSucceeds());

  constexpr icmp6_hdr kSendIcmp = {
      .icmp6_type = ICMP6_ECHO_REQUEST,
  };
  ASSERT_THAT(sendto(ping.get(), &kSendIcmp, sizeof(kSendIcmp), 0,
                     reinterpret_cast<const sockaddr*>(&kAddr), sizeof(kAddr)),
              SyscallSucceedsWithValue(sizeof(kSendIcmp)));

  // Register to receive HOPLIMIT.
  constexpr int kOne = 1;
  ASSERT_THAT(setsockopt(ping.get(), IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &kOne,
                         sizeof(kOne)),
              SyscallSucceeds());

  icmp6_hdr recv_icmpv6;
  size_t recv_len = sizeof(recv_icmpv6);
  int received_hoplimit;
  ASSERT_NO_FATAL_FAILURE(WaitForEchoReply(ping.get(), /*seq=*/0));
  ASSERT_NO_FATAL_FAILURE(RecvHopLimit(ping.get(),
                                       reinterpret_cast<char*>(&recv_icmpv6),
                                       &recv_len, &received_hoplimit));
  ASSERT_EQ(recv_len, sizeof(kSendIcmp));

  EXPECT_EQ(recv_icmpv6.icmp6_type, ICMP6_ECHO_REPLY);
  EXPECT_EQ(recv_icmpv6.icmp6_code, 0);

  constexpr int kDefaultHopLimit = 64;
  EXPECT_EQ(received_hoplimit, kDefaultHopLimit);
}

TEST(PingSocket, ReceiveIPPacketInfo) {
  PosixErrorOr<FileDescriptor> result =
      Socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
  if (!result.ok()) {
    int errno_value = result.error().errno_value();
    ASSERT_EQ(errno_value, EACCES) << strerror(errno_value);
    GTEST_SKIP() << "ping socket not supported";
  }
  FileDescriptor& ping = result.ValueOrDie();

  const sockaddr_in kAddr = {
      .sin_family = AF_INET,
      .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)},
  };
  ASSERT_THAT(bind(ping.get(), reinterpret_cast<const sockaddr*>(&kAddr),
                   sizeof(kAddr)),
              SyscallSucceeds());

  constexpr icmphdr kSendIcmp = {
      .type = ICMP_ECHO,
  };
  ASSERT_THAT(sendto(ping.get(), &kSendIcmp, sizeof(kSendIcmp), 0,
                     reinterpret_cast<const sockaddr*>(&kAddr), sizeof(kAddr)),
              SyscallSucceedsWithValue(sizeof(kSendIcmp)));

  // Register to receive PKTINFO.
  ASSERT_THAT(setsockopt(ping.get(), IPPROTO_IP, IP_PKTINFO, &kSockOptOn,
                         sizeof(kSockOptOn)),
              SyscallSucceeds());

  struct {
    icmphdr icmp;

    // Add an extra byte to confirm we did not read unexpected bytes.
    char unused;
  } ABSL_ATTRIBUTE_PACKED recv_buf;
  size_t recv_buf_len = sizeof(recv_buf);
  in_pktinfo received_pktinfo;
  ASSERT_NO_FATAL_FAILURE(WaitForEchoReply(ping.get(), /*seq=*/0));
  ASSERT_NO_FATAL_FAILURE(RecvPktInfo(ping.get(),
                                      reinterpret_cast<char*>(&recv_buf),
                                      &recv_buf_len, &received_pktinfo));
  ASSERT_EQ(recv_buf_len, sizeof(icmphdr));

  EXPECT_EQ(recv_buf.icmp.type, ICMP_ECHOREPLY);
  EXPECT_EQ(recv_buf.icmp.code, 0);

  EXPECT_EQ(received_pktinfo.ipi_ifindex,
            ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()));
  EXPECT_EQ(ntohl(received_pktinfo.ipi_spec_dst.s_addr), INADDR_ANY);
  EXPECT_EQ(ntohl(received_pktinfo.ipi_addr.s_addr), INADDR_LOOPBACK);
}

TEST(PingSocket, ReceiveIPv6PktInfo) {
  PosixErrorOr<FileDescriptor> result =
      Socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
  if (!result.ok()) {
    int errno_value = result.error().errno_value();
    ASSERT_EQ(errno_value, EACCES) << strerror(errno_value);
    GTEST_SKIP() << "ping socket not supported";
  }
  FileDescriptor& ping = result.ValueOrDie();

  const sockaddr_in6 kAddr = {
      .sin6_family = AF_INET6,
      .sin6_addr = in6addr_loopback,
  };
  ASSERT_THAT(bind(ping.get(), reinterpret_cast<const sockaddr*>(&kAddr),
                   sizeof(kAddr)),
              SyscallSucceeds());

  constexpr icmp6_hdr kSendIcmp = {
      .icmp6_type = ICMP6_ECHO_REQUEST,
  };
  ASSERT_THAT(sendto(ping.get(), &kSendIcmp, sizeof(kSendIcmp), 0,
                     reinterpret_cast<const sockaddr*>(&kAddr), sizeof(kAddr)),
              SyscallSucceedsWithValue(sizeof(kSendIcmp)));

  // Register to receive PKTINFO.
  ASSERT_THAT(setsockopt(ping.get(), IPPROTO_IPV6, IPV6_RECVPKTINFO,
                         &kSockOptOn, sizeof(kSockOptOn)),
              SyscallSucceeds());

  struct {
    icmp6_hdr icmpv6;

    // Add an extra byte to confirm we did not read unexpected bytes.
    char unused;
  } ABSL_ATTRIBUTE_PACKED recv_buf;
  size_t recv_buf_len = sizeof(recv_buf);
  in6_pktinfo received_pktinfo;
  ASSERT_NO_FATAL_FAILURE(WaitForEchoReply(ping.get(), /*seq=*/0));
  ASSERT_NO_FATAL_FAILURE(RecvIPv6PktInfo(ping.get(),
                                          reinterpret_cast<char*>(&recv_buf),
                                          &recv_buf_len, &received_pktinfo));
  ASSERT_EQ(recv_buf_len, sizeof(kSendIcmp));

  EXPECT_EQ(recv_buf.icmpv6.icmp6_type, ICMP6_ECHO_REPLY);
  EXPECT_EQ(recv_buf.icmpv6.icmp6_code, 0);

  EXPECT_EQ(received_pktinfo.ipi6_ifindex,
            ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()));
  ASSERT_EQ(memcmp(&received_pktinfo.ipi6_addr, &in6addr_loopback,
                   sizeof(in6addr_loopback)),
            0);
}

struct BindTestCase {
  TestAddress bind_to;
  int want = 0;
  absl::optional<int> want_gvisor;
};

// Test fixture for socket binding.
class Fixture
    : public ::testing::TestWithParam<std::tuple<SocketKind, BindTestCase>> {};

TEST_P(Fixture, Bind) {
  auto [socket_factory, test_case] = GetParam();
  auto socket = socket_factory.Create();
  if (!socket.ok()) {
    ASSERT_EQ(socket.error().errno_value(), EACCES);
    GTEST_SKIP() << "TODO(gvisor.dev/issue/6126): Buildkite does not allow "
                    "creation of ICMP or ICMPv6 sockets";
  }
  auto socket_fd = std::move(socket).ValueOrDie();

  const int want = test_case.want_gvisor.has_value() && IsRunningOnGvisor() &&
                           !IsRunningWithHostinet()
                       ? *test_case.want_gvisor
                       : test_case.want;
  if (want == 0) {
    EXPECT_THAT(bind(socket_fd->get(), AsSockAddr(&test_case.bind_to.addr),
                     test_case.bind_to.addr_len),
                SyscallSucceeds());
  } else {
    EXPECT_THAT(bind(socket_fd->get(), AsSockAddr(&test_case.bind_to.addr),
                     test_case.bind_to.addr_len),
                SyscallFailsWithErrno(want));
  }
}

std::vector<std::tuple<SocketKind, BindTestCase>> ICMPTestCases() {
  return ApplyVec<std::tuple<SocketKind, BindTestCase>>(
      [](const BindTestCase& test_case) {
        return std::make_tuple(ICMPUnboundSocket(0), test_case);
      },
      std::vector<BindTestCase>{
          {
              .bind_to = V4Any(),
              .want = 0,
              .want_gvisor = 0,
          },
          {
              .bind_to = V4Broadcast(),
              .want = EADDRNOTAVAIL,
          },
          {
              .bind_to = V4Loopback(),
              .want = 0,
          },
          {
              .bind_to = V4LoopbackSubnetBroadcast(),
              .want = EADDRNOTAVAIL,
          },
          {
              .bind_to = V4Multicast(),
              .want = EADDRNOTAVAIL,
          },
          {
              .bind_to = V4MulticastAllHosts(),
              .want = EADDRNOTAVAIL,
          },
          {
              .bind_to = V4AddrStr("IPv4UnknownUnicast", "192.168.1.1"),
              .want = EADDRNOTAVAIL,
          },
          {
              .bind_to = V6Any(),
              .want = EAFNOSUPPORT,
          },
          {
              .bind_to = V6Loopback(),
              .want = EAFNOSUPPORT,
          },
          {
              .bind_to = V6Multicast(),
              .want = EAFNOSUPPORT,
          },
          {
              .bind_to = V6MulticastInterfaceLocalAllNodes(),
              .want = EAFNOSUPPORT,
          },
          {
              .bind_to = V6MulticastLinkLocalAllNodes(),
              .want = EAFNOSUPPORT,
          },
          {
              .bind_to = V6MulticastLinkLocalAllRouters(),
              .want = EAFNOSUPPORT,
          },
          {
              .bind_to = V6AddrStr("IPv6UnknownUnicast", "fc00::1"),
              .want = EAFNOSUPPORT,
          },
      });
}

std::vector<std::tuple<SocketKind, BindTestCase>> ICMPv6TestCases() {
  return ApplyVec<std::tuple<SocketKind, BindTestCase>>(
      [](const BindTestCase& test_case) {
        return std::make_tuple(ICMPv6UnboundSocket(0), test_case);
      },
      std::vector<BindTestCase>{
          {
              .bind_to = V4Any(),
              .want = EINVAL,
          },
          {
              .bind_to = V4Broadcast(),
              .want = EINVAL,
          },
          {
              .bind_to = V4Loopback(),
              .want = EINVAL,
          },
          {
              .bind_to = V4LoopbackSubnetBroadcast(),
              .want = EINVAL,
          },
          {
              .bind_to = V4Multicast(),
              .want = EINVAL,
          },
          {
              .bind_to = V4MulticastAllHosts(),
              .want = EINVAL,
          },
          {
              .bind_to = V4AddrStr("IPv4UnknownUnicast", "192.168.1.1"),
              .want = EINVAL,
          },
          {
              .bind_to = V6Any(),
              .want = 0,
          },
          {
              .bind_to = V6Loopback(),
              .want = 0,
          },
          // TODO(gvisor.dev/issue/6021): Remove want_gvisor from all the
          // multicast test cases below once ICMPv6 sockets return EINVAL when
          // binding to IPv6 multicast addresses.
          {
              .bind_to = V6Multicast(),
              .want = EINVAL,
              .want_gvisor = EADDRNOTAVAIL,
          },
          {
              .bind_to = V6MulticastInterfaceLocalAllNodes(),
              .want = EINVAL,
              .want_gvisor = EADDRNOTAVAIL,
          },
          {
              .bind_to = V6MulticastLinkLocalAllNodes(),
              .want = EINVAL,
              .want_gvisor = EADDRNOTAVAIL,
          },
          {
              .bind_to = V6MulticastLinkLocalAllRouters(),
              .want = EINVAL,
              .want_gvisor = EADDRNOTAVAIL,
          },
          {
              .bind_to = V6AddrStr("IPv6UnknownUnicast", "fc00::1"),
              .want = EADDRNOTAVAIL,
          },
      });
}

std::vector<std::tuple<SocketKind, BindTestCase>> AllTestCases() {
  return VecCat<std::tuple<SocketKind, BindTestCase>>(ICMPTestCases(),
                                                      ICMPv6TestCases());
}

std::string TestDescription(
    const ::testing::TestParamInfo<Fixture::ParamType>& info) {
  auto [socket_factory, test_case] = info.param;
  std::string name = absl::StrJoin(
      {socket_factory.description, test_case.bind_to.description}, "_");
  absl::c_replace_if(name, [](char c) { return !std::isalnum(c); }, '_');
  return name;
}

INSTANTIATE_TEST_SUITE_P(PingSockets, Fixture,
                         ::testing::ValuesIn(AllTestCases()), TestDescription);

}  // namespace
}  // namespace testing
}  // namespace gvisor
