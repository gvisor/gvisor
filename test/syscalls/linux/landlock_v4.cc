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

// Landlock syscall tests (ABI v4).

#include <errno.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/syscalls/linux/landlock_util.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

constexpr uint64_t kBind = LANDLOCK_ACCESS_NET_BIND_TCP;
constexpr uint64_t kConnect = LANDLOCK_ACCESS_NET_CONNECT_TCP;

// Runs fn in a forked process and returns the value that fn returns.
int ChildResultOf(const std::function<int()>& fn) {
  auto status = InForkedProcess([&] { _exit(fn()); });
  if (!status.ok() || !WIFEXITED(status.ValueOrDie())) {
    return -1;
  }
  return WEXITSTATUS(status.ValueOrDie());
}

// Returns the errno of a system call that returned rc, or 0 if it succeeded.
int Errno(int rc) { return rc < 0 ? errno : 0; }

// Restricts the calling process to the given rights on kAllowedPort.
void AllowPort(uint64_t handled, uint64_t allowed) {
  int fd = CreateRuleset(0, handled);
  if (allowed != 0) {
    AddPortRule(fd, allowed, kAllowedPort);
  }
  EnforceOrDie(fd);
}

int TcpSocket(int family) {
  int s = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (s < 0) {
    _exit(kSetup);
  }
  int one = 1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  return s;
}

// Returns the errno of bind or connect of s to the address.
int BindErrno(int s, const void* addr, socklen_t len) {
  return Errno(bind(s, static_cast<const struct sockaddr*>(addr), len));
}
int ConnectErrno(int s, const void* addr, socklen_t len) {
  return Errno(connect(s, static_cast<const struct sockaddr*>(addr), len));
}

sockaddr_in6 Loopback6Addr(uint16_t port) {
  sockaddr_in6 addr = {};
  addr.sin6_family = AF_INET6;
  addr.sin6_addr = in6addr_loopback;
  addr.sin6_port = htons(port);
  return addr;
}

// gVisor always advertises ABI version 4 or later, so that the tests that skip
// on older kernels run.
TEST(LandlockV4Test, AbiVersion) {
  if (IsRunningOnGvisor()) {
    EXPECT_GE(LandlockAbiVersion(), 4);
    for (int erratum : {1, 3, 4, 5}) {
      EXPECT_TRUE(LandlockErratumFixed(erratum)) << erratum;
    }
  }
}

TEST(LandlockV4Test, CreateRulesetArguments) {
  SKIP_IF(LandlockAbiVersion() < 4);
  auto create = [](uint64_t fs, uint64_t net, size_t size) {
    landlock_ruleset_attr attr = {};
    attr.handled_access_fs = fs;
    attr.handled_access_net = net;
    int fd = syscall(__NR_landlock_create_ruleset, &attr, size, 0);
    int err = Errno(fd);
    if (fd >= 0) {
      close(fd);
    }
    return err;
  };
  EXPECT_EQ(create(0, kBind, 16), 0);
  EXPECT_EQ(create(0, kBind | kConnect, 16), 0);
  EXPECT_EQ(create(0, 0, 16), ENOMSG);
  EXPECT_EQ(create(0, 1ULL << 63, 16), EINVAL);
  EXPECT_EQ(create(LANDLOCK_ACCESS_FS_READ_FILE, 1ULL << 63, 16), EINVAL);
  // A struct that ends before handled_access_net leaves it zero.
  EXPECT_EQ(create(0, kBind, 8), ENOMSG);
}

TEST(LandlockV4Test, AddNetPortRuleArguments) {
  SKIP_IF(LandlockAbiVersion() < 4);
  const int fd = CreateRuleset(0, kBind);
  auto add = [&](uint64_t access, uint64_t port) {
    landlock_net_port_attr attr = {};
    attr.allowed_access = access;
    attr.port = port;
    return Errno(landlock_add_rule(fd, LANDLOCK_RULE_NET_PORT, &attr, 0));
  };
  EXPECT_EQ(add(kBind, 0), 0);
  EXPECT_EQ(add(kBind, 65535), 0);
  EXPECT_EQ(add(kBind, 65536), EINVAL);
  EXPECT_EQ(add(kBind, (1ULL << 32) + 1), EINVAL);
  EXPECT_EQ(add(0, 1), ENOMSG);
  EXPECT_EQ(add(kConnect, 1), EINVAL);
  EXPECT_EQ(add(0, 65536), ENOMSG);
  EXPECT_THAT(landlock_add_rule(fd, LANDLOCK_RULE_NET_PORT, nullptr, 0),
              SyscallFailsWithErrno(EFAULT));
  close(fd);
}

TEST(LandlockV4Test, BindPortZeroNeedsRule) {
  SKIP_IF(LandlockAbiVersion() < 4);
  for (bool rule : {false, true}) {
    EXPECT_EQ(ChildResultOf([&] {
                int fd = CreateRuleset(0, kBind);
                if (rule) {
                  AddPortRule(fd, kBind, 0);
                }
                EnforceOrDie(fd);
                sockaddr_in addr = LoopbackAddr(0);
                return BindErrno(TcpSocket(AF_INET), &addr, sizeof(addr));
              }),
              rule ? 0 : EACCES);
  }
}

// Neither listen(2) on an unbound socket nor the ephemeral port that it takes
// needs a rule.
TEST(LandlockV4Test, ListenWithoutBindAllowed) {
  SKIP_IF(LandlockAbiVersion() < 4);
  EXPECT_EQ(ChildResultOf([] {
              AllowPort(kBind, 0);
              return Errno(listen(TcpSocket(AF_INET), 1));
            }),
            0);
}

TEST(LandlockV4Test, UdpAndUnixUnaffected) {
  SKIP_IF(LandlockAbiVersion() < 4);
  // The test temporary directory can be too long for sockaddr_un.sun_path.
  const TempPath dir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn("/tmp"));
  const std::string path = dir.path() + "/s";
  ASSERT_LT(path.size(), sizeof(sockaddr_un{}.sun_path));
  EXPECT_EQ(ChildResultOf([&] {
              AllowPort(kBind | kConnect, 0);
              sockaddr_in addr = LoopbackAddr(kDeniedPort);
              int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
              int one = 1;
              setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
              if (int err = BindErrno(s, &addr, sizeof(addr))) {
                return err;
              }
              if (int err = ConnectErrno(s, &addr, sizeof(addr))) {
                return err;
              }
              sockaddr_un un = {};
              un.sun_family = AF_UNIX;
              strncpy(un.sun_path, path.c_str(), sizeof(un.sun_path) - 1);
              int u = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
              return BindErrno(u, &un, sizeof(un));
            }),
            0);
}

TEST(LandlockV4Test, Ipv6AndMappedAddresses) {
  SKIP_IF(LandlockAbiVersion() < 4);
  for (auto [port, want] : {std::pair<uint16_t, int>{kDeniedPort, EACCES},
                            std::pair<uint16_t, int>{kAllowedPort, 0}}) {
    EXPECT_EQ(ChildResultOf([port = port] {
                AllowPort(kBind, kBind);
                sockaddr_in6 addr = Loopback6Addr(port);
                return BindErrno(TcpSocket(AF_INET6), &addr, sizeof(addr));
              }),
              want);
    // An IPv4-mapped address is checked by port.
    EXPECT_EQ(ChildResultOf([port = port] {
                AllowPort(kBind, kBind);
                sockaddr_in6 addr = Loopback6Addr(port);
                inet_pton(AF_INET6, "::ffff:127.0.0.1", &addr.sin6_addr);
                return BindErrno(TcpSocket(AF_INET6), &addr, sizeof(addr));
              }),
              want);
  }
}

TEST(LandlockV4Test, AddressLengthAndFamily) {
  SKIP_IF(LandlockAbiVersion() < 4);
  for (bool is_bind : {false, true}) {
    SCOPED_TRACE(is_bind ? "bind" : "connect");
    auto op = [is_bind](int family, const void* addr, socklen_t len) {
      return ChildResultOf([=] {
        AllowPort(kBind | kConnect, 0);
        int s = TcpSocket(family);
        return is_bind ? BindErrno(s, addr, len) : ConnectErrno(s, addr, len);
      });
    };
    sockaddr_in v4 = LoopbackAddr(kDeniedPort);
    sockaddr_in6 v6 = Loopback6Addr(kDeniedPort);
    EXPECT_EQ(op(AF_INET, &v4, sizeof(v4)), EACCES);
    EXPECT_EQ(op(AF_INET, &v4, 1), EINVAL);
    EXPECT_EQ(op(AF_INET, &v4, sizeof(v4) - 1), EINVAL);
    EXPECT_EQ(op(AF_INET6, &v6, 23), EINVAL);
    EXPECT_EQ(op(AF_INET6, &v6, 24), EACCES);
    EXPECT_EQ(op(AF_INET6, &v4, sizeof(v4)), EINVAL);
    EXPECT_EQ(op(AF_INET, &v6, sizeof(v6)), EINVAL);
    // No port is taken from an address of another family.
    sockaddr_in other = LoopbackAddr(kDeniedPort);
    other.sin_family = 99;
    EXPECT_EQ(op(AF_INET, &other, sizeof(other)), EAFNOSUPPORT);
  }
}

TEST(LandlockV4Test, UnspecAddress) {
  SKIP_IF(LandlockAbiVersion() < 4);
  // connect(2) to AF_UNSPEC disconnects, which needs no right.
  // Unlike Linux, netstack rejects it on a TCP socket.
  EXPECT_EQ(ChildResultOf([] {
              AllowPort(kConnect, 0);
              sockaddr_in addr = {};
              addr.sin_family = AF_UNSPEC;
              return ConnectErrno(TcpSocket(AF_INET), &addr, sizeof(addr));
            }),
            IsRunningOnGvisor() && !IsRunningWithHostinet() ? EAFNOSUPPORT : 0);
  // bind(2) of an IPv4 socket to AF_UNSPEC binds to INADDR_ANY.
  EXPECT_EQ(ChildResultOf([] {
              AllowPort(kBind, 0);
              sockaddr_in addr = {};
              addr.sin_family = AF_UNSPEC;
              addr.sin_port = htons(kDeniedPort);
              return BindErrno(TcpSocket(AF_INET), &addr, sizeof(addr));
            }),
            EACCES);
  EXPECT_EQ(ChildResultOf([] {
              AllowPort(kBind, 0);
              sockaddr_in addr = LoopbackAddr(kDeniedPort);
              addr.sin_family = AF_UNSPEC;
              return BindErrno(TcpSocket(AF_INET), &addr, sizeof(addr));
            }),
            EAFNOSUPPORT);
}

// The domain of the calling task applies to sockets created before it.
TEST(LandlockV4Test, EarlierSocketRestricted) {
  SKIP_IF(LandlockAbiVersion() < 4);
  EXPECT_EQ(ChildResultOf([] {
              int s = TcpSocket(AF_INET);
              AllowPort(kConnect, 0);
              sockaddr_in addr = LoopbackAddr(kDeniedPort);
              return ConnectErrno(s, &addr, sizeof(addr));
            }),
            EACCES);
}

TEST(LandlockV4Test, LayersIntersect) {
  SKIP_IF(LandlockAbiVersion() < 4);
  for (uint64_t right : {kBind, kConnect}) {
    SCOPED_TRACE(right == kBind ? "bind" : "connect");
    auto op_after = [right](uint16_t port) {
      return ChildResultOf([right, port] {
        AllowPort(right, right);
        int fd = CreateRuleset(0, right);
        AddPortRule(fd, right, kAllowedPort);
        AddPortRule(fd, right, kDeniedPort);
        EnforceOrDie(fd);
        // A layer that does not handle the right does not restrict it.
        EnforceOrDie(CreateRuleset(0, right == kBind ? kConnect : kBind));
        sockaddr_in addr = LoopbackAddr(port);
        int s = TcpSocket(AF_INET);
        return right == kBind ? BindErrno(s, &addr, sizeof(addr))
                              : ConnectErrno(s, &addr, sizeof(addr));
      });
    };
    EXPECT_EQ(op_after(kAllowedPort), right == kBind ? 0 : ECONNREFUSED);
    EXPECT_EQ(op_after(kDeniedPort), EACCES);
  }
}

// TCP Fast Open connects to the address of a send. Linux checks it only in
// recent kernels.
TEST(LandlockV4Test, FastOpenNeedsConnectRight) {
  SKIP_IF(!IsRunningOnGvisor());
  SKIP_IF(LandlockAbiVersion() < 4);
  auto send_to = [](uint16_t port, socklen_t len) {
    return ChildResultOf([port, len] {
      AllowPort(kConnect, kConnect);
      sockaddr_in addr = LoopbackAddr(port);
      return Errno(sendto(TcpSocket(AF_INET), "x", 1,
                          MSG_FASTOPEN | MSG_NOSIGNAL,
                          reinterpret_cast<struct sockaddr*>(&addr), len));
    });
  };
  EXPECT_EQ(send_to(kDeniedPort, sizeof(sockaddr_in)), EACCES);
  EXPECT_EQ(send_to(kDeniedPort, 0), EINVAL);
  // The stacks differ in what an allowed send does, but none denies it.
  const int allowed = send_to(kAllowedPort, sizeof(sockaddr_in));
  EXPECT_GE(allowed, 0);
  EXPECT_NE(allowed, EACCES);
  EXPECT_NE(allowed, kSetup);
}

// A domain that handles only network rights does not restrict files.
TEST(LandlockV4Test, NetOnlyDomainDoesNotRestrictFiles) {
  SKIP_IF(LandlockAbiVersion() < 4);
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string a = dir.path() + "/a";
  const std::string b = dir.path() + "/b";
  ASSERT_THAT(mkdir(a.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(b.c_str(), 0700), SyscallSucceeds());
  EXPECT_EQ(ChildResultOf([&] {
              AllowPort(kBind | kConnect, 0);
              int fd = open((a + "/f").c_str(), O_CREAT | O_WRONLY, 0600);
              if (int err = Errno(fd)) {
                return err;
              }
              if (int err =
                      Errno(link((a + "/f").c_str(), (b + "/l").c_str()))) {
                return err;
              }
              if (int err =
                      Errno(rename((a + "/f").c_str(), (b + "/f").c_str()))) {
                return err;
              }
              return Errno(truncate((b + "/f").c_str(), 0));
            }),
            0);
}

TEST(LandlockV4Test, BindTcpDisallowedPortDenied) {
  SKIP_IF(LandlockAbiVersion() < 4);

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
    int fd = CreateRuleset(0, LANDLOCK_ACCESS_NET_BIND_TCP, 0);
    AddPortRule(fd, LANDLOCK_ACCESS_NET_BIND_TCP, kAllowedPort);
    EnforceOrDie(fd);
    int s = TcpSocket(AF_INET);
    struct sockaddr_in addr = LoopbackAddr(kDeniedPort);
    int rc = bind(s, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    close(s);
    _exit(ClassifyFs(rc));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kDenied)
      << "exit status " << status;
}

TEST(LandlockV4Test, BindTcpAllowedPortAllowed) {
  SKIP_IF(LandlockAbiVersion() < 4);

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
    int fd = CreateRuleset(0, LANDLOCK_ACCESS_NET_BIND_TCP, 0);
    AddPortRule(fd, LANDLOCK_ACCESS_NET_BIND_TCP, kAllowedPort);
    EnforceOrDie(fd);
    int s = TcpSocket(AF_INET);
    struct sockaddr_in addr = LoopbackAddr(kAllowedPort);
    int rc = bind(s, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    close(s);
    _exit(ClassifyFs(rc));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

TEST(LandlockV4Test, ConnectTcpDisallowedPortDenied) {
  SKIP_IF(LandlockAbiVersion() < 4);

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
    int fd = CreateRuleset(0, LANDLOCK_ACCESS_NET_CONNECT_TCP, 0);
    AddPortRule(fd, LANDLOCK_ACCESS_NET_CONNECT_TCP, kAllowedPort);
    EnforceOrDie(fd);
    int s = TcpSocket(AF_INET);
    struct sockaddr_in addr = LoopbackAddr(kDeniedPort);
    int rc =
        connect(s, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    close(s);
    _exit(ClassifyConnect(rc));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kDenied)
      << "exit status " << status;
}

TEST(LandlockV4Test, ConnectTcpAllowedPortAllowed) {
  SKIP_IF(LandlockAbiVersion() < 4);

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
    int fd = CreateRuleset(0, LANDLOCK_ACCESS_NET_CONNECT_TCP, 0);
    AddPortRule(fd, LANDLOCK_ACCESS_NET_CONNECT_TCP, kAllowedPort);
    EnforceOrDie(fd);
    int s = TcpSocket(AF_INET);
    struct sockaddr_in addr = LoopbackAddr(kAllowedPort);
    int rc =
        connect(s, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    close(s);
    _exit(rc < 0 && errno == ECONNREFUSED ? kAllowed : kOther);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

TEST(LandlockV4Test, AddNetPortRuleWithoutHandledNetFails) {
  SKIP_IF(LandlockAbiVersion() < 4);
  landlock_ruleset_attr attr = {};
  attr.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE;
  int fd = landlock_create_ruleset(&attr, sizeof(attr), 0);
  ASSERT_THAT(fd, SyscallSucceeds());
  landlock_net_port_attr net_port = {};
  net_port.allowed_access = LANDLOCK_ACCESS_NET_BIND_TCP;
  net_port.port = kAllowedPort;
  EXPECT_THAT(landlock_add_rule(fd, LANDLOCK_RULE_NET_PORT, &net_port, 0),
              SyscallFailsWithErrno(EINVAL));
  close(fd);
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
