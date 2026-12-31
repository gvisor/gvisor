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

#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <optional>
#include <utility>
#include <vector>

#if defined(__has_include) && __has_include(<rdma/rdma_netlink.h>)
#include <rdma/rdma_netlink.h>
#endif

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/file_descriptor.h"
#include "test/util/posix_error.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"

// Some sysroots omit the RDMA UAPI header. Guard the group by its macro
// since the command and attribute IDs in the header are enum constants.
#ifndef RDMA_NL_GET_TYPE
#define RDMA_NL_GET_TYPE(client, op) (((client) << 10) | (op))
#define RDMA_NL_NLDEV 5
#define RDMA_NLDEV_CMD_GET 1
#define RDMA_NLDEV_CMD_PORT_GET 5
#define RDMA_NLDEV_ATTR_DEV_INDEX 1
#define RDMA_NLDEV_ATTR_PORT_INDEX 3
#define RDMA_NLDEV_ATTR_PORT_STATE 12
#define RDMA_NLDEV_ATTR_PORT_PHYS_STATE 13
#endif

// Tests for all netlink socket protocols.

namespace gvisor {
namespace testing {

namespace {

// NetlinkTest parameter is the protocol to test.
using NetlinkTest = ::testing::TestWithParam<int>;

struct RDMAPortReply {
  std::optional<uint32_t> device;
  std::optional<uint32_t> port;
  bool has_state = false;
  bool has_physical_state = false;
};

// RDMA NLDEV messages carry attributes directly after the netlink header.
void QueryRDMA(int fd, uint16_t command, uint16_t dump_flags,
               std::optional<uint32_t> device, std::optional<uint32_t> port,
               int expected_error, std::vector<RDMAPortReply>* replies,
               bool truncate_last_attr = false) {
  struct Request {
    nlmsghdr header;
    struct {
      nlattr header;
      uint32_t value;
    } attrs[2];
  } request = {};
  request.header.nlmsg_type = RDMA_NL_GET_TYPE(RDMA_NL_NLDEV, command);
  request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | dump_flags;
  const bool dump = dump_flags != 0;
  int n = 0;
  if (device) {
    request.attrs[n++] = {{sizeof(request.attrs[0]), RDMA_NLDEV_ATTR_DEV_INDEX},
                          *device};
  }
  if (port) {
    request.attrs[n++] = {
        {sizeof(request.attrs[0]), RDMA_NLDEV_ATTR_PORT_INDEX}, *port};
  }
  request.header.nlmsg_len = NLMSG_HDRLEN + n * sizeof(request.attrs[0]);
  if (truncate_last_attr) {
    ASSERT_GT(n, 0);
    // Keep the attribute header but omit its advertised value.
    request.header.nlmsg_len -= sizeof(request.attrs[0].value);
  }
  sockaddr_nl kernel = {};
  kernel.nl_family = AF_NETLINK;
  ASSERT_THAT(sendto(fd, &request, request.header.nlmsg_len, 0,
                     reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel)),
              SyscallSucceedsWithValue(request.header.nlmsg_len));
  while (true) {
    alignas(nlmsghdr) std::array<char, 8192> buf;
    int remaining = recv(fd, buf.data(), buf.size(), 0);
    ASSERT_THAT(remaining, SyscallSucceeds());
    ASSERT_GT(remaining, 0);
    for (auto* hdr = reinterpret_cast<nlmsghdr*>(buf.data());
         NLMSG_OK(hdr, remaining); hdr = NLMSG_NEXT(hdr, remaining)) {
      if (hdr->nlmsg_type == NLMSG_ERROR) {
        EXPECT_FALSE(dump);
        ASSERT_GE(hdr->nlmsg_len, NLMSG_LENGTH(sizeof(nlmsgerr)));
        EXPECT_EQ(reinterpret_cast<nlmsgerr*>(NLMSG_DATA(hdr))->error,
                  -expected_error);
        return;
      }
      if (hdr->nlmsg_type == NLMSG_DONE) {
        EXPECT_TRUE(dump);
        ASSERT_EQ(hdr->nlmsg_len, NLMSG_LENGTH(sizeof(int)));
        int status;
        memcpy(&status, NLMSG_DATA(hdr), sizeof(status));
        EXPECT_EQ(status, -expected_error);
        return;
      }
      // A direct PORT_GET reply identifies itself as GET.
      const uint16_t reply_command = dump ? command : RDMA_NLDEV_CMD_GET;
      EXPECT_EQ(hdr->nlmsg_type,
                RDMA_NL_GET_TYPE(RDMA_NL_NLDEV, reply_command));
      RDMAPortReply reply;
      size_t left = hdr->nlmsg_len - NLMSG_HDRLEN;
      auto* p = static_cast<char*>(NLMSG_DATA(hdr));
      while (left >= sizeof(nlattr)) {
        nlattr attr;
        memcpy(&attr, p, sizeof(attr));
        ASSERT_GE(attr.nla_len, sizeof(nlattr));
        ASSERT_LE(NLA_ALIGN(attr.nla_len), left);
        if (attr.nla_type == RDMA_NLDEV_ATTR_DEV_INDEX ||
            attr.nla_type == RDMA_NLDEV_ATTR_PORT_INDEX) {
          ASSERT_EQ(attr.nla_len, NLA_HDRLEN + sizeof(uint32_t));
          uint32_t value;
          memcpy(&value, p + NLA_HDRLEN, sizeof(value));
          (attr.nla_type == RDMA_NLDEV_ATTR_DEV_INDEX ? reply.device
                                                      : reply.port) = value;
        } else if (attr.nla_type == RDMA_NLDEV_ATTR_PORT_STATE ||
                   attr.nla_type == RDMA_NLDEV_ATTR_PORT_PHYS_STATE) {
          ASSERT_EQ(attr.nla_len, NLA_HDRLEN + sizeof(uint8_t));
          if (attr.nla_type == RDMA_NLDEV_ATTR_PORT_STATE) {
            reply.has_state = true;
          } else {
            reply.has_physical_state = true;
          }
        }
        p += NLA_ALIGN(attr.nla_len);
        left -= NLA_ALIGN(attr.nla_len);
      }
      if (command == RDMA_NLDEV_CMD_PORT_GET) {
        EXPECT_EQ(reply.device, device);
        EXPECT_TRUE(reply.has_state);
        EXPECT_TRUE(reply.has_physical_state);
      }
      replies->push_back(reply);
    }
  }
}

class RDMANetlinkTest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto fd = Socket(AF_NETLINK, SOCK_RAW, NETLINK_RDMA);
    SKIP_IF(!fd.ok() && fd.error().errno_value() == EPROTONOSUPPORT);
    fd_ = ASSERT_NO_ERRNO_AND_VALUE(std::move(fd));
    struct timeval timeout = {.tv_sec = 3, .tv_usec = 0};
    ASSERT_THAT(setsockopt(fd_.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout,
                           sizeof(timeout)),
                SyscallSucceeds());
  }

  FileDescriptor fd_;
};

TEST_F(RDMANetlinkTest, PortGetInvalidDevice) {
  std::vector<RDMAPortReply> replies;
  ASSERT_NO_FATAL_FAILURE(QueryRDMA(fd_.get(), RDMA_NLDEV_CMD_PORT_GET, 0,
                                    UINT32_MAX, 1, EINVAL, &replies));
  EXPECT_TRUE(replies.empty());
  for (uint16_t flags : {NLM_F_ROOT, NLM_F_MATCH, NLM_F_DUMP}) {
    SCOPED_TRACE(flags);
    // The dump flags still apply when the request includes a port index.
    ASSERT_NO_FATAL_FAILURE(QueryRDMA(fd_.get(), RDMA_NLDEV_CMD_PORT_GET, flags,
                                      UINT32_MAX, 1, EINVAL, &replies));
    ASSERT_NO_FATAL_FAILURE(QueryRDMA(fd_.get(), RDMA_NLDEV_CMD_PORT_GET, flags,
                                      UINT32_MAX, {}, EINVAL, &replies));
    ASSERT_NO_FATAL_FAILURE(QueryRDMA(fd_.get(), RDMA_NLDEV_CMD_PORT_GET, flags,
                                      {}, {}, EINVAL, &replies));
    EXPECT_TRUE(replies.empty());
  }
}

TEST_F(RDMANetlinkTest, PortGetTruncatedAttribute) {
  for (uint16_t flags : {0, NLM_F_ROOT, NLM_F_MATCH, NLM_F_DUMP}) {
    SCOPED_TRACE(flags);
    std::vector<RDMAPortReply> replies;
    ASSERT_NO_FATAL_FAILURE(QueryRDMA(fd_.get(), RDMA_NLDEV_CMD_PORT_GET, flags,
                                      0, {}, EINVAL, &replies,
                                      /*truncate_last_attr=*/true));
    EXPECT_TRUE(replies.empty());
  }
}

TEST_F(RDMANetlinkTest, PortGet) {
  std::vector<RDMAPortReply> devices;
  const int sock = fd_.get();
  ASSERT_NO_FATAL_FAILURE(
      QueryRDMA(sock, RDMA_NLDEV_CMD_GET, NLM_F_DUMP, {}, {}, 0, &devices));
  SKIP_IF(devices.empty());
  ASSERT_TRUE(devices.front().device);
  std::vector<RDMAPortReply> ports;
  const auto device = devices.front().device;
  ASSERT_NO_FATAL_FAILURE(QueryRDMA(sock, RDMA_NLDEV_CMD_PORT_GET, NLM_F_DUMP,
                                    device, {}, 0, &ports));
  ASSERT_FALSE(ports.empty());
  for (uint16_t flags : {NLM_F_ROOT, NLM_F_MATCH}) {
    SCOPED_TRACE(flags);
    std::vector<RDMAPortReply> result;
    ASSERT_NO_FATAL_FAILURE(QueryRDMA(sock, RDMA_NLDEV_CMD_PORT_GET, flags,
                                      device, {}, 0, &result));
    ASSERT_EQ(result.size(), ports.size());
    for (size_t i = 0; i < ports.size(); ++i) {
      EXPECT_EQ(result[i].port, ports[i].port);
    }
  }
  for (const auto& port : ports) {
    ASSERT_TRUE(port.port);
    std::vector<RDMAPortReply> result;
    ASSERT_NO_FATAL_FAILURE(QueryRDMA(sock, RDMA_NLDEV_CMD_PORT_GET, 0, device,
                                      port.port, 0, &result));
    ASSERT_EQ(result.size(), 1);
    EXPECT_EQ(result[0].port, port.port);
  }
  std::vector<RDMAPortReply> invalid;
  ASSERT_NO_FATAL_FAILURE(QueryRDMA(sock, RDMA_NLDEV_CMD_PORT_GET, 0, device,
                                    {}, EINVAL, &invalid));
  EXPECT_TRUE(invalid.empty());
}

// Netlink sockets must be SOCK_DGRAM or SOCK_RAW.
TEST_P(NetlinkTest, Types) {
  const int protocol = GetParam();

  EXPECT_THAT(socket(AF_NETLINK, SOCK_STREAM, protocol),
              SyscallFailsWithErrno(ESOCKTNOSUPPORT));
  EXPECT_THAT(socket(AF_NETLINK, SOCK_SEQPACKET, protocol),
              SyscallFailsWithErrno(ESOCKTNOSUPPORT));
  EXPECT_THAT(socket(AF_NETLINK, SOCK_RDM, protocol),
              SyscallFailsWithErrno(ESOCKTNOSUPPORT));
  EXPECT_THAT(socket(AF_NETLINK, SOCK_DCCP, protocol),
              SyscallFailsWithErrno(ESOCKTNOSUPPORT));
  EXPECT_THAT(socket(AF_NETLINK, SOCK_PACKET, protocol),
              SyscallFailsWithErrno(ESOCKTNOSUPPORT));

  int fd;
  EXPECT_THAT(fd = socket(AF_NETLINK, SOCK_DGRAM, protocol), SyscallSucceeds());
  EXPECT_THAT(close(fd), SyscallSucceeds());

  EXPECT_THAT(fd = socket(AF_NETLINK, SOCK_RAW, protocol), SyscallSucceeds());
  EXPECT_THAT(close(fd), SyscallSucceeds());
}

TEST_P(NetlinkTest, AutomaticPort) {
  const int protocol = GetParam();

  FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_NETLINK, SOCK_RAW, protocol));

  struct sockaddr_nl addr = {};
  addr.nl_family = AF_NETLINK;

  EXPECT_THAT(
      bind(fd.get(), reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)),
      SyscallSucceeds());

  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getsockname(fd.get(), reinterpret_cast<struct sockaddr*>(&addr),
                          &addrlen),
              SyscallSucceeds());
  EXPECT_EQ(addrlen, sizeof(addr));
  // This is the only netlink socket in the process, so it should get the PID as
  // the port id.
  //
  // N.B. Another process could theoretically have explicitly reserved our pid
  // as a port ID, but that is very unlikely.
  EXPECT_EQ(addr.nl_pid, getpid());
}

// Calling connect automatically binds to an automatic port.
TEST_P(NetlinkTest, ConnectBinds) {
  const int protocol = GetParam();

  FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_NETLINK, SOCK_RAW, protocol));

  struct sockaddr_nl addr = {};
  addr.nl_family = AF_NETLINK;

  EXPECT_THAT(connect(fd.get(), reinterpret_cast<struct sockaddr*>(&addr),
                      sizeof(addr)),
              SyscallSucceeds());

  socklen_t addrlen = sizeof(addr);
  EXPECT_THAT(getsockname(fd.get(), reinterpret_cast<struct sockaddr*>(&addr),
                          &addrlen),
              SyscallSucceeds());
  EXPECT_EQ(addrlen, sizeof(addr));

  // Each test is running in a pid namespace, so another process can explicitly
  // reserve our pid as a port ID. In this case, a negative portid value will be
  // set.
  if (static_cast<pid_t>(addr.nl_pid) > 0) {
    EXPECT_EQ(addr.nl_pid, getpid());
  }

  memset(&addr, 0, sizeof(addr));
  addr.nl_family = AF_NETLINK;

  // Connecting again is allowed, but keeps the same port.
  EXPECT_THAT(connect(fd.get(), reinterpret_cast<struct sockaddr*>(&addr),
                      sizeof(addr)),
              SyscallSucceeds());

  addrlen = sizeof(addr);
  EXPECT_THAT(getsockname(fd.get(), reinterpret_cast<struct sockaddr*>(&addr),
                          &addrlen),
              SyscallSucceeds());
  EXPECT_EQ(addrlen, sizeof(addr));
  EXPECT_EQ(addr.nl_pid, getpid());
}

TEST_P(NetlinkTest, GetPeerName) {
  const int protocol = GetParam();

  FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_NETLINK, SOCK_RAW, protocol));

  struct sockaddr_nl addr = {};
  socklen_t addrlen = sizeof(addr);

  EXPECT_THAT(getpeername(fd.get(), reinterpret_cast<struct sockaddr*>(&addr),
                          &addrlen),
              SyscallSucceeds());

  EXPECT_EQ(addrlen, sizeof(addr));
  EXPECT_EQ(addr.nl_family, AF_NETLINK);
  // Peer is the kernel if we didn't connect elsewhere.
  EXPECT_EQ(addr.nl_pid, 0);
}

TEST_P(NetlinkTest, GetSendTimeout) {
  const int protocol = GetParam();

  FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_NETLINK, SOCK_RAW, protocol));

  // tv_usec should be a multiple of 4000 to work on most systems.
  struct timeval tv_to_set{.tv_sec = 1, .tv_usec = 40000};
  EXPECT_THAT(setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv_to_set,
                         sizeof(tv_to_set)),
              SyscallSucceeds());
  struct timeval tv{.tv_sec = -1, .tv_usec = -1};
  socklen_t len = sizeof(tv);
  EXPECT_THAT(getsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, &len),
              SyscallSucceeds());
  EXPECT_EQ(tv.tv_sec, tv_to_set.tv_sec);
  EXPECT_EQ(tv.tv_usec, tv_to_set.tv_usec);
}

TEST_P(NetlinkTest, GetReceiveTimeout) {
  const int protocol = GetParam();

  FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_NETLINK, SOCK_RAW, protocol));

  // tv_usec should be a multiple of 4000 to work on most systems.
  struct timeval tv_to_set{.tv_sec = 1, .tv_usec = 8000};
  EXPECT_THAT(setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv_to_set,
                         sizeof(tv_to_set)),
              SyscallSucceeds());
  struct timeval tv{.tv_sec = -1, .tv_usec = -1};
  socklen_t len = sizeof(tv);
  EXPECT_THAT(getsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, &len),
              SyscallSucceeds());
  EXPECT_EQ(tv.tv_sec, tv_to_set.tv_sec);
  EXPECT_EQ(tv.tv_usec, tv_to_set.tv_usec);
}

INSTANTIATE_TEST_SUITE_P(ProtocolTest, NetlinkTest,
                         ::testing::Values(NETLINK_ROUTE,
                                           NETLINK_KOBJECT_UEVENT));

}  // namespace

}  // namespace testing
}  // namespace gvisor
