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

// clang-format off
#include <netinet/in.h>
#include <sched.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <linux/capability.h>
#include <linux/netfilter/ipset/ip_set.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_compat.h>
#include <linux/netlink.h>
// clang-format on

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/syscalls/linux/socket_netlink_netfilter_util.h"
#include "test/syscalls/linux/socket_netlink_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/linux_capability_util.h"
#include "test/util/posix_error.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {
namespace {

using ::testing::_;

std::vector<char> IPSetRequest(uint8_t cmd, uint32_t seq, uint16_t flags,
                               NlNestedAttr attrs) {
  const auto data = attrs.Build();
  std::vector<char> msg(NLMSG_LENGTH(sizeof(nfgenmsg)) + data.size());
  auto* hdr = reinterpret_cast<nlmsghdr*>(msg.data());
  InitNetlinkHdr(hdr, msg.size(), MakeNetlinkMsgType(NFNL_SUBSYS_IPSET, cmd),
                 seq, NLM_F_REQUEST | flags);
  auto* gen = static_cast<nfgenmsg*>(NLMSG_DATA(hdr));
  InitNetfilterGenmsg(gen, AF_INET, NFNETLINK_V0, 0);
  std::memcpy(reinterpret_cast<char*>(gen) + sizeof(*gen), data.data(),
              data.size());
  return msg;
}

TEST(IPSetNetlinkTest, QueryReplyPrecedesSeparateCappedAck) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());
  auto request =
      IPSetRequest(IPSET_CMD_PROTOCOL, 1, NLM_F_ACK,
                   NlNestedAttr().U8Attr(IPSET_ATTR_PROTOCOL, IPSET_PROTOCOL));
  auto* gen = static_cast<nfgenmsg*>(
      NLMSG_DATA(reinterpret_cast<nlmsghdr*>(request.data())));
  gen->version = 1;
  ASSERT_NO_ERRNO(NetlinkRequest(fd, request.data(), request.size()));

  alignas(nlmsghdr) char buf[512];
  const auto* hdr = reinterpret_cast<const nlmsghdr*>(buf);
  const auto reply = recv(fd.get(), buf, sizeof(buf), MSG_DONTWAIT);
  ASSERT_GE(reply, static_cast<ssize_t>(sizeof(*hdr)));
  EXPECT_EQ(reply, static_cast<ssize_t>(NLMSG_ALIGN(hdr->nlmsg_len)));
  EXPECT_EQ(hdr->nlmsg_type,
            MakeNetlinkMsgType(NFNL_SUBSYS_IPSET, IPSET_CMD_PROTOCOL));
  EXPECT_EQ(hdr->nlmsg_seq, 1u);

  const auto ack = recv(fd.get(), buf, sizeof(buf), MSG_DONTWAIT);
  ASSERT_EQ(ack, static_cast<ssize_t>(NLMSG_LENGTH(sizeof(nlmsgerr))));
  ASSERT_EQ(hdr->nlmsg_type, NLMSG_ERROR);
  EXPECT_NE(hdr->nlmsg_flags & NLM_F_CAPPED, 0);
  EXPECT_EQ(hdr->nlmsg_seq, 1u);
  EXPECT_EQ(static_cast<const nlmsgerr*>(NLMSG_DATA(hdr))->error, 0);
}

TEST(IPSetNetlinkTest, PermissionDeniedIsQueuedWithoutAckFlag) {
  AutoCapability drop(CAP_NET_ADMIN, false);
  FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_NETFILTER));
  auto request =
      IPSetRequest(IPSET_CMD_PROTOCOL, 1, 0,
                   NlNestedAttr().U8Attr(IPSET_ATTR_PROTOCOL, IPSET_PROTOCOL));
  ASSERT_NO_ERRNO(NetlinkRequest(fd, request.data(), request.size()));
  alignas(nlmsghdr) char buf[512];
  const auto n = recv(fd.get(), buf, sizeof(buf), MSG_DONTWAIT);
  ASSERT_EQ(n, static_cast<ssize_t>(NLMSG_LENGTH(sizeof(int) + request.size())));
  const auto* hdr = reinterpret_cast<const nlmsghdr*>(buf);
  ASSERT_EQ(hdr->nlmsg_type, NLMSG_ERROR);
  EXPECT_EQ(hdr->nlmsg_seq, 1u);
  const auto* err = static_cast<const nlmsgerr*>(NLMSG_DATA(hdr));
  EXPECT_EQ(err->error, -EPERM);
  EXPECT_EQ(std::memcmp(&err->msg, request.data(), request.size()), 0);
}

TEST(IPSetNetlinkTest, IgnoreNonRequestAndShortHeader) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());
  NlNestedAttr attrs;
  attrs.U8Attr(IPSET_ATTR_PROTOCOL, IPSET_PROTOCOL)
      .StrAttr(IPSET_ATTR_SETNAME, "keep_until_requested");
  auto create = IPSetRequest(IPSET_CMD_CREATE, 1, NLM_F_ACK | NLM_F_EXCL,
                             NlNestedAttr(attrs)
                                 .StrAttr(IPSET_ATTR_TYPENAME, "hash:ip")
                                 .U8Attr(IPSET_ATTR_FAMILY, AF_INET)
                                 .U8Attr(IPSET_ATTR_REVISION, 0));
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(fd, 1, create.data(), create.size()));
  auto request = IPSetRequest(IPSET_CMD_DESTROY, 2, NLM_F_ACK | NLM_F_EXCL,
                              attrs);
  auto* hdr = reinterpret_cast<nlmsghdr*>(request.data());
  hdr->nlmsg_flags &= ~NLM_F_REQUEST;
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(fd, 2, request.data(), request.size()));
  hdr->nlmsg_flags |= NLM_F_REQUEST;
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(fd, 2, request.data(), request.size()));
  hdr->nlmsg_len = NLMSG_HDRLEN;
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(fd, 2, request.data(), NLMSG_HDRLEN));
}

TEST(IPSetNetlinkTest, ListLargeBitmapWithoutLosingPorts) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());

  constexpr char kName[] = "dump_bitmap_ports";
  constexpr uint16_t kFirst = 65024;
  constexpr uint16_t kMiddle = 65280;
  constexpr uint16_t kLast = 65535;
  uint32_t seq = 1;
  NlNestedAttr attrs;
  attrs.U8Attr(IPSET_ATTR_PROTOCOL, IPSET_PROTOCOL)
      .StrAttr(IPSET_ATTR_SETNAME, kName);
  const auto range =
      NlNestedAttr()
          .U16Attr(IPSET_ATTR_PORT | NLA_F_NET_BYTEORDER, kFirst)
          .U16Attr(IPSET_ATTR_PORT_TO | NLA_F_NET_BYTEORDER, kLast)
          .Build();
  auto create = IPSetRequest(
      IPSET_CMD_CREATE, seq, NLM_F_ACK | NLM_F_EXCL,
      NlNestedAttr(attrs)
          .StrAttr(IPSET_ATTR_TYPENAME, "bitmap:port")
          .U8Attr(IPSET_ATTR_FAMILY, AF_UNSPEC)
          .U8Attr(IPSET_ATTR_REVISION, 0)
          .RawAttr(IPSET_ATTR_DATA | NLA_F_NESTED, range.data(), range.size()));
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(fd, seq, create.data(), create.size()));

  for (uint16_t first : {kMiddle, kFirst}) {
    const auto ports =
        NlNestedAttr()
            .U16Attr(IPSET_ATTR_PORT | NLA_F_NET_BYTEORDER, first)
            .U16Attr(IPSET_ATTR_PORT_TO | NLA_F_NET_BYTEORDER,
                     first == kMiddle ? kLast : kMiddle - 1)
            .Build();
    auto add = IPSetRequest(
        IPSET_CMD_ADD, ++seq, NLM_F_ACK | NLM_F_EXCL,
        NlNestedAttr(attrs).RawAttr(IPSET_ATTR_DATA | NLA_F_NESTED,
                                    ports.data(), ports.size()));
    ASSERT_NO_ERRNO(NetlinkRequestAckOrError(fd, seq, add.data(), add.size()));
  }

  ++seq;
  auto list = IPSetRequest(IPSET_CMD_LIST, seq, NLM_F_DUMP, attrs);
  uint32_t next_port = kFirst;
  bool done = false;
  int messages = 0;
  ASSERT_NO_ERRNO(NetlinkRequestResponse(
      fd, list.data(), list.size(),
      [&](const nlmsghdr* hdr) {
        EXPECT_EQ(hdr->nlmsg_seq, seq);
        EXPECT_NE(hdr->nlmsg_flags & NLM_F_MULTI, 0);
        if (hdr->nlmsg_type == NLMSG_DONE) {
          done = true;
          return;
        }
        ASSERT_EQ(hdr->nlmsg_type,
                  MakeNetlinkMsgType(NFNL_SUBSYS_IPSET, IPSET_CMD_LIST));
        const auto* adt =
            FindNfAttr(hdr, nullptr, IPSET_ATTR_ADT | NLA_F_NESTED);
        ASSERT_NE(adt, nullptr);
        ++messages;
        int bytes = NFA_PAYLOAD(adt);
        for (auto* entry = static_cast<const nfattr*>(NFA_DATA(adt));
             NFA_OK(entry, bytes); entry = NFA_NEXT(entry, bytes)) {
          ASSERT_EQ(NFA_TYPE(entry), IPSET_ATTR_DATA);
          int entry_bytes = NFA_PAYLOAD(entry);
          for (auto* a = static_cast<const nfattr*>(NFA_DATA(entry));
               NFA_OK(a, entry_bytes); a = NFA_NEXT(a, entry_bytes)) {
            const uint16_t type = a->nfa_type & NLA_TYPE_MASK;
            if (type != IPSET_ATTR_PORT) {
              continue;
            }
            ASSERT_EQ(NFA_PAYLOAD(a), sizeof(uint16_t));
            uint16_t port;
            std::memcpy(&port, NFA_DATA(a), sizeof(port));
            EXPECT_EQ(ntohs(port), next_port);
            ++next_port;
          }
        }
      },
      false));
  EXPECT_TRUE(done);
  EXPECT_GT(messages, 1);
  EXPECT_EQ(next_port, kLast + 1u);

  ++seq;
  auto destroy = IPSetRequest(IPSET_CMD_DESTROY, seq, NLM_F_ACK, attrs);
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(fd, seq, destroy.data(), destroy.size()));
  ++seq;
  auto header = IPSetRequest(IPSET_CMD_HEADER, seq, NLM_F_ACK, attrs);
  EXPECT_THAT(NetlinkRequestAckOrError(fd, seq, header.data(), header.size()),
              PosixErrorIs(ENOENT, _));
}

TEST(IPSetNetlinkTest, RejectsMalformedProtocolAttribute) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());
  auto request =
      IPSetRequest(IPSET_CMD_PROTOCOL, 1, NLM_F_ACK,
                   NlNestedAttr().U8Attr(IPSET_ATTR_PROTOCOL, IPSET_PROTOCOL));
  auto* attr = reinterpret_cast<nlattr*>(request.data() +
                                         NLMSG_LENGTH(sizeof(nfgenmsg)));
  attr->nla_len = NLA_HDRLEN - 1;
  EXPECT_THAT(NetlinkRequestAckOrError(fd, 1, request.data(), request.size()),
              PosixErrorIs(IPSET_ERR_PROTOCOL, _));
}

TEST(IPSetNetlinkTest, RejectsBytesAfterAlignedCreateData) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());

  NlNestedAttr attrs;
  attrs.U8Attr(IPSET_ATTR_PROTOCOL, IPSET_PROTOCOL)
      .StrAttr(IPSET_ATTR_SETNAME, "bitmap_create_tail")
      .StrAttr(IPSET_ATTR_TYPENAME, "bitmap:port")
      .U8Attr(IPSET_ATTR_FAMILY, AF_UNSPEC)
      .U8Attr(IPSET_ATTR_REVISION, 0);
  auto range =
      NlNestedAttr()
          .U16Attr(IPSET_ATTR_PORT | NLA_F_NET_BYTEORDER, 1000)
          .U16Attr(IPSET_ATTR_PORT_TO | NLA_F_NET_BYTEORDER, 1001)
          .Build();
  const size_t aligned_size = range.size();
  range.resize(aligned_size + 2, '\x01');
  auto create = IPSetRequest(
      IPSET_CMD_CREATE, 1, NLM_F_ACK | NLM_F_EXCL,
      NlNestedAttr(attrs)
          .RawAttr(IPSET_ATTR_DATA | NLA_F_NESTED, range.data(),
                   range.size()));
  EXPECT_THAT(NetlinkRequestAckOrError(fd, 1, create.data(), create.size()),
              PosixErrorIs(IPSET_ERR_PROTOCOL, _));

  // Omit the final two padding bytes from DATA.
  create = IPSetRequest(
      IPSET_CMD_CREATE, 2, NLM_F_ACK | NLM_F_EXCL,
      NlNestedAttr(attrs)
          .RawAttr(IPSET_ATTR_DATA | NLA_F_NESTED, range.data(),
                   aligned_size - 2));
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(fd, 2, create.data(), create.size()));
}

TEST(IPSetNetlinkTest, BitmapPortRejectsInapplicableIPAddress) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());

  constexpr uint16_t kPort = 1000;
  NlNestedAttr attrs;
  attrs.U8Attr(IPSET_ATTR_PROTOCOL, IPSET_PROTOCOL)
      .StrAttr(IPSET_ATTR_SETNAME, "bitmap_extra_ip");
  const auto range =
      NlNestedAttr()
          .U16Attr(IPSET_ATTR_PORT | NLA_F_NET_BYTEORDER, kPort)
          .U16Attr(IPSET_ATTR_PORT_TO | NLA_F_NET_BYTEORDER, kPort)
          .Build();
  auto create = IPSetRequest(
      IPSET_CMD_CREATE, 1, NLM_F_ACK | NLM_F_EXCL,
      NlNestedAttr(attrs)
          .StrAttr(IPSET_ATTR_TYPENAME, "bitmap:port")
          .U8Attr(IPSET_ATTR_FAMILY, AF_UNSPEC)
          .U8Attr(IPSET_ATTR_REVISION, 0)
          .RawAttr(IPSET_ATTR_DATA | NLA_F_NESTED, range.data(),
                   range.size()));
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(fd, 1, create.data(), create.size()));

  constexpr uint8_t kAddress[] = {192, 0, 2, 1};
  const auto address =
      NlNestedAttr()
          .RawAttr(IPSET_ATTR_IPADDR_IPV4 | NLA_F_NET_BYTEORDER, kAddress,
                   sizeof(kAddress))
          .Build();
  NlNestedAttr port;
  port.U16Attr(IPSET_ATTR_PORT | NLA_F_NET_BYTEORDER, kPort);
  const auto element =
      NlNestedAttr(port)
          .RawAttr(IPSET_ATTR_IP | NLA_F_NESTED, address.data(),
                   address.size())
          .Build();
  auto add = IPSetRequest(
      IPSET_CMD_ADD, 2, NLM_F_ACK,
      NlNestedAttr(attrs)
          .RawAttr(IPSET_ATTR_DATA | NLA_F_NESTED, element.data(),
                   element.size()));
  EXPECT_THAT(NetlinkRequestAckOrError(fd, 2, add.data(), add.size()),
              PosixErrorIs(IPSET_ERR_PROTOCOL, _));

  const auto port_data = port.Build();
  auto test_request = IPSetRequest(
      IPSET_CMD_TEST, 3, NLM_F_ACK,
      NlNestedAttr(attrs)
          .RawAttr(IPSET_ATTR_DATA | NLA_F_NESTED, port_data.data(),
                   port_data.size()));
  EXPECT_THAT(
      NetlinkRequestAckOrError(fd, 3, test_request.data(), test_request.size()),
      PosixErrorIs(IPSET_ERR_EXIST, _));
}

TEST(IPSetNetlinkTest, HashIPPortCIDRDependsOnAddressFamily) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());

  uint32_t seq = 0;
  for (int family : {AF_INET, AF_INET6}) {
    SCOPED_TRACE(family);
    const bool v4 = family == AF_INET;
    NlNestedAttr attrs;
    attrs.U8Attr(IPSET_ATTR_PROTOCOL, IPSET_PROTOCOL)
        .StrAttr(IPSET_ATTR_SETNAME, v4 ? "ports4" : "ports6");
    auto create = IPSetRequest(IPSET_CMD_CREATE, ++seq, NLM_F_ACK | NLM_F_EXCL,
                               NlNestedAttr(attrs)
                                   .StrAttr(IPSET_ATTR_TYPENAME, "hash:ip,port")
                                   .U8Attr(IPSET_ATTR_FAMILY, family)
                                   .U8Attr(IPSET_ATTR_REVISION, 0));
    ASSERT_NO_ERRNO(
        NetlinkRequestAckOrError(fd, seq, create.data(), create.size()));

    auto submit = [&](uint8_t cmd, NlNestedAttr& element) {
      const auto data = element.Build();
      auto request = IPSetRequest(
          cmd, ++seq, NLM_F_ACK | NLM_F_EXCL,
          NlNestedAttr(attrs).RawAttr(IPSET_ATTR_DATA | NLA_F_NESTED,
                                      data.data(), data.size()));
      return NetlinkRequestAckOrError(fd, seq, request.data(), request.size());
    };
    constexpr uint8_t kIP[16] = {192, 0, 2, 1};
    const uint16_t type = v4 ? IPSET_ATTR_IPADDR_IPV4 : IPSET_ATTR_IPADDR_IPV6;
    const auto addr = NlNestedAttr()
                          .RawAttr(type | NLA_F_NET_BYTEORDER, kIP, v4 ? 4 : 16)
                          .Build();
    NlNestedAttr host;
    host.RawAttr(IPSET_ATTR_IP | NLA_F_NESTED, addr.data(), addr.size())
        .U16Attr(IPSET_ATTR_PORT | NLA_F_NET_BYTEORDER, 80)
        .U8Attr(IPSET_ATTR_PROTO, IPPROTO_TCP);
    if (v4) {
      host.U8Attr(IPSET_ATTR_CIDR, 0);
      EXPECT_THAT(submit(IPSET_CMD_ADD, host),
                  PosixErrorIs(IPSET_ERR_INVALID_CIDR, _));
      constexpr uint8_t kEnd[] = {192, 0, 2, 2};
      const auto end = NlNestedAttr()
                           .RawAttr(type | NLA_F_NET_BYTEORDER, kEnd, sizeof(kEnd))
                           .Build();
      NlNestedAttr range(host);
      range.RawAttr(IPSET_ATTR_IP_TO | NLA_F_NESTED, end.data(), end.size());
      ASSERT_NO_ERRNO(submit(IPSET_CMD_ADD, range));
      ASSERT_NO_ERRNO(submit(IPSET_CMD_TEST, host));
      host.RawAttr(IPSET_ATTR_IP | NLA_F_NESTED, end.data(), end.size());
      ASSERT_NO_ERRNO(submit(IPSET_CMD_TEST, host));
    } else {
      host.U8Attr(IPSET_ATTR_CIDR, 128);
      ASSERT_NO_ERRNO(submit(IPSET_CMD_ADD, host));
      ASSERT_NO_ERRNO(submit(IPSET_CMD_TEST, host));
      host.U8Attr(IPSET_ATTR_CIDR, 64);
      EXPECT_THAT(submit(IPSET_CMD_TEST, host), PosixErrorIs(IPSET_ERR_EXIST, _));
      EXPECT_THAT(submit(IPSET_CMD_ADD, host),
                  PosixErrorIs(IPSET_ERR_INVALID_CIDR, _));
    }
  }
}

TEST(IPSetNetlinkTest, HashNetNetRangesPreserveBothAddresses) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());

  NlNestedAttr attrs;
  attrs.U8Attr(IPSET_ATTR_PROTOCOL, IPSET_PROTOCOL)
      .StrAttr(IPSET_ATTR_SETNAME, "net_pairs");
  const auto mask = NlNestedAttr().U8Attr(IPSET_ATTR_NETMASK, 24).Build();
  uint32_t seq = 1;
  auto create = IPSetRequest(
      IPSET_CMD_CREATE, seq, NLM_F_ACK | NLM_F_EXCL,
      NlNestedAttr(attrs)
          .StrAttr(IPSET_ATTR_TYPENAME, "hash:net,net")
          .U8Attr(IPSET_ATTR_FAMILY, AF_INET)
          .U8Attr(IPSET_ATTR_REVISION, 4)
          .RawAttr(IPSET_ATTR_DATA | NLA_F_NESTED, mask.data(), mask.size()));
  const auto result =
      NetlinkRequestAckOrError(fd, seq, create.data(), create.size());
  SKIP_IF(!IsRunningOnGvisor() && result.errno_value() == IPSET_ERR_FIND_TYPE);
  ASSERT_NO_ERRNO(result);

  auto add_ip = [](NlNestedAttr& data, uint16_t type, const uint8_t (&ip)[4]) {
    const auto addr = NlNestedAttr()
                          .RawAttr(IPSET_ATTR_IPADDR_IPV4 | NLA_F_NET_BYTEORDER,
                                   ip, sizeof(ip))
                          .Build();
    data.RawAttr(type | NLA_F_NESTED, addr.data(), addr.size());
  };
  NlNestedAttr pair;
  add_ip(pair, IPSET_ATTR_IP, {192, 0, 2, 1});
  add_ip(pair, IPSET_ATTR_IP2, {198, 51, 100, 1});
  NlNestedAttr first(pair);
  add_ip(first, IPSET_ATTR_IP_TO, {192, 0, 2, 2});
  NlNestedAttr second(pair);
  add_ip(second, IPSET_ATTR_IP2_TO, {198, 51, 100, 2});

  auto update = [&](uint8_t cmd, NlNestedAttr& element) {
    const auto data = element.Build();
    auto request =
        IPSetRequest(cmd, ++seq, NLM_F_ACK | NLM_F_EXCL,
                     NlNestedAttr(attrs).RawAttr(IPSET_ATTR_DATA | NLA_F_NESTED,
                                                 data.data(), data.size()));
    return NetlinkRequestAckOrError(fd, seq, request.data(), request.size());
  };
  ASSERT_NO_ERRNO(update(IPSET_CMD_ADD, pair));

  auto list = IPSetRequest(IPSET_CMD_LIST, ++seq, NLM_F_DUMP, attrs);
  bool saw_ip = false;
  bool saw_ip2 = false;
  ASSERT_NO_ERRNO(NetlinkRequestResponse(
      fd, list.data(), list.size(),
      [&](const nlmsghdr* hdr) {
        if (hdr->nlmsg_type == NLMSG_DONE) {
          return;
        }
        const auto* adt =
            FindNfAttr(hdr, nullptr, IPSET_ATTR_ADT | NLA_F_NESTED);
        ASSERT_NE(adt, nullptr);
        int bytes = NFA_PAYLOAD(adt);
        const auto* entry = static_cast<const nfattr*>(NFA_DATA(adt));
        ASSERT_TRUE(NFA_OK(entry, bytes));
        ASSERT_EQ(NFA_TYPE(entry), IPSET_ATTR_DATA);
        int fields = NFA_PAYLOAD(entry);
        for (auto* a = static_cast<const nfattr*>(NFA_DATA(entry));
             NFA_OK(a, fields); a = NFA_NEXT(a, fields)) {
          if (a->nfa_type == (IPSET_ATTR_IP | NLA_F_NESTED)) {
            saw_ip = true;
          } else if (a->nfa_type == (IPSET_ATTR_IP2 | NLA_F_NESTED)) {
            saw_ip2 = true;
          } else {
            continue;
          }
          int addr_bytes = NFA_PAYLOAD(a);
          const auto* addr = static_cast<const nfattr*>(NFA_DATA(a));
          ASSERT_TRUE(NFA_OK(addr, addr_bytes));
          EXPECT_EQ(addr->nfa_type, IPSET_ATTR_IPADDR_IPV4);
        }
      },
      false));
  EXPECT_TRUE(saw_ip);
  EXPECT_TRUE(saw_ip2);

  ASSERT_NO_ERRNO(update(IPSET_CMD_ADD, first));
  EXPECT_THAT(update(IPSET_CMD_ADD, second), PosixErrorIs(IPSET_ERR_EXIST, _));
  ASSERT_NO_ERRNO(update(IPSET_CMD_DEL, first));
  ASSERT_NO_ERRNO(update(IPSET_CMD_ADD, second));
  ASSERT_NO_ERRNO(update(IPSET_CMD_DEL, second));
  ASSERT_NO_ERRNO(update(IPSET_CMD_DEL, pair));
}

TEST(IPSetNetlinkTest, ListUsesIPv6AttributeForIPv6Bitmask) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());

  constexpr uint16_t kBitmaskAttr = 12;  // IPSET_ATTR_BITMASK on newer headers.
  constexpr uint8_t kMask[16] = {0xff, 0xff};
  NlNestedAttr attrs;
  attrs.U8Attr(IPSET_ATTR_PROTOCOL, IPSET_PROTOCOL)
      .StrAttr(IPSET_ATTR_SETNAME, "ipv6_bitmask");
  const auto mask_address =
      NlNestedAttr()
          .RawAttr(IPSET_ATTR_IPADDR_IPV6 | NLA_F_NET_BYTEORDER, kMask,
                   sizeof(kMask))
          .Build();
  const auto set_data =
      NlNestedAttr()
          .RawAttr(kBitmaskAttr | NLA_F_NESTED, mask_address.data(),
                   mask_address.size())
          .Build();
  auto create = IPSetRequest(
      IPSET_CMD_CREATE, 1, NLM_F_ACK | NLM_F_EXCL,
      NlNestedAttr(attrs)
          .StrAttr(IPSET_ATTR_TYPENAME, "hash:ip")
          .U8Attr(IPSET_ATTR_FAMILY, AF_INET6)
          .U8Attr(IPSET_ATTR_REVISION, 6)
          .RawAttr(IPSET_ATTR_DATA | NLA_F_NESTED, set_data.data(),
                   set_data.size()));
  const auto create_result =
      NetlinkRequestAckOrError(fd, 1, create.data(), create.size());
  SKIP_IF(!IsRunningOnGvisor() &&
          create_result.errno_value() == IPSET_ERR_FIND_TYPE);
  ASSERT_NO_ERRNO(create_result);

  auto list = IPSetRequest(
      IPSET_CMD_LIST, 2, NLM_F_DUMP,
      NlNestedAttr(attrs)
          .U32Attr(IPSET_ATTR_FLAGS | NLA_F_NET_BYTEORDER,
                   IPSET_FLAG_LIST_HEADER));
  bool saw_bitmask = false;
  ASSERT_NO_ERRNO(NetlinkRequestResponse(
      fd, list.data(), list.size(),
      [&](const nlmsghdr* hdr) {
        if (hdr->nlmsg_type == NLMSG_DONE) {
          return;
        }
        EXPECT_EQ(hdr->nlmsg_seq, 2);
        ASSERT_EQ(hdr->nlmsg_type,
                  MakeNetlinkMsgType(NFNL_SUBSYS_IPSET, IPSET_CMD_LIST));
        const auto* family = FindNfAttr(hdr, nullptr, IPSET_ATTR_FAMILY);
        ASSERT_NE(family, nullptr);
        ASSERT_EQ(NFA_PAYLOAD(family), sizeof(uint8_t));
        uint8_t family_value;
        std::memcpy(&family_value, NFA_DATA(family), sizeof(family_value));
        EXPECT_EQ(family_value, AF_INET6);
        const auto* data =
            FindNfAttr(hdr, nullptr, IPSET_ATTR_DATA | NLA_F_NESTED);
        ASSERT_NE(data, nullptr);
        const nfattr* bitmask = nullptr;
        int data_bytes = NFA_PAYLOAD(data);
        for (auto* entry = static_cast<const nfattr*>(NFA_DATA(data));
             NFA_OK(entry, data_bytes); entry = NFA_NEXT(entry, data_bytes)) {
          if (entry->nfa_type == (kBitmaskAttr | NLA_F_NESTED)) {
            bitmask = entry;
            break;
          }
        }
        ASSERT_NE(bitmask, nullptr);
        int addr_bytes = NFA_PAYLOAD(bitmask);
        const auto* addr = static_cast<const nfattr*>(NFA_DATA(bitmask));
        ASSERT_TRUE(NFA_OK(addr, addr_bytes));
        EXPECT_EQ(addr->nfa_type, IPSET_ATTR_IPADDR_IPV6);
        ASSERT_EQ(NFA_PAYLOAD(addr), sizeof(kMask));
        EXPECT_EQ(std::memcmp(NFA_DATA(addr), kMask, sizeof(kMask)), 0);
        saw_bitmask = true;
      },
      false));
  EXPECT_TRUE(saw_bitmask);
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
