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
#include <endian.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <linux/capability.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_nat.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_compat.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netlink.h>
// clang-format on

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <optional>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/syscalls/linux/iptables.h"
#include "test/syscalls/linux/socket_netlink_netfilter_util.h"
#include "test/syscalls/linux/socket_netlink_route_util.h"
#include "test/syscalls/linux/socket_netlink_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/linux_capability_util.h"
#include "test/util/posix_error.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {
namespace {

using ::testing::_;

std::vector<char> ConntrackRequest(uint8_t subsystem, uint8_t command,
                                   uint32_t seq, uint16_t flags,
                                   NlNestedAttr attrs,
                                   uint8_t version = NFNETLINK_V0) {
  const auto data = attrs.Build();
  std::vector<char> msg(NLMSG_LENGTH(sizeof(nfgenmsg)) + data.size());
  auto* hdr = reinterpret_cast<nlmsghdr*>(msg.data());
  InitNetlinkHdr(hdr, msg.size(), MakeNetlinkMsgType(subsystem, command), seq,
                 flags | NLM_F_REQUEST);
  auto* gen = static_cast<nfgenmsg*>(NLMSG_DATA(hdr));
  InitNetfilterGenmsg(gen, AF_INET, version, 0);
  if (!data.empty()) {
    std::memcpy(reinterpret_cast<char*>(gen) + sizeof(*gen), data.data(),
                data.size());
  }
  return msg;
}

std::optional<uint64_t> OriginalPacketCount(const nlmsghdr* hdr) {
  const auto* counters =
      FindNfAttr(hdr, nullptr, CTA_COUNTERS_ORIG | NLA_F_NESTED);
  if (counters == nullptr) {
    return std::nullopt;
  }
  int remaining = NFA_PAYLOAD(counters);
  for (auto* attr = static_cast<const nfattr*>(NFA_DATA(counters));
       NFA_OK(attr, remaining); attr = NFA_NEXT(attr, remaining)) {
    if ((attr->nfa_type & NLA_TYPE_MASK) == CTA_COUNTERS_PACKETS &&
        NFA_PAYLOAD(attr) == sizeof(uint64_t)) {
      uint64_t packets;
      std::memcpy(&packets, NFA_DATA(attr), sizeof(packets));
      return be64toh(packets);
    }
  }
  return std::nullopt;
}

void AddOutputRule(const FileDescriptor& fd, const char* table,
                   const char* chain, const std::vector<char>& expressions,
                   uint32_t seq) {
  auto rule = NlBatchReq()
                  .SeqStart(seq)
                  .Req(NlReq("newrule req ack create inet")
                           .Seq(seq + 1)
                           .StrAttr(NFTA_RULE_TABLE, table)
                           .StrAttr(NFTA_RULE_CHAIN, chain)
                           .RawAttr(NFTA_RULE_EXPRESSIONS, expressions.data(),
                                    expressions.size())
                           .Build())
                  .SeqEnd(seq + 2)
                  .Build();
  ASSERT_NO_ERRNO(NetlinkNetfilterBatchRequestAckOrError(
      fd, seq, seq + 2, rule.data(), rule.size()));
}

void EnableOutputTracking(const FileDescriptor& fd, const char* table,
                          uint32_t seq) {
  constexpr char kChain[] = "track_output";
  ASSERT_NO_FATAL_FAILURE(AddDefaultBaseChain({.fd = fd,
                                               .table_name = table,
                                               .chain_name = kChain,
                                               .seq = seq,
                                               .chain_type = "filter",
                                               .hook_num = NF_INET_LOCAL_OUT}));
  const auto state = NlNestedAttr()
                         .U32Attr(NFTA_CT_DREG, NFT_REG_1)
                         .U32Attr(NFTA_CT_KEY, NFT_CT_STATE)
                         .Build();
  const auto expr = NlNestedAttr()
                        .StrAttr(NFTA_EXPR_NAME, "ct")
                        .RawAttr(NFTA_EXPR_DATA, state.data(), state.size())
                        .Build();
  ASSERT_NO_FATAL_FAILURE(
      AddOutputRule(fd, table, kChain, NlListAttr().Add(expr).Build(), seq + 3));
}

TEST(ConntrackNetlinkTest, TupleGetMarkCounterZeroAndDelete) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());
  uint32_t seq = 1;
  constexpr char kTable[] = "ctnetlink_tracking";
  ASSERT_NO_FATAL_FAILURE(
      AddDefaultTable({.fd = fd, .table_name = kTable, .seq = seq}));
  seq += 3;
  ASSERT_NO_FATAL_FAILURE(EnableOutputTracking(fd, kTable, seq));
  seq += 6;

  bool accounting = IsRunningOnGvisor();
  if (!accounting) {
    auto acct = Open("/proc/sys/net/netfilter/nf_conntrack_acct", O_WRONLY);
    if (acct.ok()) {
      ASSERT_THAT(write(acct.ValueOrDie().get(), "1", 1),
                  SyscallSucceedsWithValue(1));
      accounting = true;
    }
  }
  const Link lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
  ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, IFF_UP, IFF_UP));
  const FileDescriptor src =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  const FileDescriptor dst =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  timeval timeout = {.tv_sec = 5, .tv_usec = 0};
  ASSERT_THAT(
      setsockopt(dst.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)),
      SyscallSucceeds());
  sockaddr_in src_addr = {.sin_family = AF_INET,
                          .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
  sockaddr_in dst_addr = src_addr;
  socklen_t addrlen = sizeof(sockaddr_in);
  ASSERT_THAT(
      bind(src.get(), reinterpret_cast<const sockaddr*>(&src_addr), addrlen),
      SyscallSucceeds());
  ASSERT_THAT(
      bind(dst.get(), reinterpret_cast<const sockaddr*>(&dst_addr), addrlen),
      SyscallSucceeds());
  ASSERT_THAT(
      getsockname(src.get(), reinterpret_cast<sockaddr*>(&src_addr), &addrlen),
      SyscallSucceeds());
  ASSERT_THAT(
      getsockname(dst.get(), reinterpret_cast<sockaddr*>(&dst_addr), &addrlen),
      SyscallSucceeds());
  ASSERT_THAT(sendto(src.get(), "ct", 2, 0,
                     reinterpret_cast<const sockaddr*>(&dst_addr), addrlen),
              SyscallSucceedsWithValue(2));
  char payload[2];
  ASSERT_THAT(recv(dst.get(), payload, sizeof(payload), 0),
              SyscallSucceedsWithValue(2));

  constexpr in6_addr kV6Loopback = IN6ADDR_LOOPBACK_INIT;
  const auto ip =
      NlNestedAttr()
          .RawAttr(CTA_IP_V4_SRC, &src_addr.sin_addr.s_addr, sizeof(uint32_t))
          .RawAttr(CTA_IP_V4_DST, &dst_addr.sin_addr.s_addr, sizeof(uint32_t))
          .RawAttr(CTA_IP_V6_SRC, &kV6Loopback, sizeof(kV6Loopback))
          .Build();
  const auto make_tuple = [&](uint16_t src_port, uint16_t dst_port) {
    const auto ports = NlNestedAttr()
                           .U8Attr(CTA_PROTO_NUM, IPPROTO_UDP)
                           .U16Attr(CTA_PROTO_SRC_PORT, ntohs(src_port))
                           .U16Attr(CTA_PROTO_DST_PORT, ntohs(dst_port))
                           .Build();
    return NlNestedAttr()
        .RawAttr(CTA_TUPLE_IP | NLA_F_NESTED, ip.data(), ip.size())
        .RawAttr(CTA_TUPLE_PROTO | NLA_F_NESTED, ports.data(), ports.size())
        .Build();
  };
  const auto tuple = make_tuple(src_addr.sin_port, dst_addr.sin_port);
  const auto reply = make_tuple(dst_addr.sin_port, src_addr.sin_port);
  const auto tuple_attr = NlNestedAttr().RawAttr(CTA_TUPLE_ORIG | NLA_F_NESTED,
                                                 tuple.data(), tuple.size());
  constexpr uint32_t kMark = 0x2a40;
  constexpr uint32_t kStatus = IPS_CONFIRMED | IPS_ASSURED;
  constexpr uint32_t kTimeout = 3600;
  const auto tcp_info =
      NlNestedAttr().U8Attr(CTA_PROTOINFO_TCP_STATE, 3).Build();
  const auto proto_info =
      NlNestedAttr()
          .RawAttr(CTA_PROTOINFO_TCP | NLA_F_NESTED, tcp_info.data(),
                   tcp_info.size())
          .Build();
  auto update = ConntrackRequest(
      NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_NEW, seq, NLM_F_ACK,
      NlNestedAttr(tuple_attr)
          .U32Attr(CTA_MARK, kMark)
          .U32Attr(CTA_TIMEOUT, kTimeout)
          .U32Attr(CTA_STATUS, kStatus)
          .RawAttr(CTA_PROTOINFO | NLA_F_NESTED, proto_info.data(),
                   proto_info.size()));
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(fd, seq, update.data(), update.size()));

  auto clear_assured = ConntrackRequest(
      NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_NEW, ++seq, NLM_F_ACK,
      NlNestedAttr(tuple_attr).U32Attr(CTA_STATUS, IPS_CONFIRMED));
  EXPECT_THAT(NetlinkRequestAckOrError(fd, seq, clear_assured.data(),
                                       clear_assured.size()),
              PosixErrorIs(EBUSY, _));

  auto wrong_zone = ConntrackRequest(
      NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE, ++seq, NLM_F_ACK,
      NlNestedAttr(tuple_attr).U16Attr(CTA_ZONE, 1));
  const PosixError zone_error =
      NetlinkRequestAckOrError(fd, seq, wrong_zone.data(), wrong_zone.size());
  if (IsRunningOnGvisor() || zone_error.errno_value() != EOPNOTSUPP) {
    EXPECT_THAT(zone_error, PosixErrorIs(ENOENT, _));
  }

  auto unassured = ConntrackRequest(
      NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE, ++seq, NLM_F_ACK,
      NlNestedAttr()
          .U32Attr(CTA_MARK, kMark)
          .U32Attr(CTA_STATUS, 0)
          .U32Attr(CTA_STATUS_MASK, IPS_ASSURED));
  ASSERT_NO_ERRNO(NetlinkRequestAckOrError(fd, seq, unassured.data(),
                                           unassured.size()));

  const auto incomplete =
      NlNestedAttr()
          .RawAttr(CTA_TUPLE_IP | NLA_F_NESTED, ip.data(), ip.size())
          .Build();
  auto invalid_get = ConntrackRequest(
      NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET, ++seq, NLM_F_ACK,
      NlNestedAttr()
          .RawAttr(CTA_TUPLE_REPLY | NLA_F_NESTED, reply.data(), reply.size())
          .RawAttr(CTA_TUPLE_ORIG | NLA_F_NESTED, incomplete.data(),
                   incomplete.size()));
  EXPECT_THAT(NetlinkRequestAckOrError(fd, seq, invalid_get.data(),
                                       invalid_get.size()),
              PosixErrorIs(EINVAL, _));

  const auto filter = NlNestedAttr().U32Attr(CTA_FILTER_ORIG_FLAGS, 0).Build();
  auto invalid_dump = ConntrackRequest(
      NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET, ++seq, NLM_F_DUMP | NLM_F_ACK,
      NlNestedAttr().RawAttr(CTA_FILTER, filter.data(), filter.size()));
  EXPECT_THAT(NetlinkRequestAckOrError(fd, seq, invalid_dump.data(),
                                       invalid_dump.size()),
              PosixErrorIs(EINVAL, _));

  std::optional<uint32_t> original_id;
  for (uint8_t cmd : {IPCTNL_MSG_CT_GET_CTRZERO, IPCTNL_MSG_CT_GET}) {
    NlNestedAttr selectors(tuple_attr);
    selectors.U32Attr(CTA_MARK, kMark ^ 1)
        .U32Attr(CTA_STATUS, 0)
        .U32Attr(CTA_TIMEOUT, 0)
        .U32Attr(CTA_USE, 42)
        .U32Attr(CTA_COUNTERS_ORIG, 1)
        .U32Attr(CTA_COUNTERS_REPLY, 1);
    selectors.RawAttr(CTA_FILTER, filter.data(), filter.size());
    selectors.RawAttr(CTA_TUPLE_REPLY | NLA_F_NESTED, incomplete.data(),
                      incomplete.size());
    if (original_id.has_value()) {
      selectors.U32Attr(CTA_ID, *original_id ^ 1);
      selectors.RawAttr(CTA_TUPLE_ORIG, incomplete.data(), incomplete.size());
    }
    auto req =
        ConntrackRequest(NFNL_SUBSYS_CTNETLINK, cmd, ++seq, 0, selectors, 1);
    bool received = false;
    ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
        fd, req.data(), req.size(), [&](const nlmsghdr* hdr) {
          ASSERT_EQ(hdr->nlmsg_type, MakeNetlinkMsgType(NFNL_SUBSYS_CTNETLINK,
                                                        IPCTNL_MSG_CT_NEW));
          EXPECT_EQ(hdr->nlmsg_seq, seq);
          const auto* mark = FindNfAttr(hdr, nullptr, CTA_MARK);
          ASSERT_NE(mark, nullptr);
          EXPECT_EQ(GetNfAttrU32(mark), kMark);
          const auto* status = FindNfAttr(hdr, nullptr, CTA_STATUS);
          ASSERT_NE(status, nullptr);
          EXPECT_EQ(GetNfAttrU32(status) & kStatus, kStatus);
          const auto* timeout = FindNfAttr(hdr, nullptr, CTA_TIMEOUT);
          ASSERT_NE(timeout, nullptr);
          EXPECT_GT(GetNfAttrU32(timeout), kTimeout / 2);
          EXPECT_LE(GetNfAttrU32(timeout), kTimeout);
          const auto* id = FindNfAttr(hdr, nullptr, CTA_ID);
          ASSERT_NE(id, nullptr);
          ASSERT_EQ(NFA_PAYLOAD(id), sizeof(uint32_t));
          if (original_id.has_value()) {
            EXPECT_EQ(GetNfAttrU32(id), *original_id);
          } else {
            original_id = GetNfAttrU32(id);
          }
          const auto packets = OriginalPacketCount(hdr);
          if (accounting) {
            ASSERT_TRUE(packets.has_value());
            if (cmd == IPCTNL_MSG_CT_GET_CTRZERO) {
              EXPECT_GT(*packets, 0);
            } else {
              EXPECT_EQ(*packets, 0);
            }
          }
          received = true;
        }));
    EXPECT_TRUE(received);
  }

  ASSERT_TRUE(original_id.has_value());
  auto dump = ConntrackRequest(
      NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET, ++seq, NLM_F_DUMP,
      NlNestedAttr()
          .RawAttr(CTA_TUPLE_ORIG | NLA_F_NESTED, reply.data(), reply.size())
          .U32Attr(CTA_ID, *original_id ^ 1),
      1);
  bool found = false;
  ASSERT_NO_ERRNO(NetlinkDumpRequest(
      fd, dump.data(), dump.size(), seq, [&](const nlmsghdr* hdr) {
        const auto* id = FindNfAttr(hdr, nullptr, CTA_ID);
        if (id != nullptr && GetNfAttrU32(id) == *original_id) {
          found = true;
        }
        return NoError();
      }));
  EXPECT_TRUE(found);

  NlNestedAttr mark_filter;
  mark_filter.U32Attr(CTA_MARK, kMark & 0xff00)
      .U32Attr(CTA_MARK_MASK, 0xff00)
      .U32Attr(CTA_STATUS, IPS_ASSURED);
  auto remove = ConntrackRequest(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE,
                                 ++seq, NLM_F_ACK, mark_filter);
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(fd, seq, remove.data(), remove.size()));
  auto lookup = ConntrackRequest(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET,
                                 ++seq, NLM_F_ACK, tuple_attr);
  EXPECT_THAT(NetlinkRequestAckOrError(fd, seq, lookup.data(), lookup.size()),
              PosixErrorIs(ENOENT, _));
  ASSERT_THAT(sendto(src.get(), "ct", 2, 0,
                     reinterpret_cast<const sockaddr*>(&dst_addr), addrlen),
              SyscallSucceedsWithValue(2));
  ASSERT_THAT(recv(dst.get(), payload, sizeof(payload), 0),
              SyscallSucceedsWithValue(2));

  auto read_id = [&](std::optional<uint32_t>& result) {
    auto req = ConntrackRequest(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET,
                                ++seq, 0, tuple_attr);
    ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
        fd, req.data(), req.size(), [&](const nlmsghdr* hdr) {
          ASSERT_EQ(hdr->nlmsg_type,
                    MakeNetlinkMsgType(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_NEW));
          EXPECT_EQ(hdr->nlmsg_seq, seq);
          const auto* id = FindNfAttr(hdr, nullptr, CTA_ID);
          ASSERT_NE(id, nullptr);
          ASSERT_EQ(NFA_PAYLOAD(id), sizeof(uint32_t));
          result = GetNfAttrU32(id);
        }));
    ASSERT_TRUE(result.has_value());
  };
  std::optional<uint32_t> replacement_id;
  ASSERT_NO_FATAL_FAILURE(read_id(replacement_id));
  if (IsRunningOnGvisor()) {
    EXPECT_NE(*replacement_id, *original_id);
  }
  // Linux can reuse the same ID when it reuses the connection's storage.
  const uint32_t stale_id =
      *replacement_id == *original_id ? *original_id ^ 1 : *original_id;
  auto stale_delete = ConntrackRequest(
      NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE, ++seq, NLM_F_ACK,
      NlNestedAttr(tuple_attr)
          .U32Attr(CTA_ID, stale_id)
          .U32Attr(CTA_STATUS, 0)
          .U32Attr(CTA_TIMEOUT, 0)
          .U32Attr(CTA_USE, 42));
  EXPECT_THAT(NetlinkRequestAckOrError(fd, seq, stale_delete.data(),
                                       stale_delete.size()),
              PosixErrorIs(ENOENT, _));
  std::optional<uint32_t> surviving_id;
  ASSERT_NO_FATAL_FAILURE(read_id(surviving_id));
  EXPECT_EQ(*surviving_id, *replacement_id);
  ASSERT_NO_ERRNO(DestroyNetfilterTable(fd, kTable, ++seq));
}

template <size_t N, typename Target>
void AddLegacyOutputRuleToDefaultTable(int sock, const char (&table)[N],
                                       uint16_t protocol,
                                       const Target& target) {
  static_assert(N <= XT_TABLE_MAXNAMELEN);
  ipt_getinfo info{};
  std::memcpy(info.name, table, N);
  socklen_t info_size = sizeof(info);
  ASSERT_THAT(getsockopt(sock, SOL_IP, IPT_SO_GET_INFO, &info, &info_size),
              SyscallSucceeds());
  socklen_t entries_size = sizeof(ipt_get_entries) + info.size;
  std::vector<char> entries(entries_size);
  auto* old = reinterpret_cast<ipt_get_entries*>(entries.data());
  std::memcpy(old->name, table, N);
  old->size = info.size;
  ASSERT_THAT(getsockopt(sock, SOL_IP, IPT_SO_GET_ENTRIES, old, &entries_size),
              SyscallSucceeds());

  constexpr size_t kRuleSize = sizeof(ipt_entry) + sizeof(Target);
  std::vector<char> request(sizeof(ipt_replace) + info.size + kRuleSize);
  auto* replace = reinterpret_cast<ipt_replace*>(request.data());
  std::memcpy(replace->name, table, N);
  replace->valid_hooks = info.valid_hooks;
  replace->num_entries = info.num_entries + 1;
  replace->size = info.size + kRuleSize;
  std::vector<xt_counters> counters(info.num_entries);
  replace->num_counters = counters.size();
  replace->counters = counters.data();
  const uint32_t output = info.hook_entry[NF_INET_LOCAL_OUT];
  ASSERT_LE(output, info.size);
  for (int hook = 0; hook < NF_INET_NUMHOOKS; ++hook) {
    if (!(info.valid_hooks & (1U << hook))) {
      continue;
    }
    replace->hook_entry[hook] = info.hook_entry[hook];
    if (hook != NF_INET_LOCAL_OUT && info.hook_entry[hook] >= output) {
      replace->hook_entry[hook] += kRuleSize;
    }
    replace->underflow[hook] = info.underflow[hook];
    if (info.underflow[hook] >= output) {
      replace->underflow[hook] += kRuleSize;
    }
  }
  auto* rules = reinterpret_cast<char*>(replace->entries);
  const auto* old_rules = reinterpret_cast<const char*>(old->entrytable);
  std::memcpy(rules, old_rules, output);
  std::memcpy(rules + output + kRuleSize, old_rules + output,
              info.size - output);
  auto* entry = reinterpret_cast<ipt_entry*>(rules + output);
  entry->target_offset = sizeof(ipt_entry);
  entry->next_offset = kRuleSize;
  entry->ip.proto = protocol;
  std::memcpy(entry->elems, &target, sizeof(target));
  ASSERT_THAT(
      setsockopt(sock, SOL_IP, IPT_SO_SET_REPLACE, replace, request.size()),
      SyscallSucceeds());
}

void AddLegacyDNAT(int sock, uint16_t protocol, uint16_t port) {
  struct DestinationNAT {
    xt_entry_target target;
    nf_nat_ipv4_multi_range_compat ranges;
  } dnat{};
  dnat.target.u.user.target_size = sizeof(dnat);
  std::memcpy(dnat.target.u.user.name, "DNAT", sizeof("DNAT"));
  dnat.ranges.rangesize = 1;
  dnat.ranges.range[0].flags = NF_NAT_RANGE_PROTO_SPECIFIED;
  dnat.ranges.range[0].min.all = port;
  dnat.ranges.range[0].max.all = port;
  AddLegacyOutputRuleToDefaultTable(sock, "nat", protocol, dnat);
}

void BindLoopback(const FileDescriptor& sock, sockaddr_in& addr) {
  addr = {.sin_family = AF_INET,
          .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
  socklen_t len = sizeof(addr);
  ASSERT_THAT(bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), len),
              SyscallSucceeds());
  ASSERT_THAT(getsockname(sock.get(), reinterpret_cast<sockaddr*>(&addr), &len),
              SyscallSucceeds());
}

void ExpectDatagram(const FileDescriptor& src, const FileDescriptor& dst,
                    char value) {
  ASSERT_THAT(send(src.get(), &value, 1, 0), SyscallSucceedsWithValue(1));
  char payload;
  ASSERT_THAT(recv(dst.get(), &payload, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(payload, value);
}

enum class LegacyRules { kAbsent, kOutputAccept, kTcpDNAT };
using ConntrackDNATTest = ::testing::TestWithParam<LegacyRules>;

TEST_P(ConntrackDNATTest, ExistingBindingSurvivesRulesetRemoval) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  const FileDescriptor nsfd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  Cleanup restore_netns(
      [&] { ASSERT_THAT(setns(nsfd.get(), CLONE_NEWNET), SyscallSucceeds()); });
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  const Link lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
  ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, IFF_UP, IFF_UP));
  const FileDescriptor src =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  const FileDescriptor original =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  const FileDescriptor translated =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  sockaddr_in orig_addr, translated_addr;
  ASSERT_NO_FATAL_FAILURE(BindLoopback(original, orig_addr));
  ASSERT_NO_FATAL_FAILURE(BindLoopback(translated, translated_addr));
  timeval timeout = {.tv_sec = 5, .tv_usec = 0};
  for (int fd : {original.get(), translated.get()}) {
      ASSERT_THAT(
          setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)),
          SyscallSucceeds());
    }
  if (GetParam() == LegacyRules::kOutputAccept) {
    ipt_standard_target accept{};
    accept.target.u.user.target_size = sizeof(accept);
    accept.verdict = -NF_ACCEPT - 1;
    ASSERT_NO_FATAL_FAILURE(
        AddLegacyOutputRuleToDefaultTable(src.get(), "filter", 0, accept));
  } else if (GetParam() == LegacyRules::kTcpDNAT) {
    ASSERT_NO_FATAL_FAILURE(
        AddLegacyDNAT(src.get(), IPPROTO_TCP, orig_addr.sin_port));
  }

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());
  constexpr char kTable[] = "ctnetlink_dnat";
  constexpr char kChain[] = "translate_output";
  ASSERT_NO_FATAL_FAILURE(
      AddDefaultTable({.fd = fd, .table_name = kTable, .seq = 1}));
  ASSERT_NO_FATAL_FAILURE(AddDefaultBaseChain(
      {.fd = fd,
       .table_name = kTable,
       .chain_name = kChain,
       .seq = 4,
       .chain_type = "nat",
       .hook_num = NF_INET_LOCAL_OUT,
       .hook_priority = static_cast<uint32_t>(NF_IP_PRI_NAT_DST)}));

  const char* port = reinterpret_cast<const char*>(&translated_addr.sin_port);
  const auto load_port = NlImmExpr()
                             .Dreg(NFT_REG_1)
                             .Value(std::vector<char>(
                                 port, port + sizeof(translated_addr.sin_port)))
                             .ValueBuild();
  const auto nat_data = NlNestedAttr()
                            .U32Attr(NFTA_NAT_TYPE, NFT_NAT_DNAT)
                            .U32Attr(NFTA_NAT_FAMILY, AF_INET)
                            .U32Attr(NFTA_NAT_REG_PROTO_MIN, NFT_REG_1)
                            .Build();
  const auto nat_expr =
      NlNestedAttr()
          .StrAttr(NFTA_EXPR_NAME, "nat")
          .RawAttr(NFTA_EXPR_DATA, nat_data.data(), nat_data.size())
          .Build();
  const auto expressions = NlListAttr().Add(load_port).Add(nat_expr).Build();
  ASSERT_NO_FATAL_FAILURE(AddOutputRule(fd, kTable, kChain, expressions, 7));
  constexpr char kBeforeNAT[] = "require_original_destination";
  ASSERT_NO_FATAL_FAILURE(AddDefaultBaseChain(
      {.fd = fd,
       .table_name = kTable,
       .chain_name = kBeforeNAT,
       .seq = 10,
       .chain_type = "filter",
       .hook_num = NF_INET_LOCAL_OUT,
       .hook_priority = static_cast<uint32_t>(NF_IP_PRI_NAT_DST - 1)}));
  const auto payload_data =
      NlNestedAttr()
          .U32Attr(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_TRANSPORT_HEADER)
          .U32Attr(NFTA_PAYLOAD_OFFSET, sizeof(uint16_t))
          .U32Attr(NFTA_PAYLOAD_LEN, sizeof(translated_addr.sin_port))
          .U32Attr(NFTA_PAYLOAD_DREG, NFT_REG_1)
          .Build();
  const auto payload_expr =
      NlNestedAttr()
          .StrAttr(NFTA_EXPR_NAME, "payload")
          .RawAttr(NFTA_EXPR_DATA, payload_data.data(), payload_data.size())
          .Build();
  const char* original_port =
      reinterpret_cast<const char*>(&orig_addr.sin_port);
  const auto compare_port =
      NlNestedAttr()
          .RawAttr(NFTA_DATA_VALUE, original_port, sizeof(orig_addr.sin_port))
          .Build();
  const auto cmp_data =
      NlNestedAttr()
          .U32Attr(NFTA_CMP_SREG, NFT_REG_1)
          .U32Attr(NFTA_CMP_OP, NFT_CMP_NEQ)
          .RawAttr(NFTA_CMP_DATA, compare_port.data(), compare_port.size())
          .Build();
  const auto cmp_expr =
      NlNestedAttr()
          .StrAttr(NFTA_EXPR_NAME, "cmp")
          .RawAttr(NFTA_EXPR_DATA, cmp_data.data(), cmp_data.size())
          .Build();
  const auto require_original = NlListAttr()
                                    .Add(payload_expr)
                                    .Add(cmp_expr)
                                    .Add(NlImmExpr::DefaultDropAll())
                                    .Build();
  ASSERT_NO_FATAL_FAILURE(
      AddOutputRule(fd, kTable, kBeforeNAT, require_original, 13));
  ASSERT_THAT(connect(src.get(), reinterpret_cast<const sockaddr*>(&orig_addr),
                      sizeof(orig_addr)),
              SyscallSucceeds());

  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(src, translated, 'a'));
  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(src, translated, 'b'));
  constexpr char kOtherTable[] = "ctnetlink_other";
  ASSERT_NO_FATAL_FAILURE(
      AddDefaultTable({.fd = fd, .table_name = kOtherTable, .seq = 16}));
  ASSERT_NO_FATAL_FAILURE(AddDefaultBaseChain(
      {.fd = fd,
       .table_name = kOtherTable,
       .chain_name = kChain,
       .seq = 19,
       .chain_type = "nat",
       .hook_num = NF_INET_LOCAL_OUT,
       .hook_priority = static_cast<uint32_t>(NF_IP_PRI_NAT_DST + 1)}));
  ASSERT_NO_ERRNO(DestroyNetfilterTable(fd, kTable, 22));
  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(src, translated, 'c'));
  ASSERT_NO_ERRNO(DestroyNetfilterTable(fd, kOtherTable, 25));
  ExpectDatagram(
      src, GetParam() == LegacyRules::kTcpDNAT ? translated : original, 'd');
}

INSTANTIATE_TEST_SUITE_P(LegacyModes, ConntrackDNATTest,
                         ::testing::Values(LegacyRules::kAbsent,
                                           LegacyRules::kOutputAccept,
                                           LegacyRules::kTcpDNAT),
                         [](const ::testing::TestParamInfo<LegacyRules>& info) {
                           if (info.param == LegacyRules::kTcpDNAT) {
                             return "LegacyNAT";
                           }
                           return info.param == LegacyRules::kAbsent ? "NftOnly"
                                                                     : "Mixed";
                         });

TEST(ConntrackNetlinkTest, LateLegacyDNATLeavesExistingFlowUnchanged) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  const FileDescriptor nsfd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  Cleanup restore_netns(
      [&] { ASSERT_THAT(setns(nsfd.get(), CLONE_NEWNET), SyscallSucceeds()); });
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  const Link lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
  ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, IFF_UP, IFF_UP));
  const FileDescriptor src =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  const FileDescriptor original =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  const FileDescriptor translated =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  sockaddr_in orig_addr, translated_addr;
  ASSERT_NO_FATAL_FAILURE(BindLoopback(original, orig_addr));
  ASSERT_NO_FATAL_FAILURE(BindLoopback(translated, translated_addr));
  timeval timeout = {.tv_sec = 5, .tv_usec = 0};
  for (int fd : {original.get(), translated.get()}) {
    ASSERT_THAT(
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)),
        SyscallSucceeds());
  }

  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());
  constexpr char kTable[] = "ctnetlink_tracked";
  ASSERT_NO_FATAL_FAILURE(
      AddDefaultTable({.fd = fd, .table_name = kTable, .seq = 1}));
  ASSERT_NO_FATAL_FAILURE(EnableOutputTracking(fd, kTable, 4));
  auto connect_original = [&](const FileDescriptor& sock) {
    ASSERT_THAT(
        connect(sock.get(), reinterpret_cast<const sockaddr*>(&orig_addr),
                sizeof(orig_addr)),
        SyscallSucceeds());
  };
  ASSERT_NO_FATAL_FAILURE(connect_original(src));
  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(src, original, 'a'));

  ASSERT_NO_FATAL_FAILURE(
      AddLegacyDNAT(src.get(), IPPROTO_UDP, translated_addr.sin_port));
  ASSERT_NO_FATAL_FAILURE(ExpectDatagram(src, original, 'b'));

  const FileDescriptor fresh =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_NO_FATAL_FAILURE(connect_original(fresh));
  ExpectDatagram(fresh, translated, 'c');
}

TEST(ConntrackNetlinkTest, RejectsReservedTupleFilterBits) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());
  constexpr uint32_t kReserved = 1U << 31;
  const auto filter = NlNestedAttr()
                          .RawAttr(CTA_FILTER_ORIG_FLAGS, &kReserved,
                                   sizeof(kReserved))
                          .Build();
  auto req = ConntrackRequest(
      NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET, 1, NLM_F_DUMP | NLM_F_ACK,
      NlNestedAttr().RawAttr(CTA_FILTER | NLA_F_NESTED, filter.data(),
                             filter.size()));
  const PosixError err = NetlinkRequestAckOrError(fd, 1, req.data(), req.size());
  // Older kernels reject these bits with EOPNOTSUPP instead of EINVAL.
  SKIP_IF(!IsRunningOnGvisor() && err.errno_value() == EOPNOTSUPP);
  EXPECT_THAT(err, PosixErrorIs(EINVAL, _));
}

TEST(ConntrackNetlinkTest, RejectsTruncatedMarkFilter) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());
  auto req = ConntrackRequest(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE, 4,
                              NLM_F_ACK, NlNestedAttr().U16Attr(CTA_MARK, 1));
  EXPECT_THAT(NetlinkRequestAckOrError(fd, 4, req.data(), req.size()),
              PosixErrorIs(ERANGE, _));
}

TEST(ConntrackNetlinkTest, DumpEmptyExpectationTable) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetfilterBoundSocket());
  auto req = ConntrackRequest(NFNL_SUBSYS_CTNETLINK_EXP, IPCTNL_MSG_EXP_GET, 9,
                              NLM_F_DUMP, NlNestedAttr());
  bool done = false;
  ASSERT_NO_ERRNO(NetlinkRequestResponse(
      fd, req.data(), req.size(),
      [&](const nlmsghdr* hdr) {
        EXPECT_EQ(hdr->nlmsg_type, NLMSG_DONE);
        EXPECT_EQ(hdr->nlmsg_seq, 9);
        if (hdr->nlmsg_type == NLMSG_DONE) {
          done = true;
        }
      },
      false));
  EXPECT_TRUE(done);
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
