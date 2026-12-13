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
#include <arpa/inet.h>
#include <endian.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/fsuid.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/capability.h>
#include <linux/if.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_nat.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_compat.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netfilter/nfnetlink_log.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_NFLOG.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <linux/veth.h>
// clang-format on

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/syscalls/linux/iptables.h"
#include "test/syscalls/linux/socket_netlink_netfilter_util.h"
#include "test/syscalls/linux/socket_netlink_route_util.h"
#include "test/syscalls/linux/socket_netlink_util.h"
#include "test/syscalls/linux/unix_domain_socket_test_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {
namespace {

using ::testing::_;

constexpr uint16_t kGroup = 0x4123;
constexpr int kWireENOTSUPP = 524;
constexpr uint32_t kTimeoutCentiseconds = 6000;
constexpr char kPrefix[] = "nflog-udp";

struct LogTarget {
  xt_entry_target target;
  xt_nflog_info info;
};

LogTarget MakeLogTarget(uint16_t group, uint16_t threshold = 0) {
  LogTarget log{};
  log.target.u.user.target_size = sizeof(log);
  std::memcpy(log.target.u.user.name, "NFLOG", sizeof("NFLOG"));
  log.info.group = group;
  log.info.threshold = threshold;
  std::memcpy(log.info.prefix, kPrefix, sizeof(kPrefix));
  return log;
}

template <typename Entry, typename Entries, typename Replace, typename Target>
void InsertRule(int fd, int level, const char* table, uint8_t hook,
                const Target& target, const Entry& match = Entry()) {
  ipt_getinfo info{};
  std::snprintf(info.name, sizeof(info.name), "%s", table);
  socklen_t info_size = sizeof(info);
  ASSERT_THAT(getsockopt(fd, level, IPT_SO_GET_INFO, &info, &info_size),
              SyscallSucceeds());
  ASSERT_NE(info.valid_hooks & (1U << hook), 0);
  socklen_t entries_size = sizeof(Entries) + info.size;
  std::vector<char> old(entries_size);
  auto* entries = reinterpret_cast<Entries*>(old.data());
  std::memcpy(entries->name, info.name, sizeof(entries->name));
  entries->size = info.size;
  ASSERT_THAT(getsockopt(fd, level, IPT_SO_GET_ENTRIES, entries, &entries_size),
              SyscallSucceeds());

  constexpr size_t kNewRuleSize = sizeof(Entry) + sizeof(Target);
  const uint32_t offset = info.hook_entry[hook];
  ASSERT_LE(offset, info.size);
  std::vector<char> request(sizeof(Replace) + info.size + kNewRuleSize);
  auto* replace = reinterpret_cast<Replace*>(request.data());
  std::memcpy(replace->name, info.name, sizeof(replace->name));
  replace->valid_hooks = info.valid_hooks;
  replace->num_entries = info.num_entries + 1;
  replace->size = info.size + kNewRuleSize;
  std::vector<xt_counters> counters(info.num_entries);
  replace->num_counters = counters.size();
  replace->counters = counters.data();
  for (uint8_t i = 0; i < NF_INET_NUMHOOKS; ++i) {
    if ((info.valid_hooks & (1U << i)) == 0) {
      continue;
    }
    replace->hook_entry[i] =
        info.hook_entry[i] +
        ((i != hook && info.hook_entry[i] >= offset) ? kNewRuleSize : 0);
    replace->underflow[i] =
        info.underflow[i] + (info.underflow[i] >= offset ? kNewRuleSize : 0);
  }
  auto* rules = reinterpret_cast<char*>(replace->entries);
  const auto* old_rules = reinterpret_cast<const char*>(entries->entrytable);
  std::memcpy(rules, old_rules, offset);
  std::memcpy(rules + offset + kNewRuleSize, old_rules + offset,
              info.size - offset);
  auto* entry = reinterpret_cast<Entry*>(rules + offset);
  *entry = match;
  entry->target_offset = sizeof(Entry);
  entry->next_offset = kNewRuleSize;
  std::memcpy(entry->elems, &target, sizeof(target));
  ASSERT_THAT(
      setsockopt(fd, level, IPT_SO_SET_REPLACE, replace, request.size()),
      SyscallSucceeds());
}

void InstallLog(const FileDescriptor& ip, int family, uint8_t hook,
                LogTarget log, const char* table = "filter") {
  if (family == AF_INET6) {
    ASSERT_NO_FATAL_FAILURE(
        (InsertRule<ip6t_entry, ip6t_get_entries, ip6t_replace>(
            ip.get(), SOL_IPV6, table, hook, log)));
    return;
  }
  ASSERT_NO_FATAL_FAILURE((InsertRule<ipt_entry, ipt_get_entries, ipt_replace>(
      ip.get(), SOL_IP, table, hook, log)));
}

std::vector<char> UlogRequest(uint32_t seq, uint16_t group, NlNestedAttr attrs,
                              uint8_t family = AF_UNSPEC,
                              uint8_t type = NFULNL_MSG_CONFIG,
                              uint16_t flags = NLM_F_REQUEST | NLM_F_ACK) {
  const auto payload = attrs.Build();
  std::vector<char> request(NLMSG_LENGTH(sizeof(nfgenmsg)) + payload.size());
  auto* hdr = reinterpret_cast<nlmsghdr*>(request.data());
  InitNetlinkHdr(hdr, request.size(),
                 MakeNetlinkMsgType(NFNL_SUBSYS_ULOG, type), seq, flags);
  auto* gen = static_cast<nfgenmsg*>(NLMSG_DATA(hdr));
  InitNetfilterGenmsg(gen, family, NFNETLINK_V0, group);
  if (!payload.empty()) {
    std::memcpy(reinterpret_cast<char*>(gen) + sizeof(*gen), payload.data(),
                payload.size());
  }
  return request;
}

NlNestedAttr Config(uint8_t command) {
  return NlNestedAttr().U8Attr(NFULA_CFG_CMD, command);
}

void SetCopy(NlNestedAttr& attrs, uint8_t mode, uint32_t range) {
  const nfulnl_msg_config_mode copy = {
      .copy_range = htonl(range), .copy_mode = mode, ._pad = 0};
  attrs.RawAttr(NFULA_CFG_MODE, &copy, sizeof(copy));
}

void ReadDatagram(const FileDescriptor& fd, std::vector<char>& packet) {
  pollfd event = {.fd = fd.get(), .events = POLLIN};
  ASSERT_THAT(RetryEINTR(poll)(&event, 1, 2500), SyscallSucceedsWithValue(1));
  packet.resize(128 << 10);
  sockaddr_nl from{};
  socklen_t len = sizeof(from);
  const ssize_t n = recvfrom(fd.get(), packet.data(), packet.size(), MSG_TRUNC,
                             reinterpret_cast<sockaddr*>(&from), &len);
  ASSERT_GE(n, static_cast<ssize_t>(NLMSG_HDRLEN));
  ASSERT_LE(n, static_cast<ssize_t>(packet.size()));
  EXPECT_EQ(len, sizeof(from));
  EXPECT_EQ(from.nl_family, AF_NETLINK);
  EXPECT_EQ(from.nl_pid, 0);
  EXPECT_EQ(from.nl_groups, 0);
  packet.resize(n);
}

void ExpectEmpty(const FileDescriptor& fd) {
  char byte;
  EXPECT_THAT(recv(fd.get(), &byte, 1, MSG_DONTWAIT),
              SyscallFailsWithErrno(EAGAIN));
}

std::vector<const nlmsghdr*> Records(const std::vector<char>& data) {
  std::vector<const nlmsghdr*> records;
  int left = data.size();
  for (auto* h = reinterpret_cast<const nlmsghdr*>(data.data());
       NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
    records.push_back(h);
  }
  EXPECT_EQ(left, 0);
  return records;
}

const nfattr* Attribute(const nlmsghdr* hdr, uint16_t type) {
  const auto* gen = static_cast<const nfgenmsg*>(NLMSG_DATA(hdr));
  int left = hdr->nlmsg_len - NLMSG_LENGTH(sizeof(*gen));
  for (auto* attr = reinterpret_cast<const nfattr*>(gen + 1);
       NFA_OK(attr, left); attr = NFA_NEXT(attr, left)) {
    if ((attr->nfa_type & NLA_TYPE_MASK) == type) {
      return attr;
    }
  }
  return nullptr;
}

void ExpectU32(const nlmsghdr* record, uint16_t type, uint32_t value) {
  const auto* attr = Attribute(record, type);
  ASSERT_NE(attr, nullptr) << "missing NFLOG attribute " << type;
  EXPECT_EQ(GetNfAttrU32(attr), value);
}

const nfattr* Nested(const nfattr* outer, uint16_t type) {
  if (outer == nullptr) {
    return nullptr;
  }
  int left = NFA_PAYLOAD(outer);
  for (auto* attr = static_cast<const nfattr*>(NFA_DATA(outer));
       NFA_OK(attr, left); attr = NFA_NEXT(attr, left)) {
    if ((attr->nfa_type & NLA_TYPE_MASK) == type) {
      return attr;
    }
  }
  return nullptr;
}

void ExpectPacketHeader(const nlmsghdr* hdr, int family, uint16_t group,
                        uint8_t hook) {
  EXPECT_EQ(hdr->nlmsg_type,
            MakeNetlinkMsgType(NFNL_SUBSYS_ULOG, NFULNL_MSG_PACKET));
  EXPECT_EQ(hdr->nlmsg_flags, 0);
  EXPECT_EQ(hdr->nlmsg_seq, 0);
  EXPECT_EQ(hdr->nlmsg_pid, 0);
  ASSERT_GE(hdr->nlmsg_len, NLMSG_LENGTH(sizeof(nfgenmsg)));
  const auto* gen = static_cast<const nfgenmsg*>(NLMSG_DATA(hdr));
  EXPECT_EQ(gen->nfgen_family, family);
  EXPECT_EQ(ntohs(gen->res_id), group);
  const auto* attr = Attribute(hdr, NFULA_PACKET_HDR);
  ASSERT_NE(attr, nullptr);
  ASSERT_EQ(NFA_PAYLOAD(attr), sizeof(nfulnl_msg_packet_hdr));
  const auto* ph = static_cast<const nfulnl_msg_packet_hdr*>(NFA_DATA(attr));
  EXPECT_EQ(ntohs(ph->hw_protocol), family == AF_INET ? 0x0800 : 0x86dd);
  EXPECT_EQ(ph->hook, hook);
  const auto* prefix = Attribute(hdr, NFULA_PREFIX);
  ASSERT_NE(prefix, nullptr);
  ASSERT_EQ(NFA_PAYLOAD(prefix), sizeof(kPrefix));
  EXPECT_EQ(std::memcmp(NFA_DATA(prefix), kPrefix, sizeof(kPrefix)), 0);
}

void ExpectIPv4Link(const nlmsghdr* record, uint16_t type, const char* source) {
  const auto expect_u16 = [&](uint16_t attr_type, uint16_t value) {
    const auto* attr = Attribute(record, attr_type);
    ASSERT_NE(attr, nullptr) << "missing NFLOG attribute " << attr_type;
    uint16_t actual;
    ASSERT_EQ(NFA_PAYLOAD(attr), sizeof(actual));
    std::memcpy(&actual, NFA_DATA(attr), sizeof(actual));
    EXPECT_EQ(ntohs(actual), value);
  };
  expect_u16(NFULA_HWTYPE, type);
  expect_u16(NFULA_HWLEN, ETH_HLEN);
  const auto* link = Attribute(record, NFULA_HWHEADER);
  ASSERT_NE(link, nullptr);
  ASSERT_EQ(NFA_PAYLOAD(link), ETH_HLEN);
  const auto* bytes = static_cast<const uint8_t*>(NFA_DATA(link));
  if (type == ARPHRD_LOOPBACK) {
    EXPECT_EQ(std::memcmp(bytes, source, ETH_ALEN), 0);
  }
  EXPECT_EQ(std::memcmp(bytes + ETH_ALEN, source, ETH_ALEN), 0);
  EXPECT_EQ((bytes[12] << 8) | bytes[13], ETH_P_IP);
  const auto* hwaddr = Attribute(record, NFULA_HWADDR);
  ASSERT_NE(hwaddr, nullptr);
  ASSERT_EQ(NFA_PAYLOAD(hwaddr), sizeof(nfulnl_msg_packet_hw));
  const auto* hw = static_cast<const nfulnl_msg_packet_hw*>(NFA_DATA(hwaddr));
  EXPECT_EQ(ntohs(hw->hw_addrlen), ETH_ALEN);
  EXPECT_EQ(std::memcmp(hw->hw_addr, source, ETH_ALEN), 0);
}

void ConnectPair(const FileDescriptor& src, const FileDescriptor& dst,
                 int family) {
  sockaddr_storage storage{};
  socklen_t len;
  if (family == AF_INET6) {
    auto* in6 = reinterpret_cast<sockaddr_in6*>(&storage);
    in6->sin6_family = AF_INET6;
    in6->sin6_addr = in6addr_loopback;
    len = sizeof(*in6);
  } else {
    auto* in = reinterpret_cast<sockaddr_in*>(&storage);
    in->sin_family = AF_INET;
    in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    len = sizeof(*in);
  }
  auto* addr = reinterpret_cast<sockaddr*>(&storage);
  ASSERT_THAT(bind(dst.get(), addr, len), SyscallSucceeds());
  ASSERT_THAT(getsockname(dst.get(), addr, &len), SyscallSucceeds());
  ASSERT_THAT(connect(src.get(), addr, len), SyscallSucceeds());
  const timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  ASSERT_THAT(
      setsockopt(dst.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)),
      SyscallSucceeds());
}

void SendUDP(const FileDescriptor& src, const FileDescriptor& dst, char byte) {
  ASSERT_THAT(send(src.get(), &byte, sizeof(byte), 0),
              SyscallSucceedsWithValue(1));
  char received = 0;
  ASSERT_THAT(recv(dst.get(), &received, sizeof(received), 0),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(received, byte);
}

void CreateLogVeth(const FileDescriptor& route, const char* local_name,
                   const char* peer_name, int peer_ns) {
  const auto peer_attrs =
      NlNestedAttr()
          .StrAttr(IFLA_IFNAME, peer_name)
          .RawAttr(IFLA_NET_NS_FD, &peer_ns, sizeof(peer_ns))
          .Build();
  std::vector<char> peer(sizeof(ifinfomsg));
  peer.insert(peer.end(), peer_attrs.begin(), peer_attrs.end());
  const auto veth =
      NlNestedAttr().RawAttr(VETH_INFO_PEER, peer.data(), peer.size()).Build();
  const auto link_info = NlNestedAttr()
                             .StrAttr(IFLA_INFO_KIND, "veth")
                             .RawAttr(IFLA_INFO_DATA, veth.data(), veth.size())
                             .Build();
  const auto attrs =
      NlNestedAttr()
          .StrAttr(IFLA_IFNAME, local_name)
          .RawAttr(IFLA_LINKINFO, link_info.data(), link_info.size())
          .Build();
  constexpr uint32_t kRouteSeq = 90;
  std::vector<char> req(NLMSG_LENGTH(sizeof(ifinfomsg)) + attrs.size());
  auto* hdr = reinterpret_cast<nlmsghdr*>(req.data());
  InitNetlinkHdr(hdr, req.size(), RTM_NEWLINK, kRouteSeq,
                 NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE);
  std::memcpy(req.data() + NLMSG_LENGTH(sizeof(ifinfomsg)), attrs.data(),
              attrs.size());
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(route, kRouteSeq, req.data(), req.size()));
}

class NfLogTest : public ::testing::Test {
 protected:
  void SetUp() override {
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
    old_ns_ =
        ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
    const Link lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    loopback_ = lo.index;
    ASSERT_NO_ERRNO(LinkChangeFlags(loopback_, IFF_UP, IFF_UP));
    collector_ = NewCollector();
    auto probe = Request(collector_, kGroup, Config(NFULNL_CFG_CMD_BIND));
    // Native kernels can be built without nfnetlink_log.
    SKIP_IF(!IsRunningOnGvisor() && probe.errno_value() == EINVAL);
    ASSERT_NO_ERRNO(probe);
    ASSERT_NO_ERRNO(Request(collector_, kGroup, Config(NFULNL_CFG_CMD_UNBIND)));
  }

  void TearDown() override {
    collector_.reset();
    if (old_ns_.get() >= 0) {
      EXPECT_THAT(setns(old_ns_.get(), CLONE_NEWNET), SyscallSucceeds());
    }
  }

  FileDescriptor NewCollector() {
    auto result = NetfilterBoundSocket();
    if (!result.ok()) {
      ADD_FAILURE() << result.error();
      return FileDescriptor();
    }
    auto fd = std::move(result).ValueOrDie();
    const timeval timeout = {.tv_sec = 2, .tv_usec = 0};
    EXPECT_THAT(setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout,
                           sizeof(timeout)),
                SyscallSucceeds());
    return fd;
  }

  PosixError Request(const FileDescriptor& fd, uint16_t group,
                     NlNestedAttr attrs, uint8_t family = AF_UNSPEC,
                     uint8_t type = NFULNL_MSG_CONFIG,
                     uint16_t flags = NLM_F_REQUEST | NLM_F_ACK) {
    auto req = UlogRequest(++seq_, group, attrs, family, type, flags);
    return NetlinkRequestAckOrError(fd, seq_, req.data(), req.size());
  }

  void ExpectLoopbackIngress(const char* mac) {
    std::vector<char> data;
    ASSERT_NO_FATAL_FAILURE(ReadDatagram(collector_, data));
    const auto records = Records(data);
    ASSERT_EQ(records.size(), 1);
    ASSERT_NO_FATAL_FAILURE(
        ExpectPacketHeader(records[0], AF_INET, kGroup, NF_INET_LOCAL_IN));
    ExpectU32(records[0], NFULA_IFINDEX_INDEV, loopback_);
    ExpectIPv4Link(records[0], ARPHRD_LOOPBACK, mac);
  }

  DisableSave disable_save_;
  FileDescriptor old_ns_;
  FileDescriptor collector_;
  uint32_t seq_ = 100;
  uint32_t loopback_ = 0;
};

TEST_F(NfLogTest, ReservedFlagsRejectTheEntireBind) {
  if (!IsRunningOnGvisor()) {
    const auto version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    SKIP_IF(version.major < 7 || (version.major == 7 && version.minor < 1));
  }
  auto bind = Config(NFULNL_CFG_CMD_BIND);
  bind.U16Attr(NFULA_CFG_FLAGS, NFULNL_CFG_F_SEQ | 0x0008);
  EXPECT_THAT(Request(collector_, kGroup, bind), PosixErrorIs(EINVAL, _));
  const auto other = NewCollector();
  ASSERT_NO_ERRNO(Request(other, kGroup, Config(NFULNL_CFG_CMD_BIND)));
}

TEST_F(NfLogTest, ConfigErrorsAndSocketOwnership) {
  const auto other = NewCollector();
  ASSERT_NO_ERRNO(Request(collector_, kGroup, Config(NFULNL_CFG_CMD_BIND)));
  EXPECT_THAT(Request(collector_, kGroup, Config(NFULNL_CFG_CMD_BIND)),
              PosixErrorIs(EBUSY, _));
  EXPECT_THAT(Request(other, kGroup, Config(NFULNL_CFG_CMD_UNBIND)),
              PosixErrorIs(EPERM, _));
  EXPECT_THAT(Request(other, kGroup, Config(99)), PosixErrorIs(EPERM, _));
  EXPECT_THAT(Request(collector_, kGroup, Config(99)),
              PosixErrorIs(kWireENOTSUPP, _));
  EXPECT_THAT(
      Request(collector_, kGroup, NlNestedAttr(), AF_INET, NFULNL_MSG_PACKET),
      PosixErrorIs(kWireENOTSUPP, _));
  EXPECT_THAT(Request(collector_, kGroup, NlNestedAttr(), AF_INET, 99),
              PosixErrorIs(EINVAL, _));
  EXPECT_THAT(
      Request(collector_, kGroup, NlNestedAttr().U16Attr(NFULA_CFG_QTHRESH, 1)),
      PosixErrorIs(ERANGE, _));
  EXPECT_THAT(Request(collector_, 0, NlNestedAttr()), PosixErrorIs(ENODEV, _));
  EXPECT_THAT(Request(collector_, 0, Config(NFULNL_CFG_CMD_UNBIND)),
              PosixErrorIs(ENODEV, _));
  EXPECT_THAT(Request(other, kGroup, Config(NFULNL_CFG_CMD_PF_BIND), 255),
              PosixErrorIs(EINVAL, _));
  ASSERT_NO_ERRNO(
      Request(other, kGroup, Config(NFULNL_CFG_CMD_PF_UNBIND), 255));
  ASSERT_NO_ERRNO(
      Request(other, kGroup, Config(NFULNL_CFG_CMD_PF_BIND), AF_INET));
  ASSERT_NO_ERRNO(
      Request(other, kGroup, Config(NFULNL_CFG_CMD_PF_UNBIND), AF_INET));
  ASSERT_NO_ERRNO(Request(other, kGroup, Config(NFULNL_CFG_CMD_UNBIND), AF_INET,
                          NFULNL_MSG_CONFIG, NLM_F_ACK));
  auto short_gen = UlogRequest(++seq_, kGroup, NlNestedAttr());
  short_gen.resize(NLMSG_HDRLEN + 1);
  reinterpret_cast<nlmsghdr*>(short_gen.data())->nlmsg_len = short_gen.size();
  EXPECT_NO_ERRNO(NetlinkRequestAckOrError(other, seq_, short_gen.data(),
                                           short_gen.size()));
}

TEST_F(NfLogTest, PacketMetadataAndUnicastSurvivePFUnbind) {
  const auto other = NewCollector();
  NlNestedAttr bind = Config(NFULNL_CFG_CMD_BIND);
  bind.U32Attr(NFULA_CFG_QTHRESH, 0)
      .U16Attr(NFULA_CFG_FLAGS, NFULNL_CFG_F_SEQ | NFULNL_CFG_F_SEQ_GLOBAL);
  ASSERT_NO_ERRNO(Request(collector_, kGroup, bind));
  const auto src = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  const auto dst = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_NO_FATAL_FAILURE(ConnectPair(src, dst, AF_INET));
  ASSERT_NO_FATAL_FAILURE(
      InstallLog(src, AF_INET, NF_INET_LOCAL_OUT, MakeLogTarget(kGroup)));
  const uint32_t mark = 0x5533;
  ASSERT_THAT(setsockopt(src.get(), SOL_SOCKET, SO_MARK, &mark, sizeof(mark)),
              SyscallSucceeds());
  constexpr char kInventory[] = "/proc/net/netfilter/nf_log";
  ASSERT_NO_ERRNO(
      Request(other, kGroup, Config(NFULNL_CFG_CMD_PF_UNBIND), AF_INET));
  for (uint32_t i = 0; i < 3; ++i) {
    if (i == 1) {
      ASSERT_NO_ERRNO(
          Request(other, kGroup, Config(NFULNL_CFG_CMD_PF_BIND), AF_INET));
    } else if (i == 2) {
      ASSERT_NO_ERRNO(
          Request(other, kGroup, Config(NFULNL_CFG_CMD_PF_UNBIND), AF_INET));
    }
    EXPECT_THAT(
        ASSERT_NO_ERRNO_AND_VALUE(GetContents(kInventory)),
        ::testing::HasSubstr(i == 1 ? "\n 2 nfnetlink_log (" : "\n 2 NONE ("));
    if (i == 1 && IsRunningOnGvisor()) {
      const auto saved_ns =
          ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
      const auto inventory =
          ASSERT_NO_ERRNO_AND_VALUE(Open(kInventory, O_RDONLY));
      ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
      EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(GetContents(kInventory)),
                  ::testing::HasSubstr("\n 2 NONE (nfnetlink_log)"));
      EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(GetContentsFD(inventory.get())),
                  ::testing::HasSubstr("\n 2 nfnetlink_log (nfnetlink_log)"));
      ASSERT_THAT(setns(saved_ns.get(), CLONE_NEWNET), SyscallSucceeds());
    }
    ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'p'));
    std::vector<char> data;
    ASSERT_NO_FATAL_FAILURE(ReadDatagram(collector_, data));
    const auto records = Records(data);
    ASSERT_EQ(records.size(), 1);
    const auto* record = records[0];
    ASSERT_NO_FATAL_FAILURE(
        ExpectPacketHeader(record, AF_INET, kGroup, NF_INET_LOCAL_OUT));
    const auto* payload = Attribute(record, NFULA_PAYLOAD);
    ASSERT_NE(payload, nullptr);
    ASSERT_EQ(NFA_PAYLOAD(payload), 29);
    const auto* bytes = static_cast<const uint8_t*>(NFA_DATA(payload));
    EXPECT_EQ(bytes[0], 0x45);
    EXPECT_EQ(bytes[9], IPPROTO_UDP);
    EXPECT_EQ(bytes[28], 'p');
    ExpectU32(record, NFULA_IFINDEX_OUTDEV, loopback_);
    ExpectU32(record, NFULA_MARK, mark);
    ExpectU32(record, NFULA_SEQ, i);
    ExpectU32(record, NFULA_SEQ_GLOBAL, i + 1);
    EXPECT_EQ(Attribute(record, NFULA_IFINDEX_INDEV), nullptr);
    EXPECT_EQ(Attribute(record, NFULA_TIMESTAMP), nullptr);
    EXPECT_EQ(Attribute(record, NFULA_CT), nullptr);
    ExpectEmpty(other);
  }
}

TEST_F(NfLogTest, LoopbackIngressHasAnEthernetHeader) {
  ASSERT_NO_ERRNO(
      Request(collector_, kGroup,
              Config(NFULNL_CFG_CMD_BIND).U32Attr(NFULA_CFG_QTHRESH, 1)));
  const auto src = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  const auto dst = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_NO_FATAL_FAILURE(ConnectPair(src, dst, AF_INET));
  ASSERT_NO_FATAL_FAILURE(
      InstallLog(dst, AF_INET, NF_INET_LOCAL_IN, MakeLogTarget(kGroup)));
  ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'l'));
  constexpr char kLoopbackMAC[ETH_ALEN] = {};
  ExpectLoopbackIngress(kLoopbackMAC);
}

TEST_F(NfLogTest, OutputDNATToLocalUsesLoopbackMACAtInput) {
  constexpr char kLoopbackMAC[ETH_ALEN] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  ASSERT_NO_ERRNO(LinkSetMacAddr(loopback_, kLoopbackMAC, sizeof(kLoopbackMAC)));
  ASSERT_NO_ERRNO(
      Request(collector_, kGroup,
              Config(NFULNL_CFG_CMD_BIND).U32Attr(NFULA_CFG_QTHRESH, 1)));
  const auto src = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  const auto dst = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  sockaddr_in listener = {.sin_family = AF_INET,
                          .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
  socklen_t len = sizeof(listener);
  ASSERT_THAT(bind(dst.get(), reinterpret_cast<sockaddr*>(&listener), len),
              SyscallSucceeds());
  ASSERT_THAT(
      getsockname(dst.get(), reinterpret_cast<sockaddr*>(&listener), &len),
      SyscallSucceeds());
  const timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  ASSERT_THAT(
      setsockopt(dst.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)),
      SyscallSucceeds());

  struct DestinationNAT {
    xt_entry_target target;
    nf_nat_ipv4_multi_range_compat ranges;
  } dnat{};
  dnat.target.u.user.target_size = sizeof(dnat);
  std::memcpy(dnat.target.u.user.name, "DNAT", sizeof("DNAT"));
  dnat.ranges.rangesize = 1;
  auto& range = dnat.ranges.range[0];
  range.flags = NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED;
  range.min_ip = range.max_ip = listener.sin_addr.s_addr;
  range.min.all = range.max.all = listener.sin_port;
  ipt_entry udp{};
  udp.ip.proto = IPPROTO_UDP;
  ASSERT_NO_FATAL_FAILURE((InsertRule<ipt_entry, ipt_get_entries, ipt_replace>(
      src.get(), SOL_IP, "nat", NF_INET_LOCAL_OUT, dnat, udp)));
  ASSERT_NO_FATAL_FAILURE(
      InstallLog(dst, AF_INET, NF_INET_LOCAL_IN, MakeLogTarget(kGroup)));

  sockaddr_in original = listener;
  ASSERT_EQ(inet_pton(AF_INET, "127.0.0.2", &original.sin_addr), 1);
  ASSERT_THAT(connect(src.get(), reinterpret_cast<sockaddr*>(&original), len),
              SyscallSucceeds());
  ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'd'));
  ExpectLoopbackIngress(kLoopbackMAC);
}

TEST_F(NfLogTest, IPv6CopyModesRuleRangeAndDatagramDone) {
  NlNestedAttr bind = Config(NFULNL_CFG_CMD_BIND);
  bind.U32Attr(NFULA_CFG_QTHRESH, 6)
      .U32Attr(NFULA_CFG_TIMEOUT, kTimeoutCentiseconds);
  SetCopy(bind, NFULNL_COPY_PACKET, 48);
  ASSERT_NO_ERRNO(Request(collector_, kGroup, bind));
  const auto src = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, 0));
  if (!IsRunningOnGvisor()) {
    ipt_getinfo info = {.name = "filter"};
    socklen_t len = sizeof(info);
    const int result =
        getsockopt(src.get(), SOL_IPV6, IP6T_SO_GET_INFO, &info, &len);
    SKIP_IF(result < 0 && (errno == ENOPROTOOPT || errno == ENOENT));
    ASSERT_THAT(result, SyscallSucceeds());
  }
  const auto dst = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, 0));
  ASSERT_NO_FATAL_FAILURE(ConnectPair(src, dst, AF_INET6));
  auto target = MakeLogTarget(kGroup, 2);
  target.info.flags = XT_NFLOG_F_COPY_LEN;
  target.info.len = 44;
  ASSERT_NO_FATAL_FAILURE(InstallLog(src, AF_INET6, NF_INET_LOCAL_OUT, target));
  const auto version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
  for (uint8_t mode :
       {NFULNL_COPY_PACKET, NFULNL_COPY_META, NFULNL_COPY_NONE}) {
    NlNestedAttr update;
    SetCopy(update, mode, 48);
    ASSERT_NO_ERRNO(Request(collector_, kGroup, update));
    ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'x'));
    ExpectEmpty(collector_);
    ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'y'));
    std::vector<char> data;
    ASSERT_NO_FATAL_FAILURE(ReadDatagram(collector_, data));
    const auto records = Records(data);
    ASSERT_EQ(records.size(), 3);
    EXPECT_EQ(records[2]->nlmsg_type, NLMSG_DONE);
    ASSERT_EQ(records[2]->nlmsg_len, NLMSG_LENGTH(sizeof(nfgenmsg)));
    EXPECT_EQ(records[2]->nlmsg_flags, 0);
    if (IsRunningOnGvisor() || version.major >= 7) {
      const auto* done = static_cast<const nfgenmsg*>(NLMSG_DATA(records[2]));
      EXPECT_EQ(done->nfgen_family, AF_UNSPEC);
      EXPECT_EQ(done->version, NFNETLINK_V0);
      EXPECT_EQ(ntohs(done->res_id), kGroup);
    }
    for (const auto* record : {records[0], records[1]}) {
      ASSERT_NO_FATAL_FAILURE(
          ExpectPacketHeader(record, AF_INET6, kGroup, NF_INET_LOCAL_OUT));
      const auto* payload = Attribute(record, NFULA_PAYLOAD);
      if (mode != NFULNL_COPY_PACKET) {
        EXPECT_EQ(payload, nullptr);
        continue;
      }
      ASSERT_NE(payload, nullptr);
      ASSERT_EQ(NFA_PAYLOAD(payload), 44);
      EXPECT_EQ(static_cast<const uint8_t*>(NFA_DATA(payload))[0] >> 4, 6);
    }
    ExpectEmpty(collector_);
  }
}

TEST_F(NfLogTest, TimeoutAndCloseAfterDup) {
  const auto other = NewCollector();
  NlNestedAttr bind_config = Config(NFULNL_CFG_CMD_BIND);
  bind_config.U32Attr(NFULA_CFG_QTHRESH, 10).U32Attr(NFULA_CFG_TIMEOUT, 3);
  ASSERT_NO_ERRNO(Request(collector_, kGroup, bind_config));
  const auto src = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  const auto dst = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_NO_FATAL_FAILURE(ConnectPair(src, dst, AF_INET));
  ASSERT_NO_FATAL_FAILURE(
      InstallLog(src, AF_INET, NF_INET_LOCAL_OUT, MakeLogTarget(kGroup)));
  auto dup = ASSERT_NO_ERRNO_AND_VALUE(collector_.Dup());
  sockaddr_nl original_port{};
  socklen_t original_port_len = sizeof(original_port);
  ASSERT_THAT(
      getsockname(dup.get(), reinterpret_cast<sockaddr*>(&original_port),
                  &original_port_len),
      SyscallSucceeds());
  collector_.reset();
  EXPECT_THAT(Request(other, kGroup, Config(NFULNL_CFG_CMD_BIND)),
              PosixErrorIs(EPERM, _));
  ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'd'));
  std::vector<char> data;
  ASSERT_NO_FATAL_FAILURE(ReadDatagram(dup, data));
  ASSERT_EQ(Records(data).size(), 1);
  ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'e'));
  dup.reset();
  const auto replacement = ASSERT_NO_ERRNO_AND_VALUE(
      Socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER));
  ASSERT_THAT(
      bind(replacement.get(), reinterpret_cast<const sockaddr*>(&original_port),
           sizeof(original_port)),
      SyscallSucceeds());
  const timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  ASSERT_THAT(setsockopt(replacement.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout,
                         sizeof(timeout)),
              SyscallSucceeds());
  ASSERT_NO_ERRNO(
      Request(replacement, kGroup,
              Config(NFULNL_CFG_CMD_BIND).U32Attr(NFULA_CFG_QTHRESH, 1)));
  ExpectEmpty(replacement);
  ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'f'));
  ASSERT_NO_FATAL_FAILURE(ReadDatagram(replacement, data));
  const auto records = Records(data);
  ASSERT_EQ(records.size(), 1);
  const auto* payload = Attribute(records.front(), NFULA_PAYLOAD);
  ASSERT_NE(payload, nullptr);
  ASSERT_EQ(NFA_PAYLOAD(payload), 29);
  EXPECT_EQ(static_cast<const char*>(NFA_DATA(payload))[28], 'f');
}

TEST_F(NfLogTest, ConntrackAssociatesActualTupleWithoutClearingCounters) {
  if (!IsRunningOnGvisor()) {
    const auto nft = NewCollector();
    ASSERT_NO_FATAL_FAILURE(
        AddDefaultTable({.fd = nft, .table_name = "nflog_ct", .seq = 1}));
    ASSERT_NO_FATAL_FAILURE(EnableOutputTracking(nft, "nflog_ct", 4));
    auto acct = Open("/proc/sys/net/netfilter/nf_conntrack_acct", O_WRONLY);
    if (acct.ok()) {
      ASSERT_THAT(write(acct.ValueOrDie().get(), "1", 1),
                  SyscallSucceedsWithValue(1));
    }
  }
  constexpr uint16_t kRawGroup = kGroup + 1;
  NlNestedAttr bind = Config(NFULNL_CFG_CMD_BIND);
  bind.U32Attr(NFULA_CFG_QTHRESH, 1)
      .U16Attr(NFULA_CFG_FLAGS, NFULNL_CFG_F_CONNTRACK);
  auto result = Request(collector_, kGroup, bind);
  SKIP_IF(!IsRunningOnGvisor() && result.errno_value() == EOPNOTSUPP);
  ASSERT_NO_ERRNO(result);
  ASSERT_NO_ERRNO(Request(collector_, kRawGroup, bind));
  const auto src = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  auto dst = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_NO_FATAL_FAILURE(ConnectPair(src, dst, AF_INET));
  sockaddr_in addr{};
  socklen_t len = sizeof(addr);
  ASSERT_THAT(getsockname(src.get(), reinterpret_cast<sockaddr*>(&addr), &len),
              SyscallSucceeds());
  ASSERT_THAT(connect(dst.get(), reinterpret_cast<sockaddr*>(&addr), len),
              SyscallSucceeds());
  timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  ASSERT_THAT(
      setsockopt(src.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)),
      SyscallSucceeds());
  ASSERT_NO_FATAL_FAILURE(InstallLog(src, AF_INET, NF_INET_LOCAL_OUT,
                                     MakeLogTarget(kRawGroup), "raw"));
  ASSERT_NO_FATAL_FAILURE(
      InstallLog(src, AF_INET, NF_INET_LOCAL_OUT, MakeLogTarget(kGroup)));
  std::vector<char> data;
  uint32_t flow_id = 0;
  for (int i = 0; i < 4; ++i) {
    const bool reply = i == 2;
    ASSERT_NO_FATAL_FAILURE(SendUDP(reply ? dst : src, reply ? src : dst, 't'));
    ASSERT_NO_FATAL_FAILURE(ReadDatagram(collector_, data));
    auto records = Records(data);
    ASSERT_EQ(records.size(), 1);
    ASSERT_NO_FATAL_FAILURE(
        ExpectPacketHeader(records[0], AF_INET, kRawGroup, NF_INET_LOCAL_OUT));
    EXPECT_EQ(Attribute(records[0], NFULA_CT), nullptr);
    ASSERT_NO_FATAL_FAILURE(ReadDatagram(collector_, data));
    records = Records(data);
    ASSERT_EQ(records.size(), 1);
    ASSERT_NO_FATAL_FAILURE(
        ExpectPacketHeader(records[0], AF_INET, kGroup, NF_INET_LOCAL_OUT));
    const uint32_t expected_info[] = {
        IP_CT_NEW, IP_CT_NEW, IP_CT_ESTABLISHED_REPLY, IP_CT_ESTABLISHED};
    ExpectU32(records[0], NFULA_CT_INFO, expected_info[i]);
    const auto* ct = Attribute(records[0], NFULA_CT);
    ASSERT_NE(ct, nullptr);
    EXPECT_NE(ct->nfa_type & NLA_F_NESTED, 0);
    EXPECT_NE(Nested(ct, CTA_TUPLE_ORIG), nullptr);
    EXPECT_NE(Nested(ct, CTA_TUPLE_REPLY), nullptr);
    EXPECT_EQ(Nested(ct, CTA_USE), nullptr);
    const auto* id = Nested(ct, CTA_ID);
    ASSERT_NE(id, nullptr);
    const auto* status = Nested(ct, CTA_STATUS);
    ASSERT_NE(status, nullptr);
    EXPECT_EQ((GetNfAttrU32(status) & IPS_SEEN_REPLY) != 0, i >= 2);
    if (i == 0) {
      flow_id = GetNfAttrU32(id);
      EXPECT_EQ(GetNfAttrU32(status) & IPS_CONFIRMED, 0);
    } else {
      EXPECT_EQ(GetNfAttrU32(id), flow_id);
      EXPECT_NE(GetNfAttrU32(status) & IPS_CONFIRMED, 0);
    }
    const auto* count =
        Nested(Nested(ct, CTA_COUNTERS_ORIG), CTA_COUNTERS_PACKETS);
    if (IsRunningOnGvisor() || count != nullptr) {
      ASSERT_NE(count, nullptr);
      ASSERT_EQ(NFA_PAYLOAD(count), sizeof(uint64_t));
      uint64_t packets;
      std::memcpy(&packets, NFA_DATA(count), sizeof(packets));
      const uint64_t original_packets[] = {1, 2, 2, 3};
      EXPECT_EQ(be64toh(packets), original_packets[i]);
    }
  }
  dst.reset();
  ASSERT_THAT(send(src.get(), "q", 1, 0), SyscallSucceedsWithValue(1));
  for (const uint16_t group : {kRawGroup, kGroup}) {
    ASSERT_NO_FATAL_FAILURE(ReadDatagram(collector_, data));
    const auto records = Records(data);
    ASSERT_EQ(records.size(), 1);
    ASSERT_NO_FATAL_FAILURE(
        ExpectPacketHeader(records[0], AF_INET, group, NF_INET_LOCAL_OUT));
    if (group == kRawGroup) {
      EXPECT_EQ(Attribute(records[0], NFULA_CT), nullptr);
    } else {
      ExpectU32(records[0], NFULA_CT_INFO, IP_CT_ESTABLISHED);
    }
  }
  for (const uint16_t group : {kRawGroup, kGroup}) {
    ASSERT_NO_FATAL_FAILURE(ReadDatagram(collector_, data));
    const auto records = Records(data);
    ASSERT_EQ(records.size(), 1);
    ASSERT_NO_FATAL_FAILURE(
        ExpectPacketHeader(records[0], AF_INET, group, NF_INET_LOCAL_OUT));
    const auto* payload = Attribute(records[0], NFULA_PAYLOAD);
    ASSERT_NE(payload, nullptr);
    ASSERT_GE(NFA_PAYLOAD(payload), 22);
    const auto* ip = static_cast<const uint8_t*>(NFA_DATA(payload));
    EXPECT_EQ(ip[9], IPPROTO_ICMP);
    EXPECT_EQ(ip[20], ICMP_DEST_UNREACH);
    EXPECT_EQ(ip[21], ICMP_PORT_UNREACH);
    if (group == kRawGroup) {
      EXPECT_EQ(Attribute(records[0], NFULA_CT), nullptr);
      EXPECT_EQ(Attribute(records[0], NFULA_CT_INFO), nullptr);
      continue;
    }
    ExpectU32(records[0], NFULA_CT_INFO, IP_CT_RELATED_REPLY);
    const auto* id = Nested(Attribute(records[0], NFULA_CT), CTA_ID);
    ASSERT_NE(id, nullptr);
    EXPECT_EQ(GetNfAttrU32(id), flow_id);
  }
}

TEST_F(NfLogTest, ExplicitDestinationUsesCallerAndCollectorFileUserNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));
  int pair[2] = {};
  ASSERT_THAT(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair), SyscallSucceeds());
  const FileDescriptor receive_fd(pair[0]);
  FileDescriptor send_fd(pair[1]);
  const pid_t child = fork();
  ASSERT_THAT(child, SyscallSucceeds());
  if (child == 0) {
    if (unshare(CLONE_NEWUSER) != 0) {
      _exit(1);
    }
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    if (fd < 0) {
      _exit(2);
    }
    char byte = 'f';
    SendFDs(send_fd.get(), &fd, 1, &byte, 1);
    _exit(::testing::Test::HasFatalFailure() ? 3 : 0);
  }
  send_fd.reset();
  int status = 0;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  ASSERT_TRUE(WIFEXITED(status));
  ASSERT_EQ(WEXITSTATUS(status), 0);
  pollfd event = {.fd = receive_fd.get(), .events = POLLIN};
  ASSERT_THAT(RetryEINTR(poll)(&event, 1, 2500), SyscallSucceedsWithValue(1));
  int fd = -1;
  char byte;
  ASSERT_NO_FATAL_FAILURE(RecvSingleFD(receive_fd.get(), &fd, &byte, 1));
  const FileDescriptor other(fd);
  ASSERT_EQ(byte, 'f');
  timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  ASSERT_THAT(setsockopt(other.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout,
                         sizeof(timeout)),
              SyscallSucceeds());
  NlNestedAttr bind = Config(NFULNL_CFG_CMD_BIND);
  bind.U32Attr(NFULA_CFG_QTHRESH, 1);
  EXPECT_THAT(Request(other, kGroup, bind), PosixErrorIs(EPERM, _));
  {
    auto bind_message = UlogRequest(seq_ + 2, kGroup, bind);
    nlmsghdr first{};
    InitNetlinkHdr(&first, NLMSG_HDRLEN, NLMSG_NOOP, ++seq_, 0);
    std::vector<char> messages(NLMSG_HDRLEN);
    std::memcpy(messages.data(), &first, sizeof(first));
    messages.insert(messages.end(), bind_message.begin(), bind_message.end());
    EXPECT_THAT(
        NetlinkRequestAckOrError(other, seq_, messages.data(), messages.size()),
        PosixErrorIs(EPERM, _));
    ExpectEmpty(other);
  }
  {
    std::vector<char> messages(NLMSG_LENGTH(sizeof(nfgenmsg)));
    auto* first = reinterpret_cast<nlmsghdr*>(messages.data());
    InitNetlinkHdr(first, messages.size(), NFNL_MSG_BATCH_BEGIN, ++seq_,
                   NLM_F_REQUEST | NLM_F_ACK);
    InitNetfilterGenmsg(static_cast<nfgenmsg*>(NLMSG_DATA(first)), AF_UNSPEC,
                        NFNETLINK_V0, NFNL_SUBSYS_ULOG);
    const auto bind_message = UlogRequest(seq_ + 1, kGroup, bind);
    messages.insert(messages.end(), bind_message.begin(), bind_message.end());
    EXPECT_THAT(
        NetlinkRequestAckOrError(other, seq_, messages.data(), messages.size()),
        PosixErrorIs(EPERM, _));
    EXPECT_THAT(NetlinkRequestAckOrError(collector_, seq_, messages.data(),
                                         messages.size()),
                PosixErrorIs(EOPNOTSUPP, _));
    ExpectEmpty(other);
  }
  auto explicit_bind = [&](bool authorized) {
    const auto req = UlogRequest(++seq_, kGroup, bind);
    const sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    ASSERT_THAT(
        sendto(other.get(), req.data(), req.size(), 0,
               reinterpret_cast<const sockaddr*>(&kernel), sizeof(kernel)),
        SyscallSucceedsWithValue(req.size()));
    std::vector<char> data;
    ASSERT_NO_FATAL_FAILURE(ReadDatagram(other, data));
    const auto records = Records(data);
    ASSERT_EQ(records.size(), 1);
    const auto* ack = records.front();
    ASSERT_EQ(ack->nlmsg_type, NLMSG_ERROR);
    ASSERT_EQ(ack->nlmsg_seq, seq_);
    ASSERT_GE(ack->nlmsg_len, NLMSG_LENGTH(sizeof(nlmsgerr)));
    EXPECT_EQ(static_cast<const nlmsgerr*>(NLMSG_DATA(ack))->error,
              authorized ? 0 : -EPERM);
  };
  {
    AutoCapability no_admin(CAP_NET_ADMIN, false);
    ASSERT_NO_FATAL_FAILURE(explicit_bind(false));
  }
  ASSERT_NO_FATAL_FAILURE(explicit_bind(true));
  const auto src = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  const auto dst = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_NO_FATAL_FAILURE(ConnectPair(src, dst, AF_INET));
  ASSERT_NO_FATAL_FAILURE(
      InstallLog(src, AF_INET, NF_INET_LOCAL_OUT, MakeLogTarget(kGroup)));
  ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'u'));
  std::vector<char> data;
  ASSERT_NO_FATAL_FAILURE(ReadDatagram(other, data));
  const auto records = Records(data);
  ASSERT_EQ(records.size(), 1);
  ExpectU32(records[0], NFULA_UID, 65534);
  ExpectU32(records[0], NFULA_GID, 65534);
}

TEST_F(NfLogTest, SocketFileCredentialsOutliveSetfsuid) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETGID)));
  constexpr uid_t kUID = 12345;
  constexpr gid_t kGID = 23456;
  if (!IsRunningOnGvisor()) {
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(IsIDMapped("/proc/self/uid_map", kUID)));
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(IsIDMapped("/proc/self/gid_map", kGID)));
  }
  const uid_t old_uid = setfsuid(-1);
  const gid_t old_gid = setfsgid(-1);
  Cleanup restore_ids([&] {
    setfsuid(old_uid);
    setfsgid(old_gid);
  });
  setfsuid(kUID);
  setfsgid(kGID);
  ASSERT_EQ(setfsuid(-1), kUID);
  ASSERT_EQ(setfsgid(-1), kGID);
  const auto src = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  setfsuid(old_uid);
  setfsgid(old_gid);
  const auto dst = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_NO_ERRNO(
      Request(collector_, kGroup,
              Config(NFULNL_CFG_CMD_BIND).U32Attr(NFULA_CFG_QTHRESH, 1)));
  ASSERT_NO_FATAL_FAILURE(ConnectPair(src, dst, AF_INET));
  ASSERT_NO_FATAL_FAILURE(
      InstallLog(src, AF_INET, NF_INET_LOCAL_OUT, MakeLogTarget(kGroup)));
  ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'c'));
  std::vector<char> data;
  ASSERT_NO_FATAL_FAILURE(ReadDatagram(collector_, data));
  const auto records = Records(data);
  ASSERT_EQ(records.size(), 1);
  ExpectU32(records[0], NFULA_UID, kUID);
  ExpectU32(records[0], NFULA_GID, kGID);
}

TEST_F(NfLogTest, OrphanedTCPAckHasNoFileCredentials) {
  const auto pair = ASSERT_NO_ERRNO_AND_VALUE(
      TCPAcceptBindSocketPairCreator(AF_INET, SOCK_STREAM, 0, false)());
  const FileDescriptor peer(pair->release_second_fd());
  sockaddr_in peer_addr = {};
  socklen_t peer_len = sizeof(peer_addr);
  ASSERT_THAT(getsockname(peer.get(), reinterpret_cast<sockaddr*>(&peer_addr),
                          &peer_len),
              SyscallSucceeds());
  ASSERT_THAT(close(pair->release_first_fd()), SyscallSucceeds());
  const timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  ASSERT_THAT(setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout,
                         sizeof(timeout)),
              SyscallSucceeds());
  char byte;
  ASSERT_THAT(recv(peer.get(), &byte, 1, 0), SyscallSucceedsWithValue(0));
  ASSERT_NO_ERRNO(
      Request(collector_, kGroup,
              Config(NFULNL_CFG_CMD_BIND).U32Attr(NFULA_CFG_QTHRESH, 1)));
  ASSERT_NO_FATAL_FAILURE(
      InstallLog(peer, AF_INET, NF_INET_LOCAL_OUT, MakeLogTarget(kGroup)));
  ASSERT_THAT(shutdown(peer.get(), SHUT_WR), SyscallSucceeds());
  bool peer_fin = false;
  for (int i = 0; i < 8; ++i) {
    std::vector<char> data;
    ASSERT_NO_FATAL_FAILURE(ReadDatagram(collector_, data));
    const auto records = Records(data);
    ASSERT_EQ(records.size(), 1);
    const auto* payload = Attribute(records[0], NFULA_PAYLOAD);
    ASSERT_NE(payload, nullptr);
    const auto* packet = static_cast<const uint8_t*>(NFA_DATA(payload));
    const size_t size = NFA_PAYLOAD(payload);
    ASSERT_GE(size, 20);
    if (packet[9] != IPPROTO_TCP) {
      continue;
    }
    const size_t tcp = 4 * (packet[0] & 0xf);
    ASSERT_GE(size, tcp + 20);
    const uint8_t flags = packet[tcp + 13];
    if (std::memcmp(packet + tcp, &peer_addr.sin_port, 2) == 0) {
      if (flags & TH_FIN) {
        peer_fin = true;
        EXPECT_NE(Attribute(records[0], NFULA_UID), nullptr);
        EXPECT_NE(Attribute(records[0], NFULA_GID), nullptr);
      }
    } else if (peer_fin && flags == TH_ACK &&
               std::memcmp(packet + tcp + 2, &peer_addr.sin_port, 2) == 0) {
      EXPECT_EQ(Attribute(records[0], NFULA_UID), nullptr);
      EXPECT_EQ(Attribute(records[0], NFULA_GID), nullptr);
      return;
    }
  }
  FAIL() << "The closed socket did not acknowledge the peer's FIN";
}

TEST_F(NfLogTest, AcceptedSocketUsesItsOwnFileCredentials) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETGID)));
  constexpr uid_t kAcceptUID = 12346;
  constexpr gid_t kAcceptGID = 23457;
  if (!IsRunningOnGvisor()) {
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
        IsIDMapped("/proc/self/uid_map", kAcceptUID)));
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
        IsIDMapped("/proc/self/gid_map", kAcceptGID)));
  }
  const uid_t old_uid = setfsuid(-1);
  const gid_t old_gid = setfsgid(-1);
  Cleanup restore_ids([&] {
    setfsuid(old_uid);
    setfsgid(old_gid);
  });
  ASSERT_NE(old_uid, kAcceptUID);
  ASSERT_NE(old_gid, kAcceptGID);
  const auto listener =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, 0));
  const auto client =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, 0));
  sockaddr_in addr = {.sin_family = AF_INET,
                      .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
  socklen_t len = sizeof(addr);
  ASSERT_THAT(bind(listener.get(), reinterpret_cast<sockaddr*>(&addr), len),
              SyscallSucceeds());
  ASSERT_THAT(
      getsockname(listener.get(), reinterpret_cast<sockaddr*>(&addr), &len),
      SyscallSucceeds());
  ASSERT_THAT(listen(listener.get(), 1), SyscallSucceeds());
  ASSERT_THAT(connect(client.get(), reinterpret_cast<sockaddr*>(&addr), len),
              SyscallSucceeds());
  setfsuid(kAcceptUID);
  setfsgid(kAcceptGID);
  ASSERT_EQ(setfsuid(-1), kAcceptUID);
  ASSERT_EQ(setfsgid(-1), kAcceptGID);
  const int accepted_fd = accept(listener.get(), nullptr, nullptr);
  ASSERT_THAT(accepted_fd, SyscallSucceeds());
  const FileDescriptor accepted(accepted_fd);
  setfsuid(old_uid);
  setfsgid(old_gid);
  ASSERT_NO_ERRNO(
      Request(collector_, kGroup,
              Config(NFULNL_CFG_CMD_BIND).U32Attr(NFULA_CFG_QTHRESH, 1)));
  ASSERT_NO_FATAL_FAILURE(
      InstallLog(client, AF_INET, NF_INET_LOCAL_OUT, MakeLogTarget(kGroup)));
  ASSERT_THAT(send(accepted.get(), "a", 1, 0), SyscallSucceedsWithValue(1));
  char received;
  const timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  ASSERT_THAT(setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout,
                         sizeof(timeout)),
              SyscallSucceeds());
  ASSERT_THAT(recv(client.get(), &received, 1, 0), SyscallSucceedsWithValue(1));
  ASSERT_EQ(received, 'a');
  for (int i = 0; i < 8; ++i) {
    std::vector<char> data;
    ASSERT_NO_FATAL_FAILURE(ReadDatagram(collector_, data));
    const auto records = Records(data);
    ASSERT_EQ(records.size(), 1);
    const auto* payload = Attribute(records[0], NFULA_PAYLOAD);
    ASSERT_NE(payload, nullptr);
    const auto* packet = static_cast<const uint8_t*>(NFA_DATA(payload));
    const size_t size = NFA_PAYLOAD(payload);
    ASSERT_GE(size, 20);
    if (packet[9] != IPPROTO_TCP) {
      continue;
    }
    const size_t tcp = 4 * (packet[0] & 0xf);
    ASSERT_GE(size, tcp + 20);
    const size_t data_offset = tcp + 4 * (packet[tcp + 12] >> 4);
    if (size <= data_offset) {
      continue;
    }
    EXPECT_EQ(size, data_offset + 1);
    EXPECT_EQ(packet[data_offset], 'a');
    ExpectU32(records[0], NFULA_UID, kAcceptUID);
    ExpectU32(records[0], NFULA_GID, kAcceptGID);
    return;
  }
  FAIL() << "Accepted socket's payload was not logged";
}

TEST_F(NfLogTest, VethIngressMetadataAndSameGroupInSeparateNamespaces) {
  constexpr uint16_t kInputGroup = kGroup + 1;
  NlNestedAttr bind_config = Config(NFULNL_CFG_CMD_BIND);
  bind_config.U32Attr(NFULA_CFG_QTHRESH, 1);
  ASSERT_NO_ERRNO(Request(collector_, kGroup, bind_config));
  ASSERT_NO_ERRNO(Request(collector_, kInputGroup, bind_config));
  const auto receiver_ns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  const auto sender_ns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  auto sender_route =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_FATAL_FAILURE(
      CreateLogVeth(sender_route, "nflog_tx", "nflog_rx", receiver_ns.get()));
  const auto sender_collector = NewCollector();
  ASSERT_NO_ERRNO(Request(sender_collector, kGroup, bind_config));
  const auto src = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_NO_FATAL_FAILURE(
      InstallLog(src, AF_INET, NF_INET_LOCAL_OUT, MakeLogTarget(kGroup)));
  const int tx = if_nametoindex("nflog_tx");
  ASSERT_GT(tx, 0);
  struct ifreq link_info = {};
  std::memcpy(link_info.ifr_name, "nflog_tx", sizeof("nflog_tx"));
  ASSERT_THAT(ioctl(src.get(), SIOCGIFHWADDR, &link_info), SyscallSucceeds());
  ASSERT_NO_ERRNO(LinkChangeFlags(tx, IFF_UP, IFF_UP));
  const in_addr src_ip = {.s_addr = htonl(0xc0000201)};
  const in_addr dst_ip = {.s_addr = htonl(0xc0000202)};
  ASSERT_NO_ERRNO(
      LinkAddLocalAddr(sender_route, tx, AF_INET, 24, &src_ip, sizeof(src_ip)));
  ASSERT_NO_ERRNO(AddUnicastRoute(tx, AF_INET, 32, &dst_ip, sizeof(dst_ip)));
  ASSERT_THAT(setns(receiver_ns.get(), CLONE_NEWNET), SyscallSucceeds());
  auto receiver_route =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const int rx = if_nametoindex("nflog_rx");
  ASSERT_GT(rx, 0);
  ASSERT_NO_ERRNO(LinkChangeFlags(rx, IFF_UP, IFF_UP));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(receiver_route, rx, AF_INET, 24, &dst_ip,
                                   sizeof(dst_ip)));
  ASSERT_NO_ERRNO(AddUnicastRoute(rx, AF_INET, 32, &src_ip, sizeof(src_ip)));
  const auto dst = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_NO_FATAL_FAILURE(InstallLog(dst, AF_INET, NF_INET_PRE_ROUTING,
                                     MakeLogTarget(kGroup), "mangle"));
  ASSERT_NO_FATAL_FAILURE(
      InstallLog(dst, AF_INET, NF_INET_LOCAL_IN, MakeLogTarget(kInputGroup)));
  sockaddr_in destination = {.sin_family = AF_INET, .sin_addr = dst_ip};
  socklen_t len = sizeof(destination);
  ASSERT_THAT(bind(dst.get(), reinterpret_cast<sockaddr*>(&destination), len),
              SyscallSucceeds());
  ASSERT_THAT(
      getsockname(dst.get(), reinterpret_cast<sockaddr*>(&destination), &len),
      SyscallSucceeds());
  const timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  ASSERT_THAT(
      setsockopt(dst.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)),
      SyscallSucceeds());
  ASSERT_THAT(setns(sender_ns.get(), CLONE_NEWNET), SyscallSucceeds());
  ASSERT_THAT(
      connect(src.get(), reinterpret_cast<sockaddr*>(&destination), len),
      SyscallSucceeds());
  ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'v'));
  std::vector<char> data;
  ASSERT_NO_FATAL_FAILURE(ReadDatagram(sender_collector, data));
  auto records = Records(data);
  ASSERT_EQ(records.size(), 1);
  ASSERT_NO_FATAL_FAILURE(
      ExpectPacketHeader(records[0], AF_INET, kGroup, NF_INET_LOCAL_OUT));
  ExpectU32(records[0], NFULA_IFINDEX_OUTDEV, tx);
  ExpectEmpty(sender_collector);
  for (const auto hook : {NF_INET_PRE_ROUTING, NF_INET_LOCAL_IN}) {
    ASSERT_NO_FATAL_FAILURE(ReadDatagram(collector_, data));
    records = Records(data);
    ASSERT_EQ(records.size(), 1);
    const auto* record = records[0];
    ASSERT_NO_FATAL_FAILURE(ExpectPacketHeader(
        record, AF_INET, hook == NF_INET_PRE_ROUTING ? kGroup : kInputGroup,
        hook));
    ExpectU32(record, NFULA_IFINDEX_INDEV, rx);
    EXPECT_EQ(Attribute(record, NFULA_IFINDEX_OUTDEV), nullptr);
    EXPECT_EQ(Attribute(record, NFULA_UID), nullptr);
    const auto* timestamp = Attribute(record, NFULA_TIMESTAMP);
    ASSERT_NE(timestamp, nullptr);
    ASSERT_EQ(NFA_PAYLOAD(timestamp), sizeof(nfulnl_msg_packet_timestamp));
    ExpectIPv4Link(record, ARPHRD_ETHER, link_info.ifr_hwaddr.sa_data);
  }
}

TEST_F(NfLogTest, ForwardAndPostroutingUseActualDevices) {
  const auto router_ns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  const auto src_ns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  const auto dst_ns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  ASSERT_THAT(setns(router_ns.get(), CLONE_NEWNET), SyscallSucceeds());
  auto router_route =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_FATAL_FAILURE(
      CreateLogVeth(router_route, "nflog_in", "nflog_src", src_ns.get()));
  ASSERT_NO_FATAL_FAILURE(
      CreateLogVeth(router_route, "nflog_out", "nflog_dst", dst_ns.get()));
  const int in = if_nametoindex("nflog_in");
  const int out = if_nametoindex("nflog_out");
  ASSERT_GT(in, 0);
  ASSERT_GT(out, 0);
  ASSERT_NE(in, out);
  const in_addr src_ip = {.s_addr = htonl(0xc6336401)};
  const in_addr src_gw = {.s_addr = htonl(0xc6336402)};
  const in_addr dst_ip = {.s_addr = htonl(0xcb007101)};
  const in_addr dst_gw = {.s_addr = htonl(0xcb007102)};
  ASSERT_NO_ERRNO(LinkChangeFlags(in, IFF_UP, IFF_UP));
  ASSERT_NO_ERRNO(LinkChangeFlags(out, IFF_UP, IFF_UP));
  ASSERT_NO_ERRNO(
      LinkAddLocalAddr(router_route, in, AF_INET, 24, &src_gw, sizeof(src_gw)));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(router_route, out, AF_INET, 24, &dst_gw,
                                   sizeof(dst_gw)));
  ASSERT_NO_ERRNO(AddUnicastRoute(in, AF_INET, 32, &src_ip, sizeof(src_ip)));
  ASSERT_NO_ERRNO(AddUnicastRoute(out, AF_INET, 32, &dst_ip, sizeof(dst_ip)));
  constexpr char kForwarding[] = "/proc/sys/net/ipv4/ip_forward";
  const auto reset_forwarding = [&] {
    const auto fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kForwarding, O_WRONLY));
    ASSERT_THAT(write(fd.get(), "0", 1), SyscallSucceedsWithValue(1));
    ASSERT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(kForwarding)), "0\n");
  };
  ASSERT_NO_FATAL_FAILURE(reset_forwarding());
  const auto forwarding =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kForwarding, O_WRONLY));
  constexpr uint16_t kPostGroup = kGroup + 1;
  const auto router = NewCollector();
  auto bind_config = Config(NFULNL_CFG_CMD_BIND);
  bind_config.U32Attr(NFULA_CFG_QTHRESH, 1);
  ASSERT_NO_ERRNO(Request(router, kGroup, bind_config));
  ASSERT_NO_ERRNO(Request(router, kPostGroup, bind_config));
  const auto rules = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_NO_FATAL_FAILURE(
      InstallLog(rules, AF_INET, NF_INET_FORWARD, MakeLogTarget(kGroup)));
  ASSERT_NO_FATAL_FAILURE(InstallLog(rules, AF_INET, NF_INET_POST_ROUTING,
                                     MakeLogTarget(kPostGroup), "mangle"));
  ASSERT_THAT(setns(dst_ns.get(), CLONE_NEWNET), SyscallSucceeds());
  auto dst_route = ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const int dst_link = if_nametoindex("nflog_dst");
  ASSERT_GT(dst_link, 0);
  ASSERT_NO_ERRNO(LinkChangeFlags(dst_link, IFF_UP, IFF_UP));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(dst_route, dst_link, AF_INET, 24, &dst_ip,
                                   sizeof(dst_ip)));
  ASSERT_NO_ERRNO(
      AddUnicastRoute(dst_link, AF_INET, 32, &dst_gw, sizeof(dst_gw)));
  ASSERT_NO_ERRNO(
      AddUnicastRoute(dst_link, AF_INET, 32, &src_ip, sizeof(src_ip)));
  ASSERT_NO_ERRNO(ReplaceUnicastRouteViaGateway(dst_link, AF_INET, 32, &src_ip,
                                                &dst_gw, sizeof(dst_gw)));
  const auto dst = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  sockaddr_in addr = {.sin_family = AF_INET, .sin_addr = dst_ip};
  socklen_t len = sizeof(addr);
  ASSERT_THAT(bind(dst.get(), reinterpret_cast<sockaddr*>(&addr), len),
              SyscallSucceeds());
  ASSERT_THAT(getsockname(dst.get(), reinterpret_cast<sockaddr*>(&addr), &len),
              SyscallSucceeds());
  const timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  ASSERT_THAT(
      setsockopt(dst.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)),
      SyscallSucceeds());
  ASSERT_THAT(setns(src_ns.get(), CLONE_NEWNET), SyscallSucceeds());
  ASSERT_NO_FATAL_FAILURE(reset_forwarding());
  ASSERT_THAT(write(forwarding.get(), "1", 1), SyscallSucceedsWithValue(1));
  ASSERT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(kForwarding)), "0\n");
  ASSERT_THAT(setns(router_ns.get(), CLONE_NEWNET), SyscallSucceeds());
  ASSERT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(kForwarding)), "1\n");
  ASSERT_THAT(setns(src_ns.get(), CLONE_NEWNET), SyscallSucceeds());
  auto src_route = ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const int src_link = if_nametoindex("nflog_src");
  ASSERT_GT(src_link, 0);
  ASSERT_NO_ERRNO(LinkChangeFlags(src_link, IFF_UP, IFF_UP));
  ASSERT_NO_ERRNO(LinkAddLocalAddr(src_route, src_link, AF_INET, 24, &src_ip,
                                   sizeof(src_ip)));
  ASSERT_NO_ERRNO(
      AddUnicastRoute(src_link, AF_INET, 32, &src_gw, sizeof(src_gw)));
  ASSERT_NO_ERRNO(
      AddUnicastRoute(src_link, AF_INET, 32, &dst_ip, sizeof(dst_ip)));
  ASSERT_NO_ERRNO(ReplaceUnicastRouteViaGateway(src_link, AF_INET, 32, &dst_ip,
                                                &src_gw, sizeof(src_gw)));
  const auto src = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_THAT(connect(src.get(), reinterpret_cast<sockaddr*>(&addr), len),
              SyscallSucceeds());
  ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'f'));
  struct ifreq link_info = {};
  std::memcpy(link_info.ifr_name, "nflog_src", sizeof("nflog_src"));
  ASSERT_THAT(ioctl(src.get(), SIOCGIFHWADDR, &link_info), SyscallSucceeds());
  std::vector<char> data;
  ASSERT_NO_FATAL_FAILURE(ReadDatagram(router, data));
  auto records = Records(data);
  ASSERT_EQ(records.size(), 1);
  ASSERT_NO_FATAL_FAILURE(
      ExpectPacketHeader(records[0], AF_INET, kGroup, NF_INET_FORWARD));
  ExpectU32(records[0], NFULA_IFINDEX_INDEV, in);
  ExpectU32(records[0], NFULA_IFINDEX_OUTDEV, out);
  ExpectIPv4Link(records[0], ARPHRD_ETHER, link_info.ifr_hwaddr.sa_data);
  EXPECT_NE(Attribute(records[0], NFULA_TIMESTAMP), nullptr);
  ASSERT_NO_FATAL_FAILURE(ReadDatagram(router, data));
  records = Records(data);
  ASSERT_EQ(records.size(), 1);
  ASSERT_NO_FATAL_FAILURE(ExpectPacketHeader(records[0], AF_INET, kPostGroup,
                                             NF_INET_POST_ROUTING));
  ExpectU32(records[0], NFULA_IFINDEX_INDEV, in);
  ExpectU32(records[0], NFULA_IFINDEX_OUTDEV, out);
  ExpectIPv4Link(records[0], ARPHRD_ETHER, link_info.ifr_hwaddr.sa_data);
  EXPECT_EQ(Attribute(records[0], NFULA_TIMESTAMP), nullptr);
}

TEST_F(NfLogTest, CheckpointLiveOnlySubscription) {
  SKIP_IF(!IsRunningWithSaveRestore());
  NlNestedAttr bind = Config(NFULNL_CFG_CMD_BIND);
  bind.U32Attr(NFULA_CFG_QTHRESH, 3)
      .U32Attr(NFULA_CFG_TIMEOUT, kTimeoutCentiseconds);
  ASSERT_NO_ERRNO(Request(collector_, kGroup, bind));
  {
    const auto src = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
    const auto dst = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
    ASSERT_NO_FATAL_FAILURE(ConnectPair(src, dst, AF_INET));
    ASSERT_NO_FATAL_FAILURE(
        InstallLog(src, AF_INET, NF_INET_LOCAL_OUT, MakeLogTarget(kGroup)));
    for (char value : std::string_view("xyzab")) {
      ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, value));
    }
  }
  internal::DoCooperativeSave();
  auto expect_batch = [&](std::string_view values) {
    std::vector<char> data;
    ASSERT_NO_FATAL_FAILURE(ReadDatagram(collector_, data));
    const auto records = Records(data);
    ASSERT_EQ(records.size(), values.size() + (values.size() > 1));
    if (values.size() > 1) {
      ASSERT_EQ(records.back()->nlmsg_type, NLMSG_DONE);
      ASSERT_EQ(records.back()->nlmsg_len, NLMSG_LENGTH(sizeof(nfgenmsg)));
      const auto* done =
          static_cast<const nfgenmsg*>(NLMSG_DATA(records.back()));
      EXPECT_EQ(ntohs(done->res_id), kGroup);
    }
    for (size_t i = 0; i < values.size(); ++i) {
      ASSERT_NO_FATAL_FAILURE(
          ExpectPacketHeader(records[i], AF_INET, kGroup, NF_INET_LOCAL_OUT));
      const auto* payload = Attribute(records[i], NFULA_PAYLOAD);
      ASSERT_NE(payload, nullptr);
      ASSERT_EQ(NFA_PAYLOAD(payload), 29);
      EXPECT_EQ(static_cast<const char*>(NFA_DATA(payload))[28], values[i]);
    }
  };
  ASSERT_NO_FATAL_FAILURE(expect_batch("xyz"));
  const auto src = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  const auto dst = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_NO_FATAL_FAILURE(ConnectPair(src, dst, AF_INET));
  const char* resume = std::getenv("GVISOR_SAVE_RESUME_TEST");
  if (resume != nullptr && std::strcmp(resume, "true") == 0) {
    ExpectEmpty(collector_);
    EXPECT_THAT(Request(collector_, kGroup, Config(NFULNL_CFG_CMD_BIND)),
                PosixErrorIs(EBUSY, _));
    ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'r'));
    ASSERT_NO_FATAL_FAILURE(expect_batch("abr"));
  } else {
    ASSERT_NO_FATAL_FAILURE(expect_batch("ab"));
    EXPECT_THAT(Request(collector_, kGroup,
                        NlNestedAttr().U32Attr(NFULA_CFG_QTHRESH, 1)),
                PosixErrorIs(ENODEV, _));
    ASSERT_NO_ERRNO(
        Request(collector_, kGroup,
                Config(NFULNL_CFG_CMD_BIND).U32Attr(NFULA_CFG_QTHRESH, 1)));
    ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'n'));
    ExpectEmpty(collector_);
    ASSERT_NO_FATAL_FAILURE(
        InstallLog(src, AF_INET, NF_INET_LOCAL_OUT, MakeLogTarget(kGroup)));
    ASSERT_NO_FATAL_FAILURE(SendUDP(src, dst, 'r'));
    ASSERT_NO_FATAL_FAILURE(expect_batch("r"));
  }
  ExpectEmpty(collector_);
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
