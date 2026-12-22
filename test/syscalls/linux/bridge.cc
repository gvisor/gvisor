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

#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

// Linux network headers require <net/if.h> and <netinet/in.h> to precede them.
// clang-format off
#include <net/if.h>
#include <netinet/in.h>
// clang-format on

#include <linux/capability.h>
#include <linux/if.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <linux/veth.h>
#include <netinet/ip.h>
#include <netinet/udp.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/syscalls/linux/socket_netlink_route_util.h"
#include "test/syscalls/linux/socket_netlink_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

using MacAddress = std::array<uint8_t, ETH_ALEN>;

constexpr uint32_t kSeq = 7000;
constexpr uint16_t kPort = 9000;
constexpr char kBridgeIP[] = "192.0.2.1";
constexpr char kPeerIP[] = "192.0.2.2";
constexpr MacAddress kBridgeMac = {0x02, 0x00, 0x00, 0x00, 0xb0, 0x01};
constexpr MacAddress kUnknownMac = {0x02, 0x00, 0x00, 0x00, 0xb0, 0x02};
constexpr MacAddress kNewPortAMac = {0x02, 0x00, 0x00, 0x00, 0xb0, 0x03};
constexpr MacAddress kNewPortBMac = {0x02, 0x00, 0x00, 0x00, 0xb0, 0x04};
constexpr MacAddress kBroadcastMac = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
constexpr size_t kPayloadOffset =
    sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr);

struct LinkRequest {
  struct nlmsghdr hdr;
  struct ifinfomsg ifm;
  char buf[512];
};

struct rtattr* AddAttr(LinkRequest* req, int type, const void* data, int len) {
  struct rtattr* rta = reinterpret_cast<struct rtattr*>(
      reinterpret_cast<char*>(req) + NLMSG_ALIGN(req->hdr.nlmsg_len));
  TEST_CHECK(NLMSG_ALIGN(req->hdr.nlmsg_len) + RTA_SPACE(len) <= sizeof(*req));
  rta->rta_type = type;
  rta->rta_len = RTA_LENGTH(len);
  if (len > 0) {
    memcpy(RTA_DATA(rta), data, len);
  }
  req->hdr.nlmsg_len = NLMSG_ALIGN(req->hdr.nlmsg_len) + RTA_SPACE(len);
  return rta;
}

void EndNest(LinkRequest* req, struct rtattr* nest) {
  nest->rta_len = reinterpret_cast<char*>(req) + req->hdr.nlmsg_len -
                  reinterpret_cast<char*>(nest);
}

// Optional attributes of one link in a NewLink request.
struct LinkOpts {
  // If not negative, the request has IFLA_NET_NS_FD with this file descriptor.
  int nsfd = -1;
  // If not empty, the request has IFLA_ADDRESS with these bytes.
  std::string addr;
};

// Creates a link of the given kind. If name is null, the kernel names the link.
// If peer is not null, the link is a veth pair and peer names the other end. If
// peer is empty, the kernel names the other end.
// opts and peer_opts give more attributes of the link and of the peer.
PosixError NewLink(const FileDescriptor& fd, uint32_t seq, const char* kind,
                   const char* name, const char* peer,
                   const LinkOpts& opts = {}, const LinkOpts& peer_opts = {}) {
  LinkRequest req = {};
  req.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
  req.hdr.nlmsg_type = RTM_NEWLINK;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  req.hdr.nlmsg_seq = seq;
  if (name != nullptr) {
    AddAttr(&req, IFLA_IFNAME, name, strlen(name));
  }
  if (opts.nsfd >= 0) {
    AddAttr(&req, IFLA_NET_NS_FD, &opts.nsfd, sizeof(opts.nsfd));
  }
  if (!opts.addr.empty()) {
    AddAttr(&req, IFLA_ADDRESS, opts.addr.data(), opts.addr.size());
  }
  struct rtattr* linkinfo = AddAttr(&req, IFLA_LINKINFO, nullptr, 0);
  AddAttr(&req, IFLA_INFO_KIND, kind, strlen(kind));
  if (peer != nullptr) {
    struct rtattr* data = AddAttr(&req, IFLA_INFO_DATA, nullptr, 0);
    struct ifinfomsg peer_ifm = {};
    struct rtattr* peer_info =
        AddAttr(&req, VETH_INFO_PEER, &peer_ifm, sizeof(peer_ifm));
    if (peer[0] != '\0') {
      AddAttr(&req, IFLA_IFNAME, peer, strlen(peer));
    }
    if (peer_opts.nsfd >= 0) {
      AddAttr(&req, IFLA_NET_NS_FD, &peer_opts.nsfd, sizeof(peer_opts.nsfd));
    }
    if (!peer_opts.addr.empty()) {
      AddAttr(&req, IFLA_ADDRESS, peer_opts.addr.data(), peer_opts.addr.size());
    }
    EndNest(&req, peer_info);
    EndNest(&req, data);
  }
  EndNest(&req, linkinfo);
  return NetlinkRequestAckOrError(fd, seq, &req, req.hdr.nlmsg_len);
}

// Sets one attribute of an existing link.
PosixError SetLinkAttr(const FileDescriptor& fd, uint32_t seq, int index,
                       int type, const void* data, int len) {
  LinkRequest req = {};
  req.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
  req.hdr.nlmsg_type = RTM_NEWLINK;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  req.hdr.nlmsg_seq = seq;
  req.ifm.ifi_index = index;
  AddAttr(&req, type, data, len);
  return NetlinkRequestAckOrError(fd, seq, &req, req.hdr.nlmsg_len);
}

// MoveLink sends RTM_NEWLINK to move the link with the given index to the
// network namespace nsfd. If name is not null, the request also has
// IFLA_IFNAME. flags and change are ifi_flags and ifi_change.
PosixError MoveLink(const FileDescriptor& fd, uint32_t seq, int index, int nsfd,
                    const char* name, unsigned int flags = 0,
                    unsigned int change = 0) {
  LinkRequest req = {};
  req.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
  req.hdr.nlmsg_type = RTM_NEWLINK;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  req.hdr.nlmsg_seq = seq;
  req.ifm.ifi_index = index;
  req.ifm.ifi_flags = flags;
  req.ifm.ifi_change = change;
  AddAttr(&req, IFLA_NET_NS_FD, &nsfd, sizeof(nsfd));
  if (name != nullptr) {
    AddAttr(&req, IFLA_IFNAME, name, strlen(name));
  }
  return NetlinkRequestAckOrError(fd, seq, &req, req.hdr.nlmsg_len);
}

PosixErrorOr<MacAddress> HardwareAddress(const char* name) {
  ASSIGN_OR_RETURN_ERRNO(FileDescriptor s, Socket(AF_INET, SOCK_DGRAM, 0));
  struct ifreq ifr = {};
  strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
  RETURN_ERROR_IF_SYSCALL_FAIL(ioctl(s.get(), SIOCGIFHWADDR, &ifr));
  MacAddress mac;
  memcpy(mac.data(), ifr.ifr_hwaddr.sa_data, mac.size());
  return mac;
}

// The bridge br0 has ports pA and pB, the ends of veth pairs whose other ends
// oA and oB are outside the bridge. Frames are injected at oA, so they enter
// the bridge at pA. A UDP socket on br0's address shows whether a frame was
// passed up and accepted by br0's IP layer, and a packet socket on oB shows
// whether the bridge sent it out of pB.
class BridgeLocalDeliveryTest : public ::testing::Test {
 protected:
  void SetUp() override {
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));
    SKIP_IF(IsRunningWithHostinet());

    netns_ =
        ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());

    FileDescriptor nl =
        ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
    PosixError err = NewLink(nl, kSeq, "bridge", "br0", nullptr);
    // Native Linux kernels may not be built with CONFIG_BRIDGE.
    SKIP_IF(!IsRunningOnGvisor() && err.errno_value() == EOPNOTSUPP);
    ASSERT_NO_ERRNO(err);
    ASSERT_NO_ERRNO(NewLink(nl, kSeq + 1, "veth", "pA", "oA"));
    ASSERT_NO_ERRNO(NewLink(nl, kSeq + 2, "veth", "pB", "oB"));

    const int br = if_nametoindex("br0");
    ASSERT_NE(br, 0);
    const int port_a = if_nametoindex("pA");
    ASSERT_NE(port_a, 0);
    const int port_b = if_nametoindex("pB");
    ASSERT_NE(port_b, 0);
    out_a_ = if_nametoindex("oA");
    ASSERT_NE(out_a_, 0);
    const int out_b = if_nametoindex("oB");
    ASSERT_NE(out_b, 0);

    // Linux gives a bridge without an explicit address the lowest port
    // address, which would make it indistinguishable from a port's.
    ASSERT_NO_ERRNO(SetLinkAttr(nl, kSeq + 3, br, IFLA_ADDRESS,
                                kBridgeMac.data(), kBridgeMac.size()));
    uint32_t seq = kSeq + 4;
    for (int port : {port_a, port_b}) {
      ASSERT_NO_ERRNO(
          SetLinkAttr(nl, seq++, port, IFLA_MASTER, &br, sizeof(br)));
    }
    for (int index : {br, port_a, port_b, out_a_, out_b}) {
      ASSERT_NO_ERRNO(LinkChangeFlags(index, IFF_UP, IFF_UP));
    }
    struct in_addr addr;
    ASSERT_EQ(inet_pton(AF_INET, kBridgeIP, &addr), 1);
    ASSERT_NO_ERRNO(LinkAddLocalAddr(nl, br, AF_INET, 24, &addr, sizeof(addr)));

    bridge_mac_ = ASSERT_NO_ERRNO_AND_VALUE(HardwareAddress("br0"));
    port_a_mac_ = ASSERT_NO_ERRNO_AND_VALUE(HardwareAddress("pA"));
    port_b_mac_ = ASSERT_NO_ERRNO_AND_VALUE(HardwareAddress("pB"));
    out_a_mac_ = ASSERT_NO_ERRNO_AND_VALUE(HardwareAddress("oA"));
    ASSERT_EQ(bridge_mac_, kBridgeMac);
    ASSERT_NE(port_a_mac_, port_b_mac_);
    for (const MacAddress& mac : {bridge_mac_, port_a_mac_, port_b_mac_}) {
      ASSERT_NE(mac, kUnknownMac);
      ASSERT_NE(mac, kNewPortAMac);
      ASSERT_NE(mac, kNewPortBMac);
    }

    sender_ = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_RAW, 0));

    udp_ = ASSERT_NO_ERRNO_AND_VALUE(
        Socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0));
    struct sockaddr_in bind_addr = {};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(kPort);
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    ASSERT_THAT(bind(udp_.get(), reinterpret_cast<sockaddr*>(&bind_addr),
                     sizeof(bind_addr)),
                SyscallSucceeds());

    port_b_out_ = ASSERT_NO_ERRNO_AND_VALUE(
        Socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK, htons(ETH_P_IP)));
    struct sockaddr_ll ll = {};
    ll.sll_family = AF_PACKET;
    ll.sll_protocol = htons(ETH_P_IP);
    ll.sll_ifindex = out_b;
    ASSERT_THAT(
        bind(port_b_out_.get(), reinterpret_cast<sockaddr*>(&ll), sizeof(ll)),
        SyscallSucceeds());

    // Linux enables bridge ports asynchronously once their carrier is up.
    const absl::Time deadline = absl::Now() + absl::Seconds(10);
    bool ready = false;
    while (!ready && absl::Now() < deadline) {
      const std::string marker = NextMarker();
      ASSERT_NO_FATAL_FAILURE(SendFrame(kBroadcastMac, marker));
      bool unused, up, out;
      ASSERT_NO_FATAL_FAILURE(ReceiveUntil(
          udp_.get(), 0, "", marker, absl::Milliseconds(100), &unused, &up));
      ASSERT_NO_FATAL_FAILURE(ReceiveUntil(port_b_out_.get(), kPayloadOffset,
                                           "", marker, absl::Milliseconds(100),
                                           &unused, &out));
      ready = up && out;
    }
    ASSERT_TRUE(ready) << "bridge did not start forwarding";
  }

  void TearDown() override {
    if (netns_.get() >= 0) {
      EXPECT_THAT(setns(netns_.get(), CLONE_NEWNET), SyscallSucceeds());
    }
  }

  std::string NextMarker() {
    return "bridge-local-delivery-" + std::to_string(next_marker_++);
  }

  // Sends a UDP datagram for kBridgeIP:kPort carrying payload in an Ethernet
  // frame for dst out of oA.
  void SendFrame(const MacAddress& dst, const std::string& payload) {
    std::string frame(kPayloadOffset + payload.size(), '\0');
    struct ethhdr eth = {};
    memcpy(eth.h_dest, dst.data(), ETH_ALEN);
    memcpy(eth.h_source, out_a_mac_.data(), ETH_ALEN);
    eth.h_proto = htons(ETH_P_IP);

    struct iphdr ip = {};
    ip.version = 4;
    ip.ihl = sizeof(ip) / 4;
    ip.tot_len = htons(frame.size() - sizeof(eth));
    ip.ttl = 64;
    ip.protocol = IPPROTO_UDP;
    ASSERT_EQ(inet_pton(AF_INET, kPeerIP, &ip.saddr), 1);
    ASSERT_EQ(inet_pton(AF_INET, kBridgeIP, &ip.daddr), 1);
    ip.check = IPChecksum(ip);

    struct udphdr udp = {};
    udp.source = htons(kPort);
    udp.dest = htons(kPort);
    udp.len = htons(sizeof(udp) + payload.size());

    memcpy(&frame[0], &eth, sizeof(eth));
    memcpy(&frame[sizeof(eth)], &ip, sizeof(ip));
    memcpy(&frame[sizeof(eth) + sizeof(ip)], &udp, sizeof(udp));
    memcpy(&frame[kPayloadOffset], payload.data(), payload.size());

    struct sockaddr_ll ll = {};
    ll.sll_family = AF_PACKET;
    ll.sll_protocol = htons(ETH_P_IP);
    ll.sll_ifindex = out_a_;
    ll.sll_halen = ETH_ALEN;
    memcpy(ll.sll_addr, dst.data(), ETH_ALEN);
    ASSERT_THAT(sendto(sender_.get(), frame.data(), frame.size(), 0,
                       reinterpret_cast<sockaddr*>(&ll), sizeof(ll)),
                SyscallSucceedsWithValue(frame.size()));
  }

  // Reads the next incoming packet on fd, whose payload starts at offset, and
  // returns its payload, or returns an empty string if none arrives within
  // timeout.
  void NextPayload(int fd, size_t offset, absl::Duration timeout,
                   std::string* payload) {
    payload->clear();
    const absl::Time deadline = absl::Now() + timeout;
    while (payload->empty()) {
      const absl::Duration left = deadline - absl::Now();
      if (left <= absl::ZeroDuration()) {
        return;
      }
      struct pollfd pfd = {.fd = fd, .events = POLLIN};
      const int n = poll(&pfd, 1, absl::ToInt64Milliseconds(left) + 1);
      ASSERT_THAT(n, SyscallSucceeds());
      if (n == 0) {
        return;
      }
      char buf[2048];
      struct sockaddr_ll from = {};
      socklen_t from_len = sizeof(from);
      const ssize_t len =
          recvfrom(fd, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from),
                   &from_len);
      if (len < 0 && errno == EAGAIN) {
        continue;
      }
      ASSERT_THAT(len, SyscallSucceeds());
      if (from.sll_family == AF_PACKET && from.sll_pkttype == PACKET_OUTGOING) {
        continue;
      }
      if (static_cast<size_t>(len) > offset) {
        payload->assign(buf + offset, len - offset);
      }
    }
  }

  // Reads from fd until a packet carrying until arrives or timeout passes, and
  // reports whether one carrying want arrived first.
  void ReceiveUntil(int fd, size_t offset, const std::string& want,
                    const std::string& until, absl::Duration timeout,
                    bool* seen_want, bool* seen_until) {
    *seen_want = false;
    *seen_until = false;
    const absl::Time deadline = absl::Now() + timeout;
    while (!*seen_until) {
      std::string payload;
      ASSERT_NO_FATAL_FAILURE(
          NextPayload(fd, offset, deadline - absl::Now(), &payload));
      if (payload.empty()) {
        return;
      }
      *seen_want |= payload == want;
      *seen_until = payload == until;
    }
  }

  // Sends a frame for dst from oA and reports whether it was delivered to the
  // UDP socket on br0 and whether it left the bridge through pB. A broadcast
  // sent after it, which reaches both, bounds how long to wait for it.
  void Deliver(const MacAddress& dst, bool* delivered, bool* forwarded) {
    const std::string marker = NextMarker();
    const std::string sentinel = NextMarker();
    ASSERT_NO_FATAL_FAILURE(SendFrame(dst, marker));
    ASSERT_NO_FATAL_FAILURE(SendFrame(kBroadcastMac, sentinel));
    ASSERT_NO_FATAL_FAILURE(Drain(udp_.get(), 0, marker, sentinel, delivered));
    ASSERT_NO_FATAL_FAILURE(
        Drain(port_b_out_.get(), kPayloadOffset, marker, sentinel, forwarded));
  }

  void Drain(int fd, size_t offset, const std::string& marker,
             const std::string& sentinel, bool* seen) {
    bool got_sentinel;
    ASSERT_NO_FATAL_FAILURE(ReceiveUntil(
        fd, offset, marker, sentinel, absl::Seconds(5), seen, &got_sentinel));
    ASSERT_TRUE(got_sentinel) << "broadcast " << sentinel << " not received";
    if (!*seen) {
      // Allow for the marker being reordered after the sentinel.
      bool unused;
      ASSERT_NO_FATAL_FAILURE(ReceiveUntil(fd, offset, sentinel, marker,
                                           absl::Milliseconds(200), &unused,
                                           seen));
    }
  }

  // Don't do cooperative save/restore because netstack state is not restored.
  // TODO(gvisor.dev/issue/4595): enable cooperative save tests.
  const DisableSave ds_;
  FileDescriptor netns_;
  FileDescriptor sender_;
  FileDescriptor udp_;
  FileDescriptor port_b_out_;
  int out_a_ = 0;
  MacAddress bridge_mac_;
  MacAddress port_a_mac_;
  MacAddress port_b_mac_;
  MacAddress out_a_mac_;
  int next_marker_ = 0;
};

// Linux: br_handle_frame_finish passes frames for a BR_FDB_LOCAL address up
// with br_pass_frame_up and does not forward them.
TEST_F(BridgeLocalDeliveryTest, BridgeAddressIsPassedUpNotForwarded) {
  bool delivered, forwarded;
  ASSERT_NO_FATAL_FAILURE(Deliver(bridge_mac_, &delivered, &forwarded));
  EXPECT_TRUE(delivered);
  EXPECT_FALSE(forwarded);
}

TEST_F(BridgeLocalDeliveryTest, IngressPortAddressIsPassedUpNotForwarded) {
  bool delivered, forwarded;
  ASSERT_NO_FATAL_FAILURE(Deliver(port_a_mac_, &delivered, &forwarded));
  EXPECT_TRUE(delivered);
  EXPECT_FALSE(forwarded);
}

TEST_F(BridgeLocalDeliveryTest, OtherPortAddressIsNotForwarded) {
  bool delivered, forwarded;
  ASSERT_NO_FATAL_FAILURE(Deliver(port_b_mac_, &delivered, &forwarded));
  // The frame is passed up as PACKET_OTHERHOST, which ip_rcv drops.
  EXPECT_FALSE(delivered);
  EXPECT_FALSE(forwarded);
}

TEST_F(BridgeLocalDeliveryTest, UnknownUnicastIsFloodedNotPassedUp) {
  bool delivered, forwarded;
  ASSERT_NO_FATAL_FAILURE(Deliver(kUnknownMac, &delivered, &forwarded));
  EXPECT_FALSE(delivered);
  EXPECT_TRUE(forwarded);
}

TEST_F(BridgeLocalDeliveryTest, BroadcastIsFloodedAndPassedUp) {
  bool delivered, forwarded;
  ASSERT_NO_FATAL_FAILURE(Deliver(kBroadcastMac, &delivered, &forwarded));
  EXPECT_TRUE(delivered);
  EXPECT_TRUE(forwarded);
}

// Linux: br_device_event calls br_fdb_changeaddr on NETDEV_CHANGEADDR, which
// replaces the port's BR_FDB_LOCAL entry.
TEST_F(BridgeLocalDeliveryTest, PortAddressChangeIsTracked) {
  FileDescriptor nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const int port_a = if_nametoindex("pA");
  ASSERT_NE(port_a, 0);
  const int port_b = if_nametoindex("pB");
  ASSERT_NE(port_b, 0);
  ASSERT_NO_ERRNO(SetLinkAttr(nl, kSeq + 10, port_a, IFLA_ADDRESS,
                              kNewPortAMac.data(), kNewPortAMac.size()));
  ASSERT_NO_ERRNO(SetLinkAttr(nl, kSeq + 11, port_b, IFLA_ADDRESS,
                              kNewPortBMac.data(), kNewPortBMac.size()));
  ASSERT_EQ(ASSERT_NO_ERRNO_AND_VALUE(HardwareAddress("pA")), kNewPortAMac);
  ASSERT_EQ(ASSERT_NO_ERRNO_AND_VALUE(HardwareAddress("pB")), kNewPortBMac);

  bool delivered, forwarded;
  ASSERT_NO_FATAL_FAILURE(Deliver(kNewPortAMac, &delivered, &forwarded));
  EXPECT_TRUE(delivered) << "new ingress-port address";
  EXPECT_FALSE(forwarded) << "new ingress-port address";
  ASSERT_NO_FATAL_FAILURE(Deliver(kNewPortBMac, &delivered, &forwarded));
  EXPECT_FALSE(delivered) << "new other-port address";
  EXPECT_FALSE(forwarded) << "new other-port address";
  ASSERT_NO_FATAL_FAILURE(Deliver(port_a_mac_, &delivered, &forwarded));
  EXPECT_FALSE(delivered) << "old ingress-port address";
  EXPECT_TRUE(forwarded) << "old ingress-port address";
  ASSERT_NO_FATAL_FAILURE(Deliver(port_b_mac_, &delivered, &forwarded));
  EXPECT_FALSE(delivered) << "old other-port address";
  EXPECT_TRUE(forwarded) << "old other-port address";
}

// LinkNetnsTest records the calling thread's original network namespace
// in SetUp and returns to it in TearDown, so tests that create network
// namespaces do not leak namespace state.
class LinkNetnsTest : public ::testing::Test {
 protected:
  void SetUp() override {
    SKIP_IF(IsRunningWithHostinet());
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
    orig_netns_ =
        ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  }

  void TearDown() override {
    if (orig_netns_.get() >= 0) {
      EXPECT_THAT(setns(orig_netns_.get(), CLONE_NEWNET), SyscallSucceeds());
    }
  }

 private:
  // Don't do cooperative save/restore because netstack state is not restored.
  // TODO(gvisor.dev/issue/4595): enable cooperative save tests.
  const DisableSave ds_;
  FileDescriptor orig_netns_;
};

// Returns true if the namespace that nl is bound in has a link named name.
PosixErrorOr<bool> HasLinkNamed(const FileDescriptor& nl,
                                std::string_view name) {
  ASSIGN_OR_RETURN_ERRNO(std::vector<Link> links, DumpLinks(nl));
  for (const Link& link : links) {
    if (link.name == name) {
      return true;
    }
  }
  return false;
}

// The type and the link index of a netlink link message.
struct LinkMessage {
  uint16_t type;
  int index;
};

// Returns the link messages that arrive on fd until it is quiet for 100 ms.
PosixErrorOr<std::vector<LinkMessage>> ReadLinkMessages(
    const FileDescriptor& fd) {
  std::vector<LinkMessage> msgs;
  struct pollfd pfd = {.fd = fd.get(), .events = POLLIN};
  while (RetryEINTR(poll)(&pfd, 1, 100) > 0) {
    RETURN_IF_ERRNO(NetlinkResponse(
        fd,
        [&](const struct nlmsghdr* hdr) {
          if (hdr->nlmsg_type != RTM_NEWLINK &&
              hdr->nlmsg_type != RTM_DELLINK) {
            return;
          }
          const struct ifinfomsg* ifm =
              reinterpret_cast<const struct ifinfomsg*>(NLMSG_DATA(hdr));
          msgs.push_back({hdr->nlmsg_type, ifm->ifi_index});
        },
        /*expect_nlmsgerr=*/false));
  }
  return msgs;
}

// Returns the number of messages in msgs of the given type and, if index is
// not zero, for the link with that index.
int CountLinkMessages(const std::vector<LinkMessage>& msgs, uint16_t type,
                      int index = 0) {
  int count = 0;
  for (const LinkMessage& msg : msgs) {
    if (msg.type == type && (index == 0 || msg.index == index)) {
      count++;
    }
  }
  return count;
}

// Returns the index of the link with the given name, or 0 if there is no such
// link, in the network namespace of the netlink socket nl.
PosixErrorOr<int> LinkIndex(const FileDescriptor& nl, std::string_view name) {
  ASSIGN_OR_RETURN_ERRNO(std::vector<Link> links, DumpLinks(nl));
  for (const Link& link : links) {
    if (link.name == name) {
      return link.index;
    }
  }
  return 0;
}

// Returns a netlink socket in the current network namespace that gets the
// link messages of the namespace.
PosixErrorOr<FileDescriptor> LinkEventSocket() {
  struct sockaddr_nl link_group = {};
  link_group.nl_family = AF_NETLINK;
  link_group.nl_groups = RTMGRP_LINK;
  return NetlinkBoundSocket(NETLINK_ROUTE, &link_group);
}

// Returns the flags of the link with the given name in the network namespace
// of the netlink socket nl. Returns ENOENT if there is no such link.
PosixErrorOr<unsigned int> LinkFlags(const FileDescriptor& nl,
                                     std::string_view name) {
  ASSIGN_OR_RETURN_ERRNO(std::vector<Link> links, DumpLinks(nl));
  for (const Link& link : links) {
    if (link.name == name) {
      return link.flags;
    }
  }
  return PosixError(ENOENT, "link not found");
}

TEST_F(LinkNetnsTest, RenameToExistingNameFails) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(nl, kSeq + 200, "veth", "vrA", "vrB"));
  const int a_idx = if_nametoindex("vrA");
  ASSERT_NE(a_idx, 0);

  EXPECT_THAT(
      SetLinkAttr(nl, kSeq + 201, a_idx, IFLA_IFNAME, "vrB", strlen("vrB")),
      PosixErrorIs(EEXIST));
  EXPECT_EQ(if_nametoindex("vrA"), a_idx);
}

TEST_F(LinkNetnsTest, MoveToNamespaceWithSameNameFails) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(outer_nl, kSeq + 210, "veth", "vmA", "vmB"));
  const int a_idx = if_nametoindex("vmA");
  ASSERT_NE(a_idx, 0);
  FileDescriptor outer_events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(inner_nl, kSeq + 211, "veth", "vmA", "vmC"));

  // Move without a new name: vmA already exists in the inner namespace.
  int nsfd = inner_netns.get();
  EXPECT_THAT(MoveLink(outer_nl, kSeq + 212, a_idx, nsfd, nullptr),
              PosixErrorIs(EEXIST));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "vmA")));

  // Move with a new name that already exists in the inner namespace.
  EXPECT_THAT(MoveLink(outer_nl, kSeq + 213, a_idx, nsfd, "vmC"),
              PosixErrorIs(EEXIST));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "vmA")));

  // The rejected moves do not remove vmA from the outer namespace.
  const std::vector<LinkMessage> msgs =
      ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(outer_events));
  EXPECT_EQ(CountLinkMessages(msgs, RTM_DELLINK, a_idx), 0);
}

TEST_F(LinkNetnsTest, MoveWithNewNameWhenOldNameIsTaken) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(outer_nl, kSeq + 214, "veth", "vmA", "vmB"));
  const int a_idx = if_nametoindex("vmA");
  ASSERT_NE(a_idx, 0);

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(inner_nl, kSeq + 215, "veth", "vmA", "vmC"));

  // The old name vmA is taken in the inner namespace, but the new name vmD
  // is free, so the move succeeds.
  ASSERT_NO_ERRNO(
      MoveLink(outer_nl, kSeq + 216, a_idx, inner_netns.get(), "vmD"));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "vmD")));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "vmA")));
}

TEST_F(LinkNetnsTest, MoveAndRenameWhenBothNamesAreFree) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(outer_nl, kSeq + 244, "veth", "vnA", "vnB"));
  const int a_idx = if_nametoindex("vnA");
  ASSERT_NE(a_idx, 0);

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));

  // Both vnA and vnZ are free in the inner namespace. The link moves and gets
  // the new name.
  ASSERT_NO_ERRNO(
      MoveLink(outer_nl, kSeq + 245, a_idx, inner_netns.get(), "vnZ"));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "vnZ")));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "vnA")));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "vnA")));
  // A move without flags leaves the link down.
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(LinkFlags(inner_nl, "vnZ")) & IFF_UP, 0u);
}

TEST_F(LinkNetnsTest, MoveWithTakenNewNameMovesWithOldName) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(outer_nl, kSeq + 217, "veth", "vmA", "vmB"));
  const int a_idx = if_nametoindex("vmA");
  ASSERT_NE(a_idx, 0);

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(inner_nl, kSeq + 218, "veth", "vmC", "vmE"));
  FileDescriptor inner_events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  // The old name vmA is free in the inner namespace, so the link moves with
  // its old name. The new name vmC is taken, so the rename fails.
  EXPECT_THAT(MoveLink(outer_nl, kSeq + 219, a_idx, inner_netns.get(), "vmC"),
              PosixErrorIs(EEXIST));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "vmA")));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "vmA")));

  // The inner namespace announces the moved link, although the rename failed.
  const int moved_idx = if_nametoindex("vmA");
  ASSERT_NE(moved_idx, 0);
  const std::vector<LinkMessage> msgs =
      ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(inner_events));
  EXPECT_GE(CountLinkMessages(msgs, RTM_NEWLINK, moved_idx), 1);
}

TEST_F(LinkNetnsTest, MoveLoopbackFails) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  Link inner_lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());

  EXPECT_THAT(
      MoveLink(inner_nl, kSeq + 220, inner_lo.index, outer_netns.get(), "lo2"),
      PosixErrorIs(EINVAL));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "lo")));
}

TEST_F(LinkNetnsTest, MoveBridgeFails) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  PosixError err = NewLink(outer_nl, kSeq + 225, "bridge", "brM", nullptr);
  SKIP_IF(!IsRunningOnGvisor() && err.errno_value() == EOPNOTSUPP);
  ASSERT_NO_ERRNO(err);
  const int br_idx = if_nametoindex("brM");
  ASSERT_NE(br_idx, 0);

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  int nsfd = inner_netns.get();
  EXPECT_THAT(MoveLink(outer_nl, kSeq + 226, br_idx, nsfd, nullptr),
              PosixErrorIs(EINVAL));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "brM")));
}

// Returns the IFLA_MASTER of the link with the given index in the namespace
// that nl is bound in, or 0 if the link has no master. Returns ENOENT if the
// namespace has no link with that index.
PosixErrorOr<int> LinkMaster(const FileDescriptor& nl, int index) {
  int master = -1;
  RETURN_IF_ERRNO(DumpLinks(nl, kSeq + 300, [&](const struct nlmsghdr* hdr) {
    if (hdr->nlmsg_type != RTM_NEWLINK) {
      return;
    }
    const struct ifinfomsg* msg =
        reinterpret_cast<const struct ifinfomsg*>(NLMSG_DATA(hdr));
    if (msg->ifi_index != index) {
      return;
    }
    master = 0;
    const struct rtattr* rta = FindRtAttr(hdr, msg, IFLA_MASTER);
    if (rta != nullptr) {
      master = *reinterpret_cast<const uint32_t*>(RTA_DATA(rta));
    }
  }));
  if (master < 0) {
    return PosixError(ENOENT, "link not found");
  }
  return master;
}

TEST_F(LinkNetnsTest, DeleteBridgeReleasesPorts) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  PosixError err = NewLink(outer_nl, kSeq + 230, "bridge", "brD", nullptr);
  SKIP_IF(!IsRunningOnGvisor() && err.errno_value() == EOPNOTSUPP);
  ASSERT_NO_ERRNO(err);
  ASSERT_NO_ERRNO(NewLink(outer_nl, kSeq + 231, "veth", "vdA", "vdB"));
  const int br_idx = if_nametoindex("brD");
  ASSERT_NE(br_idx, 0);
  const int a_idx = if_nametoindex("vdA");
  ASSERT_NE(a_idx, 0);
  const int b_idx = if_nametoindex("vdB");
  ASSERT_NE(b_idx, 0);
  ASSERT_NO_ERRNO(SetLinkAttr(outer_nl, kSeq + 232, a_idx, IFLA_MASTER, &br_idx,
                              sizeof(br_idx)));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(LinkMaster(outer_nl, a_idx)), br_idx);

  // Move vdB into an inner namespace and give it an address there.
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  int nsfd = inner_netns.get();
  ASSERT_NO_ERRNO(MoveLink(outer_nl, kSeq + 233, b_idx, nsfd, nullptr));
  const int inner_b_idx = if_nametoindex("vdB");
  ASSERT_NE(inner_b_idx, 0);
  ASSERT_NO_ERRNO(LinkChangeFlags(inner_b_idx, IFF_UP, IFF_UP));
  struct in_addr inner_ip = {};
  ASSERT_EQ(inet_pton(AF_INET, "10.77.0.2", &inner_ip), 1);
  ASSERT_NO_ERRNO(LinkAddLocalAddr(inner_nl, inner_b_idx, AF_INET, 24,
                                   &inner_ip, sizeof(inner_ip)));
  FileDescriptor inner_udp =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  struct sockaddr_in inner_addr = {};
  inner_addr.sin_family = AF_INET;
  inner_addr.sin_addr = inner_ip;
  ASSERT_THAT(
      bind(inner_udp.get(), AsSockAddr(&inner_addr), sizeof(inner_addr)),
      SyscallSucceeds());
  socklen_t addrlen = sizeof(inner_addr);
  ASSERT_THAT(getsockname(inner_udp.get(), AsSockAddr(&inner_addr), &addrlen),
              SyscallSucceeds());

  // Delete the bridge. vdA is then a standalone link again.
  ASSERT_THAT(setns(outer_netns.get(), CLONE_NEWNET), SyscallSucceeds());
  LinkRequest req = {};
  req.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
  req.hdr.nlmsg_type = RTM_DELLINK;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  req.hdr.nlmsg_seq = kSeq + 234;
  req.ifm.ifi_index = br_idx;
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(outer_nl, kSeq + 234, &req, req.hdr.nlmsg_len));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "brD")));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(LinkMaster(outer_nl, a_idx)), 0);

  // Traffic through vdA reaches the inner namespace, and replies (such as
  // ARP replies) reach vdA.
  ASSERT_NO_ERRNO(LinkChangeFlags(a_idx, IFF_UP, IFF_UP));
  struct in_addr outer_ip = {};
  ASSERT_EQ(inet_pton(AF_INET, "10.77.0.1", &outer_ip), 1);
  ASSERT_NO_ERRNO(LinkAddLocalAddr(outer_nl, a_idx, AF_INET, 24, &outer_ip,
                                   sizeof(outer_ip)));
  FileDescriptor outer_udp =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  const absl::Time deadline = absl::Now() + absl::Seconds(10);
  bool received = false;
  while (!received && absl::Now() < deadline) {
    const char probe[] = "port";
    ASSERT_THAT(sendto(outer_udp.get(), probe, sizeof(probe), 0,
                       AsSockAddr(&inner_addr), sizeof(inner_addr)),
                SyscallSucceedsWithValue(sizeof(probe)));
    struct pollfd pfd = {.fd = inner_udp.get(), .events = POLLIN};
    if (RetryEINTR(poll)(&pfd, 1, 100) == 1) {
      char buf[16] = {};
      ASSERT_THAT(recv(inner_udp.get(), buf, sizeof(buf), 0),
                  SyscallSucceedsWithValue(sizeof(probe)));
      received = true;
    }
  }
  EXPECT_TRUE(received) << "former bridge port vdA did not pass traffic";
}

// The ifi_flags and ifi_change of a move request, and whether the moved link
// is up. If keep_multicast is true, the request writes back the current
// IFF_MULTICAST bit of the link in ifi_flags.
struct MoveFlagsCase {
  const char* name;
  unsigned int flags;
  unsigned int change;
  bool keep_multicast;
  bool want_up;
};

class MovedLinkFlagsTest : public LinkNetnsTest,
                           public ::testing::WithParamInterface<MoveFlagsCase> {
};

TEST_P(MovedLinkFlagsTest, UpState) {
  const MoveFlagsCase& c = GetParam();
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(outer_nl, kSeq + 240, "veth", "vfA", "vfB"));
  const int a_idx = if_nametoindex("vfA");
  ASSERT_NE(a_idx, 0);
  ASSERT_NO_ERRNO(LinkChangeFlags(a_idx, IFF_UP, IFF_UP));
  const unsigned int a_flags =
      ASSERT_NO_ERRNO_AND_VALUE(LinkFlags(outer_nl, "vfA"));
  ASSERT_NE(a_flags & IFF_UP, 0u);

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));

  const unsigned int flags =
      c.flags | (c.keep_multicast ? a_flags & IFF_MULTICAST : 0);
  ASSERT_NO_ERRNO(MoveLink(outer_nl, kSeq + 241, a_idx, inner_netns.get(),
                           nullptr, flags, c.change));
  const unsigned int got =
      ASSERT_NO_ERRNO_AND_VALUE(LinkFlags(inner_nl, "vfA"));
  EXPECT_EQ((got & IFF_UP) != 0, c.want_up);
}

INSTANTIATE_TEST_SUITE_P(
    LinkNetns, MovedLinkFlagsTest,
    ::testing::Values(
        // ifi_change does not include IFF_UP.
        MoveFlagsCase{"ChangeOmitsUp", 0, IFF_MULTICAST, true, false},
        MoveFlagsCase{"NoFlags", 0, 0, false, false},
        MoveFlagsCase{"ChangeSetsUp", IFF_UP, IFF_UP, false, true},
        // With ifi_change 0, ifi_flags is the complete flag set.
        MoveFlagsCase{"FlagsSetUpWithoutChange", IFF_UP, 0, true, true}),
    [](const ::testing::TestParamInfo<MoveFlagsCase>& info) {
      return info.param.name;
    });

TEST_F(LinkNetnsTest, CreateBridgeInOtherNamespace) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  FileDescriptor outer_events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  FileDescriptor inner_events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  LinkOpts inner;
  inner.nsfd = inner_netns.get();
  const PosixError err =
      NewLink(outer_nl, kSeq + 248, "bridge", "brX", nullptr, inner);
  SKIP_IF(!IsRunningOnGvisor() && err.errno_value() == EOPNOTSUPP);
  ASSERT_NO_ERRNO(err);
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "brX")));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "brX")));

  // The inner namespace announces the bridge once.
  const int br_idx = ASSERT_NO_ERRNO_AND_VALUE(LinkIndex(inner_nl, "brX"));
  const std::vector<LinkMessage> msgs =
      ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(inner_events));
  EXPECT_EQ(CountLinkMessages(msgs, RTM_NEWLINK, br_idx), 1);

  // The outer namespace never has the bridge, so it sends no link message.
  EXPECT_THAT(ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(outer_events)),
              ::testing::IsEmpty());
}

TEST_F(LinkNetnsTest, FailedCreateInOtherNamespaceIsNotAnnounced) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  FileDescriptor inner_events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  // A link address with a bad length makes the create fail.
  LinkOpts inner_bad_addr;
  inner_bad_addr.nsfd = inner_netns.get();
  inner_bad_addr.addr = std::string("\x02\x01", 2);
  EXPECT_THAT(
      NewLink(outer_nl, kSeq + 249, "veth", "viA", "viB", inner_bad_addr),
      PosixErrorIs(EINVAL));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "viA")));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "viB")));

  // The inner namespace announces no link.
  const std::vector<LinkMessage> msgs =
      ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(inner_events));
  EXPECT_EQ(CountLinkMessages(msgs, RTM_NEWLINK), 0);
}

TEST_F(LinkNetnsTest, FailedPeerCreateInOtherNamespaceIsNotAnnounced) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  FileDescriptor outer_events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  FileDescriptor inner_events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  // A peer link address with a bad length makes the create fail.
  LinkOpts inner_bad_addr;
  inner_bad_addr.nsfd = inner_netns.get();
  inner_bad_addr.addr = std::string("\x02\x01", 2);
  EXPECT_THAT(NewLink(outer_nl, kSeq + 250, "veth", "viC", "viD", LinkOpts(),
                      inner_bad_addr),
              PosixErrorIs(EINVAL));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "viC")));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "viD")));

  // Neither namespace announces a link.
  for (const FileDescriptor* events : {&outer_events, &inner_events}) {
    const std::vector<LinkMessage> msgs =
        ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(*events));
    EXPECT_EQ(CountLinkMessages(msgs, RTM_NEWLINK), 0);
  }
}

TEST_F(LinkNetnsTest, FailedBridgeCreateLeavesNoBridge) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));

  // A link address with a bad length makes the create fail.
  LinkOpts bad_addr;
  bad_addr.addr = std::string("\x02\x01", 2);
  const PosixError err =
      NewLink(outer_nl, kSeq + 251, "bridge", "brF", nullptr, bad_addr);
  SKIP_IF(!IsRunningOnGvisor() && err.errno_value() == EOPNOTSUPP);
  EXPECT_THAT(err, PosixErrorIs(EINVAL));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "brF")));

  LinkOpts inner_bad_addr = bad_addr;
  inner_bad_addr.nsfd = inner_netns.get();
  EXPECT_THAT(
      NewLink(outer_nl, kSeq + 254, "bridge", "brG", nullptr, inner_bad_addr),
      PosixErrorIs(EINVAL));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "brG")));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "brG")));
}

TEST_F(LinkNetnsTest, LinkInOtherNamespaceGetsNameFreeThere) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(outer_nl, kSeq + 257, "veth", "veth0", "vnP"));
  const PosixError err =
      NewLink(outer_nl, kSeq + 252, "bridge", "bridge0", nullptr);
  SKIP_IF(!IsRunningOnGvisor() && err.errno_value() == EOPNOTSUPP);
  ASSERT_NO_ERRNO(err);

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));

  // The requests have no IFLA_IFNAME.
  LinkOpts inner;
  inner.nsfd = inner_netns.get();
  ASSERT_NO_ERRNO(
      NewLink(outer_nl, kSeq + 253, "bridge", nullptr, nullptr, inner));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "bridge0")));
  ASSERT_NO_ERRNO(NewLink(outer_nl, kSeq + 258, "veth", nullptr, "vnQ", inner));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "veth0")));
}

TEST_F(LinkNetnsTest, VethInOtherNamespaceIsCreatedAndAnnouncedThere) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  FileDescriptor outer_events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  FileDescriptor inner_events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  LinkOpts inner;
  inner.nsfd = inner_netns.get();
  ASSERT_NO_ERRNO(NewLink(outer_nl, kSeq + 256, "veth", "vjA", "vjC", inner));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "vjA")));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "vjA")));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "vjC")));

  // Each namespace announces its end once. The outer namespace never had the
  // new link, so it sends no RTM_DELLINK.
  const int a_idx = ASSERT_NO_ERRNO_AND_VALUE(LinkIndex(inner_nl, "vjA"));
  const int c_idx = ASSERT_NO_ERRNO_AND_VALUE(LinkIndex(outer_nl, "vjC"));
  const std::vector<LinkMessage> inner_msgs =
      ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(inner_events));
  EXPECT_EQ(CountLinkMessages(inner_msgs, RTM_NEWLINK, a_idx), 1);
  const std::vector<LinkMessage> outer_msgs =
      ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(outer_events));
  EXPECT_EQ(CountLinkMessages(outer_msgs, RTM_NEWLINK, c_idx), 1);
  EXPECT_EQ(CountLinkMessages(outer_msgs, RTM_DELLINK), 0);
}

TEST_F(LinkNetnsTest, FailedVethCreateWithAttributesIsNotAnnounced) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(nl, kSeq + 259, "veth", "vkX", "vkY"));
  FileDescriptor events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  // The first end changes its link address, and the peer name is taken.
  LinkOpts addr;
  addr.addr = std::string("\x02\x00\x00\x00\x00\x01", 6);
  EXPECT_THAT(NewLink(nl, kSeq + 260, "veth", "vkA", "vkY", addr),
              PosixErrorIs(EEXIST));
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(nl, "vkA")));
  const std::vector<LinkMessage> msgs =
      ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(events));
  EXPECT_EQ(CountLinkMessages(msgs, RTM_NEWLINK), 0);
}

TEST_F(LinkNetnsTest, CreateWithAttributesIsAnnouncedOnce) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  FileDescriptor events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  LinkOpts addr;
  addr.addr = std::string("\x02\x00\x00\x00\x00\x02", 6);
  LinkOpts peer_addr;
  peer_addr.addr = std::string("\x02\x00\x00\x00\x00\x03", 6);
  ASSERT_NO_ERRNO(
      NewLink(nl, kSeq + 261, "veth", "vkB", "vkC", addr, peer_addr));
  const int b_idx = if_nametoindex("vkB");
  ASSERT_NE(b_idx, 0);
  const int c_idx = if_nametoindex("vkC");
  ASSERT_NE(c_idx, 0);
  const std::vector<LinkMessage> msgs =
      ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(events));
  EXPECT_EQ(CountLinkMessages(msgs, RTM_NEWLINK, b_idx), 1);
  EXPECT_EQ(CountLinkMessages(msgs, RTM_NEWLINK, c_idx), 1);
}

TEST_F(LinkNetnsTest, VethPeerInOtherNamespaceIsCreatedAndAnnouncedThere) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(outer_nl, kSeq + 264, "veth", "veth0", "vqZ"));
  FileDescriptor outer_events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  FileDescriptor inner_events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  // The first end goes to the outer namespace, which makes the request, and
  // the peer goes to the inner namespace. The second request does not name
  // the peer.
  LinkOpts inner;
  inner.nsfd = inner_netns.get();
  ASSERT_NO_ERRNO(
      NewLink(outer_nl, kSeq + 265, "veth", "vqA", "vqB", LinkOpts(), inner));
  ASSERT_NO_ERRNO(
      NewLink(outer_nl, kSeq + 266, "veth", "vqC", "", LinkOpts(), inner));

  const int a_idx = ASSERT_NO_ERRNO_AND_VALUE(LinkIndex(outer_nl, "vqA"));
  const int c_idx = ASSERT_NO_ERRNO_AND_VALUE(LinkIndex(outer_nl, "vqC"));
  const int b_idx = ASSERT_NO_ERRNO_AND_VALUE(LinkIndex(inner_nl, "vqB"));
  const int d_idx = ASSERT_NO_ERRNO_AND_VALUE(LinkIndex(inner_nl, "veth0"));
  EXPECT_NE(a_idx, 0);
  EXPECT_NE(c_idx, 0);
  EXPECT_NE(b_idx, 0);
  EXPECT_NE(d_idx, 0);
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "vqB")));

  // Each namespace announces each of its ends once and removes nothing.
  const std::vector<LinkMessage> outer_msgs =
      ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(outer_events));
  EXPECT_EQ(CountLinkMessages(outer_msgs, RTM_NEWLINK, a_idx), 1);
  EXPECT_EQ(CountLinkMessages(outer_msgs, RTM_NEWLINK, c_idx), 1);
  EXPECT_EQ(CountLinkMessages(outer_msgs, RTM_DELLINK), 0);
  const std::vector<LinkMessage> inner_msgs =
      ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(inner_events));
  EXPECT_EQ(CountLinkMessages(inner_msgs, RTM_NEWLINK, b_idx), 1);
  EXPECT_EQ(CountLinkMessages(inner_msgs, RTM_NEWLINK, d_idx), 1);
  EXPECT_EQ(CountLinkMessages(inner_msgs, RTM_DELLINK), 0);
}

// Sends RTM_NEWLINK to create a link of the given kind. The request has an
// empty, NUL-terminated IFLA_IFNAME for the link if empty_name is true, and
// for the veth peer if empty_peer_name is true. Other names are omitted.
PosixError NewLinkWithEmptyName(const FileDescriptor& nl, uint32_t seq,
                                const char* kind, bool empty_name,
                                bool empty_peer_name) {
  LinkRequest req = {};
  req.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
  req.hdr.nlmsg_type = RTM_NEWLINK;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  req.hdr.nlmsg_seq = seq;
  if (empty_name) {
    AddAttr(&req, IFLA_IFNAME, "", 1);
  }
  struct rtattr* linkinfo = AddAttr(&req, IFLA_LINKINFO, nullptr, 0);
  AddAttr(&req, IFLA_INFO_KIND, kind, strlen(kind));
  if (empty_peer_name) {
    struct rtattr* data = AddAttr(&req, IFLA_INFO_DATA, nullptr, 0);
    struct ifinfomsg peer_ifm = {};
    struct rtattr* peer_info =
        AddAttr(&req, VETH_INFO_PEER, &peer_ifm, sizeof(peer_ifm));
    AddAttr(&req, IFLA_IFNAME, "", 1);
    EndNest(&req, peer_info);
    EndNest(&req, data);
  }
  EndNest(&req, linkinfo);
  return NetlinkRequestAckOrError(nl, seq, &req, req.hdr.nlmsg_len);
}

TEST_F(LinkNetnsTest, EmptyNameFailsOnCreateAndIsIgnoredOnChange) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const std::vector<Link> before = ASSERT_NO_ERRNO_AND_VALUE(DumpLinks(nl));

  EXPECT_THAT(NewLinkWithEmptyName(nl, kSeq + 280, "veth", true, false),
              PosixErrorIs(EINVAL));
  EXPECT_THAT(NewLinkWithEmptyName(nl, kSeq + 281, "veth", false, true),
              PosixErrorIs(EINVAL));
  // The failed creates leave no link.
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(DumpLinks(nl)).size(), before.size());
  const PosixError err =
      NewLinkWithEmptyName(nl, kSeq + 282, "bridge", true, false);
  if (IsRunningOnGvisor()) {
    EXPECT_THAT(err, PosixErrorIs(EINVAL));
  }
  // Native kernels may not have bridges, and before 6.1 they name a bridge
  // created with an empty name.
  EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(nl, "")));

  // An empty name in a change or a move does not rename the link.
  ASSERT_NO_ERRNO(NewLink(nl, kSeq + 283, "veth", "veA", "veB"));
  const int a_idx = if_nametoindex("veA");
  ASSERT_NE(a_idx, 0);
  EXPECT_NO_ERRNO(SetLinkAttr(nl, kSeq + 284, a_idx, IFLA_IFNAME, "", 1));
  EXPECT_EQ(if_nametoindex("veA"), a_idx);

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  LinkRequest req = {};
  req.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
  req.hdr.nlmsg_type = RTM_NEWLINK;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  req.hdr.nlmsg_seq = kSeq + 285;
  req.ifm.ifi_index = a_idx;
  int nsfd = inner_netns.get();
  AddAttr(&req, IFLA_NET_NS_FD, &nsfd, sizeof(nsfd));
  AddAttr(&req, IFLA_IFNAME, "", 1);
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(nl, kSeq + 285, &req, req.hdr.nlmsg_len));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "veA")));
}

TEST_F(LinkNetnsTest, VethInOtherNamespaceWithoutPeerAttrsCreatesBothThere) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const std::vector<Link> outer_before =
      ASSERT_NO_ERRNO_AND_VALUE(DumpLinks(outer_nl));

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));

  // The request has no VETH_INFO_PEER, so the kernel names the peer and
  // creates it in the namespace of the link.
  LinkRequest req = {};
  req.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
  req.hdr.nlmsg_type = RTM_NEWLINK;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  req.hdr.nlmsg_seq = kSeq + 290;
  AddAttr(&req, IFLA_IFNAME, "vpA", strlen("vpA"));
  int nsfd = inner_netns.get();
  AddAttr(&req, IFLA_NET_NS_FD, &nsfd, sizeof(nsfd));
  struct rtattr* linkinfo = AddAttr(&req, IFLA_LINKINFO, nullptr, 0);
  AddAttr(&req, IFLA_INFO_KIND, "veth", strlen("veth"));
  EndNest(&req, linkinfo);
  ASSERT_NO_ERRNO(
      NetlinkRequestAckOrError(outer_nl, kSeq + 290, &req, req.hdr.nlmsg_len));

  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "vpA")));
  EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "veth0")));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(DumpLinks(outer_nl)).size(),
            outer_before.size());
}

TEST_F(LinkNetnsTest, MoveWithInvalidAttributeDoesNotMove) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor outer_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(outer_nl, kSeq + 292, "veth", "vzA", "vzB"));
  const int a_idx = if_nametoindex("vzA");
  ASSERT_NE(a_idx, 0);

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor inner_netns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  FileDescriptor inner_nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));

  // Each attribute is too short.
  uint32_t seq = kSeq + 293;
  for (int type : {IFLA_ADDRESS, IFLA_MTU, IFLA_MASTER}) {
    SCOPED_TRACE(::testing::Message() << "attribute type " << type);
    LinkRequest req = {};
    req.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
    req.hdr.nlmsg_type = RTM_NEWLINK;
    req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.hdr.nlmsg_seq = seq;
    req.ifm.ifi_index = a_idx;
    int nsfd = inner_netns.get();
    AddAttr(&req, IFLA_NET_NS_FD, &nsfd, sizeof(nsfd));
    AddAttr(&req, type, "\x02\x01", 2);
    const PosixError err =
        NetlinkRequestAckOrError(outer_nl, seq++, &req, req.hdr.nlmsg_len);
    if (IsRunningOnGvisor()) {
      EXPECT_THAT(err, PosixErrorIs(EINVAL));
    } else {
      EXPECT_THAT(err,
                  PosixErrorIs(::testing::AnyOf(EINVAL, ERANGE), ::testing::_));
    }
    EXPECT_TRUE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(outer_nl, "vzA")));
    EXPECT_FALSE(ASSERT_NO_ERRNO_AND_VALUE(HasLinkNamed(inner_nl, "vzA")));
  }
}

// A request applies IFLA_ADDRESS and IFLA_MTU before IFLA_IFNAME, so a rename
// that fails leaves the other changes in place, and they are announced.
TEST_F(LinkNetnsTest, FailedRenameKeepsAddressAndMTUChanges) {
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  FileDescriptor nl =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  ASSERT_NO_ERRNO(NewLink(nl, kSeq + 295, "veth", "voA", "voB"));
  const int a_idx = if_nametoindex("voA");
  ASSERT_NE(a_idx, 0);
  FileDescriptor events = ASSERT_NO_ERRNO_AND_VALUE(LinkEventSocket());

  constexpr MacAddress kMac = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  constexpr uint32_t kMTU = 1400;
  LinkRequest req = {};
  req.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
  req.hdr.nlmsg_type = RTM_NEWLINK;
  req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  req.hdr.nlmsg_seq = kSeq + 296;
  req.ifm.ifi_index = a_idx;
  // Put IFLA_IFNAME first, so that the order of the attributes in the request
  // does not decide the result.
  AddAttr(&req, IFLA_IFNAME, "voB", strlen("voB"));
  AddAttr(&req, IFLA_MTU, &kMTU, sizeof(kMTU));
  AddAttr(&req, IFLA_ADDRESS, kMac.data(), kMac.size());
  EXPECT_THAT(NetlinkRequestAckOrError(nl, kSeq + 296, &req, req.hdr.nlmsg_len),
              PosixErrorIs(EEXIST));

  EXPECT_EQ(if_nametoindex("voA"), a_idx);
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(HardwareAddress("voA")), kMac);
  bool found = false;
  for (const Link& link : ASSERT_NO_ERRNO_AND_VALUE(DumpLinks(nl))) {
    if (link.index == a_idx) {
      found = true;
      EXPECT_EQ(link.mtu, kMTU);
    }
  }
  EXPECT_TRUE(found);
  const std::vector<LinkMessage> msgs =
      ASSERT_NO_ERRNO_AND_VALUE(ReadLinkMessages(events));
  EXPECT_GE(CountLinkMessages(msgs, RTM_NEWLINK, a_idx), 1);
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
