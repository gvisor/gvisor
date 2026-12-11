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

#include <fcntl.h>
#include <linux/capability.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sched.h>
#include <string.h>
#include <sys/socket.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/syscalls/linux/socket_netlink_route_util.h"
#include "test/syscalls/linux/socket_netlink_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/posix_error.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {
namespace {

constexpr uint32_t kSeq = 710;
constexpr char kName[] = "vxlan42";
constexpr char kKind[] = "vxlan";
constexpr uint8_t kMac[] = {0x02, 0, 0, 0, 0, 0x42};
constexpr uint8_t kRemote[] = {192, 0, 2, 42};

PosixError CreateVxlan(const FileDescriptor& fd) {
  struct {
    nlmsghdr hdr;
    ifinfomsg link;
    nlattr name_attr;
    char name[NLA_ALIGN(sizeof(kName))];
    nlattr info_attr;
    struct {
      nlattr kind_attr;
      char kind[NLA_ALIGN(sizeof(kKind))];
      nlattr data_attr;
      nlattr id_attr;
      uint32_t id;
    } info;
  } req = {};
  InitNetlinkHdr(&req.hdr, sizeof(req), RTM_NEWLINK, kSeq,
                 NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
  InitNetlinkAttr(&req.name_attr, sizeof(kName), IFLA_IFNAME);
  memcpy(req.name, kName, sizeof(kName));
  InitNetlinkAttr(&req.info_attr, sizeof(req.info),
                  IFLA_LINKINFO | NLA_F_NESTED);
  InitNetlinkAttr(&req.info.kind_attr, sizeof(kKind), IFLA_INFO_KIND);
  memcpy(req.info.kind, kKind, sizeof(kKind));
  InitNetlinkAttr(&req.info.data_attr, sizeof(nlattr) + sizeof(req.info.id),
                  IFLA_INFO_DATA | NLA_F_NESTED);
  InitNetlinkAttr(&req.info.id_attr, sizeof(req.info.id), IFLA_VXLAN_ID);
  req.info.id = 42;
  return NetlinkRequestAckOrError(fd, kSeq, &req, sizeof(req));
}

struct NeighborRequest {
  nlmsghdr hdr;
  ndmsg nd;
};

struct FdbRequest {
  NeighborRequest msg;
  nlattr mac_attr;
  uint8_t mac[NLA_ALIGN(sizeof(kMac))];
  nlattr dst_attr;
  uint8_t dst[sizeof(kRemote)];
};

void ExpectFdbEntries(const FileDescriptor& fd, int index, int expected) {
  NeighborRequest req = {};
  InitNetlinkHdr(&req.hdr, sizeof(req), RTM_GETNEIGH, kSeq,
                 NLM_F_REQUEST | NLM_F_DUMP);
  req.nd.ndm_family = AF_BRIDGE;
  req.nd.ndm_ifindex = index;
  int found = 0;
  ASSERT_NO_ERRNO(NetlinkRequestResponse(
      fd, &req, sizeof(req),
      [&](const nlmsghdr* hdr) {
        if (hdr->nlmsg_type == NLMSG_DONE) {
          return;
        }
        ASSERT_EQ(hdr->nlmsg_type, RTM_NEWNEIGH);
        ASSERT_GE(hdr->nlmsg_len, NLMSG_LENGTH(sizeof(ndmsg)));
        const auto* nd = static_cast<const ndmsg*>(NLMSG_DATA(hdr));
        if (nd->ndm_ifindex != index) {
          return;
        }
        int len = NLMSG_PAYLOAD(hdr, sizeof(*nd));
        const auto* attr = reinterpret_cast<const rtattr*>(nd + 1);
        bool mac = false;
        bool dst = false;
        for (; RTA_OK(attr, len); attr = RTA_NEXT(attr, len)) {
          if (attr->rta_type == NDA_LLADDR) {
            ASSERT_EQ(RTA_PAYLOAD(attr), sizeof(kMac));
            mac = memcmp(RTA_DATA(attr), kMac, sizeof(kMac)) == 0;
          } else if (attr->rta_type == NDA_DST) {
            ASSERT_EQ(RTA_PAYLOAD(attr), sizeof(kRemote));
            dst = memcmp(RTA_DATA(attr), kRemote, sizeof(kRemote)) == 0;
          }
        }
        if (mac) {
          EXPECT_TRUE(dst);
          EXPECT_EQ(nd->ndm_family, AF_BRIDGE);
          EXPECT_NE(nd->ndm_state & NUD_PERMANENT, 0);
          EXPECT_NE(nd->ndm_flags & NTF_SELF, 0);
          ++found;
        }
      },
      false));
  EXPECT_EQ(found, expected);
}

TEST(NetlinkVxlanTest, ForwardingDatabase) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(IsRunningWithHostinet());
  const FileDescriptor old_ns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));
  Cleanup restore_ns([&] {
    ASSERT_THAT(setns(old_ns.get(), CLONE_NEWNET), SyscallSucceeds());
  });
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceeds());
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));
  const PosixError err = CreateVxlan(fd);
  // Native kernels may be built without CONFIG_VXLAN.
  SKIP_IF(!IsRunningOnGvisor() && err.errno_value() == EOPNOTSUPP);
  ASSERT_NO_ERRNO(err);
  const Link link = ASSERT_NO_ERRNO_AND_VALUE(GetLinkByName(kName));
  ASSERT_EQ(link.kind, kKind);

  FdbRequest req = {};
  InitNetlinkHdr(&req.msg.hdr, offsetof(FdbRequest, dst_attr), RTM_NEWNEIGH,
                 kSeq, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
  req.msg.nd.ndm_family = AF_BRIDGE;
  req.msg.nd.ndm_ifindex = link.index;
  req.msg.nd.ndm_flags = NTF_SELF;
  req.msg.nd.ndm_state = NUD_PERMANENT;
  InitNetlinkAttr(&req.mac_attr, sizeof(kMac), NDA_LLADDR);
  memcpy(req.mac, kMac, sizeof(kMac));

  // Linux drivers/net/vxlan/vxlan_core.c:vxlan_fdb_add requires a
  // destination or a nexthop ID. vxlan_fdb_update rejects a second
  // exclusive create for the same MAC with EEXIST.
  EXPECT_THAT(NetlinkRequestAckOrError(fd, kSeq, &req, req.msg.hdr.nlmsg_len),
              PosixErrorIs(EINVAL, ::testing::_));
  req.msg.hdr.nlmsg_len = sizeof(req);
  InitNetlinkAttr(&req.dst_attr, sizeof(kRemote), NDA_DST);
  memcpy(req.dst, kRemote, sizeof(kRemote));
  ASSERT_NO_ERRNO(NetlinkRequestAckOrError(fd, kSeq, &req, sizeof(req)));
  EXPECT_THAT(NetlinkRequestAckOrError(fd, kSeq, &req, sizeof(req)),
              PosixErrorIs(EEXIST, ::testing::_));
  ExpectFdbEntries(fd, link.index, 1);

  InitNetlinkHdr(&req.msg.hdr, sizeof(req), RTM_DELNEIGH, kSeq,
                 NLM_F_REQUEST | NLM_F_ACK);
  ASSERT_NO_ERRNO(NetlinkRequestAckOrError(fd, kSeq, &req, sizeof(req)));
  ExpectFdbEntries(fd, link.index, 0);
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
