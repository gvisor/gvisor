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

#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>

#include <cerrno>
#include <cstdint>
#include <cstring>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/syscalls/linux/socket_netlink_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/posix_error.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {
namespace {

constexpr char kController[] = "nlctrl";
constexpr uint32_t kSeq = 12345;

struct FamilyRequest {
  nlmsghdr hdr;
  genlmsghdr genl;
};

// In net/netlink/genetlink.c, ctrl_getfamily and ctrl_dumpfamily both
// return CTRL_CMD_NEWFAMILY. ctrl_fill_info includes the name and ID.
void CheckFamily(const nlmsghdr* hdr, int* controllers) {
  ASSERT_EQ(hdr->nlmsg_type, GENL_ID_CTRL);
  ASSERT_GE(hdr->nlmsg_len, NLMSG_LENGTH(GENL_HDRLEN));
  EXPECT_EQ(hdr->nlmsg_seq, kSeq);
  const auto* genl = static_cast<const genlmsghdr*>(NLMSG_DATA(hdr));
  EXPECT_EQ(genl->cmd, CTRL_CMD_NEWFAMILY);
  int len = NLMSG_PAYLOAD(hdr, GENL_HDRLEN);
  const auto* attr = reinterpret_cast<const rtattr*>(genl + 1);
  uint16_t id = 0;
  bool controller_name = false;
  for (; RTA_OK(attr, len); attr = RTA_NEXT(attr, len)) {
    if (attr->rta_type == CTRL_ATTR_FAMILY_ID) {
      ASSERT_EQ(RTA_PAYLOAD(attr), sizeof(id));
      memcpy(&id, RTA_DATA(attr), sizeof(id));
    } else if (attr->rta_type == CTRL_ATTR_FAMILY_NAME) {
      controller_name = RTA_PAYLOAD(attr) == sizeof(kController) &&
                        memcmp(RTA_DATA(attr), kController,
                               sizeof(kController)) == 0;
    }
  }
  EXPECT_EQ(len, 0);
  EXPECT_EQ(controller_name, id == GENL_ID_CTRL);
  if (controller_name) {
    ++*controllers;
  }
}

TEST(GenericNetlinkTest, LookupControllerByName) {
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_GENERIC));
  struct {
    FamilyRequest request;
    nlattr attr;
    char name[NLA_ALIGN(sizeof(kController))];
  } req = {};
  InitNetlinkHdr(&req.request.hdr, sizeof(req), GENL_ID_CTRL, kSeq, NLM_F_REQUEST);
  req.request.genl.cmd = CTRL_CMD_GETFAMILY;
  InitNetlinkAttr(&req.attr, sizeof(kController), CTRL_ATTR_FAMILY_NAME);
  memcpy(req.name, kController, sizeof(kController));
  int controllers = 0;
  ASSERT_NO_ERRNO(NetlinkRequestResponseSingle(
      fd, &req, sizeof(req), [&](const nlmsghdr* hdr) {
        EXPECT_EQ(hdr->nlmsg_flags & NLM_F_MULTI, 0);
        CheckFamily(hdr, &controllers);
      }));
  EXPECT_EQ(controllers, 1);

  memcpy(req.name, "nosuch", sizeof(kController));
  EXPECT_THAT(NetlinkRequestAckOrError(fd, kSeq, &req, sizeof(req)),
              PosixErrorIs(ENOENT, ::testing::_));
  // ctrl_policy_family requires NLA_NUL_STRING, not an unterminated name.
  --req.attr.nla_len;
  EXPECT_THAT(NetlinkRequestAckOrError(fd, kSeq, &req, sizeof(req)),
              PosixErrorIs(EINVAL, ::testing::_));
}

TEST(GenericNetlinkTest, BindReplacesOnlyLowMembershipWord) {
  FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_GENERIC));
  const int group = 64;
  ASSERT_THAT(setsockopt(fd.get(), SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group,
                         sizeof(group)),
              SyscallSucceeds());
  sockaddr_nl addr = {};
  addr.nl_family = AF_NETLINK;
  addr.nl_pid = ASSERT_NO_ERRNO_AND_VALUE(NetlinkPortID(fd.get()));
  addr.nl_groups = 1u << 31;
  ASSERT_THAT(bind(fd.get(), AsSockAddr(&addr), sizeof(addr)),
              SyscallSucceeds());

  uint32_t groups[2] = {};
  socklen_t len = sizeof(groups);
  ASSERT_THAT(getsockopt(fd.get(), SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS,
                         groups, &len),
              SyscallSucceeds());
  ASSERT_GE(len, sizeof(groups));
  EXPECT_EQ(groups[0], addr.nl_groups);
  EXPECT_EQ(groups[1], 1u << 31);
}

TEST(GenericNetlinkTest, ControllerInFamilyDump) {
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_GENERIC));
  FamilyRequest req = {};
  InitNetlinkHdr(&req.hdr, sizeof(req), GENL_ID_CTRL, kSeq,
                 NLM_F_REQUEST | NLM_F_DUMP);
  req.genl.cmd = CTRL_CMD_GETFAMILY;
  ASSERT_NO_ERRNO(NetlinkRequest(fd, &req, sizeof(req)));
  int controllers = 0;
  bool done = false;
  while (!done) {
    alignas(nlmsghdr) char buf[65536];
    int len = recv(fd.get(), buf, sizeof(buf), MSG_TRUNC);
    ASSERT_GT(len, 0);
    ASSERT_LE(len, sizeof(buf));
    for (auto* hdr = reinterpret_cast<nlmsghdr*>(buf); NLMSG_OK(hdr, len);
         hdr = NLMSG_NEXT(hdr, len)) {
      ASSERT_NE(hdr->nlmsg_flags & NLM_F_MULTI, 0);
      ASSERT_EQ(hdr->nlmsg_seq, kSeq);
      if (hdr->nlmsg_type == NLMSG_DONE) {
        ASSERT_EQ(hdr->nlmsg_len, NLMSG_LENGTH(sizeof(int)));
        EXPECT_EQ(*static_cast<const int*>(NLMSG_DATA(hdr)), 0);
        done = true;
      } else {
        CheckFamily(hdr, &controllers);
      }
    }
    ASSERT_EQ(len, 0);
  }
  EXPECT_EQ(controllers, 1);
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
