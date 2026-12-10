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

#include "test/syscalls/linux/iptables.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_nat.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_tcpudp.h>
#include <linux/netfilter_ipv4.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "test/syscalls/linux/iptables_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

constexpr char kNatTablename[] = "nat";
constexpr char kRawTablename[] = "raw";
constexpr char kErrorTarget[] = "ERROR";
constexpr size_t kEmptyStandardEntrySize =
    sizeof(struct ipt_entry) + sizeof(struct ipt_standard_target);
constexpr size_t kEmptyErrorEntrySize =
    sizeof(struct ipt_entry) + sizeof(struct ipt_error_target);

using ::testing::AnyOf;

TEST(IPTablesBasic, CreateSocket) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  int sock;
  ASSERT_THAT(sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP),
              SyscallSucceeds());

  ASSERT_THAT(close(sock), SyscallSucceeds());
}

TEST(IPTablesBasic, GetInfoShortBuffer) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));

  struct ipt_getinfo info = {};
  snprintf(info.name, XT_TABLE_MAXNAMELEN, "%s", kNatTablename);
  socklen_t info_size = sizeof(info) - 1;
  ASSERT_THAT(
      getsockopt(sock.get(), SOL_IP, IPT_SO_GET_INFO, &info, &info_size),
      SyscallFailsWithErrno(EINVAL));
}

TEST(IPTablesBasic, GetEntriesShortBuffer) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));

  struct ipt_get_entries entries = {};
  socklen_t entries_size = sizeof(struct ipt_get_entries) - 1;
  snprintf(entries.name, XT_TABLE_MAXNAMELEN, "%s", kNatTablename);
  ASSERT_THAT(getsockopt(sock.get(), SOL_IP, IPT_SO_GET_ENTRIES, &entries,
                         &entries_size),
              SyscallFailsWithErrno(EINVAL));
}

TEST(IPTablesBasic, OriginalDstErrors) {
  const FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, 0));

  // An unconnected socket has no tracked connection to look up.
  struct sockaddr_in addr = {};
  socklen_t addr_len = sizeof(addr);
  int ret = getsockopt(sock.get(), SOL_IP, SO_ORIGINAL_DST, &addr, &addr_len);
  // Linux fails with ENOPROTOOPT if nf_conntrack is not loaded.
  SKIP_IF(ret == -1 && errno == ENOPROTOOPT &&
          GvisorPlatform() == Platform::kNative);
  EXPECT_THAT(ret, SyscallFailsWithErrno(ENOENT));
}

TEST(IPTablesBasic, GetRevision) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  int sock;
  ASSERT_THAT(sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP),
              SyscallSucceeds());

  struct xt_get_revision rev = {};
  socklen_t rev_len = sizeof(rev);

  snprintf(rev.name, sizeof(rev.name), "REDIRECT");
  rev.revision = 0;

  // Revision 0 exists.
  EXPECT_THAT(
      getsockopt(sock, SOL_IP, IPT_SO_GET_REVISION_TARGET, &rev, &rev_len),
      SyscallSucceeds());
  EXPECT_EQ(rev.revision, 0);

  // Revisions > 0 don't exist.
  rev.revision = 1;
  EXPECT_THAT(
      getsockopt(sock, SOL_IP, IPT_SO_GET_REVISION_TARGET, &rev, &rev_len),
      SyscallFailsWithErrno(EPROTONOSUPPORT));

  ASSERT_THAT(close(sock), SyscallSucceeds());
}

TEST(IPTablesBasic, GetRevisionMatchMark) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  int sock;
  ASSERT_THAT(sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP),
              SyscallSucceeds());

  struct xt_get_revision rev = {};
  socklen_t rev_len = sizeof(rev);

  snprintf(rev.name, sizeof(rev.name), "mark");
  rev.revision = 1;

  // Revision 1 exists for mark.
  EXPECT_THAT(
      getsockopt(sock, SOL_IP, IPT_SO_GET_REVISION_MATCH, &rev, &rev_len),
      SyscallSucceeds());
  EXPECT_EQ(rev.revision, 1);

  ASSERT_THAT(close(sock), SyscallSucceeds());
}

// Fixture for iptables tests.
class IPTablesTest : public ::testing::Test {
 protected:
  // Creates a socket to be used in tests.
  void SetUp() override;

  // Closes the socket created by SetUp().
  void TearDown() override;

  // The socket via which to manipulate iptables.
  int s_;
};

void IPTablesTest::SetUp() {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  ASSERT_THAT(s_ = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP), SyscallSucceeds());
}

void IPTablesTest::TearDown() {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  EXPECT_THAT(close(s_), SyscallSucceeds());
}

// Linux returns ENOENT when asked about a table that isn't registered. Tools
// such as syzkaller rely on this to skip unsupported tables (e.g. "security").
TEST_F(IPTablesTest, GetInfoNonexistentTable) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  struct ipt_getinfo info = {};
  snprintf(info.name, XT_TABLE_MAXNAMELEN, "%s", "nonexistent");
  socklen_t info_size = sizeof(info);
  EXPECT_THAT(getsockopt(s_, SOL_IP, IPT_SO_GET_INFO, &info, &info_size),
              SyscallFailsWithErrno(ENOENT));

  info_size = sizeof(info) + 1;
  EXPECT_THAT(getsockopt(s_, SOL_IP, IPT_SO_GET_INFO, &info, &info_size),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(IPTablesTest, GetEntriesNonexistentTable) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  struct ipt_get_entries entries = {};
  snprintf(entries.name, XT_TABLE_MAXNAMELEN, "%s", "nonexistent");
  socklen_t entries_size = sizeof(entries);
  EXPECT_THAT(
      getsockopt(s_, SOL_IP, IPT_SO_GET_ENTRIES, &entries, &entries_size),
      SyscallFailsWithErrno(ENOENT));

  entries.size = 1;
  EXPECT_THAT(
      getsockopt(s_, SOL_IP, IPT_SO_GET_ENTRIES, &entries, &entries_size),
      SyscallFailsWithErrno(EINVAL));
}

// This tests the initial state of a machine with empty iptables. We don't
// have a guarantee that the iptables are empty when running in native, but we
// can test that gVisor has the same initial state that a newly-booted Linux
// machine would have.
TEST_F(IPTablesTest, InitialState) {
  SKIP_IF(GvisorPlatform() == Platform::kNative);
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  //
  // Get info via sockopt.
  //
  struct ipt_getinfo info = {};
  snprintf(info.name, XT_TABLE_MAXNAMELEN, "%s", kNatTablename);
  socklen_t info_size = sizeof(info);
  ASSERT_THAT(getsockopt(s_, SOL_IP, IPT_SO_GET_INFO, &info, &info_size),
              SyscallSucceeds());

  // The nat table supports PREROUTING, and OUTPUT.
  unsigned int valid_hooks = (1 << NF_IP_PRE_ROUTING) | (1 << NF_IP_LOCAL_OUT) |
                             (1 << NF_IP_POST_ROUTING) | (1 << NF_IP_LOCAL_IN);

  EXPECT_EQ(info.valid_hooks, valid_hooks);

  // Each chain consists of an empty entry with a standard target..
  EXPECT_EQ(info.hook_entry[NF_IP_PRE_ROUTING], 0);
  EXPECT_EQ(info.hook_entry[NF_IP_LOCAL_IN], kEmptyStandardEntrySize);
  EXPECT_EQ(info.hook_entry[NF_IP_LOCAL_OUT], kEmptyStandardEntrySize * 2);
  EXPECT_EQ(info.hook_entry[NF_IP_POST_ROUTING], kEmptyStandardEntrySize * 3);

  // The underflow points are the same as the entry points.
  EXPECT_EQ(info.underflow[NF_IP_PRE_ROUTING], 0);
  EXPECT_EQ(info.underflow[NF_IP_LOCAL_IN], kEmptyStandardEntrySize);
  EXPECT_EQ(info.underflow[NF_IP_LOCAL_OUT], kEmptyStandardEntrySize * 2);
  EXPECT_EQ(info.underflow[NF_IP_POST_ROUTING], kEmptyStandardEntrySize * 3);

  // One entry for each chain, plus an error entry at the end.
  EXPECT_EQ(info.num_entries, 5);

  EXPECT_EQ(info.size, 4 * kEmptyStandardEntrySize + kEmptyErrorEntrySize);
  EXPECT_EQ(strcmp(info.name, kNatTablename), 0);

  //
  // Use info to get entries.
  //
  socklen_t entries_size = sizeof(struct ipt_get_entries) + info.size;
  struct ipt_get_entries* entries =
      static_cast<struct ipt_get_entries*>(malloc(entries_size));
  snprintf(entries->name, XT_TABLE_MAXNAMELEN, "%s", kNatTablename);
  entries->size = info.size;
  ASSERT_THAT(
      getsockopt(s_, SOL_IP, IPT_SO_GET_ENTRIES, entries, &entries_size),
      SyscallSucceeds());

  // Verify the name and size.
  ASSERT_EQ(info.size, entries->size);
  ASSERT_EQ(strcmp(entries->name, kNatTablename), 0);

  // Verify that the entrytable is 4 entries with accept targets and no
  // matches followed by a single error target.
  size_t entry_offset = 0;
  while (entry_offset < entries->size) {
    struct ipt_entry* entry = reinterpret_cast<struct ipt_entry*>(
        reinterpret_cast<char*>(entries->entrytable) + entry_offset);

    // ip should be zeroes.
    struct ipt_ip zeroed = {};
    EXPECT_EQ(memcmp(static_cast<void*>(&zeroed),
                     static_cast<void*>(&entry->ip), sizeof(zeroed)),
              0);

    // target_offset should be zero.
    EXPECT_EQ(entry->target_offset, sizeof(ipt_entry));

    if (entry_offset < kEmptyStandardEntrySize * 4) {
      // The first 4 entries are standard targets
      struct ipt_standard_target* target =
          reinterpret_cast<struct ipt_standard_target*>(entry->elems);
      EXPECT_EQ(entry->next_offset, kEmptyStandardEntrySize);
      EXPECT_EQ(target->target.u.user.target_size, sizeof(*target));
      EXPECT_EQ(strcmp(target->target.u.user.name, ""), 0);
      EXPECT_EQ(target->target.u.user.revision, 0);
      // This is what's returned for an accept verdict. I don't know why.
      EXPECT_EQ(target->verdict, -NF_ACCEPT - 1);
    } else {
      // The last entry is an error target
      struct ipt_error_target* target =
          reinterpret_cast<struct ipt_error_target*>(entry->elems);
      EXPECT_EQ(entry->next_offset, kEmptyErrorEntrySize);
      EXPECT_EQ(target->target.u.user.target_size, sizeof(*target));
      EXPECT_EQ(strcmp(target->target.u.user.name, kErrorTarget), 0);
      EXPECT_EQ(target->target.u.user.revision, 0);
      EXPECT_EQ(strcmp(target->errorname, kErrorTarget), 0);
    }

    entry_offset += entry->next_offset;
  }

  free(entries);
}

// Regression test for a bug where gVisor's hard-coded maxOptLen of 8KB
// silently rejected setsockopt(IPT_SO_SET_REPLACE) payloads larger than 8192
// bytes with EINVAL. Real-world workloads such as Istio service mesh generate
// nat table rulesets that commonly exceed 8KB (Istio 1.28+ produces ~13KB).
// The limit has been raised to 32KB; Linux itself uses INT_MAX.
TEST_F(IPTablesTest, LargeReplacePayload) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  // Get current nat table metadata.
  struct ipt_getinfo info = {};
  snprintf(info.name, XT_TABLE_MAXNAMELEN, "%s", kNatTablename);
  socklen_t info_size = sizeof(info);
  ASSERT_THAT(getsockopt(s_, SOL_IP, IPT_SO_GET_INFO, &info, &info_size),
              SyscallSucceeds());

  // Read current entries.
  socklen_t orig_sz = sizeof(struct ipt_get_entries) + info.size;
  std::unique_ptr<char[]> orig_buf(new char[orig_sz]());
  struct ipt_get_entries* orig =
      reinterpret_cast<struct ipt_get_entries*>(orig_buf.get());
  snprintf(orig->name, XT_TABLE_MAXNAMELEN, "%s", kNatTablename);
  orig->size = info.size;
  ASSERT_THAT(getsockopt(s_, SOL_IP, IPT_SO_GET_ENTRIES, orig, &orig_sz),
              SyscallSucceeds());

  // Compute extra entries needed to push the total setsockopt payload past 8KB.
  const size_t kMinPayload = 9 * 1024;
  size_t extra = 0;
  if (sizeof(struct ipt_replace) + info.size < kMinPayload) {
    extra = (kMinPayload - sizeof(struct ipt_replace) - info.size +
             kEmptyStandardEntrySize - 1) /
            kEmptyStandardEntrySize;
  }
  const size_t shift = extra * kEmptyStandardEntrySize;
  const size_t new_entries_size = info.size + shift;
  const unsigned int new_num_entries = info.num_entries + extra;
  const size_t buf_sz = sizeof(struct ipt_replace) + new_entries_size;

  ASSERT_GT(buf_sz, 8192u);

  // Build ipt_replace buffer.
  std::unique_ptr<char[]> buf(new char[buf_sz]());
  struct ipt_replace* repl = reinterpret_cast<struct ipt_replace*>(buf.get());

  snprintf(repl->name, sizeof(repl->name), "%s", kNatTablename);
  repl->valid_hooks = info.valid_hooks;
  repl->num_entries = new_num_entries;
  repl->size = new_entries_size;
  // Linux returns counters from the table being replaced.
  repl->num_counters = info.num_entries;

  std::unique_ptr<struct xt_counters[]> ctrs(
      new struct xt_counters[info.num_entries]());
  repl->counters = ctrs.get();

  // Insert extra entries at the start of the PREROUTING chain. All valid
  // hook/underflow offsets shift forward by `shift` bytes to account for the
  // new entries. The PREROUTING hook_entry stays at 0 because the new entries
  // ARE the beginning of the chain.
  for (int h = 0; h < NF_IP_NUMHOOKS; h++) {
    if (info.valid_hooks & (1 << h)) {
      repl->hook_entry[h] = info.hook_entry[h] + shift;
      repl->underflow[h] = info.underflow[h] + shift;
    }
  }
  repl->hook_entry[NF_IP_PRE_ROUTING] = 0;

  // Fill extra entries: unconditional ACCEPT rules.
  char* dst = reinterpret_cast<char*>(repl->entries);
  for (size_t i = 0; i < extra; i++) {
    struct ipt_entry* e =
        reinterpret_cast<struct ipt_entry*>(dst + i * kEmptyStandardEntrySize);
    memset(e, 0, kEmptyStandardEntrySize);
    e->target_offset = sizeof(struct ipt_entry);
    e->next_offset = kEmptyStandardEntrySize;
    struct ipt_standard_target* t =
        reinterpret_cast<struct ipt_standard_target*>(e->elems);
    t->target.u.user.target_size = sizeof(*t);
    t->verdict = -NF_ACCEPT - 1;
  }

  // Copy original entries after the extra ones.
  memcpy(dst + shift, reinterpret_cast<char*>(orig->entrytable), info.size);

  ASSERT_THAT(setsockopt(s_, SOL_IP, IPT_SO_SET_REPLACE, repl, buf_sz),
              SyscallSucceeds());

  // Restore original table to avoid side effects on other tests.
  size_t restore_sz = sizeof(struct ipt_replace) + info.size;
  std::unique_ptr<char[]> restore_buf(new char[restore_sz]());
  struct ipt_replace* restore =
      reinterpret_cast<struct ipt_replace*>(restore_buf.get());
  snprintf(restore->name, sizeof(restore->name), "%s", kNatTablename);
  restore->valid_hooks = info.valid_hooks;
  restore->num_entries = info.num_entries;
  restore->size = info.size;
  restore->num_counters = new_num_entries;
  std::unique_ptr<struct xt_counters[]> rctrs(
      new struct xt_counters[new_num_entries]());
  restore->counters = rctrs.get();
  memcpy(restore->hook_entry, info.hook_entry, sizeof(info.hook_entry));
  memcpy(restore->underflow, info.underflow, sizeof(info.underflow));
  memcpy(restore->entries, orig->entrytable, info.size);
  EXPECT_THAT(setsockopt(s_, SOL_IP, IPT_SO_SET_REPLACE, restore, restore_sz),
              SyscallSucceeds());
}

// Sizes of the parts of the DNAT rule that MakeDNATReplacePayload builds.
// iptables(8) aligns the data of a match or a target to the alignment of
// struct xt_entry_match.
constexpr size_t kTCPMatchSize =
    sizeof(struct xt_entry_match) + XT_ALIGN(sizeof(struct xt_tcp));
constexpr size_t kDNATTargetSize =
    sizeof(struct xt_entry_target) +
    XT_ALIGN(sizeof(struct nf_nat_ipv4_multi_range_compat));
constexpr size_t kDNATEntrySize =
    sizeof(struct ipt_entry) + kTCPMatchSize + kDNATTargetSize;

// The number of entries in the table that MakeDNATReplacePayload returns: one
// entry for each of the four chains, the DNAT rule, and the error target.
constexpr unsigned int kDNATNumEntries = 6;

// The time that a wait for a connection lasts, in milliseconds.
constexpr int kConnectTimeout = 10000;

// AddStandardEntry writes an entry with no matches and a standard target that
// has the given verdict at the start of buf. buf must hold
// kEmptyStandardEntrySize bytes.
void AddStandardEntry(char* buf, int verdict) {
  struct ipt_entry* e = reinterpret_cast<struct ipt_entry*>(buf);
  e->target_offset = sizeof(struct ipt_entry);
  e->next_offset = kEmptyStandardEntrySize;
  struct xt_standard_target* t =
      reinterpret_cast<struct xt_standard_target*>(e->elems);
  t->target.u.user.target_size = sizeof(*t);
  t->verdict = verdict;
}

// MakeDNATReplacePayload returns an iptables replace payload for the "nat"
// table. Each chain of the table has an ACCEPT policy, and the OUTPUT chain
// starts with this rule:
//
//   -p tcp -d 127.0.0.1 --dport dport -j DNAT --to-destination :to_port
std::vector<char> MakeDNATReplacePayload(uint16_t dport, uint16_t to_port) {
  const size_t output = 2 * kEmptyStandardEntrySize;
  const size_t output_underflow = output + kDNATEntrySize;
  const size_t postrouting = output_underflow + kEmptyStandardEntrySize;
  const size_t size =
      postrouting + kEmptyStandardEntrySize + kEmptyErrorEntrySize;

  std::vector<char> buf(sizeof(struct ipt_replace) + size, 0);
  struct ipt_replace* repl = reinterpret_cast<struct ipt_replace*>(buf.data());
  snprintf(repl->name, sizeof(repl->name), "%s", kNatTablename);
  repl->valid_hooks = (1 << NF_IP_PRE_ROUTING) | (1 << NF_IP_LOCAL_IN) |
                      (1 << NF_IP_LOCAL_OUT) | (1 << NF_IP_POST_ROUTING);
  repl->num_entries = kDNATNumEntries;
  repl->size = size;
  repl->hook_entry[NF_IP_PRE_ROUTING] = 0;
  repl->underflow[NF_IP_PRE_ROUTING] = 0;
  repl->hook_entry[NF_IP_LOCAL_IN] = kEmptyStandardEntrySize;
  repl->underflow[NF_IP_LOCAL_IN] = kEmptyStandardEntrySize;
  repl->hook_entry[NF_IP_LOCAL_OUT] = output;
  repl->underflow[NF_IP_LOCAL_OUT] = output_underflow;
  repl->hook_entry[NF_IP_POST_ROUTING] = postrouting;
  repl->underflow[NF_IP_POST_ROUTING] = postrouting;

  char* entries = buf.data() + sizeof(struct ipt_replace);

  // The PREROUTING, INPUT, and POSTROUTING chains and the policy of the
  // OUTPUT chain.
  const size_t kAcceptOffsets[] = {0, kEmptyStandardEntrySize, output_underflow,
                                   postrouting};
  for (size_t offset : kAcceptOffsets) {
    AddStandardEntry(entries + offset, -NF_ACCEPT - 1);
  }

  // The entry that ends the table.
  struct ipt_entry* e = reinterpret_cast<struct ipt_entry*>(
      entries + postrouting + kEmptyStandardEntrySize);
  e->target_offset = sizeof(struct ipt_entry);
  e->next_offset = kEmptyErrorEntrySize;
  struct xt_error_target* error =
      reinterpret_cast<struct xt_error_target*>(e->elems);
  error->target.u.user.target_size = sizeof(*error);
  snprintf(error->target.u.user.name, sizeof(error->target.u.user.name),
           "ERROR");
  snprintf(error->errorname, sizeof(error->errorname), "ERROR");

  // The DNAT rule.
  e = reinterpret_cast<struct ipt_entry*>(entries + output);
  e->ip.proto = IPPROTO_TCP;
  e->ip.dst.s_addr = htonl(INADDR_LOOPBACK);
  e->ip.dmsk.s_addr = INADDR_BROADCAST;
  e->target_offset = sizeof(struct ipt_entry) + kTCPMatchSize;
  e->next_offset = kDNATEntrySize;
  struct xt_entry_match* match =
      reinterpret_cast<struct xt_entry_match*>(e->elems);
  match->u.user.match_size = kTCPMatchSize;
  snprintf(match->u.user.name, sizeof(match->u.user.name), "tcp");
  struct xt_tcp* tcp = reinterpret_cast<struct xt_tcp*>(match->data);
  tcp->spts[1] = 0xffff;
  tcp->dpts[0] = dport;
  tcp->dpts[1] = dport;
  struct xt_entry_target* target =
      reinterpret_cast<struct xt_entry_target*>(e->elems + kTCPMatchSize);
  target->u.user.target_size = kDNATTargetSize;
  snprintf(target->u.user.name, sizeof(target->u.user.name), "DNAT");
  struct nf_nat_ipv4_multi_range_compat* range =
      reinterpret_cast<struct nf_nat_ipv4_multi_range_compat*>(target->data);
  range->rangesize = 1;
  range->range[0].flags = NF_NAT_RANGE_PROTO_SPECIFIED;
  range->range[0].min.all = htons(to_port);
  range->range[0].max.all = htons(to_port);

  return buf;
}

// LoopbackAddr returns the IPv4 loopback address with the given port.
sockaddr_in LoopbackAddr(uint16_t port) {
  sockaddr_in addr = {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  return addr;
}

// ListenLoopback returns a socket that listens on the loopback address on a
// port that the stack selects.
PosixErrorOr<FileDescriptor> ListenLoopback() {
  FileDescriptor listener;
  ASSIGN_OR_RETURN_ERRNO(listener, Socket(AF_INET, SOCK_STREAM, 0));
  sockaddr_in addr = LoopbackAddr(0);
  RETURN_ERROR_IF_SYSCALL_FAIL(
      bind(listener.get(), AsSockAddr(&addr), sizeof(addr)));
  RETURN_ERROR_IF_SYSCALL_FAIL(listen(listener.get(), SOMAXCONN));
  return std::move(listener);
}

// BoundPort returns the port that the socket is bound to.
PosixErrorOr<uint16_t> BoundPort(int sock) {
  sockaddr_in addr = {};
  socklen_t addr_len = sizeof(addr);
  RETURN_ERROR_IF_SYSCALL_FAIL(getsockname(sock, AsSockAddr(&addr), &addr_len));
  return ntohs(addr.sin_port);
}

// ConnectFromPort connects a socket from the loopback client_port to the
// loopback address on dport and returns the socket. A client_port of 0 lets
// the stack select a port, and ConnectFromPort then stores the selected port
// in client_port.
//
// The socket of a previous connection on the port can still be closing, so
// the bind is repeated while the port is in use.
PosixErrorOr<FileDescriptor> ConnectFromPort(uint16_t* client_port,
                                             uint16_t dport) {
  FileDescriptor client;
  sockaddr_in addr = LoopbackAddr(*client_port);
  for (int tries = 0;; tries++) {
    FileDescriptor sock;
    ASSIGN_OR_RETURN_ERRNO(sock, Socket(AF_INET, SOCK_STREAM, 0));
    if (bind(sock.get(), AsSockAddr(&addr), sizeof(addr)) == 0) {
      client = std::move(sock);
      break;
    }
    if (errno != EADDRINUSE) {
      return PosixError(errno, "bind");
    }
    if (tries == 1000) {
      return PosixError(EADDRINUSE,
                        "the port of the previous connection is in use");
    }
    usleep(10000);
  }
  if (*client_port == 0) {
    ASSIGN_OR_RETURN_ERRNO(*client_port, BoundPort(client.get()));
  }

  // The socket does not block while it connects. A SYN that no stack answers
  // then fails within kConnectTimeout instead of after the SYN
  // retransmissions of the stack.
  int flags = fcntl(client.get(), F_GETFL);
  if (flags < 0) {
    return PosixError(errno, "fcntl(F_GETFL)");
  }
  if (fcntl(client.get(), F_SETFL, flags | O_NONBLOCK) != 0) {
    return PosixError(errno, "fcntl(F_SETFL)");
  }
  addr = LoopbackAddr(dport);
  if (connect(client.get(), AsSockAddr(&addr), sizeof(addr)) != 0) {
    if (errno != EINPROGRESS) {
      return PosixError(errno, "connect");
    }
    struct pollfd pfd = {.fd = client.get(), .events = POLLOUT};
    int ret = RetryEINTR(poll)(&pfd, 1, kConnectTimeout);
    if (ret < 0) {
      return PosixError(errno, "poll");
    }
    if (ret == 0) {
      return PosixError(ETIMEDOUT,
                        "the connection did not complete within the timeout");
    }
    int err = 0;
    socklen_t err_len = sizeof(err);
    RETURN_ERROR_IF_SYSCALL_FAIL(
        getsockopt(client.get(), SOL_SOCKET, SO_ERROR, &err, &err_len));
    if (err != 0) {
      return PosixError(err, "connect");
    }
  }
  // The socket blocks again for the calls of the caller.
  if (fcntl(client.get(), F_SETFL, flags) != 0) {
    return PosixError(errno, "fcntl(F_SETFL)");
  }
  return std::move(client);
}

// AcceptWithTimeout returns the connection that the listening socket accepts
// within kConnectTimeout.
PosixErrorOr<FileDescriptor> AcceptWithTimeout(int listener) {
  struct pollfd pfd = {.fd = listener, .events = POLLIN};
  int ret = RetryEINTR(poll)(&pfd, 1, kConnectTimeout);
  if (ret < 0) {
    return PosixError(errno, "poll");
  }
  if (ret == 0) {
    return PosixError(ETIMEDOUT, "no connection arrived within the timeout");
  }
  return Accept(listener, nullptr, nullptr);
}

// ConnectAndCloseDNATed connects a socket from the loopback client_port to
// the loopback address on dport, checks that the listening socket accepts the
// connection, and closes the connection completely. A client_port of 0 lets
// the stack select a port, and ConnectAndCloseDNATed then stores the selected
// port in client_port, so that a later call can reuse the port.
PosixError ConnectAndCloseDNATed(uint16_t* client_port, uint16_t dport,
                                 int listener) {
  FileDescriptor client;
  ASSIGN_OR_RETURN_ERRNO(client, ConnectFromPort(client_port, dport));
  FileDescriptor accepted;
  ASSIGN_OR_RETURN_ERRNO(accepted, AcceptWithTimeout(listener));

  // The rule translated the connection, so its original destination is the
  // address that the client connected to.
  sockaddr_in original_dst = {};
  socklen_t original_dst_len = sizeof(original_dst);
  RETURN_ERROR_IF_SYSCALL_FAIL(getsockopt(accepted.get(), SOL_IP,
                                          SO_ORIGINAL_DST, &original_dst,
                                          &original_dst_len));
  if (original_dst.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
      original_dst.sin_port != htons(dport)) {
    return PosixError(EINVAL,
                      "the original destination of the accepted connection "
                      "is not the address that the client connected to");
  }

  // Close the connection from the server side first. The client socket then
  // reaches the closed state instead of TIME_WAIT, and the next connection
  // can bind to its port.
  RETURN_ERROR_IF_SYSCALL_FAIL(close(accepted.release()));
  char buf;
  ssize_t n = RetryEINTR(recv)(client.get(), &buf, 1, 0);
  if (n < 0) {
    return PosixError(errno, "recv");
  }
  if (n != 0) {
    return PosixError(EINVAL, "the server did not close the connection");
  }
  RETURN_ERROR_IF_SYSCALL_FAIL(close(client.release()));
  return NoError();
}

// CloseWithReset closes the socket after setting SO_LINGER to zero, so that
// the close aborts the connection with a RST instead of shutting it down
// gracefully.
PosixError CloseWithReset(FileDescriptor* sock) {
  const struct linger sl = {1, 0};
  RETURN_ERROR_IF_SYSCALL_FAIL(
      setsockopt(sock->get(), SOL_SOCKET, SO_LINGER, &sl, sizeof(sl)));
  RETURN_ERROR_IF_SYSCALL_FAIL(close(sock->release()));
  return NoError();
}

// ExpectReset reads from sock until the reset of the connection arrives and
// the read fails with ECONNRESET.
PosixError ExpectReset(int sock) {
  char buf;
  if (RetryEINTR(recv)(sock, &buf, 1, 0) >= 0) {
    return PosixError(EINVAL, "recv did not fail after the reset");
  }
  int err = errno;
  if (err != ECONNRESET) {
    return PosixError(err, "recv");
  }
  return NoError();
}

// CheckOriginalDst checks that the accepted connection was translated from
// the loopback address on dport.
PosixError CheckOriginalDst(int accepted, uint16_t dport) {
  sockaddr_in original_dst = {};
  socklen_t original_dst_len = sizeof(original_dst);
  RETURN_ERROR_IF_SYSCALL_FAIL(getsockopt(accepted, SOL_IP, SO_ORIGINAL_DST,
                                          &original_dst, &original_dst_len));
  if (original_dst.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
      original_dst.sin_port != htons(dport)) {
    return PosixError(EINVAL,
                      "the original destination of the accepted connection "
                      "is not the address that the client connected to");
  }
  return NoError();
}

// ConnectAndResetDNATed connects a socket from the loopback client_port to
// the loopback address on dport, checks that the listening socket accepts the
// connection, and then aborts it from one side. A client_port of 0 lets the
// stack select a port, and ConnectAndResetDNATed then stores the selected
// port in client_port, so that a later call can reuse the port.
// reset_by_server selects whether the accepted socket or the client socket
// sends the RST.
PosixError ConnectAndResetDNATed(uint16_t* client_port, uint16_t dport,
                                 int listener, bool reset_by_server) {
  FileDescriptor client;
  ASSIGN_OR_RETURN_ERRNO(client, ConnectFromPort(client_port, dport));
  FileDescriptor accepted;
  ASSIGN_OR_RETURN_ERRNO(accepted, AcceptWithTimeout(listener));
  RETURN_IF_ERRNO(CheckOriginalDst(accepted.get(), dport));

  if (reset_by_server) {
    RETURN_IF_ERRNO(CloseWithReset(&accepted));
    RETURN_IF_ERRNO(ExpectReset(client.get()));
    RETURN_ERROR_IF_SYSCALL_FAIL(close(client.release()));
  } else {
    RETURN_IF_ERRNO(CloseWithReset(&client));
    RETURN_IF_ERRNO(ExpectReset(accepted.get()));
    RETURN_ERROR_IF_SYSCALL_FAIL(close(accepted.release()));
  }
  return NoError();
}

// SetNatTable replaces the nat table with the replace payload in repl and
// returns the errno of a failed setsockopt, or 0. num_counters is the number
// of entries of the table that is replaced. Linux returns the counters of
// that table to the process.
int SetNatTable(int sock, struct ipt_replace* repl, unsigned int num_counters) {
  std::unique_ptr<struct xt_counters[]> counters(
      new struct xt_counters[num_counters]());
  repl->num_counters = num_counters;
  repl->counters = counters.get();
  if (setsockopt(sock, SOL_IP, IPT_SO_SET_REPLACE, repl,
                 sizeof(struct ipt_replace) + repl->size) != 0) {
    return errno;
  }
  return 0;
}

// Tests that a connection that reuses the source port of a closed connection
// gets the target of the DNAT rule that is in effect, as on Linux.
TEST_F(IPTablesTest, DNATTargetAfterConnectionClose) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  // Read the nat table to restore it when the test ends.
  struct ipt_getinfo info = {};
  snprintf(info.name, XT_TABLE_MAXNAMELEN, "%s", kNatTablename);
  socklen_t info_size = sizeof(info);
  int ret = getsockopt(s_, SOL_IP, IPT_SO_GET_INFO, &info, &info_size);
  // Linux fails with ENOENT or ENOPROTOOPT when the kernel has no nat table.
  SKIP_IF(ret == -1 && (errno == ENOENT || errno == ENOPROTOOPT) &&
          GvisorPlatform() == Platform::kNative);
  ASSERT_THAT(ret, SyscallSucceeds());

  socklen_t orig_sz = sizeof(struct ipt_get_entries) + info.size;
  std::unique_ptr<char[]> orig_buf(new char[orig_sz]());
  struct ipt_get_entries* orig =
      reinterpret_cast<struct ipt_get_entries*>(orig_buf.get());
  snprintf(orig->name, XT_TABLE_MAXNAMELEN, "%s", kNatTablename);
  orig->size = info.size;
  ASSERT_THAT(getsockopt(s_, SOL_IP, IPT_SO_GET_ENTRIES, orig, &orig_sz),
              SyscallSucceeds());

  // The DNAT rule translates the port that the client connects to the port of
  // a listener.
  const FileDescriptor listener_a = ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback());
  const FileDescriptor listener_b = ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback());
  const uint16_t port_a =
      ASSERT_NO_ERRNO_AND_VALUE(BoundPort(listener_a.get()));
  const uint16_t port_b =
      ASSERT_NO_ERRNO_AND_VALUE(BoundPort(listener_b.get()));
  const int dport = ASSERT_NO_ERRNO_AND_VALUE(
      PortAvailable(0, AddressFamily::kIpv4, SocketType::kTcp, false));

  std::vector<char> table = MakeDNATReplacePayload(dport, port_a);
  int err = SetNatTable(s_, reinterpret_cast<struct ipt_replace*>(table.data()),
                        info.num_entries);
  // Linux fails with ENOENT or ENOPROTOOPT when the kernel has no DNAT
  // target.
  SKIP_IF((err == ENOENT || err == ENOPROTOOPT) &&
          GvisorPlatform() == Platform::kNative);
  EXPECT_EQ(err, 0);

  uint16_t client_port = 0;
  EXPECT_NO_ERRNO(ConnectAndCloseDNATed(&client_port, dport, listener_a.get()));

  // Replace the rule with a rule that has another target.
  table = MakeDNATReplacePayload(dport, port_b);
  EXPECT_EQ(SetNatTable(s_, reinterpret_cast<struct ipt_replace*>(table.data()),
                        kDNATNumEntries),
            0);

  // The second connection reuses the source port of the first connection.
  EXPECT_NO_ERRNO(ConnectAndCloseDNATed(&client_port, dport, listener_b.get()));

  // Restore the original table to avoid side effects on other tests.
  size_t restore_sz = sizeof(struct ipt_replace) + info.size;
  std::unique_ptr<char[]> restore_buf(new char[restore_sz]());
  struct ipt_replace* restore =
      reinterpret_cast<struct ipt_replace*>(restore_buf.get());
  snprintf(restore->name, sizeof(restore->name), "%s", kNatTablename);
  restore->valid_hooks = info.valid_hooks;
  restore->num_entries = info.num_entries;
  restore->size = info.size;
  memcpy(restore->hook_entry, info.hook_entry, sizeof(info.hook_entry));
  memcpy(restore->underflow, info.underflow, sizeof(info.underflow));
  memcpy(restore->entries, orig->entrytable, info.size);
  EXPECT_EQ(SetNatTable(s_, restore, kDNATNumEntries), 0);
}

// Tests that a connection that reuses the source port of a reset connection
// gets the target of the DNAT rule that is in effect when the reset came from
// the client, and keeps the old target when the reset came from the server,
// as on Linux. In conntrack terms, a connection in CLOSE only reopens on a
// SYN in the original direction when a FIN was seen or the last segment was a
// RST in the SYN's direction.
TEST_F(IPTablesTest, DNATTargetAfterConnectionReset) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  // Read the nat table to restore it when the test ends.
  struct ipt_getinfo info = {};
  snprintf(info.name, XT_TABLE_MAXNAMELEN, "%s", kNatTablename);
  socklen_t info_size = sizeof(info);
  int ret = getsockopt(s_, SOL_IP, IPT_SO_GET_INFO, &info, &info_size);
  // Linux fails with ENOENT or ENOPROTOOPT when the kernel has no nat table.
  SKIP_IF(ret == -1 && (errno == ENOENT || errno == ENOPROTOOPT) &&
          GvisorPlatform() == Platform::kNative);
  ASSERT_THAT(ret, SyscallSucceeds());

  socklen_t orig_sz = sizeof(struct ipt_get_entries) + info.size;
  std::unique_ptr<char[]> orig_buf(new char[orig_sz]());
  struct ipt_get_entries* orig =
      reinterpret_cast<struct ipt_get_entries*>(orig_buf.get());
  snprintf(orig->name, XT_TABLE_MAXNAMELEN, "%s", kNatTablename);
  orig->size = info.size;
  ASSERT_THAT(getsockopt(s_, SOL_IP, IPT_SO_GET_ENTRIES, orig, &orig_sz),
              SyscallSucceeds());

  // The DNAT rule translates the port that the client connects to the port of
  // a listener.
  const FileDescriptor listener_a = ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback());
  const FileDescriptor listener_b = ASSERT_NO_ERRNO_AND_VALUE(ListenLoopback());
  const uint16_t port_a =
      ASSERT_NO_ERRNO_AND_VALUE(BoundPort(listener_a.get()));
  const uint16_t port_b =
      ASSERT_NO_ERRNO_AND_VALUE(BoundPort(listener_b.get()));
  const int dport = ASSERT_NO_ERRNO_AND_VALUE(
      PortAvailable(0, AddressFamily::kIpv4, SocketType::kTcp, false));

  std::vector<char> table = MakeDNATReplacePayload(dport, port_a);
  int err = SetNatTable(s_, reinterpret_cast<struct ipt_replace*>(table.data()),
                        info.num_entries);
  // Linux fails with ENOENT or ENOPROTOOPT when the kernel has no DNAT
  // target.
  SKIP_IF((err == ENOENT || err == ENOPROTOOPT) &&
          GvisorPlatform() == Platform::kNative);
  EXPECT_EQ(err, 0);

  // The reset comes from the client, so the SYN of the next connection
  // reopens the tuple.
  uint16_t client_port = 0;
  EXPECT_NO_ERRNO(ConnectAndResetDNATed(&client_port, dport, listener_a.get(),
                                        false /* reset_by_server */));

  // Replace the rule with a rule that has another target.
  table = MakeDNATReplacePayload(dport, port_b);
  EXPECT_EQ(SetNatTable(s_, reinterpret_cast<struct ipt_replace*>(table.data()),
                        kDNATNumEntries),
            0);

  // The second connection reuses the source port of the first connection and
  // gets the new target.
  EXPECT_NO_ERRNO(ConnectAndCloseDNATed(&client_port, dport, listener_b.get()));

  // The reset of the next connection comes from the server instead.
  uint16_t reset_port = 0;
  EXPECT_NO_ERRNO(ConnectAndResetDNATed(&reset_port, dport, listener_b.get(),
                                        true /* reset_by_server */));

  // Replace the rule with a rule that has another target.
  table = MakeDNATReplacePayload(dport, port_a);
  EXPECT_EQ(SetNatTable(s_, reinterpret_cast<struct ipt_replace*>(table.data()),
                        kDNATNumEntries),
            0);

  // The reset came from the server, so the SYN does not reopen the tuple and
  // the connection keeps the old target.
  EXPECT_NO_ERRNO(ConnectAndCloseDNATed(&reset_port, dport, listener_b.get()));

  // Restore the original table to avoid side effects on other tests.
  size_t restore_sz = sizeof(struct ipt_replace) + info.size;
  std::unique_ptr<char[]> restore_buf(new char[restore_sz]());
  struct ipt_replace* restore =
      reinterpret_cast<struct ipt_replace*>(restore_buf.get());
  snprintf(restore->name, sizeof(restore->name), "%s", kNatTablename);
  restore->valid_hooks = info.valid_hooks;
  restore->num_entries = info.num_entries;
  restore->size = info.size;
  memcpy(restore->hook_entry, info.hook_entry, sizeof(info.hook_entry));
  memcpy(restore->underflow, info.underflow, sizeof(info.underflow));
  memcpy(restore->entries, orig->entrytable, info.size);
  EXPECT_EQ(SetNatTable(s_, restore, kDNATNumEntries), 0);
}

// Tests the initial state of the raw table. The raw table has PREROUTING and
// OUTPUT hooks (no INPUT, FORWARD, or POSTROUTING).
TEST_F(IPTablesTest, RawTableInitialState) {
  SKIP_IF(GvisorPlatform() == Platform::kNative);
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  struct ipt_getinfo info = {};
  snprintf(info.name, XT_TABLE_MAXNAMELEN, "%s", kRawTablename);
  socklen_t info_size = sizeof(info);
  ASSERT_THAT(getsockopt(s_, SOL_IP, IPT_SO_GET_INFO, &info, &info_size),
              SyscallSucceeds());

  // The raw table supports PREROUTING and OUTPUT only.
  unsigned int valid_hooks = (1 << NF_IP_PRE_ROUTING) | (1 << NF_IP_LOCAL_OUT);
  EXPECT_EQ(info.valid_hooks, valid_hooks);

  // Two chain entries (PREROUTING, OUTPUT) plus one error entry.
  EXPECT_EQ(info.num_entries, 3);
  EXPECT_EQ(info.size, 2 * kEmptyStandardEntrySize + kEmptyErrorEntrySize);
  EXPECT_EQ(strcmp(info.name, kRawTablename), 0);
}

// Tests that the CT target revision 0 is recognized.
TEST(IPTablesBasic, CTTargetGetRevision) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));

  int sock;
  ASSERT_THAT(sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP),
              SyscallSucceeds());

  struct xt_get_revision rev = {};
  socklen_t rev_len = sizeof(rev);

  snprintf(rev.name, sizeof(rev.name), "CT");
  rev.revision = 0;

  // CT revision 0 should exist.
  EXPECT_THAT(
      getsockopt(sock, SOL_IP, IPT_SO_GET_REVISION_TARGET, &rev, &rev_len),
      SyscallSucceeds());
  EXPECT_EQ(rev.revision, 0);

  EXPECT_THAT(close(sock), SyscallSucceeds());
}

struct SockOptArgs {
  int sock;
  int optname;
  std::shared_ptr<char[]> optval;
  socklen_t optlen;
};

struct RequiresCapNetAdminTestParams {
  std::string test_name;
  std::function<absl::StatusOr<SockOptArgs>(int sock)> generate_sockopt_args;
};

using SockOptTestParams = std::tuple<SocketKind, RequiresCapNetAdminTestParams>;

const auto kSocketKinds = ::testing::Values(
    SimpleSocket(AF_INET, SOCK_RAW, IPPROTO_RAW),
    SimpleSocket(AF_INET, SOCK_DGRAM, 0), SimpleSocket(AF_INET, SOCK_STREAM, 0),
    // SOL_IP is also available on non-raw IPv6 sockets.
    SimpleSocket(AF_INET6, SOCK_DGRAM, 0),
    SimpleSocket(AF_INET6, SOCK_STREAM, 0));

std::string SockOptTestName(
    const ::testing::TestParamInfo<SockOptTestParams>& info) {
  const auto& [kind, params] = info.param;
  std::string name = params.test_name;
  name += kind.domain == AF_INET ? "IPv4" : "IPv6";
  if (kind.type == SOCK_RAW) {
    return name + "Raw";
  }
  if (kind.type == SOCK_DGRAM) {
    return name + "Datagram";
  }
  return name + "Stream";
}

class GetSockOptRequiresCapNetAdminTest
    : public ::testing::TestWithParam<SockOptTestParams> {};

TEST_P(GetSockOptRequiresCapNetAdminTest, Validate) {
  const auto& [kind, params] = GetParam();
  SKIP_IF(kind.type == SOCK_RAW &&
          !ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(kind.domain, kind.type, kind.protocol));
  // Linux fails with ENOENT if the kernel lacks the queried table or target
  // so skip natively in that case.
  absl::StatusOr<SockOptArgs> args_or_status =
      params.generate_sockopt_args(sock.get());
  SKIP_IF(absl::IsNotFound(args_or_status.status()) &&
          GvisorPlatform() == Platform::kNative);
  ASSERT_EQ(args_or_status.status(), absl::OkStatus());
  SockOptArgs& getsockopt_args = *args_or_status;

  // Copy the optval to a new buffer before the current process' getsockopt
  // call.
  std::unique_ptr<char[]> child_optval =
      std::make_unique<char[]>(getsockopt_args.optlen);
  std::memcpy(child_optval.get(), getsockopt_args.optval.get(),
              getsockopt_args.optlen);

  // Validate that the socket creator can successfully getsockopt.
  int ret = getsockopt(getsockopt_args.sock, SOL_IP, getsockopt_args.optname,
                       getsockopt_args.optval.get(), &getsockopt_args.optlen);
  SKIP_IF(ret == -1 && errno == ENOENT &&
          GvisorPlatform() == Platform::kNative);
  ASSERT_THAT(ret, SyscallSucceeds());

  // Validate that another process from a different user namespace cannot
  // getsockopt and fails with EPERM.
  EXPECT_THAT(
      InForkedProcess([sock_fd = sock.get(), optname = getsockopt_args.optname,
                       optval = child_optval.get(),
                       optlen = &getsockopt_args.optlen]() -> void {
        // unshare to remove the child's permissions in the parent's
        // user and network namespaces.
        TEST_CHECK_SUCCESS(syscall(SYS_unshare, CLONE_NEWUSER | CLONE_NEWNET));
        // getsockopt is async signal safe, so it's okay to call it here.
        TEST_CHECK_ERRNO(getsockopt(sock_fd, SOL_IP, optname, optval, optlen),
                         EPERM);
        if (optname == IPT_SO_GET_INFO) {
          socklen_t invalid_len = 0;
          TEST_CHECK_ERRNO(
              getsockopt(sock_fd, SOL_IP, optname, optval, &invalid_len),
              EPERM);
          invalid_len = *optlen + 1;
          TEST_CHECK_ERRNO(
              getsockopt(sock_fd, SOL_IP, optname, optval, &invalid_len),
              EPERM);
        }
      }),
      IsPosixErrorOkAndHolds(0));
}

INSTANTIATE_TEST_SUITE_P(
    GetSockOpt, GetSockOptRequiresCapNetAdminTest,
    ::testing::Combine(
        kSocketKinds,
        ::testing::ValuesIn<RequiresCapNetAdminTestParams>(
            {{.test_name = "GetInfo",
              .generate_sockopt_args =
                  [](int sock) {
                    SockOptArgs args;
                    args.sock = sock;
                    std::unique_ptr<char[]> info_buffer =
                        std::make_unique<char[]>(sizeof(ipt_getinfo));
                    ipt_getinfo* info =
                        reinterpret_cast<ipt_getinfo*>(info_buffer.get());
                    snprintf(info->name, XT_TABLE_MAXNAMELEN, "%s",
                             kNatTablename);
                    args.optname = IPT_SO_GET_INFO;
                    args.optval = std::move(info_buffer);
                    args.optlen = sizeof(ipt_getinfo);
                    return args;
                  }},
             {.test_name = "GetEntries",
              .generate_sockopt_args =
                  [](int sock) -> absl::StatusOr<SockOptArgs> {
                socklen_t get_info_optlen = sizeof(ipt_getinfo);
                ipt_getinfo get_info;
                snprintf(get_info.name, XT_TABLE_MAXNAMELEN, "%s",
                         kNatTablename);
                if (getsockopt(sock, SOL_IP, IPT_SO_GET_INFO, &get_info,
                               &get_info_optlen) != 0) {
                  return absl::ErrnoToStatus(errno, "IPT_SO_GET_INFO");
                }
                socklen_t get_entries_optlen =
                    sizeof(ipt_get_entries) + get_info.size;
                std::unique_ptr<char[]> entries_buffer =
                    std::make_unique<char[]>(get_entries_optlen);
                ipt_get_entries* entries =
                    reinterpret_cast<ipt_get_entries*>(entries_buffer.get());
                snprintf(entries->name, XT_TABLE_MAXNAMELEN, "%s",
                         kNatTablename);
                entries->size = get_info.size;
                SockOptArgs get_entries_args = {
                    .sock = sock,
                    .optname = IPT_SO_GET_ENTRIES,
                    .optval = std::move(entries_buffer),
                    .optlen = get_entries_optlen,
                };
                return get_entries_args;
              }},
             {.test_name = "GetRevisionTarget",
              .generate_sockopt_args =
                  [](int sock) {
                    std::unique_ptr<char[]> rev_buffer =
                        std::make_unique<char[]>(sizeof(xt_get_revision));
                    xt_get_revision* rev =
                        reinterpret_cast<xt_get_revision*>(rev_buffer.get());
                    snprintf(rev->name, sizeof(rev->name), "REDIRECT");
                    rev->revision = 0;
                    return SockOptArgs{
                        .sock = sock,
                        .optname = IPT_SO_GET_REVISION_TARGET,
                        .optval = std::move(rev_buffer),
                        .optlen = sizeof(xt_get_revision),
                    };
                  }},
             {.test_name = "GetRevisionMatch",
              .generate_sockopt_args =
                  [](int sock) {
                    std::unique_ptr<char[]> rev_buffer =
                        std::make_unique<char[]>(sizeof(xt_get_revision));
                    xt_get_revision* rev =
                        reinterpret_cast<xt_get_revision*>(rev_buffer.get());
                    snprintf(rev->name, sizeof(rev->name), "tcp");
                    rev->revision = 0;
                    return SockOptArgs{
                        .sock = sock,
                        .optname = IPT_SO_GET_REVISION_MATCH,
                        .optval = std::move(rev_buffer),
                        .optlen = sizeof(xt_get_revision),
                    };
                  }}})),
    SockOptTestName);

class SetSockOptRequiresCapNetAdminTest
    : public ::testing::TestWithParam<SockOptTestParams> {};

TEST_P(SetSockOptRequiresCapNetAdminTest, Validate) {
  const auto& [kind, params] = GetParam();
  SKIP_IF(kind.type == SOCK_RAW &&
          !ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(kind.domain, kind.type, kind.protocol));
  absl::StatusOr<SockOptArgs> args_or_status =
      params.generate_sockopt_args(sock.get());
  ASSERT_EQ(args_or_status.status(), absl::OkStatus());
  SockOptArgs& setsockopt_args = *args_or_status;

  // The socket creator passes the permission check, but the replacement
  // lacks table entries and is invalid.
  ASSERT_THAT(setsockopt(setsockopt_args.sock, /*level=*/SOL_IP,
                         setsockopt_args.optname, setsockopt_args.optval.get(),
                         setsockopt_args.optlen),
              SyscallFailsWithErrno(EINVAL));

  // Validate that another process from a different user namespace cannot
  // setsockopt and fails with EPERM.
  EXPECT_THAT(
      // Not using a copy of optval since the setsockopt accepts a const pointer
      // and so it shouldn't have modified the optval in the previous call.
      InForkedProcess([sock_fd = sock.get(), optname = setsockopt_args.optname,
                       optval = setsockopt_args.optval.get(),
                       optlen = &setsockopt_args.optlen]() {
        // unshare to remove the child's permissions in the parent's
        // user and network namespaces.
        TEST_CHECK_SUCCESS(syscall(SYS_unshare, CLONE_NEWUSER | CLONE_NEWNET));
        // setsockopt is async signal safe, so it's okay to call it here.
        TEST_CHECK_ERRNO(
            setsockopt(sock_fd, /*level=*/SOL_IP, optname, optval, *optlen),
            EPERM);
      }),
      IsPosixErrorOkAndHolds(0));
}

INSTANTIATE_TEST_SUITE_P(
    SetSockOpt, SetSockOptRequiresCapNetAdminTest,
    ::testing::Combine(
        kSocketKinds,
        ::testing::ValuesIn<RequiresCapNetAdminTestParams>(
            {{.test_name = "SetReplace",
              .generate_sockopt_args =
                  [](int sock) {
                    SockOptArgs args;
                    args.sock = sock;
                    std::unique_ptr<char[]> replace_buffer =
                        std::make_unique<char[]>(sizeof(ipt_replace));
                    ipt_replace* replace =
                        reinterpret_cast<ipt_replace*>(replace_buffer.get());
                    snprintf(replace->name, sizeof(replace->name), "%s",
                             kNatTablename);
                    args.optname = IPT_SO_SET_REPLACE;
                    args.optval = std::move(replace_buffer);
                    args.optlen = sizeof(ipt_replace);
                    return args;
                  }}})),
    SockOptTestName);

// Creates an iptables replace payload for the "filter" table where a built-in
// hook entry point (LOCAL_IN) points directly to a user-defined chain header
// (an XT_ERROR_TARGET whose errorname is a custom chain name, "my_chain").
std::vector<char> MakeUserChainTargetReplacePayload() {
  return MakeUserChainTargetReplacePayload4();
}

TEST(IPTablesBasic, UserChainTargetCrash) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_RAW, IPPROTO_RAW));
  std::vector<char> replace = MakeUserChainTargetReplacePayload();
  EXPECT_THAT(
      setsockopt(sock.get(), SOL_IP, IPT_SO_SET_REPLACE, replace.data(),
                 replace.size()),
      AnyOf(SyscallFailsWithErrno(EINVAL), SyscallFailsWithErrno(ENOPROTOOPT)));
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
