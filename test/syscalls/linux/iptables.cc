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
#include <linux/capability.h>
#include <linux/netfilter.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv4/ipt_REJECT.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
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
constexpr char kFilterTablename[] = "filter";
constexpr size_t kEmptyStandardEntrySize =
    sizeof(struct ipt_entry) + sizeof(struct ipt_standard_target);
constexpr size_t kEmptyErrorEntrySize =
    sizeof(struct ipt_entry) + sizeof(struct ipt_error_target);

// Mirrors struct ipt_reject_target in
// <linux/netfilter_ipv4/ipt_REJECT.h>: an xt_entry_target followed by the
// ICMP type to return in reject_with.
struct ipt_reject_target {
  struct xt_entry_target target;
  // ICMP type to return.
  enum ipt_reject_with reject_with;
};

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

// Tests that a TCP SYN to a listening loopback socket that is rejected by
// an iptables REJECT rule with an ICMP port-unreachable error causes the
// in-progress connect() to fail with ECONNREFUSED, rather than succeeding
// (the port is listening) or hanging in SYN-SENT awaiting a response that
// will never arrive. In other words, the ICMP error quoting the SYN must be
// delivered to the connecting TCP socket. The connect attempt runs in a
// child process with a timeout so that if the ICMP error is not delivered,
// this test fails promptly instead of blocking until the TCP SYN timeout.
TEST_F(IPTablesTest, RejectTCPConnectLoopback) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_RAW)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  // A listening loopback socket: without the REJECT rule below, connecting
  // to it would succeed, so a refusal can only come from the rule (and the
  // ICMP error it generates), not from a closed port.
  FileDescriptor server =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, 0));
  struct sockaddr_in server_addr = {};
  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  server_addr.sin_port = htons(0);
  ASSERT_THAT(bind(server.get(),
                   reinterpret_cast<struct sockaddr*>(&server_addr),
                   sizeof(server_addr)),
              SyscallSucceeds());
  ASSERT_THAT(listen(server.get(), 1), SyscallSucceeds());
  socklen_t server_addr_len = sizeof(server_addr);
  ASSERT_THAT(getsockname(server.get(),
                          reinterpret_cast<struct sockaddr*>(&server_addr),
                          &server_addr_len),
              SyscallSucceeds());
  ASSERT_NE(ntohs(server_addr.sin_port), 0);

  // Save the current filter table so that it can be restored below.
  struct ipt_getinfo info = {};
  snprintf(info.name, XT_TABLE_MAXNAMELEN, "%s", kFilterTablename);
  socklen_t info_size = sizeof(info);
  ASSERT_THAT(getsockopt(s_, SOL_IP, IPT_SO_GET_INFO, &info, &info_size),
              SyscallSucceeds());
  ASSERT_TRUE(info.valid_hooks & (1u << NF_IP_LOCAL_OUT));

  socklen_t orig_sz = sizeof(struct ipt_get_entries) + info.size;
  std::unique_ptr<char[]> orig_buf(new char[orig_sz]());
  struct ipt_get_entries* orig =
      reinterpret_cast<struct ipt_get_entries*>(orig_buf.get());
  snprintf(orig->name, XT_TABLE_MAXNAMELEN, "%s", kFilterTablename);
  orig->size = info.size;
  ASSERT_THAT(getsockopt(s_, SOL_IP, IPT_SO_GET_ENTRIES, orig, &orig_sz),
              SyscallSucceeds());

  // Build a replacement filter table with two inserted entries: a jump at
  // the head of the INPUT chain to a user chain appended after the original
  // entries, and a REJECT entry at the head of the OUTPUT chain. Inserting
  // these entries shifts later entries, so jump verdicts and hook/underflow
  // offsets are relocated below.
  const unsigned int jump_entry_size = kEmptyStandardEntrySize;
  const unsigned int reject_entry_size =
      sizeof(struct ipt_entry) + sizeof(struct ipt_reject_target);
  // Five entries are added: the jump, the REJECT entry, and the seeded
  // user chain, which is a header, an unconditional RETURN rule, and the
  // ERROR terminator that ends the table.
  const unsigned int new_entries_size =
      info.size + jump_entry_size + reject_entry_size +
      2 * kEmptyErrorEntrySize + kEmptyStandardEntrySize;
  const unsigned int new_num_entries = info.num_entries + 5;
  const size_t buf_sz = sizeof(struct ipt_replace) + new_entries_size;
  std::unique_ptr<char[]> buf(new char[buf_sz]());
  struct ipt_replace* repl =
      reinterpret_cast<struct ipt_replace*>(buf.get());
  snprintf(repl->name, sizeof(repl->name), "%s", kFilterTablename);
  repl->valid_hooks = info.valid_hooks;
  repl->num_entries = new_num_entries;
  repl->size = new_entries_size;
  // The counters returned are those of the table being replaced.
  repl->num_counters = info.num_entries;
  std::unique_ptr<struct xt_counters[]> ctrs(
      new struct xt_counters[info.num_entries]());
  repl->counters = ctrs.get();

  const unsigned int input_offset = info.hook_entry[NF_IP_LOCAL_IN];
  const unsigned int output_offset = info.hook_entry[NF_IP_LOCAL_OUT];
  ASSERT_LT(input_offset, output_offset);
  ASSERT_LE(output_offset, info.size);
  char* dst = reinterpret_cast<char*>(repl->entries);
  const char* orig_entries = reinterpret_cast<const char*>(orig->entrytable);
  memcpy(dst, orig_entries, input_offset);
  memcpy(dst + input_offset + jump_entry_size, orig_entries + input_offset,
         output_offset - input_offset);
  memcpy(dst + output_offset + jump_entry_size + reject_entry_size,
         orig_entries + output_offset, info.size - output_offset);

  // Reject TCP traffic destined to loopback with ICMP port-unreachable.
  // This matches the SYN sent by connect() below before it can reach the
  // listening socket, and generates an ICMP error quoting that SYN.
  struct ipt_entry* reject_entry =
      reinterpret_cast<struct ipt_entry*>(
        dst + output_offset + jump_entry_size);
  memset(reject_entry, 0, reject_entry_size);
  reject_entry->ip.dst.s_addr = htonl(INADDR_LOOPBACK);
  reject_entry->ip.dmsk.s_addr = htonl(0xffffffffu);
  reject_entry->ip.proto = IPPROTO_TCP;
  reject_entry->target_offset = sizeof(struct ipt_entry);
  reject_entry->next_offset = reject_entry_size;
  struct ipt_reject_target* target =
      reinterpret_cast<struct ipt_reject_target*>(reject_entry->elems);
  target->target.u.user.target_size = sizeof(*target);
  snprintf(target->target.u.user.name, sizeof(target->target.u.user.name),
           "%s", "REJECT");
  target->target.u.user.revision = 0;
  target->reject_with = IPT_ICMP_PORT_UNREACHABLE;

  // Insert a jump as the new head of the INPUT chain. The INPUT policy
  // entry, which is also the underflow, stays in place after it. A jump
  // verdict is the offset of the first rule inside the user chain,
  // written in the original table's offsets as if the chain followed the
  // original entries, so the relocation loop must move it past both
  // inserted entries.
  struct ipt_entry* jump_entry =
      reinterpret_cast<struct ipt_entry*>(dst + input_offset);
  memset(jump_entry, 0, jump_entry_size);
  jump_entry->target_offset = sizeof(struct ipt_entry);
  jump_entry->next_offset = jump_entry_size;
  struct ipt_standard_target* jump_target =
      reinterpret_cast<struct ipt_standard_target*>(jump_entry->elems);
  jump_target->target.u.user.target_size = sizeof(*jump_target);
  jump_target->verdict = static_cast<int>(info.size + kEmptyErrorEntrySize);

  // The user chain is a header that names it, an unconditional RETURN
  // that hands the packet back to the INPUT chain, and the ERROR
  // terminator that ends the table.
  const unsigned int chain_offset =
      info.size + jump_entry_size + reject_entry_size;
  struct ipt_entry* chain_header =
      reinterpret_cast<struct ipt_entry*>(dst + chain_offset);
  memset(chain_header, 0, kEmptyErrorEntrySize);
  chain_header->target_offset = sizeof(struct ipt_entry);
  chain_header->next_offset = kEmptyErrorEntrySize;
  struct ipt_error_target* chain_header_target =
      reinterpret_cast<struct ipt_error_target*>(chain_header->elems);
  chain_header_target->target.u.user.target_size =
      sizeof(*chain_header_target);
  snprintf(chain_header_target->target.u.user.name,
           sizeof(chain_header_target->target.u.user.name), "%s",
           kErrorTarget);
  snprintf(chain_header_target->errorname,
           sizeof(chain_header_target->errorname), "%s", "seedjump");

  struct ipt_entry* chain_entry = reinterpret_cast<struct ipt_entry*>(
      dst + chain_offset + kEmptyErrorEntrySize);
  memset(chain_entry, 0, kEmptyStandardEntrySize);
  chain_entry->target_offset = sizeof(struct ipt_entry);
  chain_entry->next_offset = kEmptyStandardEntrySize;
  struct ipt_standard_target* chain_target =
      reinterpret_cast<struct ipt_standard_target*>(chain_entry->elems);
  chain_target->target.u.user.target_size = sizeof(*chain_target);
  // RETURN is the standard target with Linux's XT_RETURN verdict.
  constexpr int kReturnVerdict = -NF_REPEAT - 1;
  chain_target->verdict = kReturnVerdict;

  // Append a trailing ERROR terminator entry. This mirrors runsc's
  // marshalled terminal error so the table ends with a genuine sentinel.
  struct ipt_entry* terminator_entry = reinterpret_cast<struct ipt_entry*>(
      dst + chain_offset + kEmptyErrorEntrySize + kEmptyStandardEntrySize);
  memset(terminator_entry, 0, kEmptyErrorEntrySize);
  terminator_entry->target_offset = sizeof(struct ipt_entry);
  terminator_entry->next_offset = kEmptyErrorEntrySize;
  struct ipt_error_target* terminator_target =
      reinterpret_cast<struct ipt_error_target*>(terminator_entry->elems);
  terminator_target->target.u.user.target_size = sizeof(*terminator_target);
  snprintf(terminator_target->target.u.user.name,
           sizeof(terminator_target->target.u.user.name), "%s",
           kErrorTarget);
  snprintf(terminator_target->errorname,
           sizeof(terminator_target->errorname), "%s", kErrorTarget);

  // Standard targets hold absolute table offsets for jump verdicts. An
  // offset in the original table moves past each entry inserted at or
  // before it, exactly like the entry it points to.
  for (unsigned int off = 0; off < new_entries_size;) {
    struct ipt_entry* e = reinterpret_cast<struct ipt_entry*>(dst + off);
    ASSERT_GT(e->next_offset, 0);
    struct xt_entry_target* t = reinterpret_cast<struct xt_entry_target*>(
        reinterpret_cast<char*>(e) + e->target_offset);
    if (t->u.user.name[0] == '\0') {
      struct ipt_standard_target* standard_target =
          reinterpret_cast<struct ipt_standard_target*>(t);
      if (standard_target->verdict > 0) {
        unsigned int target =
            static_cast<unsigned int>(standard_target->verdict);
        standard_target->verdict = static_cast<int>(
            target + (target >= input_offset ? jump_entry_size : 0) +
            (target >= output_offset ? reject_entry_size : 0));
      }
    }
    off += e->next_offset;
  }

  for (int h = 0; h < NF_IP_NUMHOOKS; h++) {
    if (!(info.valid_hooks & (1u << h))) {
      continue;
    }
    // Each inserted entry is the new head of its chain, so that chain's
    // hook entry keeps its offset while later hook entries shift. An
    // underflow shifts past every entry inserted at or before it, which
    // includes an entry inserted at the head of its chain.
    repl->hook_entry[h] =
        info.hook_entry[h] +
        (info.hook_entry[h] > input_offset ? jump_entry_size : 0) +
        (info.hook_entry[h] > output_offset ? reject_entry_size : 0);
    repl->underflow[h] =
        info.underflow[h] +
        (info.underflow[h] >= input_offset ? jump_entry_size : 0) +
        (info.underflow[h] >= output_offset ? reject_entry_size : 0);
  }

  ASSERT_THAT(setsockopt(s_, SOL_IP, IPT_SO_SET_REPLACE, repl, buf_sz),
              SyscallSucceeds());

  // From this point on use EXPECT rather than ASSERT so that the original
  // filter table is always restored below.
  //
  // The child reports the outcome of its connect() through its exit code:
  // 0 if connect somehow succeeded, otherwise the errno it failed with
  // (ECONNREFUSED and ETIMEDOUT are both < 126). The parent bounds the wait
  // so that a connect() that hangs awaiting a response to the rejected SYN
  // fails promptly instead of blocking this test indefinitely.
  int connect_errno = ETIMEDOUT;
  pid_t pid = fork();
  EXPECT_NE(pid, -1) << "fork failed with errno " << errno;
  if (pid == 0) {
    int client = socket(AF_INET, SOCK_STREAM, 0);
    if (client < 0) {
      _exit(126);
    }
    struct sockaddr_in dest = {};
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dest.sin_port = server_addr.sin_port;
    if (connect(client, reinterpret_cast<struct sockaddr*>(&dest),
                sizeof(dest)) == 0) {
      _exit(0);
    }
    int err = errno;
    _exit(err < 126 ? err : 126);
  }
  if (pid > 0) {
    bool reaped = false;
    int status = 0;
    // Wait up to 10 seconds on the monotonic clock for the child.
    struct timespec start = {};
    clock_gettime(CLOCK_MONOTONIC, &start);
    while (!reaped) {
      pid_t w = waitpid(pid, &status, WNOHANG);
      if (w == pid) {
        reaped = true;
        break;
      }
      if (w == -1 && errno != EINTR) {
        EXPECT_EQ(w, pid) << "waitpid failed with errno " << errno;
        break;
      }
      struct timespec now = {};
      clock_gettime(CLOCK_MONOTONIC, &now);
      long elapsed_ms = (now.tv_sec - start.tv_sec) * 1000 +
                        (now.tv_nsec - start.tv_nsec) / 1000000;
      if (elapsed_ms >= 10000) {
        break;
      }
      poll(nullptr, 0, 50);
    }
    if (!reaped) {
      ADD_FAILURE()
          << "connect() to a REJECTed loopback TCP port did not return "
             "within 10 seconds; the ICMP port-unreachable error was not "
             "delivered to the connecting socket";
      kill(pid, SIGKILL);
      bool killed = false;
      // SIGKILL may not unwind a Sentry lock, so the reap is bounded.
      for (int i = 0; i < 20 && !killed; i++) {
        if (waitpid(pid, &status, WNOHANG) == pid) {
          killed = true;
        } else {
          poll(nullptr, 0, 50);
        }
      }
      if (!killed) {
        ADD_FAILURE() << "connect() child did not exit within 1 second of "
                      "SIGKILL; a Sentry-side deadlock in connect() is "
                      "holding it, and the child is left unreaped so the "
                      "filter table is still restored";
      }
    } else if (WIFEXITED(status)) {
      connect_errno = WEXITSTATUS(status);
    } else {
      ADD_FAILURE() << "connect() child terminated by a signal";
    }
  }

  // Verify the installed table as the kernel reports it; the reported
  // layout is the kernel's own because runsc rebuilds the entries from
  // its rules, so read the real size and hook offsets from
  // IPT_SO_GET_INFO rather than assuming the buffer passed to
  // setsockopt came back.
  struct ipt_getinfo new_info = {};
  snprintf(new_info.name, XT_TABLE_MAXNAMELEN, "%s", kFilterTablename);
  socklen_t new_info_sz = sizeof(new_info);
  EXPECT_THAT(getsockopt(s_, SOL_IP, IPT_SO_GET_INFO, &new_info, &new_info_sz),
              SyscallSucceeds());
  EXPECT_EQ(new_info.num_entries, new_num_entries);

  socklen_t new_sz = sizeof(struct ipt_get_entries) + new_info.size;
  std::unique_ptr<char[]> new_buf(new char[new_sz]());
  struct ipt_get_entries* repl_entries =
      reinterpret_cast<struct ipt_get_entries*>(new_buf.get());
  snprintf(repl_entries->name, XT_TABLE_MAXNAMELEN, "%s", kFilterTablename);
  repl_entries->size = new_info.size;
  EXPECT_THAT(
      getsockopt(s_, SOL_IP, IPT_SO_GET_ENTRIES, repl_entries, &new_sz),
      SyscallSucceeds());

  // Fields are copied out instead of being read through pointers into the
  // buffer, so the walk does not depend on the alignment of the reported
  // entries.
  const char* entries_start =
      reinterpret_cast<const char*>(repl_entries->entrytable);
  int jump_verdict = -1;
  bool saw_reject = false;
  bool saw_chain = false;
  bool saw_return = false;
  unsigned int chain_rule_offset = 0;
  for (unsigned int off = 0; off < new_info.size;) {
    struct ipt_entry e = {};
    memcpy(&e, entries_start + off, sizeof(e));
    EXPECT_GT(e.next_offset, 0);
    if (e.next_offset == 0) {
      break;
    }
    struct xt_entry_target t = {};
    memcpy(&t, entries_start + off + e.target_offset, sizeof(t));
    if (off == new_info.hook_entry[NF_IP_LOCAL_IN]) {
      EXPECT_EQ(strcmp(t.u.user.name, ""), 0);
      struct ipt_standard_target standard;
      memcpy(&standard, entries_start + off + e.target_offset,
             sizeof(standard));
      EXPECT_GT(standard.verdict, 0);
      jump_verdict = standard.verdict;
    }
    if (off == new_info.hook_entry[NF_IP_LOCAL_OUT]) {
      EXPECT_EQ(strcmp(t.u.user.name, "REJECT"), 0);
      saw_reject = true;
    }
    if (strcmp(t.u.user.name, kErrorTarget) == 0) {
      struct xt_error_target error;
      memcpy(&error, entries_start + off + e.target_offset, sizeof(error));
      if (strcmp(error.errorname, "seedjump") == 0) {
        // A jump verdict is the offset of the first rule inside the chain.
        chain_rule_offset = off + e.next_offset;
        saw_chain = true;
      }
    }
    if (saw_chain && off == chain_rule_offset) {
      EXPECT_EQ(strcmp(t.u.user.name, ""), 0);
      struct ipt_standard_target standard;
      memcpy(&standard, entries_start + off + e.target_offset,
             sizeof(standard));
      EXPECT_EQ(standard.verdict, kReturnVerdict);
      saw_return = true;
    }
    off += e.next_offset;
  }
  EXPECT_TRUE(saw_reject)
      << "OUTPUT chain should start with the REJECT rule";
  EXPECT_TRUE(saw_chain) << "the seeded chain header is missing";
  EXPECT_TRUE(saw_return) << "the seeded chain's rule should be RETURN";
  EXPECT_GT(jump_verdict, 0);
  EXPECT_EQ(jump_verdict, static_cast<int>(chain_rule_offset))
      << "INPUT head should jump to the first rule of the seeded chain";

  // Prove that a packet the REJECT rule does not match still reaches its
  // destination through the seeded jump; LOCAL_IN jumps to the user
  // chain, whose RETURN rule hands the packet back to the INPUT chain and
  // on to the receiver; a verdict that points anywhere else in the chain
  // ends the packet at the chain's error target instead.
  int udp_recv = socket(AF_INET, SOCK_DGRAM, 0);
  EXPECT_GE(udp_recv, 0);
  int udp_send = socket(AF_INET, SOCK_DGRAM, 0);
  EXPECT_GE(udp_send, 0);

  struct sockaddr_in udp_addr = {};
  udp_addr.sin_family = AF_INET;
  udp_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  udp_addr.sin_port = htons(0);
  socklen_t udp_len = sizeof(udp_addr);
  if (udp_recv >= 0) {
    EXPECT_THAT(
        bind(udp_recv, reinterpret_cast<struct sockaddr*>(&udp_addr),
             sizeof(udp_addr)),
        SyscallSucceeds());
    EXPECT_THAT(getsockname(udp_recv,
                            reinterpret_cast<struct sockaddr*>(&udp_addr),
                            &udp_len),
                SyscallSucceeds());
  }
  EXPECT_NE(ntohs(udp_addr.sin_port), 0);

  const char udp_msg[] = "seed";
  char udp_buf[64] = {};
  if (udp_recv >= 0 && udp_send >= 0) {
    EXPECT_GE(sendto(udp_send, udp_msg, sizeof(udp_msg) - 1, 0,
                     reinterpret_cast<struct sockaddr*>(&udp_addr),
                     sizeof(udp_addr)),
              static_cast<ssize_t>(sizeof(udp_msg) - 1));
    struct pollfd pfd = {};
    pfd.fd = udp_recv;
    pfd.events = POLLIN;
    EXPECT_EQ(poll(&pfd, 1, 5000), 1)
        << "UDP packet did not traverse the seeded jump to the receiver";
    if (pfd.revents & POLLIN) {
      ssize_t received = recv(udp_recv, udp_buf, sizeof(udp_buf) - 1, 0);
      EXPECT_GE(received, static_cast<ssize_t>(0));
      EXPECT_EQ(received, static_cast<ssize_t>(sizeof(udp_msg) - 1));
      EXPECT_EQ(memcmp(udp_buf, "seed", sizeof(udp_msg) - 1), 0);
    }
  }
  if (udp_recv >= 0) {
    EXPECT_THAT(close(udp_recv), SyscallSucceeds());
  }
  if (udp_send >= 0) {
    EXPECT_THAT(close(udp_send), SyscallSucceeds());
  }

  // Restore the original filter table to avoid side effects on other tests.
  size_t restore_sz = sizeof(struct ipt_replace) + info.size;
  std::unique_ptr<char[]> restore_buf(new char[restore_sz]());
  struct ipt_replace* restore =
      reinterpret_cast<struct ipt_replace*>(restore_buf.get());
  snprintf(restore->name, sizeof(restore->name), "%s", kFilterTablename);
  restore->valid_hooks = info.valid_hooks;
  restore->num_entries = info.num_entries;
  restore->size = info.size;
  restore->num_counters = new_num_entries;
  std::unique_ptr<struct xt_counters[]> rctrs(
      new struct xt_counters[new_num_entries]());
  restore->counters = rctrs.get();
  memcpy(restore->hook_entry, info.hook_entry, sizeof(info.hook_entry));
  memcpy(restore->underflow, info.underflow, sizeof(info.underflow));
  memcpy(restore->entries, reinterpret_cast<char*>(orig->entrytable),
         info.size);
  EXPECT_THAT(setsockopt(s_, SOL_IP, IPT_SO_SET_REPLACE, restore, restore_sz),
              SyscallSucceeds());

  EXPECT_EQ(connect_errno, ECONNREFUSED)
      << "connect() to a loopback TCP port rejected with an ICMP "
         "port-unreachable error should fail with ECONNREFUSED";
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
