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

#include "test/syscalls/linux/iptables_util.h"

// Netfilter headers require <netinet/in.h> to precede them.
// clang-format off
#include <netinet/in.h>
// clang-format on

#include <linux/netfilter.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <vector>

#include "test/syscalls/linux/iptables.h"
#include "test/util/posix_error.h"

namespace gvisor {
namespace testing {

namespace {

template <typename ReplaceType, typename EntryType>
std::vector<char> MakeUserChainTargetReplacePayloadImpl(int local_in_hook,
                                                        int forward_hook,
                                                        int local_out_hook) {
  const size_t kEmptyErrorEntrySize =
      sizeof(EntryType) + sizeof(struct xt_error_target);
  const size_t kEmptyStandardEntrySize =
      sizeof(EntryType) + sizeof(struct xt_standard_target);

  const size_t num_entries = 4;
  const size_t total_entries_size =
      2 * kEmptyErrorEntrySize + 2 * kEmptyStandardEntrySize;
  const size_t replace_size = sizeof(ReplaceType) + total_entries_size;
  std::vector<char> buf(replace_size, 0);

  ReplaceType* repl = reinterpret_cast<ReplaceType*>(buf.data());
  snprintf(repl->name, sizeof(repl->name), "filter");
  repl->valid_hooks =
      (1 << local_in_hook) | (1 << forward_hook) | (1 << local_out_hook);
  repl->num_entries = num_entries;
  repl->size = total_entries_size;
  repl->num_counters = num_entries;

  // Both LOCAL_IN and LOCAL_OUT hook entries point to Entry 0
  // (UserChainTarget). Their underflows point to Entry 1 (ACCEPT).
  repl->hook_entry[local_in_hook] = 0;
  repl->underflow[local_in_hook] = kEmptyErrorEntrySize;

  repl->hook_entry[local_out_hook] = 0;
  repl->underflow[local_out_hook] = kEmptyErrorEntrySize;

  repl->hook_entry[forward_hook] = kEmptyErrorEntrySize;
  repl->underflow[forward_hook] = kEmptyErrorEntrySize;

  char* dst = buf.data() + sizeof(ReplaceType);
  size_t offset = 0;

  // Entry 0 (LOCAL_IN hook): An XT_ERROR_TARGET with errorname = "my_chain"
  // (which is parsed by gVisor as a UserChainTarget).
  {
    EntryType* e = reinterpret_cast<EntryType*>(dst + offset);
    e->target_offset = sizeof(EntryType);
    e->next_offset = kEmptyErrorEntrySize;
    struct xt_error_target* t =
        reinterpret_cast<struct xt_error_target*>(e->elems);
    t->target.u.user.target_size = sizeof(*t);
    snprintf(t->target.u.user.name, sizeof(t->target.u.user.name), "ERROR");
    snprintf(t->errorname, sizeof(t->errorname), "my_chain");
    offset += e->next_offset;
  }

  // Entry 1 (FORWARD hook): Standard ACCEPT target.
  {
    EntryType* e = reinterpret_cast<EntryType*>(dst + offset);
    e->target_offset = sizeof(EntryType);
    e->next_offset = kEmptyStandardEntrySize;
    struct xt_standard_target* t =
        reinterpret_cast<struct xt_standard_target*>(e->elems);
    t->target.u.user.target_size = sizeof(*t);
    t->verdict = -NF_ACCEPT - 1;
    offset += e->next_offset;
  }

  // Entry 2 (LOCAL_OUT hook): Standard ACCEPT target.
  {
    EntryType* e = reinterpret_cast<EntryType*>(dst + offset);
    e->target_offset = sizeof(EntryType);
    e->next_offset = kEmptyStandardEntrySize;
    struct xt_standard_target* t =
        reinterpret_cast<struct xt_standard_target*>(e->elems);
    t->target.u.user.target_size = sizeof(*t);
    t->verdict = -NF_ACCEPT - 1;
    offset += e->next_offset;
  }

  // Entry 3 (Final error entry): Mandatory table end sentinel ("ERROR").
  {
    EntryType* e = reinterpret_cast<EntryType*>(dst + offset);
    e->target_offset = sizeof(EntryType);
    e->next_offset = kEmptyErrorEntrySize;
    struct xt_error_target* t =
        reinterpret_cast<struct xt_error_target*>(e->elems);
    t->target.u.user.target_size = sizeof(*t);
    snprintf(t->target.u.user.name, sizeof(t->target.u.user.name), "ERROR");
    snprintf(t->errorname, sizeof(t->errorname), "ERROR");
    offset += e->next_offset;
  }

  return buf;
}

}  // namespace

std::vector<char> MakeUserChainTargetReplacePayload4() {
  return MakeUserChainTargetReplacePayloadImpl<struct ipt_replace,
                                               struct ipt_entry>(
      NF_IP_LOCAL_IN, NF_IP_FORWARD, NF_IP_LOCAL_OUT);
}

std::vector<char> MakeUserChainTargetReplacePayload6() {
  return MakeUserChainTargetReplacePayloadImpl<struct ip6t_replace,
                                               struct ip6t_entry>(
      NF_IP6_LOCAL_IN, NF_IP6_FORWARD, NF_IP6_LOCAL_OUT);
}

PosixErrorOr<std::vector<char>> NatRuleRoundTrip(
    int sock, int level, int hook, const std::vector<char>& rule) {
  // This function handles entries as opaque bytes, and the headers before them
  // are the same for iptables and ip6tables.
  static_assert(sizeof(struct ipt_replace) == sizeof(struct ip6t_replace));
  static_assert(sizeof(struct ipt_get_entries) ==
                sizeof(struct ip6t_get_entries));
  static_assert(static_cast<int>(IPT_SO_GET_INFO) ==
                static_cast<int>(IP6T_SO_GET_INFO));
  static_assert(static_cast<int>(IPT_SO_GET_ENTRIES) ==
                static_cast<int>(IP6T_SO_GET_ENTRIES));
  static_assert(static_cast<int>(IPT_SO_SET_REPLACE) ==
                static_cast<int>(IP6T_SO_SET_REPLACE));

  auto get_info = [&]() -> PosixErrorOr<struct ipt_getinfo> {
    struct ipt_getinfo info = {};
    snprintf(info.name, sizeof(info.name), "nat");
    socklen_t len = sizeof(info);
    if (getsockopt(sock, level, IPT_SO_GET_INFO, &info, &len) < 0) {
      return PosixError(errno, "getsockopt(IPT_SO_GET_INFO)");
    }
    return info;
  };
  auto get_entries = [&](unsigned int size) -> PosixErrorOr<std::vector<char>> {
    std::vector<char> buf(sizeof(struct ipt_get_entries) + size);
    auto* get = reinterpret_cast<struct ipt_get_entries*>(buf.data());
    snprintf(get->name, sizeof(get->name), "nat");
    get->size = size;
    socklen_t len = buf.size();
    if (getsockopt(sock, level, IPT_SO_GET_ENTRIES, buf.data(), &len) < 0) {
      return PosixError(errno, "getsockopt(IPT_SO_GET_ENTRIES)");
    }
    return std::vector<char>(buf.begin() + sizeof(struct ipt_get_entries),
                             buf.end());
  };
  // Installs `entries` with the layout in `info`. `old_num_entries` is the
  // number of entries in the table that is replaced.
  auto replace = [&](const struct ipt_getinfo& info,
                     const std::vector<char>& entries,
                     unsigned int old_num_entries) -> PosixError {
    std::vector<char> buf(sizeof(struct ipt_replace) + entries.size());
    std::vector<struct xt_counters> counters(old_num_entries);
    auto* repl = reinterpret_cast<struct ipt_replace*>(buf.data());
    snprintf(repl->name, sizeof(repl->name), "nat");
    repl->valid_hooks = info.valid_hooks;
    repl->num_entries = info.num_entries;
    repl->size = entries.size();
    memcpy(repl->hook_entry, info.hook_entry, sizeof(repl->hook_entry));
    memcpy(repl->underflow, info.underflow, sizeof(repl->underflow));
    repl->num_counters = old_num_entries;
    repl->counters = counters.data();
    memcpy(buf.data() + sizeof(struct ipt_replace), entries.data(),
           entries.size());
    if (setsockopt(sock, level, IPT_SO_SET_REPLACE, buf.data(), buf.size()) <
        0) {
      return PosixError(errno, "setsockopt(IPT_SO_SET_REPLACE)");
    }
    return NoError();
  };

  ASSIGN_OR_RETURN_ERRNO(const struct ipt_getinfo orig_info, get_info());
  ASSIGN_OR_RETURN_ERRNO(const std::vector<char> orig_entries,
                         get_entries(orig_info.size));

  const unsigned int offset = orig_info.hook_entry[hook];
  struct ipt_getinfo new_info = orig_info;
  new_info.num_entries++;
  for (int h = 0; h < NF_IP_NUMHOOKS; h++) {
    if (!(orig_info.valid_hooks & (1 << h))) {
      continue;
    }
    if (orig_info.hook_entry[h] > offset) {
      new_info.hook_entry[h] += rule.size();
    }
    if (orig_info.underflow[h] >= offset) {
      new_info.underflow[h] += rule.size();
    }
  }
  std::vector<char> new_entries = orig_entries;
  new_entries.insert(new_entries.begin() + offset, rule.begin(), rule.end());
  PosixError err = replace(new_info, new_entries, orig_info.num_entries);
  RETURN_IF_ERRNO(err);

  auto read_back = [&]() -> PosixErrorOr<std::vector<char>> {
    ASSIGN_OR_RETURN_ERRNO(const struct ipt_getinfo info, get_info());
    ASSIGN_OR_RETURN_ERRNO(const std::vector<char> entries,
                           get_entries(info.size));
    const size_t start = info.hook_entry[hook];
    if (start + rule.size() > entries.size()) {
      return PosixError(EINVAL, "table is too small for the inserted rule");
    }
    return std::vector<char>(entries.begin() + start,
                             entries.begin() + start + rule.size());
  };
  PosixErrorOr<std::vector<char>> got = read_back();
  err = replace(orig_info, orig_entries, new_info.num_entries);
  RETURN_IF_ERRNO(err);
  return got;
}

}  // namespace testing
}  // namespace gvisor
