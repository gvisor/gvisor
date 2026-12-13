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

#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/bpf_common.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <initializer_list>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/cgroup_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/memory_util.h"
#include "test/util/mount_util.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/temp_path.h"
#include "test/util/temp_umask.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

constexpr uint32_t kBpfCgroupMaxProgs = 64;
constexpr uint32_t kBpfComplexityLimitInsns = 1000000;

struct BpfAttrProgLoad {
  uint32_t prog_type;
  uint32_t insn_cnt;
  uint64_t insns;
  uint64_t license;
  uint32_t log_level;
  uint32_t log_size;
  uint64_t log_buf;
  uint32_t kern_version;
  uint32_t prog_flags;
  char prog_name[BPF_OBJ_NAME_LEN];
  uint32_t prog_ifindex;
  uint32_t expected_attach_type;
  uint32_t prog_btf_fd;
  uint32_t func_info_rec_size;
  uint64_t func_info;
  uint32_t func_info_cnt;
  uint32_t line_info_rec_size;
  uint64_t line_info;
  uint32_t line_info_cnt;
  uint32_t attach_btf_id;
  uint32_t core_relo_cnt;
  uint64_t fd_array;
  uint64_t core_relos;
  uint32_t core_relo_rec_size;
  uint32_t log_true_size;
  int32_t prog_token_fd;
  uint32_t fd_array_cnt;
  uint64_t signature;
  uint32_t signature_size;
  int32_t keyring_id;
};
static_assert(sizeof(BpfAttrProgLoad) == 168, "bad BPF_PROG_LOAD attr layout");

struct BpfAttrProgAttach {
  uint32_t target_fd;
  uint32_t attach_bpf_fd;
  uint32_t attach_type;
  uint32_t attach_flags;
  uint32_t replace_bpf_fd;
  uint32_t relative_fd;
  uint64_t expected_revision;
};
static_assert(sizeof(BpfAttrProgAttach) == 32,
              "bad BPF_PROG_ATTACH attr layout");

struct BpfAttrProgQuery {
  uint32_t target_fd;
  uint32_t attach_type;
  uint32_t query_flags;
  uint32_t attach_flags;
  uint64_t prog_ids;
  uint32_t prog_cnt;
  uint32_t pad;
  uint64_t prog_attach_flags;
  uint64_t link_ids;
  uint64_t link_attach_flags;
  uint64_t revision;
};
static_assert(sizeof(BpfAttrProgQuery) == 64, "bad BPF_PROG_QUERY attr layout");

// The largest member of union bpf_attr is the size of the union itself.
constexpr size_t kBpfAttrSize =
    std::max({sizeof(BpfAttrProgLoad), sizeof(BpfAttrProgAttach),
              sizeof(BpfAttrProgQuery)});

// A trivial BPF_PROG_TYPE_CGROUP_DEVICE program that allows every device
// access.
constexpr struct bpf_insn kAllowAllDevices[] = {
    {BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1},
    {BPF_JMP | BPF_EXIT, 0, 0, 0, 0},
};
constexpr uint32_t kAllowAllDevicesInsnCnt =
    sizeof(kAllowAllDevices) / sizeof(kAllowAllDevices[0]);

int bpf(int cmd, void* attr, unsigned int size) {
  return syscall(__NR_bpf, cmd, attr, size);
}

// Fills in attr for BPF_ATTR_LOAD with program kAllowAllDevices.
static void InitProgLoadAttr(BpfAttrProgLoad* attr) {
  *attr = {};
  attr->prog_type = BPF_PROG_TYPE_CGROUP_DEVICE;
  attr->insn_cnt = kAllowAllDevicesInsnCnt;
  attr->insns = reinterpret_cast<uint64_t>(&kAllowAllDevices[0]);
  attr->license = reinterpret_cast<uint64_t>("Apache-2.0");
}

static PosixErrorOr<FileDescriptor> LoadProgram() {
  BpfAttrProgLoad attr;
  InitProgLoadAttr(&attr);
  int fd = bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
  if (fd < 0) {
    return PosixError(errno, "bpf(BPF_PROG_LOAD)");
  }
  return FileDescriptor(fd);
}

static int AttachProgram(int prog_fd, int cgroup_fd, uint32_t flags,
                         uint32_t attach_type = BPF_CGROUP_DEVICE) {
  BpfAttrProgAttach attr = {};
  attr.target_fd = cgroup_fd;
  attr.attach_bpf_fd = prog_fd;
  attr.attach_type = attach_type;
  attr.attach_flags = flags;
  return bpf(BPF_PROG_ATTACH, &attr, sizeof(attr));
}

static BpfAttrProgQuery MakeQueryAttr(int cgroup_fd, uint32_t count,
                                      uint32_t* ids) {
  BpfAttrProgQuery attr = {};
  attr.target_fd = cgroup_fd;
  attr.attach_type = BPF_CGROUP_DEVICE;
  attr.prog_cnt = count;
  attr.prog_ids = reinterpret_cast<uint64_t>(ids);
  return attr;
}

class EbpfTest : public ::testing::Test {
 protected:
  void SetUp() override {
    // Need CAP_SYS_ADMIN to mount a cgroup
    // (also implies permission to manage cgroup eBPF filters)
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

    // The above capabilities aren't necessarily enough, since we need them
    // in the *initial* root user ns.
    //
    // So, we'll make a test bpf() call and and skip if it's blocked.
    BpfAttrProgLoad probe = {
        .insn_cnt = kAllowAllDevicesInsnCnt,
        .insns = reinterpret_cast<uint64_t>(&kAllowAllDevices[0]),
        .license = reinterpret_cast<uint64_t>("Apache-2.0"),
    };
    SKIP_IF(bpf(BPF_PROG_LOAD, &probe, sizeof(probe)) < 0 &&
            (errno == ENOSYS || errno == EPERM));

    mounter_.emplace(ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir()));
    root_.emplace(ASSERT_NO_ERRNO_AND_VALUE(mounter_->MountCgroup2fs()));
    cgroup_.emplace(ASSERT_NO_ERRNO_AND_VALUE(root_->CreateChild("bpf")));
    cgroup_fd_ = ASSERT_NO_ERRNO_AND_VALUE(OpenCgroup(*cgroup_));
  }

  void TearDown() override {
    cgroup_fd_.reset();
    if (cgroup_.has_value()) {
      RemoveCgroupTree(cgroup_->Path());
      cgroup_.reset();
    }
    root_.reset();
    mounter_.reset();
  }

  static PosixErrorOr<FileDescriptor> OpenCgroup(const Cgroup& cgroup) {
    return Open(cgroup.Path(), O_RDONLY | O_DIRECTORY);
  }

  // Recursively removes the cgroup at path and all cgroups below it.
  static void RemoveCgroupTree(const std::string& path) {
    auto children = ListDir(path, /*skipdots=*/true);
    if (children.ok()) {
      for (const auto& child : children.ValueOrDie()) {
        const std::string full_path = JoinPath(path, child);
        auto is_dir = IsDirectory(full_path);
        if (is_dir.ok() && is_dir.ValueOrDie()) {
          RemoveCgroupTree(full_path);
        }
      }
    }
    Rmdir(path).IgnoreError();
  }

  int cgroup_fd() const { return cgroup_fd_.get(); }

  std::optional<Mounter> mounter_;
  std::optional<Cgroup> root_;
  std::optional<Cgroup> cgroup_;
  FileDescriptor cgroup_fd_;
};  // namespace

// BPF_PROG_LOAD

TEST_F(EbpfTest, LoadSucceeds) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  EXPECT_GE(prog.get(), 0);

  // Program fds are always close-on-exec.
  int flags = fcntl(prog.get(), F_GETFD);
  ASSERT_THAT(flags, SyscallSucceeds());
  EXPECT_TRUE(flags & FD_CLOEXEC);
}

TEST_F(EbpfTest, LoadInvalidProgramTypeFails) {
  BpfAttrProgLoad attr;

  InitProgLoadAttr(&attr);
  attr.prog_type = BPF_PROG_TYPE_UNSPEC;
  EXPECT_THAT(bpf(BPF_PROG_LOAD, &attr, sizeof(attr)),
              SyscallFailsWithErrno(EINVAL));

  InitProgLoadAttr(&attr);
  attr.prog_type = 10000;
  EXPECT_THAT(bpf(BPF_PROG_LOAD, &attr, sizeof(attr)),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(EbpfTest, LoadBadInstructionCountFails) {
  BpfAttrProgLoad attr;

  // 0 instructions
  InitProgLoadAttr(&attr);
  attr.insn_cnt = 0;
  EXPECT_THAT(bpf(BPF_PROG_LOAD, &attr, sizeof(attr)),
              SyscallFailsWithErrno(E2BIG));

  // BPF_COMPLEXITY_LIMIT_INSTRUCTIONS + 1 instructions
  InitProgLoadAttr(&attr);
  attr.insn_cnt = kBpfComplexityLimitInsns + 1;
  std::vector<char> buf(attr.insn_cnt);
  attr.insns = reinterpret_cast<uint64_t>(buf.data());
  EXPECT_THAT(bpf(BPF_PROG_LOAD, &attr, sizeof(attr)),
              SyscallFailsWithErrno(E2BIG));
}

TEST_F(EbpfTest, LoadInvalidProgFlagsFails) {
  BpfAttrProgLoad attr;
  InitProgLoadAttr(&attr);
  attr.prog_flags = 0xffffffff;
  EXPECT_THAT(bpf(BPF_PROG_LOAD, &attr, sizeof(attr)),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(EbpfTest, LoadWithAttachBtfIDFails) {
  BpfAttrProgLoad attr;
  InitProgLoadAttr(&attr);
  attr.attach_btf_id = 1;
  EXPECT_THAT(bpf(BPF_PROG_LOAD, &attr, sizeof(attr)),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(EbpfTest, LoadRejectsUnsupportedSignatureFields) {
  SKIP_IF(!IsRunningOnGvisor());
  BpfAttrProgLoad attr;
  InitProgLoadAttr(&attr);
  auto* bytes = reinterpret_cast<uint8_t*>(&attr);
  for (size_t offset : {offsetof(BpfAttrProgLoad, signature),
                        offsetof(BpfAttrProgLoad, signature_size),
                        offsetof(BpfAttrProgLoad, keyring_id)}) {
    SCOPED_TRACE(offset);
    bytes[offset] = 1;
    EXPECT_THAT(bpf(BPF_PROG_LOAD, &attr, sizeof(attr)),
                SyscallFailsWithErrno(EINVAL));
    bytes[offset] = 0;
  }
}

TEST_F(EbpfTest, LoadBadInstructionPointerFails) {
  BpfAttrProgLoad attr;
  InitProgLoadAttr(&attr);
  attr.insns = 0;
  EXPECT_THAT(bpf(BPF_PROG_LOAD, &attr, sizeof(attr)),
              SyscallFailsWithErrno(EFAULT));
}

TEST_F(EbpfTest, LoadRequiresBpfCapability) {
  ScopedThread([] {
    EXPECT_NO_ERRNO(SetCapability(CAP_SYS_ADMIN, false));
    EXPECT_NO_ERRNO(SetCapability(CAP_BPF, false));
    EXPECT_THAT(LoadProgram(), PosixErrorIs(EPERM));
  });
}

TEST_F(EbpfTest, LoadCgroupDeviceRequiresNetOrSysAdmin) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_BPF)));

  ScopedThread([] {
    EXPECT_NO_ERRNO(SetCapability(CAP_NET_ADMIN, false));
    EXPECT_NO_ERRNO(SetCapability(CAP_SYS_ADMIN, false));
    EXPECT_THAT(LoadProgram(), PosixErrorIs(EPERM));
  });
}

// BPF_PROG_ATTACH

TEST_F(EbpfTest, AttachSucceeds) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  EXPECT_THAT(AttachProgram(prog.get(), cgroup_fd(), 0), SyscallSucceeds());
}

TEST_F(EbpfTest, AttachAllowMulti) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  EXPECT_THAT(AttachProgram(prog.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());
}

TEST_F(EbpfTest, AttachWithOverrideSucceeds) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  EXPECT_THAT(AttachProgram(prog.get(), cgroup_fd(), BPF_F_ALLOW_OVERRIDE),
              SyscallSucceeds());
}

TEST_F(EbpfTest, AttachInvalidFlagsFails) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());

  // BPF_F_ALLOW_MULTI and BPF_F_ALLOW_OVERRIDE are mutually exclusive.
  EXPECT_THAT(AttachProgram(prog.get(), cgroup_fd(),
                            BPF_F_ALLOW_MULTI | BPF_F_ALLOW_OVERRIDE),
              SyscallFailsWithErrno(EINVAL));

  // Undefined flags are rejected.
  EXPECT_THAT(AttachProgram(prog.get(), cgroup_fd(), 1 << 20),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(EbpfTest, AttachInvalidAttachTypeFails) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  EXPECT_THAT(AttachProgram(prog.get(), cgroup_fd(), BPF_F_ALLOW_MULTI,
                            __MAX_BPF_ATTACH_TYPE),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(EbpfTest, AttachMismatchedProgramTypeFails) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  EXPECT_THAT(AttachProgram(prog.get(), cgroup_fd(), BPF_F_ALLOW_MULTI,
                            BPF_CGROUP_INET_INGRESS),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(EbpfTest, AttachBadProgramFdFails) {
  FileDescriptor not_a_prog =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/null", O_RDONLY));
  EXPECT_THAT(AttachProgram(not_a_prog.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(EbpfTest, AttachBadCgroupFdFails) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());

  FileDescriptor not_a_cgroup =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/null", O_RDONLY));
  EXPECT_THAT(AttachProgram(prog.get(), not_a_cgroup.get(), BPF_F_ALLOW_MULTI),
              SyscallFailsWithErrno(EBADF));

  // A cgroup control file is on cgroup2fs, but is not a cgroup node.
  FileDescriptor control_file = ASSERT_NO_ERRNO_AND_VALUE(
      Open(cgroup_->Relpath("cgroup.procs"), O_RDONLY));
  EXPECT_THAT(AttachProgram(prog.get(), control_file.get(), BPF_F_ALLOW_MULTI),
              SyscallFailsWithErrno(EBADF));
}

TEST_F(EbpfTest, AttachSameProgramTwiceFails) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  ASSERT_THAT(AttachProgram(prog.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());
  EXPECT_THAT(AttachProgram(prog.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(EbpfTest, AttachWithMismatchedFlagsFails) {
  FileDescriptor prog1 = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  FileDescriptor prog2 = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());

  ASSERT_THAT(AttachProgram(prog1.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());
  // All programs in a slot must agree on the slot-wide flags.
  EXPECT_THAT(AttachProgram(prog2.get(), cgroup_fd(), 0),
              SyscallFailsWithErrno(EPERM));
}

TEST_F(EbpfTest, AttachTooManyProgramsFails) {
  std::vector<FileDescriptor> progs;
  for (uint32_t i = 0; i < kBpfCgroupMaxProgs; i++) {
    progs.push_back(ASSERT_NO_ERRNO_AND_VALUE(LoadProgram()));
    ASSERT_THAT(
        AttachProgram(progs.back().get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
        SyscallSucceeds());
  }

  FileDescriptor extra = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  EXPECT_THAT(AttachProgram(extra.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallFailsWithErrno(E2BIG));

  uint32_t ids[kBpfCgroupMaxProgs] = {};
  BpfAttrProgQuery query = MakeQueryAttr(cgroup_fd(), kBpfCgroupMaxProgs, ids);
  ASSERT_THAT(bpf(BPF_PROG_QUERY, &query, sizeof(query)), SyscallSucceeds());
  EXPECT_EQ(query.prog_cnt, kBpfCgroupMaxProgs);
}

TEST_F(EbpfTest, AttachBelowNonOverridableProgramFails) {
  Cgroup child = ASSERT_NO_ERRNO_AND_VALUE(cgroup_->CreateChild("child"));
  FileDescriptor child_fd = ASSERT_NO_ERRNO_AND_VALUE(OpenCgroup(child));

  FileDescriptor parent_prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  FileDescriptor child_prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());

  // The parent's program allows neither multi-attach nor override, so nothing
  // may attach below it.
  ASSERT_THAT(AttachProgram(parent_prog.get(), cgroup_fd(), 0),
              SyscallSucceeds());
  EXPECT_THAT(AttachProgram(child_prog.get(), child_fd.get(), 0),
              SyscallFailsWithErrno(EPERM));
}

TEST_F(EbpfTest, AttachBelowOverridableProgramSucceeds) {
  Cgroup child = ASSERT_NO_ERRNO_AND_VALUE(cgroup_->CreateChild("child"));
  FileDescriptor child_fd = ASSERT_NO_ERRNO_AND_VALUE(OpenCgroup(child));

  FileDescriptor parent_prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  FileDescriptor child_prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());

  ASSERT_THAT(
      AttachProgram(parent_prog.get(), cgroup_fd(), BPF_F_ALLOW_OVERRIDE),
      SyscallSucceeds());
  EXPECT_THAT(AttachProgram(child_prog.get(), child_fd.get(), 0),
              SyscallSucceeds());
}

TEST_F(EbpfTest, AttachBelowMultiProgramSucceeds) {
  Cgroup child = ASSERT_NO_ERRNO_AND_VALUE(cgroup_->CreateChild("child"));
  FileDescriptor child_fd = ASSERT_NO_ERRNO_AND_VALUE(OpenCgroup(child));

  FileDescriptor parent_prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  FileDescriptor child_prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());

  ASSERT_THAT(AttachProgram(parent_prog.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());
  EXPECT_THAT(
      AttachProgram(child_prog.get(), child_fd.get(), BPF_F_ALLOW_MULTI),
      SyscallSucceeds());
}

TEST_F(EbpfTest, AttachIsPermittedByProgramFd) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());

  // Privilege is required to obtain a program fd, but not to attach one, so an
  // unprivileged process that inherits the fd can still attach it.
  EXPECT_THAT(
      InForkedProcess([prog_fd = prog.get(), cgroup_fd = cgroup_fd()] {
        TEST_CHECK_NO_ERRNO(SetCapability(CAP_BPF, false));
        TEST_CHECK_NO_ERRNO(SetCapability(CAP_NET_ADMIN, false));
        TEST_CHECK_NO_ERRNO(SetCapability(CAP_SYS_ADMIN, false));

        TEST_CHECK(::testing::Value(LoadProgram(), PosixErrorIs(EPERM)));
        TEST_CHECK_SUCCESS(
            AttachProgram(prog_fd, cgroup_fd, BPF_F_ALLOW_MULTI));
      }),
      IsPosixErrorOkAndHolds(0));

  uint32_t ids[4] = {};
  BpfAttrProgQuery query = MakeQueryAttr(cgroup_fd(), 4, ids);
  ASSERT_THAT(bpf(BPF_PROG_QUERY, &query, sizeof(query)), SyscallSucceeds());
  EXPECT_EQ(query.prog_cnt, 1);
}

// BPF_PROG_QUERY

TEST_F(EbpfTest, QueryEmptyCgroup) {
  uint32_t ids[4] = {};
  BpfAttrProgQuery attr = MakeQueryAttr(cgroup_fd(), 4, ids);
  EXPECT_THAT(bpf(BPF_PROG_QUERY, &attr, sizeof(attr)), SyscallSucceeds());
  EXPECT_EQ(attr.prog_cnt, 0);
  EXPECT_EQ(attr.attach_flags, 0);
}

TEST_F(EbpfTest, QueryRevisionStartsAtOne) {
  if (!IsRunningOnGvisor()) {
    // Cgroup eBPF program revisions were added in kernel 6.17, so skip them on
    // the native test on older kernels.
    const auto kernelVersion = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    SKIP_IF(!((kernelVersion.major > 6) ||
              (kernelVersion.major == 6 && kernelVersion.minor >= 17)));
  }

  BpfAttrProgQuery attr = MakeQueryAttr(cgroup_fd(), 0, nullptr);
  ASSERT_THAT(bpf(BPF_PROG_QUERY, &attr, sizeof(attr)), SyscallSucceeds());

  // Check that the revision starts at one.
  EXPECT_EQ(attr.revision, 1);
}

TEST_F(EbpfTest, QueryReportsAttachedPrograms) {
  BpfAttrProgQuery before = MakeQueryAttr(cgroup_fd(), 0, nullptr);
  ASSERT_THAT(bpf(BPF_PROG_QUERY, &before, sizeof(before)), SyscallSucceeds());

  FileDescriptor prog1 = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  FileDescriptor prog2 = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  ASSERT_THAT(AttachProgram(prog1.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());
  ASSERT_THAT(AttachProgram(prog2.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());

  uint32_t ids[4] = {};
  BpfAttrProgQuery after = MakeQueryAttr(cgroup_fd(), 4, ids);
  ASSERT_THAT(bpf(BPF_PROG_QUERY, &after, sizeof(after)), SyscallSucceeds());
  EXPECT_EQ(after.prog_cnt, 2);
  EXPECT_EQ(after.attach_flags, BPF_F_ALLOW_MULTI);
  if (!IsRunningOnGvisor()) {
    const auto kernelVersion = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    if ((kernelVersion.major > 6) ||
        (kernelVersion.major == 6 && kernelVersion.minor >= 17)) {
      // Check that each attach bumps the slot's revision.
      // Again, skip this on kernels older than 6.17, which lack cgroup eBPF
      // program revisions.
      EXPECT_GT(after.revision, before.revision);
    }
  }
}

TEST_F(EbpfTest, QueryOtherAttachTypeIsEmpty) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  ASSERT_THAT(AttachProgram(prog.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());

  // Programs are tracked per attach type.
  uint32_t ids[4] = {};
  BpfAttrProgQuery attr = MakeQueryAttr(cgroup_fd(), 4, ids);
  attr.attach_type = BPF_CGROUP_INET_INGRESS;
  EXPECT_THAT(bpf(BPF_PROG_QUERY, &attr, sizeof(attr)), SyscallSucceeds());
  EXPECT_EQ(attr.prog_cnt, 0);
}

TEST_F(EbpfTest, QueryBufferTooSmall) {
  FileDescriptor prog1 = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  FileDescriptor prog2 = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  ASSERT_THAT(AttachProgram(prog1.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());
  ASSERT_THAT(AttachProgram(prog2.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());

  uint32_t ids[4] = {0xDEADBEEF, 0xDEADBEEF, 0xDEADBEEF, 0xDEADBEEF};
  BpfAttrProgQuery attr = MakeQueryAttr(cgroup_fd(), 1, ids);
  EXPECT_THAT(bpf(BPF_PROG_QUERY, &attr, sizeof(attr)),
              SyscallFailsWithErrno(ENOSPC));

  // The real count is still reported, and only the one slot the caller asked
  // for is written.
  EXPECT_EQ(attr.prog_cnt, 2);
  EXPECT_EQ(ids[1], 0xDEADBEEF);
  EXPECT_EQ(ids[2], 0xDEADBEEF);
  EXPECT_EQ(ids[3], 0xDEADBEEF);
}

TEST_F(EbpfTest, QueryCountOnly) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  ASSERT_THAT(AttachProgram(prog.get(), cgroup_fd(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());

  // A call with an empty buffer returns only the count.
  BpfAttrProgQuery attr = MakeQueryAttr(cgroup_fd(), 0, nullptr);
  EXPECT_THAT(bpf(BPF_PROG_QUERY, &attr, sizeof(attr)), SyscallSucceeds());
  EXPECT_EQ(attr.prog_cnt, 1);
}

TEST_F(EbpfTest, QueryBadCgroupFdFails) {
  uint32_t ids[1] = {};

  FileDescriptor not_a_cgroup =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/null", O_RDONLY));
  BpfAttrProgQuery attr = MakeQueryAttr(not_a_cgroup.get(), 1, ids);
  EXPECT_THAT(bpf(BPF_PROG_QUERY, &attr, sizeof(attr)),
              SyscallFailsWithErrno(EBADF));
}

TEST_F(EbpfTest, QueryInvalidAttachTypeFails) {
  BpfAttrProgQuery attr = MakeQueryAttr(cgroup_fd(), 0, nullptr);
  attr.attach_type = __MAX_BPF_ATTACH_TYPE;
  EXPECT_THAT(bpf(BPF_PROG_QUERY, &attr, sizeof(attr)),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(EbpfTest, QueryInvalidFlagsFails) {
  BpfAttrProgQuery attr = MakeQueryAttr(cgroup_fd(), 0, nullptr);
  attr.query_flags = 1u << 31;
  EXPECT_THAT(bpf(BPF_PROG_QUERY, &attr, sizeof(attr)),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(EbpfTest, QueryRequiresCapability) {
  // Unlike attach, query requires CAP_NET_ADMIN or CAP_SYS_ADMIN.
  ScopedThread([this] {
    EXPECT_NO_ERRNO(SetCapability(CAP_NET_ADMIN, false));
    EXPECT_NO_ERRNO(SetCapability(CAP_SYS_ADMIN, false));
    EXPECT_NO_ERRNO(SetCapability(CAP_BPF, false));

    BpfAttrProgQuery attr = MakeQueryAttr(cgroup_fd(), 0, nullptr);
    EXPECT_THAT(bpf(BPF_PROG_QUERY, &attr, sizeof(attr)),
                SyscallFailsWithErrno(EPERM));
  });
}

int PinProgram(int prog_fd, const std::string& path) {
  union bpf_attr attr = {};
  attr.pathname = reinterpret_cast<uint64_t>(path.c_str());
  attr.bpf_fd = prog_fd;
  return bpf(BPF_OBJ_PIN, &attr, sizeof(attr));
}

PosixErrorOr<FileDescriptor> GetPinnedProgram(const std::string& path,
                                              uint32_t flags = 0) {
  union bpf_attr attr = {};
  attr.pathname = reinterpret_cast<uint64_t>(path.c_str());
  attr.file_flags = flags;
  int fd = bpf(BPF_OBJ_GET, &attr, sizeof(attr));
  if (fd < 0) {
    return PosixError(errno, "bpf(BPF_OBJ_GET)");
  }
  return FileDescriptor(fd);
}

// BpfObjPathFdAttr has the layout of union bpf_attr for the BPF_OBJ_PIN and
// BPF_OBJ_GET commands through path_fd. The CI image ships linux/bpf.h
// without path_fd, so the test cannot name that member of the system union.
struct BpfObjPathFdAttr {
  uint64_t pathname;
  uint32_t bpf_fd;
  uint32_t file_flags;
  int32_t path_fd;
};

int PinProgramAt(int prog_fd, int path_fd, const std::string& path,
                 uint32_t flags) {
  BpfObjPathFdAttr attr = {};
  attr.pathname = reinterpret_cast<uint64_t>(path.c_str());
  attr.bpf_fd = prog_fd;
  attr.file_flags = flags;
  attr.path_fd = path_fd;
  return bpf(BPF_OBJ_PIN, &attr, sizeof(attr));
}

PosixErrorOr<FileDescriptor> GetPinnedProgramAt(int path_fd,
                                                const std::string& path,
                                                uint32_t flags) {
  BpfObjPathFdAttr attr = {};
  attr.pathname = reinterpret_cast<uint64_t>(path.c_str());
  attr.file_flags = flags;
  attr.path_fd = path_fd;
  int fd = bpf(BPF_OBJ_GET, &attr, sizeof(attr));
  if (fd < 0) {
    return PosixError(errno, "bpf(BPF_OBJ_GET)");
  }
  return FileDescriptor(fd);
}

#ifndef SYS_fsopen
#if defined(__x86_64__) || defined(__aarch64__)
#define SYS_move_mount 429
#define SYS_fsopen 430
#define SYS_fsconfig 431
#define SYS_fsmount 432
#endif
#endif
#ifndef FSCONFIG_SET_FLAG
#define FSCONFIG_SET_FLAG 0x0
#define FSCONFIG_SET_STRING 0x1
#define FSCONFIG_CMD_CREATE 0x6
#endif
#ifndef BPF_F_PATH_FD
#define BPF_F_PATH_FD (1U << 14)
#endif
#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x00000004
#endif

class BpfFsTest : public ::testing::Test {
 protected:
  void SetUp() override {
    mountpoint_ = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    auto mount = Mount("none", mountpoint_.path(), "bpf", 0, "mode=0700", 0);
    SKIP_IF(!IsRunningOnGvisor() && !mount.ok() &&
            mount.error().errno_value() == EPERM);
    mount_ = ASSERT_NO_ERRNO_AND_VALUE(std::move(mount));
  }

  TempPath mountpoint_;
  Cleanup mount_;
};

class BpfPinTest : public BpfFsTest {
 protected:
  void SetUp() override {
    BpfFsTest::SetUp();
    if (HasFatalFailure() || IsSkipped()) {
      return;
    }

    auto program = LoadProgram();
    SKIP_IF(!IsRunningOnGvisor() && !program.ok() &&
            program.error().errno_value() == EPERM);
    program_ = ASSERT_NO_ERRNO_AND_VALUE(std::move(program));
  }

  const TempUmask umask_{0};
  FileDescriptor program_;
};

TEST_F(BpfPinTest, ProgramOutlivesRemovedPinsAndClosedFDs) {
  Mounter mounter{ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir())};
  const Cgroup root = ASSERT_NO_ERRNO_AND_VALUE(mounter.MountCgroup2fs());
  Cgroup cgroup = ASSERT_NO_ERRNO_AND_VALUE(root.CreateChild("pin-lifecycle"));
  const Cleanup remove_cgroup([&cgroup] {
    EXPECT_NO_ERRNO(cgroup.Delete());
  });
  const FileDescriptor target =
      ASSERT_NO_ERRNO_AND_VALUE(Open(cgroup.Path(), O_RDONLY | O_DIRECTORY));

  const std::string first_pin = JoinPath(mountpoint_.path(), "first");
  const std::string second_pin = JoinPath(mountpoint_.path(), "second");
  ASSERT_THAT(PinProgram(program_.get(), first_pin), SyscallSucceedsWithValue(0));
  ASSERT_THAT(PinProgram(program_.get(), second_pin),
              SyscallSucceedsWithValue(0));
  program_.reset();

  const FileDescriptor first =
      ASSERT_NO_ERRNO_AND_VALUE(GetPinnedProgram(first_pin));
  ASSERT_THAT(unlink(first_pin.c_str()), SyscallSucceeds());
  EXPECT_THAT(GetPinnedProgram(first_pin), PosixErrorIs(ENOENT));

  const FileDescriptor second =
      ASSERT_NO_ERRNO_AND_VALUE(GetPinnedProgram(second_pin));
  FileDescriptor another =
      ASSERT_NO_ERRNO_AND_VALUE(GetPinnedProgram(second_pin));
  ASSERT_THAT(unlink(second_pin.c_str()), SyscallSucceeds());
  EXPECT_THAT(GetPinnedProgram(second_pin), PosixErrorIs(ENOENT));
  another.reset();

  ASSERT_THAT(PinProgram(first.get(), first_pin), SyscallSucceedsWithValue(0));
  ASSERT_THAT(unlink(first_pin.c_str()), SyscallSucceeds());
  ASSERT_THAT(AttachProgram(second.get(), target.get(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());
  EXPECT_THAT(AttachProgram(first.get(), target.get(), BPF_F_ALLOW_MULTI),
              SyscallFailsWithErrno(EINVAL));
  BpfAttrProgQuery query = MakeQueryAttr(target.get(), 0, nullptr);
  ASSERT_THAT(bpf(BPF_PROG_QUERY, &query, sizeof(query)), SyscallSucceeds());
  EXPECT_EQ(query.prog_cnt, 1);
}

TEST_F(BpfFsTest, PinRejectsInvalidObjectDescriptor) {
  const std::string path = JoinPath(mountpoint_.path(), "program");
  EXPECT_THAT(PinProgram(-1, path), SyscallFailsWithErrno(EINVAL));
  const FileDescriptor dir =
      ASSERT_NO_ERRNO_AND_VALUE(Open(mountpoint_.path(), O_PATH | O_DIRECTORY));
  EXPECT_THAT(PinProgram(dir.get(), path), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(Stat(path), PosixErrorIs(ENOENT));
}

TEST_F(BpfPinTest, PinRejectsExistingName) {
  const std::string path = JoinPath(mountpoint_.path(), "program");
  ASSERT_THAT(PinProgram(program_.get(), path), SyscallSucceedsWithValue(0));
  const FileDescriptor replacement = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  EXPECT_THAT(PinProgram(replacement.get(), path), SyscallFailsWithErrno(EEXIST));
}

TEST_F(BpfPinTest, PinOutsideBpffsFails) {
  const TempPath outside = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  EXPECT_THAT(PinProgram(program_.get(), JoinPath(outside.path(), "program")),
              SyscallFailsWithErrno(EPERM));
}

TEST_F(BpfPinTest, PinRequiresWritableParent) {
  const std::string parent = JoinPath(mountpoint_.path(), "readonly");
  ASSERT_THAT(mkdir(parent.c_str(), 0555), SyscallSucceeds());
  const AutoCapability no_dac_override(CAP_DAC_OVERRIDE, false);
  EXPECT_THAT(PinProgram(program_.get(), JoinPath(parent, "program")),
              SyscallFailsWithErrno(EACCES));
}

TEST_F(BpfPinTest, GetRejectsDirectory) {
  EXPECT_THAT(GetPinnedProgram(mountpoint_.path()), PosixErrorIs(EACCES));
}

TEST_F(BpfFsTest, MountRejectsNonOctalMode) {
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  EXPECT_THAT(Mount("none", dir.path(), "bpf", 0, "mode=0788", 0),
              PosixErrorIs(EINVAL));
}

TEST_F(BpfPinTest, GetRejectsUnsupportedFlags) {
  const std::string path = JoinPath(mountpoint_.path(), "program");
  ASSERT_THAT(PinProgram(program_.get(), path), SyscallSucceedsWithValue(0));
  EXPECT_THAT(GetPinnedProgram(path, 1u << 31), PosixErrorIs(EINVAL));
  EXPECT_THAT(GetPinnedProgram(path, BPF_F_RDONLY | BPF_F_WRONLY),
              PosixErrorIs(EINVAL));
}

TEST_F(BpfPinTest, GetUpdatesPinAccessTimeOnlyOnSuccess) {
  const std::string path = JoinPath(mountpoint_.path(), "program");
  ASSERT_THAT(PinProgram(program_.get(), path), SyscallSucceedsWithValue(0));
  ASSERT_THAT(chmod(path.c_str(), 0400), SyscallSucceeds());
  const struct timespec times[] = {{1, 0}, {100, 0}};
  ASSERT_THAT(utimensat(AT_FDCWD, path.c_str(), times, 0), SyscallSucceeds());

  const AutoCapability no_dac_override(CAP_DAC_OVERRIDE, false);
  EXPECT_THAT(GetPinnedProgram(path), PosixErrorIs(EACCES));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Stat(path)).st_atime, 1);
  ASSERT_NO_ERRNO(GetPinnedProgram(path, BPF_F_RDONLY));
  const struct stat st = ASSERT_NO_ERRNO_AND_VALUE(Stat(path));
  EXPECT_GT(st.st_atime, 1);
  EXPECT_EQ(st.st_mtime, 100);
}

TEST_F(BpfPinTest, RemountPreservesNoAtimeOnProgramLookup) {
  const char* target = mountpoint_.path().c_str();
  ASSERT_THAT(mount(nullptr, target, nullptr, MS_REMOUNT | MS_NOATIME, nullptr),
              SyscallSucceeds());
  const std::string path = JoinPath(mountpoint_.path(), "program");
  ASSERT_THAT(PinProgram(program_.get(), path), SyscallSucceedsWithValue(0));
  const struct timespec times[] = {{1, 0}, {100, 0}};
  ASSERT_THAT(utimensat(AT_FDCWD, path.c_str(), times, 0), SyscallSucceeds());

  ASSERT_THAT(mount(nullptr, target, nullptr, MS_REMOUNT | MS_NOSUID, nullptr),
              SyscallSucceeds());
  ASSERT_NO_ERRNO(GetPinnedProgram(path));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Stat(path)).st_atime, 1);

  ASSERT_THAT(mount(nullptr, target, nullptr, MS_REMOUNT | MS_RELATIME, nullptr),
              SyscallSucceeds());
  ASSERT_NO_ERRNO(GetPinnedProgram(path));
  EXPECT_GT(ASSERT_NO_ERRNO_AND_VALUE(Stat(path)).st_atime, 1);
}

TEST_F(BpfPinTest, GetReadOnlyChecksPinPermissions) {
  const std::string path = JoinPath(mountpoint_.path(), "program");
  {
    const TempUmask umask(0200);
    ASSERT_THAT(PinProgram(program_.get(), path), SyscallSucceedsWithValue(0));
  }
  const AutoCapability no_dac_override(CAP_DAC_OVERRIDE, false);
  const AutoCapability no_dac_read_search(CAP_DAC_READ_SEARCH, false);
  EXPECT_THAT(GetPinnedProgram(path), PosixErrorIs(EACCES));
  EXPECT_THAT(GetPinnedProgram(path, BPF_F_WRONLY), PosixErrorIs(EACCES));

  const FileDescriptor obtained =
      ASSERT_NO_ERRNO_AND_VALUE(GetPinnedProgram(path, BPF_F_RDONLY));
  const int flags = fcntl(obtained.get(), F_GETFL);
  ASSERT_THAT(flags, SyscallSucceeds());
  EXPECT_EQ(flags & O_ACCMODE, O_RDWR);
}

TEST_F(BpfPinTest, ReadOnlyBindRejectsWritesButAllowsGet) {
  const std::string program = JoinPath(mountpoint_.path(), "program");
  ASSERT_THAT(PinProgram(program_.get(), program), SyscallSucceedsWithValue(0));

  const TempPath alias = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const Cleanup bind = ASSERT_NO_ERRNO_AND_VALUE(
      Mount(mountpoint_.path(), alias.path(), "", MS_BIND, "", 0));
  ASSERT_THAT(mount(nullptr, alias.path().c_str(), nullptr,
                    MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());

  const std::string bound_program = JoinPath(alias.path(), "program");
  EXPECT_NO_ERRNO(GetPinnedProgram(bound_program));
  EXPECT_NO_ERRNO(GetPinnedProgram(bound_program, BPF_F_RDONLY));
  EXPECT_NO_ERRNO(GetPinnedProgram(bound_program, BPF_F_WRONLY));
  EXPECT_THAT(PinProgram(program_.get(), bound_program),
              SyscallFailsWithErrno(EEXIST));
  EXPECT_THAT(PinProgram(program_.get(), JoinPath(alias.path(), "fresh")),
              SyscallFailsWithErrno(EROFS));
  EXPECT_THAT(chmod(bound_program.c_str(), 0400), SyscallFailsWithErrno(EROFS));

  const FileDescriptor dir = ASSERT_NO_ERRNO_AND_VALUE(
      Open(alias.path(), O_RDONLY | O_DIRECTORY));
  EXPECT_THAT(fchmod(dir.get(), 0500), SyscallFailsWithErrno(EROFS));
  EXPECT_THAT(PinProgram(program_.get(), JoinPath(mountpoint_.path(), "fresh")),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(chmod(program.c_str(), 0400), SyscallSucceeds());
  const FileDescriptor original_dir = ASSERT_NO_ERRNO_AND_VALUE(
      Open(mountpoint_.path(), O_RDONLY | O_DIRECTORY));
  EXPECT_THAT(fchmod(original_dir.get(), 0700), SyscallSucceeds());
}

TEST_F(BpfFsTest, UnlinkedDirectoryBlocksOnlySuperblockRemount) {
  const std::string dir = JoinPath(mountpoint_.path(), "dir");
  ASSERT_THAT(mkdir(dir.c_str(), 0700), SyscallSucceeds());
  FileDescriptor held =
      ASSERT_NO_ERRNO_AND_VALUE(Open(dir, O_PATH | O_DIRECTORY));
  ASSERT_THAT(rmdir(dir.c_str()), SyscallSucceeds());
  ASSERT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Fstat(held.get())).st_nlink, 0);

  const char* path = mountpoint_.path().c_str();
  ASSERT_THAT(mount(nullptr, path, nullptr, MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallFailsWithErrno(EBUSY));
  ASSERT_THAT(mount(nullptr, path, nullptr,
                    MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());
  held.reset();
  EXPECT_THAT(mount(nullptr, path, nullptr, MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());
}

TEST_F(BpfPinTest, ReplacingLastLinkBlocksRemountUntilAliasCloses) {
  const std::string pin = JoinPath(mountpoint_.path(), "pin");
  const std::string alias = JoinPath(mountpoint_.path(), "alias");
  const std::string other = JoinPath(mountpoint_.path(), "other");
  ASSERT_THAT(PinProgram(program_.get(), pin), SyscallSucceedsWithValue(0));
  ASSERT_THAT(link(pin.c_str(), alias.c_str()), SyscallSucceeds());
  ASSERT_THAT(PinProgram(program_.get(), other), SyscallSucceedsWithValue(0));
  FileDescriptor held = ASSERT_NO_ERRNO_AND_VALUE(Open(alias, O_PATH));
  ASSERT_THAT(unlink(alias.c_str()), SyscallSucceeds());

  const char* path = mountpoint_.path().c_str();
  ASSERT_THAT(mount(nullptr, path, nullptr, MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());
  ASSERT_THAT(mount(nullptr, path, nullptr, MS_REMOUNT, nullptr),
              SyscallSucceeds());
  ASSERT_THAT(rename(other.c_str(), pin.c_str()), SyscallSucceeds());
  ASSERT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Fstat(held.get())).st_nlink, 0);
  ASSERT_THAT(mount(nullptr, path, nullptr, MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallFailsWithErrno(EBUSY));
  held.reset();
  EXPECT_THAT(mount(nullptr, path, nullptr, MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());
}

TEST_F(BpfPinTest, GetWritesRequireWritableSuperblock) {
  const std::string path = JoinPath(mountpoint_.path(), "program");
  ASSERT_THAT(PinProgram(program_.get(), path), SyscallSucceedsWithValue(0));

  const TempPath rw_alias = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const Cleanup rw_bind = ASSERT_NO_ERRNO_AND_VALUE(
      Mount(mountpoint_.path(), rw_alias.path(), "", MS_BIND, "", 0));
  const TempPath ro_alias = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const Cleanup ro_bind = ASSERT_NO_ERRNO_AND_VALUE(
      Mount(mountpoint_.path(), ro_alias.path(), "", MS_BIND, "", 0));
  ASSERT_THAT(mount(nullptr, ro_alias.path().c_str(), nullptr,
                    MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());
  const FileDescriptor dir = ASSERT_NO_ERRNO_AND_VALUE(
      Open(rw_alias.path(), O_RDONLY | O_DIRECTORY));

  ASSERT_THAT(chmod(path.c_str(), 0400), SyscallSucceeds());
  const AutoCapability no_dac_override(CAP_DAC_OVERRIDE, false);
  const AutoCapability no_dac_read_search(CAP_DAC_READ_SEARCH, false);
  ASSERT_THAT(GetPinnedProgram(path), PosixErrorIs(EACCES));
  ASSERT_THAT(GetPinnedProgram(path, BPF_F_WRONLY), PosixErrorIs(EACCES));
  ASSERT_THAT(GetPinnedProgram(mountpoint_.path()), PosixErrorIs(EACCES));

  ASSERT_THAT(mount(nullptr, mountpoint_.path().c_str(), nullptr,
                    MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());
  const TempPath* const views[] = {&mountpoint_, &rw_alias, &ro_alias};
  for (const TempPath* view : views) {
    SCOPED_TRACE(view->path());
    const std::string pin = JoinPath(view->path(), "program");
    EXPECT_THAT(GetPinnedProgram(pin), PosixErrorIs(EROFS));
    EXPECT_THAT(GetPinnedProgram(pin, BPF_F_WRONLY), PosixErrorIs(EROFS));
    EXPECT_NO_ERRNO(GetPinnedProgram(pin, BPF_F_RDONLY));
    EXPECT_THAT(GetPinnedProgram(view->path()), PosixErrorIs(EROFS));
    EXPECT_THAT(GetPinnedProgram(view->path(), BPF_F_RDONLY),
                PosixErrorIs(EACCES));
    EXPECT_THAT(chmod(pin.c_str(), 0600), SyscallFailsWithErrno(EROFS));
    EXPECT_THAT(PinProgram(program_.get(), JoinPath(view->path(), "blocked")),
                SyscallFailsWithErrno(EROFS));
  }
  EXPECT_THAT(fchmod(dir.get(), 0700), SyscallFailsWithErrno(EROFS));

  ASSERT_THAT(
      mount(nullptr, mountpoint_.path().c_str(), nullptr, MS_REMOUNT, nullptr),
      SyscallSucceeds());
  const std::string rw_pin = JoinPath(rw_alias.path(), "program");
  const std::string ro_pin = JoinPath(ro_alias.path(), "program");
  EXPECT_THAT(chmod(path.c_str(), 0600), SyscallSucceeds());
  EXPECT_THAT(chmod(rw_pin.c_str(), 0640), SyscallSucceeds());
  EXPECT_THAT(chmod(ro_pin.c_str(), 0400), SyscallFailsWithErrno(EROFS));
  EXPECT_THAT(fchmod(dir.get(), 0700), SyscallSucceeds());
  EXPECT_NO_ERRNO(GetPinnedProgram(ro_pin, BPF_F_WRONLY));

  EXPECT_THAT(PinProgram(program_.get(), JoinPath(mountpoint_.path(), "fresh")),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(PinProgram(program_.get(), JoinPath(rw_alias.path(), "aliaspin")),
              SyscallSucceedsWithValue(0));
  EXPECT_THAT(PinProgram(program_.get(), JoinPath(ro_alias.path(), "blocked")),
              SyscallFailsWithErrno(EROFS));
}

TEST_F(BpfPinTest, AccessChecksSuperblockBeforeWriteDAC) {
  const std::string pin = JoinPath(mountpoint_.path(), "program");
  ASSERT_THAT(PinProgram(program_.get(), pin), SyscallSucceedsWithValue(0));
  ASSERT_THAT(chmod(pin.c_str(), 0500), SyscallSucceeds());

  const TempPath alias = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const Cleanup bind = ASSERT_NO_ERRNO_AND_VALUE(
      Mount(mountpoint_.path(), alias.path(), "", MS_BIND, "", 0));
  ASSERT_THAT(mount(nullptr, alias.path().c_str(), nullptr,
                    MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOEXEC, nullptr),
              SyscallSucceeds());
  const std::string bound_pin = JoinPath(alias.path(), "program");
  const AutoCapability no_dac_override(CAP_DAC_OVERRIDE, false);
  ASSERT_THAT(faccessat(AT_FDCWD, bound_pin.c_str(), W_OK, AT_EACCESS),
              SyscallFailsWithErrno(EACCES));

  ASSERT_THAT(mount(nullptr, mountpoint_.path().c_str(), nullptr,
                    MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());
  EXPECT_THAT(faccessat(AT_FDCWD, pin.c_str(), W_OK, AT_EACCESS),
              SyscallFailsWithErrno(EROFS));
  EXPECT_THAT(faccessat(AT_FDCWD, bound_pin.c_str(), W_OK, AT_EACCESS),
              SyscallFailsWithErrno(EROFS));
  EXPECT_THAT(faccessat(AT_FDCWD, pin.c_str(), X_OK, AT_EACCESS),
              SyscallSucceeds());
  EXPECT_THAT(faccessat(AT_FDCWD, pin.c_str(), W_OK | X_OK, AT_EACCESS),
              SyscallFailsWithErrno(EROFS));
  EXPECT_THAT(faccessat(AT_FDCWD, bound_pin.c_str(), W_OK | X_OK, AT_EACCESS),
              SyscallFailsWithErrno(EACCES));
  EXPECT_THAT(faccessat(AT_FDCWD, bound_pin.c_str(), R_OK, AT_EACCESS),
              SyscallSucceeds());
}

TEST_F(BpfFsTest, FreshReadOnlySuperblockChecksGetBeforeObjectType) {
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const Cleanup mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("none", dir.path(), "bpf", MS_RDONLY, "mode=0700", 0));
  EXPECT_THAT(GetPinnedProgram(dir.path()), PosixErrorIs(EROFS));
  EXPECT_THAT(GetPinnedProgram(dir.path(), BPF_F_WRONLY), PosixErrorIs(EROFS));
  EXPECT_THAT(GetPinnedProgram(dir.path(), BPF_F_RDONLY), PosixErrorIs(EACCES));
}

TEST_F(BpfPinTest, PinRejectsTrailingSlash) {
  const std::string path = JoinPath(mountpoint_.path(), "program");
  EXPECT_THAT(PinProgram(program_.get(), path + "/"),
              SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(GetPinnedProgram(path), PosixErrorIs(ENOENT));

  ASSERT_THAT(PinProgram(program_.get(), path), SyscallSucceedsWithValue(0));
  EXPECT_THAT(PinProgram(program_.get(), path + "/"),
              SyscallFailsWithErrno(EEXIST));
}

PosixErrorOr<bool> SupportsBpfMountOwnerOptions() {
  if (IsRunningOnGvisor()) {
    return true;
  }
  auto version_or_error = GetKernelVersion();
  if (!version_or_error.ok()) {
    return version_or_error.error();
  }
  const auto version = std::move(version_or_error).ValueOrDie();
  return version.major > 6 || (version.major == 6 && version.minor >= 8);
}

TEST_F(BpfFsTest, MountRejectsUnrepresentableOwner) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(SupportsBpfMountOwnerOptions()));
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  EXPECT_THAT(Mount("none", dir.path(), "bpf", 0, "uid=4294967295", 0),
              PosixErrorIs(EINVAL));
  EXPECT_THAT(Mount("none", dir.path(), "bpf", 0, "gid=4294967295", 0),
              PosixErrorIs(EINVAL));
}

TEST_F(BpfFsTest, MountParsesOwnerRadicesAndOctalMode) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(SupportsBpfMountOwnerOptions()));
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  for (const char* option : {"uid=08", "uid=0o7", "gid=0b1", "gid=1_0"}) {
    SCOPED_TRACE(option);
    EXPECT_THAT(Mount("none", dir.path(), "bpf", 0, option, 0),
                PosixErrorIs(EINVAL));
  }

  const Cleanup custom_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("none", dir.path(), "bpf", 0, "uid=+0x64,gid=0310,mode=+750", 0));
  const struct stat st = ASSERT_NO_ERRNO_AND_VALUE(Stat(dir.path()));
  EXPECT_EQ(st.st_uid, 100);
  EXPECT_EQ(st.st_gid, 200);
  EXPECT_EQ(st.st_mode & 07777, 01750);
}

TEST(BpfMountTest, MountRequiresInitialNamespacePrivilege) {
  SKIP_IF(!IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const char* path = dir.path().c_str();
  EXPECT_THAT(InForkedUserMountNamespace([] {}, [path] {
                TEST_CHECK_SUCCESS(mount("none", path, "tmpfs", 0, nullptr));
                TEST_CHECK_SUCCESS(umount(path));
                TEST_CHECK_ERRNO(mount("none", path, "bpf", 0, nullptr), EPERM);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST_F(BpfPinTest, CreationRejectsReservedDottedNames) {
  const std::string dir = JoinPath(mountpoint_.path(), "ordinary");
  ASSERT_THAT(mkdir(dir.c_str(), 0700), SyscallSucceeds());
  const std::string pin = JoinPath(dir, "program");
  ASSERT_THAT(PinProgram(program_.get(), pin), SyscallSucceedsWithValue(0));

  EXPECT_THAT(mkdir(JoinPath(dir, "reserved.dir").c_str(), 0700),
              SyscallFailsWithErrno(EPERM));
  EXPECT_THAT(symlink("program", JoinPath(dir, "reserved.symlink").c_str()),
              SyscallFailsWithErrno(EPERM));
  EXPECT_THAT(link(pin.c_str(), JoinPath(dir, "reserved.link").c_str()),
              SyscallFailsWithErrno(EPERM));
  EXPECT_THAT(rename(pin.c_str(), JoinPath(dir, "reserved.rename").c_str()),
              SyscallFailsWithErrno(EPERM));
  EXPECT_NO_ERRNO(GetPinnedProgram(pin));
}

TEST_F(BpfPinTest, PinInheritsSetgidDirectoryGroup) {
  SKIP_IF(!IsRunningOnGvisor() &&
          (!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_CHOWN)) ||
           !ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_FSETID))));
  const std::string parent = JoinPath(mountpoint_.path(), "group");
  ASSERT_THAT(mkdir(parent.c_str(), 0700), SyscallSucceeds());
  const gid_t group = getegid() == 1 ? 2 : 1;
  ASSERT_THAT(chown(parent.c_str(), -1, group), SyscallSucceeds());
  ASSERT_THAT(chmod(parent.c_str(), 02700), SyscallSucceeds());
  struct stat st = {};
  ASSERT_THAT(stat(parent.c_str(), &st), SyscallSucceeds());
  ASSERT_NE(st.st_mode & S_ISGID, 0);
  ASSERT_EQ(st.st_gid, group);

  const std::string path = JoinPath(parent, "program");
  ASSERT_THAT(PinProgram(program_.get(), path), SyscallSucceedsWithValue(0));
  ASSERT_THAT(stat(path.c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_gid, group);
  const std::string child = JoinPath(parent, "child");
  ASSERT_THAT(mkdir(child.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(stat(child.c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_gid, group);
  EXPECT_NE(st.st_mode & S_ISGID, 0);
}

TEST_F(BpfFsTest, ChangingParentRequiresWriteOnMovedDirectory) {
  const std::string parent = JoinPath(mountpoint_.path(), "parent");
  const std::string child = JoinPath(mountpoint_.path(), "child");
  const std::string renamed = JoinPath(mountpoint_.path(), "renamed");
  const std::string moved = JoinPath(parent, "moved");
  ASSERT_THAT(mkdir(parent.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(child.c_str(), 0500), SyscallSucceeds());

  const AutoCapability no_dac_override(CAP_DAC_OVERRIDE, false);
  ASSERT_THAT(rename(child.c_str(), renamed.c_str()), SyscallSucceeds());
  EXPECT_THAT(rename(renamed.c_str(), moved.c_str()),
              SyscallFailsWithErrno(EACCES));
  ASSERT_THAT(chmod(renamed.c_str(), 0700), SyscallSucceeds());
  EXPECT_THAT(rename(renamed.c_str(), moved.c_str()), SyscallSucceeds());
}

TEST_F(BpfPinTest, DirectoryMoveTransfersParentLink) {
  const std::string from = JoinPath(mountpoint_.path(), "from");
  const std::string to = JoinPath(mountpoint_.path(), "to");
  ASSERT_THAT(mkdir(from.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(to.c_str(), 0700), SyscallSucceeds());
  const std::string child = JoinPath(from, "child");
  const std::string moved = JoinPath(to, "child");
  ASSERT_THAT(mkdir(child.c_str(), 0700), SyscallSucceeds());

  struct stat from_before = {};
  struct stat to_before = {};
  ASSERT_THAT(stat(from.c_str(), &from_before), SyscallSucceeds());
  ASSERT_THAT(stat(to.c_str(), &to_before), SyscallSucceeds());
  ASSERT_THAT(rename(child.c_str(), moved.c_str()), SyscallSucceeds());

  struct stat from_after = {};
  struct stat to_after = {};
  ASSERT_THAT(stat(from.c_str(), &from_after), SyscallSucceeds());
  ASSERT_THAT(stat(to.c_str(), &to_after), SyscallSucceeds());
  EXPECT_EQ(from_after.st_nlink + 1, from_before.st_nlink);
  EXPECT_EQ(to_after.st_nlink, to_before.st_nlink + 1);
  ASSERT_THAT(rmdir(moved.c_str()), SyscallSucceeds());
  ASSERT_THAT(stat(to.c_str(), &to_after), SyscallSucceeds());
  EXPECT_EQ(to_after.st_nlink, to_before.st_nlink);
}

TEST_F(BpfPinTest, LinkChangesUpdateInodeCtimeWithoutChangingMtime) {
  const std::string pin = JoinPath(mountpoint_.path(), "pin");
  const std::string other = JoinPath(mountpoint_.path(), "other");
  ASSERT_THAT(PinProgram(program_.get(), pin), SyscallSucceedsWithValue(0));
  const struct timespec times[] = {{1, 0}, {100, 0}};
  ASSERT_THAT(utimensat(AT_FDCWD, pin.c_str(), times, 0), SyscallSucceeds());
  const FileDescriptor held = ASSERT_NO_ERRNO_AND_VALUE(Open(pin, O_PATH));

  const auto check_ctime = [this](int fd) {
    const struct stat parent =
        ASSERT_NO_ERRNO_AND_VALUE(Stat(mountpoint_.path()));
    const struct stat inode = ASSERT_NO_ERRNO_AND_VALUE(Fstat(fd));
    EXPECT_GE(std::pair(inode.st_ctim.tv_sec, inode.st_ctim.tv_nsec),
              std::pair(parent.st_mtim.tv_sec, parent.st_mtim.tv_nsec));
  };

  ASSERT_THAT(link(pin.c_str(), other.c_str()), SyscallSucceeds());
  check_ctime(held.get());
  ASSERT_THAT(unlink(other.c_str()), SyscallSucceeds());
  check_ctime(held.get());
  ASSERT_THAT(PinProgram(program_.get(), other), SyscallSucceedsWithValue(0));
  const FileDescriptor replaced =
      ASSERT_NO_ERRNO_AND_VALUE(Open(other, O_PATH));
  ASSERT_THAT(rename(pin.c_str(), other.c_str()), SyscallSucceeds());
  check_ctime(held.get());
  check_ctime(replaced.get());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Fstat(held.get())).st_mtime, 100);
}

TEST_F(BpfPinTest, RenamePinOverPinKeepsPreviouslyRetrievedProgram) {
  const std::string source = JoinPath(mountpoint_.path(), "source");
  const std::string destination = JoinPath(mountpoint_.path(), "destination");
  const FileDescriptor old_program = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());
  ASSERT_THAT(PinProgram(program_.get(), source), SyscallSucceedsWithValue(0));
  ASSERT_THAT(PinProgram(old_program.get(), destination),
              SyscallSucceedsWithValue(0));
  const FileDescriptor before =
      ASSERT_NO_ERRNO_AND_VALUE(GetPinnedProgram(destination));
  ASSERT_THAT(rename(source.c_str(), destination.c_str()), SyscallSucceeds());
  EXPECT_THAT(GetPinnedProgram(source), PosixErrorIs(ENOENT));
  const FileDescriptor after =
      ASSERT_NO_ERRNO_AND_VALUE(GetPinnedProgram(destination));

  Mounter mounter{ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir())};
  const Cgroup root = ASSERT_NO_ERRNO_AND_VALUE(mounter.MountCgroup2fs());
  Cgroup cgroup = ASSERT_NO_ERRNO_AND_VALUE(root.CreateChild("pin-replace"));
  const Cleanup remove_cgroup([&cgroup] { EXPECT_NO_ERRNO(cgroup.Delete()); });
  const FileDescriptor target =
      ASSERT_NO_ERRNO_AND_VALUE(Open(cgroup.Path(), O_RDONLY | O_DIRECTORY));
  ASSERT_THAT(AttachProgram(before.get(), target.get(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());
  EXPECT_THAT(AttachProgram(old_program.get(), target.get(), BPF_F_ALLOW_MULTI),
              SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(AttachProgram(after.get(), target.get(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());
  EXPECT_THAT(AttachProgram(program_.get(), target.get(), BPF_F_ALLOW_MULTI),
              SyscallFailsWithErrno(EINVAL));
  BpfAttrProgQuery query = MakeQueryAttr(target.get(), 0, nullptr);
  ASSERT_THAT(bpf(BPF_PROG_QUERY, &query, sizeof(query)), SyscallSucceeds());
  EXPECT_EQ(query.prog_cnt, 2);
}

TEST_F(BpfPinTest, RenameBetweenHardLinksPreservesBothNames) {
  const std::string first = JoinPath(mountpoint_.path(), "first");
  const std::string second = JoinPath(mountpoint_.path(), "second");
  ASSERT_THAT(PinProgram(program_.get(), first), SyscallSucceedsWithValue(0));
  ASSERT_THAT(link(first.c_str(), second.c_str()), SyscallSucceeds());
  const struct stat before = ASSERT_NO_ERRNO_AND_VALUE(Stat(first));
  ASSERT_EQ(before.st_nlink, 2);
  ASSERT_THAT(rename(first.c_str(), second.c_str()), SyscallSucceeds());

  const std::string* const names[] = {&first, &second};
  for (const std::string* name : names) {
    SCOPED_TRACE(*name);
    const struct stat after = ASSERT_NO_ERRNO_AND_VALUE(Stat(*name));
    EXPECT_EQ(after.st_ino, before.st_ino);
    EXPECT_EQ(after.st_nlink, before.st_nlink);
    EXPECT_NO_ERRNO(GetPinnedProgram(*name));
  }
}

TEST_F(BpfPinTest, SameInodeRenameRequiresSearchNotWriteDAC) {
  const std::string from = JoinPath(mountpoint_.path(), "from");
  const std::string to = JoinPath(mountpoint_.path(), "to");
  ASSERT_THAT(mkdir(from.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(to.c_str(), 0700), SyscallSucceeds());
  const std::string first = JoinPath(from, "first");
  const std::string second = JoinPath(to, "second");
  const std::string missing = JoinPath(to, "missing");
  ASSERT_THAT(PinProgram(program_.get(), first), SyscallSucceedsWithValue(0));
  ASSERT_THAT(link(first.c_str(), second.c_str()), SyscallSucceeds());
  ASSERT_THAT(chmod(from.c_str(), 0500), SyscallSucceeds());
  ASSERT_THAT(chmod(to.c_str(), 0500), SyscallSucceeds());
  const AutoCapability no_dac_override(CAP_DAC_OVERRIDE, false);
  const AutoCapability no_dac_search(CAP_DAC_READ_SEARCH, false);
  const unsigned int no_op_flags[] = {0, RENAME_EXCHANGE, RENAME_WHITEOUT};
  for (const unsigned int flags : no_op_flags) {
    SCOPED_TRACE(flags);
    ASSERT_THAT(
        renameat2(AT_FDCWD, first.c_str(), AT_FDCWD, second.c_str(), flags),
        SyscallSucceeds());
  }
  EXPECT_THAT(renameat2(AT_FDCWD, first.c_str(), AT_FDCWD, second.c_str(),
                        RENAME_NOREPLACE),
              SyscallFailsWithErrno(EEXIST));
  EXPECT_THAT(renameat2(AT_FDCWD, first.c_str(), AT_FDCWD, second.c_str(),
                        RENAME_EXCHANGE | RENAME_WHITEOUT),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(rename(first.c_str(), missing.c_str()),
              SyscallFailsWithErrno(EACCES));
  ASSERT_THAT(chmod(to.c_str(), 0400), SyscallSucceeds());
  EXPECT_THAT(rename(first.c_str(), second.c_str()),
              SyscallFailsWithErrno(EACCES));
  ASSERT_THAT(chmod(to.c_str(), 0500), SyscallSucceeds());

  ASSERT_THAT(mount(nullptr, mountpoint_.path().c_str(), nullptr,
                    MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());
  EXPECT_THAT(rename(first.c_str(), second.c_str()),
              SyscallFailsWithErrno(EROFS));
}

TEST_F(BpfPinTest, HardlinkWatchSurvivesReplacementAndUnlink) {
  const std::string watched = JoinPath(mountpoint_.path(), "watched");
  const std::string replaced = JoinPath(mountpoint_.path(), "replaced");
  const std::string removed = JoinPath(mountpoint_.path(), "removed");
  const std::string source = JoinPath(mountpoint_.path(), "source");
  ASSERT_THAT(PinProgram(program_.get(), watched), SyscallSucceedsWithValue(0));
  ASSERT_THAT(PinProgram(program_.get(), source), SyscallSucceedsWithValue(0));
  ASSERT_THAT(link(watched.c_str(), replaced.c_str()), SyscallSucceeds());
  ASSERT_THAT(link(watched.c_str(), removed.c_str()), SyscallSucceeds());
  int notify_fd;
  ASSERT_THAT(notify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC),
              SyscallSucceeds());
  const FileDescriptor notify(notify_fd);
  int wd;
  ASSERT_THAT(wd = inotify_add_watch(notify.get(), watched.c_str(),
                                     IN_DELETE_SELF | IN_MODIFY | IN_ATTRIB),
              SyscallSucceeds());
  struct inotify_event event = {};

  ASSERT_THAT(rename(source.c_str(), replaced.c_str()), SyscallSucceeds());
  ASSERT_THAT(read(notify.get(), &event, sizeof(event)),
              SyscallSucceedsWithValue(sizeof(event)));
  EXPECT_EQ(event.wd, wd);
  EXPECT_EQ(event.mask, IN_ATTRIB);
  const struct timespec times[] = {{0, UTIME_OMIT}, {123, 0}};
  ASSERT_THAT(utimensat(AT_FDCWD, watched.c_str(), times, 0),
              SyscallSucceeds());
  ASSERT_THAT(read(notify.get(), &event, sizeof(event)),
              SyscallSucceedsWithValue(sizeof(event)));
  EXPECT_EQ(event.wd, wd);
  EXPECT_EQ(event.mask, IN_MODIFY);
  ASSERT_THAT(unlink(removed.c_str()), SyscallSucceeds());
  ASSERT_THAT(read(notify.get(), &event, sizeof(event)),
              SyscallSucceedsWithValue(sizeof(event)));
  EXPECT_EQ(event.wd, wd);
  EXPECT_EQ(event.mask, IN_ATTRIB);

  FileDescriptor held = ASSERT_NO_ERRNO_AND_VALUE(Open(watched, O_PATH));
  ASSERT_THAT(unlink(watched.c_str()), SyscallSucceeds());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Fstat(held.get())).st_nlink, 0);
  ASSERT_THAT(read(notify.get(), &event, sizeof(event)),
              SyscallSucceedsWithValue(sizeof(event)));
  EXPECT_EQ(event.wd, wd);
  EXPECT_EQ(event.mask, IN_ATTRIB);
  ASSERT_THAT(read(notify.get(), &event, sizeof(event)),
              SyscallFailsWithErrno(EAGAIN));

  held.reset();
  ASSERT_THAT(read(notify.get(), &event, sizeof(event)),
              SyscallSucceedsWithValue(sizeof(event)));
  EXPECT_EQ(event.wd, wd);
  EXPECT_EQ(event.mask, IN_DELETE_SELF);
  ASSERT_THAT(read(notify.get(), &event, sizeof(event)),
              SyscallSucceedsWithValue(sizeof(event)));
  EXPECT_EQ(event.wd, wd);
  EXPECT_EQ(event.mask, IN_IGNORED);
}

TEST_F(BpfPinTest, HardlinkWatchDeletionDoesNotWaitForUnlinkedAlias) {
  const std::string watched = JoinPath(mountpoint_.path(), "watched");
  const std::string alias = JoinPath(mountpoint_.path(), "alias");
  ASSERT_THAT(PinProgram(program_.get(), watched), SyscallSucceedsWithValue(0));
  ASSERT_THAT(link(watched.c_str(), alias.c_str()), SyscallSucceeds());

  int notify_fd;
  ASSERT_THAT(notify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC),
              SyscallSucceeds());
  const FileDescriptor notify(notify_fd);
  int wd;
  ASSERT_THAT(
      wd = inotify_add_watch(notify.get(), watched.c_str(), IN_DELETE_SELF),
      SyscallSucceeds());
  const FileDescriptor held = ASSERT_NO_ERRNO_AND_VALUE(Open(alias, O_PATH));

  struct inotify_event events[2] = {};
  ASSERT_THAT(unlink(alias.c_str()), SyscallSucceeds());
  ASSERT_THAT(read(notify.get(), events, sizeof(events)),
              SyscallFailsWithErrno(EAGAIN));
  ASSERT_THAT(unlink(watched.c_str()), SyscallSucceeds());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Fstat(held.get())).st_nlink, 0);
  ASSERT_THAT(read(notify.get(), events, sizeof(events)),
              SyscallSucceedsWithValue(sizeof(events)));
  EXPECT_EQ(events[0].wd, wd);
  EXPECT_EQ(events[0].mask, IN_DELETE_SELF);
  EXPECT_EQ(events[1].wd, wd);
  EXPECT_EQ(events[1].mask, IN_IGNORED);
}

TEST_F(BpfPinTest, HardlinkWatchDeletionCanBeTriggeredByOlderAliasClose) {
  const std::string watched = JoinPath(mountpoint_.path(), "watched");
  const std::string alias = JoinPath(mountpoint_.path(), "alias");
  ASSERT_THAT(PinProgram(program_.get(), watched), SyscallSucceedsWithValue(0));
  ASSERT_THAT(link(watched.c_str(), alias.c_str()), SyscallSucceeds());

  int notify_fd;
  ASSERT_THAT(notify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC),
              SyscallSucceeds());
  const FileDescriptor notify(notify_fd);
  int wd;
  ASSERT_THAT(
      wd = inotify_add_watch(notify.get(), watched.c_str(), IN_DELETE_SELF),
      SyscallSucceeds());
  const FileDescriptor last = ASSERT_NO_ERRNO_AND_VALUE(Open(watched, O_PATH));
  FileDescriptor older = ASSERT_NO_ERRNO_AND_VALUE(Open(alias, O_PATH));
  ASSERT_THAT(unlink(alias.c_str()), SyscallSucceeds());
  ASSERT_THAT(unlink(watched.c_str()), SyscallSucceeds());
  struct inotify_event events[2] = {};
  ASSERT_THAT(read(notify.get(), events, sizeof(events)),
              SyscallFailsWithErrno(EAGAIN));
  older.reset();
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Fstat(last.get())).st_nlink, 0);
  ASSERT_THAT(read(notify.get(), events, sizeof(events)),
              SyscallSucceedsWithValue(sizeof(events)));
  EXPECT_EQ(events[0].wd, wd);
  EXPECT_EQ(events[0].mask, IN_DELETE_SELF);
  EXPECT_EQ(events[1].wd, wd);
  EXPECT_EQ(events[1].mask, IN_IGNORED);
}

TEST_F(BpfPinTest, RejectedRenamePreservesEntriesAndLinkCounts) {
  const std::string from = JoinPath(mountpoint_.path(), "from");
  const std::string to = JoinPath(mountpoint_.path(), "to");
  const std::string source_dir = JoinPath(from, "child");
  const std::string destination_dir = JoinPath(to, "child");
  const std::string nested_dir = JoinPath(destination_dir, "nested");
  const std::string source_pin = JoinPath(from, "program");
  const std::string destination_pin = JoinPath(to, "program");
  ASSERT_THAT(mkdir(from.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(to.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(source_dir.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(destination_dir.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(nested_dir.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(PinProgram(program_.get(), source_pin),
              SyscallSucceedsWithValue(0));
  ASSERT_THAT(PinProgram(program_.get(), destination_pin),
              SyscallSucceedsWithValue(0));

  const struct {
    const std::string& path;
    struct stat before;
  } entries[] = {
      {from, ASSERT_NO_ERRNO_AND_VALUE(Stat(from))},
      {to, ASSERT_NO_ERRNO_AND_VALUE(Stat(to))},
      {source_dir, ASSERT_NO_ERRNO_AND_VALUE(Stat(source_dir))},
      {destination_dir, ASSERT_NO_ERRNO_AND_VALUE(Stat(destination_dir))},
      {nested_dir, ASSERT_NO_ERRNO_AND_VALUE(Stat(nested_dir))},
      {source_pin, ASSERT_NO_ERRNO_AND_VALUE(Stat(source_pin))},
      {destination_pin, ASSERT_NO_ERRNO_AND_VALUE(Stat(destination_pin))},
  };
  ASSERT_THAT(rename(source_dir.c_str(), destination_pin.c_str()),
              SyscallFailsWithErrno(ENOTDIR));
  ASSERT_THAT(rename(source_pin.c_str(), destination_dir.c_str()),
              SyscallFailsWithErrno(EISDIR));
  ASSERT_THAT(rename(source_dir.c_str(), destination_dir.c_str()),
              SyscallFailsWithErrno(ENOTEMPTY));

  for (const auto& entry : entries) {
    SCOPED_TRACE(entry.path);
    const struct stat after = ASSERT_NO_ERRNO_AND_VALUE(Stat(entry.path));
    EXPECT_EQ(after.st_ino, entry.before.st_ino);
    EXPECT_EQ(after.st_nlink, entry.before.st_nlink);
  }
}

TEST_F(BpfFsTest, ReplacingEmptyDirectoriesUpdatesParentLinks) {
  const std::string from = JoinPath(mountpoint_.path(), "from");
  const std::string to = JoinPath(mountpoint_.path(), "to");
  const std::string source = JoinPath(from, "source");
  const std::string destination = JoinPath(to, "destination");
  const std::string sibling = JoinPath(to, "sibling");
  ASSERT_THAT(mkdir(from.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(to.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(source.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(destination.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(sibling.c_str(), 0700), SyscallSucceeds());
  const struct stat from_before = ASSERT_NO_ERRNO_AND_VALUE(Stat(from));
  const struct stat to_before = ASSERT_NO_ERRNO_AND_VALUE(Stat(to));
  const struct stat source_before = ASSERT_NO_ERRNO_AND_VALUE(Stat(source));
  const FileDescriptor replaced = ASSERT_NO_ERRNO_AND_VALUE(
      Open(destination, O_PATH | O_DIRECTORY));

  ASSERT_THAT(rename(source.c_str(), destination.c_str()), SyscallSucceeds());
  EXPECT_THAT(Stat(source), PosixErrorIs(ENOENT));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Stat(destination)).st_ino,
            source_before.st_ino);
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Fstat(replaced.get())).st_nlink, 0);
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Stat(from)).st_nlink + 1,
            from_before.st_nlink);
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Stat(to)).st_nlink, to_before.st_nlink);

  ASSERT_THAT(rename(destination.c_str(), sibling.c_str()), SyscallSucceeds());
  EXPECT_THAT(Stat(destination), PosixErrorIs(ENOENT));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Stat(sibling)).st_ino,
            source_before.st_ino);
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Stat(to)).st_nlink + 1,
            to_before.st_nlink);
}

TEST_F(BpfFsTest, SymlinkDescriptorStatfsReportsEffectiveMountFlags) {
  const std::string link_path = JoinPath(mountpoint_.path(), "symlink");
  ASSERT_THAT(symlink("missing", link_path.c_str()), SyscallSucceeds());
  const TempPath alias = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const Cleanup bind = ASSERT_NO_ERRNO_AND_VALUE(
      Mount(mountpoint_.path(), alias.path(), "", MS_BIND, "", 0));
  ASSERT_THAT(mount(nullptr, alias.path().c_str(), nullptr,
                    MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());

  const FileDescriptor original =
      ASSERT_NO_ERRNO_AND_VALUE(Open(link_path, O_PATH | O_NOFOLLOW));
  const FileDescriptor bound = ASSERT_NO_ERRNO_AND_VALUE(
      Open(JoinPath(alias.path(), "symlink"), O_PATH | O_NOFOLLOW));
  struct statfs st = {};
  ASSERT_THAT(fstatfs(original.get(), &st), SyscallSucceeds());
  EXPECT_EQ(st.f_type, BPF_FS_MAGIC);
  EXPECT_EQ(st.f_flags & ST_RDONLY, 0);
  ASSERT_THAT(fstatfs(bound.get(), &st), SyscallSucceeds());
  EXPECT_EQ(st.f_type, BPF_FS_MAGIC);
  EXPECT_NE(st.f_flags & ST_RDONLY, 0);
}

TEST_F(BpfPinTest, SymlinkRetainsMetadataAndTargetAfterDescriptorClose) {
  SKIP_IF(!IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_CHOWN)));
  const std::string program = JoinPath(mountpoint_.path(), "program");
  const std::string symlink_path = JoinPath(mountpoint_.path(), "alias");
  ASSERT_THAT(PinProgram(program_.get(), program), SyscallSucceedsWithValue(0));
  const struct stat target_before = ASSERT_NO_ERRNO_AND_VALUE(Stat(program));
  ASSERT_THAT(symlink("program", symlink_path.c_str()), SyscallSucceeds());
  const struct stat initial = ASSERT_NO_ERRNO_AND_VALUE(Lstat(symlink_path));
  const gid_t group = initial.st_gid == 1 ? 2 : 1;
  const struct timespec times[] = {{123, 456}, {789, 123}};
  ASSERT_THAT(lchown(symlink_path.c_str(), -1, group), SyscallSucceeds());
  ASSERT_THAT(utimensat(AT_FDCWD, symlink_path.c_str(), times,
                        AT_SYMLINK_NOFOLLOW),
              SyscallSucceeds());

  FileDescriptor link_fd = ASSERT_NO_ERRNO_AND_VALUE(
      Open(symlink_path, O_PATH | O_NOFOLLOW));
  link_fd.reset();

  const TempPath alias = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const Cleanup bind = ASSERT_NO_ERRNO_AND_VALUE(
      Mount(mountpoint_.path(), alias.path(), "", MS_BIND, "", 0));
  ASSERT_THAT(mount(nullptr, alias.path().c_str(), nullptr,
                    MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());
  const std::string bound_link = JoinPath(alias.path(), "alias");
  EXPECT_THAT(lchown(bound_link.c_str(), -1, initial.st_gid),
              SyscallFailsWithErrno(EROFS));
  const struct timespec changed_times[] = {{234, 0}, {345, 0}};
  EXPECT_THAT(utimensat(AT_FDCWD, bound_link.c_str(), changed_times,
                        AT_SYMLINK_NOFOLLOW),
              SyscallFailsWithErrno(EROFS));

  const struct stat after = ASSERT_NO_ERRNO_AND_VALUE(Lstat(symlink_path));
  EXPECT_TRUE(S_ISLNK(after.st_mode));
  EXPECT_EQ(after.st_ino, initial.st_ino);
  EXPECT_EQ(after.st_gid, group);
  EXPECT_EQ(after.st_atim.tv_sec, times[0].tv_sec);
  EXPECT_EQ(after.st_atim.tv_nsec, times[0].tv_nsec);
  EXPECT_EQ(after.st_mtim.tv_sec, times[1].tv_sec);
  EXPECT_EQ(after.st_mtim.tv_nsec, times[1].tv_nsec);
  const struct stat target_after = ASSERT_NO_ERRNO_AND_VALUE(Stat(program));
  EXPECT_EQ(target_after.st_gid, target_before.st_gid);
  EXPECT_EQ(target_after.st_mtim.tv_sec, target_before.st_mtim.tv_sec);
  EXPECT_EQ(target_after.st_mtim.tv_nsec, target_before.st_mtim.tv_nsec);
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(ReadLink(bound_link)), "program");
  EXPECT_NO_ERRNO(GetPinnedProgram(bound_link));

  ASSERT_THAT(unlink(program.c_str()), SyscallSucceeds());
  EXPECT_THAT(GetPinnedProgram(bound_link), PosixErrorIs(ENOENT));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(ReadLink(bound_link)), "program");
}

TEST_F(BpfFsTest, GetRejectsOrdinaryFileThroughReadOnlyBind) {
  const TempPath source = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const Cleanup tmpfs = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("none", source.path(), "tmpfs", 0, "", 0));
  const std::string ordinary = JoinPath(source.path(), "ordinary");
  ASSERT_NO_ERRNO(Open(ordinary, O_CREAT | O_EXCL | O_WRONLY, 0600));

  const TempPath alias = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const Cleanup bind = ASSERT_NO_ERRNO_AND_VALUE(
      Mount(source.path(), alias.path(), "", MS_BIND, "", 0));
  ASSERT_THAT(mount(nullptr, alias.path().c_str(), nullptr,
                    MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());
  ASSERT_THAT(chmod(ordinary.c_str(), 0640), SyscallSucceeds());
  const std::string bound_file = JoinPath(alias.path(), "ordinary");
  ASSERT_THAT(open(bound_file.c_str(), O_WRONLY), SyscallFailsWithErrno(EROFS));
  ASSERT_THAT(access(bound_file.c_str(), W_OK), SyscallFailsWithErrno(EROFS));
  EXPECT_THAT(GetPinnedProgram(bound_file), PosixErrorIs(EACCES));
  EXPECT_THAT(GetPinnedProgram(bound_file, BPF_F_RDONLY), PosixErrorIs(EACCES));
  EXPECT_THAT(GetPinnedProgram(bound_file, BPF_F_WRONLY), PosixErrorIs(EACCES));
  EXPECT_THAT(GetPinnedProgram(JoinPath(alias.path(), "missing")),
              PosixErrorIs(ENOENT));
}

static bool bpfObjectCallsReachValidation() {
  if (IsRunningOnGvisor()) {
    return true;
  }
  const int rc = bpf(BPF_OBJ_PIN, reinterpret_cast<void*>(-1), 1);
  return rc != -1 || (errno != EPERM && errno != ENOSYS);
}

TEST(BpfObjectTest, EmptyPinAttributeDoesNotAccessUserMemory) {
  SKIP_IF(!bpfObjectCallsReachValidation());
  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDONLY));
  EXPECT_THAT(InForkedProcess([regular_fd = fd.get()] {
                TEST_CHECK_SUCCESS(dup2(regular_fd, STDIN_FILENO));
                void* const invalid = reinterpret_cast<void*>(-1);
                TEST_CHECK_ERRNO(bpf(BPF_OBJ_PIN, invalid, 0), EINVAL);
                TEST_CHECK_ERRNO(bpf(BPF_OBJ_PIN, invalid, 1), EFAULT);
              }),
              IsPosixErrorOkAndHolds(0));
}

void CheckBpfAttrUnionBoundary(std::initializer_list<int> commands) {
  constexpr size_t kSignatureOffset = offsetof(BpfAttrProgLoad, signature);
  size_t union_size = kBpfAttrSize;
  if (!IsRunningOnGvisor()) {
    const auto version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    SKIP_IF(version.major < 6 || (version.major == 6 && version.minor < 9));
    if (version.major == 6 && version.minor < 18) {
      union_size = kSignatureOffset;
    }
  }

  for (int cmd : commands) {
    SCOPED_TRACE(cmd);
    uint8_t attr[kBpfAttrSize + 1] = {};
    for (size_t offset : {kSignatureOffset - 1, kSignatureOffset,
                          kBpfAttrSize - 1, kBpfAttrSize}) {
      SCOPED_TRACE(offset);
      attr[offset] = 1;
      EXPECT_THAT(bpf(cmd, attr, offset + 1),
                  SyscallFailsWithErrno(offset < union_size ? EINVAL : E2BIG));
      attr[offset] = 0;
    }
  }
}

TEST(BpfObjectTest, DistinguishesUnionPaddingFromExtensions) {
  SKIP_IF(!bpfObjectCallsReachValidation());
  CheckBpfAttrUnionBoundary({BPF_OBJ_PIN, BPF_OBJ_GET});
}

TEST_F(EbpfTest, DistinguishesUnionPaddingFromExtensions) {
  CheckBpfAttrUnionBoundary({BPF_PROG_ATTACH, BPF_PROG_QUERY});
}

TEST_F(BpfPinTest, ObjectChecksUnionExtensionBeforeCopyIn) {
  const Mapping pages = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(2 * kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  auto* attr = static_cast<uint8_t*>(pages.ptr()) + kPageSize - 16;
  ASSERT_THAT(mprotect(pages.ptr(), kPageSize, PROT_NONE), SyscallSucceeds());
  for (int cmd : {BPF_OBJ_PIN, BPF_OBJ_GET}) {
    attr[kPageSize - 1] = 1;
    EXPECT_THAT(bpf(cmd, attr, kPageSize), SyscallFailsWithErrno(E2BIG));
    attr[kPageSize - 1] = 0;
    EXPECT_THAT(bpf(cmd, attr, kPageSize), SyscallFailsWithErrno(EFAULT));
  }
}

TEST_F(BpfPinTest, NonzeroExtensionPrecedesUnreadablePage) {
  const Mapping pages = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(2 * kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  auto* boundary = static_cast<uint8_t*>(pages.ptr()) + kPageSize;
  ASSERT_THAT(mprotect(boundary, kPageSize, PROT_NONE), SyscallSucceeds());
  auto* attr = boundary - 256;
  for (int cmd : {BPF_OBJ_PIN, BPF_OBJ_GET}) {
    attr[200] = 1;
    EXPECT_THAT(bpf(cmd, attr, 512), SyscallFailsWithErrno(E2BIG));
    attr[200] = 0;
    EXPECT_THAT(bpf(cmd, attr, 512), SyscallFailsWithErrno(EFAULT));
  }
}

TEST_F(BpfPinTest, ObjectAttributesEndAfterPathFD) {
  const std::string path = JoinPath(mountpoint_.path(), "program");
  union bpf_attr attr = {};
  attr.pathname = reinterpret_cast<uint64_t>(path.c_str());
  auto* bytes = reinterpret_cast<uint8_t*>(&attr);

  attr.bpf_fd = program_.get();
  for (size_t i = 20; i < 24; ++i) {
    bytes[i] = 1;
    EXPECT_THAT(bpf(BPF_OBJ_PIN, &attr, i + 1), SyscallFailsWithErrno(EINVAL));
    bytes[i] = 0;
  }
  ASSERT_THAT(bpf(BPF_OBJ_PIN, &attr, 12), SyscallSucceedsWithValue(0));

  attr.bpf_fd = 0;
  for (size_t i = 20; i < 24; ++i) {
    bytes[i] = 1;
    EXPECT_THAT(bpf(BPF_OBJ_GET, &attr, i + 1), SyscallFailsWithErrno(EINVAL));
    bytes[i] = 0;
  }
  const int fd = bpf(BPF_OBJ_GET, &attr, 8);
  ASSERT_THAT(fd, SyscallSucceeds());
  const FileDescriptor pinned(fd);
}

TEST_F(BpfPinTest, PinAndGetWithPathFD) {
  if (!IsRunningOnGvisor()) {
    const auto version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    SKIP_IF(version.major < 6 || (version.major == 6 && version.minor < 5));
  }

  const std::string sub = JoinPath(mountpoint_.path(), "sub");
  ASSERT_THAT(mkdir(sub.c_str(), 0700), SyscallSucceeds());
  const FileDescriptor dir_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(sub, O_RDONLY | O_DIRECTORY));
  const FileDescriptor path_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(sub, O_PATH | O_DIRECTORY));

  EXPECT_THAT(PinProgramAt(program_.get(), dir_fd.get(), "missing_flag", 0),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(PinProgramAt(program_.get(), 99999, "bad_fd", BPF_F_PATH_FD),
              SyscallFailsWithErrno(EBADF));
  ASSERT_THAT(
      PinProgramAt(program_.get(), dir_fd.get(), "rel_prog", BPF_F_PATH_FD),
      SyscallSucceedsWithValue(0));
  EXPECT_THAT(GetPinnedProgramAt(dir_fd.get(), "rel_prog", 0),
              PosixErrorIs(EINVAL));
  EXPECT_THAT(GetPinnedProgramAt(99999, "rel_prog", BPF_F_PATH_FD),
              PosixErrorIs(EBADF));

  const FileDescriptor from_path_fd = ASSERT_NO_ERRNO_AND_VALUE(
      GetPinnedProgramAt(path_fd.get(), "rel_prog", BPF_F_PATH_FD));
  const FileDescriptor from_abs =
      ASSERT_NO_ERRNO_AND_VALUE(GetPinnedProgram(JoinPath(sub, "rel_prog")));

  const TempPath regular_file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const FileDescriptor reg_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(regular_file.path(), O_RDONLY));
  EXPECT_THAT(
      PinProgramAt(program_.get(), reg_fd.get(), "not_dir", BPF_F_PATH_FD),
      SyscallFailsWithErrno(ENOTDIR));
  EXPECT_THAT(GetPinnedProgramAt(reg_fd.get(), "not_dir", BPF_F_PATH_FD),
              PosixErrorIs(ENOTDIR));

  Mounter mounter{ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir())};
  const Cgroup root = ASSERT_NO_ERRNO_AND_VALUE(mounter.MountCgroup2fs());
  Cgroup cgroup = ASSERT_NO_ERRNO_AND_VALUE(root.CreateChild("pin-path-fd"));
  const Cleanup remove_cgroup([&cgroup] { EXPECT_NO_ERRNO(cgroup.Delete()); });
  const FileDescriptor target =
      ASSERT_NO_ERRNO_AND_VALUE(Open(cgroup.Path(), O_RDONLY | O_DIRECTORY));
  ASSERT_THAT(AttachProgram(from_path_fd.get(), target.get(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());
  EXPECT_THAT(AttachProgram(from_abs.get(), target.get(), BPF_F_ALLOW_MULTI),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(BpfPinTest, HardLinkOutlivesFirstPinUnlink) {
  const std::string first = JoinPath(mountpoint_.path(), "first");
  const std::string second = JoinPath(mountpoint_.path(), "second");
  ASSERT_THAT(PinProgram(program_.get(), first), SyscallSucceedsWithValue(0));
  ASSERT_THAT(link(first.c_str(), second.c_str()), SyscallSucceeds());
  program_.reset();

  ASSERT_THAT(unlink(first.c_str()), SyscallSucceeds());
  EXPECT_THAT(GetPinnedProgram(first), PosixErrorIs(ENOENT));
  const FileDescriptor retrieved =
      ASSERT_NO_ERRNO_AND_VALUE(GetPinnedProgram(second));

  Mounter mounter{ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir())};
  const Cgroup root = ASSERT_NO_ERRNO_AND_VALUE(mounter.MountCgroup2fs());
  Cgroup cgroup = ASSERT_NO_ERRNO_AND_VALUE(root.CreateChild("pin-hardlink"));
  const Cleanup remove_cgroup([&cgroup] { EXPECT_NO_ERRNO(cgroup.Delete()); });
  const FileDescriptor target =
      ASSERT_NO_ERRNO_AND_VALUE(Open(cgroup.Path(), O_RDONLY | O_DIRECTORY));
  ASSERT_THAT(AttachProgram(retrieved.get(), target.get(), BPF_F_ALLOW_MULTI),
              SyscallSucceeds());
  BpfAttrProgQuery query = MakeQueryAttr(target.get(), 0, nullptr);
  ASSERT_THAT(bpf(BPF_PROG_QUERY, &query, sizeof(query)), SyscallSucceeds());
  EXPECT_EQ(query.prog_cnt, 1);

  ASSERT_THAT(unlink(second.c_str()), SyscallSucceeds());
  EXPECT_THAT(GetPinnedProgram(second), PosixErrorIs(ENOENT));
}

TEST_F(BpfPinTest, OpenCreateAndMknodRestrictions) {
  struct statfs stfs = {};
  ASSERT_THAT(statfs(mountpoint_.path().c_str(), &stfs), SyscallSucceeds());
  EXPECT_EQ(stfs.f_type, BPF_FS_MAGIC);

  const std::string pin = JoinPath(mountpoint_.path(), "program");
  ASSERT_THAT(PinProgram(program_.get(), pin), SyscallSucceedsWithValue(0));
  EXPECT_THAT(open(pin.c_str(), O_RDONLY), SyscallFailsWithErrno(EIO));
  EXPECT_THAT(
      open(JoinPath(mountpoint_.path(), "plain").c_str(), O_CREAT | O_RDWR, 0600),
      SyscallFailsWithErrno(EACCES));
  EXPECT_THAT(mknod(JoinPath(mountpoint_.path(), "node").c_str(),
                    S_IFIFO | 0600, 0),
              SyscallFailsWithErrno(EPERM));
}

TEST_F(BpfFsTest, MountOptionsAndSysFsMountpoint) {
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const Cleanup custom_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("none", dir.path(), "bpf", 0, "uid=100,gid=200,mode=0750,unknown=1",
            0));
  const struct stat st = ASSERT_NO_ERRNO_AND_VALUE(Stat(dir.path()));
  EXPECT_EQ(st.st_mode & 07777, 01750);
  struct statfs stfs = {};
  ASSERT_THAT(statfs(dir.path().c_str(), &stfs), SyscallSucceeds());
  EXPECT_EQ(stfs.f_type, BPF_FS_MAGIC);

  const auto entries = ASSERT_NO_ERRNO_AND_VALUE(ProcSelfMountInfoEntries());
  const auto entry = std::find_if(entries.begin(), entries.end(),
                                  [&dir](const ProcMountInfoEntry& e) {
                                    return e.mount_point == dir.path();
                                  });
  ASSERT_NE(entry, entries.end());
  const auto opts = ParseMountOptions(entry->super_opts);
  EXPECT_THAT(opts, ::testing::Contains(::testing::Pair("mode", "750")));
  if (ASSERT_NO_ERRNO_AND_VALUE(SupportsBpfMountOwnerOptions())) {
    EXPECT_EQ(st.st_uid, 100);
    EXPECT_EQ(st.st_gid, 200);
    EXPECT_THAT(opts, ::testing::Contains(::testing::Pair("uid", "100")));
    EXPECT_THAT(opts, ::testing::Contains(::testing::Pair("gid", "200")));
  }

  if (IsRunningOnGvisor()) {
    const struct stat sys_bpf = ASSERT_NO_ERRNO_AND_VALUE(Stat("/sys/fs/bpf"));
    EXPECT_TRUE(S_ISDIR(sys_bpf.st_mode));
  }
}

TEST_F(BpfFsTest, MountInfoReflectsCurrentRootMode) {
  for (mode_t mode : {0755, 01777}) {
    ASSERT_THAT(chmod(mountpoint_.path().c_str(), mode), SyscallSucceeds());
    const auto entries = ASSERT_NO_ERRNO_AND_VALUE(ProcSelfMountInfoEntries());
    const auto entry = std::find_if(entries.begin(), entries.end(),
                                    [this](const ProcMountInfoEntry& e) {
                                      return e.mount_point == mountpoint_.path();
                                    });
    ASSERT_NE(entry, entries.end());
    const auto opts = ParseMountOptions(entry->super_opts);
    if (mode == 0755) {
      ASSERT_TRUE(opts.contains("mode"));
      EXPECT_EQ(opts.at("mode"), "755");
    } else {
      EXPECT_FALSE(opts.contains("mode"));
    }
  }
}

TEST_F(BpfFsTest, BindMountReportsSubdirectoryOptions) {
  const std::string sub = JoinPath(mountpoint_.path(), "sub");
  ASSERT_THAT(mkdir(sub.c_str(), 0700), SyscallSucceeds());
  const TempPath alias = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const Cleanup bind = ASSERT_NO_ERRNO_AND_VALUE(
      Mount(sub, alias.path(), "", MS_BIND, "", 0));

  ASSERT_THAT(chmod(sub.c_str(), 0755), SyscallSucceeds());
  const auto info = ASSERT_NO_ERRNO_AND_VALUE(ProcSelfMountInfoEntries());
  const auto mounts = ASSERT_NO_ERRNO_AND_VALUE(ProcSelfMountsEntries());
  const auto is_alias = [&alias](const auto& entry) {
    return entry.mount_point == alias.path();
  };
  const auto i = std::find_if(info.begin(), info.end(), is_alias);
  const auto m = std::find_if(mounts.begin(), mounts.end(), is_alias);
  ASSERT_NE(i, info.end());
  ASSERT_NE(m, mounts.end());
  EXPECT_THAT(ParseMountOptions(i->super_opts),
              ::testing::Contains(::testing::Pair("mode", "755")));
  EXPECT_THAT(ParseMountOptions(m->mount_opts),
              ::testing::Contains(::testing::Pair("mode", "755")));
}

TEST_F(BpfFsTest, InheritedFsopenRequiresCreatorPrivilege) {
  SKIP_IF(!IsRunningOnGvisor() &&
          !ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));
  const int fd = syscall(SYS_fsopen, "bpf", 0);
  SKIP_IF(!IsRunningOnGvisor() && fd < 0 &&
          (errno == ENOSYS || errno == EPERM));
  ASSERT_THAT(fd, SyscallSucceeds());
  const FileDescriptor fs_fd(fd);

  ASSERT_THAT(InForkedUserMountNamespace([] {}, [fd] {
                TEST_CHECK_ERRNO(syscall(SYS_fsconfig, fd, FSCONFIG_CMD_CREATE,
                                         nullptr, nullptr, 0),
                                 EPERM);
              }),
              IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(syscall(SYS_fsconfig, fs_fd.get(), FSCONFIG_CMD_CREATE, nullptr,
                      nullptr, 0),
              SyscallSucceeds());
}

TEST_F(BpfFsTest, FsconfigResolvesOwnersInSettersUserNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(SupportsBpfMountOwnerOptions()));
  SKIP_IF(!IsRunningOnGvisor() &&
          (!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()) ||
           !ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)) ||
           !ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETGID))));
  const int fd = syscall(SYS_fsopen, "bpf", 0);
  SKIP_IF(!IsRunningOnGvisor() && fd < 0 &&
          (errno == ENOSYS || errno == EPERM));
  ASSERT_THAT(fd, SyscallSucceeds());
  const FileDescriptor parent_fs(fd);

  // Share the descriptor table so the child can replace the read end of the
  // synchronization pipe with its own filesystem context.
  int pipe_fds[2];
  ASSERT_THAT(pipe(pipe_fds), SyscallSucceeds());
  const FileDescriptor child_fs(pipe_fds[0]);
  const FileDescriptor maps_ready(pipe_fds[1]);
  const pid_t child = syscall(SYS_clone, CLONE_NEWUSER | CLONE_NEWNS |
                                         CLONE_FILES | SIGCHLD,
                              nullptr, nullptr, nullptr, nullptr);
  if (child == 0) {
    char byte;
    TEST_PCHECK(read(child_fs.get(), &byte, 1) == 1);
    TEST_CHECK_SUCCESS(syscall(SYS_setgid, 1));
    TEST_CHECK_SUCCESS(syscall(SYS_setuid, 0));
    const int fs = syscall(SYS_fsopen, "bpf", 0);
    TEST_CHECK_SUCCESS(fs);
    TEST_CHECK_SUCCESS(dup2(fs, child_fs.get()));
    TEST_CHECK_SUCCESS(close(fs));

    // Only the setter is in the child namespace for this context.
    TEST_CHECK_ERRNO(syscall(SYS_fsconfig, parent_fs.get(), FSCONFIG_SET_STRING,
                             "uid", "1000", 0),
                     EINVAL);
    TEST_CHECK_SUCCESS(syscall(SYS_fsconfig, parent_fs.get(),
                               FSCONFIG_SET_STRING, "uid", "1", 0));
    TEST_CHECK_SUCCESS(syscall(SYS_fsconfig, parent_fs.get(),
                               FSCONFIG_SET_STRING, "gid", "0", 0));
    _exit(0);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  const std::string proc = "/proc/" + std::to_string(child);
  EXPECT_NO_ERRNO(SetContents(proc + "/uid_map", "0 1000 2"));
  EXPECT_NO_ERRNO(SetContents(proc + "/gid_map", "0 2000 2"));
  ASSERT_THAT(write(maps_ready.get(), "x", 1), SyscallSucceedsWithValue(1));
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  ASSERT_EQ(status, 0);

  for (const char* key : {"uid", "gid"}) {
    SCOPED_TRACE(key);
    EXPECT_THAT(syscall(SYS_fsconfig, child_fs.get(), FSCONFIG_SET_STRING, key,
                        "0", 0),
                SyscallFailsWithErrno(EINVAL));
  }
  ASSERT_THAT(syscall(SYS_fsconfig, child_fs.get(), FSCONFIG_SET_STRING, "uid",
                      "1000", 0),
              SyscallSucceeds());

  const auto check_owner = [](int fs, uid_t uid, gid_t gid) {
    ASSERT_THAT(syscall(SYS_fsconfig, fs, FSCONFIG_CMD_CREATE, nullptr, nullptr,
                        0),
                SyscallSucceeds());
    const int mount = syscall(SYS_fsmount, fs, 0, 0);
    ASSERT_THAT(mount, SyscallSucceeds());
    const FileDescriptor mount_fd(mount);
    const struct stat st = ASSERT_NO_ERRNO_AND_VALUE(Fstat(mount_fd.get()));
    EXPECT_EQ(st.st_uid, uid);
    EXPECT_EQ(st.st_gid, gid);
  };
  check_owner(child_fs.get(), 1000, 2001);  // gid defaults to the opener's.
  check_owner(parent_fs.get(), 1001, 2000);
}

TEST_F(BpfFsTest, FsopenReadOnlyCreatesReadOnlySuperblock) {
  int raw_fs_fd = syscall(SYS_fsopen, "bpf", 0);
  SKIP_IF(!IsRunningOnGvisor() && raw_fs_fd < 0 &&
          (errno == ENOSYS || errno == EPERM));
  ASSERT_THAT(raw_fs_fd, SyscallSucceeds());
  const FileDescriptor fs_fd(raw_fs_fd);

  ASSERT_THAT(syscall(SYS_fsconfig, fs_fd.get(), FSCONFIG_SET_FLAG, "ro",
                      nullptr, 0),
              SyscallSucceeds());
  ASSERT_THAT(syscall(SYS_fsconfig, fs_fd.get(), FSCONFIG_CMD_CREATE, nullptr,
                      nullptr, 0),
              SyscallSucceeds());
  int raw_mnt_fd = syscall(SYS_fsmount, fs_fd.get(), 0, 0);
  ASSERT_THAT(raw_mnt_fd, SyscallSucceeds());
  const FileDescriptor mnt_fd(raw_mnt_fd);

  const TempPath target = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(syscall(SYS_move_mount, mnt_fd.get(), "", AT_FDCWD,
                      target.path().c_str(), MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  const Cleanup unmount([path = target.path()] {
    EXPECT_THAT(umount2(path.c_str(), MNT_DETACH), SyscallSucceeds());
  });

  EXPECT_THAT(GetPinnedProgram(target.path()), PosixErrorIs(EROFS));
  EXPECT_THAT(GetPinnedProgram(target.path(), BPF_F_RDONLY),
              PosixErrorIs(EACCES));
  EXPECT_THAT(mkdir(JoinPath(target.path(), "sub").c_str(), 0700),
              SyscallFailsWithErrno(EROFS));
}

// bpf(2) argument handling

TEST_F(EbpfTest, UnimplementedCommandWithCapFails) {
  SKIP_IF(!IsRunningOnGvisor());

  // Unimplemented cmd with capabilities should give EINVAL.
  BpfAttrProgAttach attr = {};
  EXPECT_THAT(bpf(BPF_MAP_CREATE, &attr, sizeof(attr)),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(EbpfTest, UnimplementedCommandWithoutCapFails) {
  SKIP_IF(!IsRunningOnGvisor());

  AutoCapability cap_sys_admin(CAP_SYS_ADMIN, false);
  AutoCapability cap_bpf(CAP_BPF, false);

  // Unimplemented cmd without capabilities should give EPERM.
  BpfAttrProgAttach attr = {};
  EXPECT_THAT(bpf(BPF_MAP_CREATE, &attr, sizeof(attr)),
              SyscallFailsWithErrno(EPERM));
}

TEST_F(EbpfTest, AttrSizeTooLargeFails) {
  BpfAttrProgAttach attr = {};
  EXPECT_THAT(bpf(BPF_PROG_ATTACH, &attr, 1 << 20),
              SyscallFailsWithErrno(E2BIG));
}

TEST_F(EbpfTest, LargerAttrWithZeroedTailSucceeds) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());

  // A caller built against a newer kernel may pass more than BPF_PROG_ATTACH
  // reads. That is accepted as long as the extra bytes are zeroed.
  alignas(8) char buf[kBpfAttrSize + 1] = {};
  auto* attr = reinterpret_cast<BpfAttrProgAttach*>(buf);
  attr->target_fd = cgroup_fd();
  attr->attach_bpf_fd = prog.get();
  attr->attach_type = BPF_CGROUP_DEVICE;
  attr->attach_flags = BPF_F_ALLOW_MULTI;
  EXPECT_THAT(bpf(BPF_PROG_ATTACH, buf, sizeof(buf)), SyscallSucceeds());
}

TEST_F(EbpfTest, AttrWithNonZeroTailFails) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());

  alignas(8) char buf[sizeof(BpfAttrProgAttach) + 8] = {};
  auto* attr = reinterpret_cast<BpfAttrProgAttach*>(buf);
  attr->target_fd = cgroup_fd();
  attr->attach_bpf_fd = prog.get();
  attr->attach_type = BPF_CGROUP_DEVICE;
  attr->attach_flags = BPF_F_ALLOW_MULTI;

  // Set a byte in the part of union bpf_attr that BPF_PROG_ATTACH doesn't read.
  // Linux rejects this in CHECK_ATTR().
  buf[sizeof(BpfAttrProgAttach)] = 1;
  EXPECT_THAT(bpf(BPF_PROG_ATTACH, buf, sizeof(buf)),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(EbpfTest, AttrPastUnionWithNonZeroTailFails) {
  FileDescriptor prog = ASSERT_NO_ERRNO_AND_VALUE(LoadProgram());

  alignas(8) char buf[kBpfAttrSize + 8] = {};
  auto* attr = reinterpret_cast<BpfAttrProgAttach*>(buf);
  attr->target_fd = cgroup_fd();
  attr->attach_bpf_fd = prog.get();
  attr->attach_type = BPF_CGROUP_DEVICE;
  attr->attach_flags = BPF_F_ALLOW_MULTI;
  buf[kBpfAttrSize] = 1;

  EXPECT_THAT(bpf(BPF_PROG_ATTACH, buf, sizeof(buf)),
              SyscallFailsWithErrno(E2BIG));
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
