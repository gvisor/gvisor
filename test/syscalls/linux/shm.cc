// Copyright 2018 The gVisor Authors.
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

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/futex.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/flags/flag.h"
#include "absl/strings/numbers.h"
#include "absl/strings/str_cat.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/cleanup.h"
#include "test/util/epoll_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

ABSL_FLAG(int32_t, scratch_uid, 65534, "scratch UID");
ABSL_FLAG(int32_t, scratch_gid, 65534, "scratch GID");

namespace gvisor {
namespace testing {
namespace {

using ::testing::_;

const uint64_t kAllocSize = kPageSize * 128ULL;

PosixErrorOr<char*> Shmat(int shmid, const void* shmaddr, int shmflg) {
  const intptr_t addr =
      reinterpret_cast<intptr_t>(shmat(shmid, shmaddr, shmflg));
  if (addr == -1) {
    return PosixError(errno, "shmat() failed");
  }
  return reinterpret_cast<char*>(addr);
}

PosixError Shmdt(const char* shmaddr) {
  const int ret = shmdt(shmaddr);
  if (ret == -1) {
    return PosixError(errno, "shmdt() failed");
  }
  return NoError();
}

template <typename T>
PosixErrorOr<int> Shmctl(int shmid, int cmd, T* buf) {
  int ret = shmctl(shmid, cmd, reinterpret_cast<struct shmid_ds*>(buf));
  if (ret == -1) {
    return PosixError(errno, "shmctl() failed");
  }
  return ret;
}

// ShmSegment is a RAII object for automatically cleaning up shm segments.
class ShmSegment {
 public:
  explicit ShmSegment(int id) : id_(id) {}

  ~ShmSegment() {
    if (id_ >= 0) {
      EXPECT_NO_ERRNO(Rmid());
      id_ = -1;
    }
  }

  ShmSegment(ShmSegment&& other) : id_(other.release()) {}

  ShmSegment& operator=(ShmSegment&& other) {
    id_ = other.release();
    return *this;
  }

  ShmSegment(ShmSegment const& other) = delete;
  ShmSegment& operator=(ShmSegment const& other) = delete;

  int id() const { return id_; }

  int release() {
    int id = id_;
    id_ = -1;
    return id;
  }

  PosixErrorOr<int> Rmid() {
    RETURN_IF_ERRNO(Shmctl<void>(id_, IPC_RMID, nullptr));
    return release();
  }

 private:
  int id_ = -1;
};

PosixErrorOr<int> ShmgetRaw(key_t key, size_t size, int shmflg) {
  int id = shmget(key, size, shmflg);
  if (id == -1) {
    return PosixError(errno, "shmget() failed");
  }
  return id;
}

PosixErrorOr<ShmSegment> Shmget(key_t key, size_t size, int shmflg) {
  ASSIGN_OR_RETURN_ERRNO(int id, ShmgetRaw(key, size, shmflg));
  return ShmSegment(id);
}

constexpr char kShmRmidForced[] = "/proc/sys/kernel/shm_rmid_forced";

class ShmRmidForcedTest : public ::testing::Test {
 protected:
  void SetUp() override {
    if (!IsRunningOnGvisor()) {
      SKIP_IF(geteuid() != 0 ||
              !ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
    }
    original_ns_ = ASSERT_NO_ERRNO_AND_VALUE(
        Open("/proc/self/ns/ipc", O_RDONLY));
    ASSERT_THAT(unshare(CLONE_NEWIPC), SyscallSucceeds());
    entered_ = true;
    const auto probe = Open(kShmRmidForced, O_WRONLY);
    if (!IsRunningOnGvisor() && !probe.ok()) {
      SKIP_IF(probe.error().errno_value() == EROFS);
    }
    ASSERT_NO_ERRNO(probe);
    original_value_ = ASSERT_NO_ERRNO_AND_VALUE(GetContents(kShmRmidForced));
  }

  void TearDown() override {
    if (!original_value_.empty()) {
      EXPECT_NO_ERRNO(SetContents(kShmRmidForced, original_value_));
    }
    if (entered_) {
      EXPECT_THAT(setns(original_ns_.get(), CLONE_NEWIPC), SyscallSucceeds());
    }
  }

 private:
  FileDescriptor original_ns_;
  bool entered_ = false;
  std::string original_value_;
};

TEST_F(ShmRmidForcedTest, CreatorExitReclaimsUnattachedSegment) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const TempPath keyfile = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const key_t key = ftok(keyfile.path().c_str(), 1);
  ASSERT_NE(key, IPC_PRIVATE);
  ASSERT_NE(key, -1);
  ASSERT_THAT(InForkedProcess([&] {
                TEST_CHECK_NO_ERRNO(
                    ShmgetRaw(key, kPageSize, IPC_CREAT | IPC_EXCL | 0600));
              }),
              IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(ShmgetRaw(key, kPageSize, 0600), PosixErrorIs(ENOENT));
}

TEST_F(ShmRmidForcedTest, InvalidUnsharePreservesCreatorSegment) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const key_t key = getpid();
  constexpr uint64_t kInvalidFlags[] = {1ULL << 48, CLONE_CHILD_SETTID};
  ASSERT_THAT(InForkedProcess([&] {
                const int id = TEST_CHECK_NO_ERRNO_AND_VALUE(
                    ShmgetRaw(key, kPageSize, IPC_CREAT | IPC_EXCL | 0600));
                for (uint64_t flag : kInvalidFlags) {
                  TEST_CHECK_ERRNO(syscall(SYS_unshare, CLONE_NEWIPC | flag),
                                   EINVAL);
                  TEST_PCHECK(shmget(key, kPageSize, 0600) == id);
                }
              }),
              IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(ShmgetRaw(key, kPageSize, 0600), PosixErrorIs(ENOENT));
}

TEST_F(ShmRmidForcedTest, PrivateThreadResourcesAllowIPCUnshare) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const FileDescriptor ns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/self/ns/ipc", O_RDONLY));
  for (int flag : {CLONE_VM, CLONE_SIGHAND}) {
    ASSERT_THAT(InForkedProcess([&] {
                  const key_t key = getpid();
                  TEST_CHECK_NO_ERRNO(
                      ShmgetRaw(key, kPageSize, IPC_CREAT | IPC_EXCL | 0600));
                  TEST_PCHECK(unshare(CLONE_NEWIPC | flag) == 0);
                  TEST_PCHECK(setns(ns.get(), CLONE_NEWIPC) == 0);
                  TEST_CHECK_ERRNO(shmget(key, kPageSize, 0600), ENOENT);
                }),
                IsPosixErrorOkAndHolds(0));
  }
}

TEST_F(ShmRmidForcedTest, SharedVmDoesNotImplySharedSignalHandlers) {
  DisableSave ds;
  alignas(16) char stack[65536];
  auto child = [](void* arg) {
    TEST_CHECK_ERRNO(unshare(CLONE_NEWIPC | CLONE_VM), EINVAL);
    if (*static_cast<int*>(arg) & CLONE_SIGHAND) {
      TEST_CHECK_ERRNO(unshare(CLONE_NEWIPC | CLONE_SIGHAND), EINVAL);
    } else {
      TEST_PCHECK(unshare(CLONE_NEWIPC | CLONE_SIGHAND) == 0);
    }
    return 0;
  };
  for (int flags : {CLONE_VM, CLONE_VM | CLONE_SIGHAND}) {
    const pid_t pid = clone(child, stack + sizeof(stack),
                            flags | CLONE_VFORK | SIGCHLD, &flags);
    ASSERT_THAT(pid, SyscallSucceeds());
    int status;
    ASSERT_THAT(RetryEINTR(waitpid)(pid, &status, 0),
                SyscallSucceedsWithValue(pid));
    EXPECT_EQ(status, 0);
    ASSERT_THAT(unshare(CLONE_VM), SyscallSucceeds());
  }
}

TEST_F(ShmRmidForcedTest, PidForChildrenUnshareAllowsOtherThreads) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const FileDescriptor ns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/self/ns/ipc", O_RDONLY));
  ScopedThread([&] {
    const key_t key = getpid();
    const int id = ASSERT_NO_ERRNO_AND_VALUE(
        ShmgetRaw(key, kPageSize, IPC_CREAT | IPC_EXCL | 0600));
    for (int flag : {CLONE_VM, CLONE_SIGHAND, CLONE_THREAD}) {
      ASSERT_THAT(unshare(CLONE_NEWIPC | flag), SyscallFailsWithErrno(EINVAL));
      EXPECT_THAT(ShmgetRaw(key, kPageSize, 0600), IsPosixErrorOkAndHolds(id));
    }
    ASSERT_THAT(unshare(CLONE_NEWIPC | CLONE_NEWPID), SyscallSucceeds());
    ASSERT_THAT(setns(ns.get(), CLONE_NEWIPC), SyscallSucceeds());
    EXPECT_THAT(ShmgetRaw(key, kPageSize, 0600), PosixErrorIs(ENOENT));
  }).Join();
}

TEST_F(ShmRmidForcedTest, RepeatedPidUnsharePreservesCreatorSegment) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const key_t key = getpid();
  ASSERT_THAT(InForkedProcess([&] {
                TEST_PCHECK(unshare(CLONE_NEWPID) == 0);
                const int id = TEST_CHECK_NO_ERRNO_AND_VALUE(
                    ShmgetRaw(key, kPageSize, IPC_CREAT | IPC_EXCL | 0600));
                TEST_CHECK_ERRNO(unshare(CLONE_NEWPID | CLONE_NEWIPC), EINVAL);
                TEST_PCHECK(shmget(key, kPageSize, 0600) == id);
              }),
              IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(ShmgetRaw(key, kPageSize, 0600), PosixErrorIs(ENOENT));
}

TEST_F(ShmRmidForcedTest, UnshareReclaimsSegmentBeforeCreatorExit) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const pid_t child = fork();
  if (child == 0) {
    TEST_PCHECK(shmget(getpid(), kPageSize, IPC_CREAT | IPC_EXCL | 0600) >= 0);
    TEST_PCHECK(unshare(CLONE_NEWIPC) == 0);
    TEST_PCHECK(raise(SIGSTOP) == 0);
    _exit(0);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, WUNTRACED),
              SyscallSucceedsWithValue(child));
  ASSERT_TRUE(WIFSTOPPED(status)) << status;
  EXPECT_EQ(WSTOPSIG(status), SIGSTOP);
  EXPECT_THAT(ShmgetRaw(child, kPageSize, 0600), PosixErrorIs(ENOENT));
  ASSERT_THAT(kill(child, SIGCONT), SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
}

TEST_F(ShmRmidForcedTest, EnablingSweepsOrphansButKeepsLiveCreators) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "0\n"));
  const TempPath keyfile = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const key_t key = ftok(keyfile.path().c_str(), 1);
  ASSERT_NE(key, IPC_PRIVATE);
  ASSERT_NE(key, -1);
  ASSERT_THAT(InForkedProcess([&] {
                const int id = TEST_CHECK_NO_ERRNO_AND_VALUE(
                    ShmgetRaw(key, kPageSize, IPC_CREAT | IPC_EXCL | 0600));
                const char* addr =
                    TEST_CHECK_NO_ERRNO_AND_VALUE(Shmat(id, nullptr, 0));
                TEST_CHECK_NO_ERRNO(Shmdt(addr));
              }),
              IsPosixErrorOkAndHolds(0));
  const int orphan =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(key, kPageSize, 0600));
  ShmSegment live =
      ASSERT_NO_ERRNO_AND_VALUE(Shmget(IPC_PRIVATE, kPageSize, 0600));
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  EXPECT_THAT(ShmgetRaw(key, kPageSize, 0600), PosixErrorIs(ENOENT));
  struct shmid_ds attr;
  EXPECT_THAT(Shmctl(orphan, IPC_STAT, &attr), PosixErrorIs(EINVAL));
  EXPECT_NO_ERRNO(Shmctl(live.id(), IPC_STAT, &attr));
}

TEST_F(ShmRmidForcedTest, InvalidAttachAddressPreservesSegment) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const int id =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(IPC_PRIVATE, kPageSize, 0600));
  void* const unaligned = reinterpret_cast<void*>(1);
  EXPECT_THAT(Shmat(id, unaligned, SHM_REMAP), PosixErrorIs(EINVAL));
  struct shmid_ds attr;
  ASSERT_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 0);
  EXPECT_THAT(Shmat(id, nullptr, SHM_REMAP), PosixErrorIs(EINVAL));
  EXPECT_THAT(Shmat(id, unaligned, SHM_RND | SHM_REMAP), PosixErrorIs(EINVAL));
  EXPECT_THAT(Shmat(id, unaligned, 0), PosixErrorIs(EINVAL));
  const char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(id, nullptr, 0));
  ASSERT_NO_ERRNO(Shmdt(addr));
  EXPECT_THAT(Shmctl(id, IPC_STAT, &attr), PosixErrorIs(EINVAL));
}

TEST_F(ShmRmidForcedTest, MappingFailureReleasesAttachment) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const int id =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(IPC_PRIVATE, kPageSize, 0600));
  void* const last_page = reinterpret_cast<void*>(-kPageSize);
  EXPECT_THAT(Shmat(id, last_page, SHM_REMAP), PosixErrorIs(ENOMEM));
  struct shmid_ds attr;
  EXPECT_THAT(Shmctl(id, IPC_STAT, &attr), PosixErrorIs(EINVAL));
}

TEST_F(ShmRmidForcedTest, RemapReplacesOccupiedPage) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  char* const page = static_cast<char*>(
      mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  ASSERT_NE(page, MAP_FAILED) << errno;
  Cleanup unmap([&] {
    EXPECT_THAT(munmap(page, kPageSize), SyscallSucceeds());
  });
  page[0] = 'x';
  const int id =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(IPC_PRIVATE, kPageSize, 0600));
  ASSERT_THAT(Shmat(id, page, SHM_REMAP), IsPosixErrorOkAndHolds(page));
  EXPECT_EQ(page[0], 0);
  page[0] = 'y';
  ASSERT_THAT(Shmat(id, page + 1, SHM_RND | SHM_REMAP),
              IsPosixErrorOkAndHolds(page));
  EXPECT_EQ(page[0], 'y');
  struct shmid_ds attr;
  ASSERT_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 1);
  ASSERT_NO_ERRNO(Shmdt(page));
  unmap.Release();
  EXPECT_THAT(Shmctl(id, IPC_STAT, &attr), PosixErrorIs(EINVAL));
}

TEST_F(ShmRmidForcedTest, OverlapWithoutRemapReleasesAttachment) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  void* const page =
      mmap(nullptr, kPageSize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  ASSERT_NE(page, MAP_FAILED) << errno;
  Cleanup unmap([&] {
    EXPECT_THAT(munmap(page, kPageSize), SyscallSucceeds());
  });
  const int id =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(IPC_PRIVATE, kPageSize, 0600));
  EXPECT_THAT(Shmat(id, page, 0), PosixErrorIs(EINVAL));
  struct shmid_ds attr;
  EXPECT_THAT(Shmctl(id, IPC_STAT, &attr), PosixErrorIs(EINVAL));
}

TEST_F(ShmRmidForcedTest, RoundedZeroAddressReleasesAttachment) {
  uintptr_t floor;
  ASSERT_TRUE(absl::SimpleAtoi(
      ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/sys/vm/mmap_min_addr")),
      &floor));
  SKIP_IF(floor == 0);
  AutoCapability no_rawio(CAP_SYS_RAWIO, false);
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const int id =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(IPC_PRIVATE, kPageSize, 0600));
  EXPECT_THAT(Shmat(id, reinterpret_cast<void*>(1), SHM_RND),
              PosixErrorIs(EPERM));
  struct shmid_ds attr;
  EXPECT_THAT(Shmctl(id, IPC_STAT, &attr), PosixErrorIs(EINVAL));
}

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

TEST_F(ShmRmidForcedTest, OverlapPrecedesLowAddressCheck) {
  uintptr_t floor;
  ASSERT_TRUE(absl::SimpleAtoi(
      ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/sys/vm/mmap_min_addr")),
      &floor));
  SKIP_IF(floor <= kPageSize);
  floor = (floor + kPageSize - 1) & ~(kPageSize - 1);
  AutoCapability no_rawio(CAP_SYS_RAWIO, false);
  void* const page =
      mmap(reinterpret_cast<void*>(floor), kPageSize, PROT_NONE,
           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  ASSERT_NE(page, MAP_FAILED) << errno;
  Cleanup unmap([&] {
    EXPECT_THAT(munmap(page, kPageSize), SyscallSucceeds());
  });
  ASSERT_EQ(page, reinterpret_cast<void*>(floor));
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const int id = ASSERT_NO_ERRNO_AND_VALUE(
      ShmgetRaw(IPC_PRIVATE, 2 * kPageSize, 0600));
  EXPECT_THAT(Shmat(id, reinterpret_cast<void*>(floor - kPageSize), 0),
              PosixErrorIs(EINVAL));
  struct shmid_ds attr;
  EXPECT_THAT(Shmctl(id, IPC_STAT, &attr), PosixErrorIs(EINVAL));
}

TEST_F(ShmRmidForcedTest, DetachSkipsPageMovedFromAnotherAttachment) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const size_t size = 2 * kPageSize;
  const int id =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(IPC_PRIVATE, size, 0600));
  char* const a = ASSERT_NO_ERRNO_AND_VALUE(Shmat(id, nullptr, 0));
  Cleanup unmap_a([&] { EXPECT_THAT(munmap(a, size), SyscallSucceeds()); });
  char* const b = ASSERT_NO_ERRNO_AND_VALUE(Shmat(id, nullptr, 0));
  Cleanup detach_b([&] { EXPECT_NO_ERRNO(Shmdt(b)); });
  b[kPageSize] = 'x';
  ASSERT_EQ(mremap(b + kPageSize, kPageSize, kPageSize,
                   MREMAP_FIXED | MREMAP_MAYMOVE, a + kPageSize),
            a + kPageSize)
      << errno;
  ASSERT_NO_ERRNO(Shmdt(b));
  detach_b.Release();
  ASSERT_NO_ERRNO(Shmdt(a));
  struct shmid_ds attr;
  ASSERT_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 1);
  EXPECT_EQ(a[kPageSize], 'x');
  ASSERT_NO_ERRNO(Shmdt(a));
  unmap_a.Release();
  EXPECT_THAT(Shmctl(id, IPC_STAT, &attr), PosixErrorIs(EINVAL));
}

TEST_F(ShmRmidForcedTest, LastDetachAfterForkSplitAndRemap) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const size_t size = 3 * kPageSize;
  const int id =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(IPC_PRIVATE, size, 0600));
  char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(id, nullptr, 0));
  Cleanup detach_initial([&] { EXPECT_NO_ERRNO(Shmdt(addr)); });
  addr[0] = 'x';
  struct shmid_ds attr;
  ASSERT_THAT(InForkedProcess([&] {
                TEST_CHECK_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
                TEST_CHECK(attr.shm_nattch == 2);
                TEST_CHECK_NO_ERRNO(Shmdt(addr));
              }),
              IsPosixErrorOkAndHolds(0));
  char* copy =
      static_cast<char*>(mremap(addr, 0, size, MREMAP_MAYMOVE));
  ASSERT_NE(copy, MAP_FAILED) << errno;
  Cleanup detach_copy([&] { EXPECT_NO_ERRNO(Shmdt(copy)); });
  ASSERT_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 2);
  ASSERT_NO_ERRNO(Shmdt(addr));
  detach_initial.Release();
  EXPECT_EQ(copy[0], 'x');
  void* const dest =
      mmap(nullptr, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  ASSERT_NE(dest, MAP_FAILED) << errno;
  Cleanup unmap_dest([&] {
    EXPECT_THAT(munmap(dest, size), SyscallSucceeds());
  });
  ASSERT_EQ(mremap(copy, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, dest),
            dest)
      << errno;
  unmap_dest.Release();
  copy = static_cast<char*>(dest);
  EXPECT_EQ(copy[0], 'x');
  ASSERT_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 1);
  ASSERT_THAT(mprotect(copy + kPageSize, kPageSize, PROT_READ | PROT_WRITE),
              SyscallSucceeds());
  ASSERT_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 1);
  ASSERT_THAT(mprotect(copy + kPageSize, kPageSize, PROT_READ),
              SyscallSucceeds());
  ASSERT_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 3);
  ASSERT_THAT(mprotect(copy + kPageSize, kPageSize, PROT_READ | PROT_WRITE),
              SyscallSucceeds());
  ASSERT_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 3);
  ASSERT_THAT(munmap(copy + kPageSize, kPageSize), SyscallSucceeds());
  ASSERT_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 2);
  ASSERT_NO_ERRNO(Shmdt(copy));
  detach_copy.Release();
  EXPECT_THAT(Shmctl(id, IPC_STAT, &attr), PosixErrorIs(EINVAL));
}

TEST_F(ShmRmidForcedTest, ChildCopyAndSplitUpdateAttachmentMetadata) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const size_t size = 2 * kPageSize;
  const int id =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(IPC_PRIVATE, size, 0600));
  char* const addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(id, nullptr, 0));
  Cleanup detach([&] { EXPECT_NO_ERRNO(Shmdt(addr)); });
  for (bool copy : {true, false}) {
    ASSERT_THAT(InForkedProcess([&] {
                  const time_t start = time(nullptr);
                  if (copy) {
                    TEST_PCHECK(mremap(addr, 0, size, MREMAP_MAYMOVE) !=
                                MAP_FAILED);
                  } else {
                    TEST_PCHECK(mprotect(addr, kPageSize, PROT_READ) == 0);
                  }
                  struct shmid_ds attr;
                  TEST_CHECK_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
                  TEST_CHECK(attr.shm_lpid == getpid());
                  TEST_CHECK(attr.shm_atime >= start);
                  TEST_CHECK(attr.shm_nattch == 3);
                }),
                IsPosixErrorOkAndHolds(0))
        << "copy=" << copy;
  }
}

TEST_F(ShmRmidForcedTest, LastDetachWithSharedFutexLookupOutstanding) {
  DisableSave ds;
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const int id = ASSERT_NO_ERRNO_AND_VALUE(
      ShmgetRaw(IPC_PRIVATE, kPageSize, 0600));
  char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(id, nullptr, 0));
  Cleanup detach([&] { EXPECT_NO_ERRNO(Shmdt(addr)); });
  struct sigaction sa = {};
  sa.sa_handler = +[](int) {};
  const auto restore_handler =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR1, sa));
  const auto restore_mask = ASSERT_NO_ERRNO_AND_VALUE(
      ScopedSignalMask(SIG_UNBLOCK, SIGUSR1));
  std::atomic<pid_t> waiter_tid(0);
  // A shared futex wait can pin the backing object without retaining the
  // segment ID.
  ScopedThread waiter([&] {
    const struct timespec timeout = {10, 0};
    waiter_tid.store(gettid());
    EXPECT_THAT(syscall(SYS_futex, addr, FUTEX_WAIT, 0, &timeout),
                SyscallFailsWithErrno(EINTR));
  });
  Cleanup interrupt_waiter([&] {
    if (const pid_t tid = waiter_tid.load(); tid != 0) {
      EXPECT_THAT(tgkill(getpid(), tid, SIGUSR1), SyscallSucceeds());
    }
  });
  const absl::Time deadline = absl::Now() + absl::Seconds(5);
  bool sleeping = false;
  while (!sleeping && absl::Now() < deadline) {
    if (const pid_t tid = waiter_tid.load(); tid != 0) {
      const auto stat =
          GetContents(absl::StrCat("/proc/self/task/", tid, "/stat"));
      ASSERT_NO_ERRNO(stat);
      const auto& contents = stat.ValueOrDie();
      const size_t end = contents.rfind(')');
      sleeping = end != std::string::npos && end + 2 < contents.size() &&
                 contents[end + 2] == 'S';
    }
    sched_yield();
  }
  ASSERT_TRUE(sleeping);
  struct shmid_ds attr;
  ASSERT_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 1);
  ASSERT_NO_ERRNO(Shmdt(addr));
  detach.Release();
  EXPECT_THAT(Shmctl(id, IPC_STAT, &attr), PosixErrorIs(EINVAL));
}

TEST_F(ShmRmidForcedTest, SpliceFromPipeReclaimsOrphan) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "0\n"));
  const key_t key = getpid();
  ASSERT_THAT(InForkedProcess([&] {
                TEST_CHECK_NO_ERRNO(
                    ShmgetRaw(key, kPageSize, IPC_CREAT | IPC_EXCL | 0600));
              }),
              IsPosixErrorOkAndHolds(0));
  const int orphan =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(key, kPageSize, 0600));

  int fds[2];
  ASSERT_THAT(pipe(fds), SyscallSucceeds());
  const FileDescriptor rfd(fds[0]);
  const FileDescriptor wfd(fds[1]);
  ASSERT_THAT(write(wfd.get(), "1\n", 2), SyscallSucceedsWithValue(2));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_WRONLY));
  ASSERT_THAT(splice(rfd.get(), nullptr, fd.get(), nullptr, 2, 0),
              SyscallSucceedsWithValue(2));
  struct shmid_ds attr;
  EXPECT_THAT(Shmctl(orphan, IPC_STAT, &attr), PosixErrorIs(EINVAL));
  EXPECT_THAT(GetContents(kShmRmidForced), IsPosixErrorOkAndHolds("1\n"));
}

TEST_F(ShmRmidForcedTest, ValidatesValueAndFilePosition) {
  EXPECT_THAT(ListDir("/proc/sys/kernel", /*skipdots=*/true),
              IsPosixErrorOkAndHolds(::testing::Contains("shm_rmid_forced")));
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "0\n"));
  for (const char* invalid : {"-1\n", "2\n", "garbage\n", " \n"}) {
    EXPECT_THAT(SetContents(kShmRmidForced, invalid), PosixErrorIs(EINVAL))
        << invalid;
  }
  EXPECT_THAT(GetContents(kShmRmidForced), IsPosixErrorOkAndHolds("0\n"));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_RDWR));
  struct stat st;
  ASSERT_THAT(fstat(fd.get(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_mode & 0777, 0644);
  EXPECT_THAT(pwrite(fd.get(), "1\n", 2, 1), SyscallSucceedsWithValue(2));
  EXPECT_THAT(GetContents(kShmRmidForced), IsPosixErrorOkAndHolds("0\n"));
  EXPECT_THAT(pwrite(fd.get(), "1\n", 2, 0), SyscallSucceedsWithValue(2));
  char byte;
  ASSERT_THAT(pread(fd.get(), &byte, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(byte, '1');
  EXPECT_THAT(pread(fd.get(), &byte, 1, 1), SyscallSucceedsWithValue(0));
}

TEST_F(ShmRmidForcedTest, TruncatePreservesValueAndZeroSize) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_WRONLY));
  ASSERT_THAT(ftruncate(fd.get(), 0), SyscallSucceeds());
  EXPECT_THAT(ftruncate(fd.get(), kPageSize), SyscallSucceeds());
  EXPECT_THAT(truncate(kShmRmidForced, kPageSize), SyscallSucceeds());
  struct stat st;
  ASSERT_THAT(fstat(fd.get(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_size, 0);
  EXPECT_THAT(GetContents(kShmRmidForced), IsPosixErrorOkAndHolds("1\n"));
  EXPECT_THAT(fchmod(fd.get(), 0600), SyscallFailsWithErrno(EPERM));
  EXPECT_THAT(fchown(fd.get(), st.st_uid, -1), SyscallFailsWithErrno(EPERM));
  EXPECT_THAT(fchown(fd.get(), -1, st.st_gid), SyscallFailsWithErrno(EPERM));
}

TEST_F(ShmRmidForcedTest, SeekDataAndHoleUseZeroInodeSize) {
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_RDONLY));
  ASSERT_THAT(lseek(fd.get(), 7, SEEK_SET), SyscallSucceedsWithValue(7));
  for (int whence : {SEEK_DATA, SEEK_HOLE}) {
    EXPECT_THAT(lseek(fd.get(), 0, whence), SyscallFailsWithErrno(ENXIO));
    EXPECT_THAT(lseek(fd.get(), 1, whence), SyscallFailsWithErrno(ENXIO));
    EXPECT_THAT(lseek(fd.get(), 0, SEEK_CUR), SyscallSucceedsWithValue(7));
  }
  EXPECT_THAT(lseek(fd.get(), -1, SEEK_DATA), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(lseek(fd.get(), 0, SEEK_CUR), SyscallSucceedsWithValue(7));
  EXPECT_THAT(lseek(fd.get(), -1, SEEK_HOLE), SyscallSucceedsWithValue(0));
  EXPECT_THAT(lseek(fd.get(), 0, SEEK_CUR), SyscallSucceedsWithValue(0));
}

TEST_F(ShmRmidForcedTest, OpenAndWriteCheckCurrentEffectiveUID) {
  if (!IsRunningOnGvisor()) {
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  }
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_WRONLY));
  const uid_t scratch_uid = absl::GetFlag(FLAGS_scratch_uid);
  ScopedThread([&] {
    ASSERT_THAT(syscall(SYS_setresuid, -1, scratch_uid, -1),
                SyscallSucceeds());
    EXPECT_THAT(Open(kShmRmidForced, O_WRONLY), PosixErrorIs(EACCES));
    EXPECT_THAT(write(fd.get(), "1\n", 2), SyscallFailsWithErrno(EPERM));
    EXPECT_NO_ERRNO(GetContents(kShmRmidForced));
  }).Join();
}

TEST_F(ShmRmidForcedTest, OtherNamespaceLookupPreservesBindMount) {
  // Never mount over the host's sysctl.
  SKIP_IF(!IsRunningOnGvisor());
  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  ASSERT_NO_ERRNO(SetContents(file.path(), "mounted\n"));
  ASSERT_THAT(mount(file.path().c_str(), kShmRmidForced, nullptr, MS_BIND,
                    nullptr),
              SyscallSucceeds());
  Cleanup unmount([] {
    EXPECT_THAT(umount2(kShmRmidForced, MNT_DETACH), SyscallSucceeds());
  });
  ASSERT_THAT(GetContents(kShmRmidForced),
              IsPosixErrorOkAndHolds("mounted\n"));
  ASSERT_THAT(InForkedProcess([] {
                TEST_PCHECK(unshare(CLONE_NEWIPC) == 0);
                const auto value = TEST_CHECK_NO_ERRNO_AND_VALUE(
                    GetContents(kShmRmidForced));
                TEST_CHECK(value == "0\n");
              }),
              IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(GetContents(kShmRmidForced),
              IsPosixErrorOkAndHolds("mounted\n"));
}

TEST_F(ShmRmidForcedTest, NamespaceChangeDoesNotMoveOpenFileOrCreator) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_RDONLY));
  const FileDescriptor path_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_PATH));
  struct stat original;
  ASSERT_THAT(fstat(path_fd.get(), &original), SyscallSucceeds());
  const TempPath keyfile = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const key_t key = ftok(keyfile.path().c_str(), 1);
  ASSERT_NE(key, IPC_PRIVATE);
  ASSERT_NE(key, -1);
  ASSERT_THAT(InForkedProcess([&] {
                TEST_CHECK_NO_ERRNO(
                    ShmgetRaw(key, kPageSize, IPC_CREAT | IPC_EXCL | 0600));
                TEST_PCHECK(unshare(CLONE_NEWIPC) == 0);
                const auto current = TEST_CHECK_NO_ERRNO_AND_VALUE(
                    GetContents(kShmRmidForced));
                TEST_CHECK(current == "0\n");
                struct stat actual;
                TEST_PCHECK(stat(kShmRmidForced, &actual) == 0);
                TEST_CHECK(actual.st_ino != original.st_ino);
                TEST_PCHECK(fstat(path_fd.get(), &actual) == 0);
                TEST_CHECK(actual.st_ino == original.st_ino);
                for (int old_fd : {fd.get(), path_fd.get()}) {
                  const auto reopened_value = TEST_CHECK_NO_ERRNO_AND_VALUE(
                      GetContents(absl::StrCat("/proc/self/fd/", old_fd)));
                  TEST_CHECK(reopened_value == "1\n");
                }
                char val[2];
                TEST_PCHECK(pread(fd.get(), val, sizeof(val), 0) == 2);
                TEST_CHECK(val[0] == '1');
              }),
              IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(ShmgetRaw(key, kPageSize, 0600), PosixErrorIs(ENOENT));
}

TEST_F(ShmRmidForcedTest, InodeSurvivesOtherNamespaceLookups) {
  const FileDescriptor original =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_RDONLY));
  struct stat before;
  ASSERT_THAT(fstat(original.get(), &before), SyscallSucceeds());
  ASSERT_THAT(flock(original.get(), LOCK_EX | LOCK_NB), SyscallSucceeds());

  ASSERT_THAT(InForkedProcess([] {
                TEST_PCHECK(unshare(CLONE_NEWIPC) == 0);
                TEST_CHECK_NO_ERRNO(ListDir("/proc/sys/kernel", true));
              }),
              IsPosixErrorOkAndHolds(0));
  DIR* dir = opendir("/proc/sys/kernel");
  ASSERT_NE(dir, nullptr);
  Cleanup close_dir([&] { EXPECT_THAT(closedir(dir), SyscallSucceeds()); });
  ino_t listed = 0;
  while (const auto* entry = readdir(dir)) {
    if (strcmp(entry->d_name, "shm_rmid_forced") == 0) {
      listed = entry->d_ino;
      break;
    }
  }
  EXPECT_EQ(listed, before.st_ino);

  ASSERT_THAT(InForkedProcess([&] {
                TEST_PCHECK(unshare(CLONE_NEWIPC) == 0);
                struct stat other;
                TEST_PCHECK(stat(kShmRmidForced, &other) == 0);
                TEST_CHECK(other.st_ino != before.st_ino);
              }),
              IsPosixErrorOkAndHolds(0));
  const FileDescriptor reopened =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_RDONLY));
  struct stat after;
  ASSERT_THAT(fstat(reopened.get(), &after), SyscallSucceeds());
  EXPECT_EQ(after.st_ino, before.st_ino);
  EXPECT_THAT(flock(reopened.get(), LOCK_EX | LOCK_NB),
              SyscallFailsWithErrno(EWOULDBLOCK));
}

void ExpectShmSysctlRemoved(int fd) {
  const auto deadline = absl::Now() + absl::Seconds(5);
  char buf[2];
  ssize_t n;
  // Linux can unregister the old namespace's sysctls asynchronously.
  do {
    n = pread(fd, buf, sizeof(buf), 0);
    if (n < 0) {
      break;
    }
    sched_yield();
  } while (absl::Now() < deadline);
  ASSERT_EQ(n, -1) << "Exited IPC namespace still has a registered sysctl";
  EXPECT_EQ(errno, ENOENT);
}

TEST_F(ShmRmidForcedTest, LastDetachReleasesIPCNamespace) {
  const FileDescriptor fixture_ns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/self/ns/ipc", O_RDONLY));
  ASSERT_THAT(unshare(CLONE_NEWIPC), SyscallSucceeds());
  Cleanup restore_ns([&] {
    EXPECT_THAT(setns(fixture_ns.get(), CLONE_NEWIPC), SyscallSucceeds());
  });
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_RDONLY));
  const int id = ASSERT_NO_ERRNO_AND_VALUE(
      ShmgetRaw(IPC_PRIVATE, 2 * kPageSize, 0600));
  char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(id, nullptr, 0));
  Cleanup detach([&] { EXPECT_NO_ERRNO(Shmdt(addr)); });
  ASSERT_THAT(unshare(CLONE_NEWIPC), SyscallSucceeds());
  char buf[2];
  ASSERT_THAT(pread(fd.get(), buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(2));
  EXPECT_EQ(buf[0], '1');
  ASSERT_THAT(munmap(addr + kPageSize, kPageSize), SyscallSucceeds());
  ASSERT_THAT(pread(fd.get(), buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(2));
  EXPECT_EQ(buf[0], '1');
  ASSERT_NO_ERRNO(Shmdt(addr));
  detach.Release();
  ExpectShmSysctlRemoved(fd.get());
}

TEST_F(ShmRmidForcedTest, OpenFilesDoNotKeepIPCNamespaceAlive) {
  const FileDescriptor fixture_ns =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/self/ns/ipc", O_RDONLY));
  ASSERT_THAT(unshare(CLONE_NEWIPC), SyscallSucceeds());
  Cleanup restore_ns([&] {
    EXPECT_THAT(setns(fixture_ns.get(), CLONE_NEWIPC), SyscallSucceeds());
  });
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_RDWR));
  const FileDescriptor path_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_PATH));
  const FileDescriptor epfd = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  ASSERT_NO_ERRNO(RegisterEpollFD(epfd.get(), fd.get(), EPOLLIN | EPOLLOUT, 0));
  struct epoll_event event = {};
  ASSERT_THAT(epoll_wait(epfd.get(), &event, 1, 0),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(event.events, EPOLLIN | EPOLLOUT);
  const int id =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(IPC_PRIVATE, kPageSize, 0600));
  EXPECT_THAT(Shmat(id, reinterpret_cast<void*>(1), SHM_REMAP),
              PosixErrorIs(EINVAL));
  ASSERT_THAT(unshare(CLONE_NEWIPC), SyscallSucceeds());
  ASSERT_NO_FATAL_FAILURE(ExpectShmSysctlRemoved(fd.get()));
  struct pollfd pfd = {fd.get(), 0, 0};
  ASSERT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLERR | POLLHUP);
  ASSERT_THAT(epoll_wait(epfd.get(), &event, 1, 0),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(event.events, EPOLLERR | EPOLLHUP);
  EXPECT_THAT(pwrite(fd.get(), "1\n", 2, 0), SyscallFailsWithErrno(ENOENT));
  struct stat st;
  EXPECT_THAT(fstat(path_fd.get(), &st), SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(Open(absl::StrCat("/proc/self/fd/", path_fd.get()), O_RDONLY),
              PosixErrorIs(ENOENT));
  EXPECT_THAT(GetContents(kShmRmidForced), IsPosixErrorOkAndHolds("0\n"));
}

TEST_F(ShmRmidForcedTest, OversizedIODoesNotCopyOrSweep) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "0\n"));
  const key_t key = getpid();
  ASSERT_THAT(InForkedProcess([&] {
                TEST_CHECK_NO_ERRNO(
                    ShmgetRaw(key, kPageSize, IPC_CREAT | IPC_EXCL | 0600));
              }),
              IsPosixErrorOkAndHolds(0));
  const int orphan =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(key, kPageSize, 0600));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_RDWR));
  const int max_order = kPageSize == 65536 ? 13 : kPageSize == 16384 ? 11 : 10;
  const size_t count = kPageSize << max_order;
  char* const buf = static_cast<char*>(
      mmap(nullptr, count, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE,
           -1, 0));
  ASSERT_NE(buf, MAP_FAILED) << errno;
  Cleanup unmap([&] { EXPECT_THAT(munmap(buf, count), SyscallSucceeds()); });
  buf[0] = 'x';
  EXPECT_THAT(pread(fd.get(), buf, count, 0), SyscallFailsWithErrno(ENOMEM));
  EXPECT_EQ(buf[0], 'x');
  buf[0] = '1';
  buf[1] = '\n';
  EXPECT_THAT(pwrite(fd.get(), buf, count, 0), SyscallFailsWithErrno(ENOMEM));
  EXPECT_THAT(GetContents(kShmRmidForced), IsPosixErrorOkAndHolds("0\n"));
  struct shmid_ds attr;
  EXPECT_NO_ERRNO(Shmctl(orphan, IPC_STAT, &attr));
  ASSERT_THAT(mprotect(buf, kPageSize, PROT_NONE), SyscallSucceeds());
  EXPECT_THAT(pread(fd.get(), buf, count, 1), SyscallFailsWithErrno(ENOMEM));
  EXPECT_THAT(pwrite(fd.get(), buf, count, 1), SyscallFailsWithErrno(ENOMEM));
}

TEST_F(ShmRmidForcedTest, FaultingReadvPreservesFilePosition) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "1\n"));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_RDONLY));
  void* const inaccessible =
      mmap(nullptr, kPageSize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  ASSERT_NE(inaccessible, MAP_FAILED) << errno;
  Cleanup unmap([&] {
    EXPECT_THAT(munmap(inaccessible, kPageSize), SyscallSucceeds());
  });
  char first = 0;
  const struct iovec iov[] = {{&first, 1}, {inaccessible, 1}};
  EXPECT_THAT(readv(fd.get(), iov, 2), SyscallFailsWithErrno(EFAULT));
  EXPECT_EQ(first, '1');
  char value[2];
  ASSERT_THAT(read(fd.get(), value, sizeof(value)),
              SyscallSucceedsWithValue(2));
  EXPECT_EQ(std::string(value, sizeof(value)), "1\n");
}

TEST_F(ShmRmidForcedTest, FaultingWriteDoesNotSweepOrChangeValue) {
  ASSERT_NO_ERRNO(SetContents(kShmRmidForced, "0\n"));
  const TempPath keyfile = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const key_t key = ftok(keyfile.path().c_str(), 1);
  ASSERT_NE(key, IPC_PRIVATE);
  ASSERT_NE(key, -1);
  ASSERT_THAT(InForkedProcess([&] {
                TEST_CHECK_NO_ERRNO(
                    ShmgetRaw(key, kPageSize, IPC_CREAT | IPC_EXCL | 0600));
              }),
              IsPosixErrorOkAndHolds(0));
  const int orphan =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(key, kPageSize, 0600));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kShmRmidForced, O_WRONLY));
  char* buf = static_cast<char*>(
      mmap(nullptr, 2 * kPageSize, PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  ASSERT_NE(buf, MAP_FAILED) << errno;
  Cleanup unmap([&] {
    EXPECT_THAT(munmap(buf, 2 * kPageSize), SyscallSucceeds());
  });
  std::memset(buf, ' ', kPageSize + 1);
  buf[0] = '1';
  ASSERT_THAT(mprotect(buf + kPageSize, kPageSize, PROT_NONE),
              SyscallSucceeds());
  EXPECT_THAT(pwrite(fd.get(), buf + kPageSize, 1, 1),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(pwrite(fd.get(), buf, kPageSize + 1, 0),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(GetContents(kShmRmidForced), IsPosixErrorOkAndHolds("0\n"));
  struct shmid_ds attr;
  ASSERT_NO_ERRNO(Shmctl(orphan, IPC_STAT, &attr));
  ASSERT_THAT(mprotect(buf + kPageSize, kPageSize, PROT_READ),
              SyscallSucceeds());
  EXPECT_THAT(pwrite(fd.get(), buf, kPageSize + 1, 0),
              SyscallSucceedsWithValue(kPageSize + 1));
  EXPECT_THAT(Shmctl(orphan, IPC_STAT, &attr), PosixErrorIs(EINVAL));
}

TEST(ShmTest, AttachDetach) {
  const ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  struct shmid_ds attr;
  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_segsz, kAllocSize);
  EXPECT_EQ(attr.shm_nattch, 0);

  const char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 1);

  const char* addr2 = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 2);

  ASSERT_NO_ERRNO(Shmdt(addr));
  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 1);

  ASSERT_NO_ERRNO(Shmdt(addr2));
  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_nattch, 0);
}

TEST(ShmTest, LookupByKey) {
  const TempPath keyfile = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const key_t key = ftok(keyfile.path().c_str(), 1);
  const ShmSegment shm =
      ASSERT_NO_ERRNO_AND_VALUE(Shmget(key, kAllocSize, IPC_CREAT | 0777));
  const int id2 = ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(key, kAllocSize, 0777));
  EXPECT_EQ(shm.id(), id2);
}

TEST(ShmTest, DetachedSegmentsPersist) {
  const ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
  addr[0] = 'x';
  ASSERT_NO_ERRNO(Shmdt(addr));

  // We should be able to re-attach to the same segment and get our data back.
  addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
  EXPECT_EQ(addr[0], 'x');
  ASSERT_NO_ERRNO(Shmdt(addr));
}

TEST(ShmTest, MultipleDetachFails) {
  const ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  const char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
  ASSERT_NO_ERRNO(Shmdt(addr));
  EXPECT_THAT(Shmdt(addr), PosixErrorIs(EINVAL, _));
}

TEST(ShmTest, IpcStat) {
  const TempPath keyfile = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const key_t key = ftok(keyfile.path().c_str(), 1);

  const time_t start = time(nullptr);

  const ShmSegment shm =
      ASSERT_NO_ERRNO_AND_VALUE(Shmget(key, kAllocSize, IPC_CREAT | 0777));

  const uid_t uid = getuid();
  const gid_t gid = getgid();
  const pid_t pid = getpid();

  struct shmid_ds attr;
  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));

  EXPECT_EQ(attr.shm_perm.__key, key);
  EXPECT_EQ(attr.shm_perm.uid, uid);
  EXPECT_EQ(attr.shm_perm.gid, gid);
  EXPECT_EQ(attr.shm_perm.cuid, uid);
  EXPECT_EQ(attr.shm_perm.cgid, gid);
  EXPECT_EQ(attr.shm_perm.mode, 0777);

  EXPECT_EQ(attr.shm_segsz, kAllocSize);

  EXPECT_EQ(attr.shm_atime, 0);
  EXPECT_EQ(attr.shm_dtime, 0);

  // Change time is set on creation.
  EXPECT_GE(attr.shm_ctime, start);

  EXPECT_EQ(attr.shm_cpid, pid);
  EXPECT_EQ(attr.shm_lpid, 0);

  EXPECT_EQ(attr.shm_nattch, 0);

  // The timestamps only have a resolution of seconds; slow down so we actually
  // see the timestamps change.
  absl::SleepFor(absl::Seconds(1));
  const time_t pre_attach = time(nullptr);

  const char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));

  EXPECT_GE(attr.shm_atime, pre_attach);
  EXPECT_EQ(attr.shm_dtime, 0);
  EXPECT_LT(attr.shm_ctime, pre_attach);
  EXPECT_EQ(attr.shm_lpid, pid);
  EXPECT_EQ(attr.shm_nattch, 1);

  absl::SleepFor(absl::Seconds(1));
  const time_t pre_detach = time(nullptr);

  ASSERT_NO_ERRNO(Shmdt(addr));
  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));

  EXPECT_LT(attr.shm_atime, pre_detach);
  EXPECT_GE(attr.shm_dtime, pre_detach);
  EXPECT_LT(attr.shm_ctime, pre_detach);
  EXPECT_EQ(attr.shm_lpid, pid);
  EXPECT_EQ(attr.shm_nattch, 0);
}

TEST(ShmTest, ShmStat) {
  // This test relies on the segment we create to be the first one on the
  // system, causing it to occupy slot 1. We can't reasonably expect this on a
  // general Linux host.
  SKIP_IF(GvisorPlatform() == Platform::kNative);

  const ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  struct shmid_ds attr;
  ASSERT_NO_ERRNO(Shmctl(1, SHM_STAT, &attr));
  // This does the same thing as IPC_STAT, so only test that the syscall
  // succeeds here.
}

TEST(ShmTest, IpcInfo) {
  struct shminfo info;
  ASSERT_NO_ERRNO(Shmctl(0, IPC_INFO, &info));

  EXPECT_EQ(info.shmmin, 1);  // This is always 1, according to the man page.
  EXPECT_GT(info.shmmax, info.shmmin);
  EXPECT_GT(info.shmmni, 0);
  EXPECT_GT(info.shmseg, 0);
  EXPECT_GT(info.shmall, 0);
}

TEST(ShmTest, ShmInfo) {
  // Take a snapshot of the system before the test runs.
  struct shm_info snap;
  ASSERT_NO_ERRNO(Shmctl(0, SHM_INFO, &snap));

  const ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  const char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));

  struct shm_info info;
  ASSERT_NO_ERRNO(Shmctl(1, SHM_INFO, &info));

  // We generally can't know what other processes on a linux machine do with
  // shared memory segments, so we can't test specific numbers on Linux. When
  // running under gvisor, we're guaranteed to be the only ones using shm, so
  // we can easily verify machine-wide numbers.
  if (IsRunningOnGvisor()) {
    ASSERT_NO_ERRNO(Shmctl(shm.id(), SHM_INFO, &info));
    EXPECT_EQ(info.used_ids, snap.used_ids + 1);
    EXPECT_EQ(info.shm_tot, snap.shm_tot + (kAllocSize / kPageSize));
    EXPECT_EQ(info.shm_rss, snap.shm_rss + (kAllocSize / kPageSize));
    EXPECT_EQ(info.shm_swp, 0);  // Gvisor currently never swaps.
  }

  ASSERT_NO_ERRNO(Shmdt(addr));
}

TEST(ShmTest, ShmCtlSet) {
  const ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  const char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));

  struct shmid_ds attr;
  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));
  ASSERT_EQ(attr.shm_perm.mode, 0777);

  attr.shm_perm.mode = 0766;
  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_SET, &attr));

  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));
  ASSERT_EQ(attr.shm_perm.mode, 0766);

  ASSERT_NO_ERRNO(Shmdt(addr));
}

#ifndef SHM_DEST
// Not defined in bionic
#define SHM_DEST 0x200
#endif

TEST(ShmTest, RemovedSegmentsAreMarkedDeleted) {
  const TempPath keyfile = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const key_t key = ftok(keyfile.path().c_str(), 1);
  ASSERT_NE(key, IPC_PRIVATE);
  ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(key, kAllocSize, IPC_CREAT | IPC_EXCL | 0600));
  const char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
  const int id = ASSERT_NO_ERRNO_AND_VALUE(shm.Rmid());
  struct shmid_ds attr;
  ASSERT_NO_ERRNO(Shmctl(id, IPC_STAT, &attr));
  EXPECT_NE(attr.shm_perm.mode & SHM_DEST, 0);
  EXPECT_EQ(attr.shm_perm.__key, IPC_PRIVATE);
  ASSERT_NO_ERRNO(Shmdt(addr));
}

TEST(ShmTest, RemovedSegmentsAreDestroyed) {
  ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  const char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));

  const uint64_t alloc_pages = kAllocSize / kPageSize;

  struct shm_info info;
  ASSERT_NO_ERRNO(Shmctl(0 /*ignored*/, SHM_INFO, &info));
  const uint64_t before = info.shm_tot;

  ASSERT_NO_ERRNO(shm.Rmid());
  ASSERT_NO_ERRNO(Shmdt(addr));

  ASSERT_NO_ERRNO(Shmctl(0 /*ignored*/, SHM_INFO, &info));
  if (IsRunningOnGvisor()) {
    // No guarantees on system-wide shm memory usage on a generic linux host.
    const uint64_t after = info.shm_tot;
    EXPECT_EQ(after, before - alloc_pages);
  }
}

TEST(ShmTest, AllowsAttachToRemovedSegmentWithRefs) {
  ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  const char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
  const int id = ASSERT_NO_ERRNO_AND_VALUE(shm.Rmid());
  const char* addr2 = ASSERT_NO_ERRNO_AND_VALUE(Shmat(id, nullptr, 0));
  ASSERT_NO_ERRNO(Shmdt(addr));
  ASSERT_NO_ERRNO(Shmdt(addr2));
}

TEST(ShmTest, RemovedSegmentsAreNotDiscoverable) {
  const TempPath keyfile = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const key_t key = ftok(keyfile.path().c_str(), 1);
  ShmSegment shm =
      ASSERT_NO_ERRNO_AND_VALUE(Shmget(key, kAllocSize, IPC_CREAT | 0777));
  ASSERT_NO_ERRNO(shm.Rmid());
  EXPECT_THAT(Shmget(key, kAllocSize, 0777), PosixErrorIs(ENOENT, _));
}

TEST(ShmDeathTest, ReadonlySegment) {
  SetupGvisorDeathTest();
  const ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, SHM_RDONLY));
  // Reading succeeds.
  static_cast<void>(addr[0]);
  // Writing fails.
  EXPECT_EXIT(addr[0] = 'x', ::testing::KilledBySignal(SIGSEGV), "");
}

TEST(ShmDeathTest, SegmentNotAccessibleAfterDetach) {
  // This test is susceptible to races with concurrent mmaps running in parallel
  // gtest threads since the test relies on the address freed during a shm
  // segment destruction to remain unused. We run the test body in a forked
  // child to guarantee a single-threaded context to avoid this.

  SetupGvisorDeathTest();

  const auto rest = [&] {
    ShmSegment shm = TEST_CHECK_NO_ERRNO_AND_VALUE(
        Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
    char* addr = TEST_CHECK_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));

    // Mark the segment as destroyed so it's automatically cleaned up when we
    // crash below. We can't rely on the standard cleanup since the destructor
    // will not run after the SIGSEGV. Note that this doesn't destroy the
    // segment immediately since we're still attached to it.
    TEST_CHECK_NO_ERRNO(shm.Rmid());

    addr[0] = 'x';
    TEST_CHECK_NO_ERRNO(Shmdt(addr));

    // This access should cause a SIGSEGV.
    addr[0] = 'x';
  };

  const int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess(rest));
  ASSERT_TRUE(WIFSIGNALED(status)) << status;
  EXPECT_EQ(WTERMSIG(status), SIGSEGV);
}

TEST(ShmTest, RequestingSegmentSmallerThanSHMMINFails) {
  struct shminfo info;
  ASSERT_NO_ERRNO(Shmctl(0, IPC_INFO, &info));
  const uint64_t size = info.shmmin - 1;
  EXPECT_THAT(Shmget(IPC_PRIVATE, size, IPC_CREAT | 0777),
              PosixErrorIs(EINVAL, _));
}

TEST(ShmTest, RequestingSegmentLargerThanSHMMAXFails) {
  struct shminfo info;
  ASSERT_NO_ERRNO(Shmctl(0, IPC_INFO, &info));
  const uint64_t size = info.shmmax + kPageSize;
  EXPECT_THAT(Shmget(IPC_PRIVATE, size, IPC_CREAT | 0777),
              PosixErrorIs(EINVAL, _));
}

TEST(ShmTest, RequestingUnalignedSizeSucceeds) {
  EXPECT_NO_ERRNO(Shmget(IPC_PRIVATE, 4097, IPC_CREAT | 0777));
}

TEST(ShmTest, RequestingDuplicateCreationFails) {
  const TempPath keyfile = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const key_t key = ftok(keyfile.path().c_str(), 1);
  const ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(key, kAllocSize, IPC_CREAT | IPC_EXCL | 0777));
  EXPECT_THAT(Shmget(key, kAllocSize, IPC_CREAT | IPC_EXCL | 0777),
              PosixErrorIs(EEXIST, _));
}

TEST(ShmTest, NonExistentSegmentsAreNotFound) {
  const TempPath keyfile = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const key_t key = ftok(keyfile.path().c_str(), 1);
  // Do not request creation.
  EXPECT_THAT(Shmget(key, kAllocSize, 0777), PosixErrorIs(ENOENT, _));
}

TEST(ShmTest, SegmentsSizeFixedOnCreation) {
  const TempPath keyfile = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const key_t key = ftok(keyfile.path().c_str(), 1);

  // Base segment.
  const ShmSegment shm =
      ASSERT_NO_ERRNO_AND_VALUE(Shmget(key, kAllocSize, IPC_CREAT | 0777));

  // Ask for the same segment at half size. This succeeds.
  const int id2 =
      ASSERT_NO_ERRNO_AND_VALUE(ShmgetRaw(key, kAllocSize / 2, 0777));

  // Ask for the same segment at double size.
  EXPECT_THAT(Shmget(key, kAllocSize * 2, 0777), PosixErrorIs(EINVAL, _));

  char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
  char* addr2 = ASSERT_NO_ERRNO_AND_VALUE(Shmat(id2, nullptr, 0));

  // We have 2 different maps...
  EXPECT_NE(addr, addr2);

  // ... And both maps are kAllocSize bytes; despite asking for a half-sized
  // segment for the second map.
  addr[kAllocSize - 1] = 'x';
  addr2[kAllocSize - 1] = 'x';

  ASSERT_NO_ERRNO(Shmdt(addr));
  ASSERT_NO_ERRNO(Shmdt(addr2));
}

TEST(ShmTest, PartialUnmap) {
  const ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
  EXPECT_THAT(munmap(addr + (kAllocSize / 4), kAllocSize / 2),
              SyscallSucceeds());
  ASSERT_NO_ERRNO(Shmdt(addr));
}

// Check that sentry does not panic when asked for a zero-length private shm
// segment. Regression test for b/110694797.
TEST(ShmTest, GracefullyFailOnZeroLenSegmentCreation) {
  EXPECT_THAT(Shmget(IPC_PRIVATE, 0, 0), PosixErrorIs(EINVAL, _));
}

TEST(ShmTest, NoDestructionOfAttachedSegmentWithMultipleRmid) {
  ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
  char* addr2 = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));

  // There should be 2 refs to the segment from the 2 attachments, and a single
  // self-reference. Mark the segment as destroyed more than 3 times through
  // shmctl(RMID). If there's a bug with the ref counting, this should cause the
  // count to drop to zero.
  int id = shm.release();
  for (int i = 0; i < 6; ++i) {
    ASSERT_NO_ERRNO(Shmctl<void>(id, IPC_RMID, nullptr));
  }

  // Segment should remain accessible.
  addr[0] = 'x';
  ASSERT_NO_ERRNO(Shmdt(addr));

  // Segment should remain accessible even after one of the two attachments are
  // detached.
  addr2[0] = 'x';
  ASSERT_NO_ERRNO(Shmdt(addr2));
}

constexpr int kAttachmentBoundaryPages = 5;

template <typename Change>
void CheckAttachmentBoundary(Change change) {
  for (bool from_end : {false, true}) {
    const ShmSegment shm =
        ASSERT_NO_ERRNO_AND_VALUE(Shmget(IPC_PRIVATE, 8 * kPageSize, 0600));
    char* const addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
    Cleanup detach([&] { EXPECT_NO_ERRNO(Shmdt(addr)); });
    bool splits_each_page = false;
    for (int i = 0; i < kAttachmentBoundaryPages; ++i) {
      const int page = from_end ? 7 - i : i;
      ASSERT_THAT(change(addr + page * kPageSize), SyscallSucceeds());
      struct shmid_ds attr;
      ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));
      // Older native kernels cannot extend a following VMA with a close hook.
      if (from_end && i == 1 && !IsRunningOnGvisor()) {
        splits_each_page = attr.shm_nattch == 3;
      }
      EXPECT_EQ(attr.shm_nattch, splits_each_page ? i + 2 : 2)
          << "page=" << page;
    }
  }
}

TEST(ShmTest, MprotectMovesAttachmentBoundary) {
  CheckAttachmentBoundary(
      [](char* page) { return mprotect(page, kPageSize, PROT_READ); });
}

TEST(ShmTest, MadviseMovesAttachmentBoundary) {
  for (int advice : {MADV_DONTFORK, MADV_DONTDUMP}) {
    SCOPED_TRACE(advice);
    CheckAttachmentBoundary(
        [advice](char* page) { return madvise(page, kPageSize, advice); });
  }
}

TEST(ShmTest, MlockMovesAttachmentBoundary) {
  const size_t size = kAttachmentBoundaryPages * kPageSize;
  void* const scratch = mmap(nullptr, size, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  ASSERT_NE(scratch, MAP_FAILED) << errno;
  const int lock_errno = mlock(scratch, size) == 0 ? 0 : errno;
  ASSERT_THAT(munmap(scratch, size), SyscallSucceeds());
  SKIP_IF(lock_errno == ENOMEM || lock_errno == EPERM);
  ASSERT_EQ(lock_errno, 0) << strerror(lock_errno);
  CheckAttachmentBoundary([](char* page) { return mlock(page, kPageSize); });
}

TEST(ShmTest, MremapCopyExtendsAttachmentWithoutOpening) {
  const size_t size = 2 * kPageSize;
  const ShmSegment shm =
      ASSERT_NO_ERRNO_AND_VALUE(Shmget(IPC_PRIVATE, size, 0600));
  char* const addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));
  Cleanup detach([&] { EXPECT_NO_ERRNO(Shmdt(addr)); });
  addr[0] = 'x';
  char* const copy = static_cast<char*>(mremap(addr, 0, size, MREMAP_MAYMOVE));
  ASSERT_NE(copy, MAP_FAILED) << errno;
  Cleanup unmap([&] { EXPECT_THAT(munmap(copy, size), SyscallSucceeds()); });
  ASSERT_EQ(mmap(copy, kPageSize, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0),
            copy)
      << errno;
  const pid_t parent = getpid();
  const bool on_gvisor = IsRunningOnGvisor();
  ASSERT_THAT(
      InForkedProcess([&] {
        TEST_PCHECK(mremap(addr, 0, kPageSize, MREMAP_FIXED | MREMAP_MAYMOVE,
                           copy) == copy);
        struct shmid_ds attr;
        TEST_CHECK_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));
        if (!on_gvisor && attr.shm_nattch == 5) {
          // Older kernels open a VMA instead of extending the following one.
          TEST_CHECK(attr.shm_lpid == getpid());
        } else {
          TEST_CHECK(attr.shm_nattch == 4);
          TEST_CHECK(attr.shm_lpid == parent);
        }
        TEST_CHECK(copy[0] == 'x');
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST(ShmTest, MprotectWriteOnReadonlySegmentFails) {
  const ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, SHM_RDONLY));

  // Try to mprotect to write. This should fail with EACCES.
  EXPECT_THAT(mprotect(addr, kAllocSize, PROT_READ | PROT_WRITE),
              SyscallFailsWithErrno(EACCES));

  ASSERT_NO_ERRNO(Shmdt(addr));
}

TEST(ShmTest, MprotectWriteOnWritableSegmentSucceeds) {
  const ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0777));
  char* addr = ASSERT_NO_ERRNO_AND_VALUE(Shmat(shm.id(), nullptr, 0));

  // Downgrade to read-only.
  ASSERT_THAT(mprotect(addr, kAllocSize, PROT_READ), SyscallSucceeds());

  // Upgrade back to writable. This should succeed because it was originally
  // attached writable.
  EXPECT_THAT(mprotect(addr, kAllocSize, PROT_READ | PROT_WRITE),
              SyscallSucceeds());

  // Writing succeeds now.
  addr[0] = 'y';
  EXPECT_EQ(addr[0], 'y');

  ASSERT_NO_ERRNO(Shmdt(addr));
}

TEST(ShmTest, RmidOwnershipPermissionDenied) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));

  const uid_t scratch_uid = absl::GetFlag(FLAGS_scratch_uid);
  const gid_t scratch_gid = absl::GetFlag(FLAGS_scratch_gid);

  ShmSegment shm = ASSERT_NO_ERRNO_AND_VALUE(
      Shmget(IPC_PRIVATE, kAllocSize, IPC_CREAT | 0600));

  // Drop privileges and change IDs in a separate thread so the test runner's
  // main thread credentials remain unaffected. AutoCapability must stay in
  // scope for the shmctl body.
  auto drop_privs = [&](auto&& body) {
    AutoCapability cap(CAP_SYS_ADMIN, false);
    EXPECT_THAT(syscall(SYS_setresgid, -1, scratch_gid, -1), SyscallSucceeds());
    EXPECT_THAT(syscall(SYS_setresuid, -1, scratch_uid, -1), SyscallSucceeds());
    body();
  };

  ScopedThread([&] {
    drop_privs([&] {
      EXPECT_THAT(Shmctl<void>(shm.id(), IPC_RMID, nullptr),
                  PosixErrorIs(EPERM, _));
    });
  }).Join();

  // Verify that the segment was not destroyed and remains valid.
  struct shmid_ds attr;
  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_STAT, &attr));
  EXPECT_EQ(attr.shm_perm.mode & 0777, 0600);
  EXPECT_FALSE(attr.shm_perm.mode & SHM_DEST);

  // Transfer ownership to the scratch user via IPC_SET.
  attr.shm_perm.uid = scratch_uid;
  ASSERT_NO_ERRNO(Shmctl(shm.id(), IPC_SET, &attr));

  // In the same dropped-privilege thread (now the owner), IPC_RMID
  // should succeed.
  ScopedThread([&] {
    drop_privs([&] { EXPECT_NO_ERRNO(shm.Rmid()); });
  }).Join();
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
