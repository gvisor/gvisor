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

// Tests for seccomp user notification: SECCOMP_FILTER_FLAG_NEW_LISTENER,
// SECCOMP_RET_USER_NOTIF and the ioctls of the listener fd.

#include <fcntl.h>
#include <linux/audit.h>
#include <linux/prctl.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <set>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_cat.h"
#include "absl/synchronization/notification.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/syscalls/linux/seccomp_util.h"
#include "test/util/cleanup.h"
#include "test/util/epoll_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/memory_util.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"
#include "test/util/timer_util.h"

namespace gvisor {
namespace testing {

namespace {

using ::testing::AnyOf;
using ::testing::ElementsAre;

constexpr uint32_t kInvalidFlag = 1u << 31;

constexpr int kHighFD = 100;

constexpr int kSupervisorThreads = 4;

constexpr int kRaceIterations = 20;

constexpr int kEventTimeoutMs = 30 * 1000;

// Applies a seccomp-bpf filter that returns SECCOMP_RET_USER_NOTIF for `sysno`
// and allows all other syscalls. The install has
// SECCOMP_FILTER_FLAG_NEW_LISTENER and `extra_flags`. Returns the listener fd
// of the filter. Async-signal-safe.
int ApplySeccompListenerFilter(uint32_t sysno, uint32_t extra_flags = 0) {
  TEST_PCHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
  MaybeSave();
  const int listener =
      SeccompSetModeFilter(sysno, SECCOMP_RET_USER_NOTIF,
                           SECCOMP_FILTER_FLAG_NEW_LISTENER | extra_flags);
  TEST_PCHECK(listener >= 0);
  MaybeSave();
  return listener;
}

// Sends `fd` over the UNIX domain socket `sock`. Async-signal-safe.
void SendFD(int sock, int fd) {
  char data = 0;
  struct iovec iov = {};
  iov.iov_base = &data;
  iov.iov_len = sizeof(data);
  char control[CMSG_SPACE(sizeof(fd))] = {};
  struct msghdr msg = {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control;
  msg.msg_controllen = sizeof(control);
  struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN(sizeof(fd));
  memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
  TEST_PCHECK(sendmsg(sock, &msg, 0) == sizeof(data));
}

// Receives a file descriptor that SendFD sent over the UNIX domain socket
// `sock`.
PosixErrorOr<FileDescriptor> RecvFD(int sock) {
  char data = 0;
  struct iovec iov = {};
  iov.iov_base = &data;
  iov.iov_len = sizeof(data);
  char control[CMSG_SPACE(sizeof(int))] = {};
  struct msghdr msg = {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control;
  msg.msg_controllen = sizeof(control);
  const ssize_t received = RetryEINTR(recvmsg)(sock, &msg, 0);
  if (received < 0) {
    return PosixError(errno, "recvmsg");
  }
  const struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  if (received != sizeof(data) || cmsg == nullptr ||
      cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
      cmsg->cmsg_len != CMSG_LEN(sizeof(int))) {
    return PosixError(EIO, "the message has no file descriptor");
  }
  int fd;
  memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
  return FileDescriptor(fd);
}

// Applies the filter for `sysno` with ApplySeccompListenerFilter, sends the
// listener fd over the UNIX domain socket `sock`, and closes the listener fd.
// Async-signal-safe.
void InstallListener(int sock, uint32_t sysno = kFilteredSyscall,
                     uint32_t extra_flags = 0) {
  const int listener = ApplySeccompListenerFilter(sysno, extra_flags);
  SendFD(sock, listener);
  TEST_PCHECK(close(listener) == 0);
}

// Creates a pipe.
PosixError NewPipe(FileDescriptor* read_end, FileDescriptor* write_end) {
  int fds[2];
  if (pipe(fds) < 0) {
    return PosixError(errno, "pipe");
  }
  read_end->reset(fds[0]);
  write_end->reset(fds[1]);
  return NoError();
}

// Calls SECCOMP_IOCTL_NOTIF_RECV with a zeroed `req`.
int NotifRecv(int listener, struct seccomp_notif* req) {
  *req = {};
  return ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, req);
}

// Calls SECCOMP_IOCTL_NOTIF_SEND with a response that has the given fields.
int NotifSend(int listener, uint64_t id, int64_t val, int32_t error,
              uint32_t flags = 0) {
  struct seccomp_notif_resp resp = {};
  resp.id = id;
  resp.val = val;
  resp.error = error;
  resp.flags = flags;
  return ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
}

// Calls SECCOMP_IOCTL_NOTIF_ID_VALID.
int NotifIDValid(int listener, uint64_t id) {
  return ioctl(listener, SECCOMP_IOCTL_NOTIF_ID_VALID, &id);
}

// Calls SECCOMP_IOCTL_NOTIF_ADDFD with a request that has the given fields.
int NotifAddFD(int listener, uint64_t id, uint32_t flags, int srcfd,
               uint32_t newfd = 0, uint32_t newfd_flags = 0) {
  struct seccomp_notif_addfd addfd = {};
  addfd.id = id;
  addfd.flags = flags;
  addfd.srcfd = srcfd;
  addfd.newfd = newfd;
  addfd.newfd_flags = newfd_flags;
  return ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
}

// Receives a notification and sends a response that has the return value
// `val`.
void Respond(int listener, int64_t val) {
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(listener, &req), SyscallSucceeds());
  ASSERT_THAT(NotifSend(listener, req.id, val, 0), SyscallSucceeds());
}

// Waits until poll(2) reports one of `events`, a hang-up or an error for `fd`,
// for `timeout_ms` milliseconds at most. A negative `timeout_ms` is no time
// limit. Returns the events that poll(2) reports, which are 0 if the time
// limit ends.
PosixErrorOr<int> Poll(int fd, int events, int timeout_ms) {
  struct pollfd pfd = {};
  pfd.fd = fd;
  pfd.events = events;
  if (RetryEINTR(poll)(&pfd, 1, timeout_ms) < 0) {
    return PosixError(errno, "poll");
  }
  return static_cast<int>(pfd.revents);
}

// Sets a handler that does nothing for SIGUSR1, with the sigaction flags
// `flags`. Async-signal-safe.
void HandleSIGUSR1(int flags) {
  struct sigaction sa = {};
  sa.sa_handler = +[](int) {};
  sa.sa_flags = flags;
  TEST_PCHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);
}

// Returns the number of open fds below 256. Async-signal-safe.
int CountOpenFDs() {
  int count = 0;
  for (int fd = 0; fd < 256; fd++) {
    if (fcntl(fd, F_GETFD) != -1) {
      count++;
    }
  }
  return count;
}

// Returns the lowest fd number that is not open. Async-signal-safe.
int LowestFreeFD() {
  const int fd = dup(STDIN_FILENO);
  TEST_PCHECK(fd >= 0);
  TEST_PCHECK(close(fd) == 0);
  return fd;
}

// Sets RLIMIT_NOFILE so that the caller cannot open one more fd.
// Async-signal-safe.
void ForbidNewFDs() {
  struct rlimit limit = {};
  limit.rlim_cur = limit.rlim_max = LowestFreeFD();
  TEST_PCHECK(setrlimit(RLIMIT_NOFILE, &limit) == 0);
}

// Creates a child process in a new pid namespace, as fork(2) does in the pid
// namespace of the caller. The child process is also in a new user namespace,
// which gives the caller the right to create the pid namespace.
// Async-signal-safe.
pid_t ForkInNewPIDNamespace() {
  return syscall(SYS_clone, CLONE_NEWUSER | CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
}

// Calls fn(i) in a new thread for each i in [0, n). The threads call `fn` at
// the same time. Returns when all calls of `fn` have returned.
void RunInThreads(int n, const std::function<void(int)>& fn) {
  absl::Notification start;
  std::vector<std::unique_ptr<ScopedThread>> threads;
  for (int i = 0; i < n; i++) {
    threads.push_back(std::make_unique<ScopedThread>([&start, &fn, i] {
      start.WaitForNotification();
      fn(i);
    }));
  }
  start.Notify();
}

// A target process: a child process that has a seccomp-bpf filter that returns
// SECCOMP_RET_USER_NOTIF for one syscall.
class Target {
 public:
  Target() = default;
  Target(const Target&) = delete;
  Target& operator=(const Target&) = delete;

  ~Target() {
    if (pid_ > 0 && !reaped_) {
      kill(pid_, SIGKILL);
      RetryEINTR(waitpid)(pid_, nullptr, 0);
    }
  }

  // Starts the target process, which has no filter. The target process calls
  // `fn` with a UNIX domain socket, and `fn` must call InstallListener one
  // time with that socket. When `fn` returns, the target process exits with
  // exit code 0.
  //
  // `fn` must be async-signal-safe.
  PosixError StartWithoutFilter(const std::function<void(int sock)>& fn) {
    int socks[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, socks) < 0) {
      return PosixError(errno, "socketpair");
    }
    FileDescriptor supervisor_sock(socks[0]);
    FileDescriptor target_sock(socks[1]);
    pid_ = fork();
    if (pid_ < 0) {
      return PosixError(errno, "fork");
    }
    if (pid_ == 0) {
      fn(target_sock.get());
      _exit(0);
    }
    // If the target process exits before it sends the listener fd, RecvFD
    // must see the end of the stream.
    target_sock.reset();
    ASSIGN_OR_RETURN_ERRNO(listener_, RecvFD(supervisor_sock.get()));
    return NoError();
  }

  // Starts the target process. The target process calls InstallListener for
  // `sysno` and then calls `fn`. When `fn` returns, the target process exits
  // with exit code 0.
  //
  // `fn` must be async-signal-safe.
  PosixError Start(const std::function<void()>& fn,
                   uint32_t sysno = kFilteredSyscall) {
    return StartWithoutFilter([&fn, sysno](int sock) {
      InstallListener(sock, sysno);
      fn();
    });
  }

  pid_t pid() const { return pid_; }

  // Returns the listener fd.
  int listener() const { return listener_.get(); }

  // Closes the listener fd.
  void CloseListener() { listener_.reset(); }

  // Waits until the target process stops itself with raise(SIGSTOP).
  PosixError WaitForStop() {
    int status;
    if (RetryEINTR(waitpid)(pid_, &status, WUNTRACED) != pid_) {
      return PosixError(errno, "waitpid");
    }
    if (!WIFSTOPPED(status)) {
      reaped_ = true;
      return PosixError(
          ECHILD,
          absl::StrCat("the target process ended with wait status ", status));
    }
    return NoError();
  }

  // Resumes the target process after a stop.
  PosixError Continue() {
    if (kill(pid_, SIGCONT) < 0) {
      return PosixError(errno, "kill");
    }
    return NoError();
  }

  // Waits until the target process ends. Returns its wait status, which is 0
  // if all TEST_CHECKs passed and `fn` returned.
  PosixErrorOr<int> Wait() {
    int status;
    if (RetryEINTR(waitpid)(pid_, &status, 0) != pid_) {
      return PosixError(errno, "waitpid");
    }
    reaped_ = true;
    return status;
  }

 private:
  const DisableSave disable_save_;
  pid_t pid_ = -1;
  bool reaped_ = false;
  FileDescriptor listener_;
};

// The install tests that add a filter run in a forked process, so that the
// filter does not stay on the test process.

TEST(SeccompUnotifyTest, NewListenerReturnsCloexecFD) {
  EXPECT_THAT(InForkedProcess([] {
                const int listener =
                    ApplySeccompListenerFilter(kFilteredSyscall);
                TEST_CHECK(fcntl(listener, F_GETFD) == FD_CLOEXEC);
                TEST_CHECK((fcntl(listener, F_GETFL) & O_ACCMODE) == O_RDWR);
              }),
              IsPosixErrorOkAndHolds(0));
}

// An install with no filter fails with EFAULT if the kernel knows the flags.
TEST(SeccompUnotifyTest, InstallWithoutFilterFailsWithEFAULT) {
  constexpr uint32_t kFlagSets[] = {
      SECCOMP_FILTER_FLAG_NEW_LISTENER,
      SECCOMP_FILTER_FLAG_TSYNC_ESRCH,
      SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_TSYNC |
          SECCOMP_FILTER_FLAG_TSYNC_ESRCH,
  };
  const int open_fds = CountOpenFDs();
  for (const uint32_t flags : kFlagSets) {
    EXPECT_THAT(syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, flags, nullptr),
                SyscallFailsWithErrno(EFAULT))
        << "flags " << flags;
  }
  EXPECT_EQ(CountOpenFDs(), open_fds);
}

// A filter set can have only one listener.
TEST(SeccompUnotifyTest, SecondListenerFails) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    const int open_fds = CountOpenFDs();
    TEST_CHECK(SeccompSetModeFilter(kFilteredSyscall, SECCOMP_RET_USER_NOTIF,
                                    SECCOMP_FILTER_FLAG_NEW_LISTENER) == -1 &&
               errno == EBUSY);
    TEST_CHECK(CountOpenFDs() == open_fds);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// SECCOMP_FILTER_FLAG_NEW_LISTENER and SECCOMP_FILTER_FLAG_TSYNC are valid
// together only with SECCOMP_FILTER_FLAG_TSYNC_ESRCH.
TEST(SeccompUnotifyTest, NewListenerWithTsyncFails) {
  EXPECT_THAT(InForkedProcess([] {
                TEST_PCHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
                TEST_CHECK(SeccompSetModeFilter(
                               kFilteredSyscall, SECCOMP_RET_USER_NOTIF,
                               SECCOMP_FILTER_FLAG_NEW_LISTENER |
                                   SECCOMP_FILTER_FLAG_TSYNC) == -1 &&
                           errno == EINVAL);
              }),
              IsPosixErrorOkAndHolds(0));
}

// An install with SECCOMP_FILTER_FLAG_TSYNC that fails leaves no listener fd
// open.
TEST(SeccompUnotifyTest, SecondListenerWithTsyncFails) {
  EXPECT_THAT(InForkedProcess([] {
                ApplySeccompListenerFilter(kFilteredSyscall);
                const int open_fds = CountOpenFDs();
                TEST_CHECK(SeccompSetModeFilter(
                               kFilteredSyscall, SECCOMP_RET_USER_NOTIF,
                               SECCOMP_FILTER_FLAG_NEW_LISTENER |
                                   SECCOMP_FILTER_FLAG_TSYNC |
                                   SECCOMP_FILTER_FLAG_TSYNC_ESRCH) == -1 &&
                           errno == EBUSY);
                TEST_CHECK(CountOpenFDs() == open_fds);
              }),
              IsPosixErrorOkAndHolds(0));
}

// An install that cannot open the listener fd adds no filter.
TEST(SeccompUnotifyTest, NewListenerAtFDLimitFails) {
  EXPECT_THAT(InForkedProcess([] {
                TEST_PCHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
                ForbidNewFDs();
                TEST_CHECK(SeccompSetModeFilter(
                               SYS_getppid, SECCOMP_RET_USER_NOTIF,
                               SECCOMP_FILTER_FLAG_NEW_LISTENER) == -1 &&
                           errno == EMFILE);
                // getppid(2) does not fail without a filter.
                TEST_CHECK(syscall(SYS_getppid) >= 0);
              }),
              IsPosixErrorOkAndHolds(0));
}

// The caller cannot open one more fd, and its filter set has a listener.
TEST(SeccompUnotifyTest, SecondListenerAtFDLimitFails) {
  EXPECT_THAT(InForkedProcess([] {
                ApplySeccompListenerFilter(kFilteredSyscall);
                ForbidNewFDs();
                TEST_CHECK(SeccompSetModeFilter(
                               kFilteredSyscall, SECCOMP_RET_USER_NOTIF,
                               SECCOMP_FILTER_FLAG_NEW_LISTENER) == -1 &&
                           (errno == EBUSY || errno == EMFILE));
              }),
              IsPosixErrorOkAndHolds(0));
}

// Makes installs with `flags` that fail, while the caller opens and closes a
// file at the fd number that the next install gets for its listener. The
// installs must not close this file.
void RaceFailedNewListenerWithOpen(uint32_t flags) {
  // Each later install of a listener fails with EBUSY.
  ApplySeccompListenerFilter(kFilteredSyscall);
  std::atomic<bool> done(false);
  ScopedThread installer([flags, &done] {
    while (!done.load()) {
      TEST_CHECK(SeccompSetModeFilter(kFilteredSyscall, SECCOMP_RET_USER_NOTIF,
                                      flags) == -1 &&
                 errno == EBUSY);
    }
  });
  const int fd = LowestFreeFD();
  for (int i = 0; i < 5000; i++) {
    // dup2(2) fails with EBUSY while the kernel holds the fd number for an
    // install that is in progress.
    if (dup2(STDIN_FILENO, fd) == -1) {
      TEST_PCHECK(errno == EBUSY);
      continue;
    }
    sched_yield();
    // close(2) fails with EBADF if an install closed the file.
    TEST_PCHECK(close(fd) == 0);
  }
  done.store(true);
  installer.Join();
}

// A failed install races with the open of a file at the fd number of its
// listener.
TEST(SeccompUnotifyTest, FailedNewListenerKeepsOtherFDs) {
  EXPECT_THAT(InForkedProcess([] {
                RaceFailedNewListenerWithOpen(SECCOMP_FILTER_FLAG_NEW_LISTENER);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, FailedNewListenerWithTsyncKeepsOtherFDs) {
  EXPECT_THAT(InForkedProcess([] {
                RaceFailedNewListenerWithOpen(SECCOMP_FILTER_FLAG_NEW_LISTENER |
                                              SECCOMP_FILTER_FLAG_TSYNC |
                                              SECCOMP_FILTER_FLAG_TSYNC_ESRCH);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, UserNotifWithoutListenerFailsSyscall) {
  // getppid(2) does not fail without a filter, so ENOSYS is the result of the
  // filter.
  EXPECT_THAT(InForkedProcess([] {
                ApplySeccompFilter(SYS_getppid, SECCOMP_RET_USER_NOTIF);
                TEST_CHECK(syscall(SYS_getppid) == -1 && errno == ENOSYS);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, GetNotifSizes) {
  struct seccomp_notif_sizes sizes = {};
  ASSERT_THAT(syscall(__NR_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes),
              SyscallSucceeds());
  EXPECT_EQ(sizes.seccomp_notif, sizeof(struct seccomp_notif));
  EXPECT_EQ(sizes.seccomp_notif_resp, sizeof(struct seccomp_notif_resp));
  EXPECT_EQ(sizes.seccomp_data, sizeof(struct seccomp_data));
}

TEST(SeccompUnotifyTest, GetNotifSizesRejectsInvalidArguments) {
  struct seccomp_notif_sizes sizes = {};
  EXPECT_THAT(syscall(__NR_seccomp, SECCOMP_GET_NOTIF_SIZES, 1, &sizes),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(syscall(__NR_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, nullptr),
              SyscallFailsWithErrno(EFAULT));
}

TEST(SeccompUnotifyTest, ListenerRejectsReadWriteAndUnknownIoctl) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    while (true) {
      pause();
    }
  }));
  char c = 0;
  EXPECT_THAT(read(target.listener(), &c, 1), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(write(target.listener(), &c, 1), SyscallFailsWithErrno(EINVAL));
  // A terminal ioctl, which the listener fd does not have.
  struct termios termios = {};
  EXPECT_THAT(ioctl(target.listener(), TCGETS, &termios),
              SyscallFailsWithErrno(EINVAL));
}

TEST(SeccompUnotifyTest, RecvReportsSyscall) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    TEST_CHECK(syscall(kFilteredSyscall, 11L, 22L, 33L, 44L, 55L, 66L) == 77);
  }));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_EQ(static_cast<pid_t>(req.pid), target.pid());
  EXPECT_EQ(req.flags, 0u);
  EXPECT_EQ(static_cast<uint32_t>(req.data.nr), kFilteredSyscall);
#if defined(__x86_64__)
  EXPECT_EQ(req.data.arch, AUDIT_ARCH_X86_64);
#elif defined(__aarch64__)
  EXPECT_EQ(req.data.arch, AUDIT_ARCH_AARCH64);
#else
#error "Unknown architecture"
#endif
  EXPECT_NE(req.data.instruction_pointer, 0u);
  EXPECT_THAT(req.data.args, ElementsAre(11u, 22u, 33u, 44u, 55u, 66u));
  ASSERT_THAT(NotifSend(target.listener(), req.id, 77, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, RecvRequiresZeroedStruct) {
  Target target;
  ASSERT_NO_ERRNO(
      target.Start([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); }));
  struct seccomp_notif req = {};
  req.pid = 1;
  EXPECT_THAT(ioctl(target.listener(), SECCOMP_IOCTL_NOTIF_RECV, &req),
              SyscallFailsWithErrno(EINVAL));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// A RECV that cannot write the notification to the supervisor does not lose
// the notification.
TEST(SeccompUnotifyTest, RecvBadAddressKeepsNotification) {
  Target target;
  ASSERT_NO_ERRNO(
      target.Start([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); }));
  ASSERT_THAT(Poll(target.listener(), POLLIN, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLIN));
  EXPECT_THAT(ioctl(target.listener(), SECCOMP_IOCTL_NOTIF_RECV, nullptr),
              SyscallFailsWithErrno(EFAULT));
  // RECV can read a zeroed struct from this memory, but cannot write the
  // notification to it.
  const Mapping read_only =
      ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_READ, MAP_PRIVATE));
  EXPECT_THAT(
      ioctl(target.listener(), SECCOMP_IOCTL_NOTIF_RECV, read_only.ptr()),
      SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, 0),
              IsPosixErrorOkAndHolds(POLLIN));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, RecvInterruptedBySignal) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    while (true) {
      pause();
    }
  }));
  struct sigaction sa = {};
  sa.sa_handler = +[](int) {};
  const auto cleanup_sigaction =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGALRM, sa));
  // The timer is periodic, so that a signal also arrives if the first one
  // arrives before RECV blocks.
  struct itimerval timer = {};
  timer.it_value.tv_usec = absl::ToInt64Microseconds(absl::Milliseconds(50));
  timer.it_interval = timer.it_value;
  const auto cleanup_itimer =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedItimer(ITIMER_REAL, timer));
  struct seccomp_notif req;
  EXPECT_THAT(NotifRecv(target.listener(), &req), SyscallFailsWithErrno(EINTR));
}

TEST(SeccompUnotifyTest, SendSetsSyscallResult) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    TEST_CHECK(syscall(kFilteredSyscall) == 0x100000002);
    TEST_CHECK(syscall(kFilteredSyscall) == -1 && errno == EPERM);
  }));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  ASSERT_THAT(NotifSend(target.listener(), req.id, 0x100000002, 0),
              SyscallSucceeds());
  // If the response has an error, the syscall fails and val has no effect.
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  ASSERT_THAT(NotifSend(target.listener(), req.id, 42, -EPERM),
              SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, SendContinueRunsSyscall) {
  const pid_t supervisor = getpid();
  Target target;
  ASSERT_NO_ERRNO(target.Start(
      [supervisor] { TEST_CHECK(syscall(SYS_getppid) == supervisor); },
      SYS_getppid));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_EQ(req.data.nr, SYS_getppid);
  ASSERT_THAT(NotifSend(target.listener(), req.id, 0, 0,
                        SECCOMP_USER_NOTIF_FLAG_CONTINUE),
              SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, SendRejectsInvalidResponse) {
  Target target;
  ASSERT_NO_ERRNO(
      target.Start([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); }));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_THAT(NotifSend(target.listener(), req.id, 0, 0, kInvalidFlag),
              SyscallFailsWithErrno(EINVAL));
  // A response with SECCOMP_USER_NOTIF_FLAG_CONTINUE must have no error and
  // no val.
  EXPECT_THAT(NotifSend(target.listener(), req.id, 0, -EPERM,
                        SECCOMP_USER_NOTIF_FLAG_CONTINUE),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(NotifSend(target.listener(), req.id, 1, 0,
                        SECCOMP_USER_NOTIF_FLAG_CONTINUE),
              SyscallFailsWithErrno(EINVAL));
  // The listener has only one notification, so no other id is valid.
  EXPECT_THAT(NotifSend(target.listener(), req.id + 1, 0, 0),
              SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(ioctl(target.listener(), SECCOMP_IOCTL_NOTIF_SEND, nullptr),
              SyscallFailsWithErrno(EFAULT));
  // The target thread still waits for a response.
  EXPECT_THAT(NotifIDValid(target.listener(), req.id), SyscallSucceeds());
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, SendTwiceFails) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
    TEST_CHECK(syscall(kFilteredSyscall) == 2);
  }));
  struct seccomp_notif first;
  ASSERT_THAT(NotifRecv(target.listener(), &first), SyscallSucceeds());
  ASSERT_THAT(NotifSend(target.listener(), first.id, 1, 0), SyscallSucceeds());
  // The error is EINPROGRESS until the target thread takes the response, and
  // ENOENT after that.
  EXPECT_THAT(
      NotifSend(target.listener(), first.id, 3, 0),
      AnyOf(SyscallFailsWithErrno(EINPROGRESS), SyscallFailsWithErrno(ENOENT)));
  // The second notification shows that the target thread took the response.
  struct seccomp_notif second;
  ASSERT_THAT(NotifRecv(target.listener(), &second), SyscallSucceeds());
  EXPECT_THAT(NotifSend(target.listener(), first.id, 3, 0),
              SyscallFailsWithErrno(ENOENT));
  ASSERT_THAT(NotifSend(target.listener(), second.id, 2, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, IDValid) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
    TEST_CHECK(syscall(kFilteredSyscall) == 2);
  }));
  struct seccomp_notif first;
  ASSERT_THAT(NotifRecv(target.listener(), &first), SyscallSucceeds());
  EXPECT_THAT(NotifIDValid(target.listener(), first.id), SyscallSucceeds());
  // ID_VALID also has an older request number, which has the read direction.
  EXPECT_THAT(ioctl(target.listener(), SECCOMP_IOR(2, __u64), &first.id),
              SyscallSucceeds());
  // The listener has only one notification, so no other id is valid.
  EXPECT_THAT(NotifIDValid(target.listener(), first.id + 1),
              SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(ioctl(target.listener(), SECCOMP_IOCTL_NOTIF_ID_VALID, nullptr),
              SyscallFailsWithErrno(EFAULT));
  ASSERT_THAT(NotifSend(target.listener(), first.id, 1, 0), SyscallSucceeds());
  // The second notification shows that the target thread took the response
  // to the first one.
  struct seccomp_notif second;
  ASSERT_THAT(NotifRecv(target.listener(), &second), SyscallSucceeds());
  EXPECT_THAT(NotifIDValid(target.listener(), first.id),
              SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(NotifIDValid(target.listener(), second.id), SyscallSucceeds());
  ASSERT_THAT(NotifSend(target.listener(), second.id, 2, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// A child of the target process inherits the filter, and its notifications
// arrive on the same listener.
TEST(SeccompUnotifyTest, NotificationsOfTwoProcesses) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    const pid_t child = fork();
    TEST_PCHECK(child >= 0);
    if (child == 0) {
      TEST_CHECK(syscall(kFilteredSyscall, static_cast<long>(getpid())) == 2);
      _exit(0);
    }
    TEST_CHECK(syscall(kFilteredSyscall, static_cast<long>(getpid())) == 1);
    int status;
    TEST_PCHECK(waitpid(child, &status, 0) == child);
    TEST_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }));
  struct seccomp_notif first;
  ASSERT_THAT(NotifRecv(target.listener(), &first), SyscallSucceeds());
  struct seccomp_notif second;
  ASSERT_THAT(NotifRecv(target.listener(), &second), SyscallSucceeds());
  EXPECT_NE(first.id, second.id);
  // Each process passes its PID as the first syscall argument.
  EXPECT_EQ(first.pid, first.data.args[0]);
  EXPECT_EQ(second.pid, second.data.args[0]);
  const bool first_is_target = static_cast<pid_t>(first.pid) == target.pid();
  EXPECT_NE(first_is_target, static_cast<pid_t>(second.pid) == target.pid());
  // The supervisor can respond in an order that is not the order of receipt.
  ASSERT_THAT(
      NotifSend(target.listener(), second.id, first_is_target ? 2 : 1, 0),
      SyscallSucceeds());
  EXPECT_THAT(NotifIDValid(target.listener(), first.id), SyscallSucceeds());
  ASSERT_THAT(
      NotifSend(target.listener(), first.id, first_is_target ? 1 : 2, 0),
      SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, NotificationOfThreadHasTID) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    ScopedThread thread([] {
      TEST_CHECK(syscall(kFilteredSyscall, syscall(SYS_gettid)) == 1);
    });
  }));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  // The thread passes its TID as the first syscall argument.
  EXPECT_EQ(req.pid, req.data.args[0]);
  EXPECT_NE(static_cast<pid_t>(req.pid), target.pid());
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// The pid of a notification is the pid that the target thread has in the pid
// namespace of the supervisor.
TEST(SeccompUnotifyTest, RecvReportsPIDInNamespaceOfSupervisor) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));
  FileDescriptor pid_read, pid_write;
  ASSERT_NO_ERRNO(NewPipe(&pid_read, &pid_write));
  Target target;
  ASSERT_NO_ERRNO(target.StartWithoutFilter([&pid_write](int sock) {
    const pid_t child = ForkInNewPIDNamespace();
    TEST_PCHECK(child >= 0);
    if (child == 0) {
      // The child is the first process of the new pid namespace.
      TEST_CHECK(getpid() == 1);
      InstallListener(sock);
      TEST_CHECK(syscall(kFilteredSyscall) == 1);
      _exit(0);
    }
    // `child` is the pid of the child in the pid namespace of the supervisor.
    TEST_PCHECK(write(pid_write.get(), &child, sizeof(child)) == sizeof(child));
    int status;
    TEST_PCHECK(waitpid(child, &status, 0) == child);
    TEST_CHECK(status == 0);
  }));
  pid_t child;
  ASSERT_THAT(ReadFd(pid_read.get(), &child, sizeof(child)),
              SyscallSucceedsWithValue(sizeof(child)));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_EQ(static_cast<pid_t>(req.pid), child);
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// The pid of a notification is 0 if the target thread has no pid in the pid
// namespace of the supervisor.
TEST(SeccompUnotifyTest, RecvReportsPIDZeroForTargetOutsideNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));
  Target target;
  ASSERT_NO_ERRNO(
      target.Start([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); }));
  const int listener = target.listener();
  // This supervisor is in a new pid namespace, which does not contain the
  // target process.
  const pid_t supervisor = ForkInNewPIDNamespace();
  if (supervisor == 0) {
    struct seccomp_notif req;
    TEST_PCHECK(NotifRecv(listener, &req) == 0);
    TEST_CHECK(req.pid == 0);
    TEST_PCHECK(NotifSend(listener, req.id, 1, 0) == 0);
    _exit(0);
  }
  ASSERT_THAT(supervisor, SyscallSucceeds());
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(supervisor, &status, 0),
              SyscallSucceedsWithValue(supervisor));
  ASSERT_EQ(status, 0);
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// RECV races with the kill of the target threads.
TEST(SeccompUnotifyTest, RecvRacesWithKillReportsPID) {
  constexpr int kRaces = 50;
  // Each supervisor thread gets one notification of a race before the kill,
  // and has a RECV request for a second notification in progress at the kill.
  constexpr int kTargetThreads = 2 * kSupervisorThreads;
  // The first syscall argument of a target thread is the number of its race.
  // The target threads that stop the supervisor threads pass kStop.
  constexpr long kStop = kRaces;
  // The supervisor writes one byte to this pipe for each race. The child
  // kills itself when it reads the byte.
  FileDescriptor kill_read, kill_write;
  ASSERT_NO_ERRNO(NewPipe(&kill_read, &kill_write));
  Target target;
  ASSERT_NO_ERRNO(target.Start([&kill_read, &kill_write] {
    // Only the supervisor keeps the write end, so read(2) reports the end of
    // the stream if the supervisor exits.
    kill_write.reset();
    // The target threads of each race are in a child. The target process
    // stays alive, so the listener stays in use when a child is killed.
    for (int i = 0; i < kRaces; i++) {
      const pid_t child = fork();
      TEST_PCHECK(child >= 0);
      if (child == 0) {
        // The target threads make their syscalls at the same time.
        std::atomic<bool> start(false);
        std::unique_ptr<ScopedThread> threads[kTargetThreads];
        for (auto& thread : threads) {
          thread = std::make_unique<ScopedThread>([i, &start] {
            while (!start.load()) {
              sched_yield();
            }
            syscall(kFilteredSyscall, static_cast<long>(i));
            TEST_CHECK_MSG(false, "the syscall returned");
          });
        }
        start.store(true);
        char byte;
        TEST_PCHECK(read(kill_read.get(), &byte, sizeof(byte)) == sizeof(byte));
        kill(getpid(), SIGKILL);
        TEST_CHECK_MSG(false, "the child is alive after SIGKILL");
      }
      int status;
      TEST_PCHECK(waitpid(child, &status, 0) == child);
      TEST_CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    }
    std::unique_ptr<ScopedThread> threads[kSupervisorThreads];
    for (auto& thread : threads) {
      thread = std::make_unique<ScopedThread>(
          [] { TEST_CHECK(syscall(kFilteredSyscall, kStop) == 1); });
    }
  }));
  // A RECV request wakes each of these EPOLLOUT registrations. This makes the
  // request slow, so that the kill occurs while RECV requests are in progress.
  std::vector<FileDescriptor> listener_fds, epoll_fds;
  for (int i = 0; i < 100; i++) {
    listener_fds.emplace_back(dup(target.listener()));
    ASSERT_THAT(listener_fds.back().get(), SyscallSucceeds());
  }
  for (int i = 0; i < 100; i++) {
    epoll_fds.push_back(ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD()));
    for (const FileDescriptor& listener_fd : listener_fds) {
      ASSERT_NO_ERRNO(RegisterEpollFD(epoll_fds.back().get(), listener_fd.get(),
                                      EPOLLOUT, 0));
    }
  }
  // The number of the last race for which the supervisor wrote a byte.
  std::atomic<long> killed_race(-1);
  // The number of notifications that have the pid 0.
  std::atomic<int> zero_pids(0);
  RunInThreads(kSupervisorThreads, [&](int) {
    while (true) {
      // The time limit ends the thread if the target process ends too early.
      ASSERT_THAT(Poll(target.listener(), POLLIN, kEventTimeoutMs),
                  IsPosixErrorOkAndHolds(POLLIN));
      struct seccomp_notif req;
      if (NotifRecv(target.listener(), &req) < 0) {
        // The kill removed the notification before the RECV request got it.
        ASSERT_EQ(errno, ENOENT);
        continue;
      }
      if (req.pid == 0) {
        zero_pids++;
      }
      const long race = req.data.args[0];
      if (race == kStop) {
        ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0),
                    SyscallSucceeds());
        return;
      }
      // The thread that gets the first notification of a race writes the
      // byte. The other threads then have RECV requests in progress.
      long last = killed_race.load();
      while (last < race) {
        if (killed_race.compare_exchange_weak(last, race)) {
          const char byte = 0;
          ASSERT_THAT(WriteFd(kill_write.get(), &byte, sizeof(byte)),
                      SyscallSucceedsWithValue(sizeof(byte)));
          break;
        }
      }
    }
  });
  // A supervisor thread that failed leaves a target thread without a
  // response, which blocks the target process.
  ASSERT_FALSE(HasFailure());
  // The target threads are in the pid namespace of the supervisor, so each
  // notification has the TID of its target thread.
  EXPECT_EQ(zero_pids.load(), 0);
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// When supervisor threads call SECCOMP_IOCTL_NOTIF_RECV at the same time, each
// notification goes to one thread only.
TEST(SeccompUnotifyTest, ConcurrentRecvGetsEachNotificationOnce) {
  constexpr int kTargetThreads = 16;
  // The response to the syscall with the first argument `i` has the return
  // value `i + kValBase`.
  constexpr int kValBase = 100;
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    std::unique_ptr<ScopedThread> threads[kTargetThreads];
    for (int i = 0; i < kTargetThreads; i++) {
      threads[i] = std::make_unique<ScopedThread>([i] {
        TEST_CHECK(syscall(kFilteredSyscall, static_cast<long>(i)) ==
                   i + kValBase);
      });
    }
    for (auto& thread : threads) {
      thread->Join();
    }
  }));
  struct seccomp_notif reqs[kTargetThreads];
  std::atomic<int> next_req(0);
  RunInThreads(kSupervisorThreads, [&](int) {
    // A thread takes an element of `reqs` before each RECV request, so that
    // the threads make kTargetThreads RECV requests in total: no request
    // waits for a notification that does not come.
    for (int i = next_req++; i < kTargetThreads; i = next_req++) {
      ASSERT_THAT(NotifRecv(target.listener(), &reqs[i]), SyscallSucceeds());
      ASSERT_THAT(NotifSend(target.listener(), reqs[i].id,
                            reqs[i].data.args[0] + kValBase, 0),
                  SyscallSucceeds());
    }
  });
  // A target thread that did not get a response blocks the target process.
  ASSERT_FALSE(HasFailure());
  std::set<uint64_t> ids, args;
  for (const struct seccomp_notif& req : reqs) {
    ids.insert(req.id);
    args.insert(req.data.args[0]);
  }
  EXPECT_EQ(ids.size(), kTargetThreads);
  EXPECT_EQ(args.size(), kTargetThreads);
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// When supervisor threads send a response to one notification at the same
// time, one SEND request succeeds, and the target thread gets its response.
TEST(SeccompUnotifyTest, ConcurrentSendGivesOneResponse) {
  Target target;
  // The exit code of the target process is the return value of the syscall.
  ASSERT_NO_ERRNO(target.Start([] { _exit(syscall(kFilteredSyscall)); }));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  int errors[kSupervisorThreads];
  RunInThreads(kSupervisorThreads, [&](int i) {
    // The return value in the response of thread `i` is `i + 1`.
    errors[i] = NotifSend(target.listener(), req.id, i + 1, 0) == 0 ? 0 : errno;
  });
  int sent_val = 0;
  for (int i = 0; i < kSupervisorThreads; i++) {
    if (errors[i] == 0) {
      EXPECT_EQ(sent_val, 0) << "more than one SEND request succeeded";
      sent_val = i + 1;
    } else {
      EXPECT_THAT(errors[i], AnyOf(EINPROGRESS, ENOENT));
    }
  }
  ASSERT_NE(sent_val, 0) << "no SEND request succeeded";
  const int status = ASSERT_NO_ERRNO_AND_VALUE(target.Wait());
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == sent_val)
      << "status " << status;
}

TEST(SeccompUnotifyTest, SignalBeforeRecvInterruptsTarget) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    HandleSIGUSR1(0);
    TEST_CHECK(syscall(kFilteredSyscall) == -1 && errno == EINTR);
    TEST_PCHECK(raise(SIGSTOP) == 0);
  }));
  ASSERT_THAT(Poll(target.listener(), POLLIN, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLIN));
  ASSERT_THAT(kill(target.pid(), SIGUSR1), SyscallSucceeds());
  ASSERT_NO_ERRNO(target.WaitForStop());
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, 0),
              IsPosixErrorOkAndHolds(0));
  // RECV does not block for a notification that the signal removed before a
  // supervisor received it.
  struct seccomp_notif req;
  EXPECT_THAT(NotifRecv(target.listener(), &req),
              SyscallFailsWithErrno(ENOENT));
}

TEST(SeccompUnotifyTest, SignalAfterRecvInterruptsTarget) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    HandleSIGUSR1(0);
    TEST_CHECK(syscall(kFilteredSyscall) == -1 && errno == EINTR);
    TEST_PCHECK(raise(SIGSTOP) == 0);
  }));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  ASSERT_THAT(kill(target.pid(), SIGUSR1), SyscallSucceeds());
  ASSERT_NO_ERRNO(target.WaitForStop());
  EXPECT_THAT(NotifIDValid(target.listener(), req.id),
              SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(NotifSend(target.listener(), req.id, 1, 0),
              SyscallFailsWithErrno(ENOENT));
}

TEST(SeccompUnotifyTest, SignalWithSaRestartRestartsSyscall) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    HandleSIGUSR1(SA_RESTART);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  struct seccomp_notif first;
  ASSERT_THAT(NotifRecv(target.listener(), &first), SyscallSucceeds());
  ASSERT_THAT(kill(target.pid(), SIGUSR1), SyscallSucceeds());
  // The syscall restarts after the signal handler, with a new notification.
  struct seccomp_notif second;
  ASSERT_THAT(NotifRecv(target.listener(), &second), SyscallSucceeds());
  EXPECT_NE(first.id, second.id);
  EXPECT_EQ(static_cast<pid_t>(second.pid), target.pid());
  EXPECT_THAT(NotifSend(target.listener(), first.id, 2, 0),
              SyscallFailsWithErrno(ENOENT));
  ASSERT_THAT(NotifSend(target.listener(), second.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, KillRemovesNotification) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    // The target process stays alive, so the listener stays in use when the
    // child is killed.
    const pid_t child = fork();
    TEST_PCHECK(child >= 0);
    if (child == 0) {
      syscall(kFilteredSyscall);
      TEST_CHECK_MSG(false, "the syscall returned");
    }
    int status;
    TEST_PCHECK(waitpid(child, &status, 0) == child);
    TEST_CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  struct seccomp_notif child_req;
  ASSERT_THAT(NotifRecv(target.listener(), &child_req), SyscallSucceeds());
  ASSERT_NE(static_cast<pid_t>(child_req.pid), target.pid());
  ASSERT_THAT(kill(child_req.pid, SIGKILL), SyscallSucceeds());
  // The target process makes its syscall after it reaps the child.
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_EQ(static_cast<pid_t>(req.pid), target.pid());
  EXPECT_THAT(NotifIDValid(target.listener(), child_req.id),
              SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(NotifSend(target.listener(), child_req.id, 1, 0),
              SyscallFailsWithErrno(ENOENT));
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// In the ADDFD tests, the supervisor creates the pipe after the target
// process starts. The target process can therefore get the write end only
// from ADDFD.

TEST(SeccompUnotifyTest, AddFD) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    const int fd = syscall(kFilteredSyscall);
    TEST_CHECK(fd >= 0);
    TEST_CHECK(fcntl(fd, F_GETFD) == 0);
    TEST_PCHECK(write(fd, "x", 1) == 1);
  }));
  FileDescriptor read_end, write_end;
  ASSERT_NO_ERRNO(NewPipe(&read_end, &write_end));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  int fd;
  ASSERT_THAT(fd = NotifAddFD(target.listener(), req.id, 0, write_end.get()),
              SyscallSucceeds());
  // ADDFD is not a response: the target thread still waits for one.
  EXPECT_THAT(NotifIDValid(target.listener(), req.id), SyscallSucceeds());
  ASSERT_THAT(NotifSend(target.listener(), req.id, fd, 0), SyscallSucceeds());
  char c = 0;
  ASSERT_THAT(RetryEINTR(read)(read_end.get(), &c, 1),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(c, 'x');
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, AddFDCloexec) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    const int fd = syscall(kFilteredSyscall);
    TEST_CHECK(fd >= 0);
    TEST_CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    TEST_PCHECK(write(fd, "x", 1) == 1);
  }));
  FileDescriptor read_end, write_end;
  ASSERT_NO_ERRNO(NewPipe(&read_end, &write_end));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  int fd;
  ASSERT_THAT(fd = NotifAddFD(target.listener(), req.id, 0, write_end.get(), 0,
                              O_CLOEXEC),
              SyscallSucceeds());
  ASSERT_THAT(NotifSend(target.listener(), req.id, fd, 0), SyscallSucceeds());
  char c = 0;
  ASSERT_THAT(RetryEINTR(read)(read_end.get(), &c, 1),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(c, 'x');
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// With SECCOMP_ADDFD_FLAG_SETFD, ADDFD uses the fd number that the supervisor
// gives, and closes the file that the target process has at that fd number.
TEST(SeccompUnotifyTest, AddFDSetFD) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    // kHighFD is the only write end of a pipe.
    int fds[2];
    TEST_PCHECK(pipe(fds) == 0);
    TEST_PCHECK(dup2(fds[1], kHighFD) == kHighFD);
    TEST_PCHECK(close(fds[1]) == 0);
    TEST_CHECK(syscall(kFilteredSyscall) == kHighFD);
    // ADDFD closed the write end, so the read end is at the end of the file.
    char c = 0;
    TEST_PCHECK(read(fds[0], &c, 1) == 0);
    TEST_PCHECK(write(kHighFD, "x", 1) == 1);
  }));
  FileDescriptor read_end, write_end;
  ASSERT_NO_ERRNO(NewPipe(&read_end, &write_end));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  ASSERT_THAT(NotifAddFD(target.listener(), req.id, SECCOMP_ADDFD_FLAG_SETFD,
                         write_end.get(), kHighFD),
              SyscallSucceedsWithValue(kHighFD));
  ASSERT_THAT(NotifSend(target.listener(), req.id, kHighFD, 0),
              SyscallSucceeds());
  char c = 0;
  ASSERT_THAT(RetryEINTR(read)(read_end.get(), &c, 1),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(c, 'x');
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, AddFDSetFDRejectsLargeFD) {
  Target target;
  ASSERT_NO_ERRNO(
      target.Start([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); }));
  FileDescriptor read_end, write_end;
  ASSERT_NO_ERRNO(NewPipe(&read_end, &write_end));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  // newfd is an unsigned field. The values are the limits of the signed and
  // the unsigned 32-bit ranges.
  for (const uint32_t newfd : {static_cast<uint32_t>(INT32_MAX),
                               static_cast<uint32_t>(INT32_MIN), UINT32_MAX}) {
    EXPECT_THAT(NotifAddFD(target.listener(), req.id, SECCOMP_ADDFD_FLAG_SETFD,
                           write_end.get(), newfd),
                SyscallFailsWithErrno(EBADF))
        << "newfd " << newfd;
  }
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// With SECCOMP_ADDFD_FLAG_SEND, ADDFD is also the response: the syscall
// returns the new fd number.
TEST(SeccompUnotifyTest, AddFDSend) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    const int fd = syscall(kFilteredSyscall);
    TEST_CHECK(fd >= 0);
    TEST_PCHECK(write(fd, "x", 1) == 1);
    // Tell the supervisor the result of the first syscall.
    TEST_CHECK(syscall(kFilteredSyscall, static_cast<long>(fd)) == 1);
  }));
  FileDescriptor read_end, write_end;
  ASSERT_NO_ERRNO(NewPipe(&read_end, &write_end));
  struct seccomp_notif first;
  ASSERT_THAT(NotifRecv(target.listener(), &first), SyscallSucceeds());
  int fd;
  ASSERT_THAT(fd = NotifAddFD(target.listener(), first.id,
                              SECCOMP_ADDFD_FLAG_SEND, write_end.get()),
              SyscallSucceeds());
  char c = 0;
  ASSERT_THAT(RetryEINTR(read)(read_end.get(), &c, 1),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(c, 'x');
  struct seccomp_notif second;
  ASSERT_THAT(NotifRecv(target.listener(), &second), SyscallSucceeds());
  EXPECT_EQ(second.data.args[0], static_cast<uint64_t>(fd));
  EXPECT_THAT(NotifSend(target.listener(), first.id, 0, 0),
              SyscallFailsWithErrno(ENOENT));
  ASSERT_THAT(NotifSend(target.listener(), second.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// ADDFD obeys RLIMIT_NOFILE of the target process.
TEST(SeccompUnotifyTest, AddFDEnforcesTargetFDLimit) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    // The target process can keep its open fds, but cannot get a new one.
    struct rlimit limit = {};
    TEST_PCHECK(setrlimit(RLIMIT_NOFILE, &limit) == 0);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  FileDescriptor read_end, write_end;
  ASSERT_NO_ERRNO(NewPipe(&read_end, &write_end));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_THAT(NotifAddFD(target.listener(), req.id, 0, write_end.get()),
              SyscallFailsWithErrno(EMFILE));
  EXPECT_THAT(NotifAddFD(target.listener(), req.id, SECCOMP_ADDFD_FLAG_SETFD,
                         write_end.get(), kHighFD),
              SyscallFailsWithErrno(EBADF));
  // An ADDFD with SECCOMP_ADDFD_FLAG_SEND that fails is not a response: the
  // target thread still waits for one.
  EXPECT_THAT(NotifAddFD(target.listener(), req.id, SECCOMP_ADDFD_FLAG_SEND,
                         write_end.get()),
              SyscallFailsWithErrno(EMFILE));
  EXPECT_THAT(NotifIDValid(target.listener(), req.id), SyscallSucceeds());
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, AddFDRejectsInvalidRequest) {
  Target target;
  ASSERT_NO_ERRNO(
      target.Start([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); }));
  FileDescriptor read_end, write_end;
  ASSERT_NO_ERRNO(NewPipe(&read_end, &write_end));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_THAT(
      NotifAddFD(target.listener(), req.id, kInvalidFlag, write_end.get()),
      SyscallFailsWithErrno(EINVAL));
  // newfd must be 0 without SECCOMP_ADDFD_FLAG_SETFD.
  EXPECT_THAT(
      NotifAddFD(target.listener(), req.id, 0, write_end.get(), kHighFD),
      SyscallFailsWithErrno(EINVAL));
  // O_CLOEXEC is the only valid flag in newfd_flags.
  EXPECT_THAT(
      NotifAddFD(target.listener(), req.id, 0, write_end.get(), 0, O_NONBLOCK),
      SyscallFailsWithErrno(EINVAL));
  // srcfd must be an open fd of the supervisor.
  EXPECT_THAT(NotifAddFD(target.listener(), req.id, 0, -1),
              SyscallFailsWithErrno(EBADF));
  // The listener has only one notification, so no other id is valid.
  EXPECT_THAT(NotifAddFD(target.listener(), req.id + 1, 0, write_end.get()),
              SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(ioctl(target.listener(), SECCOMP_IOCTL_NOTIF_ADDFD, nullptr),
              SyscallFailsWithErrno(EFAULT));
  // The target thread still waits for a response.
  EXPECT_THAT(NotifIDValid(target.listener(), req.id), SyscallSucceeds());
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// When supervisor threads send ADDFD requests for one notification at the same
// time, each request adds one fd to the target process.
TEST(SeccompUnotifyTest, ConcurrentAddFDAddsEachFD) {
  constexpr int kAddFDsPerThread = 8;
  constexpr int kAddFDs = kSupervisorThreads * kAddFDsPerThread;
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    const int open_fds = CountOpenFDs();
    TEST_CHECK(syscall(kFilteredSyscall) == kAddFDs);
    TEST_CHECK(CountOpenFDs() == open_fds + kAddFDs);
  }));
  FileDescriptor read_end, write_end;
  ASSERT_NO_ERRNO(NewPipe(&read_end, &write_end));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  int fds[kAddFDs];
  RunInThreads(kSupervisorThreads, [&](int i) {
    for (int j = 0; j < kAddFDsPerThread; j++) {
      fds[i * kAddFDsPerThread + j] =
          NotifAddFD(target.listener(), req.id, 0, write_end.get());
    }
  });
  std::set<int> distinct_fds;
  for (int fd : fds) {
    EXPECT_GE(fd, 0);
    distinct_fds.insert(fd);
  }
  EXPECT_EQ(distinct_fds.size(), kAddFDs);
  ASSERT_THAT(NotifSend(target.listener(), req.id, kAddFDs, 0),
              SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// Sends ADDFD requests that replace kHighFD of the target process with `srcfd`
// until a request fails. SECCOMP_ADDFD_FLAG_SETFD keeps the number of fds of
// the target process constant. Returns the errno of the request that failed.
int AddFDUntilFailure(int listener, uint64_t id, int srcfd) {
  while (true) {
    const int fd =
        NotifAddFD(listener, id, SECCOMP_ADDFD_FLAG_SETFD, srcfd, kHighFD);
    if (fd < 0) {
      return errno;
    }
    EXPECT_EQ(fd, kHighFD);
  }
}

// ADDFD races with the kill of the target process.
TEST(SeccompUnotifyTest, AddFDRacesWithKill) {
  FileDescriptor read_end, write_end;
  ASSERT_NO_ERRNO(NewPipe(&read_end, &write_end));
  for (int i = 0; i < kRaceIterations; i++) {
    Target target;
    ASSERT_NO_ERRNO(target.Start([] { syscall(kFilteredSyscall); }));
    struct seccomp_notif req;
    ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
    int addfd_errno = 0;
    RunInThreads(2, [&](int thread) {
      if (thread == 0) {
        EXPECT_THAT(kill(target.pid(), SIGKILL), SyscallSucceeds());
      } else {
        addfd_errno =
            AddFDUntilFailure(target.listener(), req.id, write_end.get());
      }
    });
    // The error is ESRCH if the notification went away while the request was
    // in progress, and ENOENT if the notification was gone before the request.
    EXPECT_THAT(addfd_errno, AnyOf(ENOENT, ESRCH));
    const int status = ASSERT_NO_ERRNO_AND_VALUE(target.Wait());
    EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL)
        << "status " << status;
  }
}

// ADDFD races with a signal that interrupts the target thread.
TEST(SeccompUnotifyTest, AddFDRacesWithSignal) {
  FileDescriptor read_end, write_end;
  ASSERT_NO_ERRNO(NewPipe(&read_end, &write_end));
  for (int i = 0; i < kRaceIterations; i++) {
    Target target;
    ASSERT_NO_ERRNO(target.Start([] {
      HandleSIGUSR1(0);
      TEST_CHECK(syscall(kFilteredSyscall) == -1 && errno == EINTR);
    }));
    struct seccomp_notif req;
    ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
    int addfd_errno = 0;
    RunInThreads(2, [&](int thread) {
      if (thread == 0) {
        EXPECT_THAT(kill(target.pid(), SIGUSR1), SyscallSucceeds());
      } else {
        addfd_errno =
            AddFDUntilFailure(target.listener(), req.id, write_end.get());
      }
    });
    EXPECT_THAT(addfd_errno, AnyOf(ENOENT, ESRCH));
    EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  }
}

// ADDFD with SECCOMP_ADDFD_FLAG_SEND races with SEND.
TEST(SeccompUnotifyTest, AddFDWithSendFlagRacesWithSend) {
  // The return value in the response of the SEND request.
  constexpr int kSendVal = 1;
  // The exit codes of the target process.
  constexpr int kGotSendResponse = 10;
  constexpr int kGotAddFDResponse = 20;
  FileDescriptor read_end, write_end;
  ASSERT_NO_ERRNO(NewPipe(&read_end, &write_end));
  for (int i = 0; i < kRaceIterations; i++) {
    Target target;
    ASSERT_NO_ERRNO(target.Start([] {
      const long ret = syscall(kFilteredSyscall);
      const bool has_fd = fcntl(kHighFD, F_GETFD) != -1;
      if (ret == kSendVal) {
        TEST_CHECK(!has_fd);
        _exit(kGotSendResponse);
      }
      TEST_CHECK(ret == kHighFD && has_fd);
      _exit(kGotAddFDResponse);
    }));
    struct seccomp_notif req;
    ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
    int send_errno = 0;
    int addfd_errno = 0;
    RunInThreads(2, [&](int thread) {
      if (thread == 0) {
        if (NotifSend(target.listener(), req.id, kSendVal, 0) != 0) {
          send_errno = errno;
        }
      } else {
        const int fd =
            NotifAddFD(target.listener(), req.id,
                       SECCOMP_ADDFD_FLAG_SEND | SECCOMP_ADDFD_FLAG_SETFD,
                       write_end.get(), kHighFD);
        if (fd < 0) {
          addfd_errno = errno;
        } else {
          EXPECT_EQ(fd, kHighFD);
        }
      }
    });
    const int status = ASSERT_NO_ERRNO_AND_VALUE(target.Wait());
    ASSERT_TRUE(WIFEXITED(status)) << "status " << status;
    // One of the two requests gives the response, and the other request fails.
    if (send_errno == 0) {
      EXPECT_THAT(addfd_errno, AnyOf(EINPROGRESS, ENOENT));
      EXPECT_EQ(WEXITSTATUS(status), kGotSendResponse);
    } else {
      EXPECT_THAT(send_errno, AnyOf(EINPROGRESS, ENOENT));
      EXPECT_EQ(addfd_errno, 0);
      EXPECT_EQ(WEXITSTATUS(status), kGotAddFDResponse);
    }
  }
}

// An O_PATH fd is the source of an ADDFD request.
TEST(SeccompUnotifyTest, AddFDWithPathFD) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    // The syscall returns kHighFD if the supervisor added an fd there.
    if (syscall(kFilteredSyscall) == kHighFD) {
      const int flags = fcntl(kHighFD, F_GETFL);
      TEST_PCHECK(flags >= 0);
      TEST_CHECK((flags & O_PATH) != 0);
      // An O_PATH fd does not permit I/O.
      char c = 0;
      TEST_CHECK(read(kHighFD, &c, 1) == -1 && errno == EBADF);
    }
  }));
  const FileDescriptor path_fd = ASSERT_NO_ERRNO_AND_VALUE(Open("/", O_PATH));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  const KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
  const int fd = NotifAddFD(target.listener(), req.id, SECCOMP_ADDFD_FLAG_SETFD,
                            path_fd.get(), kHighFD);
  // Linux versions before 7.4 fail the request with EBADF. Some older
  // distro kernels have the same behavior as 7.4.
  if (!IsRunningOnGvisor() &&
      (version.major < 7 || (version.major == 7 && version.minor < 4))) {
    ASSERT_THAT(fd, AnyOf(SyscallFailsWithErrno(EBADF),
                          SyscallSucceedsWithValue(kHighFD)));
  } else {
    ASSERT_THAT(fd, SyscallSucceedsWithValue(kHighFD));
  }
  // The response is kHighFD only if the target process got the fd.
  ASSERT_THAT(
      NotifSend(target.listener(), req.id, fd == kHighFD ? kHighFD : 0, 0),
      SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// The struct seccomp_notif_addfd of an ADDFD request is a later version, which
// has more fields.
TEST(SeccompUnotifyTest, AddFDAcceptsLargerStruct) {
  struct LargerAddFD {
    struct seccomp_notif_addfd addfd;
    uint64_t later_field;
  };
  // The request number of an ioctl contains the size of its struct.
  const unsigned long request =
      SECCOMP_IOW(_IOC_NR(SECCOMP_IOCTL_NOTIF_ADDFD), LargerAddFD);
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    const int fd = syscall(kFilteredSyscall);
    TEST_CHECK(fd >= 0);
    TEST_PCHECK(write(fd, "x", 1) == 1);
  }));
  FileDescriptor read_end, write_end;
  ASSERT_NO_ERRNO(NewPipe(&read_end, &write_end));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  LargerAddFD larger = {};
  larger.addfd.id = req.id;
  larger.addfd.srcfd = write_end.get();
  // The bytes that the kernel does not know must be zero.
  larger.later_field = 1;
  EXPECT_THAT(ioctl(target.listener(), request, &larger),
              SyscallFailsWithErrno(E2BIG));
  larger.later_field = 0;
  int fd;
  ASSERT_THAT(fd = ioctl(target.listener(), request, &larger),
              SyscallSucceeds());
  ASSERT_THAT(NotifSend(target.listener(), req.id, fd, 0), SyscallSucceeds());
  char c = 0;
  ASSERT_THAT(RetryEINTR(read)(read_end.get(), &c, 1),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(c, 'x');
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, PollReportsNotificationState) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    TEST_PCHECK(raise(SIGSTOP) == 0);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  // No notification.
  ASSERT_NO_ERRNO(target.WaitForStop());
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, 0),
              IsPosixErrorOkAndHolds(0));
  // A notification that the supervisor can receive.
  ASSERT_NO_ERRNO(target.Continue());
  ASSERT_THAT(Poll(target.listener(), POLLIN | POLLOUT, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLIN));
  // A notification that the supervisor can respond to.
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, 0),
              IsPosixErrorOkAndHolds(POLLOUT));
  // No thread uses the filter.
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, 0),
              IsPosixErrorOkAndHolds(POLLHUP));
}

TEST(SeccompUnotifyTest, EpollWakesOnNotification) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    TEST_PCHECK(raise(SIGSTOP) == 0);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  ASSERT_NO_ERRNO(target.WaitForStop());
  const FileDescriptor epoll_fd = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  ASSERT_NO_ERRNO(
      RegisterEpollFD(epoll_fd.get(), target.listener(), EPOLLIN, 0));
  struct epoll_event event = {};
  EXPECT_THAT(epoll_wait(epoll_fd.get(), &event, 1, 0),
              SyscallSucceedsWithValue(0));
  ASSERT_NO_ERRNO(target.Continue());
  ASSERT_THAT(
      RetryEINTR(epoll_wait)(epoll_fd.get(), &event, 1, kEventTimeoutMs),
      SyscallSucceedsWithValue(1));
  EXPECT_EQ(event.events, static_cast<uint32_t>(EPOLLIN));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  // The epoll fd reports the hang-up of the listener. Linux versions before
  // 6.11 hang up the listener when the supervisor reaps the target process,
  // not when the target process exits.
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  ASSERT_THAT(
      RetryEINTR(epoll_wait)(epoll_fd.get(), &event, 1, kEventTimeoutMs),
      SyscallSucceedsWithValue(1));
  EXPECT_EQ(event.events, static_cast<uint32_t>(EPOLLHUP));
}

// An epoll fd that watches the listener only for EPOLLOUT gets an event when
// a supervisor receives a notification, and when the listener hangs up.
TEST(SeccompUnotifyTest, EpollOutWakesOnRecvAndHangUp) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
    TEST_PCHECK(raise(SIGSTOP) == 0);
  }));
  ASSERT_THAT(Poll(target.listener(), POLLIN, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLIN));
  const FileDescriptor epoll_fd = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  ASSERT_NO_ERRNO(
      RegisterEpollFD(epoll_fd.get(), target.listener(), EPOLLOUT, 0));
  struct epoll_event event = {};
  ASSERT_THAT(epoll_wait(epoll_fd.get(), &event, 1, 0),
              SyscallSucceedsWithValue(0));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  ASSERT_THAT(
      RetryEINTR(epoll_wait)(epoll_fd.get(), &event, 1, kEventTimeoutMs),
      SyscallSucceedsWithValue(1));
  EXPECT_EQ(event.events, static_cast<uint32_t>(EPOLLOUT));
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  ASSERT_NO_ERRNO(target.WaitForStop());
  // The target process took the response and stopped. The listener fd is not
  // writable now. Remove it from the ready list of the epoll fd, so that the
  // hang-up is a new event for the epoll fd.
  ASSERT_THAT(epoll_wait(epoll_fd.get(), &event, 1, 0),
              SyscallSucceedsWithValue(0));
  ASSERT_NO_ERRNO(target.Continue());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  ASSERT_THAT(
      RetryEINTR(epoll_wait)(epoll_fd.get(), &event, 1, kEventTimeoutMs),
      SyscallSucceedsWithValue(1));
  EXPECT_EQ(event.events, static_cast<uint32_t>(EPOLLHUP));
}

// The tests of a close that fails the syscall use getppid(2), which does not
// fail without a filter, so ENOSYS is the result of the filter.

TEST(SeccompUnotifyTest, CloseListenerBeforeRecvFailsSyscall) {
  Target target;
  ASSERT_NO_ERRNO(target.Start(
      [] {
        TEST_CHECK(syscall(SYS_getppid) == -1 && errno == ENOSYS);
        // The filter has no listener now, so the syscall does not block.
        TEST_CHECK(syscall(SYS_getppid) == -1 && errno == ENOSYS);
      },
      SYS_getppid));
  ASSERT_THAT(Poll(target.listener(), POLLIN, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLIN));
  target.CloseListener();
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

TEST(SeccompUnotifyTest, CloseListenerAfterRecvFailsSyscall) {
  Target target;
  ASSERT_NO_ERRNO(target.Start(
      [] { TEST_CHECK(syscall(SYS_getppid) == -1 && errno == ENOSYS); },
      SYS_getppid));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  target.CloseListener();
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// The close of the listener races with the target thread, which takes the
// response.
TEST(SeccompUnotifyTest, CloseListenerAfterSendKeepsResponse) {
  // The return value of the syscall in the response.
  constexpr int kResponseVal = 7;
  // The exit codes of the target process.
  constexpr int kExitResponse = 0;
  constexpr int kExitOther = 1;
  constexpr int kExitENOSYS = 2;
  for (int i = 0; i < 50; i++) {
    // The target thread takes the response a short time after SEND. The
    // supervisor therefore closes the listener at two different times:
    // immediately after SEND returns, and from a second thread while SEND is
    // in progress.
    for (const bool close_during_send : {false, true}) {
      Target target;
      ASSERT_NO_ERRNO(target.Start(
          [] {
            const long ret = syscall(SYS_getppid);
            if (ret == kResponseVal) {
              _exit(kExitResponse);
            }
            _exit(ret == -1 && errno == ENOSYS ? kExitENOSYS : kExitOther);
          },
          SYS_getppid));
      struct seccomp_notif req;
      ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
      const int listener = target.listener();
      int send_errno = 0;
      const auto send_response = [&req, &send_errno, listener] {
        if (NotifSend(listener, req.id, kResponseVal, 0) != 0) {
          send_errno = errno;
        }
      };
      if (close_during_send) {
        // The second thread waits in a loop that makes no syscall, so that
        // its close starts at the same time as SEND.
        std::atomic<bool> waiting(false);
        std::atomic<bool> start(false);
        ScopedThread closer([&target, &waiting, &start] {
          waiting.store(true);
          while (!start.load()) {
          }
          target.CloseListener();
        });
        while (!waiting.load()) {
          sched_yield();
        }
        start.store(true);
        send_response();
      } else {
        send_response();
        target.CloseListener();
      }
      const int status = ASSERT_NO_ERRNO_AND_VALUE(target.Wait());
      ASSERT_TRUE(WIFEXITED(status)) << "status " << status;
      if (send_errno == 0) {
        EXPECT_EQ(WEXITSTATUS(status), kExitResponse)
            << "close_during_send " << close_during_send;
      } else {
        // The second thread closed the listener fd before SEND started.
        EXPECT_TRUE(close_during_send);
        EXPECT_EQ(send_errno, EBADF);
        EXPECT_EQ(WEXITSTATUS(status), kExitENOSYS);
      }
    }
  }
}

// The listener stays open until the last fd of it is closed.
TEST(SeccompUnotifyTest, DupKeepsListenerOpen) {
  Target target;
  ASSERT_NO_ERRNO(
      target.Start([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); }));
  const FileDescriptor listener_dup(dup(target.listener()));
  ASSERT_THAT(listener_dup.get(), SyscallSucceeds());
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  target.CloseListener();
  EXPECT_THAT(NotifIDValid(listener_dup.get(), req.id), SyscallSucceeds());
  ASSERT_THAT(NotifSend(listener_dup.get(), req.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// SECCOMP_RET_ERRNO has precedence over SECCOMP_RET_USER_NOTIF, so the
// supervisor gets no notification.
TEST(SeccompUnotifyTest, ErrnoFilterWinsOverUserNotif) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    ApplySeccompFilter(kFilteredSyscall, SECCOMP_RET_ERRNO | EACCES);
    TEST_CHECK(syscall(kFilteredSyscall) == -1 && errno == EACCES);
  }));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// SECCOMP_RET_USER_NOTIF has precedence over SECCOMP_RET_TRACE and
// SECCOMP_RET_LOG.
TEST(SeccompUnotifyTest, UserNotifWinsOverTraceAndLog) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    ApplySeccompFilter(kFilteredSyscall, SECCOMP_RET_TRACE);
    ApplySeccompFilter(kFilteredSyscall, SECCOMP_RET_LOG);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// If more than one filter returns SECCOMP_RET_USER_NOTIF, the listener of the
// newest of them gets the notification. Here the newest has no listener.
TEST(SeccompUnotifyTest, NewerUserNotifFilterWithoutListenerFailsSyscall) {
  Target target;
  ASSERT_NO_ERRNO(target.Start(
      [] {
        ApplySeccompFilter(SYS_getppid, SECCOMP_RET_USER_NOTIF);
        TEST_CHECK(syscall(SYS_getppid) == -1 && errno == ENOSYS);
      },
      SYS_getppid));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// If more than one filter returns SECCOMP_RET_USER_NOTIF, the listener of the
// newest of them gets the notification. Here the newest has the listener.
TEST(SeccompUnotifyTest, OlderUserNotifFilterWithoutListenerHasNoEffect) {
  Target target;
  ASSERT_NO_ERRNO(target.StartWithoutFilter([](int sock) {
    ApplySeccompFilter(kFilteredSyscall, SECCOMP_RET_USER_NOTIF);
    InstallListener(sock);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// The listener hangs up when no thread uses the filter. On Linux versions
// before 6.11, a thread uses its filters until it is reaped, so the tests that
// wait for the hang-up reap the target process first.

// A zombie does not keep the listener in use.
TEST(SeccompUnotifyTest, TargetExitHangsUpListener) {
  Target target;
  ASSERT_NO_ERRNO(
      target.Start([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); }));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  // Wait until the target process is a zombie. WNOWAIT does not reap it.
  siginfo_t info;
  ASSERT_THAT(RetryEINTR(waitid)(P_PID, target.pid(), &info, WEXITED | WNOWAIT),
              SyscallSucceeds());
  const KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
  // A distribution kernel with a version number below 6.11 can have the
  // behavior of 6.11.
  if (!IsRunningOnGvisor() &&
      (version.major < 6 || (version.major == 6 && version.minor < 11))) {
    EXPECT_THAT(
        Poll(target.listener(), POLLIN | POLLOUT, 0),
        AnyOf(IsPosixErrorOkAndHolds(0), IsPosixErrorOkAndHolds(POLLHUP)));
  } else {
    EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, 0),
                IsPosixErrorOkAndHolds(POLLHUP));
    // RECV does not block when no thread uses the filter.
    struct seccomp_notif next;
    EXPECT_THAT(NotifRecv(target.listener(), &next),
                SyscallFailsWithErrno(ENOENT));
  }
  EXPECT_THAT(NotifIDValid(target.listener(), req.id),
              SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(NotifSend(target.listener(), req.id, 1, 0),
              SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, 0),
              IsPosixErrorOkAndHolds(POLLHUP));
}

// A thread that installs one more filter still uses the filter with the
// listener.
TEST(SeccompUnotifyTest, SecondFilterKeepsListenerInUse) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    ApplySeccompFilter(kFilteredSyscall, SECCOMP_RET_ALLOW);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLHUP));
}

// The exit of the last thread that uses the filter ends a RECV request that
// waits for a notification.
TEST(SeccompUnotifyTest, TargetExitWakesBlockedRecv) {
  const KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
  // On Linux versions before 6.11, the request continues to wait.
  SKIP_IF(!IsRunningOnGvisor() &&
          (version.major < 6 || (version.major == 6 && version.minor < 11)));
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    while (true) {
      pause();
    }
  }));
  // The delay lets RECV block before the target process ends.
  ScopedThread killer([&target] {
    absl::SleepFor(absl::Milliseconds(100));
    EXPECT_THAT(kill(target.pid(), SIGKILL), SyscallSucceeds());
  });
  struct seccomp_notif req;
  EXPECT_THAT(NotifRecv(target.listener(), &req),
              SyscallFailsWithErrno(ENOENT));
}

// Sets the process `pid` as the owner of the I/O signals of `fd`, and sets
// O_ASYNC on `fd`.
void SetAsyncOwner(int fd, pid_t pid) {
  ASSERT_THAT(fcntl(fd, F_SETOWN, pid), SyscallSucceeds());
  int flags;
  ASSERT_THAT(flags = fcntl(fd, F_GETFL), SyscallSucceeds());
  ASSERT_THAT(fcntl(fd, F_SETFL, flags | O_ASYNC), SyscallSucceeds());
}

// The listener fd has O_ASYNC when the listener hangs up.
TEST(SeccompUnotifyTest, TargetExitHangsUpListenerWithOAsync) {
  struct sigaction sa = {};
  sa.sa_handler = SIG_IGN;
  const auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGIO, sa));
  Target target;
  ASSERT_NO_ERRNO(
      target.Start([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); }));
  ASSERT_NO_FATAL_FAILURE(SetAsyncOwner(target.listener(), getpid()));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLHUP));
}

// An epoll fd that has O_ASYNC watches the listener fd when the listener hangs
// up.
TEST(SeccompUnotifyTest, TargetExitHangsUpListenerInEpollWithOAsync) {
  struct sigaction sa = {};
  sa.sa_handler = SIG_IGN;
  const auto cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGIO, sa));
  Target target;
  ASSERT_NO_ERRNO(
      target.Start([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); }));
  const FileDescriptor epfd = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  ASSERT_NO_ERRNO(RegisterEpollFD(epfd.get(), target.listener(), EPOLLIN, 0));
  ASSERT_NO_FATAL_FAILURE(SetAsyncOwner(epfd.get(), getpid()));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  // The listener fd is not readable now. Remove it from the ready list of the
  // epoll fd, so that the hang-up is a new event for the epoll fd.
  struct epoll_event event = {};
  ASSERT_THAT(RetryEINTR(epoll_wait)(epfd.get(), &event, 1, 0),
              SyscallSucceedsWithValue(0));
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  ASSERT_THAT(RetryEINTR(epoll_wait)(epfd.get(), &event, 1, kEventTimeoutMs),
              SyscallSucceedsWithValue(1));
  EXPECT_TRUE(event.events & EPOLLHUP) << "events " << event.events;
}

// A child of the target process inherits the filter, so the listener does not
// hang up when the target process exits.
TEST(SeccompUnotifyTest, ChildWithFilterKeepsListenerOpen) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    const pid_t child = fork();
    TEST_PCHECK(child >= 0);
    if (child != 0) {
      _exit(0);
    }
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
    TEST_CHECK(syscall(kFilteredSyscall) == 2);
  }));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_NE(static_cast<pid_t>(req.pid), target.pid());
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, 0),
              IsPosixErrorOkAndHolds(POLLOUT));
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 2));
  // The child was the last thread that used the filter. On Linux versions
  // before 6.11, the child uses the filter until it is reaped, and the
  // supervisor is not the process that reaps it.
  const KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
  if (!IsRunningOnGvisor() &&
      (version.major < 6 || (version.major == 6 && version.minor < 11))) {
    return;
  }
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLHUP));
}

// A thread of the target process inherits the filter. The exit of the thread
// does not hang up the listener, and the exit of the last thread does.
TEST(SeccompUnotifyTest, ThreadExitKeepsListenerOpen) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    ScopedThread thread([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); });
    thread.Join();
    TEST_CHECK(syscall(kFilteredSyscall) == 2);
  }));
  struct seccomp_notif thread_req;
  ASSERT_THAT(NotifRecv(target.listener(), &thread_req), SyscallSucceeds());
  EXPECT_NE(static_cast<pid_t>(thread_req.pid), target.pid());
  ASSERT_THAT(NotifSend(target.listener(), thread_req.id, 1, 0),
              SyscallSucceeds());
  // The main thread makes its syscall after the other thread exits.
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_EQ(static_cast<pid_t>(req.pid), target.pid());
  ASSERT_THAT(NotifSend(target.listener(), req.id, 2, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLHUP));
}

// The exit of the main thread does not hang up the listener while a different
// thread of the target process is alive.
TEST(SeccompUnotifyTest, MainThreadExitKeepsListenerOpen) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    const pthread_t main_thread = pthread_self();
    ScopedThread thread([main_thread] {
      // Wait until the main thread has exited.
      TEST_CHECK(pthread_join(main_thread, nullptr) == 0);
      TEST_CHECK(syscall(kFilteredSyscall) == 1);
      _exit(0);
    });
    // Only the main thread exits.
    syscall(SYS_exit, 0);
  }));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_NE(static_cast<pid_t>(req.pid), target.pid());
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLHUP));
}

// SECCOMP_FILTER_FLAG_TSYNC gives the filter with the listener to a thread
// that did not have it.
TEST(SeccompUnotifyTest, TsyncAddsThreadToListener) {
  Target target;
  ASSERT_NO_ERRNO(target.StartWithoutFilter([](int sock) {
    // The thread starts before the main thread installs the filter with the
    // listener, and waits until SECCOMP_FILTER_FLAG_TSYNC is done.
    int fds[2];
    TEST_PCHECK(pipe(fds) == 0);
    ScopedThread thread([&fds] {
      char c = 0;
      TEST_PCHECK(read(fds[0], &c, 1) == 1);
      TEST_CHECK(syscall(kFilteredSyscall) == 1);
    });
    InstallListener(sock);
    ApplySeccompFilter(kFilteredSyscall, SECCOMP_RET_ALLOW,
                       SECCOMP_FILTER_FLAG_TSYNC);
    TEST_PCHECK(write(fds[1], "x", 1) == 1);
    thread.Join();
    TEST_CHECK(syscall(kFilteredSyscall) == 2);
  }));
  struct seccomp_notif thread_req;
  ASSERT_THAT(NotifRecv(target.listener(), &thread_req), SyscallSucceeds());
  EXPECT_NE(static_cast<pid_t>(thread_req.pid), target.pid());
  ASSERT_THAT(NotifSend(target.listener(), thread_req.id, 1, 0),
              SyscallSucceeds());
  // The main thread makes its syscall after the other thread exits.
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_EQ(static_cast<pid_t>(req.pid), target.pid());
  ASSERT_THAT(NotifSend(target.listener(), req.id, 2, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLHUP));
}

// SECCOMP_FILTER_FLAG_TSYNC_ESRCH has no effect on an install with
// SECCOMP_FILTER_FLAG_NEW_LISTENER that has no SECCOMP_FILTER_FLAG_TSYNC.
TEST(SeccompUnotifyTest, NewListenerWithTsyncEsrch) {
  Target target;
  ASSERT_NO_ERRNO(target.StartWithoutFilter([](int sock) {
    InstallListener(sock, kFilteredSyscall, SECCOMP_FILTER_FLAG_TSYNC_ESRCH);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// An install with SECCOMP_FILTER_FLAG_NEW_LISTENER, SECCOMP_FILTER_FLAG_TSYNC
// and SECCOMP_FILTER_FLAG_TSYNC_ESRCH gives the filter with the new listener
// to all threads of the caller.
TEST(SeccompUnotifyTest, NewListenerWithTsyncAddsThreadToListener) {
  Target target;
  ASSERT_NO_ERRNO(target.StartWithoutFilter([](int sock) {
    // The thread starts before the main thread installs the filter, and waits
    // until the install is done.
    int fds[2];
    TEST_PCHECK(pipe(fds) == 0);
    ScopedThread thread([&fds] {
      char c = 0;
      TEST_PCHECK(read(fds[0], &c, 1) == 1);
      TEST_CHECK(syscall(kFilteredSyscall) == 1);
    });
    InstallListener(
        sock, kFilteredSyscall,
        SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_TSYNC_ESRCH);
    TEST_PCHECK(write(fds[1], "x", 1) == 1);
    thread.Join();
    TEST_CHECK(syscall(kFilteredSyscall) == 2);
  }));
  struct seccomp_notif thread_req;
  ASSERT_THAT(NotifRecv(target.listener(), &thread_req), SyscallSucceeds());
  EXPECT_NE(static_cast<pid_t>(thread_req.pid), target.pid());
  ASSERT_THAT(NotifSend(target.listener(), thread_req.id, 1, 0),
              SyscallSucceeds());
  // The main thread makes its syscall after the other thread exits.
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_EQ(static_cast<pid_t>(req.pid), target.pid());
  ASSERT_THAT(NotifSend(target.listener(), req.id, 2, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLHUP));
}

// SECCOMP_FILTER_FLAG_TSYNC runs after the main thread exited.
TEST(SeccompUnotifyTest, TsyncSkipsExitedThread) {
  Target target;
  ASSERT_NO_ERRNO(target.StartWithoutFilter([](int sock) {
    const pthread_t main_thread = pthread_self();
    ScopedThread thread([main_thread, sock] {
      // Wait until the main thread has exited.
      TEST_CHECK(pthread_join(main_thread, nullptr) == 0);
      InstallListener(sock);
      ApplySeccompFilter(kFilteredSyscall, SECCOMP_RET_ALLOW,
                         SECCOMP_FILTER_FLAG_TSYNC);
      TEST_CHECK(syscall(kFilteredSyscall) == 1);
      _exit(0);
    });
    // Only the main thread exits.
    syscall(SYS_exit, 0);
  }));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_NE(static_cast<pid_t>(req.pid), target.pid());
  ASSERT_THAT(NotifSend(target.listener(), req.id, 1, 0), SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  // The main thread, which exited before the installs, does not keep the
  // listener in use.
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLHUP));
}

// SECCOMP_FILTER_FLAG_TSYNC replaces the filter set of a thread that already
// uses the filter with the listener.
TEST(SeccompUnotifyTest, TsyncKeepsUseOfThreadWithFilter) {
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    // The thread starts after the install of the filter with the listener,
    // and inherits it.
    int fds[2];
    TEST_PCHECK(pipe(fds) == 0);
    ScopedThread thread([&fds] {
      char c = 0;
      TEST_PCHECK(read(fds[0], &c, 1) == 1);
      TEST_CHECK(syscall(kFilteredSyscall) == 1);
    });
    ApplySeccompFilter(kFilteredSyscall, SECCOMP_RET_ALLOW,
                       SECCOMP_FILTER_FLAG_TSYNC);
    TEST_PCHECK(write(fds[1], "x", 1) == 1);
    thread.Join();
    TEST_CHECK(syscall(kFilteredSyscall) == 2);
  }));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 2));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLHUP));
}

// The filter and its listener stay in use across execve(2).
TEST(SeccompUnotifyTest, ExecveKeepsFilter) {
  const ExecveArray argv({RunfilePath(kExecWorkload)});
  Target target;
  ASSERT_NO_ERRNO(target.Start([&argv] {
    execve(argv.get()[0], argv.get(), /*envp=*/nullptr);
    TEST_PCHECK_MSG(false, "execve failed");
  }));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  EXPECT_EQ(static_cast<pid_t>(req.pid), target.pid());
  EXPECT_EQ(req.data.args[0], static_cast<uint64_t>(kExecWorkloadArg));
  ASSERT_THAT(NotifSend(target.listener(), req.id, kExecWorkloadResult, 0),
              SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// execve(2) from a thread that is not the main thread removes the notification
// of the main thread.
TEST(SeccompUnotifyTest, ExecveFromThreadRemovesNotificationOfMainThread) {
  const ExecveArray argv({RunfilePath(kExecWorkload)});
  Target target;
  ASSERT_NO_ERRNO(target.Start([&argv] {
    ScopedThread thread([&argv] {
      // Wait for the supervisor, which responds when it has the notification
      // of the main thread.
      TEST_CHECK(syscall(kFilteredSyscall, 2L) == 0);
      execve(argv.get()[0], argv.get(), /*envp=*/nullptr);
      TEST_PCHECK_MSG(false, "execve failed");
    });
    syscall(kFilteredSyscall, 1L);
    TEST_CHECK_MSG(false, "the syscall of the main thread returned");
  }));
  struct seccomp_notif first;
  ASSERT_THAT(NotifRecv(target.listener(), &first), SyscallSucceeds());
  struct seccomp_notif second;
  ASSERT_THAT(NotifRecv(target.listener(), &second), SyscallSucceeds());
  // The main thread passes 1 as the first syscall argument, and the other
  // thread passes 2.
  const struct seccomp_notif& main_req =
      first.data.args[0] == 1 ? first : second;
  const struct seccomp_notif& thread_req =
      first.data.args[0] == 1 ? second : first;
  ASSERT_EQ(main_req.data.args[0], 1u);
  ASSERT_EQ(thread_req.data.args[0], 2u);
  ASSERT_THAT(NotifSend(target.listener(), thread_req.id, 0, 0),
              SyscallSucceeds());
  // The new program has the PID of the target process.
  struct seccomp_notif exec_req;
  ASSERT_THAT(NotifRecv(target.listener(), &exec_req), SyscallSucceeds());
  EXPECT_EQ(static_cast<pid_t>(exec_req.pid), target.pid());
  EXPECT_EQ(exec_req.data.args[0], static_cast<uint64_t>(kExecWorkloadArg));
  EXPECT_THAT(NotifIDValid(target.listener(), main_req.id),
              SyscallFailsWithErrno(ENOENT));
  ASSERT_THAT(NotifSend(target.listener(), exec_req.id, kExecWorkloadResult, 0),
              SyscallSucceeds());
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLHUP));
}

// The checkpoint tests run only in the test variants that make checkpoints of
// the sandbox.

TEST(SeccompUnotifyTest, CheckpointKeepsListener) {
  SKIP_IF(!IsRunningWithSaveRestore());
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    TEST_PCHECK(raise(SIGSTOP) == 0);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  ASSERT_NO_ERRNO(target.WaitForStop());
  internal::DoCooperativeSave();
  ASSERT_NO_ERRNO(target.Continue());
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  EXPECT_THAT(Poll(target.listener(), POLLIN | POLLOUT, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLHUP));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// A notification is pending at a checkpoint.
TEST(SeccompUnotifyTest, CheckpointWithPendingNotification) {
  SKIP_IF(!IsRunningWithSaveRestore());
  Target target;
  ASSERT_NO_ERRNO(
      target.Start([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); }));
  ASSERT_THAT(Poll(target.listener(), POLLIN, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLIN));
  internal::DoCooperativeSave();
  // As a signal does, a checkpoint can interrupt the target thread. Then the
  // syscall gets a new notification, and a RECV that starts before the new
  // notification exists can fail with ENOENT. Wait for a notification.
  ASSERT_THAT(Poll(target.listener(), POLLIN, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLIN));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// A supervisor received a notification before a checkpoint, and sends the
// response after it.
TEST(SeccompUnotifyTest, CheckpointWithReceivedNotification) {
  SKIP_IF(!IsRunningWithSaveRestore());
  Target target;
  ASSERT_NO_ERRNO(
      target.Start([] { TEST_CHECK(syscall(kFilteredSyscall) == 1); }));
  struct seccomp_notif req;
  ASSERT_THAT(NotifRecv(target.listener(), &req), SyscallSucceeds());
  internal::DoCooperativeSave();
  // As a signal does, a checkpoint can interrupt the target thread. Then SEND
  // fails with ENOENT, and the syscall gets a new notification.
  const int ret = NotifSend(target.listener(), req.id, 1, 0);
  if (ret != 0) {
    ASSERT_THAT(ret, SyscallFailsWithErrno(ENOENT));
    ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  }
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// An epoll fd that watches the listener gets the events of the listener after
// a checkpoint.
TEST(SeccompUnotifyTest, CheckpointKeepsEpollRegistration) {
  SKIP_IF(!IsRunningWithSaveRestore());
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    TEST_PCHECK(raise(SIGSTOP) == 0);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  ASSERT_NO_ERRNO(target.WaitForStop());
  const FileDescriptor epoll_fd = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  ASSERT_NO_ERRNO(
      RegisterEpollFD(epoll_fd.get(), target.listener(), EPOLLIN, 0));
  internal::DoCooperativeSave();
  // In the test variants that restore the sandbox, the restore makes the
  // epoll fd examine each file again. Do that now, so that the notification
  // is a new event for the epoll fd.
  struct epoll_event event = {};
  ASSERT_THAT(epoll_wait(epoll_fd.get(), &event, 1, 0),
              SyscallSucceedsWithValue(0));
  ASSERT_NO_ERRNO(target.Continue());
  ASSERT_THAT(
      RetryEINTR(epoll_wait)(epoll_fd.get(), &event, 1, kEventTimeoutMs),
      SyscallSucceedsWithValue(1));
  EXPECT_EQ(event.events, static_cast<uint32_t>(EPOLLIN));
  ASSERT_NO_FATAL_FAILURE(Respond(target.listener(), 1));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
}

// A RECV request that waits for a notification continues to wait after a
// checkpoint, and gets the notification.
TEST(SeccompUnotifyTest, CheckpointRestartsBlockedRecv) {
  SKIP_IF(!IsRunningWithSaveRestore());
  Target target;
  ASSERT_NO_ERRNO(target.Start([] {
    TEST_PCHECK(raise(SIGSTOP) == 0);
    TEST_CHECK(syscall(kFilteredSyscall) == 1);
  }));
  ASSERT_NO_ERRNO(target.WaitForStop());
  // The supervisor is a child process, which the test can kill if its RECV
  // request does not return.
  const pid_t supervisor = fork();
  if (supervisor == 0) {
    struct seccomp_notif req;
    TEST_PCHECK(NotifRecv(target.listener(), &req) == 0);
    TEST_PCHECK(NotifSend(target.listener(), req.id, 1, 0) == 0);
    _exit(0);
  }
  ASSERT_THAT(supervisor, SyscallSucceeds());
  Cleanup kill_supervisor([supervisor] {
    kill(supervisor, SIGKILL);
    RetryEINTR(waitpid)(supervisor, nullptr, 0);
  });
  // The delay lets RECV block before the checkpoint. If RECV starts after
  // the checkpoint, the test passes and examines nothing.
  absl::SleepFor(absl::Milliseconds(100));
  internal::DoCooperativeSave();
  ASSERT_NO_ERRNO(target.Continue());
  // The target process exits when it has the response, and the listener
  // hangs up.
  ASSERT_THAT(Poll(target.listener(), 0, kEventTimeoutMs),
              IsPosixErrorOkAndHolds(POLLHUP));
  EXPECT_THAT(target.Wait(), IsPosixErrorOkAndHolds(0));
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(supervisor, &status, 0),
              SyscallSucceedsWithValue(supervisor));
  kill_supervisor.Release();
  EXPECT_EQ(status, 0);
}

// Checkpoints occur while a thread makes installs with
// SECCOMP_FILTER_FLAG_NEW_LISTENER, SECCOMP_FILTER_FLAG_TSYNC and
// SECCOMP_FILTER_FLAG_TSYNC_ESRCH.
TEST(SeccompUnotifyTest, CheckpointDuringNewListenerWithTsyncInstalls) {
  SKIP_IF(!IsRunningWithSaveRestore());
  // The cooperative checkpoints below are the only ones.
  const DisableSave ds;
  EXPECT_THAT(InForkedProcess([] {
                TEST_PCHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
                const int open_fds = CountOpenFDs();
                std::atomic<bool> done(false);
                std::atomic<int> installs(0);
                ScopedThread installer([&done, &installs] {
                  while (!done.load()) {
                    const int listener = SeccompSetModeFilter(
                        SYS_getppid, SECCOMP_RET_USER_NOTIF,
                        SECCOMP_FILTER_FLAG_NEW_LISTENER |
                            SECCOMP_FILTER_FLAG_TSYNC |
                            SECCOMP_FILTER_FLAG_TSYNC_ESRCH);
                    if (listener < 0) {
                      // The filter set has its maximum size.
                      TEST_PCHECK(errno == ENOMEM);
                      break;
                    }
                    TEST_CHECK(fcntl(listener, F_GETFD) == FD_CLOEXEC);
                    // The two threads use the filter, so the listener does not
                    // hang up.
                    struct pollfd pfd = {};
                    pfd.fd = listener;
                    pfd.events = POLLIN | POLLOUT;
                    TEST_PCHECK(poll(&pfd, 1, 0) == 0);
                    // The next install needs a filter set that has no open
                    // listener.
                    TEST_PCHECK(close(listener) == 0);
                    // getppid(2) does not fail without a filter.
                    TEST_CHECK(syscall(SYS_getppid) == -1 && errno == ENOSYS);
                    installs++;
                  }
                });
                // The thread makes installs when the first checkpoint starts.
                while (installs.load() == 0) {
                  sched_yield();
                }
                for (int i = 0; i < 12; i++) {
                  internal::DoCooperativeSave();
                }
                done.store(true);
                installer.Join();
                TEST_CHECK(CountOpenFDs() == open_fds);
                // The thread that made the checkpoints has the filters.
                TEST_CHECK(syscall(SYS_getppid) == -1 && errno == ENOSYS);
              }),
              IsPosixErrorOkAndHolds(0));
}

// Checkpoints occur while a thread makes installs with
// SECCOMP_FILTER_FLAG_NEW_LISTENER, SECCOMP_FILTER_FLAG_TSYNC and
// SECCOMP_FILTER_FLAG_TSYNC_ESRCH that fail.
TEST(SeccompUnotifyTest, CheckpointDuringFailedNewListenerWithTsyncInstalls) {
  SKIP_IF(!IsRunningWithSaveRestore());
  // The cooperative checkpoints below are the only ones.
  const DisableSave ds;
  EXPECT_THAT(InForkedProcess([] {
                // The filter set has a listener, so each later install of a
                // listener fails with EBUSY.
                const int first = ApplySeccompListenerFilter(kFilteredSyscall);
                const int open_fds = CountOpenFDs();
                std::atomic<bool> done(false);
                std::atomic<int> installs(0);
                ScopedThread installer([&done, &installs] {
                  while (!done.load()) {
                    TEST_CHECK(SeccompSetModeFilter(
                                   kFilteredSyscall, SECCOMP_RET_USER_NOTIF,
                                   SECCOMP_FILTER_FLAG_NEW_LISTENER |
                                       SECCOMP_FILTER_FLAG_TSYNC |
                                       SECCOMP_FILTER_FLAG_TSYNC_ESRCH) == -1 &&
                               errno == EBUSY);
                    installs++;
                  }
                });
                // The thread makes installs when the first checkpoint starts.
                while (installs.load() == 0) {
                  sched_yield();
                }
                for (int i = 0; i < 12; i++) {
                  internal::DoCooperativeSave();
                }
                done.store(true);
                installer.Join();
                TEST_CHECK(CountOpenFDs() == open_fds);
                // The first listener is still in use.
                struct pollfd pfd = {};
                pfd.fd = first;
                pfd.events = POLLIN | POLLOUT;
                TEST_PCHECK(poll(&pfd, 1, 0) == 0);
              }),
              IsPosixErrorOkAndHolds(0));
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
