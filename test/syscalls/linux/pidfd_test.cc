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
#include <features.h>
#include <linux/capability.h>
#include <linux/futex.h>
#include <linux/prctl.h>
#include <linux/sched.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

// Only some versions of glibc define the statx types in sys/stat.h.
#if defined(__GLIBC__) && \
    !(__GLIBC__ == 2 && (__GLIBC_MINOR__ == 28 || __GLIBC_MINOR__ == 29))
#include <linux/stat.h>
#endif

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <ios>
#include <memory>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/numbers.h"
#include "absl/strings/str_cat.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/memory_util.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

#if defined(__x86_64__)
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_clone3
#define SYS_clone3 435
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
#elif defined(__aarch64__)
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_clone3
#define SYS_clone3 435
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
#else
#error "Unknown architecture"
#endif

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_clone3
#define SYS_clone3 435
#endif
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif

// A flag for clone3().
#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x00001000
#endif

// A flag for waitid().
#ifndef P_PIDFD
#define P_PIDFD static_cast<idtype_t>(3)
#endif

// A flag for pidfd_open().
#ifndef PIDFD_THREAD
#define PIDFD_THREAD O_EXCL
#endif

// The filesystem magic number of pidfds.
#ifndef PIDFS_MAGIC
#define PIDFS_MAGIC 0x50494446
#endif

// A flag for pidfd_send_signal().
#ifndef PIDFD_SIGNAL_THREAD
#define PIDFD_SIGNAL_THREAD (1UL << 0)
#endif

namespace gvisor {
namespace testing {

namespace {

// Passed as argv[1], followed by a helper name and the helper's arguments, to
// make this binary run a helper instead of the tests. It is not an absl flag,
// because main() handles it before TestInit. Thus a helper's thread group
// contains only the threads that the helper creates, whatever TestInit does.
constexpr char kHelperArg[] = "--pidfd_test_helper";

// Helper names. Except for kPauseHelper, each helper takes two more
// arguments: ctl_fd, which it reads to wait for the parent, and status_fd,
// which it uses to report progress to the parent.
constexpr char kLeaderExitsFirstHelper[] = "leader_exits_first";
constexpr char kSubthreadExitsHelper[] = "subthread_exits";
constexpr char kSubthreadExecsHelper[] = "subthread_execs";
constexpr char kPauseHelper[] = "pause";

// How long to check that a pidfd does not become readable.
constexpr int kNoNotifyTimeoutMs = 1000;

// The maximum time to wait for a pidfd that must become readable. This is
// large because the test environment can be very slow (for example, a
// race-enabled runsc); the wait ends as soon as the pidfd becomes readable.
constexpr int kNotifyTimeoutMs = 60 * 1000;

[[noreturn]] void PauseForever() {
  while (true) {
    pause();
  }
}

// The leader thread of RunLeaderExitsFirstHelper gives the address of
// leader_tid_word to set_tid_address(2) just before it exits. When the leader
// exits, the kernel sets leader_tid_word to 0 and does a futex wake on it.
pid_t leader_tid_word = 1;

// WaitForLeaderTidClear blocks until the kernel has cleared leader_tid_word.
void WaitForLeaderTidClear() {
  while (true) {
    const pid_t v = __atomic_load_n(&leader_tid_word, __ATOMIC_ACQUIRE);
    if (v == 0) {
      return;
    }
    // On EAGAIN (the value changed) or EINTR, check the value again.
    syscall(SYS_futex, &leader_tid_word, FUTEX_WAIT, v, nullptr, nullptr, 0);
  }
}

// RunLeaderExitsFirstHelper creates a subthread and then writes a byte to
// status_fd. When the leader thread reads a byte from ctl_fd, it exits (the
// thread only). The subthread waits until the exiting leader has cleared
// leader_tid_word, and then exits the thread group when it reads a byte from
// ctl_fd. Thus the first byte on ctl_fd makes the leader exit, and the second
// byte makes the thread group exit.
[[noreturn]] void RunLeaderExitsFirstHelper(int ctl_fd, int status_fd) {
  // Use pthread_create instead of ScopedThread, because ScopedThread joins
  // the thread from the leader, which exits first.
  pthread_t thread;
  TEST_CHECK(pthread_create(
                 &thread, nullptr,
                 [](void* arg) -> void* {
                   const int ctl_fd =
                       static_cast<int>(reinterpret_cast<intptr_t>(arg));
                   WaitForLeaderTidClear();
                   char c;
                   TEST_PCHECK(ReadFd(ctl_fd, &c, 1) == 1);
                   _exit(0);
                 },
                 reinterpret_cast<void*>(static_cast<intptr_t>(ctl_fd))) == 0);
  char c = 0;
  TEST_PCHECK(WriteFd(status_fd, &c, 1) == 1);
  TEST_PCHECK(ReadFd(ctl_fd, &c, 1) == 1);
  syscall(SYS_set_tid_address, &leader_tid_word);
  syscall(SYS_exit, 0);
  _exit(1);  // Not reached.
}

// RunSubthreadExitsHelper creates a subthread that writes its TID to
// status_fd, and that exits (the thread only) when it reads a byte from
// ctl_fd. The leader pauses.
[[noreturn]] void RunSubthreadExitsHelper(int ctl_fd, int status_fd) {
  ScopedThread thread([ctl_fd, status_fd] {
    const pid_t tid = gettid();
    TEST_PCHECK(WriteFd(status_fd, &tid, sizeof(tid)) == sizeof(tid));
    char c;
    TEST_PCHECK(ReadFd(ctl_fd, &c, 1) == 1);
  });
  PauseForever();
}

// RunSubthreadExecsHelper creates a subthread that writes its TID to
// status_fd, and that calls execve(2) to run kPauseHelper when it reads a byte
// from ctl_fd. The leader pauses.
[[noreturn]] void RunSubthreadExecsHelper(int ctl_fd, int status_fd) {
  ScopedThread thread([ctl_fd, status_fd] {
    const pid_t tid = gettid();
    TEST_PCHECK(WriteFd(status_fd, &tid, sizeof(tid)) == sizeof(tid));
    char c;
    TEST_PCHECK(ReadFd(ctl_fd, &c, 1) == 1);
    TEST_PCHECK(close(ctl_fd) == 0);
    TEST_PCHECK(close(status_fd) == 0);
    char* const argv[] = {const_cast<char*>("/proc/self/exe"),
                          const_cast<char*>(kHelperArg),
                          const_cast<char*>(kPauseHelper), nullptr};
    TEST_PCHECK(execv(argv[0], argv) == 0);
  });
  PauseForever();
}

// RunHelper runs the helper named by argv[0], with the arguments that follow
// it in argv.
[[noreturn]] void RunHelper(int argc, char** argv) {
  if (argc == 1 && strcmp(argv[0], kPauseHelper) == 0) {
    PauseForever();
  }
  TEST_CHECK(argc == 3);
  int ctl_fd;
  int status_fd;
  TEST_CHECK(absl::SimpleAtoi(argv[1], &ctl_fd));
  TEST_CHECK(absl::SimpleAtoi(argv[2], &status_fd));
  if (strcmp(argv[0], kLeaderExitsFirstHelper) == 0) {
    RunLeaderExitsFirstHelper(ctl_fd, status_fd);
  }
  if (strcmp(argv[0], kSubthreadExitsHelper) == 0) {
    RunSubthreadExitsHelper(ctl_fd, status_fd);
  }
  if (strcmp(argv[0], kSubthreadExecsHelper) == 0) {
    RunSubthreadExecsHelper(ctl_fd, status_fd);
  }
  TEST_CHECK_MSG(false, "unknown helper");
  _exit(1);  // Not reached.
}

// PidfdHelper holds a child process that runs a helper, and the parent's ends
// of the helper's pipes.
struct PidfdHelper {
  pid_t pid = -1;
  // ctl is the write end of the helper's ctl_fd.
  FileDescriptor ctl;
  // status is the read end of the helper's status_fd.
  FileDescriptor status;
  // cleanup kills and reaps the child.
  Cleanup cleanup;
};

// StartPidfdHelper starts a child process that runs the helper named by name.
PosixErrorOr<PidfdHelper> StartPidfdHelper(const char* name) {
  int ctl_fds[2];
  RETURN_ERROR_IF_SYSCALL_FAIL(pipe2(ctl_fds, O_CLOEXEC));
  FileDescriptor ctl_read(ctl_fds[0]);
  FileDescriptor ctl_write(ctl_fds[1]);
  int status_fds[2];
  RETURN_ERROR_IF_SYSCALL_FAIL(pipe2(status_fds, O_CLOEXEC));
  FileDescriptor status_read(status_fds[0]);
  FileDescriptor status_write(status_fds[1]);

  const int child_ctl_fd = ctl_read.get();
  const int child_status_fd = status_write.get();
  PidfdHelper helper;
  int execve_errno = 0;
  ASSIGN_OR_RETURN_ERRNO(
      helper.cleanup,
      ForkAndExec(
          "/proc/self/exe",
          {"/proc/self/exe", kHelperArg, name, absl::StrCat(child_ctl_fd),
           absl::StrCat(child_status_fd)},
          {},
          [child_ctl_fd, child_status_fd] {
            // Keep only the helper's ends of the pipes open across
            // execve, so that each side reads EOF if the other side
            // exits.
            TEST_PCHECK(fcntl(child_ctl_fd, F_SETFD, 0) == 0);
            TEST_PCHECK(fcntl(child_status_fd, F_SETFD, 0) == 0);
          },
          &helper.pid, &execve_errno));
  if (execve_errno != 0) {
    return PosixError(execve_errno, "execve failed");
  }
  helper.ctl = std::move(ctl_write);
  helper.status = std::move(status_read);
  return helper;
}

// WaitForZombie blocks until /proc/[pid]/stat reports that the thread with
// TID pid is a zombie. It fails with ETIMEDOUT after kNotifyTimeoutMs.
PosixError WaitForZombie(pid_t pid) {
  const std::string path = absl::StrCat("/proc/", pid, "/stat");
  const absl::Time deadline =
      absl::Now() + absl::Milliseconds(kNotifyTimeoutMs);
  while (true) {
    ASSIGN_OR_RETURN_ERRNO(FileDescriptor stat_fd,
                           Open(path, O_RDONLY | O_CLOEXEC));
    char buf[1024];
    const ssize_t n = ReadFd(stat_fd.get(), buf, sizeof(buf));
    if (n < 0) {
      return PosixError(errno, absl::StrCat("read ", path));
    }
    // The state follows the command name, which is in parentheses.
    const std::string stat(buf, n);
    const size_t paren = stat.rfind(')');
    if (paren == std::string::npos || paren + 2 >= stat.size()) {
      return PosixError(EINVAL, absl::StrCat("unexpected ", path, ": ", stat));
    }
    if (stat[paren + 2] == 'Z') {
      return NoError();
    }
    if (absl::Now() > deadline) {
      return PosixError(ETIMEDOUT,
                        absl::StrCat(path, " does not show a zombie: ", stat));
    }
    absl::SleepFor(absl::Milliseconds(10));
  }
}

// KillAndReap sends SIGKILL to the thread group of pid, and then waits until
// the thread tid has exited and the caller has reaped it. The caller must be
// the parent or the tracer of tid. KillAndReap uses WNOHANG waits, so it does
// not depend on a wakeup from the kernel, and it gives up after
// kNotifyTimeoutMs.
void KillAndReap(pid_t pid, pid_t tid) {
  kill(pid, SIGKILL);
  const absl::Time deadline =
      absl::Now() + absl::Milliseconds(kNotifyTimeoutMs);
  while (absl::Now() < deadline) {
    int status;
    const pid_t ret = waitpid(tid, &status, __WALL | WNOHANG);
    if (ret < 0 && errno != EINTR) {
      return;
    }
    if (ret == tid && (WIFEXITED(status) || WIFSIGNALED(status))) {
      return;
    }
    absl::SleepFor(absl::Milliseconds(10));
  }
}

class ScopedChildReaper {
 public:
  explicit ScopedChildReaper(pid_t child) : child_(child) {}

  ~ScopedChildReaper() {
    if (child_ <= 0) return;
    kill(child_, SIGKILL);
    kill(child_, SIGCONT);
    int status;
    RetryEINTR(waitpid)(child_, &status, 0);
  }

  void Release() { child_ = -1; }

 private:
  pid_t child_;
};

PosixErrorOr<FileDescriptor> PidfdOpen(pid_t pid, unsigned int flags) {
  int fd = syscall(SYS_pidfd_open, pid, flags);
  if (fd < 0) {
    return PosixError(errno, "pidfd_open failed");
  }
  return FileDescriptor(fd);
}

int PidfdSendSignal(int pidfd, int sig, siginfo_t* info, unsigned int flags) {
  return syscall(SYS_pidfd_send_signal, pidfd, sig, info, flags);
}

PosixErrorOr<FileDescriptor> PidfdGetfd(int pidfd, int targetfd,
                                        unsigned int flags) {
  int fd = syscall(SYS_pidfd_getfd, pidfd, targetfd, flags);
  if (fd < 0) {
    return PosixError(errno, "pidfd_getfd failed");
  }
  return FileDescriptor(fd);
}

template <typename ChildFunc>
PosixErrorOr<FileDescriptor> Clone3Pidfd(pid_t& child, ChildFunc&& child_func) {
  clone_args ca = {};
  ca.flags = CLONE_PIDFD;
  ca.exit_signal = SIGCHLD;
  int fd = -1;
  ca.pidfd = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&fd));

  child = syscall(SYS_clone3, &ca, sizeof(ca));
  if (child == 0) {
    child_func();
    _exit(0);
  }
  if (child < 0) {
    return PosixError(errno, "clone3 failed");
  }
  if (fd < 0) {
    return PosixError(errno, "clone3 succeeded but no pidfd returned");
  }
  return FileDescriptor(fd);
}

TEST(PidfdTest, PidfdOpenInvalid) {
  EXPECT_THAT(PidfdOpen(-1, 0), PosixErrorIs(EINVAL));
  EXPECT_THAT(PidfdOpen(getpid(), 1), PosixErrorIs(EINVAL));
}

TEST(PidfdTest, OpenPidfdSelfSucceeds) {
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  int flags = fcntl(pidfd.get(), F_GETFD, 0);
  EXPECT_TRUE(flags & FD_CLOEXEC);
}

static std::atomic<int> signal_received{0};
static void sigusr1_handler(int sig) {
  if (sig == SIGUSR1) signal_received.store(1, std::memory_order_relaxed);
}

// "PidfdOpenPidfd" refers to a pidfd obtained via pidfd_open().
TEST(PidfdTest, SendSignalViaPidfdOpenPidfdToSelfSucceeds) {
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  auto sighandler = signal(SIGUSR1, sigusr1_handler);
  // Restore old handler after the test.
  auto cleanup = Cleanup([sighandler] { signal(SIGUSR1, sighandler); });
  signal_received.store(0, std::memory_order_relaxed);

  EXPECT_THAT(PidfdSendSignal(pidfd.get(), SIGUSR1, nullptr, 0),
              SyscallSucceeds());
  absl::Time start = absl::Now();
  while (signal_received.load(std::memory_order_relaxed) == 0) {
    if (absl::Now() - start > absl::Seconds(2)) break;
    sched_yield();
  }
  EXPECT_EQ(signal_received.load(std::memory_order_relaxed), 1);
}

TEST(PidfdTest, SendSignalViaPidfdOpenPidfdToDeadChildFails) {
  pid_t child = fork();
  if (child == 0) {
    _exit(0);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  ScopedChildReaper cleanup(child);
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(child, 0));

  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  cleanup.Release();

  EXPECT_THAT(PidfdSendSignal(pidfd.get(), 0, nullptr, 0),
              SyscallFailsWithErrno(ESRCH));
}

TEST(PidfdTest, Clone3InvalidFdAddrFails) {
  // Unmapped or PROT_NONE pointer EFAULTs.
  {
    auto mapping =
        ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_NONE, MAP_PRIVATE));

    clone_args ca = {};
    ca.flags = CLONE_PIDFD;
    ca.exit_signal = SIGCHLD;
    ca.pidfd = static_cast<uint64_t>(mapping.addr());

    pid_t child = syscall(SYS_clone3, &ca, sizeof(ca));
    ASSERT_LT(child, 0);
    EXPECT_EQ(errno, EFAULT);
  }

  // Read-only pointer EFAULTs.
  {
    auto mapping =
        ASSERT_NO_ERRNO_AND_VALUE(MmapAnon(kPageSize, PROT_READ, MAP_PRIVATE));

    clone_args ca = {};
    ca.flags = CLONE_PIDFD;
    ca.exit_signal = SIGCHLD;
    ca.pidfd = static_cast<uint64_t>(mapping.addr());

    pid_t child = syscall(SYS_clone3, &ca, sizeof(ca));
    ASSERT_LT(child, 0);
    EXPECT_EQ(errno, EFAULT);
  }
}

TEST(PidfdTest, SendSignalToDeadChildFails) {
  pid_t child = -1;
  auto pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() { _exit(0); }));
  ScopedChildReaper cleanup(child);

  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  cleanup.Release();
  EXPECT_THAT(PidfdSendSignal(pidfd.get(), 0, nullptr, 0),
              SyscallFailsWithErrno(ESRCH));
}

TEST(PidfdTest, SendSignalToZombieSucceeds) {
  pid_t child = -1;
  auto pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() { _exit(0); }));
  ScopedChildReaper cleanup(child);

  // Wait for child to become a zombie.
  siginfo_t info = {};
  ASSERT_THAT(RetryEINTR(waitid)(P_PID, child, &info, WEXITED | WNOWAIT),
              SyscallSucceeds());

  // Target process is a zombie. pidfd_send_signal should fail with ESRCH.
  EXPECT_THAT(PidfdSendSignal(pidfd.get(), 0, nullptr, 0), SyscallSucceeds());
}

TEST(PidfdTest, SendSignalToStoppedChildSucceeds) {
  pid_t child = -1;
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() {
    raise(SIGSTOP);
    _exit(0);
  }));
  ScopedChildReaper cleanup(child);

  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, WSTOPPED),
              SyscallSucceedsWithValue(child));
  ASSERT_TRUE(WIFSTOPPED(status));
  EXPECT_EQ(WSTOPSIG(status), SIGSTOP);

  EXPECT_THAT(PidfdSendSignal(pidfd.get(), SIGCONT, nullptr, 0),
              SyscallSucceeds());

  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  EXPECT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
  cleanup.Release();
}

TEST(PidfdTest, SendSignalToPausedChildFailsWhenUnprivileged) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  pid_t child = -1;
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() {
    pause();
    _exit(0);
  }));
  ScopedChildReaper cleanup(child);

  int pidfd_raw = pidfd.get();
  constexpr int kFeebleUid = 65534;
  EXPECT_THAT(InForkedProcess([pidfd_raw] {
                TEST_PCHECK(setresuid(kFeebleUid, kFeebleUid, kFeebleUid) == 0);
                TEST_PCHECK_MSG(!HaveCapability(CAP_KILL).ValueOrDie(),
                                "Still have CAP_KILL");
                TEST_CHECK_ERRNO(
                    syscall(SYS_pidfd_send_signal, pidfd_raw, 0, nullptr, 0),
                    EPERM);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(PidfdTest, SendSignalRejection) {
  pid_t child = -1;
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() {
    pause();
    _exit(0);
  }));
  ScopedChildReaper cleanup(child);

  // Signo mismatch.
  siginfo_t info = {};
  info.si_signo = SIGUSR1;
  EXPECT_THAT(PidfdSendSignal(pidfd.get(), SIGUSR2, &info, 0),
              SyscallFailsWithErrno(EINVAL));

  // Spoofing protection.
  info = {};
  info.si_signo = SIGUSR1;
  info.si_code = SI_TKILL;
  EXPECT_THAT(PidfdSendSignal(pidfd.get(), SIGUSR1, &info, 0),
              SyscallFailsWithErrno(EPERM));
  info = {};
  info.si_signo = SIGUSR1;
  info.si_code = 0;
  EXPECT_THAT(PidfdSendSignal(pidfd.get(), SIGUSR1, &info, 0),
              SyscallFailsWithErrno(EPERM));

  // But can spoof self.
  auto self_pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  info = {};
  info.si_signo = 0;
  info.si_code = SI_TKILL;
  EXPECT_THAT(PidfdSendSignal(self_pidfd.get(), 0, &info, 0),
              SyscallSucceeds());

  // Valid signal delivery.
  EXPECT_THAT(PidfdSendSignal(pidfd.get(), SIGUSR1, nullptr, 0),
              SyscallSucceeds());
  info = {};
  info.si_signo = SIGUSR2;
  info.si_code = SI_QUEUE;
  EXPECT_THAT(PidfdSendSignal(pidfd.get(), SIGUSR2, &info, 0),
              SyscallSucceeds());
}

TEST(PidfdTest, GetfdUnknown) {
  pid_t child = -1;
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() {
    pause();
    _exit(0);
  }));
  ScopedChildReaper cleanup(child);
  // The child is very unlikely to have an fd at 666.
  EXPECT_THAT(PidfdGetfd(pidfd.get(), 666, 0), PosixErrorIs(EBADF));
}

TEST(PidfdTest, GetfdInvalidFlags) {
  pid_t child = -1;
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() {
    pause();
    _exit(0);
  }));
  ScopedChildReaper cleanup(child);
  EXPECT_THAT(PidfdGetfd(pidfd.get(), 0, 1), PosixErrorIs(EINVAL));
}

TEST(PidfdTest, GetfdWorks) {
  int pfd[2];
  ASSERT_THAT(pipe(pfd), SyscallSucceeds());
  FileDescriptor read_pipe(pfd[0]);
  FileDescriptor write_pipe(pfd[1]);

  pid_t child = -1;
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() {
    pause();
    _exit(0);
  }));
  ScopedChildReaper cleanup(child);

  // Close our read end of the pipe.
  int childs_read_fd = read_pipe.get();
  read_pipe.reset();
  // And get the child's copy instead.
  auto duped_readfd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdGetfd(pidfd.get(), childs_read_fd, 0));
  int flags = fcntl(duped_readfd.get(), F_GETFD, 0);
  EXPECT_TRUE(flags & FD_CLOEXEC);

  // Verify that the stolen read fd works.
  const char write_buf[] = "hello pidfd";
  EXPECT_THAT(write(write_pipe.get(), write_buf, sizeof(write_buf)),
              SyscallSucceedsWithValue(sizeof(write_buf)));
  char read_buf[sizeof(write_buf)] = {};
  EXPECT_THAT(read(duped_readfd.get(), read_buf, sizeof(read_buf)),
              SyscallSucceedsWithValue(sizeof(read_buf)));
  EXPECT_STREQ(read_buf, write_buf);
}

TEST(PidfdTest, GetfdFailsWhenUnprivileged) {
  pid_t child = -1;
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() {
    pause();
    _exit(0);
  }));
  ScopedChildReaper cleanup(child);
  int stdin_fd = 0;

  // We can get at the child's stdin.
  auto duped_fd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdGetfd(pidfd.get(), stdin_fd, 0));
  // But our unprivileged other child cannot.
  EXPECT_THAT(InForkedProcess([&pidfd, stdin_fd] {
                TEST_CHECK_SUCCESS(syscall(SYS_unshare, CLONE_NEWUSER));
                TEST_CHECK_ERRNO(
                    syscall(SYS_pidfd_getfd, pidfd.get(), stdin_fd, 0), EPERM);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(PidfdTest, InvalidPidfd) {
  constexpr int kNotAPidfd = 0;
  EXPECT_THAT(PidfdSendSignal(kNotAPidfd, SIGKILL, nullptr, 0),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(PidfdGetfd(kNotAPidfd, 0, 0), PosixErrorIs(EBADF));
}

// Only /proc/PID itself is a pidfd, not the files and directories under it.
TEST(PidfdTest, ProcPidFdinfoIsNotAPidfd) {
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(
      Open("/proc/self/fdinfo", O_RDONLY | O_DIRECTORY));
  EXPECT_THAT(PidfdSendSignal(fd.get(), 0, nullptr, 0),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(setns(fd.get(), 0), SyscallFailsWithErrno(EINVAL));
}

TEST(PidfdTest, ProcPidFdLinkIsNotAPidfd) {
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/self/fd/0", O_PATH | O_NOFOLLOW));
  EXPECT_THAT(PidfdSendSignal(fd.get(), 0, nullptr, 0),
              SyscallFailsWithErrno(EBADF));
}

TEST(PidfdTest, ProcPidStatusIsNotAPidfd) {
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/self/status", O_RDONLY));
  EXPECT_THAT(PidfdSendSignal(fd.get(), 0, nullptr, 0),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(setns(fd.get(), 0), SyscallFailsWithErrno(EINVAL));
}

TEST(PidfdTest, WaitSingleState) {
  pid_t child = -1;
  auto pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() { _exit(66); }));
  ScopedChildReaper cleanup(child);

  siginfo_t info = {};
  int ret = RetryEINTR(waitid)(P_PIDFD, pidfd.get(), &info, WEXITED);
  ASSERT_THAT(ret, SyscallSucceeds());
  cleanup.Release();

  EXPECT_EQ(info.si_signo, SIGCHLD);
  EXPECT_EQ(info.si_code, CLD_EXITED);
  EXPECT_EQ(info.si_status, 66);
  EXPECT_EQ(info.si_pid, child);
}

TEST(PidfdTest, WaitMultipleStates) {
  int pfd[2];
  ASSERT_THAT(pipe(pfd), SyscallSucceeds());
  FileDescriptor read_pipe(pfd[0]);
  FileDescriptor write_pipe(pfd[1]);

  pid_t child = -1;
  auto pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, [&write_pipe, &read_pipe]() {
        write_pipe.reset();
        TEST_CHECK_SUCCESS(kill(getpid(), SIGSTOP));
        char buf;
        TEST_PCHECK(read(read_pipe.get(), &buf, 1) == 1);
        read_pipe.reset();
        TEST_CHECK_SUCCESS(kill(getpid(), SIGSTOP));
        _exit(0);
      }));
  ScopedChildReaper cleanup(child);
  read_pipe.reset();

  siginfo_t info = {};
  ASSERT_THAT(RetryEINTR(waitid)(P_PIDFD, pidfd.get(), &info, WSTOPPED),
              SyscallSucceeds());
  EXPECT_EQ(info.si_code, CLD_STOPPED);

  EXPECT_THAT(PidfdSendSignal(pidfd.get(), SIGCONT, nullptr, 0),
              SyscallSucceeds());
  info = {};
  ASSERT_THAT(RetryEINTR(waitid)(P_PIDFD, pidfd.get(), &info, WCONTINUED),
              SyscallSucceeds());
  EXPECT_EQ(info.si_code, CLD_CONTINUED);

  info = {};
  ASSERT_THAT(write(write_pipe.get(), "C", 1), SyscallSucceedsWithValue(1));
  write_pipe.reset();
  ASSERT_THAT(RetryEINTR(waitid)(P_PIDFD, pidfd.get(), &info, WSTOPPED),
              SyscallSucceeds());
  EXPECT_EQ(info.si_code, CLD_STOPPED);

  info = {};
  EXPECT_THAT(PidfdSendSignal(pidfd.get(), SIGKILL, nullptr, 0),
              SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(waitid)(P_PIDFD, pidfd.get(), &info, WEXITED),
              SyscallSucceeds());
  EXPECT_EQ(info.si_code, CLD_KILLED);
  cleanup.Release();
}

TEST(PidfdTest, WaitNonblock) {
  pid_t child = -1;
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() {
    pause();
    _exit(0);
  }));
  ScopedChildReaper cleanup(child);

  int flags = fcntl(pidfd.get(), F_GETFL, 0);
  ASSERT_THAT(fcntl(pidfd.get(), F_SETFL, flags | O_NONBLOCK),
              SyscallSucceeds());

  siginfo_t info = {};
  EXPECT_THAT(RetryEINTR(waitid)(P_PIDFD, pidfd.get(), &info, WEXITED),
              SyscallFailsWithErrno(EAGAIN));
  EXPECT_THAT(
      RetryEINTR(waitid)(P_PIDFD, pidfd.get(), &info, WEXITED | WNOHANG),
      SyscallSucceedsWithValue(0));

  kill(child, SIGKILL);
  ASSERT_THAT(fcntl(pidfd.get(), F_SETFL, flags), SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(waitid)(P_PIDFD, pidfd.get(), &info, WEXITED),
              SyscallSucceeds());
  EXPECT_EQ(info.si_code, CLD_KILLED);
  cleanup.Release();
}

// Checks that waitid(P_PIDFD) on the pidfd of a child that has already been
// reaped fails with ECHILD, with and without WNOHANG and O_NONBLOCK.
//
// An unrelated child that has exited but is not yet reaped is kept around
// while the checks run, so that ECHILD can't come from an implementation that
// treats the pidfd as "wait for any child". That child must be left alone.
void ExpectWaitReapedFailsWithECHILD(int pidfd) {
  constexpr int kOtherExitCode = 42;
  pid_t other = -1;
  auto other_pidfd = ASSERT_NO_ERRNO_AND_VALUE(
      Clone3Pidfd(other, []() { _exit(kOtherExitCode); }));
  ScopedChildReaper other_cleanup(other);

  // Wait for the other child to become a zombie without reaping it.
  siginfo_t info = {};
  ASSERT_THAT(RetryEINTR(waitid)(P_PID, other, &info, WEXITED | WNOWAIT),
              SyscallSucceeds());

  EXPECT_THAT(RetryEINTR(waitid)(P_PIDFD, pidfd, &info, WEXITED),
              SyscallFailsWithErrno(ECHILD));
  EXPECT_THAT(RetryEINTR(waitid)(P_PIDFD, pidfd, &info, WEXITED | WNOHANG),
              SyscallFailsWithErrno(ECHILD));

  int flags = fcntl(pidfd, F_GETFL, 0);
  ASSERT_THAT(flags, SyscallSucceeds());
  ASSERT_THAT(fcntl(pidfd, F_SETFL, flags | O_NONBLOCK), SyscallSucceeds());
  EXPECT_THAT(RetryEINTR(waitid)(P_PIDFD, pidfd, &info, WEXITED),
              SyscallFailsWithErrno(ECHILD));

  // The unrelated child must still be there to reap.
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(other, &status, 0),
              SyscallSucceedsWithValue(other));
  other_cleanup.Release();
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kOtherExitCode)
      << "status = " << status;
}

TEST(PidfdTest, WaitChildReapedViaPidfdFails) {
  pid_t child = -1;
  auto pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() { _exit(0); }));
  ScopedChildReaper cleanup(child);

  siginfo_t info = {};
  ASSERT_THAT(RetryEINTR(waitid)(P_PIDFD, pidfd.get(), &info, WEXITED),
              SyscallSucceeds());
  cleanup.Release();

  ExpectWaitReapedFailsWithECHILD(pidfd.get());
}

TEST(PidfdTest, WaitChildReapedViaWaitpidFails) {
  pid_t child = -1;
  auto pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() { _exit(0); }));
  ScopedChildReaper cleanup(child);

  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  cleanup.Release();

  ExpectWaitReapedFailsWithECHILD(pidfd.get());
}

TEST(PidfdTest, Poll) {
  pid_t child = -1;
  auto pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() { _exit(0); }));
  ScopedChildReaper cleanup(child);

  // Wait for the child to become a zombie.
  siginfo_t info = {};
  ASSERT_THAT(RetryEINTR(waitid)(P_PID, child, &info, WEXITED | WNOWAIT),
              SyscallSucceeds());

  // The child is already a zombie, POLLIN should be immediately available.
  struct pollfd fds = {
      .fd = pidfd.get(),
      .events = POLLIN,
  };
  ASSERT_THAT(poll(&fds, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_TRUE(fds.revents & POLLIN);

  // Reap the child to observe POLLHUP.
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  cleanup.Release();
  fds.revents = 0;
  ASSERT_THAT(poll(&fds, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_TRUE(fds.revents & POLLIN);
  KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
  if (IsRunningOnGvisor() ||
      (version.major > 6 || (version.major == 6 && version.minor >= 10))) {
    EXPECT_TRUE(fds.revents & POLLHUP);
  }

  // Create a second child that only exits when told to do so.
  int pfd[2];
  ASSERT_THAT(pipe(pfd), SyscallSucceeds());
  FileDescriptor read_pipe(pfd[0]);
  FileDescriptor write_pipe(pfd[1]);

  pid_t child2 = -1;
  int rfd = read_pipe.get();
  auto pidfd2 = ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child2, [rfd]() {
    char buf;
    read(rfd, &buf, 1);
    _exit(0);
  }));
  ScopedChildReaper cleanup2(child2);
  read_pipe.reset();

  // Not pollable yet.
  struct pollfd fds2 = {
      .fd = pidfd2.get(),
      .events = POLLIN,
  };
  ASSERT_THAT(poll(&fds2, 1, 100), SyscallSucceedsWithValue(0));
  // Instruct child2 to exit.
  ASSERT_THAT(write(write_pipe.get(), "a", 1), SyscallSucceedsWithValue(1));
  write_pipe.reset();
  // Now pollable.
  ASSERT_THAT(poll(&fds2, 1, 5000), SyscallSucceedsWithValue(1));
  EXPECT_TRUE(fds2.revents & POLLIN);
}

TEST(PidfdTest, Epoll) {
  pid_t child = -1;
  auto pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() { _exit(0); }));
  ScopedChildReaper cleanup(child);

  // Wait for the child to become a zombie.
  siginfo_t info = {};
  ASSERT_THAT(RetryEINTR(waitid)(P_PID, child, &info, WEXITED | WNOWAIT),
              SyscallSucceeds());

  int epfd = epoll_create1(0);
  ASSERT_THAT(epfd, SyscallSucceeds());
  FileDescriptor epollfd(epfd);

  struct epoll_event ev = {};
  ev.events = EPOLLIN;
  ev.data.fd = pidfd.get();
  ASSERT_THAT(epoll_ctl(epollfd.get(), EPOLL_CTL_ADD, pidfd.get(), &ev),
              SyscallSucceeds());

  struct epoll_event events[1];
  // The child is already a zombie, EPOLLIN should be immediately available.
  ASSERT_THAT(epoll_wait(epollfd.get(), events, 1, 0),
              SyscallSucceedsWithValue(1));
  EXPECT_TRUE(events[0].events & EPOLLIN);

  // Reap the child to observe EPOLLHUP.
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  cleanup.Release();
  events[0].events = 0;
  ASSERT_THAT(epoll_wait(epollfd.get(), events, 1, 0),
              SyscallSucceedsWithValue(1));
  EXPECT_TRUE(events[0].events & EPOLLIN);
  KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
  if (IsRunningOnGvisor() ||
      (version.major > 6 || (version.major == 6 && version.minor >= 10))) {
    EXPECT_TRUE(events[0].events & EPOLLHUP);
  }
}

TEST(PidfdTest, SetnsInvalidFlags) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  pid_t child = -1;
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() {
    pause();
    _exit(0);
  }));
  ScopedChildReaper cleanup(child);

  EXPECT_THAT(setns(pidfd.get(), 0), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(setns(pidfd.get(), -1), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(setns(pidfd.get(), CLONE_VM), SyscallFailsWithErrno(EINVAL));
}

TEST(PidfdTest, SetnsPtraceEPERM) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  AutoCapability cap(CAP_SYS_PTRACE, false);

  int before;
  ASSERT_THAT(before = prctl(PR_GET_DUMPABLE), SyscallSucceeds());
  auto cleanup = Cleanup([before] {
    ASSERT_THAT(prctl(PR_SET_DUMPABLE, before), SyscallSucceeds());
  });
  // Mark ourselves as not dumpable.
  constexpr int kSuidDumpDisable = 0;
  TEST_PCHECK(prctl(PR_SET_DUMPABLE, kSuidDumpDisable, 0, 0, 0) == 0);

  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  EXPECT_THAT(InForkedProcess([&pidfd] {
                TEST_CHECK_SUCCESS(syscall(SYS_unshare, CLONE_NEWNET));
                TEST_CHECK_ERRNO(syscall(SYS_setns, pidfd.get(), CLONE_NEWNET),
                                 EPERM);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(PidfdTest, SetnsExitedChild) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  pid_t child = -1;
  auto pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() { _exit(0); }));
  ScopedChildReaper cleanup(child);

  int std_status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &std_status, 0),
              SyscallSucceedsWithValue(child));
  cleanup.Release();
  EXPECT_THAT(setns(pidfd.get(), CLONE_NEWNET), SyscallFailsWithErrno(ESRCH));
}

TEST(PidfdTest, SetnsZombieChild) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  pid_t child = -1;
  auto pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() { _exit(0); }));
  ScopedChildReaper cleanup(child);

  // Wait for the child to become a zombie.
  siginfo_t info = {};
  ASSERT_THAT(RetryEINTR(waitid)(P_PID, child, &info, WEXITED | WNOWAIT),
              SyscallSucceeds());

  EXPECT_THAT(setns(pidfd.get(), CLONE_NEWNET), SyscallFailsWithErrno(ESRCH));
}

TEST(PidfdTest, SetnsSingleNamespaceWorks) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int pfd[2];
  ASSERT_THAT(pipe(pfd), SyscallSucceeds());
  FileDescriptor pipe_read(pfd[0]);
  FileDescriptor pipe_write(pfd[1]);

  pid_t child = -1;
  constexpr char kNewHostname[] = "pidfd-uts-test";
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(
      Clone3Pidfd(child, [&pipe_write, &kNewHostname]() {
        TEST_CHECK_SUCCESS(syscall(SYS_unshare, CLONE_NEWUTS));
        TEST_CHECK_SUCCESS(sethostname(kNewHostname, sizeof(kNewHostname) - 1));
        TEST_CHECK_SUCCESS(write(pipe_write.get(), "R", 1));
        pause();
        _exit(0);
      }));
  ScopedChildReaper cleanup(child);

  char buf;
  ASSERT_THAT(read(pipe_read.get(), &buf, 1), SyscallSucceedsWithValue(1));
  EXPECT_THAT(
      InForkedProcess([&pidfd, &kNewHostname] {
        TEST_CHECK_SUCCESS(syscall(SYS_setns, pidfd.get(), CLONE_NEWUTS));
        char current_hostname[256] = {};
        TEST_CHECK_SUCCESS(
            gethostname(current_hostname, sizeof(current_hostname)));
        TEST_PCHECK_MSG(strcmp(current_hostname, kNewHostname) == 0,
                        "hostname mismatch");
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST(PidfdTest, PidfdThreadTracksSingleThread) {
  std::atomic<bool> stop_sibling{false};
  std::atomic<pid_t> tid{-1};

  auto t = std::make_unique<ScopedThread>([&]() {
    tid.store(syscall(SYS_gettid));
    while (!stop_sibling.load()) {
      sched_yield();
    }
  });
  auto cleanup = Cleanup([&t, &stop_sibling] {
    stop_sibling.store(true);
    t.reset();
  });

  // Wait till the sibling tells us its tid.
  while (tid.load() == -1) {
    sched_yield();
  }

  int pidfd_raw = syscall(SYS_pidfd_open, tid.load(), PIDFD_THREAD);
  if (pidfd_raw == -1 && errno == EINVAL) {
    GTEST_SKIP() << "PIDFD_THREAD not supported on this kernel";
  }
  ASSERT_THAT(pidfd_raw, SyscallSucceeds());
  FileDescriptor pidfd(pidfd_raw);

  // In the absence of PIDFD_THREAD, we should see ENOENT (EINVAL on older
  // kernels).
  int want_errno = ENOENT;
  if (!IsRunningOnGvisor()) {
    KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    if (version.major < 6 || (version.major == 6 && version.minor < 15)) {
      want_errno = EINVAL;
    }
  }
  ASSERT_THAT(syscall(SYS_pidfd_open, tid.load(), 0),
              SyscallFailsWithErrno(want_errno));

  struct pollfd pfd = {
      .fd = pidfd.get(),
      .events = POLLIN,
  };
  // The sibling thread is alive, so the pidfd should NOT be readable.
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 0), SyscallSucceedsWithValue(0));
  // And we should be able to send it signals.
  EXPECT_THAT(PidfdSendSignal(pidfd_raw, 0, nullptr, PIDFD_SIGNAL_THREAD),
              SyscallSucceedsWithValue(0));

  // Stop the sibling thread to make the poll report POLLIN.
  stop_sibling.store(true);
  t.reset();
  cleanup.Release();
  pfd.revents = 0;
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kNotifyTimeoutMs),
              SyscallSucceedsWithValue(1));
  EXPECT_TRUE(pfd.revents & POLLIN);
}

// PidfdThreadLeaderDelayedNotification verifies that a PIDFD_THREAD for a
// thread group leader only notifies when the entire thread group exits, even
// if the leader thread itself has already exited.
TEST(PidfdTest, PidfdThreadLeaderDelayedNotification) {
  if (!IsRunningOnGvisor()) {
    // Test only on kernels bearing this patch:
    // https://github.com/torvalds/linux/commit/0fb482728ba1
    KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    if (version.major < 6 || (version.major == 6 && version.minor < 15)) {
      GTEST_SKIP() << "PIDFD_THREAD behavior requires kernel 6.15+";
    }
  }
  auto helper =
      ASSERT_NO_ERRNO_AND_VALUE(StartPidfdHelper(kLeaderExitsFirstHelper));
  // Wait until the helper has created its subthread.
  char c = 0;
  ASSERT_THAT(ReadFd(helper.status.get(), &c, 1), SyscallSucceedsWithValue(1));
  auto leader_pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(helper.pid, PIDFD_THREAD));

  // Let the leader exit, and wait until it is a zombie.
  ASSERT_THAT(WriteFd(helper.ctl.get(), &c, 1), SyscallSucceedsWithValue(1));
  ASSERT_NO_ERRNO(WaitForZombie(helper.pid));

  // The pidfd must not notify while the subthread is alive.
  struct pollfd pfd = {
      .fd = leader_pidfd.get(),
      .events = POLLIN,
  };
  EXPECT_THAT(poll(&pfd, 1, kNoNotifyTimeoutMs), SyscallSucceedsWithValue(0));

  // Let the subthread exit. Now the pidfd must notify.
  ASSERT_THAT(WriteFd(helper.ctl.get(), &c, 1), SyscallSucceedsWithValue(1));
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kNotifyTimeoutMs),
              SyscallSucceedsWithValue(1));
  EXPECT_TRUE(pfd.revents & POLLIN);
}

// PidfdThreadSubthreadNotification verifies that a PIDFD_THREAD for a
// non-leader thread notifies as soon as that thread exits, even if other
// threads (including the leader) in the same group are still alive.
TEST(PidfdTest, PidfdThreadSubthreadNotification) {
  if (!IsRunningOnGvisor()) {
    // Test only on kernels bearing this patch:
    // https://github.com/torvalds/linux/commit/0fb482728ba1
    KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    if (version.major < 6 || (version.major == 6 && version.minor < 15)) {
      GTEST_SKIP() << "PIDFD_THREAD behavior requires kernel 6.15+";
    }
  }
  auto helper =
      ASSERT_NO_ERRNO_AND_VALUE(StartPidfdHelper(kSubthreadExitsHelper));
  pid_t subthread_tid;
  ASSERT_THAT(
      ReadFd(helper.status.get(), &subthread_tid, sizeof(subthread_tid)),
      SyscallSucceedsWithValue(sizeof(subthread_tid)));
  auto subthread_pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(subthread_tid, PIDFD_THREAD));

  // The pidfd must not notify while the subthread is alive.
  struct pollfd pfd = {
      .fd = subthread_pidfd.get(),
      .events = POLLIN,
  };
  EXPECT_THAT(poll(&pfd, 1, kNoNotifyTimeoutMs), SyscallSucceedsWithValue(0));

  // Let the subthread exit. The pidfd must notify, even though the leader is
  // alive.
  char c = 0;
  ASSERT_THAT(WriteFd(helper.ctl.get(), &c, 1), SyscallSucceedsWithValue(1));
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kNotifyTimeoutMs),
              SyscallSucceedsWithValue(1));
  EXPECT_TRUE(pfd.revents & POLLIN);
}

// PidfdThreadExecRevival verifies that an execve() "revives" a thread group
// and prevents a PIDFD_THREAD for the leader PID from notifying, even if the
// original leader has exited.
TEST(PidfdTest, PidfdThreadExecRevival) {
  if (!IsRunningOnGvisor()) {
    // Test only on kernels bearing this patch:
    // https://github.com/torvalds/linux/commit/0fb482728ba1
    KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    if (version.major < 6 || (version.major == 6 && version.minor < 15)) {
      GTEST_SKIP() << "PIDFD_THREAD behavior requires kernel 6.15+";
    }
  }
  auto helper =
      ASSERT_NO_ERRNO_AND_VALUE(StartPidfdHelper(kSubthreadExecsHelper));
  pid_t subthread_tid;
  ASSERT_THAT(
      ReadFd(helper.status.get(), &subthread_tid, sizeof(subthread_tid)),
      SyscallSucceedsWithValue(sizeof(subthread_tid)));
  auto leader_pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(helper.pid, PIDFD_THREAD));
  auto subthread_pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(subthread_tid, PIDFD_THREAD));

  // Let the subthread call execve.
  char c = 0;
  ASSERT_THAT(WriteFd(helper.ctl.get(), &c, 1), SyscallSucceedsWithValue(1));
  // The subthread pidfd must notify, because the subthread's TID goes away
  // when the execve makes it the leader.
  struct pollfd sub_pfd = {
      .fd = subthread_pidfd.get(),
      .events = POLLIN,
  };
  ASSERT_THAT(RetryEINTR(poll)(&sub_pfd, 1, kNotifyTimeoutMs),
              SyscallSucceedsWithValue(1));
  EXPECT_TRUE(sub_pfd.revents & POLLIN);

  // The leader pidfd must not notify, because the execve "revived" the thread
  // group.
  struct pollfd leader_pfd = {
      .fd = leader_pidfd.get(),
      .events = POLLIN,
  };
  EXPECT_THAT(poll(&leader_pfd, 1, kNoNotifyTimeoutMs),
              SyscallSucceedsWithValue(0));

  // Kill the revived process. Now the leader pidfd must notify.
  EXPECT_THAT(kill(helper.pid, SIGKILL), SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(poll)(&leader_pfd, 1, kNotifyTimeoutMs),
              SyscallSucceedsWithValue(1));
  EXPECT_TRUE(leader_pfd.revents & POLLIN);
}

// PidfdThreadTracedSubthreadNotification verifies that a PIDFD_THREAD pidfd
// for a traced non-leader thread notifies when the thread exits, before the
// tracer reaps the thread.
TEST(PidfdTest, PidfdThreadTracedSubthreadNotification) {
  if (!IsRunningOnGvisor()) {
    // Test only on kernels bearing this patch:
    // https://github.com/torvalds/linux/commit/0fb482728ba1
    KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    if (version.major < 6 || (version.major == 6 && version.minor < 15)) {
      GTEST_SKIP() << "PIDFD_THREAD behavior requires kernel 6.15+";
    }
  }
  auto helper =
      ASSERT_NO_ERRNO_AND_VALUE(StartPidfdHelper(kSubthreadExitsHelper));
  pid_t subthread_tid;
  ASSERT_THAT(
      ReadFd(helper.status.get(), &subthread_tid, sizeof(subthread_tid)),
      SyscallSucceedsWithValue(sizeof(subthread_tid)));
  auto subthread_pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(subthread_tid, PIDFD_THREAD));

  // Start tracing the subthread.
  ASSERT_THAT(ptrace(PTRACE_ATTACH, subthread_tid, nullptr, nullptr),
              SyscallSucceeds());
  // If the test fails, reap the traced subthread before helper.cleanup reaps
  // the leader. The leader cannot be reaped while the subthread is not.
  Cleanup reap_subthread(
      [&helper, subthread_tid] { KillAndReap(helper.pid, subthread_tid); });
  int status;
  ASSERT_THAT(waitpid(subthread_tid, &status, 0),
              SyscallSucceedsWithValue(subthread_tid));
  ASSERT_TRUE(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
  ASSERT_THAT(ptrace(PTRACE_CONT, subthread_tid, nullptr, nullptr),
              SyscallSucceeds());

  // Let the subthread exit.
  char c = 0;
  ASSERT_THAT(WriteFd(helper.ctl.get(), &c, 1), SyscallSucceedsWithValue(1));

  // The pidfd must notify even though the tracer has not yet reaped the
  // subthread.
  struct pollfd pfd = {
      .fd = subthread_pidfd.get(),
      .events = POLLIN,
  };
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kNotifyTimeoutMs),
              SyscallSucceedsWithValue(1));
  EXPECT_TRUE(pfd.revents & POLLIN);

  // Reap the subthread as its tracer.
  ASSERT_THAT(waitpid(subthread_tid, &status, 0),
              SyscallSucceedsWithValue(subthread_tid));
  reap_subthread.Release();
  ASSERT_TRUE(WIFEXITED(status));
}

// PidfdThreadTracedLeaderNotification verifies that a PIDFD_THREAD for a
// traced thread group leader is delayed until the entire thread group exits,
// but once triggered, the notification occurs before the tracer reaps the
// leader.
TEST(PidfdTest, PidfdThreadTracedLeaderNotification) {
  if (!IsRunningOnGvisor()) {
    // Test behavior on kernels with PIDFD_THREAD.
    KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    if (version.major < 6 || (version.major == 6 && version.minor < 15)) {
      GTEST_SKIP() << "PIDFD_THREAD behavior requires kernel 6.15+";
    }
  }
  auto helper =
      ASSERT_NO_ERRNO_AND_VALUE(StartPidfdHelper(kLeaderExitsFirstHelper));
  // Wait until the helper has created its subthread.
  char c = 0;
  ASSERT_THAT(ReadFd(helper.status.get(), &c, 1), SyscallSucceedsWithValue(1));
  auto leader_pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(helper.pid, PIDFD_THREAD));

  // Start tracing the leader while it is still alive.
  ASSERT_THAT(ptrace(PTRACE_ATTACH, helper.pid, nullptr, nullptr),
              SyscallSucceeds());
  // If the test fails, reap the traced leader without a blocking waitpid,
  // instead of with helper.cleanup.
  Cleanup reap_leader([&helper] {
    KillAndReap(helper.pid, helper.pid);
    helper.cleanup.Release();
  });
  int status;
  ASSERT_THAT(waitpid(helper.pid, &status, 0),
              SyscallSucceedsWithValue(helper.pid));
  ASSERT_TRUE(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
  ASSERT_THAT(ptrace(PTRACE_CONT, helper.pid, nullptr, nullptr),
              SyscallSucceeds());

  // Let the leader exit, and wait until it is a zombie.
  ASSERT_THAT(WriteFd(helper.ctl.get(), &c, 1), SyscallSucceedsWithValue(1));
  ASSERT_NO_ERRNO(WaitForZombie(helper.pid));

  // The pidfd must not notify while the subthread is alive, even though the
  // leader is traced.
  struct pollfd pfd = {
      .fd = leader_pidfd.get(),
      .events = POLLIN,
  };
  EXPECT_THAT(poll(&pfd, 1, kNoNotifyTimeoutMs), SyscallSucceedsWithValue(0));

  // Let the subthread exit. Now the pidfd must notify, even though the tracer
  // has not yet reaped the leader.
  ASSERT_THAT(WriteFd(helper.ctl.get(), &c, 1), SyscallSucceedsWithValue(1));
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kNotifyTimeoutMs),
              SyscallSucceedsWithValue(1));
  EXPECT_TRUE(pfd.revents & POLLIN);

  // Reap the leader as its tracer and parent. The pidfd has notified, so the
  // thread group has exited and the leader can be reaped at once.
  ASSERT_THAT(waitpid(helper.pid, &status, 0),
              SyscallSucceedsWithValue(helper.pid));
  reap_leader.Release();
  helper.cleanup.Release();
  ASSERT_TRUE(WIFEXITED(status));
}

TEST(PidfdTest, FasyncIsUnsupported) {
  pid_t child;
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, []() {
    pause();
    _exit(0);
  }));
  ScopedChildReaper cleanup(child);

  int flags = fcntl(pidfd.get(), F_GETFL);
  ASSERT_THAT(flags, SyscallSucceeds());
  ASSERT_THAT(fcntl(pidfd.get(), F_SETFL, flags | FASYNC), SyscallSucceeds());
  int who = getpid();

  // A failed registration must not let a second FIOSETOWN succeed.
  for (int attempt = 1; attempt <= 2; ++attempt) {
    SCOPED_TRACE(absl::StrCat("FIOSETOWN attempt ", attempt));
    if (IsRunningOnGvisor()) {
      EXPECT_THAT(ioctl(pidfd.get(), FIOSETOWN, &who),
                  SyscallFailsWithErrno(EINVAL));
    } else {
      // Linux < 6.9 and >= 6.11 return ENOTTY; Linux 6.9-6.10 returns EINVAL.
      EXPECT_THAT(ioctl(pidfd.get(), FIOSETOWN, &who),
                  SyscallFailsWithErrno(::testing::AnyOf(EINVAL, ENOTTY)));
    }
  }
}

// This reproduces the race condition where pidfd_send_signal can target
// a cloned task whose struct task is initialized but has not
// yet completed `updateInfoLocked()` (initializing `logPrefix`), triggering
// a nil pointer dereference on the target task's Debugf/Infof logging paths.
TEST(PidfdTest, SendSignalToStartingTaskRace) {
  DisableSave ds;  // Violent test that hopes to trigger a crash.
  std::atomic<int> shared_pidfd{-1};
  std::atomic<bool> stop_signal_thread{false};

  // These threads will try to race with clone(CLONE_PIDFD)
  // to get at the pidfd FD before the corresponding task is
  // fully initialized.
  std::unique_ptr<ScopedThread> signallers[4];
  for (int i = 0; i < 4; ++i) {
    signallers[i] =
        std::make_unique<ScopedThread>([&shared_pidfd, &stop_signal_thread]() {
          while (!stop_signal_thread.load(std::memory_order_relaxed)) {
            int fd = shared_pidfd.load(std::memory_order_relaxed);
            if (fd != -1) {
              syscall(SYS_pidfd_send_signal, fd, SIGUSR1, nullptr, 0);
            }
          }
        });
  }

  for (int iter = 0; iter < 20; ++iter) {
    shared_pidfd.store(-1, std::memory_order_relaxed);

    clone_args ca = {};
    ca.flags = CLONE_PIDFD;
    ca.exit_signal = SIGCHLD;
    ca.pidfd = reinterpret_cast<uint64_t>(&shared_pidfd);

    pid_t child = syscall(SYS_clone3, &ca, sizeof(ca));
    if (child == 0) {
      // Child immediately exits.
      _exit(0);
    }
    ASSERT_GT(child, 0);

    int status;
    EXPECT_THAT(RetryEINTR(waitpid)(child, &status, 0),
                SyscallSucceedsWithValue(child));

    int fd = shared_pidfd.load(std::memory_order_relaxed);
    if (fd != -1) {
      close(fd);
    }
  }

  stop_signal_thread.store(true, std::memory_order_relaxed);
}

TEST(PidfdTest, PidfdGetfdNonDumpableExitingRace) {
  // Skip when running natively because the host kernel may be vulnerable to
  // CVE-2026-46333, which would cause the test to fail. We only want to verify
  // the fix inside the gVisor sandbox.
  SKIP_IF(GvisorPlatform() == Platform::kNative);
  AutoCapability cap(CAP_SYS_PTRACE, false);
  for (int iter = 0; iter < 100; ++iter) {
    int pfd[2];
    ASSERT_THAT(pipe(pfd), SyscallSucceeds());
    FileDescriptor read_pipe(pfd[0]);
    FileDescriptor write_pipe(pfd[1]);

    pid_t child = -1;
    auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(
        Clone3Pidfd(child, [&write_pipe, &read_pipe]() {
          read_pipe.reset();
          TEST_PCHECK(prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0);
          char c = 'r';
          TEST_PCHECK(write(write_pipe.get(), &c, 1) == 1);
          write_pipe.reset();
          _exit(0);
        }));
    ScopedChildReaper reaper(child);
    write_pipe.reset();

    char c;
    ASSERT_THAT(read(read_pipe.get(), &c, 1), SyscallSucceedsWithValue(1));
    read_pipe.reset();

    bool succeeded = false;
    for (;;) {
      auto res = PidfdGetfd(pidfd.get(), 0, 0);
      if (res.ok()) {
        succeeded = true;
        break;
      } else {
        if (res.error().errno_value() == ESRCH) {
          break;
        }
      }
    }
    EXPECT_FALSE(succeeded) << "Unexpectedly succeeded calling pidfd_getfd on "
                               "non-dumpable exiting process at iteration "
                            << iter;
    if (succeeded) {
      break;
    }
  }
}

// HavePidfs returns true if pidfds are pidfs inodes, which Linux added in 6.9.
// gVisor follows the newest pidfs behavior.
PosixErrorOr<bool> HavePidfs() {
  if (IsRunningOnGvisor()) {
    return true;
  }
  ASSIGN_OR_RETURN_ERRNO(KernelVersion version, GetKernelVersion());
  return version.major > 6 || (version.major == 6 && version.minor >= 9);
}

// PidfsFileType returns the file type bits of a pidfd's mode. Linux 6.10 and
// later report no file type, as lsof expects. Linux 6.9 reports a regular file.
// gVisor follows the newer behavior.
PosixErrorOr<mode_t> PidfsFileType() {
  if (IsRunningOnGvisor()) {
    return 0;
  }
  ASSIGN_OR_RETURN_ERRNO(KernelVersion version, GetKernelVersion());
  if (version.major == 6 && version.minor == 9) {
    return S_IFREG;
  }
  return 0;
}

// CanReadPidfdInode returns true if this task has read permission for the
// inode of pidfd. The inode is owned by root of the initial user namespace
// with mode 0700, so read access needs that root, or capabilities that
// override file permissions in a user namespace that maps the inode's owner
// and group.
PosixErrorOr<bool> CanReadPidfdInode(int pidfd) {
  const std::string path = absl::StrCat("/proc/self/fd/", pidfd);
  if (faccessat(AT_FDCWD, path.c_str(), R_OK, AT_EACCESS) == 0) {
    return true;
  }
  if (errno != EACCES) {
    return PosixError(errno, "faccessat failed");
  }
  // Tests run as root on gVisor, so a denial there is a bug, not a reason to
  // skip.
  if (IsRunningOnGvisor()) {
    return PosixError(EACCES, "faccessat denied root on gVisor");
  }
  return false;
}

// WaitForThreadExit blocks until thread_pidfd, a PIDFD_THREAD pidfd for a
// non-leader thread, becomes readable. That happens when the thread exits, or
// when it calls execve and so gives up its TID. It fails with ETIMEDOUT after
// kNotifyTimeoutMs.
PosixError WaitForThreadExit(int thread_pidfd) {
  struct pollfd pfd = {
      .fd = thread_pidfd,
      .events = POLLIN,
  };
  const int ret = RetryEINTR(poll)(&pfd, 1, kNotifyTimeoutMs);
  if (ret < 0) {
    return PosixError(errno, "poll");
  }
  if (ret == 0) {
    return PosixError(ETIMEDOUT, "thread pidfd did not become readable");
  }
  return NoError();
}

// PidnsInitInos creates a PID namespace with an init process, which has PID 1
// in that namespace. It returns two pidfd inode numbers for init: first from
// a pidfd that init opens for PID 1, then from a pidfd that init's parent
// opens outside the namespace. Init is reaped before PidnsInitInos returns.
PosixErrorOr<std::pair<ino_t, ino_t>> PidnsInitInos() {
  int fds[2];
  RETURN_ERROR_IF_SYSCALL_FAIL(pipe2(fds, O_CLOEXEC));
  FileDescriptor read_end(fds[0]);
  FileDescriptor write_end(fds[1]);

  const pid_t child = fork();
  if (child == 0) {
    if (unshare(CLONE_NEWUSER | CLONE_NEWPID) != 0) {
      _exit(1);
    }
    // unshare does not move this process into the new PID namespace. Its next
    // child is PID 1, the init of the new namespace.
    struct stat st;
    const pid_t init = fork();
    if (init == 0) {
      const int pidfd = syscall(SYS_pidfd_open, 1, 0);
      if (pidfd < 0 || fstat(pidfd, &st) != 0 ||
          WriteFd(fds[1], &st.st_ino, sizeof(st.st_ino)) != sizeof(st.st_ino)) {
        _exit(1);
      }
      _exit(0);
    }
    if (init < 0) {
      _exit(1);
    }
    // init is not reaped until waitpid, so pidfd_open succeeds even if init
    // has exited. init writes to the pipe before it exits, so its inode comes
    // first.
    const int pidfd = syscall(SYS_pidfd_open, init, 0);
    int status;
    if (pidfd < 0 || fstat(pidfd, &st) != 0 ||
        waitpid(init, &status, 0) != init || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0 ||
        WriteFd(fds[1], &st.st_ino, sizeof(st.st_ino)) != sizeof(st.st_ino)) {
      _exit(1);
    }
    _exit(0);
  }
  RETURN_ERROR_IF_SYSCALL_FAIL(child);
  write_end.reset();

  int status;
  RETURN_ERROR_IF_SYSCALL_FAIL(RetryEINTR(waitpid)(child, &status, 0));
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    return PosixError(ECHILD, absl::StrCat("child failed, status ", status));
  }
  ino_t inos[2];
  const ssize_t n = ReadFd(read_end.get(), inos, sizeof(inos));
  if (n != sizeof(inos)) {
    return PosixError(EIO, absl::StrCat("read returned ", n));
  }
  return std::make_pair(inos[0], inos[1]);
}

// All pidfds for one process share one inode.
TEST(PidfdTest, InodeSameForSameProcess) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto pidfd1 = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  const struct stat st1 = ASSERT_NO_ERRNO_AND_VALUE(Fstat(pidfd1.get()));
  // The inode outlives the last pidfd, and survives save/restore.
  pidfd1.reset();

  MaybeSave();

  auto pidfd2 = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  const struct stat st2 = ASSERT_NO_ERRNO_AND_VALUE(Fstat(pidfd2.get()));
  EXPECT_EQ(st1.st_dev, st2.st_dev);
  EXPECT_EQ(st1.st_ino, st2.st_ino);

  // The /proc/self/fd path leads to the same inode.
  const struct stat path_st = ASSERT_NO_ERRNO_AND_VALUE(
      Stat(absl::StrCat("/proc/self/fd/", pidfd2.get())));
  EXPECT_EQ(st1.st_dev, path_st.st_dev);
  EXPECT_EQ(st1.st_ino, path_st.st_ino);

  // A PIDFD_THREAD pidfd for the leader refers to the same PID.
  auto thread_pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), PIDFD_THREAD));
  const struct stat st3 = ASSERT_NO_ERRNO_AND_VALUE(Fstat(thread_pidfd.get()));
  EXPECT_EQ(st1.st_dev, st3.st_dev);
  EXPECT_EQ(st1.st_ino, st3.st_ino);
}

// Each process has its own inode, which no other process ever gets.
TEST(PidfdTest, InodeUniquePerProcess) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto self_pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  const struct stat self_st =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(self_pidfd.get()));

  // An open pidfd keeps its inode across save/restore, and processes created
  // after the restore still get new inodes.
  MaybeSave();
  const struct stat restored_self_st =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(self_pidfd.get()));
  EXPECT_EQ(self_st.st_dev, restored_self_st.st_dev);
  EXPECT_EQ(self_st.st_ino, restored_self_st.st_ino);

  // clone3 and pidfd_open give pidfds with the same inode.
  pid_t child1;
  auto clone_pidfd1 =
      ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child1, [] { pause(); }));
  ScopedChildReaper reaper1(child1);
  auto open_pidfd1 = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(child1, 0));
  const struct stat st1 = ASSERT_NO_ERRNO_AND_VALUE(Fstat(clone_pidfd1.get()));
  const struct stat open_st1 =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(open_pidfd1.get()));
  EXPECT_EQ(self_st.st_dev, st1.st_dev);
  EXPECT_NE(self_st.st_ino, st1.st_ino);
  EXPECT_EQ(st1.st_ino, open_st1.st_ino);

  // Reap child1. Its pidfd keeps the inode.
  ASSERT_THAT(kill(child1, SIGKILL), SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(waitpid)(child1, nullptr, 0),
              SyscallSucceedsWithValue(child1));
  reaper1.Release();
  const struct stat reaped_st1 =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(clone_pidfd1.get()));
  EXPECT_EQ(st1.st_ino, reaped_st1.st_ino);

  // Close all pidfds for child1, so that nothing refers to its inode any more.
  // Its inode number is not reused for the next process.
  clone_pidfd1.reset();
  open_pidfd1.reset();
  pid_t child2;
  auto pidfd2 = ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child2, [] { pause(); }));
  ScopedChildReaper reaper2(child2);
  const struct stat st2 = ASSERT_NO_ERRNO_AND_VALUE(Fstat(pidfd2.get()));
  EXPECT_NE(st1.st_ino, st2.st_ino);
  EXPECT_NE(self_st.st_ino, st2.st_ino);
}

// A pidfd's inode does not depend on the PID namespace.
TEST(PidfdTest, InodeIndependentOfPidNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));
  // Reuse of a PID number within one namespace would need clone3 set_tid,
  // which gVisor does not support. Instead, the inits of two PID namespaces
  // both have PID 1.
  const std::pair<ino_t, ino_t> init1 =
      ASSERT_NO_ERRNO_AND_VALUE(PidnsInitInos());
  const std::pair<ino_t, ino_t> init2 =
      ASSERT_NO_ERRNO_AND_VALUE(PidnsInitInos());
  // pidfds for an init, opened inside and outside its namespace, share an
  // inode.
  EXPECT_EQ(init1.first, init1.second);
  EXPECT_EQ(init2.first, init2.second);
  // The two inits have the same PID number but different inodes.
  EXPECT_NE(init1.first, init2.first);
}

// A non-leader thread has its own pidfd inode.
TEST(PidfdTest, InodeThreadPidfd) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto helper =
      ASSERT_NO_ERRNO_AND_VALUE(StartPidfdHelper(kSubthreadExitsHelper));
  pid_t subthread_tid;
  ASSERT_THAT(
      ReadFd(helper.status.get(), &subthread_tid, sizeof(subthread_tid)),
      SyscallSucceedsWithValue(sizeof(subthread_tid)));
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(helper.pid, 0));
  auto thread_pidfd1 =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(subthread_tid, PIDFD_THREAD));
  auto thread_pidfd2 =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(subthread_tid, PIDFD_THREAD));
  const struct stat st = ASSERT_NO_ERRNO_AND_VALUE(Fstat(pidfd.get()));
  const struct stat thread_st1 =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(thread_pidfd1.get()));
  const struct stat thread_st2 =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(thread_pidfd2.get()));
  EXPECT_EQ(st.st_dev, thread_st1.st_dev);
  EXPECT_NE(st.st_ino, thread_st1.st_ino);
  // All PIDFD_THREAD pidfds for the thread share its inode.
  EXPECT_EQ(thread_st1.st_ino, thread_st2.st_ino);

  // Let the subthread exit. Its pidfd keeps the inode.
  char c = 0;
  ASSERT_THAT(WriteFd(helper.ctl.get(), &c, 1), SyscallSucceedsWithValue(1));
  ASSERT_NO_ERRNO(WaitForThreadExit(thread_pidfd1.get()));
  const struct stat exited_st =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(thread_pidfd1.get()));
  EXPECT_EQ(thread_st1.st_ino, exited_st.st_ino);
}

// A process keeps its inode when a non-leader thread calls execve.
TEST(PidfdTest, InodeProcessKeepsInodeAcrossSubthreadExec) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto helper =
      ASSERT_NO_ERRNO_AND_VALUE(StartPidfdHelper(kSubthreadExecsHelper));
  pid_t subthread_tid;
  ASSERT_THAT(
      ReadFd(helper.status.get(), &subthread_tid, sizeof(subthread_tid)),
      SyscallSucceedsWithValue(sizeof(subthread_tid)));
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(helper.pid, 0));
  auto thread_pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(subthread_tid, PIDFD_THREAD));
  const struct stat st = ASSERT_NO_ERRNO_AND_VALUE(Fstat(pidfd.get()));
  const struct stat thread_st =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(thread_pidfd.get()));

  // Let the subthread call execve, and wait until it gives up its TID.
  char c = 0;
  ASSERT_THAT(WriteFd(helper.ctl.get(), &c, 1), SyscallSucceedsWithValue(1));
  ASSERT_NO_ERRNO(WaitForThreadExit(thread_pidfd.get()));
  // The process must still be alive, so the execve succeeded.
  siginfo_t info = {};
  ASSERT_THAT(waitid(P_PIDFD, pidfd.get(), &info, WEXITED | WNOHANG),
              SyscallSucceeds());
  EXPECT_EQ(info.si_pid, 0);

  // pidfds opened before the execve keep their inodes.
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Fstat(pidfd.get())).st_ino, st.st_ino);
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(Fstat(thread_pidfd.get())).st_ino,
            thread_st.st_ino);

  // The subthread took over the process's PID, and with it the process's
  // inode.
  auto new_pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(helper.pid, 0));
  const struct stat new_st = ASSERT_NO_ERRNO_AND_VALUE(Fstat(new_pidfd.get()));
  EXPECT_EQ(st.st_ino, new_st.st_ino);

  auto new_thread_pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(helper.pid, PIDFD_THREAD));
  const struct stat new_thread_st =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(new_thread_pidfd.get()));
  EXPECT_EQ(st.st_ino, new_thread_st.st_ino);
  // The subthread's old TID is gone, so its PIDFD_THREAD pidfd refers to a dead
  // thread with a different inode.
  EXPECT_NE(thread_st.st_ino, new_thread_st.st_ino);
  EXPECT_THAT(PidfdSendSignal(thread_pidfd.get(), 0, nullptr, 0),
              SyscallFailsWithErrno(ESRCH));
}

// A non-leader thread's execve does not give its inode to the process.
TEST(PidfdTest, InodeSubthreadExecDoesNotPassThreadInode) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto helper =
      ASSERT_NO_ERRNO_AND_VALUE(StartPidfdHelper(kSubthreadExecsHelper));
  pid_t subthread_tid;
  ASSERT_THAT(
      ReadFd(helper.status.get(), &subthread_tid, sizeof(subthread_tid)),
      SyscallSucceedsWithValue(sizeof(subthread_tid)));
  // Only the subthread has a pidfd.
  auto thread_pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(subthread_tid, PIDFD_THREAD));
  const struct stat thread_st =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(thread_pidfd.get()));

  char c = 0;
  ASSERT_THAT(WriteFd(helper.ctl.get(), &c, 1), SyscallSucceedsWithValue(1));
  ASSERT_NO_ERRNO(WaitForThreadExit(thread_pidfd.get()));
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(helper.pid, 0));
  // The process must still be alive, so the execve succeeded.
  siginfo_t info = {};
  ASSERT_THAT(waitid(P_PIDFD, pidfd.get(), &info, WEXITED | WNOHANG),
              SyscallSucceeds());
  EXPECT_EQ(info.si_pid, 0);

  // The thread pidfd refers to the dead subthread, and a pidfd opened later for
  // the process has a different inode.
  const struct stat st = ASSERT_NO_ERRNO_AND_VALUE(Fstat(pidfd.get()));
  EXPECT_NE(thread_st.st_ino, st.st_ino);
  EXPECT_THAT(PidfdSendSignal(thread_pidfd.get(), 0, nullptr, 0),
              SyscallFailsWithErrno(ESRCH));
}

// pidfds have their own filesystem.
TEST(PidfdTest, InodeFilesystem) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  struct statfs sfs;
  ASSERT_THAT(fstatfs(pidfd.get(), &sfs), SyscallSucceeds());
  EXPECT_EQ(sfs.f_type, PIDFS_MAGIC);

  // Its device differs from that of other anonymous files.
  FileDescriptor efd(eventfd(0, EFD_CLOEXEC));
  ASSERT_THAT(efd.get(), SyscallSucceeds());
  const struct stat st = ASSERT_NO_ERRNO_AND_VALUE(Fstat(pidfd.get()));
  const struct stat efd_st = ASSERT_NO_ERRNO_AND_VALUE(Fstat(efd.get()));
  EXPECT_NE(st.st_dev, efd_st.st_dev);
}

// The inode's owner and mode match Linux.
TEST(PidfdTest, InodeOwnerAndMode) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  const struct stat st = ASSERT_NO_ERRNO_AND_VALUE(Fstat(pidfd.get()));
  // Like other anonymous files, the inode is owned by root of the initial user
  // namespace. An eventfd shows that owner as seen from this user namespace.
  FileDescriptor efd(eventfd(0, EFD_CLOEXEC));
  ASSERT_THAT(efd.get(), SyscallSucceeds());
  const struct stat efd_st = ASSERT_NO_ERRNO_AND_VALUE(Fstat(efd.get()));
  EXPECT_EQ(st.st_uid, efd_st.st_uid);
  EXPECT_EQ(st.st_gid, efd_st.st_gid);

  const mode_t want = S_IRWXU | ASSERT_NO_ERRNO_AND_VALUE(PidfsFileType());
  EXPECT_EQ(st.st_mode, want)
      << std::oct << "got 0" << st.st_mode << ", want 0" << want;
}

// Attribute changes and fallocate on a pidfd fail.
TEST(PidfdTest, InodeSetattr) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));

  // Linux 6.17 and later fail with EOPNOTSUPP. Linux 6.9 to 6.16 fail mode and
  // owner changes and fallocate with EPERM. gVisor follows the newer behavior.
  int want_errno = EOPNOTSUPP;
  if (!IsRunningOnGvisor()) {
    KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    if (version.major == 6 && version.minor < 17) {
      want_errno = EPERM;
    }
  }
  EXPECT_THAT(fchmod(pidfd.get(), 0777), SyscallFailsWithErrno(want_errno));
  EXPECT_THAT(fchown(pidfd.get(), geteuid(), getegid()),
              SyscallFailsWithErrno(want_errno));
  // pidfds are opened O_RDWR, so ftruncate and fallocate reach the inode.
  EXPECT_EQ(fcntl(pidfd.get(), F_GETFL) & O_ACCMODE, O_RDWR);
  EXPECT_THAT(ftruncate(pidfd.get(), 0), SyscallFailsWithErrno(EOPNOTSUPP));
  EXPECT_THAT(fallocate(pidfd.get(), 0, 0, 1),
              SyscallFailsWithErrno(want_errno));
}

// statx reports all basic fields for a pidfd.
TEST(PidfdTest, InodeStatx) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  struct statx stx = {};
  ASSERT_THAT(statx(pidfd.get(), "", AT_EMPTY_PATH, STATX_BASIC_STATS, &stx),
              SyscallSucceeds());
  EXPECT_EQ(stx.stx_mask & STATX_BASIC_STATS, STATX_BASIC_STATS);
  EXPECT_EQ(static_cast<mode_t>(stx.stx_mode & S_IFMT),
            ASSERT_NO_ERRNO_AND_VALUE(PidfsFileType()));
  // The size and block count are 0.
  EXPECT_EQ(stx.stx_size, 0u);
  EXPECT_EQ(stx.stx_blocks, 0u);
}

// File locks on pidfds for the same process conflict.
TEST(PidfdTest, InodeFileLocks) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  // Create the child first, so that it does not share the pidfds below. A
  // shared open file description would keep their locks after close.
  pid_t child;
  auto child_pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(Clone3Pidfd(child, [] { pause(); }));
  ScopedChildReaper reaper(child);
  auto pidfd1 = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  auto pidfd2 = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));

  // pidfd1 and pidfd2 share an inode, so their flocks conflict. A pidfd for
  // another process has its own inode, so it does not conflict.
  ASSERT_THAT(flock(pidfd1.get(), LOCK_EX), SyscallSucceeds());
  EXPECT_THAT(flock(pidfd2.get(), LOCK_EX | LOCK_NB),
              SyscallFailsWithErrno(EWOULDBLOCK));
  EXPECT_THAT(flock(child_pidfd.get(), LOCK_EX | LOCK_NB), SyscallSucceeds());
  ASSERT_THAT(flock(pidfd1.get(), LOCK_UN), SyscallSucceeds());
  EXPECT_THAT(flock(pidfd2.get(), LOCK_EX | LOCK_NB), SyscallSucceeds());

  // Open file description record locks conflict the same way.
  struct flock fl = {};
  fl.l_type = F_WRLCK;
  fl.l_whence = SEEK_SET;
  ASSERT_THAT(fcntl(pidfd1.get(), F_OFD_SETLK, &fl), SyscallSucceeds());
  EXPECT_THAT(fcntl(pidfd2.get(), F_OFD_SETLK, &fl),
              SyscallFailsWithErrno(EAGAIN));
  EXPECT_THAT(fcntl(child_pidfd.get(), F_OFD_SETLK, &fl), SyscallSucceeds());
  struct flock got = {};
  got.l_type = F_WRLCK;
  got.l_whence = SEEK_SET;
  ASSERT_THAT(fcntl(pidfd2.get(), F_OFD_GETLK, &got), SyscallSucceeds());
  EXPECT_EQ(got.l_type, F_WRLCK);
  EXPECT_EQ(got.l_pid, -1);
  // Closing a pidfd releases its locks.
  pidfd1.reset();
  EXPECT_THAT(fcntl(pidfd2.get(), F_OFD_SETLK, &fl), SyscallSucceeds());
}

// Opening a pidfd generates inotify events on its inode, like an open by path.
TEST(PidfdTest, InodeInotifyOpen) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  // Watching the inode needs permission to read it.
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanReadPidfdInode(pidfd.get())));
  FileDescriptor inotify_fd(inotify_init1(IN_NONBLOCK | IN_CLOEXEC));
  ASSERT_THAT(inotify_fd.get(), SyscallSucceeds());
  const int wd = inotify_add_watch(
      inotify_fd.get(), absl::StrCat("/proc/self/fd/", pidfd.get()).c_str(),
      IN_OPEN | IN_CLOSE);
  ASSERT_THAT(wd, SyscallSucceeds());

  // A second pidfd for the process generates IN_OPEN, and closing it generates
  // IN_CLOSE_WRITE, because pidfds are opened O_RDWR.
  struct inotify_event event = {};
  auto pidfd2 = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  ASSERT_THAT(ReadFd(inotify_fd.get(), &event, sizeof(event)),
              SyscallSucceedsWithValue(sizeof(event)));
  EXPECT_EQ(event.wd, wd);
  EXPECT_EQ(event.mask, IN_OPEN);
  pidfd2.reset();
  ASSERT_THAT(ReadFd(inotify_fd.get(), &event, sizeof(event)),
              SyscallSucceedsWithValue(sizeof(event)));
  EXPECT_EQ(event.wd, wd);
  EXPECT_EQ(event.mask, IN_CLOSE_WRITE);
  EXPECT_THAT(ReadFd(inotify_fd.get(), &event, sizeof(event)),
              SyscallFailsWithErrno(EAGAIN));
}

// A pidfd cannot be executed.
TEST(PidfdTest, InodeExecveat) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  char* const argv[] = {nullptr};
  EXPECT_THAT(syscall(SYS_execveat, pidfd.get(), "", argv, argv, AT_EMPTY_PATH),
              SyscallFailsWithErrno(EACCES));

  // The failed exec generates no inotify events on the inode.
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanReadPidfdInode(pidfd.get())));
  FileDescriptor inotify_fd(inotify_init1(IN_NONBLOCK | IN_CLOEXEC));
  ASSERT_THAT(inotify_fd.get(), SyscallSucceeds());
  ASSERT_THAT(
      inotify_add_watch(inotify_fd.get(),
                        absl::StrCat("/proc/self/fd/", pidfd.get()).c_str(),
                        IN_ALL_EVENTS),
      SyscallSucceeds());
  EXPECT_THAT(syscall(SYS_execveat, pidfd.get(), "", argv, argv, AT_EMPTY_PATH),
              SyscallFailsWithErrno(EACCES));
  struct inotify_event event = {};
  EXPECT_THAT(ReadFd(inotify_fd.get(), &event, sizeof(event)),
              SyscallFailsWithErrno(EAGAIN));
}

// Root can open a pidfd's /proc/self/fd path to get another pidfd for the
// same process.
TEST(PidfdTest, InodeReopen) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  const struct stat st = ASSERT_NO_ERRNO_AND_VALUE(Fstat(pidfd.get()));
  const std::string path = absl::StrCat("/proc/self/fd/", pidfd.get());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanReadPidfdInode(pidfd.get())));
  const int reopened_fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  ASSERT_THAT(reopened_fd, SyscallSucceeds());
  // The second pidfd works and refers to the same process.
  FileDescriptor reopened(reopened_fd);
  const struct stat reopened_st =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(reopened.get()));
  EXPECT_EQ(st.st_dev, reopened_st.st_dev);
  EXPECT_EQ(st.st_ino, reopened_st.st_ino);
  EXPECT_THAT(PidfdSendSignal(reopened.get(), 0, nullptr, 0),
              SyscallSucceeds());

  // Opening with O_TRUNC fails like other attribute changes (see
  // InodeSetattr).
  int want_errno = EOPNOTSUPP;
  if (!IsRunningOnGvisor()) {
    KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    if (version.major == 6 && version.minor < 17) {
      want_errno = EPERM;
    }
  }
  EXPECT_THAT(open(path.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC),
              SyscallFailsWithErrno(want_errno));
}

// Reopening a non-leader's PIDFD_THREAD pidfd gives a pidfd without
// PIDFD_THREAD that still refers to the thread.
TEST(PidfdTest, InodeReopenThreadPidfd) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto helper =
      ASSERT_NO_ERRNO_AND_VALUE(StartPidfdHelper(kSubthreadExitsHelper));
  pid_t subthread_tid;
  ASSERT_THAT(
      ReadFd(helper.status.get(), &subthread_tid, sizeof(subthread_tid)),
      SyscallSucceedsWithValue(sizeof(subthread_tid)));
  auto thread_pidfd =
      ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(subthread_tid, PIDFD_THREAD));
  const struct stat thread_st =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(thread_pidfd.get()));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanReadPidfdInode(thread_pidfd.get())));
  const int reopened_fd =
      open(absl::StrCat("/proc/self/fd/", thread_pidfd.get()).c_str(),
           O_RDONLY | O_CLOEXEC);
  ASSERT_THAT(reopened_fd, SyscallSucceeds());
  FileDescriptor reopened(reopened_fd);
  // The second pidfd refers to the same thread.
  const struct stat reopened_st =
      ASSERT_NO_ERRNO_AND_VALUE(Fstat(reopened.get()));
  EXPECT_EQ(thread_st.st_ino, reopened_st.st_ino);

  // Without PIDFD_THREAD it signals the thread's process.
  EXPECT_THAT(PidfdSendSignal(reopened.get(), 0, nullptr, 0),
              SyscallSucceeds());
  // waitid finds no child through it, because the thread's PID is not a
  // process ID.
  siginfo_t info = {};
  EXPECT_THAT(waitid(P_PIDFD, reopened.get(), &info, WEXITED | WNOHANG),
              SyscallFailsWithErrno(ECHILD));
  // pidfd_getfd and setns accept it.
  EXPECT_NO_ERRNO(PidfdGetfd(reopened.get(), STDOUT_FILENO, 0));
  // setns needs privilege over the UTS namespace, which this task may lack.
  // The thread shares this task's UTS namespace, so setns with a pidfd for this
  // process shows the expected result.
  auto self_pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  if (setns(self_pidfd.get(), CLONE_NEWUTS) == 0) {
    EXPECT_THAT(setns(reopened.get(), CLONE_NEWUTS), SyscallSucceeds());
  } else {
    const int self_errno = errno;
    EXPECT_THAT(setns(reopened.get(), CLONE_NEWUTS),
                SyscallFailsWithErrno(self_errno));
  }

  // The reopened pidfd becomes readable when the thread exits, although its
  // process is alive.
  struct pollfd pfd = {
      .fd = reopened.get(),
      .events = POLLIN,
  };
  EXPECT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(0));
  char c = 0;
  ASSERT_THAT(WriteFd(helper.ctl.get(), &c, 1), SyscallSucceedsWithValue(1));
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kNotifyTimeoutMs),
              SyscallSucceedsWithValue(1));
  EXPECT_TRUE(pfd.revents & POLLIN);
}

// A task without root cannot open or watch a pidfd's /proc/self/fd path.
TEST(PidfdTest, InodeDeniedToNonRoot) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HavePidfs()));
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  const std::string path = absl::StrCat("/proc/self/fd/", pidfd.get());
  FileDescriptor inotify_fd(inotify_init1(IN_CLOEXEC));
  ASSERT_THAT(inotify_fd.get(), SyscallSucceeds());
  if (!ASSERT_NO_ERRNO_AND_VALUE(CanReadPidfdInode(pidfd.get()))) {
    // This task already lacks permission, for example as a non-root user or in
    // a user namespace that does not map root.
    EXPECT_THAT(open(path.c_str(), O_RDONLY | O_CLOEXEC),
                SyscallFailsWithErrno(EACCES));
    EXPECT_THAT(inotify_add_watch(inotify_fd.get(), path.c_str(), IN_OPEN),
                SyscallFailsWithErrno(EACCES));
    return;
  }

  // This task has permission, so a child drops to an unprivileged user.
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  // The child must still be able to open its own /proc/self/fd entries, so
  // that the EACCES comes from the pidfd's inode.
  auto null_fd = ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/null", O_RDONLY));
  const std::string null_path = absl::StrCat("/proc/self/fd/", null_fd.get());
  constexpr int kUnmappedUserExit = 42;
  const int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    if (syscall(SYS_setresuid, 65534, 65534, 65534) != 0) {
      // EINVAL means that the user namespace does not map the user.
      TEST_PCHECK(errno == EINVAL);
      _exit(kUnmappedUserExit);
    }
    const int null_fd2 = open(null_path.c_str(), O_RDONLY);
    TEST_PCHECK(null_fd2 >= 0);
    TEST_PCHECK(close(null_fd2) == 0);
    TEST_CHECK(open(path.c_str(), O_RDONLY) == -1);
    TEST_PCHECK(errno == EACCES);
    TEST_CHECK(inotify_add_watch(inotify_fd.get(), path.c_str(), IN_OPEN) ==
               -1);
    TEST_PCHECK(errno == EACCES);
    // A pidfd that the unprivileged child opens itself is also owned by root.
    const int own_pidfd = syscall(SYS_pidfd_open, getpid(), 0);
    TEST_PCHECK(own_pidfd >= 0);
    struct stat st;
    TEST_PCHECK(fstat(own_pidfd, &st) == 0);
    TEST_CHECK(st.st_uid == 0 && st.st_gid == 0);
  }));
  if (WIFEXITED(status) && WEXITSTATUS(status) == kUnmappedUserExit) {
    GTEST_SKIP() << "This user namespace does not map an unprivileged user";
  }
  EXPECT_EQ(status, 0);
}

// /proc/self/fd shows a pidfd as anon_inode:[pidfd], which lsof expects.
TEST(PidfdTest, ProcFdLink) {
  auto pidfd = ASSERT_NO_ERRNO_AND_VALUE(PidfdOpen(getpid(), 0));
  std::string want = "anon_inode:[pidfd]";
  // Linux 6.9 uses "pidfd:[<inode>]" instead.
  if (!IsRunningOnGvisor()) {
    KernelVersion version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    if (version.major == 6 && version.minor == 9) {
      const struct stat st = ASSERT_NO_ERRNO_AND_VALUE(Fstat(pidfd.get()));
      want = absl::StrCat("pidfd:[", st.st_ino, "]");
    }
  }
  EXPECT_THAT(ReadLink(absl::StrCat("/proc/self/fd/", pidfd.get())),
              IsPosixErrorOkAndHolds(want));
}

}  // namespace
}  // namespace testing
}  // namespace gvisor

int main(int argc, char** argv) {
  // Handle kHelperArg before TestInit; see kHelperArg.
  if (argc >= 3 && strcmp(argv[1], gvisor::testing::kHelperArg) == 0) {
    gvisor::testing::RunHelper(argc - 2, argv + 2);
  }

  gvisor::testing::TestInit(&argc, &argv);
  return gvisor::testing::RunAllTests();
}
