// Copyright 2021 The gVisor Authors.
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
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <iterator>
#include <optional>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/synchronization/notification.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/logging.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"
#include "test/util/timer_util.h"

namespace gvisor {
namespace testing {

namespace {

PosixErrorOr<FileDescriptor> OpenRetryEINTR(std::string const& path, int flags,
                                            mode_t mode = 0) {
  while (true) {
    auto maybe_fd = Open(path, flags, mode);
    if (maybe_fd.ok() || maybe_fd.error().errno_value() != EINTR) {
      return maybe_fd;
    }
  }
}

TEST(FifoTest, MknodAtFIFO) {
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string fifo_relpath = NewTempRelPath();
  const std::string fifo = JoinPath(dir.path(), fifo_relpath);

  const FileDescriptor dirfd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(dir.path().c_str(), O_RDONLY));
  ASSERT_THAT(mknodat(dirfd.get(), fifo_relpath.c_str(), S_IFIFO | S_IRUSR, 0),
              SyscallSucceeds());

  struct stat st;
  ASSERT_THAT(stat(fifo.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISFIFO(st.st_mode));
}

TEST(FifoTest, Fifo) {
  const std::string fifo = NewTempAbsPath();
  ASSERT_THAT(mknod(fifo.c_str(), S_IFIFO | S_IRUSR | S_IWUSR, 0),
              SyscallSucceeds());

  struct stat st;
  ASSERT_THAT(stat(fifo.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISFIFO(st.st_mode));

  std::string msg = "some std::string";
  std::vector<char> buf(512);

  // Read-end of the pipe.
  ScopedThread t([&fifo, &buf, &msg]() {
    FileDescriptor fd =
        ASSERT_NO_ERRNO_AND_VALUE(OpenRetryEINTR(fifo.c_str(), O_RDONLY));
    EXPECT_THAT(ReadFd(fd.get(), buf.data(), buf.size()),
                SyscallSucceedsWithValue(msg.length()));
    EXPECT_EQ(msg, std::string(buf.data()));
  });

  // Write-end of the pipe.
  FileDescriptor wfd =
      ASSERT_NO_ERRNO_AND_VALUE(OpenRetryEINTR(fifo.c_str(), O_WRONLY));
  EXPECT_THAT(WriteFd(wfd.get(), msg.c_str(), msg.length()),
              SyscallSucceedsWithValue(msg.length()));
}

TEST(FifoTest, HangupDependsOnWhenReaderOpened) {
  const TempPath fifo(NewTempAbsPath());
  ASSERT_THAT(mkfifo(fifo.path().c_str(), 0600), SyscallSucceeds());
  ASSERT_THAT(Open(fifo.path(), O_WRONLY | O_NONBLOCK), PosixErrorIs(ENXIO));

  const FileDescriptor early =
      ASSERT_NO_ERRNO_AND_VALUE(Open(fifo.path(), O_RDONLY | O_NONBLOCK));
  // Host-backed FIFOs are reopened on restore without preserving whether the
  // host pipe previously had a writer.
  std::optional<DisableSave> disable_save;
  if (ASSERT_NO_ERRNO_AND_VALUE(IsGoferfs(fifo.path()))) {
    disable_save.emplace();
  }
  struct pollfd initial = {early.get(), POLLIN, -1};
  ASSERT_THAT(poll(&initial, 1, 0), SyscallSucceedsWithValue(0));
  EXPECT_EQ(initial.revents, 0);

  FileDescriptor writer =
      ASSERT_NO_ERRNO_AND_VALUE(Open(fifo.path(), O_WRONLY | O_NONBLOCK));
  writer.reset();
  const FileDescriptor late =
      ASSERT_NO_ERRNO_AND_VALUE(Open(fifo.path(), O_RDONLY | O_NONBLOCK));

  // Only the early reader has seen a writer. Both are polling the same FIFO.
  struct pollfd readers[] = {{early.get(), POLLIN, 0}, {late.get(), POLLIN, 0}};
  ASSERT_THAT(poll(readers, std::size(readers), 0),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(readers[0].revents, POLLHUP);
  EXPECT_EQ(readers[1].revents, 0);

  writer = ASSERT_NO_ERRNO_AND_VALUE(Open(fifo.path(), O_WRONLY | O_NONBLOCK));
  writer.reset();
  ASSERT_THAT(poll(readers, std::size(readers), 0),
              SyscallSucceedsWithValue(2));
  EXPECT_EQ(readers[0].revents, POLLHUP);
  EXPECT_EQ(readers[1].revents, POLLHUP);
}

TEST(FifoTest, FifoOtrunc) {
  const std::string fifo = NewTempAbsPath();
  ASSERT_THAT(mknod(fifo.c_str(), S_IFIFO | S_IRUSR | S_IWUSR, 0),
              SyscallSucceeds());

  struct stat st = {};
  ASSERT_THAT(stat(fifo.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISFIFO(st.st_mode));

  std::string msg = "some std::string";
  std::vector<char> buf(512);
  // Read-end of the pipe.
  ScopedThread t([&fifo, &buf, &msg]() {
    FileDescriptor fd =
        ASSERT_NO_ERRNO_AND_VALUE(OpenRetryEINTR(fifo.c_str(), O_RDONLY));
    EXPECT_THAT(ReadFd(fd.get(), buf.data(), buf.size()),
                SyscallSucceedsWithValue(msg.length()));
    EXPECT_EQ(msg, std::string(buf.data()));
  });

  // Write-end of the pipe.
  FileDescriptor wfd = ASSERT_NO_ERRNO_AND_VALUE(
      OpenRetryEINTR(fifo.c_str(), O_WRONLY | O_TRUNC));
  EXPECT_THAT(WriteFd(wfd.get(), msg.c_str(), msg.length()),
              SyscallSucceedsWithValue(msg.length()));
}

TEST(FifoTest, FifoTruncNoOp) {
  const std::string fifo = NewTempAbsPath();
  ASSERT_THAT(mknod(fifo.c_str(), S_IFIFO | S_IRUSR | S_IWUSR, 0),
              SyscallSucceeds());

  EXPECT_THAT(truncate(fifo.c_str(), 0), SyscallFailsWithErrno(EINVAL));

  struct stat st = {};
  ASSERT_THAT(stat(fifo.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISFIFO(st.st_mode));

  std::string msg = "some std::string";
  std::vector<char> buf(512);
  // Read-end of the pipe.
  ScopedThread t([&fifo, &buf, &msg]() {
    FileDescriptor fd =
        ASSERT_NO_ERRNO_AND_VALUE(OpenRetryEINTR(fifo.c_str(), O_RDONLY));
    EXPECT_THAT(ReadFd(fd.get(), buf.data(), buf.size()),
                SyscallSucceedsWithValue(msg.length()));
    EXPECT_EQ(msg, std::string(buf.data()));
  });

  FileDescriptor wfd = ASSERT_NO_ERRNO_AND_VALUE(
      OpenRetryEINTR(fifo.c_str(), O_WRONLY | O_TRUNC));
  EXPECT_THAT(ftruncate(wfd.get(), 0), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(WriteFd(wfd.get(), msg.c_str(), msg.length()),
              SyscallSucceedsWithValue(msg.length()));
  EXPECT_THAT(ftruncate(wfd.get(), 0), SyscallFailsWithErrno(EINVAL));
}

void TestSigHandler(int sig, siginfo_t* info, void* ucontext) {}

TEST(FifoTest, OpenBlockedAndInterrupted) {
  constexpr int kSigno = SIGUSR1;
  constexpr int kSigvalue = 42;

  // Install our signal handler.
  struct sigaction sa = {};
  sa.sa_sigaction = TestSigHandler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO;
  const auto scoped_sigaction =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(kSigno, sa));

  // Ensure that kSigno is unblocked on at least one thread.
  const auto scoped_sigmask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_UNBLOCK, kSigno));

  struct sigevent sev = {};
  sev.sigev_notify = SIGEV_THREAD;
  sev.sigev_signo = kSigno;
  sev.sigev_value.sival_int = kSigvalue;
  auto timer = ASSERT_NO_ERRNO_AND_VALUE(TimerCreate(CLOCK_MONOTONIC, sev));

  constexpr absl::Duration kPeriod = absl::Seconds(1);
  struct itimerspec its = {};
  its.it_value = its.it_interval = absl::ToTimespec(kPeriod);
  ASSERT_NO_ERRNO(timer.Set(0, its));

  const std::string fifo = NewTempAbsPath();
  ASSERT_THAT(mknod(fifo.c_str(), S_IFIFO | S_IRUSR | S_IWUSR, 0),
              SyscallSucceeds());

  EXPECT_THAT(open(fifo.c_str(), O_WRONLY), SyscallFailsWithErrno(EINTR));
  EXPECT_THAT(open(fifo.c_str(), O_RDONLY), SyscallFailsWithErrno(EINTR));
}

// A blocking open must return once the other end has been opened, even if the
// other end has already closed again. An open gets stuck only if the other end
// comes and goes at just the wrong moment, so this test can pass by luck.
TEST(FifoTest, OpenReturnsAfterPeerCloses) {
  const TempPath there(NewTempAbsPath());
  const TempPath back(NewTempAbsPath());
  ASSERT_THAT(mkfifo(there.path().c_str(), 0600), SyscallSucceeds());
  ASSERT_THAT(mkfifo(back.path().c_str(), 0600), SyscallSucceeds());

  // Two threads meet at one FIFO and then at the other, so every open has
  // exactly one peer.
  constexpr int kRounds = 30000;
  const absl::Time deadline = absl::Now() + absl::Seconds(5);
  const DisableSave ds;  // Too many syscalls, and saving interrupts opens.
  // Decided by one thread, so that both run the same number of rounds.
  std::atomic<int> last_round = kRounds;
  auto open_and_close = [](const TempPath& fifo, int flags) {
    const int fd = open(fifo.path().c_str(), flags);
    TEST_PCHECK(fd >= 0);
    TEST_PCHECK(close(fd) == 0);
  };
  std::atomic<int> rounds = 0;
  // Either thread can be the one that is stuck, so wait for both.
  std::atomic<int> running = 2;
  absl::Notification done;
  auto finish = [&] {
    if (--running == 0) {
      done.Notify();
    }
  };
  ScopedThread first([&] {
    for (int i = 0; i < last_round; ++i) {
      if (absl::Now() > deadline) {
        last_round = i + 1;
      }
      open_and_close(there, O_WRONLY);
      open_and_close(back, O_RDONLY);
      ++rounds;
    }
    finish();
  });
  ScopedThread second([&] {
    for (int i = 0; i < last_round; ++i) {
      open_and_close(there, O_RDONLY);
      open_and_close(back, O_WRONLY);
    }
    finish();
  });

  int last = -1;
  while (!done.WaitForNotificationWithTimeout(absl::Seconds(5))) {
    const int now = rounds;
    if (now != last) {
      last = now;
      continue;
    }
    ADD_FAILURE() << "an open is stuck after " << now << " rounds";
    // Hold both ends of both FIFOs open, so that the threads can finish.
    const FileDescriptor rescue_there =
        ASSERT_NO_ERRNO_AND_VALUE(Open(there.path(), O_RDWR));
    const FileDescriptor rescue_back =
        ASSERT_NO_ERRNO_AND_VALUE(Open(back.path(), O_RDWR));
    done.WaitForNotification();
    break;
  }
}

// Interrupts a blocking open with the given flags just as a nonblocking open of
// the other end arrives. If the two met, both must succeed. Otherwise one end
// would be left with nobody at the other.
void CheckOpenInterruptedByPeer(int flags) {
  const TempPath fifo(NewTempAbsPath());
  ASSERT_THAT(mkfifo(fifo.path().c_str(), 0600), SyscallSucceeds());

  struct sigaction sa = {};
  sa.sa_sigaction = TestSigHandler;
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);
  const auto scoped_sigaction =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR1, sa));
  const auto scoped_sigmask =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSignalMask(SIG_UNBLOCK, SIGUSR1));

  constexpr int kRounds = 10000;
  const DisableSave ds;  // Too many syscalls, and saving interrupts opens.
  // Two threads that take turns are very slow if they must share a CPU.
  const absl::Time deadline = absl::Now() + absl::Seconds(5);
  std::atomic<int> started = 0;
  std::atomic<int> finished = 0;
  std::atomic<bool> stop = false;
  std::atomic<bool> opened = false;
  std::atomic<pid_t> tid = 0;
  ScopedThread opener([&] {
    tid = gettid();
    for (int i = 1;; ++i) {
      // Stay alive until the last signal has been sent.
      while (started < i) {
        if (stop) {
          return;
        }
        sched_yield();
      }
      const int fd = open(fifo.path().c_str(), flags);
      opened = fd >= 0;
      if (fd >= 0) {
        TEST_PCHECK(close(fd) == 0);
      } else {
        TEST_PCHECK(errno == EINTR);
      }
      finished = i;
    }
  });
  while (tid == 0) {
    sched_yield();
  }

  const bool peer_writes = flags == O_RDONLY;
  int met_peer = 0;
  int met_alone = 0;
  for (int i = 1; i <= kRounds && absl::Now() < deadline; ++i) {
    started = i;
    // Vary when the signal and the peer arrive.
    const absl::Time arrival = absl::Now() + absl::Microseconds(i % 100);
    while (absl::Now() < arrival) {
    }
    // Usually the signal comes first, and mostly wins the race. In every tenth
    // round the peer comes first, so that the two ends do meet.
    const bool peer_first = i % 10 == 1;
    if (!peer_first) {
      TEST_PCHECK(tgkill(getpid(), tid, SIGUSR1) == 0);
    }
    const int peer_flags = (peer_writes ? O_WRONLY : O_RDONLY) | O_NONBLOCK;
    int peer = open(fifo.path().c_str(), peer_flags);
    // Stop if a late signal from the last round has already ended the open.
    while (peer_first && peer < 0 && errno == ENXIO && finished < i) {
      sched_yield();
      peer = open(fifo.path().c_str(), peer_flags);
    }
    TEST_PCHECK(peer >= 0 || (peer_writes && errno == ENXIO));
    if (peer_first) {
      TEST_PCHECK(tgkill(getpid(), tid, SIGUSR1) == 0);
    }
    // The signal may have come too early to interrupt the open. Repeat it, but
    // slowly: a flood of signals would keep the opener from running.
    absl::Time retry = absl::Now() + absl::Microseconds(200);
    while (finished < i) {
      sched_yield();
      if (absl::Now() > retry) {
        TEST_PCHECK(tgkill(getpid(), tid, SIGUSR1) == 0);
        retry = absl::Now() + absl::Microseconds(200);
      }
    }
    // A writer's open fails unless it met a reader. A reader's open always
    // succeeds, but it reports a hangup only if it met a writer.
    bool met = peer >= 0;
    if (!peer_writes) {
      struct pollfd pfd = {peer, POLLIN, 0};
      TEST_PCHECK(poll(&pfd, 1, 0) >= 0);
      met = pfd.revents & POLLHUP;
    }
    if (met != opened) {
      ++met_alone;
    } else if (met) {
      ++met_peer;
    }
    if (peer >= 0) {
      TEST_PCHECK(close(peer) == 0);
    }
  }
  stop = true;
  EXPECT_EQ(met_alone, 0) << "opens that disagree about having met, out of "
                          << started;
  EXPECT_GT(met_peer, 0) << "the two ends never met";
}

TEST(FifoTest, ReadOpenInterruptedByPeer) {
  CheckOpenInterruptedByPeer(O_RDONLY);
}

TEST(FifoTest, WriteOpenInterruptedByPeer) {
  CheckOpenInterruptedByPeer(O_WRONLY);
}

// A nonblocking writer that finds no reader has not opened anything, so a
// watcher must not see it close. This can go wrong only if the last reader
// leaves in the middle of the open, so this test can pass by luck.
TEST(FifoTest, FailedWriteOpenSendsNoCloseEvent) {
  const TempPath fifo(NewTempAbsPath());
  ASSERT_THAT(mkfifo(fifo.path().c_str(), 0600), SyscallSucceeds());
  // gVisor's overlayfs never reports that a FIFO was closed.
  SKIP_IF(IsRunningOnGvisor() &&
          ASSERT_NO_ERRNO_AND_VALUE(IsOverlayfs(fifo.path())));
  int inotify_fd;
  ASSERT_THAT(inotify_fd = inotify_init1(IN_NONBLOCK), SyscallSucceeds());
  const FileDescriptor inotify(inotify_fd);
  ASSERT_THAT(
      inotify_add_watch(inotify.get(), fifo.path().c_str(), IN_CLOSE_WRITE),
      SyscallSucceeds());

  // Check that the watch works.
  struct inotify_event event;
  ASSERT_NO_ERRNO_AND_VALUE(Open(fifo.path(), O_RDWR)).reset();
  ASSERT_THAT(read(inotify.get(), &event, sizeof(event)),
              SyscallSucceedsWithValue(sizeof(event)));

  const DisableSave ds;  // Too many syscalls.
  std::atomic<bool> stop = false;
  ScopedThread reader([&] {
    while (!stop) {
      const int fd = open(fifo.path().c_str(), O_RDONLY | O_NONBLOCK);
      TEST_PCHECK(fd >= 0);
      TEST_PCHECK(close(fd) == 0);
    }
  });

  constexpr int kRounds = 100000;
  const absl::Time deadline = absl::Now() + absl::Seconds(5);
  int failed = 0;
  int wrong_events = 0;
  for (int i = 0; i < kRounds && absl::Now() < deadline; ++i) {
    const int fd = open(fifo.path().c_str(), O_WRONLY | O_NONBLOCK);
    if (fd >= 0) {
      TEST_PCHECK(close(fd) == 0);
    } else {
      TEST_PCHECK(errno == ENXIO);
      ++failed;
    }
    // Read every round, so that each event is matched to its own open.
    const bool closed = read(inotify.get(), &event, sizeof(event)) > 0;
    TEST_PCHECK(closed || errno == EAGAIN);
    if (closed && fd < 0) {
      ++wrong_events;
    }
  }
  stop = true;
  EXPECT_EQ(wrong_events, 0) << "out of " << failed << " opens that failed";
}

TEST(FifoTest, FifoOpenRDWR) {
  const std::string fifo = NewTempAbsPath();
  ASSERT_THAT(mknod(fifo.c_str(), S_IFIFO | S_IRUSR | S_IWUSR, 0),
              SyscallSucceeds());

  struct stat st;
  ASSERT_THAT(stat(fifo.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISFIFO(st.st_mode));

  std::string msg = "some std::string";
  std::vector<char> buf(msg.length() + 1);

  FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(OpenRetryEINTR(fifo.c_str(), O_RDWR));
  EXPECT_THAT(WriteFd(fd.get(), msg.c_str(), msg.length()),
              SyscallSucceedsWithValue(msg.length()));
  EXPECT_THAT(ReadFd(fd.get(), buf.data(), msg.length()),
              SyscallSucceedsWithValue(msg.length()));
  EXPECT_EQ(msg, std::string(buf.data()));
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
