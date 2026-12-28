// Copyright 2022 The gVisor Authors.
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

#include <asm-generic/errno-base.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <future>  // NOLINT: std::promise
#include <numeric>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/synchronization/notification.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/logging.h"
#include "test/util/posix_error.h"
#include "test/util/proc_util.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

// This file contains tests specific to connecting to host UDS managed outside
// the sandbox / test.
//
// A set of utility sockets will be created externally in $TEST_UDS_TREE and
// $TEST_UDS_ATTACH_TREE for these tests to interact with.

namespace gvisor {
namespace testing {

namespace {

struct ProtocolSocket {
  int protocol;
  std::string name;
};

// Parameter is pipe/UDS root dir.
using HostPipeTest = ::testing::TestWithParam<std::string>;

TEST_P(HostPipeTest, Read) {
  const std::string env = GetParam();

  const char* val = getenv(env.c_str());
  ASSERT_NE(val, nullptr);
  const std::string root(val);

  const std::string path = JoinPath(root, "in");
  FileDescriptor reader = ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY));

  char lastValue = 0;
  ssize_t length = 0;
  while (length < 1024 * 1024) {
    char buf[1024];

    ssize_t read = ReadFd(reader.get(), buf, sizeof(buf));
    ASSERT_THAT(read, SyscallSucceeds());
    for (uint i = 0; i < read; ++i) {
      ASSERT_EQ(static_cast<char>(lastValue + i), buf[i]);
    }
    lastValue += read;
    length += read;
  }
}

TEST_P(HostPipeTest, Write) {
  const std::string env = GetParam();

  const char* val = getenv(env.c_str());
  ASSERT_NE(val, nullptr);
  const std::string root(val);

  const std::string path = JoinPath(root, "out");
  FileDescriptor writer = ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_WRONLY));

  char lastValue = 0;
  ssize_t length = 0;
  while (length < 1024 * 1024) {
    char buf[1024];
    for (unsigned int i = 0; i < sizeof(buf); ++i) {
      buf[i] = i + lastValue;
    }

    ASSERT_THAT(WriteFd(writer.get(), buf, sizeof(buf)),
                SyscallSucceedsWithValue(sizeof(buf)));
    lastValue += sizeof(buf);
    length += sizeof(buf);
  }
}

// More than the default pipe buffer, which is 16 pages: 64 KiB with 4 KiB
// pages and 1 MiB with 64 KiB pages.
constexpr size_t kMoreThanPipeBuffer = 2 << 20;

TEST_P(HostPipeTest, WriteLargerThanPipeBuffer) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "out");
  FileDescriptor writer = ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_WRONLY));

  // The host reader checks that the bytes count up from 0. The write is
  // larger than the pipe buffer, so it must wait for the reader and still
  // write all of it.
  std::vector<char> buf(kMoreThanPipeBuffer);
  for (size_t i = 0; i < buf.size(); ++i) {
    buf[i] = static_cast<char>(i);
  }
  EXPECT_THAT(write(writer.get(), buf.data(), buf.size()),
              SyscallSucceedsWithValue(buf.size()));
}

// Runs f in a new thread, and calls poke with the thread's TID every 100 ms
// until f returns. A call that never returns makes the test hang until the
// test runner's timeout.
void RunPoking(const std::function<void()>& f,
               const std::function<void(pid_t)>& poke) {
  std::promise<pid_t> tid_promise;
  absl::Notification done;
  ScopedThread thread([&] {
    tid_promise.set_value(gettid());
    f();
    done.Notify();
  });
  const pid_t tid = tid_promise.get_future().get();
  while (!done.WaitForNotificationWithTimeout(absl::Milliseconds(100))) {
    poke(tid);
  }
}

// Returns whether thread tid of this process is in an interruptible sleep.
bool InInterruptibleSleep(pid_t tid) {
  const PosixErrorOr<char> state = ProcTaskState(getpid(), tid);
  if (!state.ok() && state.error().errno_value() == ESRCH) {
    return false;
  }
  return TEST_CHECK_NO_ERRNO_AND_VALUE(state) == 'S';
}

std::atomic<int> sigusr1_count;

// Sends SIGUSR1 to thread tid. A signal that arrives before the thread blocks
// only runs the handler, so a caller sends it until the call returns.
void SignalThread(pid_t tid) {
  // The thread can exit between the caller's check and tgkill.
  EXPECT_THAT(tgkill(getpid(), tid, SIGUSR1),
              AnyOf(SyscallSucceeds(), SyscallFailsWithErrno(ESRCH)));
}

// Installs a SIGUSR1 handler with flags sa_flags. The handler increments
// sigusr1_count.
PosixErrorOr<Cleanup> HandleSIGUSR1(int sa_flags) {
  sigusr1_count = 0;
  return ScopedSigaction(SIGUSR1, +[](int) { sigusr1_count++; }, sa_flags);
}

// Installs a SIGUSR1 handler without SA_RESTART, so that the signal makes a
// blocking call fail with EINTR, or return what it has done so far.
PosixErrorOr<Cleanup> InterruptOnSIGUSR1() { return HandleSIGUSR1(0); }

// Waits until the child ends, reaps it, and stores its status.
void WaitForChild(pid_t child, int* status) {
  EXPECT_THAT(RetryEINTR(waitpid)(child, status, 0),
              SyscallSucceedsWithValue(child));
}

// Forks a child that runs f, which must block on the FIFO, and sends it
// SIGKILL. Expects the child to die, as on Linux.
void ExpectSigkillEndsChild(const std::function<void()>& f) {
  const pid_t child = fork();
  if (child == 0) {
    f();
    _exit(0);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  // The call in f is the only one that can put the child to sleep. Kill and
  // reap the child even if the wait fails.
  EXPECT_NO_ERRNO(WaitUntilInterruptibleSleep(child, child));
  ASSERT_THAT(kill(child, SIGKILL), SyscallSucceeds());

  int status = 0;
  WaitForChild(child, &status);
  EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL)
      << "status " << status;
}

// Writes to fd, a non-blocking FD for a FIFO that nothing reads, until the
// pipe is full.
void FillPipe(int fd) {
  std::vector<char> buf(kMoreThanPipeBuffer);
  EXPECT_THAT(write(fd, buf.data(), buf.size()), SyscallSucceeds());
  EXPECT_THAT(write(fd, buf.data(), 1), SyscallFailsWithErrno(EAGAIN));
}

// Opens path for writing once a reader waits in open(2): Linux fails with
// ENXIO before that, so a poke tries again until it succeeds. Returns the
// writer, or std::nullopt if the open fails with ENXIO.
//
// A poke must abort the test on other errors: nothing else can wake the reader.
PosixErrorOr<std::optional<FileDescriptor>> TryOpenWriter(
    const std::string& path) {
  PosixErrorOr<FileDescriptor> w = Open(path, O_WRONLY | O_NONBLOCK);
  if (w.ok()) {
    return std::optional(std::move(w).ValueOrDie());
  }
  if (w.error().errno_value() == ENXIO) {
    return std::optional<FileDescriptor>();
  }
  return w.error();
}

TEST_P(HostPipeTest, NonblockingReadOpenWithoutWriter) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");

  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY | O_NONBLOCK));
  char c;
  EXPECT_THAT(read(fd.get(), &c, 1), SyscallSucceedsWithValue(0));
}

TEST_P(HostPipeTest, BlockingReadOpenInterruptedBySignal) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");
  const auto restore_sigaction =
      ASSERT_NO_ERRNO_AND_VALUE(InterruptOnSIGUSR1());

  RunPoking(
      [&] {
        EXPECT_THAT(Open(path, O_RDONLY), PosixErrorIs(EINTR, ::testing::_));
      },
      SignalThread);
}

TEST_P(HostPipeTest, BlockingReadOpenReturnsWhenWriterOpens) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");

  // Keep the writer open until the open returns.
  std::optional<FileDescriptor> writer;
  RunPoking([&] { EXPECT_NO_ERRNO(Open(path, O_RDONLY)); },
            [&](pid_t) {
              if (!writer.has_value()) {
                writer = TEST_CHECK_NO_ERRNO_AND_VALUE(TryOpenWriter(path));
              }
            });
}

TEST_P(HostPipeTest, BlockingReadOpenReturnsWhenWriterComesAndGoes) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");

  // A writer opens the FIFO and closes it at once, without writing, while the
  // reader waits in open(2). The open must return. Then poll sees POLLHUP and
  // a read sees EOF.
  //
  // The writer opens only while the reader is in an interruptible sleep in
  // open(2), which is how a thread waits there for a peer. Linux fails the
  // writer's open with ENXIO before that. In runsc, the reader sleeps only
  // after it opened its own host FD, which then shows the writer's close.
  // Exactly one writer opens, so a reader that misses it hangs the test.
  std::atomic<bool> in_open{false};
  bool opened = false;
  RunPoking(
      [&] {
        in_open = true;
        PosixErrorOr<FileDescriptor> reader = Open(path, O_RDONLY);
        in_open = false;
        const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(std::move(reader));
        // The writer can still be open when open(2) returns, so wait for
        // POLLHUP.
        struct pollfd pfd = {.fd = fd.get(), .events = POLLIN};
        EXPECT_THAT(poll(&pfd, 1, kInfiniteTimeout),
                    SyscallSucceedsWithValue(1));
        EXPECT_EQ(pfd.revents, POLLHUP);
        char c;
        EXPECT_THAT(read(fd.get(), &c, 1), SyscallSucceedsWithValue(0));
      },
      [&](pid_t tid) {
        if (opened || !in_open || !InInterruptibleSleep(tid)) {
          return;
        }
        opened = TEST_CHECK_NO_ERRNO_AND_VALUE(TryOpenWriter(path)).has_value();
      });
  EXPECT_TRUE(opened) << "no writer opened while the reader slept in open(2)";
}

TEST_P(HostPipeTest, BlockingReadOpenIgnoresWriterThatLeftBeforeOpen) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");
  const auto restore_sigaction =
      ASSERT_NO_ERRNO_AND_VALUE(InterruptOnSIGUSR1());

  // While a reader holds the FIFO open, a writer opens and closes it, without
  // writing. A blocking open for reading that starts after that must wait for
  // a writer, until the signal interrupts it.
  const FileDescriptor reader =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY | O_NONBLOCK));
  ASSERT_NO_ERRNO(Open(path, O_WRONLY | O_NONBLOCK));
  RunPoking(
      [&] {
        EXPECT_THAT(Open(path, O_RDONLY), PosixErrorIs(EINTR, ::testing::_));
      },
      SignalThread);
}

TEST_P(HostPipeTest, BlockingReadOpenRestartsAfterSignalWithSaRestart) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");
  const auto restore_sigaction =
      ASSERT_NO_ERRNO_AND_VALUE(HandleSIGUSR1(SA_RESTART));

  // Signal the reader, each time a poke finds it in an interruptible sleep in
  // open(2), until the handler has run kSignals times. Then open a writer.
  // With SA_RESTART, the open must go on after each handler and return the FD.
  constexpr int kSignals = 3;
  std::atomic<bool> in_open{false};
  std::optional<FileDescriptor> writer;
  RunPoking(
      [&] {
        in_open = true;
        EXPECT_NO_ERRNO(Open(path, O_RDONLY));
        in_open = false;
      },
      [&](pid_t tid) {
        if (!in_open || !InInterruptibleSleep(tid)) {
          return;
        }
        if (sigusr1_count < kSignals) {
          SignalThread(tid);
        } else if (!writer.has_value()) {
          writer = TEST_CHECK_NO_ERRNO_AND_VALUE(TryOpenWriter(path));
        }
      });
  EXPECT_GE(sigusr1_count, kSignals);
  EXPECT_TRUE(writer.has_value())
      << "no writer opened while the reader slept in open(2)";
}

TEST_P(HostPipeTest, BlockingReadOpenRestartsAfterStopAndContinue) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");

  // A child waits in open(O_RDONLY). SIGSTOP and SIGCONT must not end the
  // open: it returns the FD once a writer opens.
  const pid_t child = fork();
  if (child == 0) {
    TEST_PCHECK(open(path.c_str(), O_RDONLY) >= 0);
    _exit(0);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  auto kill_child = Cleanup([&] {
    EXPECT_THAT(kill(child, SIGKILL), SyscallSucceeds());
    EXPECT_THAT(RetryEINTR(waitpid)(child, nullptr, 0),
                SyscallSucceedsWithValue(child));
  });
  // The open is the only call that can put the child to sleep.
  ASSERT_NO_ERRNO(WaitUntilInterruptibleSleep(child, child));

  int status = 0;
  ASSERT_THAT(kill(child, SIGSTOP), SyscallSucceeds());
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, WUNTRACED),
              SyscallSucceedsWithValue(child));
  if (!WIFSTOPPED(status)) {
    // The child ended, and waitpid has reaped it.
    kill_child.Release();
    FAIL() << "status " << status;
  }
  ASSERT_THAT(kill(child, SIGCONT), SyscallSucceeds());
  // The child must go back to sleep in open(2).
  ASSERT_NO_ERRNO(WaitUntilInterruptibleSleep(child, child));

  // Open a writer, and keep it open until the child exits. The child must not
  // exit before that: its open(2) needs a writer.
  std::optional<FileDescriptor> writer;
  while (true) {
    writer = ASSERT_NO_ERRNO_AND_VALUE(TryOpenWriter(path));
    if (writer.has_value()) {
      break;
    }
    const pid_t reaped = waitpid(child, &status, WNOHANG);
    ASSERT_THAT(reaped, SyscallSucceeds());
    if (reaped == child) {
      kill_child.Release();
      FAIL() << "open(2) returned without a writer: status " << status;
    }
    absl::SleepFor(absl::Milliseconds(100));
  }
  kill_child.Release();
  WaitForChild(child, &status);
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << "status " << status;
}

TEST_P(HostPipeTest, BlockingReadOpenGetsDataOfEarlyWriter) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");

  // A writer opens the FIFO, writes one byte and closes it, as soon as it
  // can: Linux fails its open with ENXIO until a reader exists, but runsc may
  // let it open first. The reader's blocking open must still return and get
  // the byte.
  bool wrote = false;
  const auto write_byte = [&] {
    if (wrote) {
      return;
    }
    const std::optional<FileDescriptor> w =
        TEST_CHECK_NO_ERRNO_AND_VALUE(TryOpenWriter(path));
    if (!w.has_value()) {
      return;
    }
    EXPECT_THAT(write(w->get(), "x", 1), SyscallSucceedsWithValue(1));
    wrote = true;
  };
  write_byte();
  RunPoking(
      [&] {
        const FileDescriptor fd =
            ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY));
        char c = 0;
        EXPECT_THAT(read(fd.get(), &c, 1), SyscallSucceedsWithValue(1));
        EXPECT_EQ(c, 'x');
        EXPECT_THAT(read(fd.get(), &c, 1), SyscallSucceedsWithValue(0));
      },
      [&](pid_t) { write_byte(); });
}

TEST_P(HostPipeTest, SigkillEndsBlockingReadOpen) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");
  ExpectSigkillEndsChild(
      [&] { TEST_PCHECK(open(path.c_str(), O_RDONLY) >= 0); });
}

TEST_P(HostPipeTest, SigkillEndsBlockingRead) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDWR));
  ExpectSigkillEndsChild([&] {
    char c;
    TEST_PCHECK(read(fd.get(), &c, 1) >= 0);
  });
}

TEST_P(HostPipeTest, SigkillEndsBlockingWrite) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDWR | O_NONBLOCK));
  ASSERT_NO_FATAL_FAILURE(FillPipe(fd.get()));
  ASSERT_THAT(fcntl(fd.get(), F_SETFL, 0), SyscallSucceeds());
  ExpectSigkillEndsChild([&] {
    char c = 0;
    TEST_PCHECK(write(fd.get(), &c, 1) >= 0);
  });
}

TEST_P(HostPipeTest, NonblockingReadWithoutData) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDWR | O_NONBLOCK));

  char c;
  EXPECT_THAT(read(fd.get(), &c, 1), SyscallFailsWithErrno(EAGAIN));
}

TEST_P(HostPipeTest, BlockingReadInterruptedBySignal) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDWR));
  const auto restore_sigaction =
      ASSERT_NO_ERRNO_AND_VALUE(InterruptOnSIGUSR1());

  RunPoking(
      [&] {
        char c;
        EXPECT_THAT(read(fd.get(), &c, 1), SyscallFailsWithErrno(EINTR));
      },
      SignalThread);
}

TEST_P(HostPipeTest, NonblockingWriteLargerThanPipeBuffer) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDWR | O_NONBLOCK));

  // Nothing reads the FIFO, so the write fills the pipe and returns the
  // number of bytes that fit.
  std::vector<char> buf(kMoreThanPipeBuffer);
  const ssize_t n = write(fd.get(), buf.data(), buf.size());
  EXPECT_THAT(n, SyscallSucceeds());
  EXPECT_LT(n, static_cast<ssize_t>(buf.size()));
}

TEST_P(HostPipeTest, PollReader) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");

  const FileDescriptor reader =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY | O_NONBLOCK));

  // No writer has opened the FIFO yet.
  struct pollfd pfd = {.fd = reader.get(), .events = POLLIN};
  EXPECT_THAT(poll(&pfd, 1, 100), SyscallSucceedsWithValue(0));

  // A writer writes one byte and closes.
  {
    const FileDescriptor writer =
        ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_WRONLY | O_NONBLOCK));
    ASSERT_THAT(write(writer.get(), "x", 1), SyscallSucceedsWithValue(1));
  }
  pfd.revents = 0;
  EXPECT_THAT(poll(&pfd, 1, kInfiniteTimeout), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLIN | POLLHUP);
  char c;
  EXPECT_THAT(read(reader.get(), &c, 1), SyscallSucceedsWithValue(1));
  EXPECT_THAT(read(reader.get(), &c, 1), SyscallSucceedsWithValue(0));
  pfd.revents = 0;
  EXPECT_THAT(poll(&pfd, 1, kInfiniteTimeout), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLHUP);
}

TEST_P(HostPipeTest, NonblockingReadWithoutDataAfterSetfl) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDWR));
  ASSERT_THAT(fcntl(fd.get(), F_SETFL, O_NONBLOCK), SyscallSucceeds());

  char c;
  EXPECT_THAT(read(fd.get(), &c, 1), SyscallFailsWithErrno(EAGAIN));
}

TEST_P(HostPipeTest, BlockingWriteToFullPipeInterruptedBySignal) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDWR | O_NONBLOCK));
  const auto restore_sigaction =
      ASSERT_NO_ERRNO_AND_VALUE(InterruptOnSIGUSR1());

  ASSERT_NO_FATAL_FAILURE(FillPipe(fd.get()));
  ASSERT_THAT(fcntl(fd.get(), F_SETFL, 0), SyscallSucceeds());

  RunPoking(
      [&] {
        char c = 0;
        EXPECT_THAT(write(fd.get(), &c, 1), SyscallFailsWithErrno(EINTR));
      },
      SignalThread);
}

TEST_P(HostPipeTest, BlockingWriteLargerThanPipeBufferInterruptedBySignal) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDWR));
  const auto restore_sigaction =
      ASSERT_NO_ERRNO_AND_VALUE(InterruptOnSIGUSR1());

  // Nothing reads the FIFO, so the write fills the pipe and waits. The
  // signal makes it return the number of bytes that fit.
  std::vector<char> buf(kMoreThanPipeBuffer);
  RunPoking(
      [&] {
        const ssize_t n = write(fd.get(), buf.data(), buf.size());
        EXPECT_GT(sigusr1_count, 0) << "write() returned before the signal";
        EXPECT_THAT(n, SyscallSucceeds());
        EXPECT_LT(n, static_cast<ssize_t>(buf.size()));
      },
      SignalThread);
}

TEST_P(HostPipeTest, WriteLargerThanPipeBufferToReaderInSandbox) {
  const char* val = getenv(GetParam().c_str());
  ASSERT_NE(val, nullptr);
  const std::string path = JoinPath(val, "idle");

  const FileDescriptor reader =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDONLY | O_NONBLOCK));
  ASSERT_THAT(fcntl(reader.get(), F_SETFL, 0), SyscallSucceeds());
  FileDescriptor writer = ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_WRONLY));

  // Each word holds its own index, so a lost, repeated or reordered chunk
  // shows up in what the reader gets.
  std::vector<uint32_t> out(kMoreThanPipeBuffer / sizeof(uint32_t));
  std::iota(out.begin(), out.end(), 0);
  std::vector<uint32_t> in(out.size());
  const size_t size = out.size() * sizeof(uint32_t);
  ScopedThread read_all([&] {
    char* const buf = reinterpret_cast<char*>(in.data());
    size_t done = 0;
    while (done < size) {
      const ssize_t n = read(reader.get(), buf + done, size - done);
      if (n <= 0) {
        EXPECT_THAT(n, SyscallSucceeds());
        break;
      }
      done += n;
    }
    EXPECT_EQ(done, size);
  });
  // Write in four iovecs, so that a short write can end inside any of them.
  char* const data = reinterpret_cast<char*>(out.data());
  struct iovec iov[4];
  for (int i = 0; i < 4; ++i) {
    iov[i] = {.iov_base = data + i * size / 4, .iov_len = size / 4};
  }
  EXPECT_THAT(writev(writer.get(), iov, 4), SyscallSucceedsWithValue(size));
  // Close the write end, so that the reader sees EOF if the write was short.
  writer.reset();
  read_all.Join();
  EXPECT_TRUE(in == out) << "the reader got different bytes";
}

INSTANTIATE_TEST_SUITE_P(Paths, HostPipeTest,
                         // Test access via standard path and attach point.
                         ::testing::Values("TEST_FIFO_TREE",
                                           "TEST_FIFO_ATTACH_TREE"));

}  // namespace

}  // namespace testing
}  // namespace gvisor
