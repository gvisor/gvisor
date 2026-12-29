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

#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <unwind.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdlib>

#include "gtest/gtest.h"
#include "absl/debugging/symbolize.h"
#include "absl/flags/flag.h"
#include "absl/flags/parse.h"
#include "benchmark/benchmark.h"
#include "test/util/logging.h"
#include "test/util/thread_util.h"

extern bool FLAGS_gtest_list_tests;
namespace benchmark {
extern bool FLAGS_benchmark_list_tests;
}

namespace gvisor {
namespace testing {

namespace {

// PrintStacks and the functions that it calls do not allocate memory, because
// they can interrupt a thread that holds the lock of the allocator. They are
// not fully async-signal-safe: the unwinder takes the lock of the dynamic
// loader, and can deadlock if a thread is interrupted while it holds that lock.
// That only loses stacks, because the test runner then kills the test.

template <typename... Args>
void PrintLine(const char* format, Args... args) {
  char line[1024];
  const int n = snprintf(line, sizeof(line), format, args...);
  // One write per line, because processes print at the same time. Nothing can
  // be done about an error here.
  (void)!write(STDERR_FILENO, line, std::min<size_t>(n, sizeof(line) - 1));
}

_Unwind_Reason_Code PrintFrame(struct _Unwind_Context* context, void*) {
  int before_instruction = 0;
  const uintptr_t pc = _Unwind_GetIPInfo(context, &before_instruction);
  // A return address can be the start of the next function.
  const uintptr_t symbol_pc = before_instruction ? pc : pc - 1;
  char symbol[512];
  const bool found = absl::Symbolize(reinterpret_cast<void*>(symbol_pc), symbol,
                                     sizeof(symbol));
  PrintLine("[thread %d] %#lx %s\n", gettid(), pc, found ? symbol : "?");
  return _URC_NO_REASON;
}

// Sends sig to all other threads of this process.
void SignalOtherThreads(int sig) {
  const int fd = open("/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) {
    PrintLine("Cannot list the threads: errno %d\n", errno);
    return;
  }
  // opendir allocates memory.
  alignas(struct dirent64) char buf[1024];
  while (true) {
    const long n = syscall(SYS_getdents64, fd, buf, sizeof(buf));
    if (n < 0) {
      PrintLine("Cannot list all threads: errno %d\n", errno);
      break;
    }
    if (n == 0) {
      break;
    }
    for (long offset = 0; offset < n;) {
      const auto* entry =
          reinterpret_cast<const struct dirent64*>(buf + offset);
      offset += entry->d_reclen;
      const pid_t tid = atoi(entry->d_name);  // 0 for "." and "..".
      if (tid != 0 && tid != gettid()) {
        PrintLine("Signaling thread %d\n", tid);
        if (syscall(SYS_tgkill, getpid(), tid, sig) < 0) {
          PrintLine("Cannot signal thread %d: errno %d\n", tid, errno);
        }
      }
    }
  }
  close(fd);
}

// Prints the stack of this thread and, if the signal was sent to the process,
// makes all other threads do the same. A thread that blocks the signal prints
// nothing.
void PrintStacks(int sig, siginfo_t* info, void*) {
  const int saved_errno = errno;
  if (info->si_code != SI_TKILL) {
    PrintLine("Stacks of process %d:\n", getpid());
    SignalOtherThreads(sig);
  }
  // Keep the lines of each stack together. A thread cannot wait for itself,
  // because the signal is blocked while this handler runs.
  static std::atomic_flag printing = ATOMIC_FLAG_INIT;
  while (printing.test_and_set(std::memory_order_acquire)) {
    sched_yield();
  }
  _Unwind_Backtrace(PrintFrame, nullptr);
  printing.clear(std::memory_order_release);
  errno = saved_errno;
}

}  // namespace

void SetupGvisorDeathTest() {}

void TestInit(int* argc, char*** argv) {
  ::testing::InitGoogleTest(argc, *argv);
  benchmark::Initialize(argc, *argv);
  ::absl::ParseCommandLine(*argc, *argv);

  // Always mask SIGPIPE as it's common and tests aren't expected to handle it.
  struct sigaction sa = {};
  sa.sa_handler = SIG_IGN;
  TEST_CHECK(sigaction(SIGPIPE, &sa, nullptr) == 0);

  // The test runner sends SIGURG to a test that timed out: in gVisor to all
  // processes of the container, and natively to the process group of the test,
  // which children can leave. Processes without this handler, such as other
  // programs that a test runs, ignore the signal by default.
  struct sigaction print_stacks = {};
  print_stacks.sa_sigaction = PrintStacks;
  print_stacks.sa_flags = SA_SIGINFO | SA_RESTART;
  TEST_CHECK(sigaction(SIGURG, &print_stacks, nullptr) == 0);
}

int RunAllTests() {
  if (::testing::FLAGS_gtest_list_tests) {
    return RUN_ALL_TESTS();
  }
  if (::benchmark::FLAGS_benchmark_list_tests) {
    benchmark::RunSpecifiedBenchmarks();
    return 0;
  }

  // Run selected tests & benchmarks.
  int rc = RUN_ALL_TESTS();
  benchmark::RunSpecifiedBenchmarks();
  return rc;
}

}  // namespace testing
}  // namespace gvisor
