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

#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <memory>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/synchronization/barrier.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "benchmark/benchmark.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/memory_util.h"
#include "test/util/platform_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {
namespace {

// Test that a thread that never yields to the OS does not prevent other threads
// from running.
TEST(ConcurrencyTest, SingleProcessMultithreaded) {
  std::atomic<int> a(0);

  ScopedThread t([&a]() {
    while (!a.load()) {
    }
  });

  absl::SleepFor(absl::Seconds(1));

  // We are still able to execute code in this thread. The other hasn't
  // permanently hung execution in both threads.
  a.store(1);
}

// Test that multiple threads in this process continue to execute in parallel,
// even if an unrelated second process is spawned. Regression test for
// b/32119508.
TEST(ConcurrencyTest, MultiProcessMultithreaded) {
  // In PID 1, start TIDs 1 and 2, and put both to sleep.
  //
  // Start PID 3, which spins for 5 seconds, then exits.
  //
  // TIDs 1 and 2 wake and attempt to Activate, which cannot occur until PID 3
  // exits.
  //
  // Both TIDs 1 and 2 should be woken. If they are not both woken, the test
  // hangs.
  //
  // This is all fundamentally racy. If we are failing to wake all threads, the
  // expectation is that this test becomes flaky, rather than consistently
  // failing.
  //
  // If additional background threads fail to block, we may never schedule the
  // child, at which point this test effectively becomes
  // MultiProcessConcurrency. That's not expected to occur.

  std::atomic<int> a(0);
  ScopedThread t([&a]() {
    // Block so that PID 3 can execute and we can wait on its exit.
    absl::SleepFor(absl::Seconds(1));
    while (!a.load()) {
    }
  });

  pid_t child_pid = fork();
  if (child_pid == 0) {
    struct timespec now;
    TEST_CHECK(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    // Busy wait without making any blocking syscalls.
    auto end = now.tv_sec + 5;
    while (now.tv_sec < end) {
      TEST_CHECK(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    }
    _exit(0);
  }
  ASSERT_THAT(child_pid, SyscallSucceeds());

  absl::SleepFor(absl::Seconds(1));

  // If only TID 1 is woken, thread.Join will hang.
  // If only TID 2 is woken, both will hang.
  a.store(1);
  t.Join();

  int status = 0;
  EXPECT_THAT(RetryEINTR(waitpid)(child_pid, &status, 0), SyscallSucceeds());
  EXPECT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

// Test that multiple processes can execute concurrently, even if one process
// never yields.
TEST(ConcurrencyTest, MultiProcessConcurrency) {
  SKIP_IF(PlatformSupportMultiProcess() == PlatformSupport::NotSupported);

  pid_t child_pid = fork();
  if (child_pid == 0) {
    while (true) {
      int x = 0;
      benchmark::DoNotOptimize(x);  // Don't optimize this loop away.
    }
  }
  ASSERT_THAT(child_pid, SyscallSucceeds());

  absl::SleepFor(absl::Seconds(5));

  // We are still able to execute code in this process. The other hasn't
  // permanently hung execution in both processes.
  ASSERT_THAT(kill(child_pid, SIGKILL), SyscallSucceeds());
  int status = 0;

  ASSERT_THAT(RetryEINTR(waitpid)(child_pid, &status, 0), SyscallSucceeds());
  ASSERT_TRUE(WIFSIGNALED(status));
  ASSERT_EQ(WTERMSIG(status), SIGKILL);
}

void CpuRelax() {
#if defined(__x86_64__)
  __asm__ __volatile__("pause" ::: "memory");
#elif defined(__aarch64__)
  __asm__ __volatile__("yield" ::: "memory");
#endif
}

std::atomic<int> sigusr1_count(0);
static_assert(std::atomic<int>::is_always_lock_free,
              "signal handler requires lock-free atomic");

void SigUsr1Handler(int sig) {
  sigusr1_count.fetch_add(1, std::memory_order_relaxed);
}

// ScopedSpinners starts count threads that spin in userspace until destroyed.
class ScopedSpinners {
 public:
  explicit ScopedSpinners(int count) : ready_(count + 1) {
    threads_.reserve(count);
    for (int i = 0; i < count; ++i) {
      threads_.push_back(std::make_unique<ScopedThread>([this]() {
        ready_.Block();
        while (!stop_.load(std::memory_order_relaxed)) {
          CpuRelax();
        }
      }));
    }
    // Wait until all spinner threads have been scheduled and are spinning.
    ready_.Block();
  }

  ScopedSpinners(const ScopedSpinners&) = delete;
  ScopedSpinners& operator=(const ScopedSpinners&) = delete;

  ~ScopedSpinners() {
    stop_.store(true, std::memory_order_release);
    for (auto& t : threads_) {
      t->Join();
    }
  }

 private:
  absl::Barrier ready_;
  std::atomic<bool> stop_{false};
  std::vector<std::unique_ptr<ScopedThread>> threads_;
};

// Test that heavily oversubscribed threads spinning on a user-space barrier
// without issuing syscalls do not starve the remaining threads from reaching
// the barrier.
TEST(ConcurrencyTest, OversubscribedSpinBarrier) {
  const DisableSave ds;  // Too many threads.
  SKIP_IF(GvisorPlatform() == Platform::kSlimVM);

  const int ncpus = NumCPUs();
  ASSERT_GT(ncpus, 0);
  // Exceed KVM's 3 * GOMAXPROCS user vCPU budget while staying bounded on very
  // large native hosts.
  const int num_threads = std::clamp(ncpus * 4, 16, 256);
  constexpr int kRounds = 3;

  absl::Barrier start(num_threads);
  std::atomic<int> arrived(0);
  std::atomic<int> phase(0);

  std::vector<std::unique_ptr<ScopedThread>> threads;
  threads.reserve(num_threads);
  for (int i = 0; i < num_threads; ++i) {
    threads.push_back(std::make_unique<ScopedThread>([&]() {
      // Wait for all threads to be created so spinning cannot starve thread
      // creation under tight CPU quotas.
      start.Block();
      for (int r = 0; r < kRounds; ++r) {
        int count = arrived.fetch_add(1, std::memory_order_acq_rel) + 1;
        if (count == num_threads) {
          arrived.store(0, std::memory_order_release);
          phase.store(r + 1, std::memory_order_release);
        } else {
          while (phase.load(std::memory_order_acquire) == r) {
            CpuRelax();
          }
        }
      }
    }));
  }
  for (auto& t : threads) {
    t->Join();
  }
}

// Test that blocking threads communicating via pipes continue to make steady
// progress while oversubscribed user-space spinning threads saturate all CPUs.
TEST(ConcurrencyTest, BlockingPingPongUnderSpinContention) {
  const DisableSave ds;  // Too many threads.
  SKIP_IF(GvisorPlatform() == Platform::kSlimVM);

  const int ncpus = NumCPUs();
  ASSERT_GT(ncpus, 0);
  const int num_spinners = std::clamp(ncpus * 3 + 4, 12, 200);
  constexpr int kPingPongRounds = 100;

  int a_to_b[2];
  int b_to_a[2];
  ASSERT_THAT(pipe(a_to_b), SyscallSucceeds());
  FileDescriptor a_to_b_r(a_to_b[0]);
  FileDescriptor a_to_b_w(a_to_b[1]);
  ASSERT_THAT(pipe(b_to_a), SyscallSucceeds());
  FileDescriptor b_to_a_r(b_to_a[0]);
  FileDescriptor b_to_a_w(b_to_a[1]);

  ScopedSpinners spinners(num_spinners);

  ScopedThread responder([&]() {
    auto close_responder_pipes = Cleanup([&]() {
      a_to_b_r.reset();
      b_to_a_w.reset();
    });
    char c = 0;
    for (int i = 0; i < kPingPongRounds; ++i) {
      ssize_t n = RetryEINTR(read)(a_to_b_r.get(), &c, 1);
      if (n == 0) {
        return;
      }
      ASSERT_THAT(n, SyscallSucceedsWithValue(1));
      ASSERT_THAT(RetryEINTR(write)(b_to_a_w.get(), &c, 1),
                  SyscallSucceedsWithValue(1));
    }
  });
  // Close only a_to_b_w on exit so responder observes EOF instead of SIGPIPE.
  auto close_write_on_exit = Cleanup([&]() { a_to_b_w.reset(); });

  char c = 'x';
  for (int i = 0; i < kPingPongRounds; ++i) {
    ASSERT_THAT(RetryEINTR(write)(a_to_b_w.get(), &c, 1),
                SyscallSucceedsWithValue(1));
    ASSERT_THAT(RetryEINTR(read)(b_to_a_r.get(), &c, 1),
                SyscallSucceedsWithValue(1));
  }
  responder.Join();
}

// Test that signals are delivered promptly to a contended thread while
// oversubscribed spinners saturate all CPUs.
TEST(ConcurrencyTest, SignalInterruptsContendedThread) {
  const DisableSave ds;  // Too many threads.
  SKIP_IF(GvisorPlatform() == Platform::kSlimVM);

  const int ncpus = NumCPUs();
  ASSERT_GT(ncpus, 0);
  const int num_spinners = std::clamp(ncpus * 3 + 4, 12, 200);
  constexpr int kSignals = 10;

  sigusr1_count.store(0, std::memory_order_relaxed);
  struct sigaction sa = {};
  sa.sa_handler = SigUsr1Handler;
  auto sig_cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR1, sa));

  ScopedSpinners spinners(num_spinners);

  absl::Barrier target_ready(2);
  std::atomic<pid_t> target_tid(0);
  std::atomic<bool> stop_target(false);
  ScopedThread target([&]() {
    target_tid.store(gettid(), std::memory_order_release);
    target_ready.Block();
    while (!stop_target.load(std::memory_order_acquire)) {
      CpuRelax();
    }
  });
  auto stop_target_cleanup = Cleanup([&]() {
    stop_target.store(true, std::memory_order_release);
    target.Join();
  });

  target_ready.Block();
  const pid_t pid = getpid();
  const pid_t tid = target_tid.load(std::memory_order_acquire);
  for (int i = 1; i <= kSignals; ++i) {
    ASSERT_THAT(tgkill(pid, tid, SIGUSR1), SyscallSucceeds());
    while (sigusr1_count.load(std::memory_order_relaxed) < i) {
      absl::SleepFor(absl::Milliseconds(1));
    }
  }
}

// Test that sched_yield continues making progress for multiple threads under
// oversubscribed user-space spinning.
TEST(ConcurrencyTest, SchedYieldUnderSpinContention) {
  const DisableSave ds;  // Too many threads.
  SKIP_IF(GvisorPlatform() == Platform::kSlimVM);

  const int ncpus = NumCPUs();
  ASSERT_GT(ncpus, 0);
  const int num_spinners = std::clamp(ncpus * 3 + 4, 12, 200);
  constexpr int kYields = 50;

  ScopedSpinners spinners(num_spinners);

  ScopedThread yielder([&]() {
    for (int i = 0; i < kYields; ++i) {
      ASSERT_THAT(sched_yield(), SyscallSucceeds());
    }
  });
  for (int i = 0; i < kYields; ++i) {
    ASSERT_THAT(sched_yield(), SyscallSucceeds());
  }
  yielder.Join();
}

// Test that memory mapping, protection updates, and unmapping continue to make
// steady progress while oversubscribed user-space spinners saturate all CPUs.
TEST(ConcurrencyTest, MemoryMappingUnderSpinContention) {
  const DisableSave ds;  // Too many threads.
  SKIP_IF(GvisorPlatform() == Platform::kSlimVM);

  const int ncpus = NumCPUs();
  ASSERT_GT(ncpus, 0);
  const int num_spinners = std::clamp(ncpus * 3 + 4, 12, 200);
  constexpr int kIterations = 32;

  ScopedSpinners spinners(num_spinners);

  for (int i = 0; i < kIterations; ++i) {
    auto mapping = ASSERT_NO_ERRNO_AND_VALUE(
        MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
    volatile char* p = static_cast<volatile char*>(mapping.ptr());
    *p = static_cast<char>(i);
    ASSERT_THAT(mprotect(mapping.ptr(), kPageSize, PROT_READ),
                SyscallSucceeds());
    EXPECT_EQ(*p, static_cast<char>(i));
  }
}

// Test that pipe communication across processes continues to make steady
// progress while separate child processes saturate CPUs with spinning threads.
TEST(ConcurrencyTest, MultiProcessOversubscribedSpinning) {
  const DisableSave ds;  // Too many threads.
  SKIP_IF(PlatformSupportMultiProcess() == PlatformSupport::NotSupported);
  SKIP_IF(GvisorPlatform() == Platform::kSlimVM);

  const int ncpus = NumCPUs();
  ASSERT_GT(ncpus, 0);
  constexpr int kSpinnerProcs = 2;
  const int threads_per_proc =
      std::clamp((ncpus * 3 + 5) / kSpinnerProcs, 6, 100);
  constexpr int kPingPongRounds = 50;

  std::vector<pid_t> children;
  auto kill_children = Cleanup([&]() {
    for (pid_t pid : children) {
      kill(pid, SIGKILL);
    }
    for (pid_t pid : children) {
      int status = 0;
      RetryEINTR(waitpid)(pid, &status, 0);
    }
  });

  // Fork spinner processes while this process is still single-threaded so the
  // children can safely spawn threads.
  for (int p = 0; p < kSpinnerProcs; ++p) {
    int ready_pipe[2];
    ASSERT_THAT(pipe(ready_pipe), SyscallSucceeds());
    FileDescriptor ready_r(ready_pipe[0]);
    FileDescriptor ready_w(ready_pipe[1]);

    pid_t pid = fork();
    if (pid == 0) {
      ready_r.reset();
      absl::Barrier ready(threads_per_proc);
      std::vector<std::unique_ptr<ScopedThread>> threads;
      threads.reserve(threads_per_proc - 1);
      for (int i = 0; i < threads_per_proc - 1; ++i) {
        threads.push_back(std::make_unique<ScopedThread>([&]() {
          ready.Block();
          while (true) {
            CpuRelax();
          }
        }));
      }
      ready.Block();
      char b = 'r';
      TEST_CHECK(RetryEINTR(write)(ready_w.get(), &b, 1) == 1);
      while (true) {
        CpuRelax();
      }
    }
    ASSERT_THAT(pid, SyscallSucceeds());
    children.push_back(pid);
    ready_w.reset();
    char b = 0;
    ASSERT_THAT(RetryEINTR(read)(ready_r.get(), &b, 1),
                SyscallSucceedsWithValue(1));
  }

  int a_to_b[2];
  int b_to_a[2];
  ASSERT_THAT(pipe(a_to_b), SyscallSucceeds());
  FileDescriptor a_to_b_r(a_to_b[0]);
  FileDescriptor a_to_b_w(a_to_b[1]);
  ASSERT_THAT(pipe(b_to_a), SyscallSucceeds());
  FileDescriptor b_to_a_r(b_to_a[0]);
  FileDescriptor b_to_a_w(b_to_a[1]);

  pid_t responder_pid = fork();
  if (responder_pid == 0) {
    a_to_b_w.reset();
    b_to_a_r.reset();
    char c = 0;
    for (int i = 0; i < kPingPongRounds; ++i) {
      TEST_CHECK(RetryEINTR(read)(a_to_b_r.get(), &c, 1) == 1);
      TEST_CHECK(RetryEINTR(write)(b_to_a_w.get(), &c, 1) == 1);
    }
    _exit(0);
  }
  ASSERT_THAT(responder_pid, SyscallSucceeds());
  a_to_b_r.reset();
  b_to_a_w.reset();
  auto reap_responder = Cleanup([&]() {
    a_to_b_w.reset();
    b_to_a_r.reset();
    if (responder_pid > 0) {
      kill(responder_pid, SIGKILL);
      int status = 0;
      RetryEINTR(waitpid)(responder_pid, &status, 0);
    }
  });

  char c = 'p';
  for (int i = 0; i < kPingPongRounds; ++i) {
    ASSERT_THAT(RetryEINTR(write)(a_to_b_w.get(), &c, 1),
                SyscallSucceedsWithValue(1));
    ASSERT_THAT(RetryEINTR(read)(b_to_a_r.get(), &c, 1),
                SyscallSucceedsWithValue(1));
  }
  int status = 0;
  ASSERT_THAT(RetryEINTR(waitpid)(responder_pid, &status, 0),
              SyscallSucceedsWithValue(responder_pid));
  responder_pid = -1;
  EXPECT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
