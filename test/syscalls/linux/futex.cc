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

#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <linux/types.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syscall.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_cat.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/logging.h"
#include "test/util/memory_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"
#include "test/util/time_util.h"
#include "test/util/timer_util.h"

namespace gvisor {
namespace testing {

namespace {

// Amount of time we wait for threads doing futex_wait to start running before
// doing futex_wake.
constexpr auto kWaiterStartupDelay = absl::Seconds(3);

// Default timeout for waiters in tests where we expect a futex_wake to be
// ineffective.
constexpr auto kIneffectiveWakeTimeout = absl::Seconds(6);

static_assert(kWaiterStartupDelay < kIneffectiveWakeTimeout,
              "futex_wait will time out before futex_wake is called");

int futex_wait(bool priv, std::atomic<int>* uaddr, int val,
               absl::Duration timeout = absl::InfiniteDuration()) {
  int op = FUTEX_WAIT;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }

  if (timeout == absl::InfiniteDuration()) {
    return RetryEINTR(syscall)(SYS_futex, uaddr, op, val, nullptr);
  }

  // FUTEX_WAIT doesn't adjust the timeout if it returns EINTR, so we have to do
  // so.
  while (true) {
    auto const timeout_ts = absl::ToTimespec(timeout);
    MonotonicTimer timer;
    timer.Start();
    int const ret = syscall(SYS_futex, uaddr, op, val, &timeout_ts);
    if (ret != -1 || errno != EINTR) {
      return ret;
    }
    timeout = std::max(timeout - timer.Duration(), absl::ZeroDuration());
  }
}

// The waiter must publish its TID immediately before entering FUTEX_WAIT,
// which is then the only blocking call that can put it to sleep.
bool WaitUntilFutexWait(const std::atomic<pid_t>& waiter_tid,
                        absl::Time deadline) {
  while (absl::Now() < deadline) {
    if (pid_t tid = waiter_tid.load(); tid != 0) {
      auto contents =
          GetContents(absl::StrCat("/proc/self/task/", tid, "/stat"));
      if (contents.ok()) {
        const std::string& stat = contents.ValueOrDie();
        const size_t end = stat.rfind(')');
        if (end != std::string::npos && end + 2 < stat.size() &&
            stat[end + 2] == 'S') {
          return true;
        }
      }
    }
    sched_yield();
  }
  return false;
}

int futex_wait_bitset(bool priv, std::atomic<int>* uaddr, int val, int bitset,
                      absl::Time deadline = absl::InfiniteFuture()) {
  int op = FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }

  auto const deadline_ts = absl::ToTimespec(deadline);
  return RetryEINTR(syscall)(
      SYS_futex, uaddr, op, val,
      deadline == absl::InfiniteFuture() ? nullptr : &deadline_ts, nullptr,
      bitset);
}

int futex_wake(bool priv, std::atomic<int>* uaddr, int count) {
  int op = FUTEX_WAKE;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }
  return syscall(SYS_futex, uaddr, op, count);
}

int futex_wake_bitset(bool priv, std::atomic<int>* uaddr, int count,
                      int bitset) {
  int op = FUTEX_WAKE_BITSET;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }
  return syscall(SYS_futex, uaddr, op, count, nullptr, nullptr, bitset);
}

int futex_wake_op(bool priv, std::atomic<int>* uaddr1, std::atomic<int>* uaddr2,
                  int nwake1, int nwake2, uint32_t sub_op) {
  int op = FUTEX_WAKE_OP;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }
  return syscall(SYS_futex, uaddr1, op, nwake1, nwake2, uaddr2, sub_op);
}

// Retries until a waiter is woken, so sub_op must not change *uaddr2.
int futex_wake_op_until_woken(bool priv, std::atomic<int>* uaddr1,
                              std::atomic<int>* uaddr2, uint32_t sub_op) {
  absl::Time const deadline = absl::Now() + kIneffectiveWakeTimeout;
  int ret;
  do {
    ret = futex_wake_op(priv, uaddr1, uaddr2, 0, 1, sub_op);
    if (ret != 0) {
      return ret;
    }
    absl::SleepFor(absl::Milliseconds(10));
  } while (absl::Now() < deadline);
  return ret;
}

int futex_lock_pi(bool priv, std::atomic<int>* uaddr) {
  int op = FUTEX_LOCK_PI;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }
  int zero = 0;
  if (uaddr->compare_exchange_strong(zero, gettid())) {
    return 0;
  }
  return RetryEINTR(syscall)(SYS_futex, uaddr, op, nullptr, nullptr);
}

int futex_trylock_pi(bool priv, std::atomic<int>* uaddr) {
  int op = FUTEX_TRYLOCK_PI;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }
  int zero = 0;
  if (uaddr->compare_exchange_strong(zero, gettid())) {
    return 0;
  }
  return RetryEINTR(syscall)(SYS_futex, uaddr, op, nullptr, nullptr);
}

int futex_unlock_pi(bool priv, std::atomic<int>* uaddr) {
  int op = FUTEX_UNLOCK_PI;
  if (priv) {
    op |= FUTEX_PRIVATE_FLAG;
  }
  int tid = gettid();
  if (uaddr->compare_exchange_strong(tid, 0)) {
    return 0;
  }
  return RetryEINTR(syscall)(SYS_futex, uaddr, op, nullptr, nullptr);
}

// Waits until the thread that publishes its tid in tid is sleeping. The thread
// must publish its tid immediately before it enters a blocking syscall, so
// that no other wait can be observed. Returns false if the thread is not
// sleeping within 5 seconds.
bool WaitForThreadToSleep(const std::atomic<pid_t>& tid) {
  const absl::Time deadline = absl::Now() + absl::Seconds(5);
  while (absl::Now() < deadline) {
    const pid_t published = tid.load();
    if (published != 0) {
      const auto contents =
          GetContents(absl::StrCat("/proc/self/task/", published, "/stat"));
      if (contents.ok()) {
        const std::string& stat = contents.ValueOrDie();
        const size_t end = stat.rfind(')');
        // The state character follows the comm field, which is in
        // parentheses and can contain spaces and parentheses.
        if (end != std::string::npos && end + 2 < stat.size() &&
            stat[end + 2] == 'S') {
          return true;
        }
      }
    }
    sched_yield();
  }
  return false;
}

// Waits until time. The wait sleeps, then spins during the last millisecond so
// that the wake-up latency of the sleep does not delay the return.
void SleepUntilPrecisely(absl::Time time) {
  absl::SleepFor(time - absl::Now() - absl::Milliseconds(1));
  while (absl::Now() < time) {
  }
}

// RacingSignal sends sig to tid from a separate thread when Release is called.
// The signal is then in flight while the caller continues, so that it can race
// with an operation that the caller starts at the same time.
class RacingSignal {
 public:
  RacingSignal(pid_t pid, pid_t tid, int sig)
      : pid_(pid), tid_(tid), sig_(sig), thread_([this] {
          ready_.store(true);
          while (!go_.load()) {
          }
          tgkill(pid_, tid_, sig_);
        }) {
    // Return only when the sending thread is about to wait for go_.
    while (!ready_.load()) {
      sched_yield();
    }
  }

  // Requests the signal. The sending thread enters the kernel when it
  // observes the request.
  void Release() { go_.store(true); }

 private:
  const pid_t pid_;
  const pid_t tid_;
  const int sig_;
  std::atomic<bool> ready_ = false;
  std::atomic<bool> go_ = false;
  ScopedThread thread_;
};

// Fixture for futex tests parameterized by whether to use private or shared
// futexes.
class PrivateAndSharedFutexTest : public ::testing::TestWithParam<bool> {
 protected:
  bool IsPrivate() const { return GetParam(); }
  int PrivateFlag() const { return IsPrivate() ? FUTEX_PRIVATE_FLAG : 0; }
};

// FUTEX_WAIT with 0 timeout does not block.
TEST_P(PrivateAndSharedFutexTest, Wait_ZeroTimeout) {
  struct timespec timeout = {};

  // Don't use the futex_wait helper because it adjusts timeout.
  int a = 1;
  EXPECT_THAT(syscall(SYS_futex, &a, FUTEX_WAIT | PrivateFlag(), a, &timeout),
              SyscallFailsWithErrno(ETIMEDOUT));
}

TEST_P(PrivateAndSharedFutexTest, Wait_Timeout) {
  std::atomic<int> a(1);

  MonotonicTimer timer;
  timer.Start();
  constexpr absl::Duration kTimeout = absl::Seconds(1);
  EXPECT_THAT(futex_wait(IsPrivate(), &a, a, kTimeout),
              SyscallFailsWithErrno(ETIMEDOUT));
  EXPECT_GE(timer.Duration(), kTimeout);
}

TEST_P(PrivateAndSharedFutexTest, Wait_BitsetTimeout) {
  std::atomic<int> a(1);

  MonotonicTimer timer;
  timer.Start();
  constexpr absl::Duration kTimeout = absl::Seconds(1);
  EXPECT_THAT(
      futex_wait_bitset(IsPrivate(), &a, a, 0xffffffff, absl::Now() + kTimeout),
      SyscallFailsWithErrno(ETIMEDOUT));
  EXPECT_GE(timer.Duration(), kTimeout);
}

TEST_P(PrivateAndSharedFutexTest, WaitBitset_NegativeTimeout) {
  std::atomic<int> a(1);

  MonotonicTimer timer;
  timer.Start();
  EXPECT_THAT(futex_wait_bitset(IsPrivate(), &a, a, 0xffffffff,
                                absl::Now() - absl::Seconds(1)),
              SyscallFailsWithErrno(ETIMEDOUT));
}

TEST_P(PrivateAndSharedFutexTest, Wait_WrongVal) {
  std::atomic<int> a(1);
  EXPECT_THAT(futex_wait(IsPrivate(), &a, a + 1),
              SyscallFailsWithErrno(EAGAIN));
}

TEST_P(PrivateAndSharedFutexTest, Wait_ZeroBitset) {
  std::atomic<int> a(1);
  EXPECT_THAT(futex_wait_bitset(IsPrivate(), &a, a, 0),
              SyscallFailsWithErrno(EINVAL));
}

TEST_P(PrivateAndSharedFutexTest, RequeueCountsWaiters) {
  const bool priv = IsPrivate();
  const int flags = PrivateFlag();
  std::atomic<int> src = 0, dst = 0;
  std::atomic<pid_t> tids[] = {0, 0};
  auto wait = [&](int i) {
    tids[i].store(gettid());
    const int ret = futex_wait(priv, &src, 0, absl::Seconds(10));
    EXPECT_THAT(ret, SyscallSucceeds());
  };
  ScopedThread first([&] { wait(0); });
  ScopedThread second([&] { wait(1); });

  // A save can restart a waiter on src, even after we move it to dst. Keep
  // both waiters queued from the readiness checks through the final wake.
  DisableSave ds;
  const absl::Time deadline = absl::Now() + absl::Seconds(5);
  for (const auto& tid : tids) {
    ASSERT_TRUE(WaitUntilFutexWait(tid, deadline));
  }
  // Requeueing onto the original word must count each waiter only once.
  EXPECT_THAT(syscall(SYS_futex, &src, FUTEX_REQUEUE | flags, 0, 7, &src),
              SyscallSucceedsWithValue(2));
  // Both the waiter that wakes and the waiter that moves are counted.
  EXPECT_THAT(
      syscall(SYS_futex, &src, FUTEX_CMP_REQUEUE | flags, 1, 7, &dst, 0),
      SyscallSucceedsWithValue(2));
  EXPECT_THAT(futex_wake(priv, &src, 2), SyscallSucceedsWithValue(0));
  EXPECT_THAT(futex_wake(priv, &dst, 2), SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, Wake1) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  // Prevent save/restore from interrupting futex_wait, which will cause it to
  // return EAGAIN instead of the expected result if futex_wait is restarted
  // after we change the value of a below.
  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &a, kInitialValue),
                SyscallSucceedsWithValue(0));
  });
  absl::SleepFor(kWaiterStartupDelay);

  // Change a so that if futex_wake happens before futex_wait, the latter
  // returns EAGAIN instead of hanging the test.
  a.fetch_add(1);
  EXPECT_THAT(futex_wake(IsPrivate(), &a, 1), SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, Wake0) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  // Prevent save/restore from interrupting futex_wait, which will cause it to
  // return EAGAIN instead of the expected result if futex_wait is restarted
  // after we change the value of a below.
  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &a, kInitialValue),
                SyscallSucceedsWithValue(0));
  });
  absl::SleepFor(kWaiterStartupDelay);

  // Change a so that if futex_wake happens before futex_wait, the latter
  // returns EAGAIN instead of hanging the test.
  a.fetch_add(1);
  // The Linux kernel wakes one waiter even if val is 0 or negative.
  EXPECT_THAT(futex_wake(IsPrivate(), &a, 0), SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, WakeAll) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  DisableSave ds;
  constexpr int kThreads = 5;
  std::vector<std::unique_ptr<ScopedThread>> threads;
  threads.reserve(kThreads);
  for (int i = 0; i < kThreads; i++) {
    threads.push_back(std::make_unique<ScopedThread>([&] {
      EXPECT_THAT(futex_wait(IsPrivate(), &a, kInitialValue),
                  SyscallSucceeds());
    }));
  }
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  EXPECT_THAT(futex_wake(IsPrivate(), &a, kThreads),
              SyscallSucceedsWithValue(kThreads));
}

TEST_P(PrivateAndSharedFutexTest, WakeSome) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  DisableSave ds;
  constexpr int kThreads = 5;
  constexpr int kWokenThreads = 3;
  static_assert(kWokenThreads < kThreads,
                "can't wake more threads than are created");
  std::vector<std::unique_ptr<ScopedThread>> threads;
  threads.reserve(kThreads);
  std::vector<int> rets;
  rets.reserve(kThreads);
  std::vector<int> errs;
  errs.reserve(kThreads);
  for (int i = 0; i < kThreads; i++) {
    rets.push_back(-1);
    errs.push_back(0);
  }
  for (int i = 0; i < kThreads; i++) {
    threads.push_back(std::make_unique<ScopedThread>([&, i] {
      rets[i] =
          futex_wait(IsPrivate(), &a, kInitialValue, kIneffectiveWakeTimeout);
      errs[i] = errno;
    }));
  }
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  EXPECT_THAT(futex_wake(IsPrivate(), &a, kWokenThreads),
              SyscallSucceedsWithValue(kWokenThreads));

  int woken = 0;
  int timedout = 0;
  for (int i = 0; i < kThreads; i++) {
    threads[i]->Join();
    if (rets[i] == 0) {
      woken++;
    } else if (errs[i] == ETIMEDOUT) {
      timedout++;
    } else {
      ADD_FAILURE() << " thread " << i << ": returned " << rets[i] << ", errno "
                    << errs[i];
    }
  }
  EXPECT_EQ(woken, kWokenThreads);
  EXPECT_EQ(timedout, kThreads - kWokenThreads);
}

TEST_P(PrivateAndSharedFutexTest, WaitBitset_Wake) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait_bitset(IsPrivate(), &a, kInitialValue, 0b01001000),
                SyscallSucceeds());
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  EXPECT_THAT(futex_wake(IsPrivate(), &a, 1), SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, Wait_WakeBitset) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &a, kInitialValue), SyscallSucceeds());
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  EXPECT_THAT(futex_wake_bitset(IsPrivate(), &a, 1, 0b01001000),
              SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, WaitBitset_WakeBitsetMatch) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  constexpr int kBitset = 0b01001000;

  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait_bitset(IsPrivate(), &a, kInitialValue, kBitset),
                SyscallSucceeds());
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  EXPECT_THAT(futex_wake_bitset(IsPrivate(), &a, 1, kBitset),
              SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, WaitBitset_WakeBitsetNoMatch) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  constexpr int kWaitBitset = 0b01000001;
  constexpr int kWakeBitset = 0b00101000;
  static_assert((kWaitBitset & kWakeBitset) == 0,
                "futex_wake_bitset will wake waiter");

  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait_bitset(IsPrivate(), &a, kInitialValue, kWaitBitset,
                                  absl::Now() + kIneffectiveWakeTimeout),
                SyscallFailsWithErrno(ETIMEDOUT));
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  EXPECT_THAT(futex_wake_bitset(IsPrivate(), &a, 1, kWakeBitset),
              SyscallSucceedsWithValue(0));
}

TEST_P(PrivateAndSharedFutexTest, WakeOpCondSuccess) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);
  std::atomic<int> b(kInitialValue);

  DisableSave ds;
  ScopedThread thread_a([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &a, kInitialValue), SyscallSucceeds());
  });
  ScopedThread thread_b([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &b, kInitialValue), SyscallSucceeds());
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  b.fetch_add(1);
  // This futex_wake_op should:
  // - Wake 1 waiter on a unconditionally.
  // - Wake 1 waiter on b if b == kInitialValue + 1, which it is.
  // - Do "b += 1".
  EXPECT_THAT(futex_wake_op(IsPrivate(), &a, &b, 1, 1,
                            FUTEX_OP(FUTEX_OP_ADD, 1, FUTEX_OP_CMP_EQ,
                                     (kInitialValue + 1))),
              SyscallSucceedsWithValue(2));
  EXPECT_EQ(b, kInitialValue + 2);
}

TEST_P(PrivateAndSharedFutexTest, WakeOpCondFailure) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);
  std::atomic<int> b(kInitialValue);

  DisableSave ds;
  ScopedThread thread_a([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &a, kInitialValue), SyscallSucceeds());
  });
  ScopedThread thread_b([&] {
    EXPECT_THAT(
        futex_wait(IsPrivate(), &b, kInitialValue, kIneffectiveWakeTimeout),
        SyscallFailsWithErrno(ETIMEDOUT));
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  b.fetch_add(1);
  // This futex_wake_op should:
  // - Wake 1 waiter on a unconditionally.
  // - Wake 1 waiter on b if b == kInitialValue - 1, which it isn't.
  // - Do "b += 1".
  EXPECT_THAT(futex_wake_op(IsPrivate(), &a, &b, 1, 1,
                            FUTEX_OP(FUTEX_OP_ADD, 1, FUTEX_OP_CMP_EQ,
                                     (kInitialValue - 1))),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(b, kInitialValue + 2);
}

TEST_P(PrivateAndSharedFutexTest, WakeOpCondNegativeCmparg) {
  constexpr int kValue = -1;
  std::atomic<int> a(0);
  std::atomic<int> b(kValue);

  DisableSave ds;
  ScopedThread thread_b([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &b, kValue, kIneffectiveWakeTimeout),
                SyscallSucceeds());
  });

  EXPECT_THAT(
      futex_wake_op_until_woken(IsPrivate(), &a, &b,
                                FUTEX_OP(FUTEX_OP_ADD, 0, FUTEX_OP_CMP_EQ, -1)),
      SyscallSucceedsWithValue(1));
  EXPECT_EQ(b, kValue);
}

TEST_P(PrivateAndSharedFutexTest, WakeOpCondSignedCompare) {
  constexpr int kValue = static_cast<int>(0x80000001);
  std::atomic<int> a(0);
  std::atomic<int> b(kValue);

  DisableSave ds;
  ScopedThread thread_b([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), &b, kValue, kIneffectiveWakeTimeout),
                SyscallSucceeds());
  });

  EXPECT_THAT(
      futex_wake_op_until_woken(
          IsPrivate(), &a, &b,
          FUTEX_OP(FUTEX_OP_OR | FUTEX_OP_OPARG_SHIFT, 31, FUTEX_OP_CMP_LT, 0)),
      SyscallSucceedsWithValue(1));
  EXPECT_EQ(b, kValue);
}

TEST_P(PrivateAndSharedFutexTest, NoWakeInterprocessPrivateAnon) {
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  auto const ptr = static_cast<std::atomic<int>*>(mapping.ptr());
  constexpr int kInitialValue = 1;
  ptr->store(kInitialValue);

  DisableSave ds;
  pid_t const child_pid = fork();
  if (child_pid == 0) {
    TEST_PCHECK(futex_wait(IsPrivate(), ptr, kInitialValue,
                           kIneffectiveWakeTimeout) == -1 &&
                errno == ETIMEDOUT);
    _exit(0);
  }
  ASSERT_THAT(child_pid, SyscallSucceeds());
  absl::SleepFor(kWaiterStartupDelay);

  EXPECT_THAT(futex_wake(IsPrivate(), ptr, 1), SyscallSucceedsWithValue(0));

  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child_pid, &status, 0),
              SyscallSucceedsWithValue(child_pid));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << " status " << status;
}

TEST_P(PrivateAndSharedFutexTest, WakeAfterCOWBreak) {
  // Use a futex on a non-stack mapping so we can be sure that the child process
  // below isn't the one that breaks copy-on-write.
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE));
  auto const ptr = static_cast<std::atomic<int>*>(mapping.ptr());
  constexpr int kInitialValue = 1;
  ptr->store(kInitialValue);

  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(futex_wait(IsPrivate(), ptr, kInitialValue), SyscallSucceeds());
  });
  absl::SleepFor(kWaiterStartupDelay);

  pid_t const child_pid = fork();
  if (child_pid == 0) {
    // Wait to be killed by the parent.
    while (true) pause();
  }
  ASSERT_THAT(child_pid, SyscallSucceeds());
  auto cleanup_child = Cleanup([&] {
    EXPECT_THAT(kill(child_pid, SIGKILL), SyscallSucceeds());
    int status;
    ASSERT_THAT(RetryEINTR(waitpid)(child_pid, &status, 0),
                SyscallSucceedsWithValue(child_pid));
    EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL)
        << " status " << status;
  });

  // In addition to preventing a late futex_wait from sleeping, this breaks
  // copy-on-write on the mapped page.
  ptr->fetch_add(1);
  EXPECT_THAT(futex_wake(IsPrivate(), ptr, 1), SyscallSucceedsWithValue(1));
}

TEST_P(PrivateAndSharedFutexTest, WakeWrongKind) {
  constexpr int kInitialValue = 1;
  std::atomic<int> a(kInitialValue);

  DisableSave ds;
  ScopedThread thread([&] {
    EXPECT_THAT(
        futex_wait(IsPrivate(), &a, kInitialValue, kIneffectiveWakeTimeout),
        SyscallFailsWithErrno(ETIMEDOUT));
  });
  absl::SleepFor(kWaiterStartupDelay);

  a.fetch_add(1);
  // The value of priv passed to futex_wake is the opposite of that passed to
  // the futex_waiter; we expect this not to wake the waiter.
  EXPECT_THAT(futex_wake(!IsPrivate(), &a, 1), SyscallSucceedsWithValue(0));
}

// Number of waiter attempts per signal delay or wakeup offset in the wakeup
// race tests.
constexpr int kWakeRaceIterations = 10;

// Timeout of the waiters in the wakeup race tests that use a timeout.
constexpr absl::Duration kRaceTimeout = absl::Milliseconds(2);

// Offsets after the nominal expiry of kRaceTimeout at which a wakeup is
// issued, so that some wakeups land while a waiter is timing out.
const std::vector<absl::Duration> kWakeRaceOffsets = {
    absl::ZeroDuration(),    absl::Microseconds(15),  absl::Microseconds(30),
    absl::Microseconds(45),  absl::Microseconds(60),  absl::Microseconds(80),
    absl::Microseconds(100), absl::Microseconds(130), absl::Microseconds(170),
    absl::Microseconds(220), absl::Microseconds(300), absl::Microseconds(450)};

// Delays between the request for a signal and the wakeup that must race with
// it, so that some signals interrupt a waiter while a wakeup is in flight.
const std::vector<absl::Duration> kSignalRaceDelays = {
    absl::ZeroDuration(),   absl::Microseconds(5),  absl::Microseconds(10),
    absl::Microseconds(15), absl::Microseconds(20), absl::Microseconds(30),
    absl::Microseconds(45), absl::Microseconds(60)};

// A wakeup that FUTEX_WAKE counts must be reported by FUTEX_WAIT, even when a
// signal interrupts the same wait.
TEST_P(PrivateAndSharedFutexTest, Wait_WakeRacesSignal) {
  DisableSave ds;

  // A handler without SA_RESTART makes an interrupted FUTEX_WAIT return
  // EINTR.
  struct sigaction sa = {};
  sigfillset(&sa.sa_mask);
  sa.sa_handler = +[](int) {};
  const auto handler_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR1, sa));
  const pid_t pid = getpid();

  for (const absl::Duration delay : kSignalRaceDelays) {
    for (int i = 0; i < kWakeRaceIterations; i++) {
      std::atomic<int> a(0);
      std::atomic<pid_t> waiter_tid(0);
      int ret = 0;
      int wait_errno = 0;
      // The timeout only ends the wait if its wakeup is lost.
      const struct timespec timeout = absl::ToTimespec(kIneffectiveWakeTimeout);
      ScopedThread waiter([&] {
        waiter_tid.store(gettid());
        ret = syscall(SYS_futex, &a, FUTEX_WAIT | PrivateFlag(), 0, &timeout);
        wait_errno = errno;
      });
      ASSERT_TRUE(WaitForThreadToSleep(waiter_tid));

      a.fetch_add(1);
      RacingSignal signal(pid, waiter_tid.load(), SIGUSR1);
      const absl::Time released = absl::Now();
      signal.Release();
      while (absl::Now() < released + delay) {
      }
      const int woken = futex_wake(IsPrivate(), &a, 1);
      const int wake_errno = errno;
      waiter.Join();

      if (woken == 1) {
        EXPECT_EQ(ret, 0) << "FUTEX_WAKE at signal delay " << delay
                          << " counted the waiter, but FUTEX_WAIT returned "
                             "errno "
                          << wait_errno;
      } else {
        EXPECT_EQ(woken, 0)
            << "FUTEX_WAKE at signal delay " << delay << " returned " << woken
            << " with errno " << wake_errno;
        EXPECT_TRUE(ret == -1 && wait_errno == EINTR)
            << "FUTEX_WAKE at signal delay " << delay
            << " found no waiter, but FUTEX_WAIT returned " << ret
            << " with errno " << wait_errno;
      }
    }
  }
}

// A wakeup that FUTEX_WAKE counts must be reported by FUTEX_WAIT, even when
// the timeout of the same wait expires.
TEST_P(PrivateAndSharedFutexTest, Wait_WakeRacesTimeout) {
  DisableSave ds;

  for (const absl::Duration offset : kWakeRaceOffsets) {
    for (int i = 0; i < kWakeRaceIterations; i++) {
      std::atomic<int> a(0);
      std::atomic<int64_t> start_nanos(0);
      int ret = 0;
      int wait_errno = 0;
      ScopedThread waiter([&] {
        start_nanos.store(absl::ToUnixNanos(absl::Now()));
        const struct timespec timeout = absl::ToTimespec(kRaceTimeout);
        ret = syscall(SYS_futex, &a, FUTEX_WAIT | PrivateFlag(), 0, &timeout);
        wait_errno = errno;
      });

      while (start_nanos.load() == 0) {
        sched_yield();
      }
      SleepUntilPrecisely(absl::FromUnixNanos(start_nanos.load()) +
                          kRaceTimeout + offset);
      // The futex word is not changed, so that a waiter that has not yet
      // entered FUTEX_WAIT times out instead of returning EAGAIN.
      const int woken = futex_wake(IsPrivate(), &a, 1);
      const int wake_errno = errno;
      waiter.Join();

      if (woken == 1) {
        EXPECT_EQ(ret, 0) << "FUTEX_WAKE at offset " << offset
                          << " counted the waiter, but FUTEX_WAIT returned "
                             "errno "
                          << wait_errno;
      } else {
        EXPECT_EQ(woken, 0) << "FUTEX_WAKE at offset " << offset << " returned "
                            << woken << " with errno " << wake_errno;
        EXPECT_TRUE(ret == -1 && wait_errno == ETIMEDOUT)
            << "FUTEX_WAKE at offset " << offset
            << " found no waiter, but FUTEX_WAIT returned " << ret
            << " with errno " << wait_errno;
      }
    }
  }
}

// A wakeup that FUTEX_WAKE_BITSET counts must be reported by
// FUTEX_WAIT_BITSET, even when the absolute timeout of the same wait
// expires. FUTEX_WAIT_BITSET takes an absolute CLOCK_MONOTONIC deadline
// when FUTEX_CLOCK_REALTIME is not set.
TEST_P(PrivateAndSharedFutexTest, WaitBitset_WakeRacesTimeout) {
  DisableSave ds;

  // The wake mask must match the bitmask of the waiter.
  constexpr int kBitset = 0b01001000;

  for (const absl::Duration offset : kWakeRaceOffsets) {
    for (int i = 0; i < kWakeRaceIterations; i++) {
      std::atomic<int> a(0);
      int ret = 0;
      int wait_errno = 0;
      timespec start;
      ASSERT_THAT(clock_gettime(CLOCK_MONOTONIC, &start), SyscallSucceeds());
      const absl::Time start_time = absl::Now();
      const absl::Time start_mono = absl::UnixEpoch() +
                                    absl::Seconds(start.tv_sec) +
                                    absl::Nanoseconds(start.tv_nsec);
      const struct timespec deadline =
          absl::ToTimespec(start_mono + kRaceTimeout);
      const absl::Time wake_time = start_time + kRaceTimeout + offset;
      ScopedThread waiter([&] {
        ret = syscall(SYS_futex, &a, FUTEX_WAIT_BITSET | PrivateFlag(), 0,
                      &deadline, nullptr, kBitset);
        wait_errno = errno;
      });
      SleepUntilPrecisely(wake_time);
      // The futex word is not changed, so that a waiter that has not yet
      // entered FUTEX_WAIT_BITSET times out instead of returning EAGAIN.
      const int woken = futex_wake_bitset(IsPrivate(), &a, 1, kBitset);
      const int wake_errno = errno;
      waiter.Join();

      if (woken == 1) {
        EXPECT_EQ(ret, 0) << "FUTEX_WAKE_BITSET at offset " << offset
                          << " counted the waiter, but FUTEX_WAIT_BITSET "
                             "returned errno "
                          << wait_errno;
      } else {
        EXPECT_EQ(woken, 0)
            << "FUTEX_WAKE_BITSET at offset " << offset << " returned " << woken
            << " with errno " << wake_errno;
        EXPECT_TRUE(ret == -1 && wait_errno == ETIMEDOUT)
            << "FUTEX_WAKE_BITSET at offset " << offset
            << " found no waiter, but FUTEX_WAIT_BITSET returned " << ret
            << " with errno " << wait_errno;
      }
    }
  }
}

// An ownership transfer that FUTEX_UNLOCK_PI completes must be reported by
// FUTEX_LOCK_PI, even when a signal or a timeout interrupts the same wait.
TEST_P(PrivateAndSharedFutexTest, LockPI_WakeRacesSignalOrTimeout) {
  DisableSave ds;

  struct sigaction sa = {};
  sigfillset(&sa.sa_mask);
  sa.sa_handler = +[](int) {};
  const auto handler_cleanup =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR1, sa));
  const pid_t pid = getpid();
  const int owner = gettid();

  // Unlocks the futex race_delay after a signal is requested, if signaled.
  // Otherwise unlocks it race_delay after the nominal expiry of a timeout
  // that interrupts the waiter.
  const auto attempt = [&](bool signaled, absl::Duration race_delay) {
    const absl::Duration timeout =
        signaled ? kIneffectiveWakeTimeout : kRaceTimeout;
    std::atomic<int> a(0);
    ASSERT_THAT(futex_lock_pi(IsPrivate(), &a), SyscallSucceeds());

    std::atomic<pid_t> waiter_tid(0);
    std::atomic<int64_t> start_nanos(0);
    int ret = 0;
    int wait_errno = 0;
    int word = 0;
    int unlock_ret = 0;
    int unlock_errno = 0;
    ScopedThread waiter([&] {
      waiter_tid.store(gettid());
      const int64_t start = absl::ToUnixNanos(absl::Now());
      start_nanos.store(start);
      // FUTEX_LOCK_PI takes an absolute CLOCK_REALTIME timeout.
      const struct timespec deadline =
          absl::ToTimespec(absl::FromUnixNanos(start) + timeout);
      ret = syscall(SYS_futex, &a, FUTEX_LOCK_PI | PrivateFlag(), 0, &deadline,
                    nullptr, 0);
      wait_errno = errno;
      word = a.load();
      if (ret == 0) {
        // The new owner releases the lock through the kernel.
        unlock_ret = syscall(SYS_futex, &a, FUTEX_UNLOCK_PI | PrivateFlag(), 0,
                             nullptr, nullptr, 0);
        unlock_errno = errno;
      }
    });

    // FUTEX_LOCK_PI sets FUTEX_WAITERS before the waiter blocks.
    const int contended = owner | FUTEX_WAITERS;
    const absl::Time queued_by = absl::Now() + absl::Seconds(5);
    while (a.load() != contended && absl::Now() < queued_by) {
      sched_yield();
    }
    ASSERT_EQ(a.load(), contended);

    std::optional<RacingSignal> signal;
    if (signaled) {
      while (waiter_tid.load() == 0 || (a.load() & FUTEX_WAITERS) == 0) {
        sched_yield();
      }
      signal.emplace(pid, waiter_tid.load(), SIGUSR1);
      const absl::Time released = absl::Now();
      signal->Release();
      while (absl::Now() < released + race_delay) {
      }
    } else {
      while (start_nanos.load() == 0) {
        sched_yield();
      }
      SleepUntilPrecisely(absl::FromUnixNanos(start_nanos.load()) + timeout +
                          race_delay);
    }
    ASSERT_THAT(futex_unlock_pi(IsPrivate(), &a), SyscallSucceeds());
    signal.reset();
    waiter.Join();

    // FUTEX_UNLOCK_PI transfers ownership to the waiter or to nobody. An
    // unreported transfer leaves the lock owned by a task that does not hold
    // it.
    const bool transferred = (word & FUTEX_TID_MASK) == waiter_tid.load();
    EXPECT_EQ(ret == 0, transferred)
        << "FUTEX_LOCK_PI returned " << ret << " with errno " << wait_errno
        << ", and the futex word is " << word;
    if (transferred) {
      EXPECT_EQ(unlock_ret, 0) << "FUTEX_UNLOCK_PI by the new owner failed "
                                  "with errno "
                               << unlock_errno;
      EXPECT_EQ(a.load(), 0);
    } else if (signaled) {
      // Native Linux may restart FUTEX_LOCK_PI after the signal
      // (ERESTARTNOINTR), so the wait can still expire as ETIMEDOUT
      // instead of returning EINTR. The invariant under test is the
      // reported-transfer check above.
      EXPECT_TRUE(ret == -1 && (wait_errno == EINTR || wait_errno == ETIMEDOUT))
          << "FUTEX_LOCK_PI without ownership transfer returned " << ret
          << " with errno " << wait_errno << ", wanted EINTR or ETIMEDOUT";
    } else {
      EXPECT_TRUE(ret == -1 && wait_errno == ETIMEDOUT)
          << "FUTEX_LOCK_PI without ownership transfer returned " << ret
          << " with errno " << wait_errno << ", wanted ETIMEDOUT";
    }
    // A lock that the waiter did not release must not block the next
    // attempt.
    a.store(0);
  };

  for (const absl::Duration delay : kSignalRaceDelays) {
    for (int i = 0; i < kWakeRaceIterations; i++) {
      attempt(true, delay);
    }
  }
  for (const absl::Duration offset : kWakeRaceOffsets) {
    for (int i = 0; i < kWakeRaceIterations; i++) {
      attempt(false, offset);
    }
  }
}

INSTANTIATE_TEST_SUITE_P(SharedPrivate, PrivateAndSharedFutexTest,
                         ::testing::Bool());

// Passing null as the address only works for private futexes.

TEST(PrivateFutexTest, WakeOp0Set) {
  std::atomic<int> a(1);

  int futex_op = FUTEX_OP(FUTEX_OP_SET, 2, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 2);
}

TEST(PrivateFutexTest, WakeOp0Add) {
  std::atomic<int> a(1);
  int futex_op = FUTEX_OP(FUTEX_OP_ADD, 1, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 2);
}

TEST(PrivateFutexTest, WakeOp0Or) {
  std::atomic<int> a(0b01);
  int futex_op = FUTEX_OP(FUTEX_OP_OR, 0b10, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 0b11);
}

TEST(PrivateFutexTest, WakeOp0Andn) {
  std::atomic<int> a(0b11);
  int futex_op = FUTEX_OP(FUTEX_OP_ANDN, 0b10, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 0b01);
}

TEST(PrivateFutexTest, WakeOp0Xor) {
  std::atomic<int> a(0b1010);
  int futex_op = FUTEX_OP(FUTEX_OP_XOR, 0b1100, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 0b0110);
}

TEST(PrivateFutexTest, WakeOpNegativeOparg) {
  std::atomic<int> a(1);
  int futex_op = FUTEX_OP(FUTEX_OP_ADD, -1, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 0);
}

TEST(PrivateFutexTest, WakeOpShiftMasked) {
  std::atomic<int> a(0);
  int futex_op = FUTEX_OP(FUTEX_OP_SET | FUTEX_OP_OPARG_SHIFT, 33, 0, 0);
  EXPECT_THAT(futex_wake_op(true, nullptr, &a, 0, 0, futex_op),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(a, 2);
}

TEST(SharedFutexTest, WakeInterprocessSharedAnon) {
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(
      MmapAnon(kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED));
  auto const ptr = static_cast<std::atomic<int>*>(mapping.ptr());
  constexpr int kInitialValue = 1;
  ptr->store(kInitialValue);

  DisableSave ds;
  pid_t const child_pid = fork();
  if (child_pid == 0) {
    TEST_PCHECK(futex_wait(false, ptr, kInitialValue) == 0);
    _exit(0);
  }
  ASSERT_THAT(child_pid, SyscallSucceeds());
  auto kill_child = Cleanup(
      [&] { EXPECT_THAT(kill(child_pid, SIGKILL), SyscallSucceeds()); });
  absl::SleepFor(kWaiterStartupDelay);

  ptr->fetch_add(1);
  // This is an ASSERT so that if it fails, we immediately abort the test (and
  // kill the subprocess).
  ASSERT_THAT(futex_wake(false, ptr, 1), SyscallSucceedsWithValue(1));

  kill_child.Release();
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child_pid, &status, 0),
              SyscallSucceedsWithValue(child_pid));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << " status " << status;
}

TEST(SharedFutexTest, WakeInterprocessFile) {
  auto const file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  ASSERT_THAT(truncate(file.path().c_str(), kPageSize), SyscallSucceeds());
  auto const fd = ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDWR));
  auto const mapping = ASSERT_NO_ERRNO_AND_VALUE(Mmap(
      nullptr, kPageSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd.get(), 0));
  auto const ptr = static_cast<std::atomic<int>*>(mapping.ptr());
  constexpr int kInitialValue = 1;
  ptr->store(kInitialValue);

  DisableSave ds;
  pid_t const child_pid = fork();
  if (child_pid == 0) {
    TEST_PCHECK(futex_wait(false, ptr, kInitialValue) == 0);
    _exit(0);
  }
  ASSERT_THAT(child_pid, SyscallSucceeds());
  auto kill_child = Cleanup(
      [&] { EXPECT_THAT(kill(child_pid, SIGKILL), SyscallSucceeds()); });
  absl::SleepFor(kWaiterStartupDelay);

  ptr->fetch_add(1);
  // This is an ASSERT so that if it fails, we immediately abort the test (and
  // kill the subprocess).
  ASSERT_THAT(futex_wake(false, ptr, 1), SyscallSucceedsWithValue(1));

  kill_child.Release();
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child_pid, &status, 0),
              SyscallSucceedsWithValue(child_pid));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
      << " status " << status;
}

TEST_P(PrivateAndSharedFutexTest, PIBasic) {
  std::atomic<int> a(0);

  ASSERT_THAT(futex_lock_pi(IsPrivate(), &a), SyscallSucceeds());
  EXPECT_EQ(a.load(), gettid());
  EXPECT_THAT(futex_lock_pi(IsPrivate(), &a), SyscallFailsWithErrno(EDEADLK));

  ASSERT_THAT(futex_unlock_pi(IsPrivate(), &a), SyscallSucceeds());
  EXPECT_EQ(a.load(), 0);
  EXPECT_THAT(futex_unlock_pi(IsPrivate(), &a), SyscallFailsWithErrno(EPERM));
}

TEST_P(PrivateAndSharedFutexTest, PIConcurrency) {
  DisableSave ds;  // Too many syscalls.

  std::atomic<int> a(0);
  const bool is_priv = IsPrivate();

  std::unique_ptr<ScopedThread> threads[100];
  for (size_t i = 0; i < std::size(threads); ++i) {
    threads[i] = std::make_unique<ScopedThread>([is_priv, &a] {
      for (size_t j = 0; j < 10; ++j) {
        ASSERT_THAT(futex_lock_pi(is_priv, &a), SyscallSucceeds());
        EXPECT_EQ(a.load() & FUTEX_TID_MASK, gettid());
        SleepSafe(absl::Milliseconds(5));
        ASSERT_THAT(futex_unlock_pi(is_priv, &a), SyscallSucceeds());
      }
    });
  }
}

TEST_P(PrivateAndSharedFutexTest, PIWaiters) {
  DisableSave ds;

  std::atomic<int> a(0);
  const bool is_priv = IsPrivate();

  ASSERT_THAT(futex_lock_pi(is_priv, &a), SyscallSucceeds());
  EXPECT_EQ(a.load(), gettid());

  ScopedThread th([is_priv, &a] {
    // The mask from a previous ordinary wait must not select a PI waiter.
    EXPECT_THAT(futex_wait_bitset(is_priv, &a, 0, 1),
                SyscallFailsWithErrno(EAGAIN));
    ASSERT_THAT(futex_lock_pi(is_priv, &a), SyscallSucceeds());
    EXPECT_EQ(a.load() & FUTEX_TID_MASK, gettid());
    ASSERT_THAT(futex_unlock_pi(is_priv, &a), SyscallSucceeds());
  });

  const int contended = gettid() | FUTEX_WAITERS;
  const absl::Time deadline = absl::Now() + absl::Seconds(5);
  while (a.load() != contended && absl::Now() < deadline) {
    sched_yield();
  }
  EXPECT_EQ(a.load(), contended);
  // Requeue to the same address so that even an erroneous requeue leaves
  // the waiter available for the subsequent handoff.
  EXPECT_THAT(syscall(SYS_futex, &a, FUTEX_REQUEUE | PrivateFlag(), 0, 1, &a),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(futex_wake_bitset(is_priv, &a, 1, 2),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(futex_wake(is_priv, &a, 1), SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(futex_unlock_pi(is_priv, &a), SyscallSucceeds());
}

TEST_P(PrivateAndSharedFutexTest, PITryLock) {
  std::atomic<int> a(0);
  const bool is_priv = IsPrivate();

  ASSERT_THAT(futex_trylock_pi(IsPrivate(), &a), SyscallSucceeds());
  EXPECT_EQ(a.load(), gettid());

  EXPECT_THAT(futex_trylock_pi(is_priv, &a), SyscallFailsWithErrno(EDEADLK));
  ScopedThread th([is_priv, &a] {
    EXPECT_THAT(futex_trylock_pi(is_priv, &a), SyscallFailsWithErrno(EAGAIN));
  });
  th.Join();

  ASSERT_THAT(futex_unlock_pi(IsPrivate(), &a), SyscallSucceeds());
}

TEST_P(PrivateAndSharedFutexTest, PIWithOrdinaryWaiter) {
  DisableSave ds;

  const int owner = gettid();
  const bool priv = IsPrivate();
  const int flags = PrivateFlag();
  std::atomic<int> word(owner);
  std::atomic<pid_t> waiter_tid(0);
  ScopedThread waiter([&] {
    // This thread used a PI lock before its ordinary wait. It must not
    // become the owner of word just because its wait is first in the queue.
    std::atomic<int> other(0);
    ASSERT_THAT(syscall(SYS_futex, &other, FUTEX_LOCK_PI | flags, 0, nullptr),
                SyscallSucceeds());
    ASSERT_THAT(futex_unlock_pi(priv, &other), SyscallSucceeds());
    waiter_tid.store(gettid());
    EXPECT_THAT(futex_wait(priv, &word, owner, absl::Seconds(10)),
                SyscallSucceedsWithValue(0));
  });

  EXPECT_TRUE(WaitUntilFutexWait(waiter_tid, absl::Now() + absl::Seconds(5)));
  EXPECT_THAT(syscall(SYS_futex, &word, FUTEX_REQUEUE | flags, 0, 1, &word),
              SyscallSucceeds());
  ScopedThread([&] {
    EXPECT_THAT(futex_trylock_pi(priv, &word), SyscallFailsWithErrno(EINVAL));
  }).Join();
  EXPECT_THAT(syscall(SYS_futex, &word, FUTEX_UNLOCK_PI | flags),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_EQ(word.load(), owner);
  EXPECT_THAT(futex_wake(priv, &word, 1), SyscallSucceedsWithValue(1));
  EXPECT_THAT(futex_unlock_pi(priv, &word), SyscallSucceeds());
}

TEST_P(PrivateAndSharedFutexTest, PITryLockConcurrency) {
  DisableSave ds;  // Too many syscalls.

  std::atomic<int> a(0);
  const bool is_priv = IsPrivate();

  std::unique_ptr<ScopedThread> threads[10];
  for (size_t i = 0; i < std::size(threads); ++i) {
    threads[i] = std::make_unique<ScopedThread>([is_priv, &a] {
      for (size_t j = 0; j < 10;) {
        if (futex_trylock_pi(is_priv, &a) == 0) {
          ++j;
          EXPECT_EQ(a.load() & FUTEX_TID_MASK, gettid());
          SleepSafe(absl::Milliseconds(5));
          ASSERT_THAT(futex_unlock_pi(is_priv, &a), SyscallSucceeds());
        }
      }
    });
  }
}

// Robust mutex tests are disabled on Android because Bionic (Android's libc)
// doesn't support robust pthread mutexes.
#ifndef __ANDROID__

int get_robust_list(int pid, struct robust_list_head** head_ptr,
                    size_t* len_ptr) {
  return syscall(__NR_get_robust_list, pid, head_ptr, len_ptr);
}

int set_robust_list(struct robust_list_head* head, size_t len) {
  return syscall(__NR_set_robust_list, head, len);
}

TEST(RobustFutexTest, BasicSetGet) {
  struct robust_list_head hd = {};
  struct robust_list_head* hd_ptr = &hd;

  // Set!
  EXPECT_THAT(set_robust_list(hd_ptr, sizeof(hd)), SyscallSucceedsWithValue(0));

  // Get!
  struct robust_list_head* new_hd_ptr = hd_ptr;
  size_t len;
  EXPECT_THAT(get_robust_list(0, &new_hd_ptr, &len),
              SyscallSucceedsWithValue(0));
  EXPECT_EQ(new_hd_ptr, hd_ptr);
  EXPECT_EQ(len, sizeof(hd));
}

TEST(RobustFutexTest, GetFromOtherTid) {
  // Get the current tid and list head.
  pid_t tid = gettid();
  struct robust_list_head* hd_ptr = {};
  size_t len;
  EXPECT_THAT(get_robust_list(0, &hd_ptr, &len), SyscallSucceedsWithValue(0));

  // Create a new thread.
  ScopedThread t([&] {
    // Current tid list head should be different from parent tid.
    struct robust_list_head* got_hd_ptr = {};
    EXPECT_THAT(get_robust_list(0, &got_hd_ptr, &len),
                SyscallSucceedsWithValue(0));
    EXPECT_NE(hd_ptr, got_hd_ptr);

    // Get the parent list head by passing its tid.
    EXPECT_THAT(get_robust_list(tid, &got_hd_ptr, &len),
                SyscallSucceedsWithValue(0));
    EXPECT_EQ(hd_ptr, got_hd_ptr);
  });

  // Wait for thread.
  t.Join();
}

TEST(RobustFutexTest, InvalidSize) {
  struct robust_list_head* hd = {};
  EXPECT_THAT(set_robust_list(hd, sizeof(*hd) + 1),
              SyscallFailsWithErrno(EINVAL));
}

TEST(RobustFutexTest, PthreadMutexAttr) {
  constexpr int kNumMutexes = 3;

  // Create a bunch of robust mutexes.
  pthread_mutexattr_t attrs[kNumMutexes];
  pthread_mutex_t mtxs[kNumMutexes];
  for (int i = 0; i < kNumMutexes; i++) {
    TEST_PCHECK(pthread_mutexattr_init(&attrs[i]) == 0);
    TEST_PCHECK(pthread_mutexattr_setrobust(&attrs[i], PTHREAD_MUTEX_ROBUST) ==
                0);
    TEST_PCHECK(pthread_mutex_init(&mtxs[i], &attrs[i]) == 0);
  }

  // Start thread to lock the mutexes and then exit.
  ScopedThread t([&] {
    for (int i = 0; i < kNumMutexes; i++) {
      TEST_PCHECK(pthread_mutex_lock(&mtxs[i]) == 0);
    }
    pthread_exit(NULL);
  });

  // Wait for thread.
  t.Join();

  // Now try to take the mutexes.
  for (int i = 0; i < kNumMutexes; i++) {
    // Should get EOWNERDEAD.
    EXPECT_EQ(pthread_mutex_lock(&mtxs[i]), EOWNERDEAD);
    // Make the mutex consistent.
    EXPECT_EQ(pthread_mutex_consistent(&mtxs[i]), 0);
    // Unlock.
    EXPECT_EQ(pthread_mutex_unlock(&mtxs[i]), 0);
  }
}

#endif  // __ANDROID__

}  // namespace
}  // namespace testing
}  // namespace gvisor
