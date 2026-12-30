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

#include <elf.h>
#include <errno.h>
#include <linux/audit.h>
#include <linux/bpf_common.h>
#include <linux/filter.h>
#include <linux/prctl.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <charconv>
#include <iterator>
#include <limits>
#include <string>
#include <string_view>
#include <system_error>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

const char* ClockName(clockid_t clock) {
  switch (clock) {
    case CLOCK_REALTIME:
      return "CLOCK_REALTIME";
    case CLOCK_MONOTONIC:
      return "CLOCK_MONOTONIC";
    case CLOCK_MONOTONIC_RAW:
      return "CLOCK_MONOTONIC_RAW";
    case CLOCK_BOOTTIME:
      return "CLOCK_BOOTTIME";
    default:
      return "UNKNOWN";
  }
}

std::string PrintClockId(::testing::TestParamInfo<clockid_t> info) {
  return ClockName(info.param);
}

// The clocks that the VDSO reads.
constexpr clockid_t kVDSOClocks[] = {CLOCK_REALTIME, CLOCK_MONOTONIC,
                                     CLOCK_MONOTONIC_RAW, CLOCK_BOOTTIME};

// Returns the clock source of the sandbox, "counter" or "host" (see runsc
// --clock-source), or "" if it is not known.
std::string ClockSource() {
  const char* value = getenv("GVISOR_CLOCK_SOURCE");
  return value == nullptr ? "" : value;
}

// Returns true if the sandbox computes the time from the cycle counter, or if
// this is not known.
bool CounterClockSource() { return ClockSource() != "host"; }

// Returns true if the host VDSO reads CLOCK_MONOTONIC without system calls,
// or if this is not known.
bool HostVDSOReadsClock() {
  const char* value = getenv("GVISOR_HOST_VDSO_READS_CLOCK");
  return value == nullptr || strcmp(value, "false") != 0;
}

// Returns true if the clocks can go backward when a thread moves to another
// CPU. This is so if the sandbox computes the time from the cycle counter, but
// the host VDSO makes system calls: then the host kernel does not use the
// cycle counter for its clocks, and the counter is possibly not synchronized
// across CPUs.
bool ClocksCanGoBackward() {
  return IsRunningOnGvisor() && CounterClockSource() && !HostVDSOReadsClock();
}

// Returns true if the VDSO computes the time from a TSC that can be very
// desynchronized from the Sentry's TSC. This is so on KVM; see
// sentry/platform/kvm/kvm.vCPU.setSystemTime().
bool VDSOUsesGuestTSC() {
  return IsRunningOnGvisor() && GvisorPlatform() == Platform::kKVM &&
         CounterClockSource();
}

class MonotonicVDSOClockTest : public ::testing::TestWithParam<clockid_t> {};

TEST_P(MonotonicVDSOClockTest, IsCorrect) {
  SKIP_IF(VDSOUsesGuestTSC());
  SKIP_IF(ClocksCanGoBackward());

  // Check that when we alternate readings from the clock_gettime syscall and
  // the VDSO's implementation, we observe the combined sequence as being
  // monotonic, including across a checkpoint and restore halfway through.
  struct timespec tvdso, tsys;
  absl::Time vdso_time, sys_time;
  ASSERT_THAT(syscall(SYS_clock_gettime, GetParam(), &tsys), SyscallSucceeds());
  sys_time = absl::TimeFromTimespec(tsys);
  auto save = absl::Now() + absl::Seconds(5);
  auto end = absl::InfiniteFuture();
  while (absl::Now() < end) {
    if (absl::Now() >= save) {
      MaybeSave();
      save = absl::InfiniteFuture();
      end = absl::Now() + absl::Seconds(5);
    }
    ASSERT_THAT(clock_gettime(GetParam(), &tvdso), SyscallSucceeds());
    vdso_time = absl::TimeFromTimespec(tvdso);
    EXPECT_LE(sys_time, vdso_time);
    ASSERT_THAT(syscall(SYS_clock_gettime, GetParam(), &tsys),
                SyscallSucceeds());
    sys_time = absl::TimeFromTimespec(tsys);
    EXPECT_LE(vdso_time, sys_time);
  }
}

INSTANTIATE_TEST_SUITE_P(ClockGettime, MonotonicVDSOClockTest,
                         ::testing::Values(CLOCK_MONOTONIC, CLOCK_BOOTTIME),
                         PrintClockId);

// Makes the clock_gettime system call fail with EPERM in the calling thread.
// Async-signal-safe.
void BlockClockGettimeSyscall() {
  TEST_PCHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
  struct sock_filter filter[] = {
      // A = seccomp_data.arch
      BPF_STMT(BPF_LD | BPF_ABS | BPF_W, 4),
#if defined(__x86_64__)
      // if (A != AUDIT_ARCH_X86_64) goto kill
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 4),
#elif defined(__aarch64__)
      // if (A != AUDIT_ARCH_AARCH64) goto kill
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 4),
#else
#error "Unknown architecture"
#endif
      // A = seccomp_data.nr
      BPF_STMT(BPF_LD | BPF_ABS | BPF_W, 0),
      // if (A != SYS_clock_gettime) goto allow
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clock_gettime, 0, 1),
      // return EPERM
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
      // allow: return SECCOMP_RET_ALLOW
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
      // kill: return SECCOMP_RET_KILL
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL),
  };
  struct sock_fprog prog;
  prog.len = std::size(filter);
  prog.filter = filter;
  TEST_PCHECK(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) == 0);
}

// Returns the address of the function `name` in the VDSO, or nullptr if there
// is none.
void* VDSOFunction(const char* name) {
  const uintptr_t base = getauxval(AT_SYSINFO_EHDR);
  if (base == 0) {
    return nullptr;
  }
  // The VDSO is mapped from its first PT_LOAD segment, at file offset 0, and
  // the whole file is mapped, so file offsets are offsets from base.
  const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(base);
  const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(base + ehdr->e_phoff);
  const Elf64_Phdr* load = nullptr;
  for (int i = 0; i < ehdr->e_phnum && load == nullptr; i++) {
    if (phdrs[i].p_type == PT_LOAD) {
      load = &phdrs[i];
    }
  }
  if (load == nullptr || load->p_offset != 0) {
    return nullptr;
  }
  const auto* shdrs = reinterpret_cast<const Elf64_Shdr*>(base + ehdr->e_shoff);
  for (int i = 0; i < ehdr->e_shnum; i++) {
    if (shdrs[i].sh_type != SHT_DYNSYM) {
      continue;
    }
    const auto* syms =
        reinterpret_cast<const Elf64_Sym*>(base + shdrs[i].sh_offset);
    const char* strtab =
        reinterpret_cast<const char*>(base + shdrs[shdrs[i].sh_link].sh_offset);
    for (Elf64_Xword j = 0; j < shdrs[i].sh_size / sizeof(Elf64_Sym); j++) {
      if (syms[j].st_shndx != SHN_UNDEF &&
          strcmp(strtab + syms[j].st_name, name) == 0) {
        return reinterpret_cast<void*>(base + syms[j].st_value - load->p_vaddr);
      }
    }
  }
  return nullptr;
}

// Calls the VDSO clock_gettime entry point directly without CFI checks, since
// the VDSO is built outside the test binary and has no CFI type hash preamble.
NO_SANITIZE_CFI int CallVDSOClockGettime(int (*fn)(clockid_t, struct timespec*),
                                         clockid_t clock, struct timespec* ts) {
  return fn(clock, ts);
}

// Returns the clock_gettime function of the VDSO.
using ClockGettimeFn = int (*)(clockid_t, struct timespec*);
ClockGettimeFn VDSOClockGettime() {
#if defined(__x86_64__)
  constexpr char kClockGettime[] = "__vdso_clock_gettime";
#elif defined(__aarch64__)
  constexpr char kClockGettime[] = "__kernel_clock_gettime";
#else
#error "Unknown architecture"
#endif
  return reinterpret_cast<ClockGettimeFn>(VDSOFunction(kClockGettime));
}

class CrossThreadClockTest : public ::testing::TestWithParam<clockid_t> {};

// Check that when two threads read the clock in turn, alternating between the
// VDSO and the system call, we observe the combined sequence as being
// nondecreasing. CLOCK_REALTIME can step backward, so it is not checked. The
// threads spin while they wait for their turn, which makes it likely, but not
// certain, that they run on different CPUs if there is more than one.
TEST_P(CrossThreadClockTest, InTurn) {
  SKIP_IF(VDSOUsesGuestTSC());
  SKIP_IF(ClocksCanGoBackward());

  // Call the VDSO directly, since libc may not use it.
  const ClockGettimeFn vdso_clock_gettime = VDSOClockGettime();
  ASSERT_NE(vdso_clock_gettime, nullptr);
  const clockid_t clock = GetParam();
  // On the arm64 machines that run CI, passing the turn takes milliseconds, so
  // also limit the duration. The threads then read fewer times, but the test
  // does not fail.
  constexpr int kMaxReads = 5000;
  constexpr absl::Duration kMaxDuration = absl::Seconds(10);
  struct timespec start;
  ASSERT_THAT(syscall(SYS_clock_gettime, clock, &start), SyscallSucceeds());
  // Only the thread whose turn it is accesses the other variables, and turn
  // synchronizes these accesses.
  std::atomic<int> turn = 0;
  absl::Duration last = absl::DurationFromTimespec(start);
  const absl::Duration end = last + kMaxDuration;
  bool done = false;
  int backward = 0;
  absl::Duration first_before;
  absl::Duration first_after;
  auto read_in_turn = [&](int first_turn) {
    for (int i = first_turn;; i += 2) {
      // Yield only after a long wait, since sched_yield is slower than a
      // clock read.
      for (int spins = 0; turn.load(std::memory_order_acquire) != i; spins++) {
        if (spins >= (1 << 14)) {
          sched_yield();
        }
      }
      if (done) {
        return;
      }
      struct timespec ts;
      if ((i / 2) % 2 == 0) {
        TEST_CHECK(CallVDSOClockGettime(vdso_clock_gettime, clock, &ts) == 0);
      } else {
        TEST_PCHECK(syscall(SYS_clock_gettime, clock, &ts) == 0);
      }
      const absl::Duration now = absl::DurationFromTimespec(ts);
      if (now < last && backward++ == 0) {
        first_before = last;
        first_after = now;
      }
      last = now;
      // Check the duration only after a system call that follows the VDSO
      // reads, so that a VDSO clock that is ahead does not end the test before
      // the threads detect it.
      const bool stop = i + 1 == kMaxReads || ((i + 1) % 4 == 0 && now >= end);
      done = stop;
      turn.store(i + 1, std::memory_order_release);
      if (stop) {
        return;
      }
    }
  };
  ScopedThread thread([&] { read_in_turn(1); });
  read_in_turn(0);
  thread.Join();
  EXPECT_EQ(backward, 0) << "in " << turn.load() << " reads of "
                         << ClockName(clock) << ", first: " << first_after
                         << " after " << first_before;
}

INSTANTIATE_TEST_SUITE_P(ClockGettime, CrossThreadClockTest,
                         ::testing::Values(CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW,
                                           CLOCK_BOOTTIME),
                         PrintClockId);

// Writes s to stderr. Async-signal-safe.
void LogString(std::string_view s) {
  TEST_PCHECK(write(STDERR_FILENO, s.data(), s.size()) ==
              static_cast<ssize_t>(s.size()));
}

// Writes value to stderr. Async-signal-safe: unlike the printf functions,
// std::to_chars does not allocate memory or use the locale.
void LogInt(int value) {
  // digits10 is one less than the maximum number of digits. Add one for that
  // digit and one for the sign.
  char buf[std::numeric_limits<int>::digits10 + 2];
  const auto [end, error] =
      std::to_chars(std::begin(buf), std::end(buf), value);
  TEST_CHECK(error == std::errc());
  LogString(std::string_view(buf, end - buf));
}

// Logs what the VDSO clock_gettime(clock) returned. Async-signal-safe.
void LogAttempt(clockid_t clock, int attempt, int ret) {
  LogString("attempt ");
  LogInt(attempt);
  LogString(": VDSO clock_gettime(");
  LogString(ClockName(clock));
  LogString(") returned ");
  LogInt(ret);
  LogString("\n");
}

// Check that the VDSO reads every clock without a system call if the sandbox
// computes the time from the cycle counter.
TEST(VDSOClockTest, NoSyscall) {
  // On Linux, whether the VDSO makes a system call depends on the host's clock
  // source.
  SKIP_IF(!IsRunningOnGvisor() || ClockSource() != "counter");

  const ClockGettimeFn vdso_clock_gettime = VDSOClockGettime();
  ASSERT_NE(vdso_clock_gettime, nullptr);

  // The VDSO makes a system call until the sandbox kernel has calibrated its
  // clocks, shortly after it starts or restores. Wait until it reads every
  // clock without one. If it never does, the test runner's timeout stops the
  // test; the log then names the clock.
  EXPECT_THAT(InForkedProcess([vdso_clock_gettime] {
                BlockClockGettimeSyscall();
                for (const clockid_t clock : kVDSOClocks) {
                  for (int attempt = 1;; attempt++) {
                    struct timespec ts;
                    // The VDSO returns -errno rather than setting errno.
                    const int ret =
                        CallVDSOClockGettime(vdso_clock_gettime, clock, &ts);
                    if (ret == 0) {
                      break;
                    }
                    if (ret != -EPERM || attempt % 100 == 0) {
                      LogAttempt(clock, attempt, ret);
                    }
                    TEST_CHECK(ret == -EPERM);
                    absl::SleepFor(absl::Milliseconds(10));
                  }
                }
              }),
              IsPosixErrorOkAndHolds(0));
}

// Check that the VDSO makes a system call for every clock if the sandbox reads
// the host clocks.
TEST(VDSOClockTest, SyscallForEveryClock) {
  SKIP_IF(!IsRunningOnGvisor() || ClockSource() != "host");

  const ClockGettimeFn vdso_clock_gettime = VDSOClockGettime();
  ASSERT_NE(vdso_clock_gettime, nullptr);

  // If the sandbox computed the time from the cycle counter, the VDSO would
  // also make system calls until the clocks are calibrated, about two seconds
  // after the first read of the time. Check for about five seconds, which is
  // longer than that. The child counts its sleeps, because its
  // clock_gettime system calls fail. If the calibration is late, the test
  // checks less but does not fail.
  EXPECT_THAT(InForkedProcess([vdso_clock_gettime] {
                BlockClockGettimeSyscall();
                for (int attempt = 1; attempt <= 50; attempt++) {
                  for (const clockid_t clock : kVDSOClocks) {
                    struct timespec ts;
                    const int ret =
                        CallVDSOClockGettime(vdso_clock_gettime, clock, &ts);
                    if (ret != -EPERM) {
                      LogAttempt(clock, attempt, ret);
                    }
                    TEST_CHECK(ret == -EPERM);
                  }
                  absl::SleepFor(absl::Milliseconds(100));
                }
              }),
              IsPosixErrorOkAndHolds(0));
}

#if defined(__x86_64__)

using TimeFn = time_t (*)(time_t*);

// Calls the VDSO time entry point directly without CFI checks. See
// CallVDSOClockGettime.
NO_SANITIZE_CFI time_t CallVDSOTime(TimeFn fn, time_t* t) { return fn(t); }

// Check that the VDSO time() returns the time if the clock_gettime system call
// fails.
TEST(VDSOClockTest, TimeWithoutClockGettimeSyscall) {
  SKIP_IF(VDSOUsesGuestTSC());
  SKIP_IF(ClocksCanGoBackward());

  const auto vdso_time = reinterpret_cast<TimeFn>(VDSOFunction("__vdso_time"));
  ASSERT_NE(vdso_time, nullptr);

  EXPECT_THAT(InForkedProcess([vdso_time] {
                BlockClockGettimeSyscall();
                const time_t before = syscall(SYS_time, nullptr);
                TEST_PCHECK(before != -1);
                time_t t;
                const time_t ret = CallVDSOTime(vdso_time, &t);
                const time_t after = syscall(SYS_time, nullptr);
                TEST_CHECK(ret == t);
                TEST_CHECK(before <= ret && ret <= after);
              }),
              IsPosixErrorOkAndHolds(0));
}

#endif  // defined(__x86_64__)

}  // namespace

}  // namespace testing
}  // namespace gvisor
