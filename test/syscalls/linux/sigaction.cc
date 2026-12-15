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

#include <fcntl.h>
#include <setjmp.h>  // IWYU pragma: keep
#include <signal.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

TEST(SigactionTest, GetLessThanOrEqualToZeroFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(-1, nullptr, &act), SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(sigaction(0, nullptr, &act), SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, SetLessThanOrEqualToZeroFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(0, &act, nullptr), SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(sigaction(0, &act, nullptr), SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, GetGreaterThanMaxFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(SIGRTMAX + 1, nullptr, &act),
              SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, SetGreaterThanMaxFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(SIGRTMAX + 1, &act, nullptr),
              SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, SetSigkillFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(SIGKILL, nullptr, &act), SyscallSucceeds());
  ASSERT_THAT(sigaction(SIGKILL, &act, nullptr), SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, SetSigstopFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(SIGSTOP, nullptr, &act), SyscallSucceeds());
  ASSERT_THAT(sigaction(SIGSTOP, &act, nullptr), SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, BadSigsetFails) {
  constexpr size_t kWrongSigSetSize = 43;

  struct sigaction act = {};

  // The syscall itself (rather than the libc wrapper) takes the sigset_t size.
  ASSERT_THAT(
      syscall(SYS_rt_sigaction, SIGTERM, nullptr, &act, kWrongSigSetSize),
      SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(
      syscall(SYS_rt_sigaction, SIGTERM, &act, nullptr, kWrongSigSetSize),
      SyscallFailsWithErrno(EINVAL));
}

#if defined(__x86_64__)

namespace {

// Trap number of a page fault on x86.
constexpr greg_t kX86TrapPageFault = 14;

// Bits of the x86 page-fault error code. See Linux arch/x86/mm/fault.c.
constexpr greg_t kPFProt = 1 << 0;
constexpr greg_t kPFWrite = 1 << 1;
constexpr greg_t kPFUser = 1 << 2;
constexpr greg_t kPFInstr = 1 << 4;

enum class FaultAccess { kRead, kWrite, kExecute };

sigjmp_buf faultJmpbuf;
greg_t faultTrapno;
greg_t faultErr;
int faultSigno;
int faultCode;
void* faultAddr;
greg_t faultCr2;
int faultQueuedValue;

void RecordFaultContext(int sig, siginfo_t* info, void* ctx) {
  ucontext_t* uc = reinterpret_cast<ucontext_t*>(ctx);
  faultTrapno = uc->uc_mcontext.gregs[REG_TRAPNO];
  faultErr = uc->uc_mcontext.gregs[REG_ERR];
  faultCr2 = uc->uc_mcontext.gregs[REG_CR2];
  faultSigno = info->si_signo;
  faultCode = info->si_code;
  faultAddr = info->si_code > 0 ? info->si_addr : nullptr;
  if (info->si_code == SI_QUEUE) {
    faultQueuedValue = info->si_value.sival_int;
  }
  siglongjmp(faultJmpbuf, 1);
}

struct FaultContext {
  greg_t trapno;
  greg_t err;
  int signo;
  int code;
  void* addr;
  greg_t cr2;
};

// Returns the trap number and error code the signal handler observes for
// access to addr. Installs handlers on SIGSEGV and SIGBUS, so call it only
// in a forked process.
FaultContext ObserveFaultContext(void* addr, FaultAccess access) {
  struct sigaction sa = {};
  sa.sa_sigaction = RecordFaultContext;
  sa.sa_flags = SA_SIGINFO;
  TEST_PCHECK(sigaction(SIGSEGV, &sa, nullptr) == 0);
  TEST_PCHECK(sigaction(SIGBUS, &sa, nullptr) == 0);

  if (sigsetjmp(faultJmpbuf, 1) == 0) {
    switch (access) {
      case FaultAccess::kRead:
        (void)*static_cast<volatile char*>(addr);
        break;
      case FaultAccess::kWrite:
        *static_cast<volatile char*>(addr) = 1;
        break;
      case FaultAccess::kExecute:
        reinterpret_cast<void (*)()>(addr)();
        break;
    }
    TEST_CHECK(false);
  }
  return {faultTrapno, faultErr, faultSigno, faultCode, faultAddr, faultCr2};
}

TEST(SigactionTest, FaultContextReportsTrapnoAndErr) {
  const auto rest = [] {
    void* addr = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(addr != MAP_FAILED);
    TEST_PCHECK(munmap(addr, kPageSize) == 0);

    // Faults on an unmapped page find no page.
    FaultContext readUnmapped = ObserveFaultContext(addr, FaultAccess::kRead);
    TEST_CHECK(readUnmapped.trapno == kX86TrapPageFault);
    TEST_CHECK(readUnmapped.err == kPFUser);
    FaultContext writeUnmapped = ObserveFaultContext(addr, FaultAccess::kWrite);
    TEST_CHECK(writeUnmapped.trapno == kX86TrapPageFault);
    TEST_CHECK(writeUnmapped.err == (kPFUser | kPFWrite));
    FaultContext execUnmapped =
        ObserveFaultContext(addr, FaultAccess::kExecute);
    TEST_CHECK(execUnmapped.trapno == kX86TrapPageFault);
    TEST_CHECK(execUnmapped.err == (kPFUser | kPFInstr));

    // A write to a read-only page finds a page.
    void* ro =
        mmap(nullptr, kPageSize, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(ro != MAP_FAILED);
    // Fault in the read-only zero page so the PTE is present on Linux and
    // PF_PROT is set for the subsequent write fault.
    volatile char roByte = *static_cast<const volatile char*>(ro);
    (void)roByte;
    FaultContext writeRo = ObserveFaultContext(ro, FaultAccess::kWrite);
    TEST_CHECK(writeRo.trapno == kX86TrapPageFault);
    TEST_CHECK(writeRo.err == (kPFUser | kPFWrite | kPFProt));
    TEST_PCHECK(munmap(ro, kPageSize) == 0);

    // A cold write to a one-page read-only mapping finds no PTE on Linux: the
    // error code lacks PF_PROT even though the code is SEGV_ACCERR.
    void* roCold =
        mmap(nullptr, kPageSize, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(roCold != MAP_FAILED);
    FaultContext writeCold = ObserveFaultContext(roCold, FaultAccess::kWrite);
    TEST_CHECK(writeCold.trapno == kX86TrapPageFault);
    TEST_CHECK(writeCold.err == (kPFUser | kPFWrite));
    TEST_PCHECK(munmap(roCold, kPageSize) == 0);

    // A fetch from a non-executable page finds a page.
    void* nx = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(nx != MAP_FAILED);
    // Write to the NX page so it is present on Linux and PF_PROT is set for
    // the subsequent execute fault.
    *static_cast<volatile unsigned char*>(nx) = 0xc3;
    FaultContext execNx = ObserveFaultContext(nx, FaultAccess::kExecute);
    TEST_CHECK(execNx.trapno == kX86TrapPageFault);
    TEST_CHECK(execNx.err == (kPFUser | kPFInstr | kPFProt));
    TEST_PCHECK(munmap(nx, kPageSize) == 0);

    // A fetch from an untouched page of a mapping too large to be populated at
    // mmap finds no translation. Linux resolves the fetch fault as a read
    // before it refuses the fetch, so PF_PROT is still set.
    void* nxCold = mmap(nullptr, 4 * 1024 * 1024, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(nxCold != MAP_FAILED);
    void* nxColdMid = static_cast<char*>(nxCold) + 2 * 1024 * 1024;
    FaultContext execNxCold =
        ObserveFaultContext(nxColdMid, FaultAccess::kExecute);
    TEST_CHECK(execNxCold.trapno == kX86TrapPageFault);
    TEST_CHECK(execNxCold.err == (kPFUser | kPFInstr | kPFProt));
    TEST_CHECK(execNxCold.signo == SIGSEGV);
    TEST_CHECK(execNxCold.code == SEGV_ACCERR);
    TEST_CHECK(execNxCold.addr == nxColdMid);
    TEST_PCHECK(munmap(nxCold, 4 * 1024 * 1024) == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, SigbusContextReportsTrapnoWithoutPresent) {
  const auto rest = [] {
    int fd = syscall(__NR_memfd_create, "sigaction_fault", 0);
    TEST_PCHECK(fd >= 0);
    TEST_PCHECK(ftruncate(fd, kPageSize) == 0);
    void* addr = mmap(nullptr, kPageSize, PROT_READ, MAP_SHARED, fd, 0);
    TEST_PCHECK(addr != MAP_FAILED);
    // Drop the file contents so the mapped page no longer exists.
    TEST_PCHECK(ftruncate(fd, 0) == 0);
    FaultContext bus = ObserveFaultContext(addr, FaultAccess::kRead);
    TEST_CHECK(bus.signo == SIGBUS);
    TEST_CHECK(bus.code == BUS_ADRERR);
    TEST_CHECK(bus.addr == addr);
    TEST_CHECK(bus.trapno == kX86TrapPageFault);
    // A SIGBUS finds no page, so the present bit stays clear.
    TEST_CHECK(bus.err == kPFUser);
    const FaultContext fetch = ObserveFaultContext(addr, FaultAccess::kExecute);
    TEST_CHECK(fetch.signo == SIGBUS);
    TEST_CHECK(fetch.code == BUS_ADRERR);
    TEST_CHECK(fetch.addr == addr);
    TEST_CHECK(fetch.trapno == kX86TrapPageFault);
    TEST_CHECK(fetch.err == (kPFUser | kPFInstr));
    TEST_CHECK(fetch.cr2 == reinterpret_cast<greg_t>(addr));
    TEST_PCHECK(munmap(addr, kPageSize) == 0);
    TEST_PCHECK(close(fd) == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, FaultTrapRetainedAcrossNonFaultSignals) {
  const auto rest = [] {
    // Establish a known retained trap number/error with a fault whose PTE
    // is present, so PF_PROT is set.
    void* ro =
        mmap(nullptr, kPageSize, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(ro != MAP_FAILED);
    volatile char roByte = *static_cast<const volatile char*>(ro);
    (void)roByte;
    FaultContext fault = ObserveFaultContext(ro, FaultAccess::kWrite);
    TEST_CHECK(fault.trapno == kX86TrapPageFault);
    TEST_CHECK(fault.err == (kPFUser | kPFWrite | kPFProt));
    TEST_PCHECK(munmap(ro, kPageSize) == 0);

    // Like Linux's thread.trap_nr/error_code, the fault's trap number and
    // error code are retained across subsequent non-fault signals in the
    // same thread.
    struct sigaction sa = {};
    sa.sa_sigaction = RecordFaultContext;
    sa.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);
    TEST_PCHECK(sigaction(SIGSEGV, &sa, nullptr) == 0);
    if (sigsetjmp(faultJmpbuf, 1) == 0) {
      TEST_PCHECK(raise(SIGUSR1) == 0);
      TEST_CHECK(false);
    }
    TEST_CHECK(faultTrapno == fault.trapno && faultErr == fault.err);
    if (sigsetjmp(faultJmpbuf, 1) == 0) {
      TEST_PCHECK(raise(SIGSEGV) == 0);
      TEST_CHECK(false);
    }
    TEST_CHECK(faultTrapno == fault.trapno && faultErr == fault.err);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, KernelAddressFaultIsProtectionFault) {
  const auto rest = [] {
    // Linux reports a user access to a kernel address as a protection fault,
    // whatever is mapped there.
    void* kernel = reinterpret_cast<void*>(0xffff800000002000ULL);
    FaultContext fault = ObserveFaultContext(kernel, FaultAccess::kRead);
    TEST_CHECK(fault.trapno == kX86TrapPageFault);
    TEST_CHECK(fault.err == (kPFUser | kPFProt));
    TEST_CHECK(fault.signo == SIGSEGV);
    TEST_CHECK(fault.code == SEGV_MAPERR);
    TEST_CHECK(fault.addr == kernel);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, ProtNoneFaultFindsNoPage) {
  const auto rest = [] {
    void* page = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(page != MAP_FAILED);
    // Populate the page before removing all access: Linux gives a PROT_NONE
    // page no present translation, so a fault on it finds no page even
    // though the code is SEGV_ACCERR.
    *static_cast<volatile char*>(page) = 1;
    TEST_PCHECK(mprotect(page, kPageSize, PROT_NONE) == 0);
    FaultContext fault = ObserveFaultContext(page, FaultAccess::kRead);
    TEST_CHECK(fault.trapno == kX86TrapPageFault);
    TEST_CHECK(fault.err == kPFUser);
    TEST_CHECK(fault.signo == SIGSEGV);
    TEST_CHECK(fault.code == SEGV_ACCERR);
    TEST_CHECK(fault.addr == page);
    FaultContext writeFault = ObserveFaultContext(page, FaultAccess::kWrite);
    TEST_CHECK(writeFault.trapno == kX86TrapPageFault);
    TEST_CHECK(writeFault.err == (kPFUser | kPFWrite));
    TEST_CHECK(writeFault.signo == SIGSEGV);
    TEST_CHECK(writeFault.code == SEGV_ACCERR);
    TEST_CHECK(writeFault.addr == page);
    TEST_CHECK(writeFault.cr2 == reinterpret_cast<greg_t>(page));
    TEST_PCHECK(munmap(page, kPageSize) == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, OtherExceptionReplacesFaultContext) {
  const auto rest = [] {
    void* ro =
        mmap(nullptr, kPageSize, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(ro != MAP_FAILED);
    volatile char roByte = *static_cast<const volatile char*>(ro);
    (void)roByte;
    FaultContext fault = ObserveFaultContext(ro, FaultAccess::kWrite);
    TEST_CHECK(fault.trapno == kX86TrapPageFault);
    TEST_PCHECK(munmap(ro, kPageSize) == 0);

    // hlt raises a general protection fault, a different exception. The
    // frame must not report the earlier page fault for it.
    if (sigsetjmp(faultJmpbuf, 1) == 0) {
      __asm__ __volatile__("hlt");
      TEST_CHECK(false);
    }
    TEST_CHECK(faultSigno == SIGSEGV);
    TEST_CHECK(faultCode == SI_KERNEL);
    TEST_CHECK(faultTrapno != kX86TrapPageFault);
    TEST_CHECK(faultErr == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, ProtectionPreservesWarmPagesButNotColdNeighbors) {
  const auto rest = [](int sharing) {
    // Bracket the three test pages with PROT_NONE guard pages so adjacent
    // VMAs cannot merge into a THP-eligible region on native.
    void* mapping =
        mmap(nullptr, 5 * kPageSize, PROT_NONE, sharing | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(mapping != MAP_FAILED);
    auto* pages = static_cast<char*>(mapping) + kPageSize;
    TEST_PCHECK(mprotect(pages, 3 * kPageSize, PROT_READ | PROT_WRITE) == 0);
    *static_cast<volatile char*>(pages) = 1;
    *static_cast<volatile char*>(pages + 2 * kPageSize) = 1;
    TEST_PCHECK(mprotect(pages, 3 * kPageSize, PROT_READ) == 0);

    FaultContext cold =
        ObserveFaultContext(pages + kPageSize, FaultAccess::kWrite);
    TEST_CHECK(cold.trapno == kX86TrapPageFault);
    TEST_CHECK(cold.err == (kPFUser | kPFWrite));
    TEST_CHECK(cold.signo == SIGSEGV && cold.code == SEGV_ACCERR);
    TEST_CHECK(cold.addr == pages + kPageSize);
    TEST_CHECK(cold.cr2 == reinterpret_cast<greg_t>(pages + kPageSize));

    FaultContext warm = ObserveFaultContext(pages, FaultAccess::kWrite);
    TEST_CHECK(warm.trapno == kX86TrapPageFault);
    TEST_CHECK(warm.err == (kPFUser | kPFWrite | kPFProt));
    TEST_CHECK(warm.signo == SIGSEGV && warm.code == SEGV_ACCERR);
    TEST_CHECK(warm.addr == pages);
    TEST_CHECK(warm.cr2 == reinterpret_cast<greg_t>(pages));
    TEST_PCHECK(munmap(mapping, 5 * kPageSize) == 0);
  };
  for (int sharing : {MAP_PRIVATE, MAP_SHARED}) {
    SCOPED_TRACE(sharing);
    EXPECT_THAT(InForkedProcess([=] { rest(sharing); }),
                IsPosixErrorOkAndHolds(0));
  }
}

TEST(SigactionTest, ForkPreservesOnlyInstalledPrivateTranslations) {
  const auto platform = GvisorPlatform();
  SKIP_IF(platform != Platform::kNative && platform != Platform::kKVM &&
          platform != Platform::kSlimVM);
  const auto rest = [] {
    // Bracket the three test pages with PROT_NONE guard pages so adjacent
    // VMAs cannot merge into a THP-eligible region on native.
    void* mapping = mmap(nullptr, 5 * kPageSize, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(mapping != MAP_FAILED);
    auto* pages = static_cast<char*>(mapping) + kPageSize;
    TEST_PCHECK(mprotect(pages, 3 * kPageSize, PROT_READ | PROT_WRITE) == 0);
    constexpr char kWarmByte = 0x11;
    constexpr char kParkedByte = 0x22;
    *static_cast<volatile char*>(pages) = kWarmByte;
    *static_cast<volatile char*>(pages + 2 * kPageSize) = kParkedByte;
    // Park the third page behind PROT_NONE. The write above installed a
    // translation for it, so it must survive the fork below, unlike the
    // untouched middle page, which has no translation to preserve.
    TEST_PCHECK(mprotect(pages + 2 * kPageSize, kPageSize, PROT_NONE) == 0);

    const auto child = [&] {
      // Probe the parked third page before changing its protection back.
      // Never probe the untouched middle page before mprotect below:
      // reading it would install a translation for it and mask the
      // distinction this test checks.
      FaultContext parkedRead =
          ObserveFaultContext(pages + 2 * kPageSize, FaultAccess::kRead);
      TEST_CHECK(parkedRead.signo == SIGSEGV);
      TEST_CHECK(parkedRead.code == SEGV_ACCERR);
      TEST_CHECK(parkedRead.addr == pages + 2 * kPageSize);
      TEST_PCHECK(mprotect(pages, 3 * kPageSize, PROT_READ) == 0);

      for (size_t i = 0; i < 3; ++i) {
        void* page = pages + i * kPageSize;
        FaultContext fault = ObserveFaultContext(page, FaultAccess::kWrite);
        TEST_CHECK(fault.trapno == kX86TrapPageFault);
        TEST_CHECK(fault.err == (kPFUser | kPFWrite | (i == 1 ? 0 : kPFProt)));
        TEST_CHECK(fault.signo == SIGSEGV);
        TEST_CHECK(fault.code == SEGV_ACCERR);
        TEST_CHECK(fault.addr == page);
        TEST_CHECK(fault.cr2 == reinterpret_cast<greg_t>(page));
      }

      TEST_CHECK(*static_cast<volatile char*>(pages) == kWarmByte);
      TEST_CHECK(*static_cast<volatile char*>(pages + 2 * kPageSize) ==
                 kParkedByte);
    };
    auto result = InForkedProcess(child);
    TEST_CHECK(result.ok());
    TEST_CHECK(result.ValueOrDie() == 0);
    TEST_PCHECK(munmap(mapping, 5 * kPageSize) == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, FaultContextSurvivesPtraceSignalReplacement) {
  const auto rest = [](FaultAccess access) {
    constexpr int kReplacementValue = 0x1234;
    int child = fork();
    if (child == 0) {
      // The parent traces this process and replaces the page fault's
      // SIGSEGV with SIGUSR1, replacing both signal and siginfo. The
      // handler must still see the fault.
      TEST_PCHECK(ptrace(PTRACE_TRACEME, 0, 0, 0) == 0);
      struct sigaction sa = {};
      sa.sa_sigaction = RecordFaultContext;
      sa.sa_flags = SA_SIGINFO;
      TEST_PCHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);
      raise(SIGSTOP);
      void* hole = mmap(nullptr, kPageSize, PROT_NONE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      TEST_PCHECK(hole != MAP_FAILED);
      TEST_PCHECK(munmap(hole, kPageSize) == 0);
      if (sigsetjmp(faultJmpbuf, 1) == 0) {
        if (access == FaultAccess::kWrite) {
          *static_cast<volatile char*>(hole) = 1;
        } else {
          (void)*static_cast<volatile char*>(hole);
        }
        TEST_CHECK(false);
      }
      TEST_CHECK(faultSigno == SIGUSR1);
      TEST_CHECK(faultTrapno == kX86TrapPageFault);
      TEST_CHECK(faultErr ==
                 (kPFUser | (access == FaultAccess::kWrite ? kPFWrite : 0)));
      TEST_CHECK(faultCode == SI_QUEUE);
      TEST_CHECK(faultQueuedValue == kReplacementValue);
      TEST_CHECK(faultCr2 == reinterpret_cast<greg_t>(hole));
      _exit(0);
    }
    TEST_PCHECK(child > 0);
    int status;
    TEST_PCHECK(waitpid(child, &status, 0) == child);
    TEST_CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
    TEST_PCHECK(ptrace(PTRACE_CONT, child, 0, 0) == 0);
    TEST_PCHECK(waitpid(child, &status, 0) == child);
    TEST_CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSEGV);
    siginfo_t info = {};
    info.si_signo = SIGUSR1;
    info.si_code = SI_QUEUE;
    info.si_value.sival_int = kReplacementValue;
    TEST_PCHECK(ptrace(PTRACE_SETSIGINFO, child, 0, &info) == 0);
    TEST_PCHECK(ptrace(PTRACE_CONT, child, 0, SIGUSR1) == 0);
    TEST_PCHECK(waitpid(child, &status, 0) == child);
    TEST_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  };
  for (FaultAccess access : {FaultAccess::kRead, FaultAccess::kWrite}) {
    EXPECT_THAT(InForkedProcess([&] { rest(access); }),
                IsPosixErrorOkAndHolds(0));
  }
}

}  // namespace

#endif  // defined(__x86_64__)

#if defined(__aarch64__)

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace {

// Magic numbers and sizes of the records in the reserved area of struct
// sigcontext (arch/arm64/include/uapi/asm/sigcontext.h).
constexpr uint32_t kFpsimdMagic = 0x46508001;
constexpr uint32_t kFpsimdRecordSize = 0x210;
constexpr uint32_t kEsrMagic = 0x45535201;
constexpr uint32_t kEsrRecordSize = 16;

// Fields of the ESR_EL1 value reported for a fault.
constexpr uint64_t kEsrECShift = 26;
constexpr uint64_t kEsrECDataAbort = 0x24;
constexpr uint64_t kEsrECInstructionAbort = 0x20;
constexpr uint64_t kEsrIL = uint64_t{1} << 25;
constexpr uint64_t kEsrWnR = uint64_t{1} << 6;
constexpr uint64_t kEsrDFSCTypeMask = 0x3c;
constexpr uint64_t kEsrDFSCPermission = 0x0c;
constexpr uint64_t kEsrDFSCAccessFlag = 0x08;
constexpr uint64_t kEsrDFSCTranslation = 0x04;

// Header of one record in the reserved area.
struct Aarch64Ctx {
  uint32_t magic;
  uint32_t size;
};

// Floating point registers of the interrupted thread.
struct FpsimdRecord {
  Aarch64Ctx head;
  uint32_t fpsr;
  uint32_t fpcr;
  uint64_t vregs[64];
};

// Exception syndrome of the fault that raised the signal.
struct EsrRecord {
  Aarch64Ctx head;
  uint64_t esr;
};

static_assert(sizeof(Aarch64Ctx) == 8, "bad Aarch64Ctx size");
static_assert(sizeof(FpsimdRecord) == 0x210, "bad FpsimdRecord size");
static_assert(sizeof(EsrRecord) == 16, "bad EsrRecord size");

const Aarch64Ctx* ReservedBegin(const ucontext_t* uc) {
  return reinterpret_cast<const Aarch64Ctx*>(&uc->uc_mcontext.__reserved);
}

const Aarch64Ctx* ReservedEnd(const ucontext_t* uc) {
  return reinterpret_cast<const Aarch64Ctx*>(
      reinterpret_cast<const uint8_t*>(&uc->uc_mcontext.__reserved) +
      sizeof(uc->uc_mcontext.__reserved));
}

volatile sig_atomic_t read_reserved_end = 0;

void ReadReservedEnd(int, siginfo_t*, void* ctx) {
  const auto* uc = static_cast<const volatile ucontext_t*>(ctx);
  const auto& reserved = uc->uc_mcontext.__reserved;
  read_reserved_end =
      static_cast<sig_atomic_t>(reserved[sizeof(reserved) - 1]) + 1;
}

const Aarch64Ctx* NextRecord(const Aarch64Ctx* rec) {
  return reinterpret_cast<const Aarch64Ctx*>(
      reinterpret_cast<const uint8_t*>(rec) + rec->size);
}

// Optional records such as SVE can precede the zero header.
Aarch64Ctx* FindEndRecord(ucontext_t* uc) {
  auto& reserved = uc->uc_mcontext.__reserved;
  for (size_t off = 0; off + sizeof(Aarch64Ctx) <= sizeof(reserved);) {
    auto* rec = reinterpret_cast<Aarch64Ctx*>(reserved + off);
    if (rec->magic == 0) {
      return rec->size == 0 ? rec : nullptr;
    }
    if (rec->size < 16 || rec->size % 16 != 0 ||
        rec->size > sizeof(reserved) - off) {
      return nullptr;
    }
    off += rec->size;
  }
  return nullptr;
}

// V0, FPSR, and FPCR around a signal.
struct alignas(16) FpRegs {
  uint64_t v0[2];
  uint32_t fpsr;
  uint32_t fpcr;
};

volatile bool saw_fpsimd = false;
volatile uint64_t frame_v0[2] = {};
volatile uint32_t frame_fpsr = 0;
volatile uint32_t frame_fpcr = 0;
volatile uint32_t handler_fpcr = 0;
volatile bool have_terminator = false;
volatile bool edit_frame_fp = false;
volatile FpRegs edited_frame_fp = {};

void CheckOrEditFpsimd(int sig, siginfo_t* info, void* ctx) {
  __asm__ volatile("mrs %x0, fpcr" : "=r"(handler_fpcr));
  auto* uc = static_cast<ucontext_t*>(ctx);
  const Aarch64Ctx* first = ReservedBegin(uc);
  if (first + 1 > ReservedEnd(uc) || first->magic != kFpsimdMagic ||
      first->size != kFpsimdRecordSize) {
    return;
  }
  const FpsimdRecord* rec = reinterpret_cast<const FpsimdRecord*>(first);
  frame_v0[0] = rec->vregs[0];
  frame_v0[1] = rec->vregs[1];
  frame_fpsr = rec->fpsr;
  frame_fpcr = rec->fpcr;
  saw_fpsimd = true;
  have_terminator = FindEndRecord(uc) != nullptr;
  if (edit_frame_fp) {
    FpsimdRecord* mut =
        reinterpret_cast<FpsimdRecord*>(const_cast<Aarch64Ctx*>(first));
    mut->vregs[0] = edited_frame_fp.v0[0];
    mut->vregs[1] = edited_frame_fp.v0[1];
    mut->fpsr = edited_frame_fp.fpsr;
    mut->fpcr = edited_frame_fp.fpcr;
  }
}

// Sets V0, FPSR, and FPCR, sends signo to this thread, then restores the
// registers and reports the values after the handler returns. The signal frame
// observes the values set here.
void RaiseWithFpRegs(const FpRegs& set, FpRegs* got, int signo) {
  pid_t tgid = getpid();
  pid_t tid = static_cast<pid_t>(syscall(__NR_gettid));
  register uint64_t x0 __asm__("x0") = static_cast<uint64_t>(tgid);
  register uint64_t x1 __asm__("x1") = static_cast<uint64_t>(tid);
  register uint64_t x2 __asm__("x2") = static_cast<uint64_t>(signo);
  register uint64_t x8 __asm__("x8") = __NR_tgkill;
  alignas(16) uint64_t saved_v0[2] = {};
  FpRegs after = {};
  uint32_t orig_fpsr = 0;
  uint32_t orig_fpcr = 0;
  __asm__ volatile(
      "mrs %x0, fpsr\n"
      "mrs %x1, fpcr\n"
      : "=r"(orig_fpsr), "=r"(orig_fpcr)
      :
      :);
  __asm__ volatile(
      "str q0, %[saved]\n"
      "ldr q0, %[set_v0]\n"
      "msr fpsr, %x[set_fpsr]\n"
      "msr fpcr, %x[set_fpcr]\n"
      "svc 0\n"
      "str q0, %[got_v0]\n"
      "mrs %x[got_fpsr], fpsr\n"
      "mrs %x[got_fpcr], fpcr\n"
      "msr fpsr, %x[orig_fpsr]\n"
      "msr fpcr, %x[orig_fpcr]\n"
      "ldr q0, %[saved]\n"
      : "=r"(x0), [saved] "+m"(saved_v0), [got_v0] "=m"(after.v0),
        [got_fpsr] "=&r"(after.fpsr), [got_fpcr] "=&r"(after.fpcr)
      : "r"(x0), "r"(x1), "r"(x2), "r"(x8), [set_v0] "m"(set.v0),
        [set_fpsr] "r"(set.fpsr), [set_fpcr] "r"(set.fpcr),
        [orig_fpsr] "r"(orig_fpsr), [orig_fpcr] "r"(orig_fpcr)
      : "memory");
  TEST_PCHECK(x0 == 0);
  *got = after;
}

TEST(SigactionTest, AlternateStackContainsFullSignalContext) {
  const auto rest = [] {
    const long page_size = sysconf(_SC_PAGESIZE);
    TEST_PCHECK(page_size > 0);
    const size_t stack_size = 16 * static_cast<size_t>(page_size);
    const size_t mapping_size = stack_size + page_size;
    // The trailing page remains PROT_NONE and guards the entire
    // advertised ucontext extent.
    void* map = mmap(nullptr, mapping_size, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(map != MAP_FAILED);
    TEST_PCHECK(mprotect(map, stack_size, PROT_READ | PROT_WRITE) == 0);
    stack_t stack = {};
    stack.ss_sp = map;
    stack.ss_size = stack_size;
    TEST_PCHECK(sigaltstack(&stack, nullptr) == 0);
    struct sigaction sa = {};
    sa.sa_sigaction = ReadReservedEnd;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    TEST_PCHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);
    read_reserved_end = 0;
    TEST_PCHECK(raise(SIGUSR1) == 0);
    TEST_CHECK(read_reserved_end != 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, FpsimdRecordInFrame) {
  const auto rest = [] {
    struct sigaction sa = {};
    sa.sa_sigaction = CheckOrEditFpsimd;
    sigfillset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);

    FpRegs set = {};
    set.v0[0] = 0x0123456789abcdefULL;
    set.v0[1] = 0xfedcba9876543210ULL;
    set.fpsr = 0x15;
    set.fpcr = 0x03400000;
    FpRegs got = {};
    saw_fpsimd = false;
    have_terminator = false;
    edit_frame_fp = false;
    RaiseWithFpRegs(set, &got, SIGUSR1);

    TEST_CHECK(saw_fpsimd);
    TEST_CHECK(frame_v0[0] == set.v0[0]);
    TEST_CHECK(frame_v0[1] == set.v0[1]);
    TEST_CHECK(frame_fpsr == set.fpsr);
    TEST_CHECK(frame_fpcr == set.fpcr);
    TEST_CHECK(handler_fpcr == set.fpcr);
    TEST_CHECK(got.v0[0] == set.v0[0]);
    TEST_CHECK(got.v0[1] == set.v0[1]);
    TEST_CHECK(got.fpsr == set.fpsr);
    TEST_CHECK(got.fpcr == set.fpcr);
    TEST_CHECK(have_terminator);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, SigreturnUsesEditedFP) {
  const auto rest = [] {
    struct sigaction sa = {};
    sa.sa_sigaction = CheckOrEditFpsimd;
    sigfillset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);

    FpRegs set = {};
    set.v0[0] = 0x0123456789abcdefULL;
    set.v0[1] = 0xfedcba9876543210ULL;
    set.fpsr = 0x15;
    set.fpcr = 0x03400000;
    edited_frame_fp.v0[0] = 0xdeadbeefcafebabeULL;
    edited_frame_fp.v0[1] = 0x0f1e2d3c4b5a6978ULL;
    edited_frame_fp.fpsr = 0x0a;
    edited_frame_fp.fpcr = 0x00800000;
    edit_frame_fp = true;
    saw_fpsimd = false;
    FpRegs got = {};
    RaiseWithFpRegs(set, &got, SIGUSR1);

    TEST_CHECK(saw_fpsimd);
    TEST_CHECK(got.v0[0] == edited_frame_fp.v0[0]);
    TEST_CHECK(got.v0[1] == edited_frame_fp.v0[1]);
    TEST_CHECK(got.fpsr == edited_frame_fp.fpsr);
    TEST_CHECK(got.fpcr == edited_frame_fp.fpcr);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

enum class FaultAccess { kRead, kWrite, kExecute };

sigjmp_buf fault_jmp;
volatile int fault_signo = 0;
volatile int fault_code = 0;
volatile uint64_t fault_addr = 0;
volatile uint64_t fault_frame_addr = 0;
volatile int fault_queued_value = 0;
volatile bool fault_saw_fpsimd = false;
volatile bool fault_saw_esr = false;
volatile uint64_t fault_esr = 0;

void RecordFault(int sig, siginfo_t* info, void* ctx) {
  const ucontext_t* uc = reinterpret_cast<const ucontext_t*>(ctx);
  fault_signo = sig;
  fault_code = info->si_code;
  if (info->si_code > 0) {
    fault_addr = reinterpret_cast<uint64_t>(info->si_addr);
  }
  fault_frame_addr = uc->uc_mcontext.fault_address;
  if (info->si_code == SI_QUEUE) {
    fault_queued_value = info->si_value.sival_int;
  }
  // An SVE record may sit between the fpsimd and ESR records.
  const Aarch64Ctx* cur = ReservedBegin(uc);
  const Aarch64Ctx* end = ReservedEnd(uc);
  while (cur + 1 <= end) {
    if (cur->magic == 0) {
      break;
    }
    if (cur->size < sizeof(Aarch64Ctx) || cur->size % 16 != 0 ||
        cur->size >
            static_cast<uint32_t>(reinterpret_cast<const uint8_t*>(end) -
                                  reinterpret_cast<const uint8_t*>(cur))) {
      break;
    }
    if (cur->magic == kFpsimdMagic && cur->size == kFpsimdRecordSize) {
      fault_saw_fpsimd = true;
    } else if (cur->magic == kEsrMagic && cur->size == kEsrRecordSize) {
      fault_saw_esr = true;
      fault_esr = reinterpret_cast<const EsrRecord*>(cur)->esr;
    }
    cur = NextRecord(cur);
  }
  siglongjmp(fault_jmp, 1);
}

void TriggerFault(void* addr, FaultAccess access) {
  if (sigsetjmp(fault_jmp, 1) == 0) {
    switch (access) {
      case FaultAccess::kRead:
        (void)*static_cast<volatile char*>(addr);
        break;
      case FaultAccess::kWrite:
        *static_cast<volatile char*>(addr) = 1;
        break;
      case FaultAccess::kExecute:
        reinterpret_cast<void (*)()>(addr)();
        break;
    }
    TEST_CHECK(false);
  }
}

void ResetFaultObservation() {
  fault_signo = 0;
  fault_code = 0;
  fault_addr = 0;
  fault_frame_addr = 0;
  fault_queued_value = 0;
  fault_saw_fpsimd = false;
  fault_saw_esr = false;
  fault_esr = 0;
}

void CheckFaultEsr(uint64_t ec, bool wnr) {
  TEST_CHECK(fault_saw_fpsimd);
  TEST_CHECK(fault_saw_esr);
  TEST_CHECK(((fault_esr >> kEsrECShift) & 0x3f) == ec);
  TEST_CHECK(((fault_esr >> 25) & 1) == 1);
  TEST_CHECK(((fault_esr >> 6) & 1) == (wnr ? 1 : 0));
}

void CheckFaultEsrWithDfsc(uint64_t ec, bool wnr, uint64_t dfsc_type) {
  CheckFaultEsr(ec, wnr);
  TEST_CHECK((fault_esr & kEsrDFSCTypeMask) == dfsc_type);
}

void CheckPtraceFaultEsr(std::initializer_list<int> siginfo_signals,
                         int resume_signal, int expected_code) {
  const pid_t child = fork();
  if (child == 0) {
    struct sigaction sa = {};
    sa.sa_sigaction = RecordFault;
    sa.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGSEGV, &sa, nullptr) == 0);
    TEST_PCHECK(sigaction(SIGBUS, &sa, nullptr) == 0);
    void* page =
        mmap(nullptr, kPageSize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(page != MAP_FAILED);
    TEST_PCHECK(ptrace(PTRACE_TRACEME, 0, 0, 0) == 0);
    ResetFaultObservation();
    TriggerFault(page, FaultAccess::kWrite);
    TEST_CHECK(fault_signo == resume_signal);
    TEST_CHECK(fault_code == expected_code);
    if (expected_code != SI_USER) {
      TEST_CHECK(fault_addr == reinterpret_cast<uint64_t>(page));
    }
    TEST_CHECK(fault_frame_addr == reinterpret_cast<uint64_t>(page));
    CheckFaultEsrWithDfsc(kEsrECDataAbort, true, kEsrDFSCTranslation);
    _exit(0);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  int status;
  ASSERT_THAT(waitpid(child, &status, 0), SyscallSucceedsWithValue(child));
  ASSERT_TRUE(WIFSTOPPED(status)) << status;
  Cleanup cleanup([child] {
    EXPECT_THAT(kill(child, SIGKILL), SyscallSucceeds());
    EXPECT_THAT(waitpid(child, nullptr, 0), SyscallSucceedsWithValue(child));
  });
  ASSERT_EQ(WSTOPSIG(status), SIGSEGV);
  siginfo_t original = {};
  ASSERT_THAT(ptrace(PTRACE_GETSIGINFO, child, 0, &original),
              SyscallSucceeds());
  ASSERT_EQ(original.si_signo, SIGSEGV);
  for (int signo : siginfo_signals) {
    siginfo_t edited = original;
    edited.si_signo = signo;
    if (signo == SIGBUS) {
      edited.si_code = BUS_ADRERR;
    }
    ASSERT_THAT(ptrace(PTRACE_SETSIGINFO, child, 0, &edited),
                SyscallSucceeds());
  }
  ASSERT_THAT(ptrace(PTRACE_CONT, child, 0, resume_signal), SyscallSucceeds());
  ASSERT_THAT(waitpid(child, &status, 0), SyscallSucceedsWithValue(child));
  ASSERT_FALSE(WIFSTOPPED(status)) << status;
  cleanup.Release();
  ASSERT_TRUE(WIFEXITED(status)) << status;
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

TEST(SigactionTest, PtraceRestoringSiginfoPreservesFaultEsr) {
  CheckPtraceFaultEsr({SIGBUS, SIGSEGV}, SIGSEGV, SEGV_ACCERR);
}

TEST(SigactionTest, PtraceFaultEsrWithOriginalSignalAndEditedSiginfo) {
  CheckPtraceFaultEsr({SIGBUS}, SIGSEGV, SI_USER);
}

TEST(SigactionTest, PtraceFaultEsrWithReplacementSignalAndEditedSiginfo) {
  CheckPtraceFaultEsr({SIGBUS}, SIGBUS, BUS_ADRERR);
}

TEST(SigactionTest, FaultEsrRecord) {
  const auto rest = [] {
    struct sigaction sa = {};
    sa.sa_sigaction = RecordFault;
    sa.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGSEGV, &sa, nullptr) == 0);

    // A write to a present read-only page is a permission fault. The page
    // stays mapped with read permission, so only the write is denied.
    void* read_only = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(read_only != MAP_FAILED);
    *static_cast<volatile char*>(read_only) = 1;
    TEST_PCHECK(mprotect(read_only, kPageSize, PROT_READ) == 0);
    ResetFaultObservation();
    TriggerFault(read_only, FaultAccess::kWrite);
    TEST_CHECK(fault_signo == SIGSEGV);
    TEST_CHECK(fault_code == SEGV_ACCERR);
    TEST_CHECK(fault_addr == reinterpret_cast<uint64_t>(read_only));
    TEST_CHECK(fault_frame_addr == fault_addr);
    CheckFaultEsrWithDfsc(kEsrECDataAbort, true, kEsrDFSCPermission);
    TEST_PCHECK(munmap(read_only, kPageSize) == 0);

    // A write to a PROT_NONE page is a translation fault: PROT_NONE clears
    // PTE_VALID even though si_code is SEGV_ACCERR.
    void* prot_none = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(prot_none != MAP_FAILED);
    *static_cast<volatile char*>(prot_none) = 1;
    TEST_PCHECK(mprotect(prot_none, kPageSize, PROT_NONE) == 0);
    ResetFaultObservation();
    TriggerFault(prot_none, FaultAccess::kWrite);
    TEST_CHECK(fault_signo == SIGSEGV);
    TEST_CHECK(fault_code == SEGV_ACCERR);
    TEST_CHECK(fault_addr == reinterpret_cast<uint64_t>(prot_none));
    TEST_CHECK(fault_frame_addr == fault_addr);
    CheckFaultEsrWithDfsc(kEsrECDataAbort, true, kEsrDFSCTranslation);
    TEST_PCHECK(munmap(prot_none, kPageSize) == 0);

    // A read from a PROT_NONE page clears WnR and is a translation fault.
    prot_none = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(prot_none != MAP_FAILED);
    (void)*static_cast<volatile char*>(prot_none);
    TEST_PCHECK(mprotect(prot_none, kPageSize, PROT_NONE) == 0);
    ResetFaultObservation();
    TriggerFault(prot_none, FaultAccess::kRead);
    TEST_CHECK(fault_signo == SIGSEGV);
    TEST_CHECK(fault_code == SEGV_ACCERR);
    TEST_CHECK(fault_addr == reinterpret_cast<uint64_t>(prot_none));
    TEST_CHECK(fault_frame_addr == fault_addr);
    CheckFaultEsrWithDfsc(kEsrECDataAbort, false, kEsrDFSCTranslation);
    TEST_PCHECK(munmap(prot_none, kPageSize) == 0);

    // A read with no mapping is a translation fault.
    void* two_pages = mmap(nullptr, 2 * kPageSize, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(two_pages != MAP_FAILED);
    void* unmapped = static_cast<char*>(two_pages) + kPageSize;
    TEST_PCHECK(munmap(unmapped, kPageSize) == 0);
    ResetFaultObservation();
    TriggerFault(unmapped, FaultAccess::kRead);
    TEST_CHECK(fault_signo == SIGSEGV);
    TEST_CHECK(fault_code == SEGV_MAPERR);
    TEST_CHECK(fault_addr == reinterpret_cast<uint64_t>(unmapped));
    TEST_CHECK(fault_frame_addr == fault_addr);
    CheckFaultEsrWithDfsc(kEsrECDataAbort, false, kEsrDFSCTranslation);
    TEST_PCHECK(munmap(two_pages, kPageSize) == 0);

    // An instruction fetch is an instruction abort without WnR.
    void* exec_page = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(exec_page != MAP_FAILED);
    *static_cast<volatile uint32_t*>(exec_page) = 0x52800000;
    TEST_PCHECK(mprotect(exec_page, kPageSize, PROT_NONE) == 0);
    ResetFaultObservation();
    TriggerFault(exec_page, FaultAccess::kExecute);
    TEST_CHECK(fault_signo == SIGSEGV);
    TEST_CHECK(fault_code == SEGV_ACCERR);
    TEST_CHECK(fault_addr == reinterpret_cast<uint64_t>(exec_page));
    TEST_CHECK(fault_frame_addr == fault_addr);
    CheckFaultEsr(kEsrECInstructionAbort, false);
    TEST_PCHECK(munmap(exec_page, kPageSize) == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, Arm64SignalFrameOmitsFaultAddressTag) {
  const auto rest = [] {
    struct sigaction sa = {};
    sa.sa_sigaction = RecordFault;
    sa.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGSEGV, &sa, nullptr) == 0);
    TEST_PCHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);

    void* page =
        mmap(nullptr, kPageSize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(page != MAP_FAILED);
    constexpr uintptr_t kTaskSize48 = uintptr_t{1} << 48;
    for (uintptr_t addr : {reinterpret_cast<uintptr_t>(page), kTaskSize48}) {
      ResetFaultObservation();
      TriggerFault(reinterpret_cast<void*>(addr | (1ULL << 57)),
                   FaultAccess::kRead);
      TEST_CHECK(fault_signo == SIGSEGV);
      TEST_CHECK(fault_frame_addr == addr);
      CheckFaultEsrWithDfsc(kEsrECDataAbort, false, kEsrDFSCTranslation);

      ResetFaultObservation();
      if (sigsetjmp(fault_jmp, 1) == 0) {
        TEST_PCHECK(raise(SIGUSR1) == 0);
        TEST_CHECK(false);
      }
      TEST_CHECK(fault_signo == SIGUSR1);
      TEST_CHECK(fault_frame_addr == addr);
    }
    TEST_PCHECK(munmap(page, kPageSize) == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, ProtectionPreservesWarmPagesButNotColdNeighbors) {
  const auto rest = [] {
    struct sigaction sa = {};
    sa.sa_sigaction = RecordFault;
    sa.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGSEGV, &sa, nullptr) == 0);

    void* ro =
        mmap(nullptr, kPageSize, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(ro != MAP_FAILED);
    ResetFaultObservation();
    TriggerFault(ro, FaultAccess::kWrite);
    TEST_CHECK(fault_signo == SIGSEGV && fault_code == SEGV_ACCERR);
    TEST_CHECK(fault_addr == reinterpret_cast<uint64_t>(ro));
    TEST_CHECK(fault_frame_addr == reinterpret_cast<uint64_t>(ro));
    CheckFaultEsrWithDfsc(kEsrECDataAbort, true, kEsrDFSCTranslation);
    TEST_PCHECK(munmap(ro, kPageSize) == 0);

    void* mapping = mmap(nullptr, 5 * kPageSize, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(mapping != MAP_FAILED);
    auto* pages = static_cast<char*>(mapping) + kPageSize;
    TEST_PCHECK(mprotect(pages, 3 * kPageSize, PROT_READ | PROT_WRITE) == 0);
    *static_cast<volatile char*>(pages) = 1;
    *static_cast<volatile char*>(pages + 2 * kPageSize) = 1;
    TEST_PCHECK(mprotect(pages, 3 * kPageSize, PROT_READ) == 0);

    ResetFaultObservation();
    TriggerFault(pages + kPageSize, FaultAccess::kWrite);
    TEST_CHECK(fault_signo == SIGSEGV && fault_code == SEGV_ACCERR);
    TEST_CHECK(fault_addr == reinterpret_cast<uint64_t>(pages + kPageSize));
    TEST_CHECK(fault_frame_addr == fault_addr);
    CheckFaultEsrWithDfsc(kEsrECDataAbort, true, kEsrDFSCTranslation);

    ResetFaultObservation();
    TriggerFault(pages, FaultAccess::kWrite);
    TEST_CHECK(fault_signo == SIGSEGV && fault_code == SEGV_ACCERR);
    TEST_CHECK(fault_addr == reinterpret_cast<uint64_t>(pages));
    TEST_CHECK(fault_frame_addr == fault_addr);
    CheckFaultEsrWithDfsc(kEsrECDataAbort, true, kEsrDFSCPermission);
    TEST_PCHECK(munmap(mapping, 5 * kPageSize) == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

// A write fault in a file mapping makes only its own page present when the
// file offset keeps any huge page from translating the mapping, so a write to
// an untouched page after mprotect is a translation fault.
TEST(SigactionTest, ProtectionKeepsColdPagesOfUnalignedFileMappingAbsent) {
  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_RDWR));
  ASSERT_THAT(ftruncate(fd.get(), kHugePageSize + kPageSize),
              SyscallSucceeds());

  const auto rest = [file_fd = fd.get()] {
    struct sigaction sa = {};
    sa.sa_sigaction = RecordFault;
    sa.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGSEGV, &sa, nullptr) == 0);

    // Map kHugePageSize bytes of the file from offset kPageSize at a
    // kHugePageSize-aligned address.
    void* reserve = mmap(nullptr, 2 * kHugePageSize, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(reserve != MAP_FAILED);
    char* const pages = reinterpret_cast<char*>(
        (reinterpret_cast<uintptr_t>(reserve) + kHugePageSize - 1) &
        ~(kHugePageSize - 1));
    TEST_PCHECK(mmap(pages, kHugePageSize, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_FIXED, file_fd, kPageSize) == pages);
    *static_cast<volatile char*>(pages) = 1;
    TEST_PCHECK(mprotect(pages, kHugePageSize, PROT_READ) == 0);

    char* const cold = pages + kHugePageSize / 2;
    ResetFaultObservation();
    TriggerFault(cold, FaultAccess::kWrite);
    TEST_CHECK(fault_signo == SIGSEGV && fault_code == SEGV_ACCERR);
    TEST_CHECK(fault_addr == reinterpret_cast<uint64_t>(cold));
    TEST_CHECK(fault_frame_addr == fault_addr);
    CheckFaultEsrWithDfsc(kEsrECDataAbort, true, kEsrDFSCTranslation);
    TEST_PCHECK(munmap(reserve, 2 * kHugePageSize) == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, Arm64AbortsOutsideUserspaceReportLevelZeroTranslation) {
  const auto rest = [] {
    struct sigaction sa = {};
    sa.sa_sigaction = RecordFault;
    sa.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGSEGV, &sa, nullptr) == 0);

    void* addr = reinterpret_cast<void*>(0xffffffffffff0000ULL);
    for (FaultAccess access :
         {FaultAccess::kRead, FaultAccess::kWrite, FaultAccess::kExecute}) {
      ResetFaultObservation();
      TriggerFault(addr, access);
      TEST_CHECK(fault_signo == SIGSEGV);
      TEST_CHECK(fault_code == SEGV_MAPERR);
      TEST_CHECK(fault_saw_esr);
      const uint64_t ec = access == FaultAccess::kExecute
                              ? kEsrECInstructionAbort
                              : kEsrECDataAbort;
      const uint64_t wnr = access == FaultAccess::kWrite ? kEsrWnR : 0;
      TEST_CHECK(fault_esr ==
                 ((ec << kEsrECShift) | kEsrIL | wnr | kEsrDFSCTranslation));
    }
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, ForkPreservesOnlyInstalledPrivateTranslations) {
  const auto platform = GvisorPlatform();
  SKIP_IF(platform != Platform::kNative && platform != Platform::kKVM);

  const auto rest = [platform] {
    struct sigaction sa = {};
    sa.sa_sigaction = RecordFault;
    sa.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGSEGV, &sa, nullptr) == 0);

    void* mapping = mmap(nullptr, 5 * kPageSize, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(mapping != MAP_FAILED);
    auto* pages = static_cast<unsigned char*>(mapping) + kPageSize;
    TEST_PCHECK(mprotect(pages, 3 * kPageSize, PROT_READ | PROT_WRITE) == 0);
    *static_cast<volatile unsigned char*>(pages) = 0x5a;
    *static_cast<volatile unsigned char*>(pages + 2 * kPageSize) = 0xa5;
    TEST_PCHECK(mprotect(pages + 2 * kPageSize, kPageSize, PROT_NONE) == 0);

    PosixErrorOr<int> result = InForkedProcess([pages, platform] {
      // Do not read the cold middle page before this mprotect, so it
      // remains without an installed translation.
      ResetFaultObservation();
      TriggerFault(pages + 2 * kPageSize, FaultAccess::kRead);
      TEST_CHECK(fault_signo == SIGSEGV);
      TEST_CHECK(fault_code == SEGV_ACCERR);
      TEST_CHECK(fault_addr ==
                 reinterpret_cast<uint64_t>(pages + 2 * kPageSize));
      TEST_PCHECK(mprotect(pages, 3 * kPageSize, PROT_READ) == 0);
      for (size_t i = 0; i < 3; ++i) {
        auto* addr = pages + i * kPageSize;
        ResetFaultObservation();
        TriggerFault(addr, FaultAccess::kWrite);
        TEST_CHECK(fault_signo == SIGSEGV);
        TEST_CHECK(fault_code == SEGV_ACCERR);
        TEST_CHECK(fault_addr == reinterpret_cast<uint64_t>(addr));
        TEST_CHECK(fault_frame_addr == fault_addr);
        CheckFaultEsr(kEsrECDataAbort, true);
        const uint64_t dfsc = fault_esr & kEsrDFSCTypeMask;
        if (i == 1) {
          TEST_CHECK(dfsc == kEsrDFSCTranslation);
        } else {
          // Linux can clear the access flag when copying a PTE at fork.
          TEST_CHECK(
              dfsc == kEsrDFSCPermission ||
              (platform == Platform::kNative && dfsc == kEsrDFSCAccessFlag));
        }
      }
      TEST_CHECK(*static_cast<volatile unsigned char*>(pages) == 0x5a);
      TEST_CHECK(*static_cast<volatile unsigned char*>(pages + 2 * kPageSize) ==
                 0xa5);
    });
    TEST_CHECK(result.ok());
    TEST_CHECK(result.ValueOrDie() == 0);

    TEST_PCHECK(munmap(mapping, 5 * kPageSize) == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, Arm64FaultLatchAcrossSynchronousExceptions) {
  const auto rest = [] {
    struct sigaction sa = {};
    sa.sa_sigaction = RecordFault;
    sa.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGSEGV, &sa, nullptr) == 0);
    TEST_PCHECK(sigaction(SIGTRAP, &sa, nullptr) == 0);
    TEST_PCHECK(sigaction(SIGBUS, &sa, nullptr) == 0);
    TEST_PCHECK(sigaction(SIGILL, &sa, nullptr) == 0);
    TEST_PCHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);

    void* page =
        mmap(nullptr, kPageSize, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(page != MAP_FAILED);
    ResetFaultObservation();
    TriggerFault(page, FaultAccess::kWrite);
    TEST_CHECK(fault_signo == SIGSEGV);
    TEST_CHECK(fault_code == SEGV_ACCERR);
    TEST_CHECK(fault_addr == reinterpret_cast<uint64_t>(page));
    TEST_CHECK(fault_frame_addr == reinterpret_cast<uint64_t>(page));
    CheckFaultEsrWithDfsc(kEsrECDataAbort, true, kEsrDFSCTranslation);
    const uint64_t saved_fault_esr = fault_esr;

    // BRK preserves the latched fault address and ESR.
    ResetFaultObservation();
    if (sigsetjmp(fault_jmp, 1) == 0) {
      asm volatile("brk #0" ::: "memory");
      TEST_CHECK(false);
    }
    TEST_CHECK(fault_signo == SIGTRAP);
    TEST_CHECK(fault_code == TRAP_BRKPT);
    TEST_CHECK(fault_saw_fpsimd);
    TEST_CHECK(fault_saw_esr);
    TEST_CHECK(fault_frame_addr == reinterpret_cast<uint64_t>(page));
    TEST_CHECK(fault_esr == saved_fault_esr);

    // A misaligned branch raises a PC alignment exception.
    ResetFaultObservation();
    constexpr uintptr_t kMisalignedPC = 0x1001;
    if (sigsetjmp(fault_jmp, 1) == 0) {
      asm volatile("br %0" : : "r"(kMisalignedPC) : "memory");
      TEST_CHECK(false);
    }
    TEST_CHECK(fault_signo == SIGBUS);
    TEST_CHECK(fault_code == BUS_ADRALN);
    TEST_CHECK(fault_addr == kMisalignedPC);
    TEST_CHECK(fault_frame_addr == 0);
    TEST_CHECK(fault_saw_fpsimd);
    TEST_CHECK(fault_saw_esr);
    TEST_CHECK((fault_esr >> kEsrECShift) == 0x22);

    // UDF clears the latch for both SIGILL and subsequent signals.
    ResetFaultObservation();
    if (sigsetjmp(fault_jmp, 1) == 0) {
      asm volatile("udf #0" ::: "memory");
      TEST_CHECK(false);
    }
    TEST_CHECK(fault_signo == SIGILL);
    TEST_CHECK(fault_frame_addr == 0);
    TEST_CHECK(!fault_saw_esr);

    ResetFaultObservation();
    if (sigsetjmp(fault_jmp, 1) == 0) {
      TEST_PCHECK(raise(SIGUSR1) == 0);
      TEST_CHECK(false);
    }
    TEST_CHECK(fault_signo == SIGUSR1);
    TEST_CHECK(fault_frame_addr == 0);
    TEST_CHECK(!fault_saw_esr);
    TEST_PCHECK(munmap(page, kPageSize) == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, FaultEsrSurvivesPtraceSignalAndSiginfoReplacement) {
  const auto rest = [] {
    constexpr int kReplacementValue = 0x1234;
    pid_t child = fork();
    if (child == 0) {
      TEST_PCHECK(ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == 0);
      struct sigaction sa = {};
      sa.sa_sigaction = RecordFault;
      sa.sa_flags = SA_SIGINFO;
      TEST_PCHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);
      TEST_PCHECK(raise(SIGSTOP) == 0);
      void* page = mmap(nullptr, kPageSize, PROT_READ,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      TEST_PCHECK(page != MAP_FAILED);
      ResetFaultObservation();
      TriggerFault(page, FaultAccess::kWrite);
      TEST_CHECK(fault_signo == SIGUSR1 && fault_code == SI_QUEUE);
      TEST_CHECK(fault_queued_value == kReplacementValue);
      TEST_CHECK(fault_frame_addr == reinterpret_cast<uint64_t>(page));
      CheckFaultEsrWithDfsc(kEsrECDataAbort, true, kEsrDFSCTranslation);
      _exit(0);
    }
    TEST_PCHECK(child > 0);
    int status;
    TEST_PCHECK(waitpid(child, &status, 0) == child);
    TEST_CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
    TEST_PCHECK(ptrace(PTRACE_CONT, child, nullptr, nullptr) == 0);
    TEST_PCHECK(waitpid(child, &status, 0) == child);
    TEST_CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSEGV);
    siginfo_t info = {};
    info.si_signo = SIGUSR1;
    info.si_code = SI_QUEUE;
    info.si_value.sival_int = kReplacementValue;
    TEST_PCHECK(ptrace(PTRACE_SETSIGINFO, child, nullptr, &info) == 0);
    TEST_PCHECK(ptrace(PTRACE_CONT, child, nullptr, SIGUSR1) == 0);
    TEST_PCHECK(waitpid(child, &status, 0) == child);
    TEST_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

}  // namespace

namespace {

// The zero-magic end record must have size zero on sigreturn.
void CorruptTrailerEndRecord(int, siginfo_t*, void* ctx) {
  Aarch64Ctx* end = FindEndRecord(static_cast<ucontext_t*>(ctx));
  if (end == nullptr) {
    _exit(1);
  }
  end->size = 16;
}

// Exits 0 when the kernel forces SIGSEGV after a rejected sigreturn.
void ExitOnSigsegv(int) { _exit(0); }

}  // namespace

// Linux parse_user_sigframe() rejects a frame whose end record is {0, nonzero}
// and sigreturn then forces SIGSEGV on the thread instead of resuming it.
TEST(SigactionTest, SigreturnRejectsMalformedEndRecord) {
  const auto rest = [] {
    struct sigaction usr1 = {};
    usr1.sa_sigaction = CorruptTrailerEndRecord;
    usr1.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaddset(&usr1.sa_mask, SIGSEGV) == 0);
    TEST_PCHECK(sigaction(SIGUSR1, &usr1, nullptr) == 0);

    struct sigaction segv = {};
    segv.sa_handler = ExitOnSigsegv;
    TEST_PCHECK(sigaction(SIGSEGV, &segv, nullptr) == 0);

    TEST_PCHECK(raise(SIGUSR1) == 0);
    // Not reached: the rejected sigreturn exits through ExitOnSigsegv.
    _exit(1);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, BadSigreturnInGapClearsHardwareFault) {
  const auto rest = [] {
    const size_t kStackSize = 16 * kPageSize;
    void* gap = mmap(nullptr, kPageSize + kStackSize, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(gap != MAP_FAILED);
    stack_t stack = {};
    stack.ss_sp = static_cast<char*>(gap) + kPageSize;
    stack.ss_size = kStackSize;
    TEST_PCHECK(sigaltstack(&stack, nullptr) == 0);
    TEST_PCHECK(munmap(gap, kPageSize) == 0);

    struct sigaction segv = {};
    segv.sa_sigaction = RecordFault;
    segv.sa_flags = SA_SIGINFO | SA_ONSTACK;
    TEST_PCHECK(sigaction(SIGSEGV, &segv, nullptr) == 0);

    ResetFaultObservation();
    TriggerFault(gap, FaultAccess::kRead);
    TEST_CHECK(fault_frame_addr == reinterpret_cast<uintptr_t>(gap));
    TEST_CHECK(fault_saw_esr);

    struct sigaction usr1 = {};
    usr1.sa_sigaction = [](int, siginfo_t*, void* ctx) {
      auto* uc = static_cast<ucontext_t*>(ctx);
      uc->uc_mcontext.sp = reinterpret_cast<uintptr_t>(uc->uc_stack.ss_sp) - 16;
      const_cast<Aarch64Ctx*>(ReservedBegin(uc))->magic = 0xdeadbeef;
    };
    usr1.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGUSR1, &usr1, nullptr) == 0);

    ResetFaultObservation();
    if (sigsetjmp(fault_jmp, 1) == 0) {
      TEST_PCHECK(raise(SIGUSR1) == 0);
      TEST_CHECK(false);
    }
    TEST_CHECK(fault_signo == SIGSEGV && fault_code == SEGV_ACCERR);
    TEST_CHECK(fault_addr == reinterpret_cast<uintptr_t>(stack.ss_sp) - 16);
    TEST_CHECK(fault_frame_addr == 0);
    TEST_CHECK(fault_saw_fpsimd && !fault_saw_esr);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

// The page whose end holds x0 to x8 of the frame that
// SigreturnAfterInaccessibleRegisters builds, and the SP that frame saves.
char* inaccessible_page = nullptr;
uint64_t recovery_sp = 0;

// The SP that the SIGSEGV handler runs on, and the SP that its frame saves.
volatile uint64_t fault_handler_sp = 0;
volatile uint64_t fault_interrupted_sp = 0;

void RecordFaultStack(int sig, siginfo_t* info, void* ctx) {
  uint64_t sp;
  __asm__ volatile("mov %0, sp" : "=r"(sp));
  fault_handler_sp = sp;
  fault_interrupted_sp = static_cast<ucontext_t*>(ctx)->uc_mcontext.sp;
  RecordFault(sig, info, ctx);
}

[[noreturn]] void SigreturnFrom(void* frame) {
  register uint64_t x8 __asm__("x8") = __NR_rt_sigreturn;
  __asm__ volatile(
      "mov sp, %0\n"
      "svc 0\n"
      "brk #0\n"
      :
      : "r"(frame), "r"(x8)
      : "memory");
  __builtin_unreachable();
}

// A frame outside the user address space fails the extent check before
// sigreturn can replace SP with the contents of an unreadable register.
TEST(SigactionTest, SigreturnOutsideUserAddressSpacePreservesSP) {
  const auto rest = [] {
    // Find the first arm64 address limit that cannot be mapped. An existing
    // mapping also establishes that the address is in range.
    void* frame = reinterpret_cast<void*>(uintptr_t{1} << 52);
    for (int bits : {39, 48}) {
      void* addr = reinterpret_cast<void*>(uintptr_t{1} << bits);
      void* page =
          mmap(addr, kPageSize, PROT_NONE,
               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      if (page == MAP_FAILED) {
        if (errno == EEXIST) {
          continue;
        }
        TEST_PCHECK(errno == ENOMEM);
      } else {
        TEST_PCHECK(munmap(page, kPageSize) == 0);
        if (page != addr) {
          // Kernels before MAP_FIXED_NOREPLACE treat addr as a hint and
          // return a different page. Keep the default 1<<52 frame, which
          // is outside the user address space on those kernels.
          break;
        }
        continue;
      }
      frame = addr;
      break;
    }

    stack_t stack = {};
    stack.ss_size = 16 * kPageSize;
    stack.ss_sp = mmap(nullptr, stack.ss_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(stack.ss_sp != MAP_FAILED);
    TEST_PCHECK(sigaltstack(&stack, nullptr) == 0);
    struct sigaction segv = {};
    segv.sa_sigaction = RecordFaultStack;
    segv.sa_flags = SA_SIGINFO | SA_ONSTACK;
    TEST_PCHECK(sigaction(SIGSEGV, &segv, nullptr) == 0);

    ResetFaultObservation();
    if (sigsetjmp(fault_jmp, 1) == 0) {
      SigreturnFrom(frame);
    }
    TEST_CHECK(fault_signo == SIGSEGV);
    TEST_CHECK(fault_interrupted_sp == reinterpret_cast<uintptr_t>(frame));
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

// Copies the signal frame so that x0 to x8 end inaccessible_page and x9
// starts the next page, saves recovery_sp in it, makes inaccessible_page
// inaccessible, and returns through the copy.
void SigreturnAfterInaccessibleRegisters(int, siginfo_t* info, void* ctx) {
  constexpr size_t kX9Offset =
      sizeof(siginfo_t) + offsetof(ucontext_t, uc_mcontext) +
      offsetof(mcontext_t, regs) + 9 * sizeof(uint64_t);
  char* const frame = inaccessible_page + kPageSize - kX9Offset;
  memcpy(frame, info, sizeof(siginfo_t));
  memcpy(frame + sizeof(siginfo_t), ctx, sizeof(ucontext_t));
  reinterpret_cast<ucontext_t*>(frame + sizeof(siginfo_t))->uc_mcontext.sp =
      recovery_sp;
  TEST_PCHECK(mprotect(inaccessible_page, kPageSize, PROT_NONE) == 0);
  SigreturnFrom(frame);
}

// A sigreturn frame whose x0 to x8 end an inaccessible page restores the
// registers on the next page before it is rejected, so the SIGSEGV for the
// bad frame is handled on the stack that the frame saves.
TEST(SigactionTest, BadSigreturnRestoresRegistersAfterInaccessiblePage) {
  const auto rest = [] {
    const size_t kStackSize = 16 * kPageSize;
    void* stack = mmap(nullptr, kStackSize, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(stack != MAP_FAILED);
    recovery_sp = reinterpret_cast<uint64_t>(stack) + kStackSize;
    // The copied frame extends past the page after inaccessible_page.
    void* frame_pages = mmap(nullptr, 3 * kPageSize, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(frame_pages != MAP_FAILED);
    inaccessible_page = static_cast<char*>(frame_pages);

    struct sigaction segv = {};
    segv.sa_sigaction = RecordFaultStack;
    segv.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGSEGV, &segv, nullptr) == 0);
    struct sigaction usr1 = {};
    usr1.sa_sigaction = SigreturnAfterInaccessibleRegisters;
    usr1.sa_flags = SA_SIGINFO;
    TEST_PCHECK(sigaction(SIGUSR1, &usr1, nullptr) == 0);

    ResetFaultObservation();
    if (sigsetjmp(fault_jmp, 1) == 0) {
      TEST_PCHECK(raise(SIGUSR1) == 0);
      TEST_CHECK(false);
    }
    TEST_CHECK(fault_signo == SIGSEGV);
    TEST_CHECK(fault_addr == recovery_sp);
    TEST_CHECK(fault_interrupted_sp == recovery_sp);
    TEST_CHECK(fault_handler_sp >= reinterpret_cast<uint64_t>(stack) &&
               fault_handler_sp < recovery_sp);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

#endif  // defined(__aarch64__)

}  // namespace

}  // namespace testing
}  // namespace gvisor
