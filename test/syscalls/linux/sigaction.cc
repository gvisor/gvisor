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

#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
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

void RecordFaultContext(int sig, siginfo_t* info, void* ctx) {
  ucontext_t* uc = reinterpret_cast<ucontext_t*>(ctx);
  faultTrapno = uc->uc_mcontext.gregs[REG_TRAPNO];
  faultErr = uc->uc_mcontext.gregs[REG_ERR];
  faultSigno = info->si_signo;
  faultCode = info->si_code;
  faultAddr = info->si_addr;
  siglongjmp(faultJmpbuf, 1);
}

struct FaultContext {
  greg_t trapno;
  greg_t err;
  int signo;
  int code;
  void* addr;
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
  return {faultTrapno, faultErr, faultSigno, faultCode, faultAddr};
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
    FaultContext writeUnmapped =
        ObserveFaultContext(addr, FaultAccess::kWrite);
    TEST_CHECK(writeUnmapped.trapno == kX86TrapPageFault);
    TEST_CHECK(writeUnmapped.err == (kPFUser | kPFWrite));
    FaultContext execUnmapped =
        ObserveFaultContext(addr, FaultAccess::kExecute);
    TEST_CHECK(execUnmapped.trapno == kX86TrapPageFault);
    TEST_CHECK(execUnmapped.err == (kPFUser | kPFInstr));

    // A write to a read-only page finds a page.
    void* ro = mmap(nullptr, kPageSize, PROT_READ,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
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
    void* roCold = mmap(nullptr, kPageSize, PROT_READ,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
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

    void* nxCold = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_PCHECK(nxCold != MAP_FAILED);
    FaultContext execNxCold =
        ObserveFaultContext(nxCold, FaultAccess::kExecute);
    TEST_CHECK(execNxCold.trapno == kX86TrapPageFault);
    TEST_CHECK(execNxCold.err == (kPFUser | kPFInstr | kPFProt));
    TEST_CHECK(execNxCold.signo == SIGSEGV);
    TEST_CHECK(execNxCold.code == SEGV_ACCERR);
    TEST_CHECK(execNxCold.addr == nxCold);
    TEST_PCHECK(munmap(nxCold, kPageSize) == 0);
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
    TEST_CHECK(bus.trapno == kX86TrapPageFault);
    // A SIGBUS finds no page, so the present bit stays clear.
    TEST_CHECK(bus.err == kPFUser);
    TEST_PCHECK(munmap(addr, kPageSize) == 0);
    TEST_PCHECK(close(fd) == 0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

TEST(SigactionTest, FaultTrapRetainedAcrossNonFaultSignals) {
  const auto rest = [] {
    // Establish a known retained trap number/error with a fault whose PTE
    // is present, so PF_PROT is set.
    void* ro = mmap(nullptr, kPageSize, PROT_READ,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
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

}  // namespace

#endif  // defined(__x86_64__)

}  // namespace

}  // namespace testing
}  // namespace gvisor
