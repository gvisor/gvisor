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
#include <initializer_list>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/cleanup.h"
#include "test/util/multiprocess_util.h"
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

#if defined(__aarch64__)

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
volatile bool fault_saw_fpsimd = false;
volatile bool fault_saw_esr = false;
volatile uint64_t fault_esr = 0;

void RecordFault(int sig, siginfo_t* info, void* ctx) {
  const ucontext_t* uc = reinterpret_cast<const ucontext_t*>(ctx);
  fault_signo = sig;
  fault_code = info->si_code;
  if (info->si_code != SI_USER) {
    fault_addr = reinterpret_cast<uint64_t>(info->si_addr);
  }
  const Aarch64Ctx* first = ReservedBegin(uc);
  const Aarch64Ctx* end = ReservedEnd(uc);
  if (first + 1 <= end && first->magic == kFpsimdMagic &&
      first->size == kFpsimdRecordSize) {
    fault_saw_fpsimd = true;
    const Aarch64Ctx* next = NextRecord(first);
    if (next + 1 <= end && next->magic == kEsrMagic &&
        next->size == kEsrRecordSize) {
      fault_saw_esr = true;
      fault_esr = reinterpret_cast<const EsrRecord*>(next)->esr;
    }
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
  fault_saw_fpsimd = false;
  fault_saw_esr = false;
  fault_esr = 0;
}

void CheckFaultEsr(bool reports_esr, uint64_t ec, bool wnr,
                   bool check_dfsc_type, uint64_t dfsc_type) {
  TEST_CHECK(fault_saw_fpsimd);
  TEST_CHECK(fault_saw_esr == reports_esr);
  if (!reports_esr) {
    return;
  }
  TEST_CHECK(((fault_esr >> kEsrECShift) & 0x3f) == ec);
  TEST_CHECK(((fault_esr >> 25) & 1) == 1);
  TEST_CHECK(((fault_esr >> 6) & 1) == (wnr ? 1 : 0));
  if (check_dfsc_type) {
    TEST_CHECK((fault_esr & kEsrDFSCTypeMask) == dfsc_type);
  }
}

void CheckPtraceFaultEsr(std::initializer_list<int> siginfo_signals,
                         int resume_signal, int expected_code) {
  const auto platform = GvisorPlatform();
  const bool expect_esr =
      platform == Platform::kNative ||
      (resume_signal == SIGSEGV && platform != Platform::kPtrace);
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
    CheckFaultEsr(expect_esr, kEsrECDataAbort, true, false, 0);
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
  // ptrace cannot see whether a fault was a read or a write, so gVisor
  // leaves the ESR record out rather than report a guess.
  const bool reports_esr = GvisorPlatform() != Platform::kPtrace;
  const auto rest = [reports_esr] {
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
    CheckFaultEsr(reports_esr, kEsrECDataAbort, true, true, kEsrDFSCPermission);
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
    CheckFaultEsr(reports_esr, kEsrECDataAbort, true, true,
                  kEsrDFSCTranslation);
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
    CheckFaultEsr(reports_esr, kEsrECDataAbort, false, true,
                  kEsrDFSCTranslation);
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
    CheckFaultEsr(reports_esr, kEsrECDataAbort, false, true,
                  kEsrDFSCTranslation);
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
    CheckFaultEsr(reports_esr, kEsrECInstructionAbort, false, false, 0);
    TEST_PCHECK(munmap(exec_page, kPageSize) == 0);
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

#endif  // defined(__aarch64__)

}  // namespace

}  // namespace testing
}  // namespace gvisor
