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

#define _GNU_SOURCE 1
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

__attribute__((noinline)) void Fault(void) {
  volatile int* foo = nullptr;
  *foo = 0;
}

int GetPcFromUcontext(ucontext_t* uc, uintptr_t* pc) {
#if defined(__x86_64__)
  *pc = uc->uc_mcontext.gregs[REG_RIP];
  return 1;
#elif defined(__i386__)
  *pc = uc->uc_mcontext.gregs[REG_EIP];
  return 1;
#elif defined(__aarch64__)
  *pc = uc->uc_mcontext.pc;
  return 1;
#else
  return 0;
#endif
}

// Each fault test faults in a child. A handler that returns would fault again,
// so the handler exits the child, and the exit status reports its check.
void InstallHandler(int sig, void (*handler)(int, siginfo_t*, void*)) {
  struct sigaction sa = {};
  sa.sa_sigaction = handler;
  sigfillset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO;
  TEST_PCHECK(sigaction(sig, &sa, nullptr) == 0);
}

void pc_handler(int sig, siginfo_t* siginfo, void* context) {
  uintptr_t pc;
  if (!GetPcFromUcontext(reinterpret_cast<ucontext_t*>(context), &pc)) {
    _exit(0);
  }
  // Expect Fault() to be at most 64 bytes in size.
  uintptr_t fault_addr = reinterpret_cast<uintptr_t>(&Fault);
  _exit(pc >= fault_addr && pc < fault_addr + 64 ? 0 : 1);
}

#if defined(__aarch64__)
#define APPLY_ADDRESS_TAG(addr) ((void*)((uint64_t)addr | (1ULL << 57)))

TEST(TaggedAddressesTest, MemoryFault) {
  void* addr = mmap(0, kPageSize, PROT_READ | PROT_WRITE,
                    MAP_ANONYMOUS | MAP_PRIVATE, 0, 0);
  ASSERT_NE(addr, MAP_FAILED);
  addr = APPLY_ADDRESS_TAG(addr);
  ((uint64_t*)addr)[0] =
      5;  // trigger a memory fault that is handled in the Sentry.
  EXPECT_THAT(munmap(addr, kPageSize), SyscallSucceeds());
}
#endif

TEST(FaultTest, InRange) {
  const auto rest = [] {
    InstallHandler(SIGSEGV, pc_handler);
    Fault();
    _exit(2);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

#if defined(__x86_64__)
// X86_TRAP_PF, the page fault exception vector.
constexpr greg_t kTrapPageFault = 14;

void trapno_handler(int sig, siginfo_t* siginfo, void* context) {
  ucontext_t* uc = reinterpret_cast<ucontext_t*>(context);
  _exit(uc->uc_mcontext.gregs[REG_TRAPNO] == kTrapPageFault ? 0 : 1);
}

// A SIGSEGV that a page fault raises reports the page fault vector in
// REG_TRAPNO, as Linux does.
TEST(FaultTest, PageFaultReportsTrapno) {
  const auto rest = [] {
    InstallHandler(SIGSEGV, trapno_handler);
    Fault();
    _exit(2);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

// A SIGBUS that a page fault raises also reports the page fault vector. A read
// of a shared mapping beyond the end of its file raises one.
TEST(FaultTest, BusErrorReportsTrapno) {
  const auto rest = [] {
    int fd = memfd_create("fault", 0);
    TEST_PCHECK(fd >= 0);
    void* addr = mmap(nullptr, kPageSize, PROT_READ, MAP_SHARED, fd, 0);
    TEST_PCHECK(addr != MAP_FAILED);
    InstallHandler(SIGBUS, trapno_handler);
    static_cast<void>(*static_cast<volatile char*>(addr));
    _exit(2);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

// The same holds for a regular file. In gVisor, the host may map such a file
// and raise the SIGBUS itself.
TEST(FaultTest, RegularFileBusErrorReportsTrapno) {
  // ptrace does not expose the trap number of a SIGBUS that the host raises.
  SKIP_IF(GvisorPlatform() == Platform::kPtrace);
  const std::string path = NewTempAbsPath();
  const auto rest = [&] {
    int fd = open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
    TEST_PCHECK(fd >= 0);
    void* addr = mmap(nullptr, kPageSize, PROT_READ, MAP_SHARED, fd, 0);
    TEST_PCHECK(addr != MAP_FAILED);
    InstallHandler(SIGBUS, trapno_handler);
    static_cast<void>(*static_cast<volatile char*>(addr));
    _exit(2);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(unlink(path.c_str()), SyscallSucceeds());
}

volatile greg_t last_trapno;
volatile bool jump_out;
sigjmp_buf jump_env;

void last_trapno_handler(int sig, siginfo_t* siginfo, void* context) {
  ucontext_t* uc = reinterpret_cast<ucontext_t*>(context);
  last_trapno = uc->uc_mcontext.gregs[REG_TRAPNO];
  if (jump_out) {
    jump_out = false;
    siglongjmp(jump_env, 1);
  }
}

// As on Linux, only a fault that raises a signal changes REG_TRAPNO. A fault
// that is handled without a signal, such as a demand fault, or an emulated
// instruction, such as CPUID, leaves it unchanged.
TEST(FaultTest, OnlyFaultSignalsChangeTrapno) {
  const auto rest = [] {
    InstallHandler(SIGSEGV, last_trapno_handler);
    TEST_PCHECK(raise(SIGSEGV) == 0);
    const greg_t before = last_trapno;

    constexpr size_t kLength = 8 << 20;
    void* addr = mmap(nullptr, kLength, PROT_READ | PROT_WRITE,
                      MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    TEST_PCHECK(addr != MAP_FAILED);
    *static_cast<volatile char*>(addr) = 1;
    TEST_PCHECK(raise(SIGSEGV) == 0);
    TEST_CHECK(last_trapno == before);

    jump_out = true;
    if (sigsetjmp(jump_env, 1) == 0) {
      Fault();
    }
    TEST_CHECK(last_trapno == kTrapPageFault);

    // GetCPUVendor executes CPUID.
    static_cast<void>(GetCPUVendor());
    TEST_PCHECK(raise(SIGSEGV) == 0);
    TEST_CHECK(last_trapno == kTrapPageFault);
    _exit(0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

// As on Linux, a child of fork() keeps its parent's REG_TRAPNO.
TEST(FaultTest, ForkKeepsTrapno) {
  const auto rest = [] {
    InstallHandler(SIGSEGV, last_trapno_handler);
    jump_out = true;
    if (sigsetjmp(jump_env, 1) == 0) {
      Fault();
    }
    TEST_CHECK(last_trapno == kTrapPageFault);

    pid_t child = fork();
    if (child == 0) {
      last_trapno = 0;
      TEST_PCHECK(raise(SIGSEGV) == 0);
      _exit(last_trapno == kTrapPageFault ? 0 : 1);
    }
    TEST_PCHECK(child > 0);
    int status;
    TEST_PCHECK(waitpid(child, &status, 0) == child);
    TEST_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    _exit(0);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}
#endif  // defined(__x86_64__)

}  // namespace

}  // namespace testing
}  // namespace gvisor
