// Copyright 2026 The gVisor Authors.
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

// Freestanding (no-libc) execve workload for testing clear_child_tid.
//
// Standard libc startup calls set_tid_address(2), overwriting any
// clear_child_tid address preserved across execve(2). This binary uses raw
// syscalls only so it preserves whatever clear_child_tid the kernel left after
// execve(2).
//
// Usage:
//   exec_cleartid_workload <addr_dec> <fd_dec> <len_dec> [wfd rfd]
//
// Maps <fd> MAP_SHARED|MAP_FIXED at <addr>, spawns a CLONE_VM|CLONE_THREAD
// sibling (without CLONE_FILES) so mm users > 1, optionally writes 1 byte to
// <wfd> and reads 1 byte from <rfd>, then exits only the main thread via
// SYS_exit(0).

#include <asm/unistd.h>
#include <linux/errno.h>
#include <linux/mman.h>
#include <linux/sched.h>
#include <stdint.h>

#if defined(__x86_64__)
static long sys6(long nr, long a0, long a1, long a2, long a3, long a4,
                 long a5) {
  register long r10 __asm__("r10") = a3;
  register long r8 __asm__("r8") = a4;
  register long r9 __asm__("r9") = a5;
  long ret;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8),
                     "r"(r9)
                   : "rcx", "r11", "memory");
  return ret;
}

__asm__(
    ".text\n"
    ".globl _start\n"
    ".type _start, @function\n"
    "_start:\n"
    "  movq %rsp, %rdi\n"
    "  andq $-16, %rsp\n"
    "  call workload_main\n"
    "  ud2\n");

extern long clone_thread(void (*fn)(void*), void* stack_top,
                         unsigned long flags, void* arg);
__asm__(
    ".text\n"
    ".globl clone_thread\n"
    ".type clone_thread, @function\n"
    "clone_thread:\n"
    "  andq $-16, %rsi\n"
    "  subq $16, %rsi\n"
    "  movq %rdi, (%rsi)\n"
    "  movq %rcx, 8(%rsi)\n"
    "  movq %rdx, %rdi\n"
    "  xorl %edx, %edx\n"
    "  xorl %r10d, %r10d\n"
    "  xorl %r8d, %r8d\n"
    "  movl $56, %eax\n" /* __NR_clone */
    "  syscall\n"
    "  testq %rax, %rax\n"
    "  jz 1f\n"
    "  ret\n"
    "1:\n"
    "  popq %rax\n"
    "  popq %rdi\n"
    "  call *%rax\n"
    "  xorl %edi, %edi\n"
    "  movl $231, %eax\n" /* __NR_exit_group */
    "  syscall\n"
    "  ud2\n");
#elif defined(__aarch64__)
static long sys6(long nr, long a0, long a1, long a2, long a3, long a4,
                 long a5) {
  register long x8 __asm__("x8") = nr;
  register long x0 __asm__("x0") = a0;
  register long x1 __asm__("x1") = a1;
  register long x2 __asm__("x2") = a2;
  register long x3 __asm__("x3") = a3;
  register long x4 __asm__("x4") = a4;
  register long x5 __asm__("x5") = a5;
  __asm__ volatile("svc #0"
                   : "+r"(x0)
                   : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                   : "memory", "cc");
  return x0;
}

__asm__(
    ".text\n"
    ".globl _start\n"
    ".type _start, @function\n"
    ".p2align 2\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  bl workload_main\n"
    "  brk #0\n");

extern long clone_thread(void (*fn)(void*), void* stack_top,
                         unsigned long flags, void* arg);
__asm__(
    ".text\n"
    ".globl clone_thread\n"
    ".type clone_thread, @function\n"
    ".p2align 2\n"
    "clone_thread:\n"
    "  and x1, x1, #-16\n"
    "  stp x0, x3, [x1, #-16]!\n"
    "  mov x0, x2\n"
    "  mov x2, #0\n"
    "  mov x3, #0\n"
    "  mov x4, #0\n"
    "  mov x8, #220\n" /* __NR_clone */
    "  svc #0\n"
    "  cbz x0, 1f\n"
    "  ret\n"
    "1:\n"
    "  ldp x1, x0, [sp], #16\n"
    "  blr x1\n"
    "  mov x0, #0\n"
    "  mov x8, #94\n" /* __NR_exit_group */
    "  svc #0\n"
    "  brk #0\n");
#else
#error "unsupported architecture"
#endif

static __attribute__((noreturn)) void sys_exit_group(long code) {
  for (;;) {
    sys6(__NR_exit_group, code, 0, 0, 0, 0, 0);
  }
}

static __attribute__((noreturn)) void sys_exit_thread(long code) {
  for (;;) {
    sys6(__NR_exit, code, 0, 0, 0, 0, 0);
  }
}

static int parse_u64(const char* s, uint64_t* out) {
  if (!s || *s == '\0') {
    return -1;
  }
  uint64_t v = 0;
  for (; *s != '\0'; s++) {
    if (*s < '0' || *s > '9') {
      return -1;
    }
    v = v * 10 + (uint64_t)(*s - '0');
  }
  *out = v;
  return 0;
}

static long write_one(int fd, char c) {
  for (;;) {
    long r = sys6(__NR_write, fd, (long)&c, 1, 0, 0, 0);
    if (r == -EINTR) {
      continue;
    }
    return r;
  }
}

static long read_one(int fd, char* c) {
  for (;;) {
    long r = sys6(__NR_read, fd, (long)c, 1, 0, 0, 0);
    if (r == -EINTR) {
      continue;
    }
    return r;
  }
}

struct thread_ctx {
  int ready_pipe[2];
  int exit_pipe[2];
};

static char sibling_stack[16384] __attribute__((aligned(16)));

static void sibling_main(void* arg) {
  struct thread_ctx* ctx = (struct thread_ctx*)arg;
  int exit_rfd = ctx->exit_pipe[0];
  int ready_wfd = ctx->ready_pipe[1];
  sys6(__NR_close, ctx->ready_pipe[0], 0, 0, 0, 0, 0);
  sys6(__NR_close, ctx->exit_pipe[1], 0, 0, 0, 0, 0);
  if (write_one(ready_wfd, 'R') != 1) {
    sys_exit_group(31);
  }
  sys6(__NR_close, ready_wfd, 0, 0, 0, 0, 0);
  char ch = 0;
  if (read_one(exit_rfd, &ch) < 0) {
    sys_exit_group(32);
  }
  sys_exit_group(0);
}

void workload_main(unsigned long* sp);

__attribute__((noreturn, used)) void workload_main(unsigned long* sp) {
  unsigned long argc = sp[0];
  char** argv = (char**)(sp + 1);
  if (argc != 4 && argc != 6) {
    sys_exit_group(20);
  }

  uint64_t addr = 0;
  uint64_t fd = 0;
  uint64_t map_len = 0;
  if (parse_u64(argv[1], &addr) != 0 || parse_u64(argv[2], &fd) != 0 ||
      parse_u64(argv[3], &map_len) != 0) {
    sys_exit_group(21);
  }

  uint64_t parent_wfd = 0;
  uint64_t parent_rfd = 0;
  if (argc == 6 && (parse_u64(argv[4], &parent_wfd) != 0 ||
                    parse_u64(argv[5], &parent_rfd) != 0)) {
    sys_exit_group(24);
  }

  long mapped =
      sys6(__NR_mmap, (long)addr, (long)map_len, PROT_READ | PROT_WRITE,
           MAP_SHARED | MAP_FIXED, (long)fd, 0);
  if (mapped != (long)addr) {
    sys_exit_group(22);
  }

  struct thread_ctx ctx;
  if (sys6(__NR_pipe2, (long)ctx.ready_pipe, 0, 0, 0, 0, 0) < 0 ||
      sys6(__NR_pipe2, (long)ctx.exit_pipe, 0, 0, 0, 0, 0) < 0) {
    sys_exit_group(25);
  }

  // Omit CLONE_FILES so the sibling gets its own FD table and holds
  // exit_pipe[1] open only in the main thread; main thread's exit closes
  // exit_pipe[1] and wakes the sibling.
  long tid = clone_thread(sibling_main, sibling_stack + sizeof(sibling_stack),
                          CLONE_VM | CLONE_THREAD | CLONE_SIGHAND, &ctx);
  if (tid < 0) {
    sys_exit_group(26);
  }

  sys6(__NR_close, ctx.ready_pipe[1], 0, 0, 0, 0, 0);
  sys6(__NR_close, ctx.exit_pipe[0], 0, 0, 0, 0, 0);
  char ch = 0;
  if (read_one(ctx.ready_pipe[0], &ch) != 1) {
    sys_exit_group(27);
  }
  sys6(__NR_close, ctx.ready_pipe[0], 0, 0, 0, 0, 0);

  if (argc == 6) {
    if (write_one((int)parent_wfd, 'R') != 1) {
      sys_exit_group(28);
    }
    if (read_one((int)parent_rfd, &ch) != 1) {
      sys_exit_group(29);
    }
  }

  sys_exit_thread(0);
}
