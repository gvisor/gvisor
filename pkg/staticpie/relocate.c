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

// This file is the relocation code of a static PIE. See staticpie.go.
//
// The code runs before the binary is relocated. Thus it must not use data
// that needs relocations: no pointers in static data, no global offset table
// and no jump tables. It must not write to static data, because it runs from
// the read-only text segment. //tools/staticpie/genasm checks these
// properties when it converts the code into Go assembly.

#include <stdint.h>

#define AT_NULL 0
#define AT_PHDR 3
#define AT_PHENT 4
#define AT_PHNUM 5
#define AT_PAGESZ 6

#define PT_DYNAMIC 2
#define PT_PHDR 6
#define PT_GNU_RELRO 0x6474e552

#define DT_NULL 0
#define DT_RELA 7
#define DT_RELASZ 8

#define PROT_READ 1

#if defined(__x86_64__)

#define R_RELATIVE 8

#define SYS_write 1
#define SYS_mprotect 10
#define SYS_exit_group 231

static inline long syscall3(long nr, long a0, long a1, long a2) {
  long ret;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
                   : "rcx", "r11", "memory");
  return ret;
}

#elif defined(__aarch64__)

#define R_RELATIVE 1027

#define SYS_write 64
#define SYS_mprotect 226
#define SYS_exit_group 94

static inline long syscall3(long nr, long a0, long a1, long a2) {
  register long x8 __asm__("x8") = nr;
  register long x0 __asm__("x0") = a0;
  register long x1 __asm__("x1") = a1;
  register long x2 __asm__("x2") = a2;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
  return x0;
}

#else
#error "unsupported architecture"
#endif

// Elf64_Phdr.
struct phdr {
  uint32_t type;
  uint32_t flags;
  uint64_t offset;
  uint64_t vaddr;
  uint64_t paddr;
  uint64_t filesz;
  uint64_t memsz;
  uint64_t align;
};

// Elf64_Dyn.
struct dyn {
  uint64_t tag;
  uint64_t val;
};

// Elf64_Rela.
struct rela {
  uint64_t offset;
  uint64_t info;
  uint64_t addend;
};

// fail prints a message that ends with reason and exits with status 127.
// reason must end with a newline, and len is its length.
static void __attribute__((noreturn)) fail(const char* reason, long len) {
  static const char msg[] = "static PIE: cannot relocate the binary: ";
  syscall3(SYS_write, 2, (long)msg, sizeof(msg) - 1);
  syscall3(SYS_write, 2, (long)reason, len);
  for (;;) {
    syscall3(SYS_exit_group, 127, 0, 0);
  }
}

// FAIL calls fail with the string literal reason.
#define FAIL(reason) fail(reason "\n", sizeof(reason "\n") - 1)

// staticpie_relocate relocates the binary. sp is the initial stack pointer,
// which points to argc.
//
// It finds the load bias from the PT_PHDR program header and AT_PHDR,
// applies all R_*_RELATIVE relocations in DT_RELA, and makes the pages of
// the PT_GNU_RELRO range read-only. It rounds the end of the RELRO range up
// to a page. //tools/staticpie makes sure that no PT_LOAD has data in the
// rest of the last page. If the binary does not have the expected structure,
// it calls FAIL.
//
// genasm requires that this function is at the start of the code.
__attribute__((section(".text.staticpie_entry"))) void staticpie_relocate(
    const uint64_t* sp) {
  // Skip argc, argv and envp to find the auxiliary vector.
  const uint64_t* auxv = sp + 1 + sp[0] + 1;
  while (*auxv != 0) {
    auxv++;
  }
  auxv++;

  uint64_t phdr_addr = 0, phent = 0, phnum = 0, pagesz = 0;
  for (; auxv[0] != AT_NULL; auxv += 2) {
    if (auxv[0] == AT_PHDR) {
      phdr_addr = auxv[1];
    } else if (auxv[0] == AT_PHENT) {
      phent = auxv[1];
    } else if (auxv[0] == AT_PHNUM) {
      phnum = auxv[1];
    } else if (auxv[0] == AT_PAGESZ) {
      pagesz = auxv[1];
    }
  }
  if (phdr_addr == 0 || phent != sizeof(struct phdr) || pagesz == 0) {
    FAIL("unexpected auxiliary vector");
  }

  // Find the load bias, the dynamic section and the RELRO range.
  const struct phdr* phdrs = (const struct phdr*)phdr_addr;
  uint64_t bias = 0, dynamic = 0, relro_start = 0, relro_end = 0;
  int found_phdr = 0;
  for (uint64_t i = 0; i < phnum; i++) {
    const struct phdr* p = &phdrs[i];
    if (p->type == PT_PHDR) {
      bias = phdr_addr - p->vaddr;
      found_phdr = 1;
    } else if (p->type == PT_DYNAMIC) {
      dynamic = p->vaddr;
    } else if (p->type == PT_GNU_RELRO) {
      relro_start = p->vaddr;
      relro_end = p->vaddr + p->memsz;
    }
  }
  if (!found_phdr) {
    FAIL("no PT_PHDR");
  }
  if (dynamic == 0) {
    FAIL("no PT_DYNAMIC");
  }
  if (relro_start == relro_end) {
    FAIL("no PT_GNU_RELRO or it is empty");
  }
  uint64_t mask = pagesz - 1;
  if ((bias & mask) != 0) {
    FAIL("load bias is not page-aligned");
  }
  if ((relro_start & mask) != 0) {
    FAIL("PT_GNU_RELRO is not page-aligned");
  }

  // Find the relocation table in the dynamic section.
  uint64_t rela_addr = 0, relasz = 0;
  for (const struct dyn* d = (const struct dyn*)(bias + dynamic);
       d->tag != DT_NULL; d++) {
    if (d->tag == DT_RELA) {
      rela_addr = d->val;
    } else if (d->tag == DT_RELASZ) {
      relasz = d->val;
    }
  }
  if (relasz != 0 && rela_addr == 0) {
    FAIL("DT_RELASZ without DT_RELA");
  }
  if (relasz % sizeof(struct rela) != 0) {
    FAIL("DT_RELASZ is not a multiple of the entry size");
  }

  // Apply the relocations: *(bias + offset) = bias + addend.
  const struct rela* r = (const struct rela*)(bias + rela_addr);
  const struct rela* end = (const struct rela*)(bias + rela_addr + relasz);
  for (; r < end; r++) {
    if (r->info != R_RELATIVE) {
      FAIL("relocation type is not relative");
    }
    *(uint64_t*)(bias + r->offset) = bias + r->addend;
  }

  // Make the pages of the RELRO range read-only. The end of the range is
  // rounded up to a page.
  uint64_t start = bias + relro_start;
  uint64_t stop = (bias + relro_end + mask) & ~mask;
  if (syscall3(SYS_mprotect, (long)start, (long)(stop - start), PROT_READ) !=
      0) {
    FAIL("mprotect failed");
  }
}
