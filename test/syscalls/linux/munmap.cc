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

#include <sys/mman.h>

#include <cerrno>
#include <cstddef>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/test_util.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace gvisor {
namespace testing {

namespace {

class MunmapTest : public ::testing::Test {
 protected:
  void SetUp() override {
    m_ = mmap(nullptr, kPageSize, PROT_READ | PROT_WRITE,
              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ASSERT_NE(MAP_FAILED, m_);
  }

  void* m_ = nullptr;
};

TEST_F(MunmapTest, HappyCase) {
  EXPECT_THAT(munmap(m_, kPageSize), SyscallSucceeds());
}

TEST_F(MunmapTest, ZeroLength) {
  EXPECT_THAT(munmap(m_, 0), SyscallFailsWithErrno(EINVAL));
}

TEST_F(MunmapTest, LastPageRoundUp) {
  // Attempt to unmap up to and including the last page.
  EXPECT_THAT(munmap(m_, static_cast<size_t>(-kPageSize + 1)),
              SyscallFailsWithErrno(EINVAL));
}

TEST_F(MunmapTest, EndBeyondAddressSpace) {
  // The end of the range does not wrap around, but no user address space
  // reaches it.
  EXPECT_THAT(munmap(m_, size_t{1} << 63), SyscallFailsWithErrno(EINVAL));

  // The mapping is still there. This crashes if it is not.
  *static_cast<volatile char*>(m_) = 1;
}

#ifdef __x86_64__
// The second page of the range may be an address that gVisor's platform can't
// map, but it is below TASK_SIZE, so unmapping it is valid.
TEST_F(MunmapTest, HighUnmappedPage) {
  void* const addr = reinterpret_cast<void*>(0x7efffffff000);
  auto map_first_page = [&] {
    return mmap(addr, kPageSize, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  };

  // Check that both pages are free, to not unmap anything that is in use.
  void* const next = static_cast<char*>(addr) + kPageSize;
  void* const probe = mmap(next, kPageSize, PROT_NONE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                           -1, 0);
  if (probe != MAP_FAILED) {
    ASSERT_THAT(munmap(probe, kPageSize), SyscallSucceeds());
  }
  SKIP_IF(probe == MAP_FAILED ? errno == EEXIST : probe != next);
  void* const first = map_first_page();
  if (first != MAP_FAILED && first != addr) {
    ASSERT_THAT(munmap(first, kPageSize), SyscallSucceeds());
  }
  SKIP_IF(first != addr);

  EXPECT_THAT(munmap(addr, 2 * kPageSize), SyscallSucceeds());

  // The first page is free again.
  EXPECT_EQ(map_first_page(), addr);
  EXPECT_THAT(munmap(addr, kPageSize), SyscallSucceeds());
}
#endif  // __x86_64__

}  // namespace

}  // namespace testing
}  // namespace gvisor
