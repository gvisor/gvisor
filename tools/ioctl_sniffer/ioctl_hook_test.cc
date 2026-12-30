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

#include "tools/ioctl_sniffer/ioctl_hook.h"

#include <dlfcn.h>

#include <cerrno>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/cleanup.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {
namespace {

TEST(IoctlHookTest, PreservesErrnoOnInvalidDescriptor) {
  void* handle =
      dlopen(RunfilePath("tools/ioctl_sniffer/libioctl_hook.so").c_str(),
             RTLD_NOW | RTLD_LOCAL);
  ASSERT_NE(handle, nullptr) << dlerror();
  const Cleanup close_hook([handle] { dlclose(handle); });
  auto hooked_ioctl = reinterpret_cast<libc_ioctl>(dlsym(handle, "ioctl"));
  ASSERT_NE(hooked_ioctl, nullptr) << dlerror();

  // The descriptor is invalid, so ioctl fails with EBADF. The hook then looks
  // up the descriptor's path, which fails with ENOENT.
  EXPECT_THAT(hooked_ioctl(-1, 0, nullptr), SyscallFailsWithErrno(EBADF));
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
