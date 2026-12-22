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

#ifndef GVISOR_TEST_SYSCALLS_SUID_DUMPABLE_H_
#define GVISOR_TEST_SYSCALLS_SUID_DUMPABLE_H_

#include <cstdlib>
#include <string>

#include "test/util/fs_util.h"
#include "test/util/posix_error.h"
#include "test/util/test_util.h"

#ifndef SUID_DUMP_DISABLE
#define SUID_DUMP_DISABLE 0
#endif /* SUID_DUMP_DISABLE */
#ifndef SUID_DUMP_USER
#define SUID_DUMP_USER 1
#endif /* SUID_DUMP_USER */
#ifndef SUID_DUMP_ROOT
#define SUID_DUMP_ROOT 2
#endif /* SUID_DUMP_ROOT */

namespace gvisor {
namespace testing {

// Returns the expected dumpability of a task after an exec that enforces
// non-dumpability: gVisor hardcodes SUID_DUMP_DISABLE, while Linux uses the
// value of the fs.suid_dumpable sysctl.
inline PosixErrorOr<int> WantNonDumpable() {
  if (IsRunningOnGvisor()) {
    return SUID_DUMP_DISABLE;
  }
  std::string contents;
  RETURN_IF_ERRNO(GetContents("/proc/sys/fs/suid_dumpable", &contents));
  return atoi(contents.c_str());
}

}  // namespace testing
}  // namespace gvisor

#endif  // GVISOR_TEST_SYSCALLS_SUID_DUMPABLE_H_
