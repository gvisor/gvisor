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

#include "test/util/file_time_util.h"

#include <sys/stat.h>

#include <algorithm>
#include <cerrno>

#include "absl/strings/string_view.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/posix_error.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

PosixErrorOr<absl::Time> FileTimeNow(absl::string_view dir) {
  // The file must not be empty: in gVisor, the time of a new file can come from
  // the host when the time of a write comes from the Sentry.
  ASSIGN_OR_RETURN_ERRNO(
      const TempPath file,
      TempPath::CreateFileWith(dir, "contents", TempPath::kDefaultFileMode));
  struct stat st;
  if (stat(file.path().c_str(), &st) != 0) {
    return PosixError(errno, "stat");
  }
  return absl::TimeFromTimespec(st.st_mtim);
}

absl::Duration FileTimeSlack() {
  return IsRunningOnGvisor() ? absl::Seconds(1) : absl::ZeroDuration();
}

PosixErrorOr<absl::Time> WaitForFileTimeAfter(absl::string_view dir,
                                              absl::Time t) {
  while (true) {
    ASSIGN_OR_RETURN_ERRNO(const absl::Time now, FileTimeNow(dir));
    if (now - FileTimeSlack() > t) {
      return now - FileTimeSlack();
    }
    // The file clock can be coarse, so it can still be too early after this.
    absl::SleepFor(std::max(t + FileTimeSlack() - now, absl::Milliseconds(1)));
  }
}

}  // namespace testing
}  // namespace gvisor
