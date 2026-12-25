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

#ifndef GVISOR_TEST_UTIL_FILE_TIME_UTIL_H_
#define GVISOR_TEST_UTIL_FILE_TIME_UTIL_H_

#include "absl/strings/string_view.h"
#include "absl/time/time.h"
#include "test/util/posix_error.h"

namespace gvisor {
namespace testing {

// FileTimeNow returns the time that a change to a file in directory dir gets
// now. It changes a new file in dir, and thus the times of dir too.
//
// A clock that the test can read does not give this time. Linux takes file
// times from a coarse copy of the realtime clock, which is late by any amount
// when the timer interrupt is late. In gVisor, the times can come from the
// clock of the Sentry, or from the coarse clock of the host, which the test
// cannot read.
PosixErrorOr<absl::Time> FileTimeNow(absl::string_view dir);

// FileTimeSlack returns how far file times can go back. In gVisor, a file gets
// its times from the clock of the Sentry. When its dentry leaves the cache, for
// example because the sandbox is saved, the gofer file system drops these times
// and uses those of the host, which differ slightly.
absl::Duration FileTimeSlack();

// WaitForFileTimeAfter waits until all changes to files in dir get times later
// than t, and returns a time that is later than t and not later than those.
PosixErrorOr<absl::Time> WaitForFileTimeAfter(absl::string_view dir,
                                              absl::Time t);

}  // namespace testing
}  // namespace gvisor

#endif  // GVISOR_TEST_UTIL_FILE_TIME_UTIL_H_
