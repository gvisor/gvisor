// Copyright 2019 The gVisor Authors.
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

#ifndef GVISOR_TEST_UTIL_TIME_UTIL_H_
#define GVISOR_TEST_UTIL_TIME_UTIL_H_

#include <ctime>

#include "absl/time/time.h"

namespace gvisor {
namespace testing {

// Sleep for at least the specified duration. Avoids glibc.
void SleepSafe(absl::Duration duration);

// CoarseTime returns CLOCK_REALTIME_COARSE in seconds. Linux uses this clock
// for times in seconds, such as those of System V IPC objects. time(2) can be
// ahead of it, because some C libraries read CLOCK_REALTIME.
time_t CoarseTime();

// WaitForCoarseTimeAfter waits until CoarseTime() is later than t, and returns
// it.
time_t WaitForCoarseTimeAfter(time_t t);

}  // namespace testing
}  // namespace gvisor

#endif  // GVISOR_TEST_UTIL_TIME_UTIL_H_
