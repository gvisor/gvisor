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

#ifndef GVISOR_TEST_SYSCALLS_BASE_POLL_TEST_H_
#define GVISOR_TEST_SYSCALLS_BASE_POLL_TEST_H_

#include <signal.h>

#include <functional>

#include "gtest/gtest.h"
#include "absl/time/time.h"

namespace gvisor {
namespace testing {

// A timeout that cannot expire while a test runs.
constexpr absl::Duration kNeverExpires = absl::Hours(24);

// Base test fixture for poll, select, ppoll, and pselect tests.
//
// This fixture makes use of SIGALRM. The handler is saved in SetUp() and
// restored in TearDown().
class BasePollTest : public ::testing::Test {
 protected:
  BasePollTest();
  ~BasePollTest() override;

  // Runs f in a new thread, sends SIGALRM to that thread once it blocks, and
  // returns when f does. f must not be able to sleep before the call under
  // test.
  void SignalOnceBlocked(std::function<void()> f);

  // Returns true if the SIGALRM handler has run in this test.
  bool SignalHandled() const;

 private:
  // The original SIGALRM handler, to restore in destructor.
  struct sigaction original_alarm_sa_;
};

}  // namespace testing
}  // namespace gvisor

#endif  // GVISOR_TEST_SYSCALLS_BASE_POLL_TEST_H_
