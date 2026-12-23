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

#include "test/util/thread_util.h"

#include <pthread.h>

#include <memory>
#include <string>
#include <type_traits>
#include <utility>

#include "gtest/gtest.h"

namespace gvisor {
namespace testing {

namespace {

TEST(ScopedThreadTest, ReturnsValue) {
  ScopedThread t([] { return std::string("result"); });
  static_assert(std::is_same_v<decltype(t), ScopedThread<std::string>>);
  EXPECT_EQ(t.Join(), "result");
  // Join is idempotent.
  EXPECT_EQ(t.Join(), "result");
}

TEST(ScopedThreadTest, MovesResult) {
  ScopedThread t([] { return std::make_unique<int>(1); });
  // Join does not move the result, but its caller can.
  EXPECT_NE(t.Join(), nullptr);
  const std::unique_ptr<int> result = t.Join();
  ASSERT_NE(result, nullptr);
  EXPECT_EQ(*result, 1);
  EXPECT_EQ(t.Join(), nullptr);
}

TEST(ScopedThreadTest, TemporaryReturnsByValue) {
  using Temporary = ScopedThread<std::string>&&;
  static_assert(
      std::is_same_v<decltype(std::declval<Temporary>().Join()), std::string>);
  const std::string& result =
      ScopedThread([] { return std::string("result"); }).Join();
  EXPECT_EQ(result, "result");
}

TEST(ScopedThreadTest, Void) {
  bool ran = false;
  ScopedThread t([&] { ran = true; });
  static_assert(std::is_same_v<decltype(t), ScopedThread<>>);
  t.Join();
  EXPECT_TRUE(ran);
}

TEST(ScopedThreadTest, DestructorJoins) {
  bool ran = false;
  {
    ScopedThread t([&] { ran = true; });
  }
  EXPECT_TRUE(ran);
}

TEST(ScopedThreadTest, PthreadExit) {
  ScopedThread t([] { pthread_exit(nullptr); });
  t.Join();
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
