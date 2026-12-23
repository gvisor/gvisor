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

#include "test/util/posix_error.h"

#include <errno.h>
#include <signal.h>

#include <cstddef>
#include <memory>

#include "gmock/gmock.h"
#include "gtest/gtest.h"

namespace gvisor {
namespace testing {

namespace {

TEST(PosixErrorTest, PosixError) {
  auto err = PosixError(EAGAIN);
  EXPECT_THAT(err, PosixErrorIs(EAGAIN, ""));
}

TEST(PosixErrorTest, PosixErrorOrPosixError) {
  auto err = PosixErrorOr<std::nullptr_t>(PosixError(EAGAIN));
  EXPECT_THAT(err, PosixErrorIs(EAGAIN, ""));
}

TEST(PosixErrorTest, PosixErrorOrNullptr) {
  auto err = PosixErrorOr<std::nullptr_t>(nullptr);
  EXPECT_TRUE(err.ok());
  EXPECT_NO_ERRNO(err);
}

TEST(PosixErrorTest, PosixErrorOrVoid) {
  EXPECT_NO_ERRNO(NoError());
  EXPECT_THAT(NoError(), ::testing::Not(PosixErrorIs(::testing::_)));
  EXPECT_THAT(PosixErrorOr<void>(PosixError(EAGAIN, "msg")),
              PosixErrorIs(EAGAIN, "msg"));
}

TEST(PosixErrorTest, ErrorOfSuccessDies) {
  EXPECT_EXIT(NoError().error().ToString(), ::testing::KilledBySignal(SIGABRT),
              "");
  EXPECT_EXIT(PosixErrorOr<int>(7).error().ToString(),
              ::testing::KilledBySignal(SIGABRT), "");
}

TEST(PosixErrorTest, ErrnoZeroDies) {
  EXPECT_EXIT(PosixErrorOr<void>(PosixError(0)).IgnoreError(),
              ::testing::KilledBySignal(SIGABRT), "");
  EXPECT_EXIT(PosixErrorOr<int>(PosixError(0)).IgnoreError(),
              ::testing::KilledBySignal(SIGABRT), "");
}

TEST(PosixErrorTest, ReturnIfErrnoEvaluatesOnce) {
  int calls = 0;
  auto fail_once = [&]() -> PosixErrorOr<void> {
    if (calls++ == 0) {
      return PosixError(EAGAIN);
    }
    return NoError();
  };
  auto caller = [&]() -> PosixErrorOr<void> {
    RETURN_IF_ERRNO(fail_once());
    return NoError();
  };
  EXPECT_THAT(caller(), PosixErrorIs(EAGAIN));
  EXPECT_EQ(calls, 1);
}

// Conversions do not need a default-constructible value type.
struct FromInt {
  FromInt(int value) : value(value) {}
  int value;
};

TEST(PosixErrorTest, ConvertsValueAndError) {
  const PosixErrorOr<FromInt> value = PosixErrorOr<int>(7);
  ASSERT_NO_ERRNO(value);
  EXPECT_EQ(value.ValueOrDie().value, 7);

  const PosixErrorOr<FromInt> error = PosixErrorOr<int>(PosixError(EAGAIN));
  EXPECT_THAT(error, PosixErrorIs(EAGAIN));
}

TEST(PosixErrorTest, ConvertsMoveOnlyValue) {
  PosixErrorOr<std::shared_ptr<int>> value = PosixError(EAGAIN);
  value = PosixErrorOr<std::unique_ptr<int>>(std::make_unique<int>(7));
  ASSERT_NO_ERRNO(value);
  EXPECT_THAT(value.ValueOrDie(), ::testing::Pointee(7));
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
