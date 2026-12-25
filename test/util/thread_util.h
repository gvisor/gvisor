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

#ifndef GVISOR_TEST_UTIL_THREAD_UTIL_H_
#define GVISOR_TEST_UTIL_THREAD_UTIL_H_

#include <pthread.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <unistd.h>

#include <functional>
#include <optional>
#include <type_traits>
#include <utility>
#include <variant>

#include "test/util/logging.h"

namespace gvisor {
namespace testing {

// ScopedThread is a minimal wrapper around pthreads. T is the type that the
// thread's function returns. It is deduced from the constructor argument:
//
//   ScopedThread t([&] { return read(fd, buf, sizeof(buf)); });
//   EXPECT_GE(t.Join(), 0);
//
// This is used in lieu of more complex mechanisms because it provides very
// predictable behavior (no messing with timers, etc.) The thread is joined
// automatically when it is destructed (goes out of scope), but can be joined
// manually as well.
//
// Join waits until the thread has exited, not only until the function has
// returned. The function can end the thread with pthread_exit(3).
//
// std::async does not have these properties. The future is never ready if the
// function calls pthread_exit(3). In libc++, the function runs on a detached
// thread, so the future can be ready before the thread has exited:
// https://github.com/llvm/llvm-project/blob/llvmorg-20.1.0/libcxx/include/future#L1828-L1834
template <typename T = void>
class ScopedThread {
 public:
  // Constructs a thread that executes f exactly once.
  explicit ScopedThread(std::function<T()> f) : f_(std::move(f)) {
    TEST_PCHECK_MSG(pthread_create(
                        &pt_, /* attr = */ nullptr,
                        +[](void* arg) -> void* {
                          static_cast<ScopedThread*>(arg)->Run();
                          return nullptr;
                        },
                        this) == 0,
                    "thread creation failed");
  }

  ScopedThread(const ScopedThread& other) = delete;
  ScopedThread& operator=(const ScopedThread& other) = delete;

  // Joins the thread.
  ~ScopedThread() { JoinThread(); }

  // Waits until this thread has finished executing, and returns the result of
  // its function. If T is not void, the function must have returned, and Join
  // returns a reference to the result, which the ScopedThread owns:
  //
  //   auto result = t.Join();  // Moves the result out of t.
  //
  // Join is idempotent and may be called multiple times, however Join itself is
  // not thread-safe.
  std::add_rvalue_reference_t<T> Join() & {
    JoinThread();
    if constexpr (!std::is_void_v<T>) {
      return std::move(result_).value();
    }
  }

  // Returns the result by value, because a reference into a temporary
  // ScopedThread would dangle.
  T Join() && { return Join(); }

 private:
  void Run() {
    if constexpr (std::is_void_v<T>) {
      f_();
    } else {
      result_.emplace(f_());
    }
  }

  void JoinThread() {
    if (!joined_) {
      TEST_PCHECK(pthread_join(pt_, /* retval = */ nullptr) == 0);
      joined_ = true;
    }
  }

  std::function<T()> f_;
  pthread_t pt_;
  bool joined_ = false;
  // Not used if T is void.
  std::optional<std::conditional_t<std::is_void_v<T>, std::monostate, T>>
      result_;
};

template <typename F>
ScopedThread(F) -> ScopedThread<std::invoke_result_t<F&>>;

#ifdef __linux__
inline pid_t gettid() { return syscall(SYS_gettid); }
#endif

}  // namespace testing
}  // namespace gvisor

#endif  // GVISOR_TEST_UTIL_THREAD_UTIL_H_
