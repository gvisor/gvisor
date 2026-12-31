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

#include <linux/membarrier.h>
#include <sched.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <memory>
#include <vector>

#include "gtest/gtest.h"
#include "benchmark/benchmark.h"
#include "test/util/logging.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

inline int Membarrier(int cmd) {
  return syscall(SYS_membarrier, cmd, /*flags=*/0);
}

// Issues a private expedited barrier while state.range(0) other threads spin.
void BM_MembarrierPrivateExpedited(benchmark::State& state) {
  if (Membarrier(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED) != 0) {
    state.SkipWithMessage("MEMBARRIER_CMD_PRIVATE_EXPEDITED is not supported");
    return;
  }

  // The caller and each busy thread need a CPU of their own.
  const int busy_threads = state.range(0);
  cpu_set_t cpus;
  TEST_PCHECK(sched_getaffinity(0, sizeof(cpus), &cpus) == 0);
  if (busy_threads >= CPU_COUNT(&cpus)) {
    state.SkipWithMessage("not enough CPUs");
    return;
  }

  std::atomic<bool> stop(false);
  std::vector<std::unique_ptr<ScopedThread>> threads;
  for (int i = 0; i < busy_threads; i++) {
    threads.push_back(std::make_unique<ScopedThread>([&stop] {
      while (!stop.load(std::memory_order_relaxed)) {
        // spin
      }
    }));
  }

  for (auto _ : state) {
    TEST_PCHECK(Membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED) == 0);
  }

  stop.store(true, std::memory_order_relaxed);
}

BENCHMARK(BM_MembarrierPrivateExpedited)->Range(0, 16)->UseRealTime();

}  // namespace

}  // namespace testing
}  // namespace gvisor
