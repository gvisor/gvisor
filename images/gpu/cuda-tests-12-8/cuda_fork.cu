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

#include <cuda_runtime.h>
#include <err.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

#include "cuda_test_util.h"  // NOLINT(build/include)

// Returns the address ranges of the mappings of /dev/nvidia-uvm in the calling
// process.
std::vector<std::pair<uintptr_t, uintptr_t>> UvmMappings() {
  std::vector<std::pair<uintptr_t, uintptr_t>> ranges;
  std::ifstream maps("/proc/self/maps");
  std::string line;
  while (std::getline(maps, line)) {
    if (line.find("/dev/nvidia-uvm") == std::string::npos) {
      continue;
    }
    size_t dash = line.find('-');
    uintptr_t start = std::stoull(line.substr(0, dash), nullptr, 16);
    uintptr_t end = std::stoull(line.substr(dash + 1), nullptr, 16);
    ranges.emplace_back(start, end);
  }
  return ranges;
}

// Forks a child and returns the number of mappings of /dev/nvidia-uvm that the
// child has.
int UvmMappingsInChild() {
  pid_t pid = fork();
  if (pid < 0) {
    err(1, "fork");
  }
  if (pid == 0) {
    _exit(static_cast<int>(UvmMappings().size()));
  }
  int status;
  if (waitpid(pid, &status, 0) != pid) {
    err(1, "waitpid");
  }
  if (!WIFEXITED(status)) {
    errx(1, "child did not exit: wait status %#x", status);
  }
  return WEXITSTATUS(status);
}

// Allocates device memory, writes it and reads it back.
void TestDeviceRoundTrip() {
  constexpr size_t kNumBytes = 1 << 20;
  void* dev = nullptr;
  CHECK_CUDA(cudaMalloc(&dev, kNumBytes));
  CHECK_CUDA(cudaMemset(dev, 0x5a, kNumBytes));
  std::vector<unsigned char> host(kNumBytes);
  CHECK_CUDA(cudaMemcpy(host.data(), dev, kNumBytes, cudaMemcpyDeviceToHost));
  for (size_t i = 0; i < kNumBytes; i++) {
    if (host[i] != 0x5a) {
      errx(1, "host[%zu]: got %#x, wanted 0x5a", i, host[i]);
    }
  }
  CHECK_CUDA(cudaFree(dev));
}

int main() {
  TestDeviceRoundTrip();

  const auto ranges = UvmMappings();
  if (ranges.empty()) {
    errx(1, "no mapping of /dev/nvidia-uvm after CUDA initialization");
  }

  // The driver does not copy mappings of /dev/nvidia-uvm into a child.
  if (int n = UvmMappingsInChild(); n != 0) {
    errx(1, "child has %d mappings of /dev/nvidia-uvm, wanted 0", n);
  }
  TestDeviceRoundTrip();

  // MADV_DOFORK makes the child inherit the mappings.
  for (const auto& [start, end] : ranges) {
    if (madvise(reinterpret_cast<void*>(start), end - start, MADV_DOFORK)) {
      err(1, "madvise(MADV_DOFORK)");
    }
  }
  if (int n = UvmMappingsInChild(); n != static_cast<int>(ranges.size())) {
    errx(1, "child has %d mappings of /dev/nvidia-uvm after MADV_DOFORK, "
            "wanted %zu", n, ranges.size());
  }
  TestDeviceRoundTrip();

  std::cout << "All tests passed" << std::endl;
  return 0;
}
