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
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "cuda_test_util.h"  // NOLINT(build/include)

// An address range of a mapping.
struct AddrRange {
  uintptr_t start;
  uintptr_t end;
};

// Returns the address ranges of the mappings of /dev/nvidia-uvm in the process
// pid.
std::vector<AddrRange> UvmMappings(pid_t pid) {
  const std::string path = "/proc/" + std::to_string(pid) + "/maps";
  std::ifstream maps(path);
  if (!maps) {
    errx(1, "cannot open %s", path.c_str());
  }
  std::vector<AddrRange> ranges;
  std::string line;
  while (std::getline(maps, line)) {
    if (line.find("/dev/nvidia-uvm") == std::string::npos) {
      continue;
    }
    std::istringstream fields(line);
    AddrRange range;
    char dash;
    if (!(fields >> std::hex >> range.start >> dash >> range.end) ||
        dash != '-') {
      errx(1, "cannot parse line of %s: %s", path.c_str(), line.c_str());
    }
    ranges.push_back(range);
  }
  if (maps.bad()) {
    errx(1, "cannot read %s", path.c_str());
  }
  return ranges;
}

// Forks a child and returns the address ranges of the mappings of
// /dev/nvidia-uvm that the child has.
//
// The parent reads the mappings of the child, because a child of a
// multi-threaded process can only call async-signal-safe functions.
std::vector<AddrRange> UvmMappingsInChild() {
  int fds[2];
  if (pipe(fds)) {
    err(1, "pipe");
  }
  pid_t pid = fork();
  if (pid < 0) {
    err(1, "fork");
  }
  if (pid == 0) {
    // Wait until the parent closes the write end of the pipe.
    close(fds[1]);
    char c;
    while (read(fds[0], &c, 1) < 0 && errno == EINTR) {
    }
    _exit(0);
  }
  close(fds[0]);
  auto ranges = UvmMappings(pid);
  close(fds[1]);
  int status;
  if (waitpid(pid, &status, 0) != pid) {
    err(1, "waitpid");
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    errx(1, "child did not exit normally: wait status %#x", status);
  }
  return ranges;
}

// Forks a child that reads one byte at addr, and returns the wait status of
// the child.
int ReadInChild(uintptr_t addr) {
  pid_t pid = fork();
  if (pid < 0) {
    err(1, "fork");
  }
  if (pid == 0) {
    volatile char c = *reinterpret_cast<volatile char*>(addr);
    static_cast<void>(c);
    _exit(0);
  }
  int status;
  if (waitpid(pid, &status, 0) != pid) {
    err(1, "waitpid");
  }
  return status;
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

  auto ranges = UvmMappings(getpid());
  if (ranges.empty()) {
    errx(1, "no mapping of /dev/nvidia-uvm after CUDA initialization");
  }

  // The driver does not copy mappings of /dev/nvidia-uvm into a child.
  if (size_t n = UvmMappingsInChild().size(); n != 0) {
    errx(1, "child has %zu mappings of /dev/nvidia-uvm, wanted 0", n);
  }
  // A child that reads the address of a mapping of the parent gets SIGSEGV.
  if (int status = ReadInChild(ranges[0].start);
      !WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
    errx(1, "read in child: got wait status %#x, wanted SIGSEGV", status);
  }
  TestDeviceRoundTrip();

  // MADV_DOFORK makes the child inherit the mappings.
  ranges = UvmMappings(getpid());
  for (const auto& [start, end] : ranges) {
    if (madvise(reinterpret_cast<void*>(start), end - start, MADV_DOFORK)) {
      err(1, "madvise(MADV_DOFORK)");
    }
  }
  if (size_t n = UvmMappingsInChild().size(); n != ranges.size()) {
    errx(1,
         "child has %zu mappings of /dev/nvidia-uvm after MADV_DOFORK, "
         "wanted %zu",
         n, ranges.size());
  }
  // The driver decides the result of a read of an inherited mapping. The
  // parent can use the GPU after the read.
  for (const auto& range : ranges) {
    ReadInChild(range.start);
  }
  TestDeviceRoundTrip();

  // MADV_DONTFORK stops the inheritance.
  for (const auto& [start, end] : ranges) {
    if (madvise(reinterpret_cast<void*>(start), end - start, MADV_DONTFORK)) {
      err(1, "madvise(MADV_DONTFORK)");
    }
  }
  if (size_t n = UvmMappingsInChild().size(); n != 0) {
    errx(1,
         "child has %zu mappings of /dev/nvidia-uvm after MADV_DONTFORK, "
         "wanted 0",
         n);
  }
  TestDeviceRoundTrip();

  std::cout << "All tests passed" << std::endl;
  return 0;
}
