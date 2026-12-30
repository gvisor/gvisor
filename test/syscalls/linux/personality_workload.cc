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

#include <fcntl.h>
#include <sys/personality.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>

constexpr uint64_t kGetPersonality = 0xffffffff;

// Writes the personality of the process and the contents of /proc/self/maps
// to stdout.
int main() {
  char buf[4096];
  int len = snprintf(buf, sizeof(buf), "personality=%x\n",
                     static_cast<unsigned>(personality(kGetPersonality)));
  if (write(STDOUT_FILENO, buf, len) != len) {
    return 1;
  }
  int fd = open("/proc/self/maps", O_RDONLY);
  if (fd < 0) {
    return 1;
  }
  ssize_t n;
  while ((n = read(fd, buf, sizeof(buf))) > 0) {
    if (write(STDOUT_FILENO, buf, n) != n) {
      return 1;
    }
  }
  return n == 0 ? 0 : 1;
}
