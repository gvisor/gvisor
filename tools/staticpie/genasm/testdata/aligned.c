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

// The read-only data needs an alignment that is larger than the alignment
// that the Go linker gives to functions.

static const char data[64] __attribute__((aligned(64))) = "data";

__attribute__((section(".text.staticpie_entry"))) char staticpie_relocate(
    unsigned long i) {
  return data[i % sizeof(data)];
}
