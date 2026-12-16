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

// The constructor needs an .init_array section, which nothing runs. The asm
// statement keeps the compiler from removing the constructor.

__attribute__((constructor)) static void init(void) { __asm__ volatile(""); }

__attribute__((section(".text.staticpie_entry"))) void staticpie_relocate(
    void) {}
