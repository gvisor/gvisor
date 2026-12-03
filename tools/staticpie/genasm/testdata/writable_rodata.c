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

// The code writes to a writable section, which the linker puts into the
// .blob section because of its name. The assembler expects .rodata and
// .rodata.* sections to be read-only, but not .rodatax.

__attribute__((section(".rodatax"))) unsigned long counter = 1;

__attribute__((section(".text.staticpie_entry"))) unsigned long
staticpie_relocate(const unsigned long* sp) {
  counter += sp[0];
  return counter;
}
