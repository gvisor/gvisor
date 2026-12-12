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

//go:build linux && amd64

#include "textflag.h"

// _rt0_gvisor_static_pie is the entry point of a static PIE. See package
// documentation. //tools/staticpie checks the machine code at the start.
//
// The kernel starts the process with SP pointing to argc, and SP aligned to
// 16 bytes. staticpie_relocate is the C function in relocate.c. SP has the
// same value when control goes to _rt0_amd64_linux.
TEXT _rt0_gvisor_static_pie(SB),NOSPLIT|NOFRAME,$0
	MOVQ SP, DI
	CALL staticpie_relocate(SB)
	JMP _rt0_amd64_linux(SB)
