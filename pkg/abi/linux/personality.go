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

package linux

// Personality flags, used by personality(2),
// from include/uapi/linux/personality.h.
const (
	ADDR_NO_RANDOMIZE  = 0x0040000
	MMAP_PAGE_ZERO     = 0x0100000
	ADDR_COMPAT_LAYOUT = 0x0200000
	READ_IMPLIES_EXEC  = 0x0400000
	SHORT_INODE        = 0x1000000
	WHOLE_SECONDS      = 0x2000000
	PER_LINUX          = 0x0000
	PER_BSD            = 0x0006
	PER_HPUX           = 0x0010
)

// PER_CLEAR_ON_SETID is the set of personality bits that execve clears when a
// set-user-ID or set-group-ID bit of the file takes effect, or when the
// permitted capabilities grow.
const PER_CLEAR_ON_SETID = READ_IMPLIES_EXEC | ADDR_NO_RANDOMIZE | ADDR_COMPAT_LAYOUT | MMAP_PAGE_ZERO

// NOTE: The Sentry accepts only some of these bits. Before you accept more
// bits, make sure that clearing PER_CLEAR_ON_SETID bits on execve is
// sufficient for them.
