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

package mm

import (
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/safemem"
)

// The mapping starts on a page boundary and its header fits in the first page.
func ringHeader(view safemem.BlockSeq) *linux.AIORing {
	return (*linux.AIORing)(unsafe.Pointer(unsafe.SliceData(view.Head().ToSlice())))
}

func ringHead(view safemem.BlockSeq) *atomicbitops.Uint32 {
	return (*atomicbitops.Uint32)(unsafe.Pointer(&ringHeader(view).Head))
}

func ringTail(view safemem.BlockSeq) *atomicbitops.Uint32 {
	return (*atomicbitops.Uint32)(unsafe.Pointer(&ringHeader(view).Tail))
}
