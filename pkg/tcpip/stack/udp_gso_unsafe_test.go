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

package stack

import (
	"testing"
	"unsafe"
)

func TestGSOUDPWriteMetadataIsLazyAndIndependent(t *testing.T) {
	type genericGSO struct {
		Type       GSOType
		NeedsCsum  bool
		CsumOffset uint16
		MSS        uint16
		L3HdrLen   uint16
		MaxSize    uint32
	}
	if got, want := unsafe.Sizeof(GSO{})-unsafe.Sizeof(genericGSO{}), uintptr(8); got != want {
		t.Fatalf("GSO UDP metadata pointer overhead = %d bytes, want %d", got, want)
	}
	var gso GSO
	if gso.UDPWriteForRead().WriteResult != nil {
		t.Fatal("zero GSO has a UDP write result")
	}
	if gso.UDPWrite != nil {
		t.Fatal("reading zero GSO allocated UDP write metadata")
	}
	gso.UDPWriteForWrite().WriteResult = NewUDPWriteResult()
	clone := gso.Clone()
	clone.UDPWriteForWrite().WriteResult = NewUDPWriteResult()
	if gso.UDPWriteForRead().WriteResult == clone.UDPWriteForRead().WriteResult {
		t.Fatal("cloning GSO shared mutable UDP write metadata")
	}
}
