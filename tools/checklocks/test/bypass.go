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

package test

type bypassStruct struct {
	mu bypassMutex

	// +checklocks:mu
	guardedField int

	rwMu bypassReadRWMutex

	// +checklocks:rwMu
	rwGuardedField int
}

func testLockBypass(tc *bypassStruct) {
	tc.mu.LockBypass()
	tc.guardedField = 1
	tc.mu.UnlockBypass()
	tc.guardedField = 1 // +checklocksfail=invalid field access
}

func testRLockBypass(tc *bypassStruct) {
	tc.rwMu.RLockBypass()
	_ = tc.rwGuardedField
	tc.rwGuardedField = 1 // +checklocksfail=invalid field access
	tc.rwMu.RUnlockBypass()
	_ = tc.rwGuardedField // +checklocksfail=invalid field access
}

func testLockBypassUnlock(tc *bypassStruct) {
	tc.mu.LockBypass()
	tc.guardedField = 1
	tc.mu.Unlock()
	tc.guardedField = 1 // +checklocksfail=invalid field access
}
