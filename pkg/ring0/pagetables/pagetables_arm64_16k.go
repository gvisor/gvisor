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

//go:build arm64

package pagetables

// Page size of the 16K translation granule. The 16K granule is recognized so
// that the package can be initialized on 16K hosts, but it is not implemented:
// the KVM platform rejects 16K hosts before creating page tables.
const (
	pteShift16K = 14
	pteSize16K  = 1 << pteShift16K
)
