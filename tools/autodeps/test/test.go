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

// Package test has generated code that needs dependencies which are not in
// the deps of its go_library.
package test

import "gvisor.dev/gvisor/pkg/hostarch"

// PageSize is the host page size.
var PageSize = hostarch.PageSize

// Value is marshallable.
//
// +marshal
type Value struct {
	X uint32
}

// State is saveable and has a generated mutex.
//
// +stateify savable
type State struct {
	mu valueMutex `state:"nosave"`
	V  Value
}
