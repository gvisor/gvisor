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

package ipc

import "gvisor.dev/gvisor/pkg/context"

// PID is the identity of a process in each PID namespace where it is visible. It
// remains valid after the process is reaped. Each process has exactly one PID,
// so two PIDs are the same process if and only if the pointers are equal.
//
// PID is immutable.
//
// +stateify savable
type PID struct {
	// pidnsIno is the inode number of a PID namespace. Unlike a pointer, it does
	// not retain the namespace. Unlike PIDNamespace.ID, it is never reused, even
	// after restore.
	pidnsIno uint64

	// number is the ID of the process in that namespace.
	number int32

	// parent describes the same process in the parent namespace. It is nil in
	// the root namespace.
	parent *PID
}

// NewPID returns the PID of a process whose ID is number in the PID namespace
// with inode number pidnsIno. parent describes the process in the parent
// namespace, and is nil if there is none.
func NewPID(parent *PID, pidnsIno uint64, number int32) *PID {
	return &PID{
		pidnsIno: pidnsIno,
		number:   number,
		parent:   parent,
	}
}

// SeenBy returns the ID of the process in reader's PID namespace. It returns 0
// if the process is not visible there, or if either PID is nil.
func (p *PID) SeenBy(reader *PID) int32 {
	if reader == nil {
		return 0
	}
	for ; p != nil; p = p.parent {
		if p.pidnsIno == reader.pidnsIno {
			return p.number
		}
	}
	return 0
}

// PIDFromContext returns the PID of the process that ctx represents, or nil if
// ctx is not a task context.
func PIDFromContext(ctx context.Context) *PID {
	if v := ctx.Value(CtxPID); v != nil {
		return v.(*PID)
	}
	return nil
}
