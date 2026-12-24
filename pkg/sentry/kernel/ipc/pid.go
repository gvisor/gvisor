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

type ctxPID struct{}

// CtxPID is the context.Value key used to retrieve a pointer to the PID of the
// current process.
var CtxPID ctxPID

// PID holds the IDs of a process in each PID namespace where it is visible. It
// remains valid after the process is reaped. SeenBy returns the same IDs for
// PIDs that are equal. The zero value stands for no process.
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
	// the root namespace. The PID that it points to is immutable.
	parent *PID
}

// MakePID returns the PID of a process whose ID is number in the PID namespace
// with inode number pidnsIno. parent describes the process in the parent
// namespace, and is the zero value if there is none.
func MakePID(parent PID, pidnsIno uint64, number int32) PID {
	pid := PID{
		pidnsIno: pidnsIno,
		number:   number,
	}
	if parent != (PID{}) {
		// Copy parent here, so that it is allocated only in nested namespaces.
		parent := parent
		pid.parent = &parent
	}
	return pid
}

// SeenBy returns the ID of the process in reader's PID namespace. It returns 0
// if the process is not visible there, or if either PID is the zero value.
func (p PID) SeenBy(reader PID) int32 {
	for level := &p; level != nil; level = level.parent {
		if level.pidnsIno == reader.pidnsIno {
			return level.number
		}
	}
	return 0
}

// PIDFromContext returns the PID of the process that ctx represents, or the
// zero value if ctx is not a task context.
func PIDFromContext(ctx context.Context) PID {
	if v := ctx.Value(CtxPID); v != nil {
		return *v.(*PID)
	}
	return PID{}
}
