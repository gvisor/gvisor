// Copyright 2021 The gVisor Authors.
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

import (
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel/mq"
)

// contextID is the ipc package's type for context.Context.Value keys.
type contextID int

const (
	// CtxIPCNamespace is a Context.Value key for a Namespace.
	CtxIPCNamespace contextID = iota

	// CtxPID is a Context.Value key for a pointer to the PID of the current
	// process.
	CtxPID
)

// Namespace is the part of kernel.IPCNamespace that packages which kernel
// depends on can use.
type Namespace interface {
	// PosixQueues returns a POSIX message queue registry.
	PosixQueues() *mq.Registry

	// DecRef drops a reference on the namespace.
	DecRef(ctx context.Context)
}

// NamespaceFromContext returns the IPC namespace in which ctx is executing, or
// nil if there is no such IPC namespace. It takes a reference on the namespace.
func NamespaceFromContext(ctx context.Context) Namespace {
	if v := ctx.Value(CtxIPCNamespace); v != nil {
		return v.(Namespace)
	}
	return nil
}
