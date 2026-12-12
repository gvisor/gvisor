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

// Package extension defines registration hooks for custom filesystem gofer
// extensions. The stock fsgofer handles any mount no Extension claims.
package extension

import (
	"maps"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/runsc/flag"
)

// SyscallRules aliases seccomp.SyscallRules so extensions outside gVisor can
// implement SeccompRules without depending on pkg/seccomp.
type SyscallRules = seccomp.SyscallRules

// Extension is implemented by alternative LisaFS backends. The first
// registered Extension whose TryHandleMount returns a non-nil implementation
// handles the mount.
type Extension interface {
	// Name identifies the extension in log messages.
	Name() string

	// TryHandleMount returns a LisaFS connection implementation and options for
	// the given mount, or (nil, lisafs.ConnectionOpts{}, nil) if this extension
	// does not handle it. A non-nil error means the extension claims the mount
	// but failed to initialize.
	//
	// mount is nil for the root filesystem (root is not present in
	// spec.Mounts). Per-sandbox config may be read from spec.Annotations.
	//
	// All returned connections run on one shared lisafs.Server so server-side
	// tree synchronization is preserved across stock and extension-backed
	// mounts.
	TryHandleMount(spec *specs.Spec, mount *specs.Mount, mountPath string, readonly bool) (lisafs.ConnectionImpl, lisafs.ConnectionOpts, error)

	// SeccompRules returns additional rules to merge into the stock
	// gofer's seccomp allowlist.
	SeccompRules() SyscallRules
}

type setFlags interface {
	SetFlags(f *flag.FlagSet)
}

// GoferPrepareContext contains inputs available while preparing the gofer,
// before it drops capabilities and enters its final root.
type GoferPrepareContext struct {
	Spec        *specs.Spec
	ContainerID string
	BundleDir   string
}

// GoferPrepareResult contains state produced during initial gofer setup
// (when --setup-root=true) and carried into gofer execution.
type GoferPrepareResult struct {
	// FlagOverrides are applied to extension-registered gofer flags, either
	// via re-exec arguments or in-process when the gofer does not re-exec.
	FlagOverrides map[string]string

	// PassFDs lists file descriptors to keep open across gofer re-exec.
	// Extensions should keep FD_CLOEXEC set; the gofer clears it immediately
	// before re-exec (after spawning helper processes) and leaves it set when
	// not re-execing. The extension owns these descriptors and must keep any
	// GC-finalized wrapper (e.g., *os.File) alive until re-exec, or for the
	// descriptor's lifetime on the in-process path.
	PassFDs []int
}

type prepareGofer interface {
	PrepareGofer(ctx GoferPrepareContext) (GoferPrepareResult, error)
}

type prepareBeforeRootFS interface {
	PrepareBeforeRootFS(ctx GoferPrepareContext) (GoferPrepareResult, error)
}

var registered []Extension

// Register adds e to the extension list. Must be called during init or
// early in main, before Registered is iterated.
func Register(e Extension) {
	registered = append(registered, e)
}

// Registered returns all registered extensions in registration order.
func Registered() []Extension {
	return registered
}

// SetFlags lets registered extensions add gofer flags.
func SetFlags(f *flag.FlagSet) {
	for _, e := range registered {
		if setter, ok := e.(setFlags); ok {
			setter.SetFlags(f)
		}
	}
}

// PrepareBeforeRootFS lets registered extensions prepare host-side state
// once during initial setup before SetupRootFS pivots away from the host
// filesystem, and merges their results.
//
// Security note: PrepareBeforeRootFS runs with host filesystem visibility,
// pre-drop privileges, and before SetupRootFS remounts / as MS_SLAVE|MS_REC.
// It is intended for opening or connecting to host resources; extensions must
// not perform mounts here (they would propagate to the host) and must not open
// or connect to unvalidated host paths from untrusted OCI Spec annotations.
func PrepareBeforeRootFS(ctx GoferPrepareContext) (GoferPrepareResult, error) {
	var result GoferPrepareResult
	for _, e := range registered {
		prepare, ok := e.(prepareBeforeRootFS)
		if !ok {
			continue
		}
		extensionResult, err := prepare.PrepareBeforeRootFS(ctx)
		if err != nil {
			return GoferPrepareResult{}, err
		}
		mergePrepareResult(&result, extensionResult)
	}
	return result, nil
}

// PrepareGofer lets registered extensions prepare state once during initial
// setup after root setup, and merges their results.
func PrepareGofer(ctx GoferPrepareContext) (GoferPrepareResult, error) {
	var result GoferPrepareResult
	for _, e := range registered {
		prepare, ok := e.(prepareGofer)
		if !ok {
			continue
		}
		extensionResult, err := prepare.PrepareGofer(ctx)
		if err != nil {
			return GoferPrepareResult{}, err
		}
		mergePrepareResult(&result, extensionResult)
	}
	return result, nil
}

func mergePrepareResult(dst *GoferPrepareResult, src GoferPrepareResult) {
	if len(src.FlagOverrides) > 0 {
		if dst.FlagOverrides == nil {
			dst.FlagOverrides = make(map[string]string, len(src.FlagOverrides))
		}
		maps.Copy(dst.FlagOverrides, src.FlagOverrides)
	}
	if len(src.PassFDs) > 0 {
		dst.PassFDs = append(dst.PassFDs, src.PassFDs...)
	}
}
