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

// Package ext4test provides the compatibility test harness for ext4 and JBD2
// implementations.
//
// Tests are parameterized over pluggable Backend implementations and gated by
// an explicit Capability bitmask.
package ext4test

import (
	"errors"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/ext4"
)

// ErrNotImplemented indicates that a backend does not support a capability.
var ErrNotImplemented = errors.New("ext4 capability not implemented")

// Capability identifies an ext4 feature supported by a Backend.
type Capability uint64

const (
	CapSuperblockCsum Capability = 1 << iota // Superblock/GDT codecs & CRC32C
	CapWireCodecs                            // Inode/dirent/extent/JBD2 codecs
	CapFormat                                // Pure-Go FormatDevice/FormatFile
	CapRead                                  // RO mount, extent read, lookup, readdir
	CapJBD2Replay                            // Mount-time dirty JBD2 crash replay
	CapJBD2Commit                            // JBD2 commit, checkpoint, hole-punch
	CapWriteInode                            // Transaction staging & WriteInode
	CapAlloc                                 // Block & inode bitmap allocators
	CapExtentWrite                           // Extent B-tree insert/split/unwritten
	CapTruncateOrphan                        // Truncate, extent free, orphan list
	CapPunchHole                             // fallocate(FALLOC_FL_PUNCH_HOLE)
	CapDirLinear                             // Linear multi-block directories
	CapNamespace                             // Create/mkdir/symlink/link/unlink/rmdir/rename
	CapXattr                                 // Inline & external xattrs (+ CoW)
	CapHTreeRead                             // HTree hashing & indexed lookup
	CapHTreeWrite                            // HTree promote/insert/split/delete
	CapVFSRead                               // VFS2 RO mount, dentry cache, page cache
	CapVFSWrite                              // VFS2 writable ops + MAP_SHARED mmap
	CapSaveRestore                           // VFS2 PrepareSave/CompleteRestore
	CapRunscOverlay                          // runsc --overlay2=root:ext4 & crash extraction
)

type capName struct {
	bit  Capability
	name string
}

var allCapNames = []capName{
	{CapSuperblockCsum, "SuperblockCsum"},
	{CapWireCodecs, "WireCodecs"},
	{CapFormat, "Format"},
	{CapRead, "Read"},
	{CapJBD2Replay, "JBD2Replay"},
	{CapJBD2Commit, "JBD2Commit"},
	{CapWriteInode, "WriteInode"},
	{CapAlloc, "Alloc"},
	{CapExtentWrite, "ExtentWrite"},
	{CapTruncateOrphan, "TruncateOrphan"},
	{CapPunchHole, "PunchHole"},
	{CapDirLinear, "DirLinear"},
	{CapNamespace, "Namespace"},
	{CapXattr, "Xattr"},
	{CapHTreeRead, "HTreeRead"},
	{CapHTreeWrite, "HTreeWrite"},
	{CapVFSRead, "VFSRead"},
	{CapVFSWrite, "VFSWrite"},
	{CapSaveRestore, "SaveRestore"},
	{CapRunscOverlay, "RunscOverlay"},
}

// String formats a Capability bitmask as a comma-separated list of capability names.
func (c Capability) String() string {
	if c == 0 {
		return "none"
	}
	var names []string
	for _, entry := range allCapNames {
		if c&entry.bit != 0 {
			names = append(names, entry.name)
		}
	}
	if len(names) == 0 {
		return "unknown"
	}
	return strings.Join(names, ",")
}

// MountOptions configures how a Backend opens or mounts an ext4 image.
type MountOptions struct {
	ReadOnly            bool
	BatchedCommit       bool
	FsyncBarriers       bool
	SkipOrphanRecovery  bool
	CaptureDirtyJournal bool
	ExpectedUUID        []byte
}

// Backend abstracts an ext4 implementation (such as the host Linux kernel,
// pkg/ext4, pkg/sentry/fsimpl/ext4, or runsc) so the same compatibility suites
// can validate each layer against a reference oracle.
type Backend interface {
	Name() string
	Caps() Capability
	Format(t *testing.T, imgPath string, sizeBytes uint64) error
	ExecOps(t *testing.T, imgPath string, opts MountOptions, ops []Op) (ExecResult, error)
	Snapshot(t *testing.T, imgPath string, opts MountOptions) (*TreeSnapshot, error)
}

// DeviceRunner is an optional Backend extension implemented by in-process Go
// engines (such as pkg/ext4.Image) that accept a custom ext4.BlockDevice
// directly for exhaustive RecordingBlockDevice / FaultBlockDevice testing.
//
// When executing OpDurabilityMarker in ExecOpsOnDevice, implementations must
// call dev.(MarkerDevice).Mark(op.Name) (when supported by dev) at the point
// the marker executes, before any subsequent operations, final snapshot, or
// teardown flushes.
type DeviceRunner interface {
	FormatDevice(t *testing.T, dev ext4.BlockDevice, sizeBytes uint64) error
	ExecOpsOnDevice(t *testing.T, dev ext4.BlockDevice, opts MountOptions, ops []Op) (ExecResult, error)
	SnapshotDevice(t *testing.T, dev ext4.BlockDevice, opts MountOptions) (*TreeSnapshot, error)
}

// PrimitiveOracle is an optional Backend extension for verifying deterministic
// byte-level primitives (CRC32C metadata checksums and HTree directory hashes)
// against Linux reference vectors.
type PrimitiveOracle interface {
	CRC32C(seed uint32, data []byte) uint32
	DXHash(version uint8, seed [4]uint32, name string) (uint32, uint32)
}

// DAGBackend is an optional Backend extension implemented by backends that
// support concurrent execution of an OpDAG.
type DAGBackend interface {
	ExecDAG(t *testing.T, imgPath string, opts MountOptions, dag OpDAG) (DAGResult, error)
}

// RequireCaps verifies that impl advertises all capabilities in need.
// If impl is missing any bit in need:
//   - If that bit is present in expectedCaps, the test fails immediately.
//   - Otherwise, the test is skipped.
func RequireCaps(t *testing.T, impl Backend, expectedCaps, need Capability) {
	t.Helper()
	missing := need &^ impl.Caps()
	if missing == 0 {
		return
	}
	if regressed := missing & expectedCaps; regressed != 0 {
		t.Fatalf("regression on %s: expected capabilities %s are not advertised", impl.Name(), regressed)
	}
	t.Skipf("unsupported on %s: requires %s", impl.Name(), missing)
}

// StubBackend is a Backend advertising no capabilities.
type StubBackend struct {
	Label string
}

// Name implements Backend.Name.
func (s StubBackend) Name() string {
	if s.Label != "" {
		return s.Label
	}
	return "stub"
}

// Caps implements Backend.Caps.
func (StubBackend) Caps() Capability {
	return 0
}

// Format implements Backend.Format.
func (StubBackend) Format(*testing.T, string, uint64) error {
	return ErrNotImplemented
}

// ExecOps implements Backend.ExecOps.
func (StubBackend) ExecOps(*testing.T, string, MountOptions, []Op) (ExecResult, error) {
	return ExecResult{}, ErrNotImplemented
}

// Snapshot implements Backend.Snapshot.
func (StubBackend) Snapshot(*testing.T, string, MountOptions) (*TreeSnapshot, error) {
	return nil, ErrNotImplemented
}
