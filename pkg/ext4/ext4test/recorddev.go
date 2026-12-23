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

package ext4test

import (
	"io"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/sync"
)

// EventKind identifies the type of block device I/O operation logged by
// RecordingBlockDevice.
type EventKind uint8

const (
	EventWrite EventKind = iota + 1
	EventPunchHole
	EventSync
	EventMarker
)

// IOEvent captures a single WriteAt, PunchHole, Sync, or Mark operation along
// with the Sync-barrier epoch in which it occurred.
type IOEvent struct {
	Kind   EventKind
	Offset int64
	Data   []byte
	Length int64
	Epoch  int
	Name   string
}

// MarkerDevice is an optional extension implemented by RecordingBlockDevice so
// DeviceRunner backends can record durability markers directly in the block
// I/O event stream when executing OpDurabilityMarker.
type MarkerDevice interface {
	Mark(name string)
}

// MemDevice is an in-memory fixed-size ext4.BlockDevice suitable for fast
// crash-consistency replay loops and adversarial fuzzing.
type MemDevice struct {
	mu   sync.RWMutex
	data []byte
}

// NewMemDevice allocates a zero-filled MemDevice of size bytes.
func NewMemDevice(size int64) *MemDevice {
	return &MemDevice{data: make([]byte, size)}
}

// NewMemDeviceFromBytes clones b into a new MemDevice.
func NewMemDeviceFromBytes(b []byte) *MemDevice {
	cp := make([]byte, len(b))
	copy(cp, b)
	return &MemDevice{data: cp}
}

// ReadAt implements ext4.BlockDevice.ReadAt.
func (m *MemDevice) ReadAt(p []byte, off int64) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if off < 0 {
		return 0, unix.EINVAL
	}
	if off >= int64(len(m.data)) {
		return 0, io.EOF
	}
	n := copy(p, m.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// WriteAt implements ext4.BlockDevice.WriteAt, enforcing [0, size) bounds.
func (m *MemDevice) WriteAt(p []byte, off int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	size := int64(len(m.data))
	if off < 0 || off > size || int64(len(p)) > size-off {
		return 0, unix.EINVAL
	}
	return copy(m.data[off:], p), nil
}

// PunchHole zeroes [off, off+length) while preserving device size.
func (m *MemDevice) PunchHole(off, length int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	size := int64(len(m.data))
	if off < 0 || length < 0 || off > size || length > size-off {
		return unix.EINVAL
	}
	clear(m.data[off : off+length])
	return nil
}

// Sync implements ext4.BlockDevice.Sync.
func (m *MemDevice) Sync() error {
	return nil
}

// Size implements ext4.BlockDevice.Size.
func (m *MemDevice) Size() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return int64(len(m.data))
}

// Close implements ext4.BlockDevice.Close.
func (m *MemDevice) Close() error {
	return nil
}

// Bytes returns a copy of the full device image.
func (m *MemDevice) Bytes() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]byte, len(m.data))
	copy(out, m.data)
	return out
}

type holePuncher interface {
	PunchHole(off, length int64) error
}

// RecordingBlockDevice wraps an ext4.BlockDevice and logs every WriteAt,
// PunchHole, and Sync barrier for prefix/reordered/torn-block crash testing
// (modeled on Linux dm-log-writes / CrashMonkey).
type RecordingBlockDevice struct {
	inner ext4.BlockDevice

	mu               sync.Mutex
	events           []IOEvent
	epoch            int
	oobWriteAttempts int
}

// NewRecordingBlockDevice wraps inner and starts logging at epoch 0.
func NewRecordingBlockDevice(inner ext4.BlockDevice) *RecordingBlockDevice {
	return &RecordingBlockDevice{inner: inner}
}

// ReadAt implements ext4.BlockDevice.ReadAt.
func (r *RecordingBlockDevice) ReadAt(p []byte, off int64) (int, error) {
	return r.inner.ReadAt(p, off)
}

// WriteAt implements ext4.BlockDevice.WriteAt and logs the write payload.
func (r *RecordingBlockDevice) WriteAt(p []byte, off int64) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	size := r.inner.Size()
	if off < 0 || off > size || int64(len(p)) > size-off {
		r.oobWriteAttempts++
		return 0, unix.EINVAL
	}
	n, err := r.inner.WriteAt(p, off)
	if n > 0 {
		cp := make([]byte, n)
		copy(cp, p[:n])
		r.events = append(r.events, IOEvent{
			Kind:   EventWrite,
			Offset: off,
			Data:   cp,
			Length: int64(n),
			Epoch:  r.epoch,
		})
	}
	return n, err
}

// PunchHole forwards to inner (if supported) and records the hole punch.
func (r *RecordingBlockDevice) PunchHole(off, length int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	size := r.inner.Size()
	if off < 0 || length < 0 || off > size || length > size-off {
		r.oobWriteAttempts++
		return unix.EINVAL
	}
	if hp, ok := r.inner.(holePuncher); ok {
		if err := hp.PunchHole(off, length); err != nil {
			return err
		}
	}
	if length > 0 {
		r.events = append(r.events, IOEvent{
			Kind:   EventPunchHole,
			Offset: off,
			Length: length,
			Epoch:  r.epoch,
		})
	}
	return nil
}

// Sync implements ext4.BlockDevice.Sync and advances the durability epoch.
func (r *RecordingBlockDevice) Sync() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.inner.Sync(); err != nil {
		return err
	}
	r.events = append(r.events, IOEvent{
		Kind:  EventSync,
		Epoch: r.epoch,
	})
	r.epoch++
	return nil
}

// Mark records a named durability marker at the current position in the block
// I/O event stream.
func (r *RecordingBlockDevice) Mark(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, IOEvent{
		Kind:  EventMarker,
		Epoch: r.epoch,
		Name:  name,
	})
}

// Size implements ext4.BlockDevice.Size.
func (r *RecordingBlockDevice) Size() int64 {
	return r.inner.Size()
}

// Close implements ext4.BlockDevice.Close.
func (r *RecordingBlockDevice) Close() error {
	return r.inner.Close()
}

// Events returns a snapshot copy of all recorded IOEvents.
func (r *RecordingBlockDevice) Events() []IOEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]IOEvent, len(r.events))
	copy(out, r.events)
	return out
}

// OOBWriteAttempts returns the count of out-of-bounds WriteAt/PunchHole calls.
func (r *RecordingBlockDevice) OOBWriteAttempts() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.oobWriteAttempts
}

// Epochs returns the number of Sync barriers recorded plus one.
func (r *RecordingBlockDevice) Epochs() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.epoch + 1
}

func applyEvent(img []byte, ev IOEvent) {
	switch ev.Kind {
	case EventWrite:
		copy(img[ev.Offset:], ev.Data)
	case EventPunchHole:
		clear(img[ev.Offset : ev.Offset+ev.Length])
	}
}

// MaterializePrefix builds the crash image resulting from applying events[0:upto]
// onto a clone of base.
func MaterializePrefix(base []byte, events []IOEvent, upto int) []byte {
	out := make([]byte, len(base))
	copy(out, base)
	if upto > len(events) {
		upto = len(events)
	}
	for i := 0; i < upto; i++ {
		applyEvent(out, events[i])
	}
	return out
}

// MaterializeReordered applies all events from epochs < targetEpoch in order,
// then applies only the subset of mutating events in targetEpoch whose bit is
// set in subsetMask. This models realistic host page-cache / disk reordering
// between two Sync() barriers.
func MaterializeReordered(base []byte, events []IOEvent, targetEpoch int, subsetMask uint64) []byte {
	out := make([]byte, len(base))
	copy(out, base)
	epochMutIdx := uint(0)
	for _, ev := range events {
		if ev.Epoch < targetEpoch {
			applyEvent(out, ev)
			continue
		}
		if ev.Epoch > targetEpoch {
			break
		}
		if ev.Kind == EventSync || ev.Kind == EventMarker {
			continue
		}
		if epochMutIdx < 64 && (subsetMask&(1<<epochMutIdx)) != 0 {
			applyEvent(out, ev)
		}
		epochMutIdx++
	}
	return out
}

// MaterializeTornBlock applies events[0:writeIdx] and only the first splitByte
// bytes of events[writeIdx] (simulating a torn 512-byte sector write inside a
// 4 KiB block).
func MaterializeTornBlock(base []byte, events []IOEvent, writeIdx int, splitByte int) []byte {
	out := MaterializePrefix(base, events, writeIdx)
	if writeIdx < 0 || writeIdx >= len(events) {
		return out
	}
	ev := events[writeIdx]
	if ev.Kind != EventWrite || splitByte <= 0 {
		return out
	}
	if splitByte > len(ev.Data) {
		splitByte = len(ev.Data)
	}
	copy(out[ev.Offset:], ev.Data[:splitByte])
	return out
}

// FaultBlockDevice wraps an ext4.BlockDevice and injects I/O errors or a hard
// write cut-off after a configured operation count.
type FaultBlockDevice struct {
	inner ext4.BlockDevice

	mu           sync.Mutex
	writes       int
	syncs        int
	failWriteAt  int // 1-indexed write number to fail; 0 disables.
	failSyncAt   int // 1-indexed sync number to fail; 0 disables.
	stickyCutOff bool
	faultErr     error
	tripped      bool
}

// NewFaultBlockDevice creates a FaultBlockDevice with faultErr (defaulting to
// unix.EIO). If stickyCutOff is true, all subsequent writes/syncs also fail
// once tripped (simulating instant power loss / device disconnect).
func NewFaultBlockDevice(inner ext4.BlockDevice, failWriteAt, failSyncAt int, stickyCutOff bool, faultErr error) *FaultBlockDevice {
	if faultErr == nil {
		faultErr = unix.EIO
	}
	return &FaultBlockDevice{
		inner:        inner,
		failWriteAt:  failWriteAt,
		failSyncAt:   failSyncAt,
		stickyCutOff: stickyCutOff,
		faultErr:     faultErr,
	}
}

// ReadAt implements ext4.BlockDevice.ReadAt.
func (f *FaultBlockDevice) ReadAt(p []byte, off int64) (int, error) {
	return f.inner.ReadAt(p, off)
}

// WriteAt implements ext4.BlockDevice.WriteAt with optional fault injection.
func (f *FaultBlockDevice) WriteAt(p []byte, off int64) (int, error) {
	f.mu.Lock()
	f.writes++
	if f.tripped && f.stickyCutOff {
		err := f.faultErr
		f.mu.Unlock()
		return 0, err
	}
	if f.failWriteAt > 0 && f.writes == f.failWriteAt {
		f.tripped = true
		err := f.faultErr
		f.mu.Unlock()
		return 0, err
	}
	f.mu.Unlock()
	return f.inner.WriteAt(p, off)
}

// Sync implements ext4.BlockDevice.Sync with optional fault injection.
func (f *FaultBlockDevice) Sync() error {
	f.mu.Lock()
	f.syncs++
	if f.tripped && f.stickyCutOff {
		err := f.faultErr
		f.mu.Unlock()
		return err
	}
	if f.failSyncAt > 0 && f.syncs == f.failSyncAt {
		f.tripped = true
		err := f.faultErr
		f.mu.Unlock()
		return err
	}
	f.mu.Unlock()
	return f.inner.Sync()
}

// Size implements ext4.BlockDevice.Size.
func (f *FaultBlockDevice) Size() int64 {
	return f.inner.Size()
}

// Close implements ext4.BlockDevice.Close.
func (f *FaultBlockDevice) Close() error {
	return f.inner.Close()
}

// Tripped reports whether the configured fault fired.
func (f *FaultBlockDevice) Tripped() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tripped
}
