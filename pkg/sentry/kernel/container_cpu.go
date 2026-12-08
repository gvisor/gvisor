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

package kernel

import (
	"errors"
	"fmt"
	"math/bits"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/rand"
)

// ErrContainerCPUOwnerRetired distinguishes an expected destroyed-helper skip
// from an executable, namespace or I/O failure.
var ErrContainerCPUOwnerRetired = errors.New("container instance no longer accepts processes")

// ContainerCPUOwner identifies one container incarnation independently of its CID.
// Pointer identity is preserved by checkpoint serialization.
// +stateify savable
type ContainerCPUOwner struct {
	id uint64
	// retiring is an in-flight host operation, not restored execution state.
	// It is protected by the owning Kernel.containerCPUMu.
	retiring bool `state:"nosave"`
}

// containerCPUAccounting is saved with the Kernel. Its mutex lives on Kernel.
// +stateify savable
type containerCPUAccounting struct {
	owners map[string]*ContainerCPUOwner
	// observationID changes across kernel replacement; generation fences lifecycle changes.
	observationID    string    `state:"nosave"`
	observationStart time.Time `state:"nosave"`
	lastIssuedAt     int64     `state:"nosave"`
	lastEndpointAged bool      `state:"nosave"`
	generation       uint64
	lifetime         map[string]uint64
	// taskTotal never retires charges; taskPrev anchors it to accepted host samples.
	taskTotal        uint64
	taskPrev         uint64
	retiredGuest     uint64
	guestPrev        map[string]uint64
	retiredPrev      uint64
	allocated        map[string]uint64
	retiredAllocated uint64
	overhead         uint64
	hostPrev         uint64
	hostSeen         bool
	// retirementPending marks an interval that can include an old instance's CPU.
	retirementPending bool
	// hostObserved rejects older reads even before a window is committed.
	hostObserved uint64 `state:"nosave"`
	// Its monotonic epoch is not preserved across restore.
	hostSampleTime time.Time `state:"nosave"`
	epochReset     bool      `state:"nosave"`
}

func remapContainerCPUValues(values map[string]uint64, names, ids map[string]string) map[string]uint64 {
	if len(values) == 0 {
		return values
	}
	remapped := make(map[string]uint64, len(values))
	for oldID, value := range values {
		if name, known := names[oldID]; known {
			if newID, present := ids[name]; present {
				remapped[newID] += value
			}
		}
	}
	return remapped
}

// ContainerCPUUsage returns task CPU charged to each container, including
// tasks whose thread groups have exited but whose container still exists.
func (k *Kernel) ContainerCPUUsage() map[string]uint64 {
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	usage := make(map[string]uint64, len(k.containerCPU.owners))
	for id := range k.containerCPU.owners {
		usage[id] = k.containerCPU.lifetime[id]
	}
	return usage
}

// ContainerCPUUsageKeys leaves values for the allocation or legacy snapshot
// to fill under the same lock as its accounting endpoints.
func (k *Kernel) ContainerCPUUsageKeys() map[string]uint64 {
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	usage := make(map[string]uint64, len(k.containerCPU.owners))
	for id := range k.containerCPU.owners {
		usage[id] = 0
	}
	return usage
}

// accountTaskContainerCPU excludes a reaped task held by an old ticker snapshot.
// Such a task can disappear from destroy's task scan before its goroutine exits.
// +checklocks:k.containerCPUMu
func (k *Kernel) accountTaskContainerCPU(t *Task) bool {
	if t.ExitState() == TaskExitDead || k.containerCPU.owners[t.containerID] != t.containerCPUOwner {
		return false
	}
	if k.containerCPU.lifetime == nil {
		k.containerCPU.lifetime = make(map[string]uint64)
	}
	tick := uint64(linux.ClockTick.Nanoseconds())
	k.containerCPU.lifetime[t.containerID] += tick
	k.containerCPU.taskTotal += tick
	return true
}

// RetireContainerCPU keeps destroyed containers' history out of live peers'
// host CPU allocation while bounding per-container state to live containers.
func (k *Kernel) RetireContainerCPU(id string) {
	k.extMu.Lock()
	defer k.extMu.Unlock()
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	k.retireContainerCPULocked(id)
}

// +checklocks:k.containerCPUMu
func (k *Kernel) retireContainerCPULocked(id string) {
	a := &k.containerCPU
	if owner := a.owners[id]; owner != nil {
		owner.retiring = true
		delete(a.owners, id)
	}
	a.generation++
	a.retiredGuest += max(a.lifetime[id], a.guestPrev[id])
	a.retiredPrev += a.guestPrev[id]
	a.retiredAllocated += a.allocated[id]
	a.retirementPending = true
	delete(a.lifetime, id)
	delete(a.guestPrev, id)
	delete(a.allocated, id)
}

// AccountContainerCPU apportions only new host CPU using new logical task CPU.
// A failed configured-host read freezes totals; explicitly hostless sandboxes
// use guest lifetime deltas. Guest lists registered owners and is refreshed
// with the same task snapshot. Retirement removes obsolete owner baselines.
// Accepted, comparable host observations have Sentry timestamps at least one
// CPU clock tick apart within an epoch. The result is the total for cid.
func (k *Kernel) AccountContainerCPU(cid string, guest map[string]uint64, host uint64, hostValid, hostConfigured bool) uint64 {
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	k.accountContainerCPULocked(guest, host, hostValid, hostConfigured, time.Time{})
	return k.containerCPU.allocated[cid]
}

// +checklocks:k.containerCPUMu
func (k *Kernel) accountContainerCPULocked(guest map[string]uint64, host uint64, hostValid, hostConfigured bool, now time.Time) {
	k.accountContainerCPUWithPolicyLocked(guest, host, hostValid, hostConfigured, now, false)
}

// +checklocks:k.containerCPUMu
func (k *Kernel) accountContainerCPUWithPolicyLocked(guest map[string]uint64, host uint64, hostValid, hostConfigured bool, now time.Time, aged bool) {
	a := &k.containerCPU
	if now.IsZero() && hostConfigured && hostValid {
		// The observation time and task slice must share the same lock.
		now = time.Now()
	}
	for id := range guest {
		guest[id] = a.lifetime[id]
	}
	if a.allocated == nil {
		a.allocated = make(map[string]uint64)
	}
	if !hostConfigured {
		for id, value := range guest {
			if value > a.guestPrev[id] {
				a.allocated[id] += value - a.guestPrev[id]
			}
		}
		a.hostSeen = false
		a.epochReset = false
		a.lastEndpointAged = false
		a.setGuestBaseline(guest)
		return
	}
	if !hostValid {
		// Never expose guest CPU while a configured host clock is unreadable:
		// the next valid sample still includes that same host interval.
		return
	}
	if !a.hostSeen {
		a.hostSeen = true
		a.hostObserved = host
		a.hostSampleTime = now
		if a.epochReset {
			// The first host sample belongs to a new host epoch. Preserve
			// allocations and consume the old retirement boundary by rebasing.
			a.overhead += host
			a.epochReset = false
		} else if host == 0 {
			// Zero host CPU cannot consume accumulated guest or retired CPU.
			return
		} else {
			a.distribute(host, guest, true, aged || a.lastEndpointAged)
		}
		a.hostPrev = host
		a.lastEndpointAged = aged
		a.taskPrev = a.taskTotal
		a.setGuestBaseline(guest)
		a.retirementPending = false
		return
	}
	if host < max(a.hostPrev, a.hostObserved) {
		// A newer host read may have been deferred inside the current window.
		return
	}
	a.hostObserved = host
	if now.Sub(a.hostSampleTime) < linux.ClockTick {
		// Coalesce snapshots by Sentry observation time, preserving both
		// accepted endpoints throughout the clock-tick window.
		return
	}
	delta := host - a.hostPrev
	if delta == 0 {
		return
	}
	a.distribute(delta, guest, false, aged || a.lastEndpointAged)
	a.hostPrev = host
	a.lastEndpointAged = aged
	a.hostSampleTime = now
	a.taskPrev = a.taskTotal
	a.setGuestBaseline(guest)
	a.retirementPending = false
}

func (a *containerCPUAccounting) setGuestBaseline(guest map[string]uint64) {
	if a.guestPrev == nil {
		a.guestPrev = make(map[string]uint64, len(guest))
	}
	for id, value := range guest {
		a.guestPrev[id] = value
	}
	a.retiredPrev = a.retiredGuest
}

func (a *containerCPUAccounting) guestWeight(id string, value uint64, initial bool) uint64 {
	previous := a.guestPrev[id]
	if initial {
		previous = 0
	}
	if value > previous {
		return value - previous
	}
	return 0
}

func (a *containerCPUAccounting) distribute(hostDelta uint64, guest map[string]uint64, initial, conservative bool) {
	var total uint64
	for id, value := range guest {
		total += a.guestWeight(id, value, initial)
	}
	retiredDelta := a.retiredGuest - a.retiredPrev
	taskDelta := a.taskTotal - a.taskPrev
	if initial {
		retiredDelta = a.retiredGuest
		taskDelta = a.taskTotal
	}
	total = max(total+retiredDelta, taskDelta)
	if total == 0 {
		a.overhead += hostDelta
		return
	}
	remaining := hostDelta
	for id, value := range guest {
		weight := a.guestWeight(id, value, initial)
		if weight == 0 {
			continue
		}
		hi, lo := bits.Mul64(hostDelta, weight)
		share, _ := bits.Div64(hi, lo, total)
		if conservative || (a.guestPrev[id] == 0 && a.retirementPending) {
			// A never-charged owner must not inherit unobserved host CPU
			// from a retired instance. Created and idle zero baselines are
			// conservative for this one mixed interval. A delayed endpoint
			// also caps both adjacent intervals: current guest work may
			// follow the host read and cannot amplify an older host budget.
			share = min(share, weight)
		}
		a.allocated[id] += share
		remaining -= share
	}
	if retiredDelta != 0 {
		hi, lo := bits.Mul64(hostDelta, retiredDelta)
		share, _ := bits.Div64(hi, lo, total)
		if conservative {
			share = min(share, retiredDelta)
		}
		a.retiredAllocated += share
		remaining -= share
	}
	a.overhead += remaining
}

// RegisterContainerCPU assigns an incarnation before a Created container can
// receive Event requests. Starting that registration preserves its identity.
func (k *Kernel) RegisterContainerCPU(cid string) {
	k.extMu.Lock()
	defer k.extMu.Unlock()
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	k.registerContainerCPUOwnerLocked(cid)
}

// ContainerCPUOwner pins an external exec to the incarnation selected before
// executable lookup or namespace setup can block.
func (k *Kernel) ContainerCPUOwner(cid string) (*ContainerCPUOwner, error) {
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	owner := k.containerCPU.owners[cid]
	if owner == nil || owner.retiring {
		return nil, fmt.Errorf("%w: %q", ErrContainerCPUOwnerRetired, cid)
	}
	return owner, nil
}

// ContainerCPUOwner is immutable on Task, including through fork and restore.
func (t *Task) ContainerCPUOwner() *ContainerCPUOwner { return t.containerCPUOwner }

// +checklocks:k.containerCPUMu
func (k *Kernel) registerContainerCPUOwnerLocked(cid string) *ContainerCPUOwner {
	if owner := k.containerCPU.owners[cid]; owner != nil {
		return owner
	}
	if k.containerCPU.owners == nil {
		k.containerCPU.owners = make(map[string]*ContainerCPUOwner)
	}
	k.containerCPU.generation++
	owner := &ContainerCPUOwner{id: k.containerCPU.generation}
	k.containerCPU.owners[cid] = owner
	return owner
}

// BeginContainerCPURetirement excludes external creation before destroy's task
// scan. CreateProcess holds extMu through insertion into the task set.
func (k *Kernel) BeginContainerCPURetirement(cid string) {
	k.extMu.Lock()
	defer k.extMu.Unlock()
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	if owner := k.containerCPU.owners[cid]; owner != nil {
		owner.retiring = true
	}
	k.containerCPU.generation++
}

// +checklocks:k.extMu
func (k *Kernel) containerCPUOwnerForProcessLocked(args *CreateProcessArgs) (*ContainerCPUOwner, error) {
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	owner := k.containerCPU.owners[args.ContainerID]
	if args.Origin != OriginExec && owner == nil {
		owner = k.registerContainerCPUOwnerLocked(args.ContainerID)
	}
	if owner == nil || owner.retiring || (args.Origin == OriginExec && args.ContainerCPUOwner != owner) {
		return nil, fmt.Errorf("%w: %q", ErrContainerCPUOwnerRetired, args.ContainerID)
	}
	return owner, nil
}

// ContainerCPUObservation precedes the host read and returns a kernel epoch,
// lifecycle generation, relative monotonic timestamp and requested owner ID.
func (k *Kernel) ContainerCPUObservation(cid string) (string, uint64, int64, uint64) {
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	if k.containerCPU.observationID == "" {
		k.containerCPU.observationID = rand.UUID()
		k.containerCPU.observationStart = time.Now()
	}
	var ownerID uint64
	if owner := k.containerCPU.owners[cid]; owner != nil {
		ownerID = owner.id
	}
	return k.containerCPU.observationID, k.containerCPU.generation, time.Since(k.containerCPU.observationStart).Nanoseconds(), ownerID
}

// AccountContainerCPUObserved consumes no endpoints when the host read can
// precede a lifecycle boundary. The returned boolean requests re-observation.
func (k *Kernel) AccountContainerCPUObserved(cid string, guest map[string]uint64, host uint64, valid bool, observationID string, generation uint64, issuedAt int64) (uint64, bool) {
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	return k.accountContainerCPUObservedLocked(cid, guest, host, valid, observationID, generation, issuedAt, time.Now())
}

// +checklocks:k.containerCPUMu
func (k *Kernel) accountContainerCPUObservedLocked(cid string, guest map[string]uint64, host uint64, valid bool, observationID string, generation uint64, issuedAt int64, now time.Time) (uint64, bool) {
	a := &k.containerCPU
	elapsed := now.Sub(a.observationStart).Nanoseconds()
	if observationID == "" || observationID != a.observationID || generation != a.generation || issuedAt < a.lastIssuedAt || issuedAt < 0 || issuedAt > elapsed {
		k.containerCPUUsageLocked(guest)
		return a.allocated[cid], true
	}
	previousHost, previousTask, previousSeen, previousReset := a.hostPrev, a.taskPrev, a.hostSeen, a.epochReset
	k.accountContainerCPUWithPolicyLocked(guest, host, valid, true, now, elapsed-issuedAt > linux.ClockTick.Nanoseconds())
	if a.hostPrev != previousHost || a.taskPrev != previousTask || (a.hostSeen && !previousSeen && host != 0) || (previousReset && !a.epochReset) {
		a.lastIssuedAt = issuedAt
	}
	return a.allocated[cid], false
}

// FillContainerCPUUsage fills only registered output keys without consuming an
// allocation interval or making an intermediate copy of the complete map.
func (k *Kernel) FillContainerCPUUsage(guest map[string]uint64) {
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	k.containerCPUUsageLocked(guest)
}

// +checklocks:k.containerCPUMu
func (k *Kernel) containerCPUUsageLocked(guest map[string]uint64) {
	for id := range guest {
		guest[id] = k.containerCPU.lifetime[id]
	}
}

// ValidateContainerMapping rejects ambiguous identities even when restore's
// OCI spec-content validation is relaxed. It does not modify saved state.
func (k *Kernel) ValidateContainerMapping(ids map[string]string) error {
	k.extMu.Lock()
	defer k.extMu.Unlock()
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	return k.validateContainerMappingLocked(ids)
}

// +checklocks:k.extMu
// +checklocks:k.containerCPUMu
func (k *Kernel) validateContainerMappingLocked(ids map[string]string) error {
	seen := make(map[string]string, len(k.containerCPU.owners)+len(k.containerCPU.lifetime)+len(k.containerCPU.allocated)+len(k.containerCgroupIDs))
	visit := func(cid string) error {
		name, known := k.containerNames[cid]
		if !known {
			return nil
		}
		if other, ok := seen[name]; ok && other != cid {
			return fmt.Errorf("cannot restore ambiguous container name %q shared by %q and %q", name, other, cid)
		}
		seen[name] = cid
		return nil
	}
	for cid := range k.containerCPU.owners {
		if err := visit(cid); err != nil {
			return err
		}
	}
	for cid := range k.containerCPU.lifetime {
		if err := visit(cid); err != nil {
			return err
		}
	}
	for cid := range k.containerCPU.allocated {
		if err := visit(cid); err != nil {
			return err
		}
	}
	physicalOwners := make(map[string]string, len(k.containerCgroupIDs))
	for cid, id := range k.containerCgroupIDs {
		if other, ok := physicalOwners[id]; ok && other != cid {
			return fmt.Errorf("cannot restore guest cgroup %q shared by %q and %q", id, other, cid)
		}
		physicalOwners[id] = cid
		if err := visit(cid); err != nil {
			return err
		}
	}
	newIDs := make(map[string]string, len(ids))
	for name, cid := range ids {
		if other, ok := newIDs[cid]; ok && other != name {
			return fmt.Errorf("cannot restore names %q and %q to the same container ID %q", other, name, cid)
		}
		newIDs[cid] = name
	}
	return nil
}

// ValidateContainerCPUOwner rejects a helper whose pinned namespace belongs to
// an incarnation that has already begun destruction.
func (k *Kernel) ValidateContainerCPUOwner(cid string, expected *ContainerCPUOwner) error {
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	owner := k.containerCPU.owners[cid]
	if owner == nil || owner != expected || owner.retiring {
		return fmt.Errorf("%w: %q", ErrContainerCPUOwnerRetired, cid)
	}
	return nil
}
