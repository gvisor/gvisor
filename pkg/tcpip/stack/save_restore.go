// Copyright 2024 The gVisor Authors.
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

package stack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"

	cryptorand "gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
)

// nicSaveSnapshot contains the NIC state needed to merge a rejected save's reservations.
type nicSaveSnapshot struct {
	nics          map[tcpip.NICID]*nic
	preservedNICs map[tcpip.NICID]*nic
	loopbackNIC   *nic
	routes        []tcpip.Route
}

// beforeSaveNICReservationHook runs before save reservations begin.
var beforeSaveNICReservationHook func()

// beginNICRemovalForSave removes id and reserves it through cleanup when the
// current NIC is expected. It returns ErrUnknownNICID when id is absent and
// panics with ErrSaveRejection if a same-ID replacement is present.
func (s *Stack) beginNICRemovalForSave(id tcpip.NICID, expected *nic) (*nic, tcpip.Error) {
	s.nicLifecycleMu.Lock()
	defer s.nicLifecycleMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	return s.beginNICRemovalForSaveLocked(id, expected)
}

// beginNICRemovalForSaveLocked removes id during a save reservation. The caller
// must hold nicLifecycleMu, mu and routeMu.
//
// +checklocks:s.nicLifecycleMu
// +checklocks:s.mu
// +checklocks:s.routeMu
func (s *Stack) beginNICRemovalForSaveLocked(id tcpip.NICID, expected *nic) (*nic, tcpip.Error) {
	if current := s.nics[id]; current != nil && current != expected {
		panic(&tcpip.ErrSaveRejection{Err: fmt.Errorf("NIC %d was replaced during save reservation", id)})
	}
	nic, err := s.removeNICForSaveLocked(id)
	if err == nil {
		nicMoveHistoryMu.Lock()
		removal := &nicRemoval{id: id, owner: s, nic: nic, link: nic.NetworkLinkEndpoint, previous: nic.movedFrom, next: s.cleaningNICs[id]}
		s.cleaningNICs[id] = removal
		nicMoveHistoryMu.Unlock()
	}
	return nic, err
}

// reserveNICsForSave reserves all non-preserved NIC removals and merges the
// reservations back into the live state if any reservation fails.
func (s *Stack) reserveNICsForSave(ids []tcpip.NICID, snapshot nicSaveSnapshot) (removedNICs []*nic) {
	s.nicLifecycleMu.Lock()
	defer s.nicLifecycleMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	return s.reserveNICsForSaveLocked(ids, snapshot)
}

// reserveNICsForSaveLocked reserves NIC removals with route mutations
// serialized through any rollback. The caller must hold nicLifecycleMu, mu and
// routeMu.
//
// +checklocks:s.nicLifecycleMu
// +checklocks:s.mu
// +checklocks:s.routeMu
func (s *Stack) reserveNICsForSaveLocked(ids []tcpip.NICID, snapshot nicSaveSnapshot) (removedNICs []*nic) {
	coordinatorDetachFailedNICs := make(map[*nic]bool)
	completed := false
	defer func() {
		if completed {
			return
		}
		originalPanic := recover()
		rollbackErr := s.rollbackNICReservationsForSaveLocked(snapshot, removedNICs, coordinatorDetachFailedNICs)
		if rollbackErr != nil {
			if rejection, ok := originalPanic.(*tcpip.ErrSaveRejection); ok {
				rollbackErr = errors.Join(rejection.Err, rollbackErr)
			}
			panic(&tcpip.ErrSaveRejection{Err: rollbackErr})
		}
		if originalPanic != nil {
			panic(originalPanic)
		}
	}()
	for _, id := range ids {
		nicToRemove, err := s.beginNICRemovalForSaveLocked(id, snapshot.nics[id])
		if nicToRemove != nil {
			removedNICs = append(removedNICs, nicToRemove)
		}
		if err != nil {
			if nicToRemove != nil {
				coordinatorDetachFailedNICs[nicToRemove] = true
			}
			panic(&tcpip.ErrSaveRejection{Err: errors.New(err.String())})
		}
	}
	completed = true
	return removedNICs
}

// routesMatchForSaveRollback reports whether two routes have the same logical
// fields for rollback merging.
func routesMatchForSaveRollback(a, b tcpip.Route) bool {
	return a.Destination.Equal(b.Destination) && a.Gateway == b.Gateway && a.NIC == b.NIC && a.SourceHint == b.SourceHint && a.MTU == b.MTU && a.MTULocked == b.MTULocked
}

// rollbackRouteSnapshotForTest runs after the current routes are captured.
var rollbackRouteSnapshotForTest func()

// beforeRollbackRouteMergeForTest runs before rejected-save routes are merged.
var beforeRollbackRouteMergeForTest func()

// rollbackNICReservationsForSave merges a rejected save's reservations into
// the current live state and returns any coordinator reattachment errors.
func (s *Stack) rollbackNICReservationsForSave(snapshot nicSaveSnapshot, removedNICs []*nic, coordinatorDetachFailedNICs map[*nic]bool) error {
	s.nicLifecycleMu.Lock()
	defer s.nicLifecycleMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	return s.rollbackNICReservationsForSaveLocked(snapshot, removedNICs, coordinatorDetachFailedNICs)
}

// rollbackNICReservationsForSaveLocked merges a rejected save's reservations
// with route mutations serialized. The caller must hold nicLifecycleMu, mu and
// routeMu.
//
// +checklocks:s.nicLifecycleMu
// +checklocks:s.mu
// +checklocks:s.routeMu
func (s *Stack) rollbackNICReservationsForSaveLocked(snapshot nicSaveSnapshot, removedNICs []*nic, coordinatorDetachFailedNICs map[*nic]bool) error {
	reservedNICs := make(map[*nic]bool, len(removedNICs))
	for _, nicToRestore := range removedNICs {
		reservedNICs[nicToRestore] = true
	}
	skipNICs := make(map[tcpip.NICID]bool, len(snapshot.nics))
	for id, nicToRestore := range snapshot.nics {
		moved := false
		for removal := s.removingNICs[id]; removal != nil; removal = removal.next {
			if removal.nic == nicToRestore && removal.moveSucceeded {
				moved = true
				break
			}
		}
		_, exists := s.nics[id]
		skipNICs[id] = !reservedNICs[nicToRestore] || moved || exists
	}
	for id, removals := range s.removingNICs {
		for removal := removals; removal != nil; removal = removal.next {
			if removal.moveSucceeded && removal.nic == snapshot.nics[id] {
				skipNICs[id] = true
				break
			}
		}
	}

	var rollbackErr error
	for _, nicToRestore := range removedNICs {
		if skipNICs[nicToRestore.id] || coordinatorDetachFailedNICs[nicToRestore] || nicToRestore.Primary == nil {
			continue
		}
		if err := nicToRestore.Primary.NetworkLinkEndpoint.(CoordinatorNIC).AddNIC(nicToRestore); err != nil {
			rollbackErr = errors.Join(rollbackErr, errors.New(err.String()))
		}
	}
	for _, nicToRestore := range removedNICs {
		for removal := s.cleaningNICs[nicToRestore.id]; removal != nil; removal = removal.next {
			if removal.nic == nicToRestore {
				removeNICCleanupFromMapLocked(s, removal)
				break
			}
		}
	}
	s.nicLifecycleChanged.Broadcast()
	for id, nicToRestore := range snapshot.nics {
		if skipNICs[id] {
			continue
		}
		s.nics[id] = nicToRestore
		if _, ok := snapshot.preservedNICs[id]; ok {
			s.preservedNICs[id] = nicToRestore
		}
		if snapshot.loopbackNIC == nicToRestore && s.loopbackNIC == nil {
			s.loopbackNIC = nicToRestore
		}
	}
	if beforeRollbackRouteMergeForTest != nil {
		beforeRollbackRouteMergeForTest()
	}
	currentRoutes := s.getRouteTableLocked()
	if rollbackRouteSnapshotForTest != nil {
		rollbackRouteSnapshotForTest()
	}
	consumedCurrentRoutes := make([]bool, len(currentRoutes))
	mergedRoutes := make([]tcpip.Route, 0, len(snapshot.routes)+len(currentRoutes))
	for _, route := range snapshot.routes {
		var currentRoute *tcpip.Route
		for i := range currentRoutes {
			if !consumedCurrentRoutes[i] && routesMatchForSaveRollback(currentRoutes[i], route) {
				consumedCurrentRoutes[i] = true
				currentRoute = &currentRoutes[i]
				break
			}
		}
		if currentRoute != nil {
			mergedRoutes = append(mergedRoutes, *currentRoute)
		} else if !skipNICs[route.NIC] {
			mergedRoutes = append(mergedRoutes, route)
		}
	}
	for i, route := range currentRoutes {
		if !consumedCurrentRoutes[i] {
			mergedRoutes = append(mergedRoutes, route)
		}
	}
	s.setRouteTableLocked(mergedRoutes)
	return rollbackErr
}

// beginCheckpointValidation starts a new checkpoint validation attempt.
func (s *Stack) beginCheckpointValidation() (uint64, bool) {
	generation := nextCheckpointGeneration()
	s.checkpointValidationMu.Lock()
	defer s.checkpointValidationMu.Unlock()
	if s.checkpointValidationGeneration != 0 {
		return 0, false
	}
	s.checkpointValidationGeneration = generation
	s.checkpointValidators = nil
	return generation, true
}

// registerCheckpointValidator records validator as entered by generation.
func (s *Stack) registerCheckpointValidator(generation uint64, validator CheckpointValidator) bool {
	s.checkpointValidationMu.Lock()
	defer s.checkpointValidationMu.Unlock()
	if s.checkpointValidationGeneration != generation {
		return false
	}
	s.checkpointValidators = append(s.checkpointValidators, validator)
	return true
}

// finishCheckpointValidation releases gates owned by generation. A mismatched
// generation is a no-op.
func (s *Stack) finishCheckpointValidation(generation uint64) {
	s.checkpointValidationMu.Lock()
	if s.checkpointValidationGeneration != generation {
		s.checkpointValidationMu.Unlock()
		return
	}
	validators := s.checkpointValidators
	s.checkpointValidators = nil
	s.checkpointValidationGeneration = 0
	s.checkpointValidationMu.Unlock()
	for _, validator := range validators {
		validator.ResumeCheckpoint(generation)
	}
}

// resumeCheckpointValidation releases the active attempt before transport and
// qdisc workers resume. It is idempotent.
func (s *Stack) resumeCheckpointValidation() {
	s.checkpointValidationMu.Lock()
	generation := s.checkpointValidationGeneration
	validators := s.checkpointValidators
	s.checkpointValidators = nil
	s.checkpointValidationGeneration = 0
	s.checkpointValidationMu.Unlock()
	for _, validator := range validators {
		validator.ResumeCheckpoint(generation)
	}
}

// beforeSave is invoked by stateify.
func (s *Stack) beforeSave() {
	// removeConf will be set only in case of save/restore.
	s.mu.Lock()
	generation, ok := s.beginCheckpointValidation()
	if !ok {
		s.mu.Unlock()
		panic(&tcpip.ErrSaveRejection{Err: errors.New("checkpoint validation is already in progress")})
	}
	retainValidation := false
	defer func() {
		if !retainValidation {
			s.finishCheckpointValidation(generation)
		}
	}()
	s.routeMu.RLock()
	s.preservedRoutes = nil
	for r := s.routeTable.Front(); r != nil; r = r.Next() {
		if _, ok := s.preservedNICs[r.NIC]; ok {
			rCopy := *r
			rCopy.RouteEntry = tcpip.RouteEntry{}
			s.preservedRoutes = append(s.preservedRoutes, rCopy)
		}
	}
	s.routeMu.RUnlock()

	for _, nic := range s.nics {
		if validator, ok := nic.NetworkLinkEndpoint.(CheckpointValidator); ok {
			if !s.registerCheckpointValidator(generation, validator) {
				s.mu.Unlock()
				panic(&tcpip.ErrSaveRejection{Err: errors.New("checkpoint validation generation changed")})
			}
			if err := validator.ValidateCheckpoint(generation); err != nil {
				s.mu.Unlock()
				panic(&tcpip.ErrSaveRejection{Err: err})
			}
		}
	}

	var udpWriteResultErr error
	for _, nic := range s.preservedNICs {
		nic.linkResQueue.mu.Lock()
		for _, resolver := range nic.linkAddrResolvers {
			resolver.neigh.mu.Lock()
			for _, entry := range resolver.neigh.mu.cache {
				entry.mu.Lock()
				if entry.mu.done != nil {
					pending := nic.linkResQueue.mu.packets[entry.mu.done]
					if udpWriteResultErr == nil {
						udpWriteResultErr = validateUDPWriteResultsForSave(pending)
					}
					entry.mu.pendingPackets = pending
				}
				entry.mu.Unlock()
			}
			resolver.neigh.mu.Unlock()
		}
		nic.linkResQueue.mu.Unlock()
		if q, ok := nic.qDisc.(PendingUDPWriteQueueingDiscipline); ok {
			packets := q.PendingUDPWritePackets()
			for _, pkt := range packets {
				defer pkt.DecRef()
			}
			if udpWriteResultErr == nil {
				udpWriteResultErr = validateUDPWritePacketsForSave(packets)
			}
		} else if nic.untrackedUDPWriteOwnership.Load() && udpWriteResultErr == nil {
			udpWriteResultErr = fmt.Errorf("NIC %d qdisc cannot restore accepted UDP write ownership", nic.id)
		}
	}
	for _, protocol := range s.networkProtocols {
		if udpWriteResultErr != nil {
			break
		}
		if p, ok := protocol.(PendingUDPWriteNetworkProtocol); ok {
			packets := p.PendingUDPWritePackets()
			for _, pkt := range packets {
				defer pkt.DecRef()
			}
			udpWriteResultErr = validateUDPWritePacketsForSave(packets)
		}
	}
	if udpWriteResultErr != nil {
		s.mu.Unlock()
		panic(&tcpip.ErrSaveRejection{Err: udpWriteResultErr})
	}

	if !s.removeConf {
		retainValidation = true
		s.mu.Unlock()
		return
	}

	// Remove all the NICs and routes from the stack as they will be
	// created again during restore based on the new network config,
	// except for preserved virtual NICs created inside the sandbox.
	var ids []tcpip.NICID
	snapshot := nicSaveSnapshot{
		nics:          make(map[tcpip.NICID]*nic, len(s.nics)),
		preservedNICs: make(map[tcpip.NICID]*nic, len(s.preservedNICs)),
		loopbackNIC:   s.loopbackNIC,
	}
	for id, nic := range s.nics {
		snapshot.nics[id] = nic
		if _, ok := s.preservedNICs[id]; !ok {
			ids = append(ids, id)
		}
	}
	for id, nic := range s.preservedNICs {
		snapshot.preservedNICs[id] = nic
	}
	s.mu.Unlock()
	if beforeSaveNICReservationHook != nil {
		beforeSaveNICReservationHook()
	}

	removedNICs := func() []*nic {
		s.nicLifecycleMu.Lock()
		defer s.nicLifecycleMu.Unlock()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.routeMu.Lock()
		defer s.routeMu.Unlock()
		snapshot.routes = s.getRouteTableLocked()
		return s.reserveNICsForSaveLocked(ids, snapshot)
	}()
	deferActs := make([]func(), 0)
	// Reserve every removal before closing links because coordinator detach can
	// clear the coordinator relationship of another NIC.
	for _, nicToRemove := range removedNICs {
		nicToRemove.NetworkLinkEndpoint.Attach(nil)
		id := nicToRemove.id
		act, _ := nicToRemove.remove(true /* closeLinkEndpoint */)
		s.markNICRemovalCloseReady(id, nicToRemove)
		if act != nil {
			deferActs = append(deferActs, act)
		}
	}
	for _, act := range deferActs {
		act()
	}
	for _, nicToRemove := range removedNICs {
		s.finishNICRemoval(nicToRemove.id, nicToRemove, false /* moveSucceeded */)
	}
	retainValidation = true
}

func (s *Stack) ensureRNG() {
	if s.insecureRNG == nil {
		var v int64
		if err := binary.Read(cryptorand.Reader, binary.LittleEndian, &v); err != nil {
			panic(err)
		}
		randSrc := &lockedRandomSource{src: rand.NewSource(v)}
		s.insecureRNG = rand.New(randSrc)
	}
	if s.secureRNG.Reader == nil {
		s.secureRNG = cryptorand.RNGFrom(cryptorand.Reader)
	}
}

// afterLoad is invoked by stateify.
//
// +checklocksexclude:s.mu
func (s *Stack) afterLoad(context.Context) {
	s.nicLifecycleMu.Lock()
	if s.removingNICs == nil {
		s.removingNICs = make(map[tcpip.NICID]*nicRemoval)
	}
	if s.cleaningNICs == nil {
		s.cleaningNICs = make(map[tcpip.NICID]*nicRemoval)
	}
	for _, removal := range s.removingNICs {
		for current := removal; current != nil; current = current.next {
			current.owner = s
			if !current.restoredActiveDestination {
				current.moveSucceeded = false
			}
		}
	}
	if s.nicLifecycleChanged == nil {
		s.nicLifecycleChanged = sync.NewCond(&s.nicLifecycleMu)
	}
	s.nicLifecycleMu.Unlock()
	s.ensureRNG()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.preservedNICs == nil {
		s.preservedNICs = make(map[tcpip.NICID]*nic)
	}
	for _, nic := range s.preservedNICs {
		// An active destination proves that creation completed even when the
		// checkpoint predates the source operation's final status update.
		for current := nic.movedFrom; current != nil; current = readNICRemovalPrevious(current) {
			current.restoredActiveDestination = true
			current.moveSucceeded = true
		}
	}
}
