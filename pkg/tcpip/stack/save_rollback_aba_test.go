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

package stack

import (
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
)

func TestSaveRollbackPreservesReplacementNIC(t *testing.T) {
	proto := fwdTestNetworkProtocol{}
	_, _, _ = fwdTestNetFactory(t, &proto)
	s := proto.stack
	defer s.Destroy()
	destination := tcpip.AddrFrom4([4]byte{3, 0, 0, 0}).WithPrefix().Subnet()
	originalGateway := tcpip.AddrFrom4([4]byte{3, 0, 0, 1})
	replacementGateway := tcpip.AddrFrom4([4]byte{3, 0, 0, 2})
	s.SetRouteTable([]tcpip.Route{{Destination: destination, NIC: 1, Gateway: originalGateway}})
	s.mu.RLock()
	originalFirst := s.nics[1]
	originalSecond := s.nics[2]
	s.mu.RUnlock()
	snapshot := nicSaveSnapshot{
		nics:          map[tcpip.NICID]*nic{1: originalFirst, 2: originalSecond},
		preservedNICs: make(map[tcpip.NICID]*nic),
		routes:        s.GetRouteTable(),
	}

	s.RemoveNIC(1)
	replacementLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: fwdTestNetDefaultMTU, linkAddr: "replacement"}
	if err := s.CreateNIC(1, replacementLink); err != nil {
		t.Fatalf("CreateNIC replacement: %v", err)
	}
	s.mu.RLock()
	replacement := s.nics[1]
	s.mu.RUnlock()
	if replacement == originalFirst {
		t.Fatal("replacement reuses the original NIC pointer")
	}
	s.SetRouteTable([]tcpip.Route{{Destination: destination, NIC: 1, Gateway: replacementGateway}})
	s.RemoveNIC(2)

	var recovered any
	func() {
		defer func() { recovered = recover() }()
		s.reserveNICsForSave([]tcpip.NICID{1, 2}, snapshot)
	}()
	if recovered == nil {
		t.Fatal("reserveNICsForSave succeeded, want forced reservation failure")
	}
	if _, ok := recovered.(*tcpip.ErrSaveRejection); !ok {
		t.Fatalf("reserveNICsForSave panic = %T %v, want ErrSaveRejection", recovered, recovered)
	}
	s.mu.RLock()
	gotNIC := s.nics[1]
	s.mu.RUnlock()
	if gotNIC != replacement {
		t.Errorf("NIC 1 after rollback = %p, want live replacement %p (original %p)", gotNIC, replacement, originalFirst)
	}
	routes := s.GetRouteTable()
	if len(routes) != 1 || routes[0].NIC != 1 || !routes[0].Destination.Equal(destination) || routes[0].Gateway != replacementGateway {
		t.Errorf("routes after rollback = %+v, want replacement NIC 1 route with gateway %v", routes, replacementGateway)
	}

	// A completed move of the snapshot NIC must not delete routes installed for
	// a different replacement at the same ID.
	{
		moveProto := fwdTestNetworkProtocol{}
		_, _, _ = fwdTestNetFactory(t, &moveProto)
		source := moveProto.stack
		defer source.Destroy()
		peerProto := fwdTestNetworkProtocol{}
		peer := New(Options{NetworkProtocols: []NetworkProtocolFactory{func(s *Stack) NetworkProtocol {
			peerProto.stack = s
			return &peerProto
		}}})
		defer peer.Destroy()

		originalRoute := tcpip.Route{Destination: tcpip.AddrFrom4([4]byte{4, 0, 0, 0}).WithPrefix().Subnet(), NIC: 1}
		source.SetRouteTable([]tcpip.Route{originalRoute})
		source.mu.RLock()
		originalNIC := source.nics[1]
		source.mu.RUnlock()
		moveSnapshot := nicSaveSnapshot{
			nics:          map[tcpip.NICID]*nic{1: originalNIC},
			preservedNICs: make(map[tcpip.NICID]*nic),
			routes:        []tcpip.Route{originalRoute},
		}
		if _, err := source.SetNICStack(1, peer); err != nil {
			t.Fatalf("SetNICStack: %v", err)
		}
		moveReplacementLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: fwdTestNetDefaultMTU, linkAddr: "move-replacement"}
		if err := source.CreateNIC(1, moveReplacementLink); err != nil {
			t.Fatalf("CreateNIC after move: %v", err)
		}
		replacementRoute := tcpip.Route{Destination: tcpip.AddrFrom4([4]byte{5, 0, 0, 0}).WithPrefix().Subnet(), NIC: 1, Gateway: replacementGateway}
		source.SetRouteTable([]tcpip.Route{replacementRoute})

		var moveRecovered any
		func() {
			defer func() { moveRecovered = recover() }()
			source.reserveNICsForSave([]tcpip.NICID{1}, moveSnapshot)
		}()
		if _, ok := moveRecovered.(*tcpip.ErrSaveRejection); !ok {
			t.Fatalf("reserveNICsForSave after move panic = %T %v, want ErrSaveRejection", moveRecovered, moveRecovered)
		}
		source.mu.RLock()
		gotNIC := source.nics[1]
		source.mu.RUnlock()
		if gotNIC == nil || gotNIC.NetworkLinkEndpoint != moveReplacementLink {
			t.Error("rollback after move did not preserve the replacement NIC")
		}
		gotRoutes := source.GetRouteTable()
		if len(gotRoutes) != 1 || !gotRoutes[0].Destination.Equal(replacementRoute.Destination) || gotRoutes[0].Gateway != replacementRoute.Gateway {
			t.Errorf("routes after move rollback = %+v, want replacement route %+v", gotRoutes, replacementRoute)
		}
	}
}

func TestSaveRollbackPreservesDuplicateRoutes(t *testing.T) {
	proto := fwdTestNetworkProtocol{}
	_, _, _ = fwdTestNetFactory(t, &proto)
	s := proto.stack
	defer s.Destroy()
	destination := tcpip.AddrFrom4([4]byte{3, 0, 0, 0}).WithPrefix().Subnet()
	firstGateway := tcpip.AddrFrom4([4]byte{3, 0, 0, 1})
	secondGateway := tcpip.AddrFrom4([4]byte{3, 0, 0, 2})
	originalRoutes := []tcpip.Route{
		{Destination: destination, NIC: 1, Gateway: firstGateway, MTU: 1500},
		{Destination: destination, NIC: 1, Gateway: secondGateway, SourceHint: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), MTU: 1400, MTULocked: true},
	}
	s.SetRouteTable(originalRoutes)
	s.mu.RLock()
	originalFirst := s.nics[1]
	s.mu.RUnlock()
	snapshot := nicSaveSnapshot{
		nics:          map[tcpip.NICID]*nic{1: originalFirst},
		preservedNICs: make(map[tcpip.NICID]*nic),
		routes:        s.GetRouteTable(),
	}
	s.RemoveNIC(1)
	replacementLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: fwdTestNetDefaultMTU, linkAddr: "replacement"}
	if err := s.CreateNIC(1, replacementLink); err != nil {
		t.Fatalf("CreateNIC replacement: %v", err)
	}
	s.SetRouteTable(originalRoutes)
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		s.reserveNICsForSave([]tcpip.NICID{1}, snapshot)
	}()
	if _, ok := recovered.(*tcpip.ErrSaveRejection); !ok {
		t.Fatalf("reserveNICsForSave panic = %T %v, want ErrSaveRejection", recovered, recovered)
	}
	gotRoutes := s.GetRouteTable()
	if len(gotRoutes) != len(originalRoutes) {
		t.Fatalf("routes after rollback = %v, want %v", gotRoutes, originalRoutes)
	}
	for i := range originalRoutes {
		if gotRoutes[i].Gateway != originalRoutes[i].Gateway || gotRoutes[i].SourceHint != originalRoutes[i].SourceHint || gotRoutes[i].MTU != originalRoutes[i].MTU || gotRoutes[i].MTULocked != originalRoutes[i].MTULocked {
			t.Errorf("route %d after rollback = %+v, want %+v", i, gotRoutes[i], originalRoutes[i])
		}
	}
}

type removeNICBlockingQdisc struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (*removeNICBlockingQdisc) WritePacket(*PacketBuffer) tcpip.Error { return nil }

func (q *removeNICBlockingQdisc) Close() {
	q.once.Do(func() {
		close(q.started)
		<-q.release
	})
}

func TestRemoveNICConcurrentRecoordinate(t *testing.T) {
	s := New(Options{})
	defer s.Destroy()
	oldBridge := NewBridgeEndpoint(1500)
	newBridge := NewBridgeEndpoint(1500)
	qdisc := &removeNICBlockingQdisc{started: make(chan struct{}), release: make(chan struct{})}
	defer func() {
		select {
		case <-qdisc.release:
		default:
			close(qdisc.release)
		}
	}()
	if err := s.CreateNICWithOptions(1, oldBridge, NICOptions{QDisc: qdisc}); err != nil {
		t.Fatalf("CreateNICWithOptions(old bridge): %v", err)
	}
	if err := s.CreateNIC(2, newBridge); err != nil {
		t.Fatalf("CreateNIC(new bridge): %v", err)
	}
	if err := s.CreateNIC(3, &fwdTestLinkEndpoint{mtu: 1500}); err != nil {
		t.Fatalf("CreateNIC(port): %v", err)
	}
	if err := s.SetNICCoordinator(3, 1); err != nil {
		t.Fatalf("SetNICCoordinator(old bridge): %v", err)
	}
	removed := make(chan tcpip.Error, 1)
	go func() { removed <- s.RemoveNIC(1) }()
	select {
	case <-qdisc.started:
	case <-time.After(2 * time.Second):
		t.Fatal("old bridge removal did not reach qdisc close")
	}
	if err := s.SetNICCoordinator(3, 2); err != nil {
		t.Fatalf("SetNICCoordinator(new bridge): %v", err)
	}
	close(qdisc.release)
	select {
	case err := <-removed:
		if err != nil {
			t.Fatalf("RemoveNIC(old bridge): %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("old bridge removal did not finish")
	}
	if id, ok := s.GetNICCoordinatorID(3); !ok || id != 2 {
		t.Errorf("port coordinator after old detach = (%d, %t), want (2, true)", id, ok)
	}
	if err := s.RemoveNIC(3); err != nil {
		t.Fatalf("RemoveNIC(port): %v", err)
	}
	newBridge.mu.Lock()
	_, stalePort := newBridge.ports[3]
	newBridge.mu.Unlock()
	if stalePort {
		t.Error("new bridge retained a stale port after old detach cleared the new coordinator")
	}
}

func TestRollbackRouteMutationAfterSnapshot(t *testing.T) {
	destinationA := tcpip.AddrFrom4([4]byte{10, 0, 0, 0}).WithPrefix().Subnet()
	destinationX := tcpip.AddrFrom4([4]byte{11, 0, 0, 0}).WithPrefix().Subnet()
	routeA := tcpip.Route{Destination: destinationA, NIC: 1}
	routeX := tcpip.Route{Destination: destinationX, NIC: 1}
	for _, test := range []struct {
		name     string
		initial  []tcpip.Route
		snapshot []tcpip.Route
		mutate   func(*Stack)
		wantX    bool
	}{
		{name: "add", initial: []tcpip.Route{routeA}, snapshot: []tcpip.Route{routeA}, mutate: func(s *Stack) { s.AddRoute(routeX) }, wantX: true},
		{name: "remove", initial: []tcpip.Route{routeA, routeX}, mutate: func(s *Stack) {
			if removed := s.RemoveRoutes(func(route tcpip.Route) bool { return route.Destination.Equal(destinationX) }); removed != 1 {
				panic("route removal did not remove X")
			}
		}, wantX: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := New(Options{})
			defer s.Destroy()
			s.SetRouteTable(test.initial)
			snapshot := nicSaveSnapshot{nics: make(map[tcpip.NICID]*nic), preservedNICs: make(map[tcpip.NICID]*nic), routes: test.snapshot}
			started := make(chan struct{})
			release := make(chan struct{})
			rollbackRouteSnapshotForTest = func() {
				close(started)
				<-release
			}
			defer func() {
				select {
				case <-release:
				default:
					close(release)
				}
			}()
			defer func() { rollbackRouteSnapshotForTest = nil }()
			rollbackDone := make(chan any, 1)
			go func() {
				var recovered any
				func() {
					defer func() { recovered = recover() }()
					if err := s.rollbackNICReservationsForSave(snapshot, nil, make(map[*nic]bool)); err != nil {
						panic(err)
					}
				}()
				rollbackDone <- recovered
			}()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("rollback did not reach route snapshot")
			}
			mutationDone := make(chan struct{})
			go func() {
				test.mutate(s)
				close(mutationDone)
			}()
			select {
			case <-mutationDone:
				t.Error("route mutation completed while rollback held routeMu")
			case <-time.After(25 * time.Millisecond):
			}
			close(release)
			select {
			case <-mutationDone:
			case <-time.After(2 * time.Second):
				t.Fatal("route mutation did not finish after rollback")
			}
			select {
			case recovered := <-rollbackDone:
				if recovered != nil {
					t.Fatalf("rollback panic = %v", recovered)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("rollback did not finish")
			}
			gotX := false
			for _, route := range s.GetRouteTable() {
				gotX = gotX || route.Destination.Equal(destinationX)
			}
			if gotX != test.wantX {
				t.Errorf("route X present after concurrent mutation = %t, want %t", gotX, test.wantX)
			}
		})
	}
}

func TestRollbackRouteMergeAfterConcurrentNICRemove(t *testing.T) {
	proto := fwdTestNetworkProtocol{}
	_, _, _ = fwdTestNetFactory(t, &proto)
	s := proto.stack
	defer s.Destroy()
	destination := tcpip.AddrFrom4([4]byte{9, 0, 0, 0}).WithPrefix().Subnet()
	s.SetRouteTable([]tcpip.Route{{Destination: destination, NIC: 1}})
	s.mu.RLock()
	originalFirst := s.nics[1]
	originalSecond := s.nics[2]
	s.mu.RUnlock()
	snapshot := nicSaveSnapshot{
		nics:          map[tcpip.NICID]*nic{1: originalFirst, 2: originalSecond},
		preservedNICs: make(map[tcpip.NICID]*nic),
		routes:        s.GetRouteTable(),
	}
	if err := s.RemoveNIC(2); err != nil {
		t.Fatalf("RemoveNIC(2): %v", err)
	}
	var removeErr tcpip.Error
	removeStarted := make(chan struct{})
	removeDone := make(chan struct{})
	removeCompleted := false
	beforeRollbackRouteMergeForTest = func() {
		go func() {
			close(removeStarted)
			removeErr = s.RemoveNIC(1)
			close(removeDone)
		}()
		select {
		case <-removeStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("concurrent RemoveNIC(1) did not start")
		}
		select {
		case <-removeDone:
			removeCompleted = true
		case <-time.After(25 * time.Millisecond):
		}
	}
	defer func() { beforeRollbackRouteMergeForTest = nil }()
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		s.reserveNICsForSave([]tcpip.NICID{1, 2}, snapshot)
	}()
	select {
	case <-removeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent RemoveNIC(1) did not finish")
	}
	if removeErr != nil {
		t.Fatalf("concurrent RemoveNIC(1): %v", removeErr)
	}
	if removeCompleted {
		t.Error("concurrent RemoveNIC(1) completed before the route merge")
	}
	if _, ok := recovered.(*tcpip.ErrSaveRejection); !ok {
		t.Fatalf("reserveNICsForSave panic = %T %v, want ErrSaveRejection", recovered, recovered)
	}
	if _, err := s.GetNICByID(1); err == nil {
		t.Error("rollback resurrected the concurrently removed NIC")
	}
	if routes := s.GetRouteTable(); len(routes) != 0 {
		t.Errorf("rollback restored routes after the concurrent removal: %v", routes)
	}
}

func TestRepeatedThreeStackNICMoveHistoryIsBounded(t *testing.T) {
	stacks := []*Stack{New(Options{}), New(Options{}), New(Options{})}
	for _, s := range stacks {
		defer s.Destroy()
	}
	link := &fwdTestLinkEndpoint{mtu: 1500}
	if err := stacks[0].CreateNIC(1, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	source := stacks[0]
	id := tcpip.NICID(1)
	for move := 0; move < 12; move++ {
		destination := stacks[move%len(stacks)]
		if destination == source {
			destination = stacks[(move+1)%len(stacks)]
		}
		newID, err := source.SetNICStack(id, destination)
		if err != nil {
			t.Fatalf("move %d SetNICStack: %v", move, err)
		}
		source = destination
		id = newID
		currentNIC, err := source.GetNICByID(id)
		if err != nil {
			t.Fatalf("move %d GetNICByID: %v", move, err)
		}
		historyLength := 0
		for current := currentNIC.movedFrom; current != nil; current = readNICRemovalPrevious(current) {
			historyLength++
		}
		if historyLength > 2 {
			t.Errorf("move %d retained %d history nodes, want at most 2", move+1, historyLength)
		}
	}
	for _, other := range stacks {
		if other == source {
			continue
		}
		if err := other.CreateNIC(99, link); err == nil {
			t.Errorf("non-owner recreated the active link")
		}
	}
}

type stackWaitTrackingLink struct {
	fwdTestLinkEndpoint
	waits int
}

func (l *stackWaitTrackingLink) Wait() {
	l.waits++
}

func TestStackWaitWaitsForLinkAfterCoordinatorDetachFailure(t *testing.T) {
	s := New(Options{})
	defer s.Destroy()
	link := &stackWaitTrackingLink{fwdTestLinkEndpoint: fwdTestLinkEndpoint{mtu: 1500}}
	if err := s.CreateNIC(2, link); err != nil {
		t.Fatalf("CreateNIC(child): %v", err)
	}
	child, err := s.GetNICByID(2)
	if err != nil {
		t.Fatalf("GetNICByID(child): %v", err)
	}
	child.Primary = &nic{NetworkLinkEndpoint: &saveRejectingCoordinator{BridgeEndpoint: NewBridgeEndpoint(1500)}}
	s.Wait()
	if link.waits != 1 {
		t.Errorf("child link Wait calls = %d, want 1", link.waits)
	}
}

func TestReleaseNICReservationConcurrentCompletedMoveDetach(t *testing.T) {
	s := New(Options{})
	defer s.Destroy()
	removal := &nicRemoval{id: 1, owner: s, moveSucceeded: true}
	s.nicLifecycleMu.Lock()
	s.removingNICs[removal.id] = removal
	s.nicLifecycleMu.Unlock()
	afterNICReservationOwnerCaptureForTest = func() {
		s.detachCompletedNICMoves()
	}
	defer func() { afterNICReservationOwnerCaptureForTest = nil }()
	releaseNICReservation(removal)
}

func TestSaveRollbackRouteChangeBeforeReservation(t *testing.T) {
	destination := tcpip.AddrFrom4([4]byte{12, 0, 0, 0}).WithPrefix().Subnet()
	originalGateway := tcpip.AddrFrom4([4]byte{12, 0, 0, 1})
	replacementGateway := tcpip.AddrFrom4([4]byte{12, 0, 0, 2})
	originalRoute := tcpip.Route{Destination: destination, NIC: 1, Gateway: originalGateway}
	replacementRoute := tcpip.Route{Destination: destination, NIC: 1, Gateway: replacementGateway}
	for _, test := range []struct {
		name    string
		replace bool
	}{
		{name: "remove"},
		{name: "replace", replace: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			proto := fwdTestNetworkProtocol{}
			_, _, _ = fwdTestNetFactory(t, &proto)
			s := proto.stack
			defer s.Destroy()
			s.SetRouteTable([]tcpip.Route{originalRoute})
			s.SetRemoveConf(true)
			beforeSaveNICReservationHook = func() {
				if test.replace {
					s.SetRouteTable([]tcpip.Route{replacementRoute})
				} else if removed := s.RemoveRoutes(func(route tcpip.Route) bool { return route.Destination.Equal(destination) }); removed != 1 {
					t.Fatalf("RemoveRoutes removed %d routes, want 1", removed)
				}
				if err := s.RemoveNIC(2); err != nil {
					t.Fatalf("RemoveNIC(2): %v", err)
				}
			}
			defer func() { beforeSaveNICReservationHook = nil }()
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				s.beforeSave()
			}()
			if _, ok := recovered.(*tcpip.ErrSaveRejection); !ok {
				t.Fatalf("beforeSave panic = %T %v, want ErrSaveRejection", recovered, recovered)
			}
			gotRoutes := s.GetRouteTable()
			if test.replace {
				if len(gotRoutes) != 1 || gotRoutes[0].Gateway != replacementGateway {
					t.Errorf("routes after replacement and rollback = %+v, want only gateway %v", gotRoutes, replacementGateway)
				}
			} else if len(gotRoutes) != 0 {
				t.Errorf("routes after removal and rollback = %+v, want none", gotRoutes)
			}
		})
	}
}
