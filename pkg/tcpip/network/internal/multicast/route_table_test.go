// Copyright 2022 The gVisor Authors.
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

package multicast

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/testutil"
)

const (
	defaultMinTTL             = 10
	defaultMTU                = 1500
	inputNICID    tcpip.NICID = 1
	outgoingNICID tcpip.NICID = 2
	defaultNICID  tcpip.NICID = 3
)

var (
	defaultAddress            = testutil.MustParse4("192.168.1.1")
	defaultRouteKey           = stack.UnicastSourceAndMulticastDestination{Source: defaultAddress, Destination: defaultAddress}
	defaultOutgoingInterfaces = []stack.MulticastRouteOutgoingInterface{{ID: outgoingNICID, MinTTL: defaultMinTTL}}
	defaultRoute              = stack.MulticastRoute{inputNICID, defaultOutgoingInterfaces}
)

func newPacketBuffer(body string) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData([]byte(body)),
	})
}

type configOption func(*Config)

func withMaxPendingQueueSize(size uint8) configOption {
	return func(c *Config) {
		c.MaxPendingQueueSize = size
	}
}

func withClock(clock tcpip.Clock) configOption {
	return func(c *Config) {
		c.Clock = clock
	}
}

func defaultConfig(opts ...configOption) Config {
	c := &Config{
		MaxPendingQueueSize: DefaultMaxPendingQueueSize,
		Clock:               faketime.NewManualClock(),
	}

	for _, opt := range opts {
		opt(c)
	}

	return *c
}

func installedRouteComparer(a *InstalledRoute, b *InstalledRoute) bool {
	if !cmp.Equal(a.OutgoingInterfaces, b.OutgoingInterfaces) {
		return false
	}

	if a.ExpectedInputInterface != b.ExpectedInputInterface {
		return false
	}

	return a.LastUsedTimestamp() == b.LastUsedTimestamp()
}

func TestInit(t *testing.T) {
	tests := []struct {
		name        string
		config      Config
		invokeTwice bool
		wantErr     error
	}{
		{
			name:        "MissingClock",
			config:      defaultConfig(withClock(nil)),
			invokeTwice: false,
			wantErr:     ErrMissingClock,
		},
		{
			name:        "AlreadyInitialized",
			config:      defaultConfig(),
			invokeTwice: true,
			wantErr:     ErrAlreadyInitialized,
		},
		{
			name:        "ValidConfig",
			config:      defaultConfig(),
			invokeTwice: false,
			wantErr:     nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			table := RouteTable{}
			defer table.Close()
			err := table.Init(tc.config)

			if tc.invokeTwice {
				err = table.Init(tc.config)
			}

			if !cmp.Equal(err, tc.wantErr, cmpopts.EquateErrors()) {
				t.Errorf("table.Init(%#v) = %s, want %s", tc.config, err, tc.wantErr)
			}
		})
	}
}

func TestNewInstalledRoute(t *testing.T) {
	table := RouteTable{}
	defer table.Close()
	clock := faketime.NewManualClock()
	clock.Advance(5 * time.Second)

	config := defaultConfig(withClock(clock))
	if err := table.Init(config); err != nil {
		t.Fatalf("table.Init(%#v): %s", config, err)
	}

	route := table.NewInstalledRoute(defaultRoute)

	expectedRoute := &InstalledRoute{
		MulticastRoute:    defaultRoute,
		lastUsedTimestamp: clock.NowMonotonic(),
	}

	if diff := cmp.Diff(expectedRoute, route, cmp.Comparer(installedRouteComparer)); diff != "" {
		t.Errorf("Installed route mismatch (-want +got):\n%s", diff)
	}
}

func TestGetRouteResultStates(t *testing.T) {
	table := RouteTable{}
	defer table.Close()
	config := defaultConfig(withMaxPendingQueueSize(2))
	if err := table.Init(config); err != nil {
		t.Fatalf("table.Init(%#v): %s", config, err)
	}

	pkt := newPacketBuffer("hello")
	defer pkt.DecRef()
	// Queue two pending packets for the same route. The GetRouteResultState
	// should transition from NoRouteFoundAndPendingInserted to
	// PacketQueuedInPendingRoute.
	for _, wantPendingRouteState := range []GetRouteResultState{NoRouteFoundAndPendingInserted, PacketQueuedInPendingRoute} {
		routeResult, hasBufferSpace := table.GetRouteOrInsertPending(defaultRouteKey, pkt)

		if !hasBufferSpace {
			t.Errorf("table.GetRouteOrInsertPending(%#v, %#v) = (_, false), want = (_, true)", defaultRouteKey, pkt)
		}

		expectedResult := GetRouteResult{GetRouteResultState: wantPendingRouteState}
		if diff := cmp.Diff(expectedResult, routeResult); diff != "" {
			t.Errorf("table.GetRouteOrInsertPending(%#v, %#v) GetRouteResult mismatch (-want +got):\n%s", defaultRouteKey, pkt, diff)
		}
	}

	// Queuing a third packet should yield an error since the pending queue is
	// already at max capacity.
	if _, hasBufferSpace := table.GetRouteOrInsertPending(defaultRouteKey, pkt); hasBufferSpace {
		t.Errorf("table.GetRouteOrInsertPending(%#v, %#v) = (_, true), want = (_, false)", defaultRouteKey, pkt)
	}
}

func restoredManualClock(t *testing.T, table *RouteTable) *faketime.ManualClock {
	t.Helper()
	clock, ok := table.config.Clock.(*faketime.ManualClock)
	if !ok {
		t.Fatalf("restored clock has type %T, want *faketime.ManualClock", table.config.Clock)
	}
	return clock
}

func saveLoadRouteTable(t *testing.T, table *RouteTable) *RouteTable {
	t.Helper()
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, table); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(RouteTable)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	return restored
}

func hasCleanupTimer(table *RouteTable) bool {
	table.pendingMu.RLock()
	defer table.pendingMu.RUnlock()
	return table.cleanupPendingRoutesTimer != nil
}

func stopCleanupTimer(table *RouteTable) {
	table.pendingMu.Lock()
	defer table.pendingMu.Unlock()
	table.cleanupPendingRoutesTimer.Stop()
}

func TestRestorePendingRouteDefersCleanupArming(t *testing.T) {
	table := RouteTable{}
	defer table.Close()
	if err := table.Init(defaultConfig()); err != nil {
		t.Fatalf("table.Init: %v", err)
	}
	if hasCleanupTimer(&table) {
		t.Fatal("cleanup timer was armed before a pending route was inserted")
	}
	pkt := newPacketBuffer("pending")
	defer pkt.DecRef()
	if _, ok := table.GetRouteOrInsertPending(defaultRouteKey, pkt); !ok {
		t.Fatal("table.GetRouteOrInsertPending rejected a packet")
	}
	if !hasCleanupTimer(&table) {
		t.Fatal("cleanup timer was not armed after a pending route was inserted")
	}
	restored := saveLoadRouteTable(t, &table)
	defer restored.Close()
	if hasCleanupTimer(restored) {
		t.Fatal("cleanup timer was armed by state load before post-clock restore")
	}
	restored.Restore()
	if !hasCleanupTimer(restored) {
		t.Error("cleanup timer was not armed by post-clock restore")
	}
}

func TestRestoreExpiresPendingRouteAtSavedDeadline(t *testing.T) {
	for _, test := range []struct {
		name             string
		beforeRestore    time.Duration
		beforeExpiration time.Duration
	}{
		{name: "future", beforeRestore: DefaultPendingRouteExpiration - time.Second, beforeExpiration: time.Second},
		{name: "elapsed", beforeRestore: DefaultPendingRouteExpiration + time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			clock := faketime.NewManualClock()
			table := RouteTable{}
			defer table.Close()
			if err := table.Init(defaultConfig(withClock(clock))); err != nil {
				t.Fatalf("table.Init: %v", err)
			}
			pkt := newPacketBuffer("pending")
			defer pkt.DecRef()
			if _, ok := table.GetRouteOrInsertPending(defaultRouteKey, pkt); !ok {
				t.Fatal("table.GetRouteOrInsertPending rejected a packet")
			}
			stopCleanupTimer(&table)
			restored := saveLoadRouteTable(t, &table)
			defer restored.Close()
			restoredClock := restoredManualClock(t, restored)
			restoredClock.Advance(test.beforeRestore)
			restored.Restore()
			restoredClock.Advance(test.beforeExpiration / 2)
			restored.pendingMu.RLock()
			_, ok := restored.pendingRoutes[defaultRouteKey]
			restored.pendingMu.RUnlock()
			if test.beforeExpiration != 0 && !ok {
				t.Fatal("restored pending route expired before its saved expiration")
			}
			restoredClock.Advance(test.beforeExpiration - test.beforeExpiration/2)
			restored.pendingMu.RLock()
			_, ok = restored.pendingRoutes[defaultRouteKey]
			restored.pendingMu.RUnlock()
			if ok {
				t.Fatal("restored pending route survived its saved expiration")
			}
		})
	}
}

func TestRestoreUsesEarliestPendingRouteExpiration(t *testing.T) {
	clock := faketime.NewManualClock()
	table := RouteTable{}
	defer table.Close()
	if err := table.Init(defaultConfig(withClock(clock))); err != nil {
		t.Fatalf("table.Init: %v", err)
	}
	firstKey := stack.UnicastSourceAndMulticastDestination{
		Source:      testutil.MustParse4("192.0.2.1"),
		Destination: testutil.MustParse4("224.0.0.1"),
	}
	secondKey := stack.UnicastSourceAndMulticastDestination{
		Source:      testutil.MustParse4("192.0.2.2"),
		Destination: testutil.MustParse4("224.0.0.2"),
	}
	for i, key := range []stack.UnicastSourceAndMulticastDestination{firstKey, secondKey} {
		pkt := newPacketBuffer("pending")
		if _, ok := table.GetRouteOrInsertPending(key, pkt); !ok {
			t.Fatalf("GetRouteOrInsertPending(%d) rejected a packet", i)
		}
		pkt.DecRef()
		if i == 0 {
			clock.Advance(time.Second)
		}
	}
	stopCleanupTimer(&table)
	restored := saveLoadRouteTable(t, &table)
	defer restored.Close()
	restoredClock := restoredManualClock(t, restored)
	restoredClock.Advance(6 * time.Second)
	restored.Restore()
	restoredClock.Advance(3 * time.Second)
	restored.pendingMu.RLock()
	_, firstPending := restored.pendingRoutes[firstKey]
	_, secondPending := restored.pendingRoutes[secondKey]
	restored.pendingMu.RUnlock()
	if firstPending {
		t.Fatal("earliest pending route survived its saved expiration")
	}
	if !secondPending {
		t.Fatal("later pending route expired at the earliest route's expiration")
	}
	restoredClock.Advance(DefaultCleanupInterval)
	restored.pendingMu.RLock()
	_, secondPending = restored.pendingRoutes[secondKey]
	restored.pendingMu.RUnlock()
	if secondPending {
		t.Fatal("later pending route survived its saved expiration")
	}
}

func TestPendingRouteRetainsUDPWriteAggregate(t *testing.T) {
	table := RouteTable{}
	defer table.Close()
	if err := table.Init(defaultConfig()); err != nil {
		t.Fatalf("table.Init: %v", err)
	}

	released := 0
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData([]byte("udp")),
		OnRelease: func() {
			released++
		},
	})
	pkt.TransportProtocolNumber = 17
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	if _, ok := table.GetRouteOrInsertPending(defaultRouteKey, pkt); !ok {
		t.Fatal("table.GetRouteOrInsertPending rejected a packet")
	}
	pkt.DecRef()
	if released != 0 {
		t.Fatalf("aggregate released with a pending multicast copy = %d, want 0", released)
	}
	pending := table.AddInstalledRoute(defaultRouteKey, table.NewInstalledRoute(defaultRoute))
	if len(pending) != 1 {
		t.Fatalf("pending packet count = %d, want 1", len(pending))
	}
	pending[0].DecRef()
	if released != 1 {
		t.Errorf("aggregate released after pending copy release = %d, want 1", released)
	}
}

func TestPendingRouteExpiration(t *testing.T) {
	pkt := newPacketBuffer("foo")
	defer pkt.DecRef()

	testCases := []struct {
		name                string
		advanceBeforeInsert time.Duration
		advanceAfterInsert  time.Duration
		wantPendingRoute    bool
	}{
		{
			name:                "not expired",
			advanceBeforeInsert: DefaultCleanupInterval / 2,
			// The time is advanced far enough to run the cleanup routine, but not
			// far enough to expire the route.
			advanceAfterInsert: DefaultCleanupInterval - 1,
			wantPendingRoute:   true,
		},
		{
			name: "expired",
			// The cleanup routine will be run twice. The second invocation will
			// remove the expired route.
			advanceBeforeInsert: DefaultCleanupInterval / 2,
			advanceAfterInsert:  DefaultCleanupInterval * 2,
			wantPendingRoute:    false,
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			clock := faketime.NewManualClock()

			table := RouteTable{}
			defer table.Close()
			config := defaultConfig(withClock(clock))

			if err := table.Init(config); err != nil {
				t.Fatalf("table.Init(%#v): %s", config, err)
			}

			clock.Advance(test.advanceBeforeInsert)

			if _, hasBufferSpace := table.GetRouteOrInsertPending(defaultRouteKey, pkt); !hasBufferSpace {
				t.Fatalf("table.GetRouteOrInsertPending(%#v, %#v): false", defaultRouteKey, pkt)
			}

			clock.Advance(test.advanceAfterInsert)

			table.pendingMu.RLock()
			_, ok := table.pendingRoutes[defaultRouteKey]

			if table.isCleanupRoutineRunning != test.wantPendingRoute {
				t.Errorf("table.isCleanupRoutineRunning = %t, want = %t", table.isCleanupRoutineRunning, test.wantPendingRoute)
			}
			table.pendingMu.RUnlock()

			if test.wantPendingRoute != ok {
				t.Errorf("table.pendingRoutes[%#v] = (_, %t), want = (_, %t)", defaultRouteKey, ok, test.wantPendingRoute)
			}
		})
	}
}

func TestAddInstalledRouteWithPending(t *testing.T) {
	pkt := newPacketBuffer("foo")
	defer pkt.DecRef()

	cmpOpts := []cmp.Option{
		cmp.Transformer("AsSlices", func(pkt *stack.PacketBuffer) [][]byte {
			return pkt.AsSlices()
		}),
		cmp.Comparer(func(a [][]byte, b [][]byte) bool {
			return cmp.Equal(a, b)
		}),
	}

	testCases := []struct {
		name    string
		advance time.Duration
		want    []*stack.PacketBuffer
	}{
		{
			name:    "not expired",
			advance: DefaultPendingRouteExpiration - 1,
			want:    []*stack.PacketBuffer{pkt},
		},
		{
			name:    "expired at expiration",
			advance: DefaultPendingRouteExpiration,
			want:    nil,
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			clock := faketime.NewManualClock()

			table := RouteTable{}
			defer table.Close()
			config := defaultConfig(withClock(clock))

			if err := table.Init(config); err != nil {
				t.Fatalf("table.Init(%#v): %s", config, err)
			}

			if _, hasBufferSpace := table.GetRouteOrInsertPending(defaultRouteKey, pkt); !hasBufferSpace {
				t.Fatalf("table.GetRouteOrInsertPending(%#v, %#v): false", defaultRouteKey, pkt)
			}

			// Disable the cleanup routine.
			stopCleanupTimer(&table)

			clock.Advance(test.advance)

			route := table.NewInstalledRoute(defaultRoute)
			pendingPackets := table.AddInstalledRoute(defaultRouteKey, route)

			if diff := cmp.Diff(test.want, pendingPackets, cmpOpts...); diff != "" {
				t.Errorf("table.AddInstalledRoute(%#v, %#v) mismatch (-want +got):\n%s", defaultRouteKey, route, diff)
			}

			for _, pendingPkt := range pendingPackets {
				pendingPkt.DecRef()
			}

			// Verify that the pending route is actually deleted.
			table.pendingMu.RLock()
			if pendingRoute, ok := table.pendingRoutes[defaultRouteKey]; ok {
				t.Errorf("table.pendingRoutes[%#v] = (%#v, true), want (_, false)", defaultRouteKey, pendingRoute)
			}
			table.pendingMu.RUnlock()
		})
	}
}

func TestAddInstalledRouteWithNoPending(t *testing.T) {
	table := RouteTable{}
	defer table.Close()
	config := defaultConfig()
	if err := table.Init(config); err != nil {
		t.Fatalf("table.Init(%#v): %s", config, err)
	}

	firstRoute := table.NewInstalledRoute(defaultRoute)

	secondMulticastRoute := stack.MulticastRoute{defaultNICID, defaultOutgoingInterfaces}
	secondRoute := table.NewInstalledRoute(secondMulticastRoute)

	pkt := newPacketBuffer("hello")
	defer pkt.DecRef()
	for _, route := range [...]*InstalledRoute{firstRoute, secondRoute} {
		if pendingPackets := table.AddInstalledRoute(defaultRouteKey, route); pendingPackets != nil {
			t.Errorf("table.AddInstalledRoute(%#v, %#v) = %#v, want = false", defaultRouteKey, route, pendingPackets)
		}

		// AddInstalledRoute is invoked for the same routeKey two times. Verify
		// that the fetched InstalledRoute reflects the most recent invocation of
		// AddInstalledRoute.
		routeResult, hasBufferSpace := table.GetRouteOrInsertPending(defaultRouteKey, pkt)

		if !hasBufferSpace {
			t.Fatalf("table.GetRouteOrInsertPending(%#v, %#v): false", defaultRouteKey, pkt)
		}

		if routeResult.GetRouteResultState != InstalledRouteFound {
			t.Errorf("routeResult.GetRouteResultState = %s, want = InstalledRouteFound", routeResult.GetRouteResultState)
		}

		if diff := cmp.Diff(route, routeResult.InstalledRoute, cmp.Comparer(installedRouteComparer)); diff != "" {
			t.Errorf("route.InstalledRoute mismatch (-want +got):\n%s", diff)
		}
	}
}

func TestRemoveInstalledRoute(t *testing.T) {
	table := RouteTable{}
	defer table.Close()
	config := defaultConfig()
	if err := table.Init(config); err != nil {
		t.Fatalf("table.Init(%#v): %s", config, err)
	}

	route := table.NewInstalledRoute(defaultRoute)

	table.AddInstalledRoute(defaultRouteKey, route)

	if removed := table.RemoveInstalledRoute(defaultRouteKey); !removed {
		t.Errorf("table.RemoveInstalledRoute(%#v) = false, want = true", defaultRouteKey)
	}

	pkt := newPacketBuffer("hello")
	defer pkt.DecRef()

	result, hasBufferSpace := table.GetRouteOrInsertPending(defaultRouteKey, pkt)

	if !hasBufferSpace {
		t.Fatalf("table.GetRouteOrInsertPending(%#v, %#v): false", defaultRouteKey, pkt)
	}

	if result.InstalledRoute != nil {
		t.Errorf("result.InstalledRoute = %v, want = nil", result.InstalledRoute)
	}
}

func TestRemoveInstalledRouteWithNoMatchingRoute(t *testing.T) {
	table := RouteTable{}
	defer table.Close()
	config := defaultConfig()
	if err := table.Init(config); err != nil {
		t.Fatalf("table.Init(%#v): %s", config, err)
	}

	if removed := table.RemoveInstalledRoute(defaultRouteKey); removed {
		t.Errorf("table.RemoveInstalledRoute(%#v) = true, want = false", defaultRouteKey)
	}
}

func TestRemoveAllInstalledRoutes(t *testing.T) {
	otherAddress := testutil.MustParse4("192.168.2.1")

	table := RouteTable{}
	defer table.Close()
	config := defaultConfig()
	if err := table.Init(config); err != nil {
		t.Fatalf("table.Init(%#v): %s", config, err)
	}

	routes := map[stack.UnicastSourceAndMulticastDestination]stack.MulticastRoute{
		defaultRouteKey:              defaultRoute,
		{otherAddress, otherAddress}: defaultRoute,
	}

	for key, route := range routes {
		installedRoute := table.NewInstalledRoute(route)
		table.AddInstalledRoute(key, installedRoute)
	}

	table.RemoveAllInstalledRoutes()

	for key := range routes {
		pkt := newPacketBuffer("hello")
		defer pkt.DecRef()

		result, hasBufferSpace := table.GetRouteOrInsertPending(key, pkt)

		if !hasBufferSpace {
			t.Fatalf("table.GetRouteOrInsertPending(%#v, %#v): false", key, pkt)
		}

		if result.InstalledRoute != nil {
			t.Errorf("result.InstalledRoute = %v, want = nil", result.InstalledRoute)
		}
	}
}

func TestGetLastUsedTimestampWithNoMatchingRoute(t *testing.T) {
	table := RouteTable{}
	defer table.Close()
	config := defaultConfig()
	if err := table.Init(config); err != nil {
		t.Fatalf("table.Init(%#v): %s", config, err)
	}

	if _, found := table.GetLastUsedTimestamp(defaultRouteKey); found {
		t.Errorf("table.GetLastUsedTimetsamp(%#v) = (_, true), want = (_, false)", defaultRouteKey)
	}
}

func TestSetLastUsedTimestamp(t *testing.T) {
	clock := faketime.NewManualClock()
	clock.Advance(10 * time.Second)

	currentTime := clock.NowMonotonic()
	validLastUsedTime := currentTime.Add(10 * time.Second)

	tests := []struct {
		name             string
		lastUsedTime     tcpip.MonotonicTime
		wantLastUsedTime tcpip.MonotonicTime
	}{
		{
			name:             "valid timestamp",
			lastUsedTime:     validLastUsedTime,
			wantLastUsedTime: validLastUsedTime,
		},
		{
			name:             "timestamp before",
			lastUsedTime:     currentTime.Add(-5 * time.Second),
			wantLastUsedTime: currentTime,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			table := RouteTable{}
			defer table.Close()
			config := defaultConfig(withClock(clock))
			if err := table.Init(config); err != nil {
				t.Fatalf("table.Init(%#v): %s", config, err)
			}

			route := table.NewInstalledRoute(defaultRoute)

			table.AddInstalledRoute(defaultRouteKey, route)

			route.SetLastUsedTimestamp(test.lastUsedTime)

			// Verify that the updated timestamp is actually reflected in the RouteTable.
			timestamp, found := table.GetLastUsedTimestamp(defaultRouteKey)

			if !found {
				t.Fatalf("table.GetLastUsedTimestamp(%#v) = (_, false_), want = (_, true)", defaultRouteKey)
			}

			if timestamp != test.wantLastUsedTime {
				t.Errorf("table.GetLastUsedTimestamp(%#v) = (%s, _), want = (%s, _)", defaultRouteKey, timestamp, test.wantLastUsedTime)
			}
		})
	}
}

type cleanupAdvanceClock struct {
	*faketime.ManualClock
	mu            sync.Mutex
	advanceOnRead bool
}

func (c *cleanupAdvanceClock) NowMonotonic() tcpip.MonotonicTime {
	now := c.ManualClock.NowMonotonic()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.advanceOnRead {
		c.advanceOnRead = false
		c.ManualClock.Advance(DefaultPendingRouteExpiration + time.Second)
	}
	return now
}

func (c *cleanupAdvanceClock) advanceOnNextRead() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advanceOnRead = true
}

func TestCleanupReschedulesPastExpirationAfterClockAdvance(t *testing.T) {
	clock := &cleanupAdvanceClock{ManualClock: faketime.NewManualClock()}
	table := RouteTable{}
	defer table.Close()
	if err := table.Init(defaultConfig(withClock(clock))); err != nil {
		t.Fatalf("table.Init: %v", err)
	}
	pkt := newPacketBuffer("pending")
	defer pkt.DecRef()
	if _, ok := table.GetRouteOrInsertPending(defaultRouteKey, pkt); !ok {
		t.Fatal("table.GetRouteOrInsertPending rejected a packet")
	}
	stopCleanupTimer(&table)
	clock.advanceOnNextRead()
	table.cleanupPendingRoutes()
	clock.RunImmediatelyScheduledJobs()
	pending := table.PendingPackets()
	for _, pkt := range pending {
		pkt.DecRef()
	}
	if got := len(pending); got != 0 {
		t.Errorf("pending packets after clock advanced during cleanup = %d, want 0", got)
	}
}

func TestInstallingLastPendingRouteClearsExpirationHistory(t *testing.T) {
	clock := faketime.NewManualClock()
	table := RouteTable{}
	if err := table.Init(defaultConfig(withClock(clock))); err != nil {
		t.Fatalf("table.Init: %v", err)
	}
	defer table.Close()
	pkt := newPacketBuffer("pending")
	defer pkt.DecRef()
	for i := 0; i < 4; i++ {
		if _, ok := table.GetRouteOrInsertPending(defaultRouteKey, pkt); !ok {
			t.Fatalf("pending route insertion %d rejected a packet", i)
		}
		pending := table.AddInstalledRoute(defaultRouteKey, table.NewInstalledRoute(defaultRoute))
		for _, pkt := range pending {
			pkt.DecRef()
		}
		if !table.RemoveInstalledRoute(defaultRouteKey) {
			t.Fatalf("installed route %d was not removed", i)
		}
		table.pendingMu.RLock()
		history := len(table.pendingExpirations)
		table.pendingMu.RUnlock()
		if history != 0 {
			t.Fatalf("expiration history after installing last pending route %d = %d, want 0", i, history)
		}
	}
}

func TestCleanupReplacedPendingRouteUsesNewExpiration(t *testing.T) {
	clock := faketime.NewManualClock()
	table := RouteTable{}
	if err := table.Init(defaultConfig(withClock(clock))); err != nil {
		t.Fatalf("table.Init: %v", err)
	}
	defer table.Close()
	pkt := newPacketBuffer("pending")
	defer pkt.DecRef()
	anchorKey := defaultRouteKey
	anchorKey.Destination = tcpip.AddrFrom4([4]byte{224, 0, 0, 99})
	if _, ok := table.GetRouteOrInsertPending(anchorKey, pkt); !ok {
		t.Fatal("anchor pending route insertion rejected a packet")
	}
	if _, ok := table.GetRouteOrInsertPending(defaultRouteKey, pkt); !ok {
		t.Fatal("first pending route insertion rejected a packet")
	}
	stopCleanupTimer(&table)
	pending := table.AddInstalledRoute(defaultRouteKey, table.NewInstalledRoute(defaultRoute))
	for _, pkt := range pending {
		pkt.DecRef()
	}
	if !table.RemoveInstalledRoute(defaultRouteKey) {
		t.Fatal("installed route was not removed")
	}
	clock.Advance(time.Second)
	if _, ok := table.GetRouteOrInsertPending(defaultRouteKey, pkt); !ok {
		t.Fatal("replacement pending route insertion rejected a packet")
	}
	stopCleanupTimer(&table)

	clock.Advance(DefaultPendingRouteExpiration - time.Second)
	table.cleanupPendingRoutes()
	table.pendingMu.Lock()
	interval := table.nextCleanupIntervalLocked()
	_, ok := table.pendingRoutes[defaultRouteKey]
	table.pendingMu.Unlock()
	if interval != time.Second {
		t.Errorf("cleanup interval at replaced route's old expiration = %v, want %v", interval, time.Second)
	}
	if !ok {
		t.Error("replacement pending route expired at its predecessor's expiration")
	}

	stopCleanupTimer(&table)
	clock.Advance(time.Second)
	table.cleanupPendingRoutes()
	packets := table.PendingPackets()
	for _, pkt := range packets {
		pkt.DecRef()
	}
	if len(packets) != 0 {
		t.Errorf("replacement route survived its own expiration with %d packets", len(packets))
	}
}

type pendingSnapshotOwner struct{}

func (*pendingSnapshotOwner) RestorePendingUDPWrite(int64) func() {
	return func() {}
}

func TestPendingPacketSnapshotSurvivesCleanup(t *testing.T) {
	clock := faketime.NewManualClock()
	table := RouteTable{}
	defer table.Close()
	if err := table.Init(defaultConfig(withClock(clock))); err != nil {
		t.Fatalf("table.Init: %v", err)
	}
	owner := &pendingSnapshotOwner{}
	result := stack.NewUDPWriteResultForEndpointStats(&tcpip.TransportEndpointStats{})
	result.WriteOwner = owner
	result.SendBufferCharge = 100
	released := 0
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(make([]byte, 100)),
		OnRelease: func() {
			released++
			result.WriteOwner = nil
		},
	})
	pkt.TransportProtocolNumber = 17
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = result
	if _, ok := table.GetRouteOrInsertPending(defaultRouteKey, pkt); !ok {
		t.Fatal("table.GetRouteOrInsertPending rejected a packet")
	}
	pkt.DecRef()
	if released != 0 {
		t.Fatalf("aggregate released with pending copy = %d, want 0", released)
	}
	packets := table.PendingPackets()
	if len(packets) != 1 {
		t.Fatalf("snapshot packet count = %d, want 1", len(packets))
	}
	stopCleanupTimer(&table)
	clock.Advance(DefaultPendingRouteExpiration + time.Second)
	table.cleanupPendingRoutes()
	if released != 0 {
		t.Errorf("snapshot packet released during cleanup = %d, want 0 while snapshot is in use", released)
	}
	result = packets[0].GSOOptions.UDPWriteForRead().WriteResult
	if result == nil || result.WriteOwner == nil {
		t.Error("snapshot lost its write owner after pending-route cleanup")
	}
	packets[0].DecRef()
	if released != 1 {
		t.Errorf("aggregate releases after snapshot release = %d, want 1", released)
	}
}

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	refs.DoLeakCheck()
	os.Exit(code)
}

func TestMulticastCleanupVisitCountsAreLinear(t *testing.T) {
	clock := faketime.NewManualClock()
	table := RouteTable{}
	if err := table.Init(defaultConfig(withClock(clock))); err != nil {
		t.Fatalf("table.Init: %v", err)
	}
	defer table.Close()
	pkt := newPacketBuffer("pending")
	defer pkt.DecRef()
	visits := 0
	routeTableVisitHook = func() { visits++ }
	defer func() { routeTableVisitHook = nil }()
	for i := 0; i < 4; i++ {
		key := defaultRouteKey
		key.Destination = tcpip.AddrFrom4([4]byte{224, 0, 0, byte(i + 1)})
		if _, ok := table.GetRouteOrInsertPending(key, pkt); !ok {
			t.Fatalf("insert route %d rejected", i)
		}
		if i < 3 {
			clock.Advance(time.Nanosecond)
		}
	}
	wantVisits := []int{2, 2, 2, 1}
	totalVisits := 0
	for step, want := range wantVisits {
		visits = 0
		advance := time.Nanosecond
		if step == 0 {
			advance = DefaultPendingRouteExpiration - 3*time.Nanosecond
		}
		clock.Advance(advance)
		table.pendingMu.RLock()
		pending := len(table.pendingRoutes)
		table.pendingMu.RUnlock()
		if pending != 3-step {
			t.Errorf("step %d pending routes = %d, want %d", step, pending, 3-step)
		}
		if visits != want {
			t.Errorf("step %d route visits = %d, want %d", step, visits, want)
		}
		totalVisits += visits
	}
	if totalVisits != 7 {
		t.Errorf("total route visits = %d, want 7", totalVisits)
	}
}

func TestPendingExpirationHistoryTracksLiveRoutes(t *testing.T) {
	clock := faketime.NewManualClock()
	table := RouteTable{}
	if err := table.Init(defaultConfig(withClock(clock))); err != nil {
		t.Fatalf("table.Init: %v", err)
	}
	defer table.Close()
	pkt := newPacketBuffer("pending")
	defer pkt.DecRef()
	anchorKey := defaultRouteKey
	anchorKey.Destination = tcpip.AddrFrom4([4]byte{224, 0, 0, 99})
	if _, ok := table.GetRouteOrInsertPending(anchorKey, pkt); !ok {
		t.Fatal("anchor pending route insertion rejected a packet")
	}
	stopCleanupTimer(&table)

	const cycles = 8
	for i := 0; i < cycles; i++ {
		clock.Advance(time.Millisecond)
		if _, ok := table.GetRouteOrInsertPending(defaultRouteKey, pkt); !ok {
			t.Fatalf("pending route insertion %d rejected a packet", i)
		}
		stopCleanupTimer(&table)
		pending := table.AddInstalledRoute(defaultRouteKey, table.NewInstalledRoute(defaultRoute))
		for _, pkt := range pending {
			pkt.DecRef()
		}
		if !table.RemoveInstalledRoute(defaultRouteKey) {
			t.Fatalf("installed route %d was not removed", i)
		}
	}

	table.pendingMu.RLock()
	pendingRoutes := len(table.pendingRoutes)
	history := len(table.pendingExpirations)
	table.pendingMu.RUnlock()
	if pendingRoutes != 1 {
		t.Fatalf("live pending routes = %d, want 1", pendingRoutes)
	}
	if history != pendingRoutes {
		t.Fatalf("expiration history with one live anchor = %d entries after %d install/remove cycles, want %d", history, cycles, pendingRoutes)
	}
}

func BenchmarkAddInstalledRouteWithLiveAnchor(b *testing.B) {
	clock := faketime.NewManualClock()
	table := RouteTable{}
	if err := table.Init(defaultConfig(withClock(clock))); err != nil {
		b.Fatalf("table.Init: %v", err)
	}
	defer table.Close()
	pkt := newPacketBuffer("pending")
	defer pkt.DecRef()
	anchorKey := defaultRouteKey
	anchorKey.Destination = tcpip.AddrFrom4([4]byte{224, 0, 0, 99})
	if _, ok := table.GetRouteOrInsertPending(anchorKey, pkt); !ok {
		b.Fatal("anchor pending route insertion rejected a packet")
	}
	stopCleanupTimer(&table)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		clock.Advance(time.Millisecond)
		if _, ok := table.GetRouteOrInsertPending(defaultRouteKey, pkt); !ok {
			b.Fatalf("pending route insertion %d rejected a packet", i)
		}
		stopCleanupTimer(&table)
		pending := table.AddInstalledRoute(defaultRouteKey, table.NewInstalledRoute(defaultRoute))
		for _, pkt := range pending {
			pkt.DecRef()
		}
		if !table.RemoveInstalledRoute(defaultRouteKey) {
			b.Fatalf("installed route %d was not removed", i)
		}
	}
	b.StopTimer()
	table.pendingMu.RLock()
	history := len(table.pendingExpirations)
	table.pendingMu.RUnlock()
	b.ReportMetric(float64(history), "expiration_entries")
}
