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
	"slices"
	"time"

	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const (
	neighborForcedGCAge        = 5 * time.Second
	neighborPeriodicGCInterval = 30 * time.Second
)

// neighborTable owns collection policy and serializes dynamic entry admission
// across NICs. A cache's mutex must never be held while acquiring mu.
//
// +stateify savable
type neighborTable struct {
	mu           sync.Mutex       `state:"nosave"`
	caches       []*neighborCache `state:"nosave"`
	thresholds   [3]int32
	configured   bool
	lastForcedGC tcpip.MonotonicTime `state:"nosave"`
	gcTimer      tcpip.Timer         `state:"nosave"`
	gcPaused     bool                `state:"nosave"`
	gcGeneration uint64              `state:"nosave"`
}

// +stateify savable
type neighborTables struct {
	v4, v6 neighborTable
}

func (t *neighborTables) of(proto tcpip.NetworkProtocolNumber) *neighborTable {
	switch proto {
	case header.IPv4ProtocolNumber:
		return &t.v4
	case header.IPv6ProtocolNumber:
		return &t.v6
	}
	return nil
}

func (t *neighborTable) thresholdsLocked() [3]int32 {
	if !t.configured {
		return [3]int32{128, 512, 1024}
	}
	return t.thresholds
}

// NeighborGCThreshold returns gc_thresh1, gc_thresh2 or gc_thresh3 (index 0–2).
func (s *Stack) NeighborGCThreshold(proto tcpip.NetworkProtocolNumber, index int) (int32, tcpip.Error) {
	t := s.neighborTables.of(proto)
	if t == nil || index < 0 || index >= len(t.thresholds) {
		return 0, &tcpip.ErrInvalidOptionValue{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.thresholdsLocked()[index], nil
}

// SetNeighborGCThreshold changes one threshold for a protocol table.
func (s *Stack) SetNeighborGCThreshold(proto tcpip.NetworkProtocolNumber, index int, value int32) tcpip.Error {
	t := s.neighborTables.of(proto)
	if t == nil || index < 0 || index >= len(t.thresholds) || value < 0 {
		return &tcpip.ErrInvalidOptionValue{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.thresholds = t.thresholdsLocked()
	t.thresholds[index] = value
	t.configured = true
	if index == 0 {
		if entries := t.entryCountLocked(); entries > 0 && entries >= int64(value) {
			t.scheduleGCLocked(s.clock)
		}
	}
	return nil
}

func (n *nic) registerNeighborCaches() {
	for proto, r := range n.linkAddrResolvers {
		if t := n.stack.neighborTables.of(proto); t != nil {
			t.mu.Lock()
			if !slices.Contains(t.caches, &r.neigh) {
				t.caches = append(t.caches, &r.neigh)
			}
			t.mu.Unlock()
		}
	}
}

func (n *nic) unregisterNeighborCaches() {
	for proto, r := range n.linkAddrResolvers {
		if t := n.stack.neighborTables.of(proto); t != nil {
			t.mu.Lock()
			if i := slices.Index(t.caches, &r.neigh); i >= 0 {
				t.caches = slices.Delete(t.caches, i, i+1)
				if len(t.caches) == 0 && t.gcTimer != nil {
					t.gcTimer.Stop()
					t.gcGeneration++
					t.gcTimer = nil
				}
			}
			t.mu.Unlock()
		}
	}
}

func (t *neighborTable) entryCountLocked() int64 {
	var entries int64
	for _, c := range t.caches {
		c.mu.RLock()
		entries += int64(c.mu.dynamic.count)
		c.mu.RUnlock()
	}
	return entries
}

func (t *neighborTable) admitLocked(clock tcpip.Clock) bool {
	entries := t.entryCountLocked()
	thresholds := t.thresholdsLocked()
	if entries+1 < int64(thresholds[0]) && entries < int64(min(thresholds[1], thresholds[2])) {
		return true
	}
	now := clock.NowMonotonic()
	hardLimit := entries >= int64(thresholds[2])
	if hardLimit || (entries >= int64(thresholds[1]) && now.Sub(t.lastForcedGC) >= neighborForcedGCAge) {
		t.lastForcedGC = now
		entries -= t.collectLocked(clock, now, neighborForcedGCAge, max(1, entries+1-int64(thresholds[1])))
	}
	if entries+1 >= int64(thresholds[0]) {
		t.scheduleGCLocked(clock)
	}
	return !hardLimit || entries < int64(thresholds[2])
}

func (t *neighborTable) collectLocked(clock tcpip.Clock, now tcpip.MonotonicTime, age time.Duration, budget int64) int64 {
	deadline := now.Add(time.Millisecond)
	var removed int64
	visited := 0
	for _, c := range t.caches {
		c.mu.Lock()
		for e := c.mu.dynamic.lru.Back(); e != nil; {
			prev := e.Prev()
			e.mu.Lock()
			if e.mu.neigh.State == Unreachable || (e.mu.neigh.State == Stale && now.Sub(e.mu.neigh.UpdatedAt) >= age) {
				delete(c.mu.cache, e.mu.neigh.Addr)
				c.mu.dynamic.lru.Remove(e)
				c.mu.dynamic.count--
				e.removeLocked()
				removed++
			}
			e.mu.Unlock()
			visited++
			if removed >= budget || (visited%16 == 0 && clock.NowMonotonic().After(deadline)) {
				c.mu.Unlock()
				return removed
			}
			e = prev
		}
		c.mu.Unlock()
	}
	return removed
}

func (t *neighborTable) scheduleGCLocked(clock tcpip.Clock) {
	if t.gcTimer != nil || t.gcPaused || len(t.caches) == 0 {
		return
	}
	generation := t.gcGeneration
	t.gcTimer = clock.AfterFunc(neighborPeriodicGCInterval, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if generation != t.gcGeneration {
			return
		}
		t.gcTimer = nil
		if t.gcPaused || len(t.caches) == 0 {
			return
		}
		entries := t.entryCountLocked()
		floor := int64(t.thresholdsLocked()[0])
		if entries < floor || entries == 0 {
			return
		}
		remaining := entries - t.collectLocked(clock, clock.NowMonotonic(), neighborPeriodicGCInterval, entries-floor+1)
		if remaining >= floor && remaining != 0 {
			t.scheduleGCLocked(clock)
		}
	})
}

func (s *Stack) pauseNeighborGC() {
	for _, t := range []*neighborTable{&s.neighborTables.v4, &s.neighborTables.v6} {
		t.mu.Lock()
		t.gcPaused = true
		if t.gcTimer != nil {
			t.gcTimer.Stop()
			t.gcGeneration++
			t.gcTimer = nil
		}
		t.mu.Unlock()
	}
}

func (s *Stack) resumeNeighborGC() {
	for _, t := range []*neighborTable{&s.neighborTables.v4, &s.neighborTables.v6} {
		t.mu.Lock()
		t.gcPaused = false
		if entries := t.entryCountLocked(); entries != 0 && entries >= int64(t.thresholdsLocked()[0]) {
			t.scheduleGCLocked(s.clock)
		}
		t.mu.Unlock()
	}
}
