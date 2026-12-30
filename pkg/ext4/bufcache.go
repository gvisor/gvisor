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

package ext4

import "gvisor.dev/gvisor/pkg/sync"

// defaultBufferCacheBlocks is the default metadata buffer cache capacity
// (2048 blocks = 8 MiB for 4 KiB blocks).
const (
	defaultBufferCacheBlocks = 2048
	numBufferCacheShards     = 16 // power of 2
)

type metaCacheNode struct {
	blk  uint64
	data []byte
	prev *metaCacheNode
	next *metaCacheNode
}

type metaBufferShard struct {
	cap       int
	blockSize uint32

	mu sync.Mutex
	// +checklocks:mu
	entries map[uint64]*metaCacheNode
	// +checklocks:mu
	head *metaCacheNode // MRU
	// +checklocks:mu
	tail *metaCacheNode // LRU
	// +checklocks:mu
	hits uint64
	// +checklocks:mu
	misses uint64
}

// metaBufferCache is a sharded, thread-safe, bounded, zero-alloc-on-hit
// intrusive LRU cache of clean on-disk metadata blocks. Dirty/uncheckpointed
// blocks live in activeTx / runningTx / committingTx / latestUncheckpted maps
// and update this cache upon checkpoint.
//
// Lock order: Image.commitMu -> Image.mu -> metaBufferCache.shards[i].mu.
type metaBufferCache struct {
	shards [numBufferCacheShards]metaBufferShard
}

func newMetaBufferCache(capacity int, blockSize uint32) *metaBufferCache {
	if capacity <= 0 {
		capacity = defaultBufferCacheBlocks
	}
	c := &metaBufferCache{}
	baseCap := capacity / numBufferCacheShards
	rem := capacity % numBufferCacheShards
	for i := range c.shards {
		sc := baseCap
		if i < rem {
			sc++
		}
		if sc < 1 {
			sc = 1
		}
		c.shards[i] = metaBufferShard{
			cap:       sc,
			blockSize: blockSize,
			entries:   make(map[uint64]*metaCacheNode, min(sc, 32)),
		}
	}
	return c
}

func (c *metaBufferCache) shard(blk uint64) *metaBufferShard {
	return &c.shards[blk&(numBufferCacheShards-1)]
}

func (c *metaBufferCache) get(blk uint64, dst []byte) bool {
	s := c.shard(blk)
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.entries[blk]
	if !ok {
		s.misses++
		return false
	}
	s.hits++
	s.moveToFrontLocked(n)
	copy(dst[:s.blockSize], n.data)
	return true
}

func (c *metaBufferCache) put(blk uint64, src []byte) {
	s := c.shard(blk)
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.entries[blk]; ok {
		copy(n.data, src[:s.blockSize])
		s.moveToFrontLocked(n)
		return
	}
	var n *metaCacheNode
	if len(s.entries) >= s.cap && s.tail != nil {
		// Reuse the LRU node and its byte slice to avoid allocation.
		n = s.tail
		s.unlinkLocked(n)
		delete(s.entries, n.blk)
		n.blk = blk
		copy(n.data, src[:s.blockSize])
	} else {
		n = &metaCacheNode{
			blk:  blk,
			data: make([]byte, s.blockSize),
		}
		copy(n.data, src[:s.blockSize])
	}
	s.entries[blk] = n
	s.pushFrontLocked(n)
}

func (c *metaBufferCache) invalidate(blk uint64) {
	s := c.shard(blk)
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.entries[blk]
	if !ok {
		return
	}
	s.unlinkLocked(n)
	delete(s.entries, blk)
}

func (c *metaBufferCache) clear() {
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		clear(s.entries)
		s.head = nil
		s.tail = nil
		s.mu.Unlock()
	}
}

func (c *metaBufferCache) stats() (hits, misses uint64) {
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		hits += s.hits
		misses += s.misses
		s.mu.Unlock()
	}
	return hits, misses
}

// +checklocks:s.mu
func (s *metaBufferShard) moveToFrontLocked(n *metaCacheNode) {
	if s.head == n {
		return
	}
	s.unlinkLocked(n)
	s.pushFrontLocked(n)
}

// +checklocks:s.mu
func (s *metaBufferShard) pushFrontLocked(n *metaCacheNode) {
	n.prev = nil
	n.next = s.head
	if s.head != nil {
		s.head.prev = n
	} else {
		s.tail = n
	}
	s.head = n
}

// +checklocks:s.mu
func (s *metaBufferShard) unlinkLocked(n *metaCacheNode) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		s.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		s.tail = n.prev
	}
	n.prev = nil
	n.next = nil
}
