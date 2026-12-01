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
const defaultBufferCacheBlocks = 2048

type metaCacheNode struct {
	blk  uint64
	data []byte
	prev *metaCacheNode
	next *metaCacheNode
}

// metaBufferCache is a thread-safe, bounded, zero-alloc-on-hit intrusive LRU
// cache of clean on-disk metadata blocks. Dirty/uncheckpointed blocks live in
// activeTx / runningTx / committingTx / latestUncheckpted maps and update this
// cache upon checkpoint.
//
// Lock order: Image.commitMu -> Image.mu -> metaBufferCache.mu.
type metaBufferCache struct {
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

func newMetaBufferCache(capacity int, blockSize uint32) *metaBufferCache {
	if capacity <= 0 {
		capacity = defaultBufferCacheBlocks
	}
	return &metaBufferCache{
		cap:       capacity,
		blockSize: blockSize,
		entries:   make(map[uint64]*metaCacheNode, min(capacity, 256)),
	}
}

func (c *metaBufferCache) get(blk uint64, dst []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.entries[blk]
	if !ok {
		c.misses++
		return false
	}
	c.hits++
	c.moveToFrontLocked(n)
	copy(dst[:c.blockSize], n.data)
	return true
}

func (c *metaBufferCache) put(blk uint64, src []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n, ok := c.entries[blk]; ok {
		copy(n.data, src[:c.blockSize])
		c.moveToFrontLocked(n)
		return
	}
	var n *metaCacheNode
	if len(c.entries) >= c.cap && c.tail != nil {
		// Reuse the LRU node and its byte slice to avoid allocation.
		n = c.tail
		c.unlinkLocked(n)
		delete(c.entries, n.blk)
		n.blk = blk
		copy(n.data, src[:c.blockSize])
	} else {
		n = &metaCacheNode{
			blk:  blk,
			data: make([]byte, c.blockSize),
		}
		copy(n.data, src[:c.blockSize])
	}
	c.entries[blk] = n
	c.pushFrontLocked(n)
}

func (c *metaBufferCache) invalidate(blk uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.entries[blk]
	if !ok {
		return
	}
	c.unlinkLocked(n)
	delete(c.entries, blk)
}

func (c *metaBufferCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries)
	c.head = nil
	c.tail = nil
}

func (c *metaBufferCache) stats() (hits, misses uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}

// +checklocks:c.mu
func (c *metaBufferCache) moveToFrontLocked(n *metaCacheNode) {
	if c.head == n {
		return
	}
	c.unlinkLocked(n)
	c.pushFrontLocked(n)
}

// +checklocks:c.mu
func (c *metaBufferCache) pushFrontLocked(n *metaCacheNode) {
	n.prev = nil
	n.next = c.head
	if c.head != nil {
		c.head.prev = n
	} else {
		c.tail = n
	}
	c.head = n
}

// +checklocks:c.mu
func (c *metaBufferCache) unlinkLocked(n *metaCacheNode) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		c.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		c.tail = n.prev
	}
	n.prev = nil
	n.next = nil
}
