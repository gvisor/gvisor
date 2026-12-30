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

import (
	"fmt"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// dentry implements vfs.DentryImpl.
//
// +stateify savable
type dentry struct {
	vfsd vfs.Dentry

	refs atomicbitops.Int64

	parent atomic.Pointer[dentry] `state:".(*dentry)"`
	// name is protected by inode.fs.ancestryMu.
	name string

	inode *inode

	// childMap caches looked-up/created children. Protected by fs.mu.
	childMap map[string]*dentry

	// Intrusive LRU list links for bounded dentry cache eviction. Protected by fs.mu.
	dentryEntry `state:"nosave"`
	inLRU       bool `state:"nosave"`
}

// newDentry creates a dentry taking ownership of the caller's reference on ino.
func (fs *filesystem) newDentry(ino *inode) *dentry {
	d := &dentry{
		inode: ino,
	}
	d.refs.Store(1)
	d.vfsd.Init(d)
	refs.Register(d)
	return d
}

// IncRef implements vfs.DentryImpl.IncRef.
func (d *dentry) IncRef() {
	r := d.refs.Add(1)
	if r <= 0 {
		panic("ext4.dentry.IncRef() on destroyed dentry")
	}
}

// TryIncRef implements vfs.DentryImpl.TryIncRef.
func (d *dentry) TryIncRef() bool {
	for {
		r := d.refs.Load()
		if r <= 0 {
			return false
		}
		if d.refs.CompareAndSwap(r, r+1) {
			return true
		}
	}
}

// DecRef implements vfs.DentryImpl.DecRef.
func (d *dentry) DecRef(ctx context.Context) {
	r := d.refs.Add(-1)
	if r < 0 {
		panic("ext4.dentry.DecRef() called without holding a reference")
	}
	if r == 0 {
		refs.Unregister(d)
		d.inode.DecRef(ctx)
		if parent := d.parent.Load(); parent != nil {
			parent.DecRef(ctx)
		}
	}
}

// RefType implements refs.CheckedObject.RefType.
func (d *dentry) RefType() string { return "ext4.dentry" }

// LeakMessage implements refs.CheckedObject.LeakMessage.
func (d *dentry) LeakMessage() string {
	return fmt.Sprintf("[ext4.dentry %p ino=%d] refs=%d", d, d.inode.ino, d.refs.Load())
}

// LogRefs implements refs.CheckedObject.LogRefs.
func (d *dentry) LogRefs() bool { return false }

// InotifyWithParent implements vfs.DentryImpl.InotifyWithParent.
func (d *dentry) InotifyWithParent(ctx context.Context, events, cookie uint32, et vfs.EventType) {
	if d.inode.isDir() {
		events |= linux.IN_ISDIR
	}
	d.inode.fs.ancestryMu.RLock()
	if parent := d.parent.Load(); parent != nil {
		parent.inode.watches.Notify(ctx, d.name, events, cookie, et, false)
	}
	d.inode.fs.ancestryMu.RUnlock()
	d.inode.watches.Notify(ctx, "", events, cookie, et, false)
}

// Watches implements vfs.DentryImpl.Watches.
func (d *dentry) Watches() *vfs.Watches { return &d.inode.watches }

// LandlockSlot implements vfs.DentryImpl.LandlockSlot.
func (d *dentry) LandlockSlot() vfs.LandlockSlot { return &d.inode.landlock }

// OnZeroWatches implements vfs.DentryImpl.OnZeroWatches.
func (d *dentry) OnZeroWatches(ctx context.Context) {}

const maxEvictScan = 32

// +checklocks:fs.mu
func (fs *filesystem) lruPushFrontLocked(d *dentry) {
	if d.inLRU || d == fs.root {
		return
	}
	fs.lru.PushFront(d)
	d.inLRU = true
	fs.lruCount++
}

// +checklocks:fs.mu
func (fs *filesystem) lruRemoveLocked(d *dentry) {
	if !d.inLRU {
		return
	}
	fs.lru.Remove(d)
	d.inLRU = false
	fs.lruCount--
}

// +checklocks:fs.mu
func (fs *filesystem) lruTouchLocked(d *dentry) {
	if !d.inLRU || fs.lru.Front() == d {
		return
	}
	fs.lru.Remove(d)
	fs.lru.PushFront(d)
}

// isEvictableLocked reports whether cached dentry d can be evicted from its
// parent's childMap without losing mounts, active inotify watches, bound Unix
// domain sockets, child dentries, or external references.
//
// +checklocks:fs.mu
func (fs *filesystem) isEvictableLocked(d *dentry) bool {
	if d == fs.root || d.parent.Load() == nil {
		return false
	}
	if len(d.childMap) != 0 {
		return false
	}
	// Check refs == 1 BEFORE watches.Size() so that under fs.mu no external
	// holder can concurrently call Inotify.AddWatch and drop its ref between
	// the two checks, and so pinned dentries avoid locking watches.mu.
	if d.refs.Load() != 1 {
		return false
	}
	if d.inode.endpoint != nil {
		return false
	}
	if d.inode.watches.Size() != 0 {
		return false
	}
	return true
}

// evictDentriesLocked evicts oldest clean leaf dentries until lruCount is at or
// below maxCachedDentries (or a constant-bounded scan sees only pinned dentries).
// Evicted dentries are appended to toDrop so callers release their refs outside
// fs.mu.
//
// +checklocks:fs.mu
func (fs *filesystem) evictDentriesLocked(keep *dentry, toDrop *[]*dentry) {
	if fs.maxCachedDentries == 0 || fs.lruCount <= fs.maxCachedDentries {
		return
	}
	maxScan := min(fs.lruCount, maxEvictScan)
	var scanned uint64
	for fs.lruCount > fs.maxCachedDentries && scanned < maxScan {
		d := fs.lru.Back()
		if d == nil {
			break
		}
		scanned++
		if d == keep || !fs.isEvictableLocked(d) {
			// Move pinned dentry to MRU so subsequent evictions don't stall on it.
			fs.lruTouchLocked(d)
			continue
		}
		parent := d.parent.Load()
		fs.lruRemoveLocked(d)
		delete(parent.childMap, d.name)
		*toDrop = append(*toDrop, d)
	}
}

// +checklocks:fs.mu
func (fs *filesystem) insertChildLocked(parent *dentry, name string, child *dentry) {
	if parent.childMap == nil {
		parent.childMap = make(map[string]*dentry)
	}
	parent.IncRef() // child's ref on parent
	fs.ancestryMu.Lock()
	child.parent.Store(parent)
	child.name = name
	fs.ancestryMu.Unlock()
	parent.childMap[name] = child
	fs.lruPushFrontLocked(child)
}

// +checklocks:fs.mu
func (fs *filesystem) detachSubtreeLocked(d *dentry, toDecRef *[]*dentry) {
	for name, child := range d.childMap {
		fs.detachSubtreeLocked(child, toDecRef)
		fs.lruRemoveLocked(child)
		delete(d.childMap, name)
		*toDecRef = append(*toDecRef, child)
	}
}

// DrainDentryCache implements vfs.FilesystemImpl.DrainDentryCache.
// It evicts all clean, unreferenced, unwatched, non-socket cached dentries
// bottom-up in O(N) time using a parent-frontier walk bounded by tree depth
// (dropping references outside fs.mu between levels so it cannot livelock under
// concurrent lookups).
func (fs *filesystem) DrainDentryCache(ctx context.Context) error {
	var toDrop []*dentry
	var candidates []*dentry
	seen := make(map[*dentry]struct{})

	fs.mu.Lock()
	for cur := fs.lru.Back(); cur != nil; {
		prev := cur.Prev()
		if fs.isEvictableLocked(cur) {
			parent := cur.parent.Load()
			fs.lruRemoveLocked(cur)
			delete(parent.childMap, cur.name)
			toDrop = append(toDrop, cur)
			if parent != fs.root {
				if _, ok := seen[parent]; !ok {
					seen[parent] = struct{}{}
					candidates = append(candidates, parent)
				}
			}
		}
		cur = prev
	}
	fs.mu.Unlock()
	dropDentries(ctx, toDrop)

	for len(candidates) > 0 {
		toDrop = toDrop[:0]
		var nextCandidates []*dentry
		clear(seen)

		fs.mu.Lock()
		for _, p := range candidates {
			if !p.inLRU || !fs.isEvictableLocked(p) {
				continue
			}
			parent := p.parent.Load()
			fs.lruRemoveLocked(p)
			delete(parent.childMap, p.name)
			toDrop = append(toDrop, p)
			if parent != fs.root {
				if _, ok := seen[parent]; !ok {
					seen[parent] = struct{}{}
					nextCandidates = append(nextCandidates, parent)
				}
			}
		}
		fs.mu.Unlock()
		if len(toDrop) == 0 {
			return nil
		}
		dropDentries(ctx, toDrop)
		candidates = nextCandidates
	}
	return nil
}

func dropDentries(ctx context.Context, ds []*dentry) {
	for _, d := range ds {
		d.DecRef(ctx)
	}
}

func dropInodes(ctx context.Context, inos []*inode) {
	for _, ino := range inos {
		ino.DecRef(ctx)
	}
}

// initOwnerAndMode computes the created inode's (uid, gid, mode) following
