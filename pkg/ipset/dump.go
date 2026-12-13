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

package ipset

import (
	"context"
	"slices"
)

// Cursor reads the elements of one set in order. A set that has a Cursor
// cannot be destroyed or swapped, because the Dump that made the Cursor pins
// the set. Elements that an add creates after the Cursor started do not
// appear. An element that exists for the whole life of the Cursor appears
// once.
//
// +stateify savable
type Cursor struct {
	set     *Set `state:"wait"`
	members []*member
	end     uint64
	next    uint64
	slot    int

	prevWaiter *Cursor `state:"nosave"`
	nextWaiter *Cursor `state:"nosave"`
}

// newCursor starts a listing of the elements of the set.
func (s *Set) newCursor() *Cursor {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &Cursor{set: s}
	if s.spec.kind == kindListSet {
		c.members = slices.Clone(s.list)
	} else {
		c.end = s.store.sequence
		c.slot = s.store.first
		c.attach()
	}
	return c
}

func (c *Cursor) attach() {
	if c.end == 0 || c.slot < 0 {
		return
	}
	st := &c.set.store
	if st.entries[c.slot].sequence > c.end {
		c.slot = -1
		return
	}
	if st.cursors == nil {
		st.cursors = make(map[int]*Cursor)
	}
	c.nextWaiter = st.cursors[c.slot]
	if c.nextWaiter != nil {
		c.nextWaiter.prevWaiter = c
	}
	st.cursors[c.slot] = c
}

func (c *Cursor) moveTo(slot int) {
	st := &c.set.store
	switch {
	case c.prevWaiter != nil:
		c.prevWaiter.nextWaiter = c.nextWaiter
	case c.nextWaiter != nil:
		st.cursors[c.slot] = c.nextWaiter
	case c.end != 0 && c.slot >= 0:
		delete(st.cursors, c.slot)
	}
	if c.nextWaiter != nil {
		c.nextWaiter.prevWaiter = c.prevWaiter
	}
	c.prevWaiter, c.nextWaiter = nil, nil
	c.slot = slot
	c.attach()
}

func (st *store) moveCursors(from, to int) {
	for c := st.cursors[from]; c != nil; c = st.cursors[from] {
		c.moveTo(to)
	}
}

func (c *Cursor) afterLoad(context.Context) {
	c.attach()
}

// Peek returns the element at the position of the Cursor. It reports false at
// the end. The position stays until Advance.
func (c *Cursor) Peek() (Element, bool) {
	s := c.set
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		now := s.now()
		for range 64 {
			if c.slot < 0 {
				return Element{}, false
			}
			if s.spec.kind == kindListSet {
				if c.slot >= len(c.members) {
					return Element{}, false
				}
				m := c.members[c.slot]
				if m.removed || s.expired(&m.ext, now) {
					c.slot++
					continue
				}
				c.next = uint64(c.slot + 1)
				return s.listElement(m, now), true
			}
			e := &s.store.entries[c.slot]
			if s.expired(&e.extensionData, now) {
				s.store.remove(s, c.slot)
				continue
			}
			c.next = e.sequence
			if s.spec.kind == kindBitmapPort {
				return s.bitmapElement(e, now), true
			}
			return s.hashElement(e, now), true
		}
		s.mu.Unlock()
		s.mu.Lock()
	}
}

// Advance moves the Cursor past the element that Peek returned.
func (c *Cursor) Advance() {
	s := c.set
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.spec.kind == kindListSet {
		c.slot = int(c.next)
	} else if c.slot >= 0 && s.store.entries[c.slot].sequence == c.next {
		c.moveTo(s.store.entries[c.slot].next)
	}
}

// Close ends the listing.
func (c *Cursor) Close() {
	s := c.set
	s.mu.Lock()
	defer s.mu.Unlock()
	c.moveTo(-1)
	c.members = nil
	c.end = 0
}

// Dump lists the sets of a registry in the order of Linux: every set in the
// order of its index, with the list:set sets last.
//
// +stateify savable
type Dump struct {
	reg *Registry
	// one is true when the dump lists the set at oneID only.
	one    bool
	oneID  ID
	oneSet *Set
	// last is true during the second pass over the list:set sets.
	last  bool
	index int
	// done is true after the last set.
	done bool

	cur    *Set
	curID  ID
	cursor *Cursor
}

func (d *Dump) afterLoad(context.Context) {
	if d.cur != nil {
		d.cur.refNetlink++
	}
}

// NewDump starts a listing. With one, it lists the set with the name, or fails
// with ENOENT when no such set exists. Otherwise it lists every set.
func (r *Registry) NewDump(name string, one bool) (*Dump, error) {
	r.reapExpiredMembers()
	d := &Dump{reg: r, one: one}
	if one {
		r.mu.RLock()
		id, s := r.find(name)
		r.mu.RUnlock()
		if s == nil {
			return nil, &Error{Code: errnoENOENT}
		}
		d.oneID, d.oneSet = id, s
	}
	return d, nil
}

// Next pins the next set of the listing and returns its identity and its
// header. It reports false after the last set. The caller reads the elements
// through Cursor and then calls Release.
func (d *Dump) Next() (SetInfo, Head, bool, error) {
	if d.cur != nil {
		d.Release()
	}
	r := d.reg
	r.mu.Lock()
	for !d.done {
		if d.one {
			d.done = true
			s := r.setAt(d.oneID)
			if s != d.oneSet {
				r.mu.Unlock()
				return SetInfo{}, Head{}, false, &Error{Code: errnoENOENT}
			}
			return d.pin(s, d.oneID)
		}
		if d.index >= len(r.sets) {
			if d.last {
				d.done = true
				break
			}
			d.last, d.index = true, 0
			continue
		}
		i := d.index
		d.index++
		s := r.sets[i]
		if s == nil || (s.spec.features&featureDumpLast != 0) != d.last {
			continue
		}
		return d.pin(s, ID(i))
	}
	r.mu.Unlock()
	return SetInfo{}, Head{}, false, nil
}

// setAt returns the set at the index, or nil.
//
// Preconditions: r.mu is held.
func (r *Registry) setAt(id ID) *Set {
	if int(id) >= len(r.sets) {
		return nil
	}
	return r.sets[id]
}

// pin counts a listing reference on the set and releases the lock of the
// registry.
//
// Preconditions: d.reg.mu is held for writing. pin releases it.
//
// +checklocksrelease:d.reg.mu
func (d *Dump) pin(s *Set, id ID) (SetInfo, Head, bool, error) {
	s.refNetlink++
	references := s.ref
	info := s.info(id)
	d.reg.mu.Unlock()
	d.cur, d.curID = s, id
	head := s.head(references)
	d.cursor = s.newCursor()
	return info, head, true, nil
}

// Cursor returns the cursor over the elements of the set that Next returned.
func (d *Dump) Cursor() *Cursor { return d.cursor }

// Release unpins the set that Next returned.
func (d *Dump) Release() {
	if d.cur == nil {
		return
	}
	d.cursor.Close()
	d.reg.mu.Lock()
	if d.cur.refNetlink > 0 {
		d.cur.refNetlink--
	}
	d.reg.mu.Unlock()
	d.cur, d.cursor = nil, nil
}

// Close ends the listing and unpins its set.
func (d *Dump) Close() {
	d.Release()
	d.done = true
}
