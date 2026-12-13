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
	"slices"
	"time"
)

// member is one set that a list:set set holds. It holds a reference on the
// member set, by index, as the set_elem of Linux does.
//
// +stateify savable
type member struct {
	id      ID
	removed bool
	ext     extensionData
}

func (s *Set) releaseMember(m *member) {
	m.removed = true
	s.reg.put(m.id)
}

// createListSet fills the list:set part of a set.
func (s *Set) createListSet(p *CreateParams) int {
	s.listSize = listDefaultSize
	if p.given(GivenSize) {
		s.listSize = p.Size
	}
	s.listSize = max(s.listSize, listMinSize)
	return 0
}

// listSetOp is the element of a list:set operation: the member and the optional
// reference member that positions it.
type listSetOp struct {
	id    ID
	refID ID
	// before is positive for "before", negative for "after", and zero for no
	// position.
	before int
}

// listUadt runs an operation of a request on a list:set set.
func (s *Set) listUadt(adt Adt, e *Element, flags uint32) int {
	if !e.has(HasName) {
		return -ErrProtocol
	}
	x, ret := s.getExtensions(e)
	if ret != 0 {
		return ret
	}
	reg := s.reg
	op := listSetOp{refID: InvalidID}
	var sub *Set
	op.id, sub = reg.getByName(e.Name)
	if sub == nil {
		return -ErrListName
	}
	// Loop detection: a list:set set cannot hold a list:set set.
	if sub.spec.features&featureName != 0 {
		reg.put(op.id)
		return -ErrListLoop
	}
	if e.has(HasCadtFlags) && e.CadtFlags&CadtBefore != 0 {
		op.before = 1
	}
	finish := func(ret int) int {
		if op.refID != InvalidID {
			reg.put(op.refID)
		}
		if adt != AdtAdd || ret != 0 {
			reg.put(op.id)
		}
		if ret == -ErrExist && flags&FlagExist != 0 {
			return 0
		}
		return ret
	}
	if op.before != 0 && !e.has(HasNameRef) {
		return finish(-ErrListBefore)
	}
	if e.has(HasNameRef) {
		var ref *Set
		op.refID, ref = reg.getByName(e.NameRef)
		if ref == nil {
			op.refID = InvalidID
			return finish(-ErrListNameref)
		}
		if op.before == 0 {
			op.before = -1
		}
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if adt != AdtTest && s.withTimeout {
		s.cleanupMembers(now)
	}
	switch adt {
	case AdtAdd:
		ret = s.listAdd(&op, &x, flags, now)
	case AdtDel:
		ret = s.listDel(&op, now)
	default:
		ret = s.listTest(&op, now)
	}
	return finish(ret)
}

func (r *Registry) reapExpiredMembers() {
	var lists []*Set
	r.mu.RLock()
	for _, s := range r.sets {
		if s != nil && s.spec.kind == kindListSet && s.withTimeout {
			lists = append(lists, s)
		}
	}
	r.mu.RUnlock()
	if len(lists) == 0 {
		return
	}
	now := r.now()
	for _, s := range lists {
		s.mu.Lock()
		s.cleanupMembers(now)
		s.mu.Unlock()
	}
}

func (s *Set) noteMemberExpiry(expires time.Duration) {
	if expires != 0 && (s.nextMemberExpiry == 0 || expires < s.nextMemberExpiry) {
		s.nextMemberExpiry = expires
	}
}

// changeMemberExpiry runs after a member is refreshed or removed. Only
// extending or removing the earliest deadline requires another search.
func (s *Set) changeMemberExpiry(old, expires time.Duration) {
	if old == 0 || old != s.nextMemberExpiry || (expires != 0 && expires <= old) {
		s.noteMemberExpiry(expires)
		return
	}
	s.nextMemberExpiry = 0
	for _, m := range s.list {
		s.noteMemberExpiry(m.ext.expires)
	}
}

// cleanupMembers removes the members that have timed out.
//
// Preconditions: s.mu is held.
func (s *Set) cleanupMembers(now time.Duration) {
	if !expiredAt(s.nextMemberExpiry, now) {
		return
	}
	s.nextMemberExpiry = 0
	kept := s.list[:0]
	for _, m := range s.list {
		if expiredAt(m.ext.expires, now) {
			s.releaseMember(m)
			continue
		}
		s.noteMemberExpiry(m.ext.expires)
		kept = append(kept, m)
	}
	clear(s.list[len(kept):])
	s.list = kept
}

// listTest is list_set_utest.
func (s *Set) listTest(op *listSetOp, now time.Duration) int {
	var prev *member
	for i, m := range s.list {
		if s.expired(&m.ext, now) {
			continue
		}
		if m.id != op.id {
			prev = m
			continue
		}
		switch {
		case op.before == 0:
			return 1
		case op.before > 0:
			if next := s.nextLive(i, now); next != nil && next.id == op.refID {
				return 1
			}
			return 0
		}
		if prev != nil && prev.id == op.refID {
			return 1
		}
		return 0
	}
	return 0
}

// nextLive returns the first member after position i that has not timed out.
func (s *Set) nextLive(i int, now time.Duration) *member {
	for j := i + 1; j < len(s.list); j++ {
		if !s.expired(&s.list[j].ext, now) {
			return s.list[j]
		}
	}
	return nil
}

// listAdd is list_set_uadd.
func (s *Set) listAdd(op *listSetOp, x *ext, flags uint32, now time.Duration) int {
	existing, nextPos, prevPos := -1, -1, -1
	for i, m := range s.list {
		switch {
		case s.expired(&m.ext, now):
		case m.id == op.id:
			existing = i
		case op.before == 0 || m.id != op.refID:
		case op.before > 0:
			nextPos = i
		default:
			prevPos = i
		}
	}
	if (op.before > 0 && nextPos < 0) || (op.before < 0 && prevPos < 0) {
		return -ErrListRefExist
	}
	if existing >= 0 {
		if flags&FlagExist == 0 {
			return -ErrExist
		}
		old := s.list[existing].ext.expires
		s.list[existing].ext = extensionData{}
		s.initExtensions(&s.list[existing].ext, x, now)
		s.changeMemberExpiry(old, s.list[existing].ext.expires)
		// The set is already in the list: drop the extra reference.
		s.reg.put(op.id)
		return 0
	}
	m := &member{id: op.id}
	s.initExtensions(&m.ext, x, now)
	s.noteMemberExpiry(m.ext.expires)
	switch {
	case op.before == 0:
		s.list = append(s.list, m)
	case op.before > 0:
		// Before the reference member.
		s.list = slices.Insert(s.list, nextPos, m)
	default:
		// After the reference member.
		s.list = slices.Insert(s.list, prevPos+1, m)
	}
	return 0
}

// listDel is list_set_udel.
func (s *Set) listDel(op *listSetOp, now time.Duration) int {
	var prev *member
	for i, m := range s.list {
		if s.expired(&m.ext, now) {
			continue
		}
		if m.id != op.id {
			prev = m
			continue
		}
		if op.before > 0 {
			if i+1 >= len(s.list) || s.list[i+1].id != op.refID {
				return -ErrListRefExist
			}
		} else if op.before < 0 {
			if prev == nil || prev.id != op.refID {
				return -ErrListRefExist
			}
		}
		s.releaseMember(m)
		s.list = slices.Delete(s.list, i, i+1)
		s.changeMemberExpiry(m.ext.expires, 0)
		return 0
	}
	if op.before != 0 {
		return -ErrListRefExist
	}
	return -ErrExist
}

// listKadt runs an operation of a packet on the members of a list:set set.
func (s *Set) listKadt(adt Adt, pkt *Packet, o *KOpt) int {
	now := s.now()
	s.mu.Lock()
	members := make([]*member, 0, len(s.list))
	s.reg.mu.Lock()
	for _, m := range s.list {
		if !s.expired(&m.ext, now) {
			s.reg.sets[m.id].ref++
			members = append(members, m)
		}
	}
	s.reg.mu.Unlock()
	s.mu.Unlock()
	defer func() {
		s.reg.mu.Lock()
		for _, m := range members {
			s.reg.sets[m.id].ref--
		}
		s.reg.mu.Unlock()
	}()
	switch adt {
	case AdtTest:
		return s.listKtest(members, pkt, o, now)
	case AdtAdd:
		// The first member that accepts the element wins.
		for _, m := range members {
			if s.reg.Add(m.id, pkt, o) == 0 {
				return 0
			}
		}
		return 0
	case AdtDel:
		for _, m := range members {
			if s.reg.Del(m.id, pkt, o) == 0 {
				return 0
			}
		}
		return 0
	}
	return -errnoEINVAL
}

// listKtest is list_set_ktest. It tests the members in order and applies the
// extensions of the list:set set to the first member that matches.
func (s *Set) listKtest(members []*member, pkt *Packet, o *KOpt, now time.Duration) int {
	sub := *o
	sub.CmdFlags &^= FlagMatchCounters
	if sub.CmdFlags&FlagSkipSubcounterUpdte != 0 {
		sub.CmdFlags |= FlagSkipCounterUpdate
	}
	x := ext{timeout: o.timeoutOr(s.defTimeout), packets: 1, bytes: uint64(pkt.Len), target: true}
	for _, m := range members {
		if s.reg.Test(m.id, pkt, &sub) <= 0 {
			continue
		}
		// The member that matched gives its packet information. The list
		// overwrites it when the list stores its own.
		o.SkbInfo = sub.SkbInfo
		s.mu.Lock()
		hit := !m.removed && s.matchExtensions(&m.ext, &x, o, o.CmdFlags, now)
		s.mu.Unlock()
		if hit {
			return 1
		}
	}
	return 0
}

// listElement builds the listed form of a member.
func (s *Set) listElement(m *member, now time.Duration) Element {
	name, _ := s.reg.NameByIndex(m.id)
	out := Element{Has: HasName, Name: name}
	s.outputExtensions(&out, &m.ext, now)
	return out
}

// flushMembers removes every member and drops the references.
func (s *Set) flushMembers() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.list {
		s.releaseMember(m)
	}
	s.list = nil
	s.nextMemberExpiry = 0
}
