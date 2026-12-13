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
	"container/heap"
	"math/bits"
	"slices"
	"time"
)

// IP protocol numbers that set types read.
const (
	protoICMP    = 1
	protoTCP     = 6
	protoUDP     = 17
	protoICMPv6  = 58
	protoSCTP    = 132
	protoUDPLite = 136
)

// protoWithPorts reports whether the protocol has ports
// (ip_set_proto_with_ports).
func protoWithPorts(proto uint8) bool {
	switch proto {
	case protoTCP, protoUDP, protoUDPLite, protoSCTP:
		return true
	}
	return false
}

// hashKey is the identity of an element of a hash set or a bitmap set. A
// component that a type does not use stays zero. cidr and cidr2 are the prefix
// lengths of the components that are networks.
//
// +stateify savable
type hashKey struct {
	ip, ip2     Addr
	port        uint16
	proto       uint8
	cidr, cidr2 uint8
}

// entry is a stored element.
//
// +stateify savable
type entry struct {
	key         hashKey
	hash        uint32
	bucket      uint32
	sequence    uint64
	prev, next  int
	expiryIndex int
	nomatch     bool
	extensionData
}

// prefixSet counts the elements of a set for each prefix length of a network
// component. list holds the prefix lengths in use from the longest to the
// shortest, as the arrays of nets of Linux do.
//
// +stateify savable
type prefixSet struct {
	counts [129]uint32
	list   []uint8
}

func (p *prefixSet) add(cidr uint8) {
	if p.counts[cidr]++; p.counts[cidr] > 1 {
		return
	}
	i, _ := slices.BinarySearchFunc(p.list, cidr, func(have, want uint8) int { return int(want) - int(have) })
	p.list = slices.Insert(p.list, i, cidr)
}

func (p *prefixSet) del(cidr uint8) {
	if p.counts[cidr] == 0 {
		return
	}
	if p.counts[cidr]--; p.counts[cidr] > 0 {
		return
	}
	if i := slices.Index(p.list, cidr); i >= 0 {
		p.list = slices.Delete(p.list, i, i+1)
	}
}

// +stateify savable
type store struct {
	index       map[hashKey]int
	buckets     map[uint32]hashBucket
	entries     []entry
	cursors     map[*Cursor]struct{} `state:"nosave"`
	first, last int
	sequence    uint64
	prefix      [2]prefixSet
	expiring    []int
}

func (st *store) init() {
	st.index = make(map[hashKey]int)
	st.first, st.last = -1, -1
}

type expiryHeap struct{ *store }

func (h expiryHeap) Len() int { return len(h.expiring) }

func (h expiryHeap) Less(i, j int) bool {
	return h.entries[h.expiring[i]].expires < h.entries[h.expiring[j]].expires
}

func (h expiryHeap) Swap(i, j int) {
	h.expiring[i], h.expiring[j] = h.expiring[j], h.expiring[i]
	h.entries[h.expiring[i]].expiryIndex = i
	h.entries[h.expiring[j]].expiryIndex = j
}

func (h expiryHeap) Push(x any) {
	i := x.(int)
	h.entries[i].expiryIndex = len(h.expiring)
	h.expiring = append(h.expiring, i)
}

func (h expiryHeap) Pop() any {
	last := len(h.expiring) - 1
	i := h.expiring[last]
	h.expiring = h.expiring[:last]
	return i
}

func (st *store) setExtensions(s *Set, i int, x *ext) {
	e := &st.entries[i]
	timed := e.expires != 0
	var now time.Duration
	if s.withTimeout && x.timeout != 0 {
		now = s.now()
	}
	s.initExtensions(&e.extensionData, x, now)
	switch {
	case timed && e.expires != 0:
		heap.Fix(expiryHeap{st}, e.expiryIndex)
	case timed:
		heap.Remove(expiryHeap{st}, e.expiryIndex)
	case e.expires != 0:
		heap.Push(expiryHeap{st}, i)
	}
}

// +checklocks:s.mu
func (st *store) liveCount(s *Set, now time.Duration) int {
	if len(st.expiring) == 0 || st.entries[st.expiring[0]].expires > now {
		return len(st.entries)
	}
	c := Cursor{set: s, slot: st.first, end: st.sequence}
	c.attach()
	defer delete(st.cursors, &c)
	n := 0
	for {
		for range 64 {
			if c.slot < 0 || st.entries[c.slot].sequence > c.end {
				return n
			}
			e := &st.entries[c.slot]
			if !expiredAt(e.expires, now) {
				n++
			}
			c.slot = e.next
		}
		s.mu.Unlock()
		s.mu.Lock()
	}
}

func (st *store) link(prev, next int) {
	if prev < 0 {
		st.first = next
	} else {
		st.entries[prev].next = next
	}
	if next < 0 {
		st.last = prev
	} else {
		st.entries[next].prev = prev
	}
}

func (st *store) insert(s *Set, e entry, x *ext) int {
	i := len(st.entries)
	if st.buckets != nil {
		i = st.reserveBucket(s, &e)
		if i < 0 {
			return i
		}
	} else if i >= int(s.maxElem) {
		return -ErrHashFull
	}
	st.sequence++
	e.sequence = st.sequence
	if i == len(st.entries) {
		st.entries = append(st.entries, e)
	} else {
		st.unlink(s, i)
		st.entries[i] = e
	}
	st.link(st.last, i)
	st.link(i, -1)
	st.index[e.key] = i
	st.track(s, &e.key, true)
	st.setExtensions(s, i, x)
	return 0
}

func (st *store) unlink(s *Set, i int) {
	e := &st.entries[i]
	if e.expires != 0 {
		heap.Remove(expiryHeap{st}, e.expiryIndex)
	}
	delete(st.index, e.key)
	st.track(s, &e.key, false)
	st.link(e.prev, e.next)
	for c := range st.cursors {
		if c.slot == i {
			c.slot = e.next
		}
	}
}

func (st *store) remove(s *Set, i int) {
	st.unlink(s, i)
	if st.buckets != nil {
		st.removeBucketSlot(i)
	}
	last := len(st.entries) - 1
	if i != last {
		e := &st.entries[i]
		*e = st.entries[last]
		if e.expires != 0 {
			st.expiring[e.expiryIndex] = i
		}
		if st.buckets != nil {
			slots := st.buckets[e.bucket].slots
			slots[slices.Index(slots, last)] = i
		}
		for c := range st.cursors {
			if c.slot == last {
				c.slot = i
			}
		}
		st.index[e.key] = i
		st.link(e.prev, i)
		st.link(i, e.next)
	}
	st.entries[last] = entry{}
	st.entries = st.entries[:last]
}

// track updates the prefix counts for a network component.
func (st *store) track(s *Set, k *hashKey, add bool) {
	if s.spec.ipNet {
		if add {
			st.prefix[0].add(k.cidr)
		} else {
			st.prefix[0].del(k.cidr)
		}
	}
	if s.spec.ip2Net {
		if add {
			st.prefix[1].add(k.cidr2)
		} else {
			st.prefix[1].del(k.cidr2)
		}
	}
}

// flush removes every element.
func (st *store) flush() {
	for c := range st.cursors {
		c.slot = -1
	}
	clear(st.cursors)
	clear(st.index)
	clear(st.buckets)
	clear(st.entries)
	st.entries = st.entries[:0]
	st.expiring = st.expiring[:0]
	st.first, st.last = -1, -1
	st.prefix = [2]prefixSet{}
}

// createHash fills the hash part of a set from a create request. It is the
// create function of a Linux hash type.
func (s *Set) createHash(p *CreateParams) int {
	if p.Family != FamilyIPv4 && p.Family != FamilyIPv6 {
		return -ErrInvalidFamily
	}
	host := hostBits(s.family)
	s.netmask = host
	s.bitmask = prefixMask(int(host), addrSize(s.family))
	if s.spec.netmask && p.given(GivenNetmask) {
		if p.Netmask == 0 || p.Netmask > host {
			return -ErrInvalidNetmask
		}
		s.netmask = p.Netmask
		s.bitmask = prefixMask(int(p.Netmask), addrSize(s.family))
	}
	if s.spec.bitmask && p.given(GivenBitmask) {
		if p.given(GivenNetmask) {
			return -ErrBitmaskNetmaskExcl
		}
		mask := p.Bitmask
		if mask == (Addr{}) {
			return -ErrInvalidNetmask
		}
		// The bytes past the address stay zero for IPv4.
		s.bitmask = mask
	}
	s.hashSize = defaultHashSize
	if p.given(GivenHashSize) {
		s.hashSize = max(p.HashSize, minimalHashSize)
	}
	// Round up to the first power of two, as the table of Linux does.
	if s.hashSize > maxHashSize {
		return -errnoENOMEM
	}
	s.hashSize = 1 << bits.Len32(s.hashSize-1)
	s.maxElem = defaultMaxElem
	if p.given(GivenMaxElem) {
		s.maxElem = p.MaxElem
	}
	s.initVal = randomInitVal()
	if p.given(GivenInitVal) {
		s.initVal = p.InitVal
	}
	s.bucketSize = ahashMaxSize
	if p.given(GivenBucketSize) {
		s.bucketSize = min(max(p.BucketSize, ahashInitSize), ahashMaxSize)
		if s.bucketSize%2 != 0 {
			s.bucketSize++
		}
	}
	return 0
}

// isHost reports whether the prefix length of a network component is a host
// prefix.
func (s *Set) isHost(cidr uint8) bool { return cidr == hostBits(s.family) }

func (st *store) hashAdd(s *Set, k hashKey, nomatch bool, x *ext, flags uint32, now time.Duration) int {
	if i, ok := st.index[k]; ok {
		e := &st.entries[i]
		if !s.expired(&e.extensionData, now) {
			if flags&FlagExist == 0 {
				return -ErrExist
			}
			e.nomatch = nomatch
			st.setExtensions(s, i, x)
			return 0
		}
		st.remove(s, i)
	} else if len(st.expiring) != 0 && st.entries[st.expiring[0]].expires <= now {
		st.remove(s, st.expiring[0])
	}
	return st.insert(s, entry{key: k, nomatch: nomatch}, x)
}

func (st *store) hashDel(s *Set, k hashKey, now time.Duration) int {
	i, ok := st.index[k]
	if !ok {
		return -ErrExist
	}
	expired := s.expired(&st.entries[i].extensionData, now)
	st.remove(s, i)
	if expired {
		return -ErrExist
	}
	return 0
}

// hashDataMatch is mtype_data_match: it applies the extensions of an element
// and then reports whether the element matches, or is a nomatch element.
func (s *Set) hashDataMatch(e *entry, x *ext, o *KOpt, flags uint32, now time.Duration) int {
	if !s.matchExtensions(&e.extensionData, x, o, flags, now) {
		return 0
	}
	if e.nomatch {
		return -errnoENOTEMPTY
	}
	return 1
}

// hashTest looks an element up. It returns 1 for a match, zero for none, and
// -ENOTEMPTY when a nomatch element matches.
//
// Preconditions: s.mu is held.
func (s *Set) hashTest(k hashKey, x *ext, o *KOpt, flags uint32, now time.Duration) int {
	if s.spec.ipNet || s.spec.ip2Net {
		hostQuery := (!s.spec.ipNet || s.isHost(k.cidr)) && (!s.spec.ip2Net || s.isHost(k.cidr2))
		if hostQuery {
			return s.hashTestCIDRs(k, x, o, flags, now)
		}
	}
	if i, ok := s.store.index[k]; ok {
		if ret := s.hashDataMatch(&s.store.entries[i], x, o, flags, now); ret != 0 {
			return ret
		}
	}
	return 0
}

// hashTestCIDRs tests a host against every prefix length that the set holds,
// the longest first (mtype_test_cidrs).
func (s *Set) hashTestCIDRs(k hashKey, x *ext, o *KOpt, flags uint32, now time.Duration) int {
	size := addrSize(s.family)
	first := []uint8{0}
	if s.spec.ipNet {
		first = s.store.prefix[0].list
	}
	second := []uint8{0}
	if s.spec.ip2Net {
		second = s.store.prefix[1].list
	}
	for _, c0 := range first {
		for _, c1 := range second {
			d := k
			if s.spec.ipNet {
				d.ip, d.cidr = k.ip.and(prefixMask(int(c0), size)), c0
			}
			if s.spec.ip2Net {
				d.ip2, d.cidr2 = k.ip2.and(prefixMask(int(c1), size)), c1
			}
			i, ok := s.store.index[d]
			if !ok {
				continue
			}
			if ret := s.hashDataMatch(&s.store.entries[i], x, o, flags, now); ret != 0 {
				return ret
			}
		}
	}
	return 0
}

func (st *store) update(s *Set, adt Adt, k hashKey, nomatch bool, x *ext, flags uint32, now time.Duration) int {
	switch adt {
	case AdtAdd:
		return st.hashAdd(s, k, nomatch, x, flags, now)
	case AdtDel:
		return st.hashDel(s, k, now)
	}
	return -errnoEINVAL
}

// component is one address of an element together with its prefix length.
type component struct {
	addr Addr
	cidr uint8
}

// dimension is the set of addresses that one address attribute of a request
// names: one address, a range of hosts, or the blocks of a range of networks.
type dimension struct {
	one    component
	from   uint32
	to     uint32
	ranged bool
	blocks bool
	step   uint32
	done   bool
}

// next returns the next component of the dimension and reports whether one
// existed. A copy of a newly built dimension starts at the beginning.
func (d *dimension) next() (component, bool) {
	if d.done {
		return component{}, false
	}
	if !d.ranged {
		d.done = true
		return d.one, true
	}
	if d.blocks {
		last, c := rangeToCIDR(d.from, d.to)
		out := component{addr4(d.from), c}
		if last >= d.to || last == ^uint32(0) {
			d.done = true
		} else {
			d.from = last + 1
		}
		return out, true
	}
	out := component{addr: addr4(d.from)}
	if d.to-d.from < d.step {
		d.done = true
	} else {
		d.from += d.step
	}
	return out, true
}

// newDimension validates an address attribute with its range or prefix.
// isNet tells that the address is a network. It returns a negative error code
// for an invalid request.
func (s *Set) newDimension(adt Adt, ip, ipTo Addr, hasTo bool, cidr uint8, hasCIDR bool, isNet bool) (dimension, int) {
	host := hostBits(s.family)
	size := addrSize(s.family)
	if hasCIDR && (cidr == 0 || cidr > host) {
		return dimension{}, -ErrInvalidCIDR
	}
	if isNet {
		if !hasCIDR {
			cidr = host
		}
		if adt == AdtTest || !hasTo {
			return dimension{one: component{ip.and(prefixMask(int(cidr), size)), cidr}}, 0
		}
		if s.family == FamilyIPv6 {
			return dimension{}, -ErrHashRangeUnsupported
		}
		from, to := ip.ip4(), ipTo.ip4()
		if to < from {
			from, to = to, from
		}
		if from == 0 && to == ^uint32(0) {
			return dimension{}, -ErrHashRange
		}
		return dimension{from: from, to: to, ranged: true, blocks: true}, 0
	}
	if s.family == FamilyIPv6 && adt != AdtTest && (hasTo || (hasCIDR && cidr != host)) {
		return dimension{}, -ErrHashRangeUnsupported
	}
	if s.spec.netmask || s.spec.bitmask {
		ip = ip.and(s.bitmask)
		if ip == (Addr{}) {
			if s.spec.hasPort {
				return dimension{}, -errnoEINVAL
			}
			return dimension{}, -ErrHashElem
		}
	}
	if adt == AdtTest || s.family == FamilyIPv6 || (!hasTo && !hasCIDR) {
		return dimension{one: component{addr: ip}}, 0
	}
	from := ip.ip4()
	to := from
	if hasTo {
		to = ipTo.ip4()
		if to == 0 && !s.spec.hasPort {
			return dimension{}, -ErrHashElem
		}
		if from > to {
			from, to = to, from
		}
	} else {
		mask := ^uint32(0) << (32 - uint(cidr))
		from &= mask
		to = from | ^mask
	}
	step := uint32(1)
	if !s.spec.hasPort {
		step <<= 32 - s.netmask
	}
	return dimension{from: from, to: to, ranged: true, step: step}, 0
}

const rangeChunk = 1 << 14

// hashUadt is the uadt function of the hash types: it runs the operation on
// the element that a request names.
func (s *Set) hashUadt(adt Adt, e *Element, flags uint32, yield func()) int {
	spec := s.spec
	if !e.has(HasIP) || (spec.hasIP2 && !e.has(HasIP2)) || (spec.hasPort && !e.has(HasPort)) {
		return -ErrProtocol
	}
	if spec.name == "hash:ip" && s.family == FamilyIPv6 {
		if e.has(HasIPTo) {
			return -ErrHashRangeUnsupported
		}
		if e.has(HasCIDR) && e.CIDR != 128 {
			return -ErrInvalidCIDR
		}
	}
	x, ret := s.getExtensions(e)
	if ret != 0 {
		return ret
	}
	var port, portTo uint16
	var proto uint8
	if spec.hasPort {
		port = e.Port
		if !e.has(HasProto) {
			return -ErrMissingProto
		}
		proto = e.Proto
		if proto == 0 {
			return -ErrInvalidProto
		}
		withPorts := protoWithPorts(proto)
		icmp := proto == protoICMP
		if s.family == FamilyIPv6 {
			icmp = proto == protoICMPv6
		}
		if !withPorts && !icmp {
			port = 0
		}
		portTo = port
		if withPorts && e.has(HasPortTo) && adt != AdtTest {
			portTo = e.PortTo
			if port > portTo {
				port, portTo = portTo, port
			}
		}
	}
	nomatch := e.has(HasCadtFlags) && spec.features&featureNomatch != 0 && e.CadtFlags&CadtNomatch != 0

	hasCIDR := e.has(HasCIDR)
	if spec.name == "hash:ip" && s.family == FamilyIPv4 && (adt == AdtTest || e.has(HasIPTo)) {
		hasCIDR = false
	}
	first, ret := s.newDimension(adt, e.IP, e.IPTo, e.has(HasIPTo), e.CIDR, hasCIDR, spec.ipNet)
	if ret != 0 {
		return ret
	}
	second := dimension{}
	if spec.hasIP2 {
		second, ret = s.newDimension(adt, e.IP2, e.IP2To, e.has(HasIP2To), e.CIDR2, e.has(HasCIDR2), spec.ip2Net)
		if ret != 0 {
			return ret
		}
	}
	bitmask := spec.bitmask && spec.ipNet && !first.ranged && !second.ranged
	if bitmask && s.family == FamilyIPv6 && s.isHost(first.one.cidr) && first.one.addr.and(s.bitmask) == (Addr{}) {
		return -ErrHashElem
	}

	makeKey := func(a, b component, p uint16) hashKey {
		k := hashKey{ip: a.addr, ip2: b.addr, port: p, proto: proto}
		if bitmask {
			k.ip, k.ip2 = k.ip.and(s.bitmask), k.ip2.and(s.bitmask)
		}
		if spec.ipNet {
			k.cidr = a.cidr
		}
		if spec.ip2Net {
			k.cidr2 = b.cidr
		}
		return k
	}
	if adt == AdtTest {
		now := s.now()
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.testResult(s.hashTest(makeKey(first.one, second.one, port), &x, nil, flags, now), nomatch)
	}
	s.updateMu.Lock()
	remaining := rangeChunk
	for a, ok := first.next(); ok; a, ok = first.next() {
		for p := uint32(port); p <= uint32(portTo); p++ {
			bDim := second
			for b, ok := bDim.next(); ok; b, ok = bDim.next() {
				if remaining == 0 {
					s.updateMu.Unlock()
					yield()
					s.updateMu.Lock()
					remaining = rangeChunk
				}
				remaining--
				k := makeKey(a, b, uint16(p))
				s.mu.Lock()
				var now time.Duration
				if s.withTimeout {
					now = s.now()
				}
				ret = s.store.update(s, adt, k, nomatch, &x, flags, now)
				s.mu.Unlock()
				if ret != 0 && !(ret == -ErrExist && flags&FlagExist != 0) {
					s.updateMu.Unlock()
					return ret
				}
			}
		}
	}
	s.updateMu.Unlock()
	return 0
}

// testResult converts the result of a lookup for a TEST command to the code
// that uadt returns: positive for an element that is in the set. With the
// nomatch flag in the request, the test succeeds for a nomatch element only.
func (s *Set) testResult(ret int, requestNomatch bool) int {
	if s.spec.features&featureNomatch != 0 && requestNomatch && (ret > 0 || ret == -errnoENOTEMPTY) {
		return -ret
	}
	return ret
}

// hashKadt is the kadt function of the hash types: it runs the operation on
// the element that a packet makes.
func (s *Set) hashKadt(adt Adt, pkt *Packet, o *KOpt) int {
	spec := s.spec
	pick := func(flag uint32, src, dst Addr) Addr {
		if o.Flags&flag != 0 {
			return src
		}
		return dst
	}
	size := addrSize(s.family)
	var k hashKey
	if spec.hasIP2 {
		flag := KDimThreeSrc
		if spec.dimension == 2 {
			flag = KDimTwoSrc
		}
		k.ip2 = pick(flag, pkt.Src, pkt.Dst)
	}
	k.ip = pick(KDimOneSrc, pkt.Src, pkt.Dst)
	if spec.hasPort {
		if !pkt.PortsOK {
			return -errnoEINVAL
		}
		k.port = pkt.DstPort
		if o.Flags&KDimTwoSrc != 0 {
			k.port = pkt.SrcPort
		}
		k.proto = pkt.Proto
	}

	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !spec.ipNet && (spec.netmask || spec.bitmask) {
		k.ip = k.ip.and(s.bitmask)
	}
	if spec.ipNet || spec.ip2Net {
		host := hostBits(s.family)
		longest := func(dim int) uint8 {
			if l := s.store.prefix[dim].list; len(l) > 0 {
				return l[0]
			}
			return host
		}
		if spec.ipNet {
			k.cidr = longest(0)
			if adt == AdtTest {
				k.cidr = host
			}
			k.ip = k.ip.and(prefixMask(int(k.cidr), size))
		}
		if spec.ip2Net {
			k.cidr2 = longest(1)
			if adt == AdtTest {
				k.cidr2 = host
			}
			k.ip2 = k.ip2.and(prefixMask(int(k.cidr2), size))
		}
		if spec.bitmask && spec.ipNet {
			k.ip = k.ip.and(s.bitmask)
			k.ip2 = k.ip2.and(s.bitmask)
		}
	} else if k.ip == (Addr{}) {
		return -errnoEINVAL
	}
	x := ext{timeout: o.timeoutOr(s.defTimeout), packets: 1, bytes: uint64(pkt.Len), target: true}
	if adt == AdtTest {
		return s.hashTest(k, &x, o, o.CmdFlags, now)
	}
	return s.store.update(s, adt, k, false, &x, o.CmdFlags, now)
}

// hashElement builds the listed form of a stored element.
func (s *Set) hashElement(e *entry, now time.Duration) Element {
	spec := s.spec
	k := &e.key
	out := Element{Has: HasIP, IP: k.ip}
	if spec.ipNet {
		out.Has |= HasCIDR
		out.CIDR = k.cidr
	}
	if spec.hasPort {
		out.Has |= HasPort | HasProto
		out.Port, out.Proto = k.port, k.proto
	}
	if spec.hasIP2 {
		out.Has |= HasIP2
		out.IP2 = k.ip2
		if spec.ip2Net {
			out.Has |= HasCIDR2
			out.CIDR2 = k.cidr2
		}
	}
	if e.nomatch {
		out.Has |= HasCadtFlags
		out.CadtFlags = CadtNomatch
	}
	s.outputExtensions(&out, &e.extensionData, now)
	return out
}
