// Copyright 2019 The gVisor Authors.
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
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"time"

	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// TableID identifies a specific table.
type TableID int

// Each value identifies a specific table.
const (
	NATID TableID = iota
	MangleID
	FilterID
	RawID
	NumTables
)

// HookUnset indicates that there is no hook set for an entrypoint or
// underflow.
const HookUnset = -1

// reaperDelay is how long to wait before starting to reap connections.
const reaperDelay = 5 * time.Second

// defaultMangleTable returns an empty mangle table with ACCEPT policies on all
// five builtin chains, matching Linux MANGLE_VALID_HOOKS
// (net/ipv4/netfilter/iptable_mangle.c).
func defaultMangleTable(filter IPHeaderFilter, proto tcpip.NetworkProtocolNumber) Table {
	return Table{
		Rules: []Rule{
			{Filter: filter, Target: &AcceptTarget{NetworkProtocol: proto}},
			{Filter: filter, Target: &AcceptTarget{NetworkProtocol: proto}},
			{Filter: filter, Target: &AcceptTarget{NetworkProtocol: proto}},
			{Filter: filter, Target: &AcceptTarget{NetworkProtocol: proto}},
			{Filter: filter, Target: &AcceptTarget{NetworkProtocol: proto}},
			{Filter: filter, Target: &ErrorTarget{NetworkProtocol: proto}},
		},
		BuiltinChains: [NumHooks]int{
			Prerouting:  0,
			Input:       1,
			Forward:     2,
			Output:      3,
			Postrouting: 4,
		},
		Underflows: [NumHooks]int{
			Prerouting:  0,
			Input:       1,
			Forward:     2,
			Output:      3,
			Postrouting: 4,
		},
	}
}

// DefaultTables returns a default set of tables. Each chain is set to accept
// all packets.
func DefaultTables(clock tcpip.Clock, rand *rand.Rand) *IPTables {
	return &IPTables{
		v4Tables: [NumTables]Table{
			NATID: {
				Rules: []Rule{
					{Filter: EmptyFilter4(), Target: &AcceptTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
					{Filter: EmptyFilter4(), Target: &AcceptTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
					{Filter: EmptyFilter4(), Target: &AcceptTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
					{Filter: EmptyFilter4(), Target: &AcceptTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
					{Filter: EmptyFilter4(), Target: &ErrorTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
				},
				BuiltinChains: [NumHooks]int{
					Prerouting:  0,
					Input:       1,
					Forward:     HookUnset,
					Output:      2,
					Postrouting: 3,
				},
				Underflows: [NumHooks]int{
					Prerouting:  0,
					Input:       1,
					Forward:     HookUnset,
					Output:      2,
					Postrouting: 3,
				},
			},
			MangleID: defaultMangleTable(EmptyFilter4(), header.IPv4ProtocolNumber),
			FilterID: {
				Rules: []Rule{
					{Filter: EmptyFilter4(), Target: &AcceptTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
					{Filter: EmptyFilter4(), Target: &AcceptTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
					{Filter: EmptyFilter4(), Target: &AcceptTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
					{Filter: EmptyFilter4(), Target: &ErrorTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
				},
				BuiltinChains: [NumHooks]int{
					Prerouting:  HookUnset,
					Input:       0,
					Forward:     1,
					Output:      2,
					Postrouting: HookUnset,
				},
				Underflows: [NumHooks]int{
					Prerouting:  HookUnset,
					Input:       0,
					Forward:     1,
					Output:      2,
					Postrouting: HookUnset,
				},
			},
			RawID: {
				Rules: []Rule{
					{Filter: EmptyFilter4(), Target: &AcceptTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
					{Filter: EmptyFilter4(), Target: &AcceptTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
					{Filter: EmptyFilter4(), Target: &ErrorTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
				},
				BuiltinChains: [NumHooks]int{
					Prerouting:  0,
					Input:       HookUnset,
					Forward:     HookUnset,
					Output:      1,
					Postrouting: HookUnset,
				},
				Underflows: [NumHooks]int{
					Prerouting:  0,
					Input:       HookUnset,
					Forward:     HookUnset,
					Output:      1,
					Postrouting: HookUnset,
				},
			},
		},
		v6Tables: [NumTables]Table{
			NATID: {
				Rules: []Rule{
					{Filter: EmptyFilter6(), Target: &AcceptTarget{NetworkProtocol: header.IPv6ProtocolNumber}},
					{Filter: EmptyFilter6(), Target: &AcceptTarget{NetworkProtocol: header.IPv6ProtocolNumber}},
					{Filter: EmptyFilter6(), Target: &AcceptTarget{NetworkProtocol: header.IPv6ProtocolNumber}},
					{Filter: EmptyFilter6(), Target: &AcceptTarget{NetworkProtocol: header.IPv6ProtocolNumber}},
					{Filter: EmptyFilter6(), Target: &ErrorTarget{NetworkProtocol: header.IPv6ProtocolNumber}},
				},
				BuiltinChains: [NumHooks]int{
					Prerouting:  0,
					Input:       1,
					Forward:     HookUnset,
					Output:      2,
					Postrouting: 3,
				},
				Underflows: [NumHooks]int{
					Prerouting:  0,
					Input:       1,
					Forward:     HookUnset,
					Output:      2,
					Postrouting: 3,
				},
			},
			MangleID: defaultMangleTable(EmptyFilter6(), header.IPv6ProtocolNumber),
			FilterID: {
				Rules: []Rule{
					{Filter: EmptyFilter6(), Target: &AcceptTarget{NetworkProtocol: header.IPv6ProtocolNumber}},
					{Filter: EmptyFilter6(), Target: &AcceptTarget{NetworkProtocol: header.IPv6ProtocolNumber}},
					{Filter: EmptyFilter6(), Target: &AcceptTarget{NetworkProtocol: header.IPv6ProtocolNumber}},
					{Filter: EmptyFilter6(), Target: &ErrorTarget{NetworkProtocol: header.IPv6ProtocolNumber}},
				},
				BuiltinChains: [NumHooks]int{
					Prerouting:  HookUnset,
					Input:       0,
					Forward:     1,
					Output:      2,
					Postrouting: HookUnset,
				},
				Underflows: [NumHooks]int{
					Prerouting:  HookUnset,
					Input:       0,
					Forward:     1,
					Output:      2,
					Postrouting: HookUnset,
				},
			},
			RawID: {
				Rules: []Rule{
					{Filter: EmptyFilter6(), Target: &AcceptTarget{NetworkProtocol: header.IPv6ProtocolNumber}},
					{Filter: EmptyFilter6(), Target: &AcceptTarget{NetworkProtocol: header.IPv6ProtocolNumber}},
					{Filter: EmptyFilter6(), Target: &ErrorTarget{NetworkProtocol: header.IPv6ProtocolNumber}},
				},
				BuiltinChains: [NumHooks]int{
					Prerouting:  0,
					Input:       HookUnset,
					Forward:     HookUnset,
					Output:      1,
					Postrouting: HookUnset,
				},
				Underflows: [NumHooks]int{
					Prerouting:  0,
					Input:       HookUnset,
					Forward:     HookUnset,
					Output:      1,
					Postrouting: HookUnset,
				},
			},
		},
		connections: ConnTrack{
			seed:  rand.Uint32(),
			clock: clock,
			rng:   rand,
		},
	}
}

// EmptyFilterTable returns a Table with no rules and the filter table chains
// mapped to HookUnset.
func EmptyFilterTable() Table {
	return Table{
		Rules: []Rule{},
		BuiltinChains: [NumHooks]int{
			Prerouting:  HookUnset,
			Postrouting: HookUnset,
		},
		Underflows: [NumHooks]int{
			Prerouting:  HookUnset,
			Postrouting: HookUnset,
		},
	}
}

// EmptyNATTable returns a Table with no rules and the filter table chains
// mapped to HookUnset.
func EmptyNATTable() Table {
	return Table{
		Rules: []Rule{},
		BuiltinChains: [NumHooks]int{
			Forward: HookUnset,
		},
		Underflows: [NumHooks]int{
			Forward: HookUnset,
		},
	}
}

// EmptyMangleTable returns a Table with no rules and all five hooks set,
// matching the Linux mangle table's valid hooks.
func EmptyMangleTable() Table {
	return Table{
		Rules:         []Rule{},
		BuiltinChains: [NumHooks]int{},
		Underflows:    [NumHooks]int{},
	}
}

// EmptyRawTable returns a Table with no rules and only the Prerouting and
// Output hooks set, matching the Linux raw table's valid hooks.
func EmptyRawTable() Table {
	return Table{
		Rules: []Rule{},
		BuiltinChains: [NumHooks]int{
			Input:       HookUnset,
			Forward:     HookUnset,
			Postrouting: HookUnset,
		},
		Underflows: [NumHooks]int{
			Input:       HookUnset,
			Forward:     HookUnset,
			Postrouting: HookUnset,
		},
	}
}

// GetTable opens the table on first access, as IPT_SO_GET_INFO does.
func (it *IPTables) GetTable(id TableID, ipv6 bool) Table {
	it.mu.Lock()
	defer it.mu.Unlock()
	it.openTableLocked(id, ipv6)
	if ipv6 {
		return it.v6Tables[id]
	}
	return it.v4Tables[id]
}

// +checklocks:it.mu
func (it *IPTables) openTableLocked(id TableID, ipv6 bool) *ipFamilyHooks {
	family := IP
	if ipv6 {
		family = IP6
	}
	hooks := &it.hooks[family]
	if hooks.tables[id] == 0 {
		it.hookSequence++
		hooks.tables[id] = it.hookSequence
		if id == NATID {
			hooks.nat.setLegacy(it.hookSequence)
		}
	}
	return hooks
}

type connTrackUser interface {
	RequiresConnTrack() bool
}

func (table *Table) requiresConnTrack() bool {
	for _, rule := range table.Rules {
		if target, ok := rule.Target.(connTrackUser); ok && target.RequiresConnTrack() {
			return true
		}
		for _, matcher := range rule.Matchers {
			if user, ok := matcher.(connTrackUser); ok && user.RequiresConnTrack() {
				return true
			}
		}
	}
	return false
}

// ReplaceTable replaces or inserts table by name. It panics when an invalid id
// is provided.
func (it *IPTables) ReplaceTable(id TableID, table Table, ipv6 bool) {
	it.replaceTable(id, table, ipv6, false /* force */)
}

// ForceReplaceTable replaces or inserts table by name. It panics when an invalid id
// is provided. It enables iptables even when the inserted table is all
// conditionless ACCEPT, skipping our optimization that disables iptables until
// they're modified.
func (it *IPTables) ForceReplaceTable(id TableID, table Table, ipv6 bool) {
	it.replaceTable(id, table, ipv6, true /* force */)
}

func (it *IPTables) replaceTable(id TableID, table Table, ipv6, force bool) {
	it.mu.Lock()
	defer it.mu.Unlock()

	hooks := it.openTableLocked(id, ipv6)
	if !it.modified && !force && ((ipv6 && reflect.DeepEqual(table, it.v6Tables[id])) || (!ipv6 && reflect.DeepEqual(table, it.v4Tables[id]))) {
		return
	}
	hooks.connTrackTables &^= 1 << id
	if table.requiresConnTrack() {
		hooks.connTrackTables |= 1 << id
	}
	if hooks.connTrackTables != 0 && !hooks.connTrack.legacy {
		it.enableConnTrackLocked()
		it.hookSequence++
		hooks.connTrack.setLegacy(it.hookSequence)
	} else if hooks.connTrackTables == 0 && hooks.connTrack.legacy {
		hooks.connTrack.setLegacy(0)
	}
	it.modified = true
	if ipv6 {
		it.v6Tables[id] = table
	} else {
		it.v4Tables[id] = table
	}
}

func (it *IPTables) RegisterNFTablesHook() uint64 {
	it.mu.Lock()
	defer it.mu.Unlock()
	it.hookSequence++
	return it.hookSequence
}

// EnableConnTrack initializes shared storage without registering packet hooks.
func (it *IPTables) EnableConnTrack() *ConnTrack {
	it.mu.Lock()
	defer it.mu.Unlock()
	it.enableConnTrackLocked()
	return &it.connections
}

// +checklocks:it.mu
func (it *IPTables) enableConnTrackLocked() {
	if it.reaper == nil {
		it.connections.lastID.Store(it.connections.rng.Uint32())
		it.connections.init()
		it.startReaper(reaperDelay)
	}
}

// A chainVerdict is what a table decides should be done with a packet.
type chainVerdict int

const (
	// chainAccept indicates the packet should continue through netstack.
	chainAccept chainVerdict = iota

	// chainDrop indicates the packet should be dropped.
	chainDrop

	// chainReturn indicates the packet should return to the calling chain
	// or the underflow rule of a builtin chain.
	chainReturn
)

type IPTablesHook struct {
	Packet    *PacketBuffer
	Route     *Route
	Hook      Hook
	Family    AddressFamily
	HookOrder [NumTables]uint64

	connTrack sharedHook
	nat       sharedHook
	it        *IPTables
	tables    [NumTables]Table
	addressEP AddressableEndpoint
	inName    string
	outName   string
}

// +checkescape
func (it *IPTables) checkHook(h IPTablesHook, nft NFTablesInterface) bool {
	switch h.Packet.NetworkProtocolNumber {
	case header.IPv4ProtocolNumber:
		h.Family = IP
	case header.IPv6ProtocolNumber:
		h.Family = IP6
	default:
		return true
	}
	it.mu.RLock()
	hooks := &it.hooks[h.Family]
	h.connTrack, h.nat = hooks.connTrack, hooks.nat
	if it.modified || hooks.nat.legacy {
		h.it = it
		h.HookOrder = hooks.tables
		if h.Family == IP6 {
			h.tables = it.v6Tables
		} else {
			h.tables = it.v4Tables
		}
	}
	it.mu.RUnlock()
	if nft != nil {
		return nft.CheckIPHook(h)
	}
	return h.CheckLegacy()
}

// CheckPrerouting performs the prerouting hook on the packet.
//
// Returns true iff the packet may continue traversing the stack; the packet
// must be dropped if false is returned.
//
// Precondition: The packet's network and transport header must be set.
//
// This is called in the hot path even when iptables are disabled, so we ensure
// that it does not allocate. Note that called functions (e.g.
// getConnAndUpdate) can allocate.
// +checkescape
func (it *IPTables) CheckPrerouting(pkt *PacketBuffer, addressEP AddressableEndpoint, inNicName string, nft NFTablesInterface) bool {
	return it.checkHook(IPTablesHook{Packet: pkt, Hook: Prerouting, addressEP: addressEP, inName: inNicName}, nft)
}

// CheckInput performs the input hook on the packet.
//
// Returns true iff the packet may continue traversing the stack; the packet
// must be dropped if false is returned.
//
// Precondition: The packet's network and transport header must be set.
//
// This is called in the hot path even when iptables are disabled, so we ensure
// that it does not allocate. Note that called functions (e.g.
// getConnAndUpdate) can allocate.
// +checkescape
func (it *IPTables) CheckInput(pkt *PacketBuffer, inNicName string, nft NFTablesInterface) bool {
	return it.checkHook(IPTablesHook{Packet: pkt, Hook: Input, inName: inNicName}, nft)
}

// CheckForward performs the forward hook on the packet.
//
// Returns true iff the packet may continue traversing the stack; the packet
// must be dropped if false is returned.
//
// Precondition: The packet's network and transport header must be set.
//
// This is called in the hot path even when iptables are disabled, so we ensure
// that it does not allocate. Note that called functions (e.g.
// getConnAndUpdate) can allocate.
// +checkescape
func (it *IPTables) CheckForward(pkt *PacketBuffer, r *Route, inNicName, outNicName string, nft NFTablesInterface) bool {
	return it.checkHook(IPTablesHook{Packet: pkt, Hook: Forward, Route: r, inName: inNicName, outName: outNicName}, nft)
}

// CheckOutput performs the output hook on the packet.
//
// Returns true iff the packet may continue traversing the stack; the packet
// must be dropped if false is returned.
//
// Precondition: The packet's network and transport header must be set.
//
// This is called in the hot path even when iptables are disabled, so we ensure
// that it does not allocate. Note that called functions (e.g.
// getConnAndUpdate) can allocate.
// +checkescape
func (it *IPTables) CheckOutput(pkt *PacketBuffer, r *Route, outNicName string, nft NFTablesInterface) bool {
	return it.checkHook(IPTablesHook{Packet: pkt, Hook: Output, Route: r, outName: outNicName}, nft)
}

// CheckPostrouting performs the postrouting hook on the packet.
//
// Returns true iff the packet may continue traversing the stack; the packet
// must be dropped if false is returned.
//
// Precondition: The packet's network and transport header must be set.
//
// This is called in the hot path even when iptables are disabled, so we ensure
// that it does not allocate. Note that called functions (e.g.
// getConnAndUpdate) can allocate.
// +checkescape
func (it *IPTables) CheckPostrouting(pkt *PacketBuffer, r *Route, addressEP AddressableEndpoint, outNicName string, nft NFTablesInterface) bool {
	return it.checkHook(IPTablesHook{Packet: pkt, Hook: Postrouting, Route: r, addressEP: addressEP, outName: outNicName}, nft)
}

// SharedHookOrders merges the packet's nftables snapshot with the legacy hooks.
func (h *IPTablesHook) SharedHookOrders(connTrack, nat uint64) (uint64, uint64) {
	return h.connTrack.withNFT(connTrack), h.nat.withNFT(nat)
}

func (h *IPTablesHook) ConnTrack() *ConnTrack {
	if !h.connTrack.legacy {
		return nil
	}
	return &h.it.connections
}

func (h *IPTablesHook) CheckTable(id TableID) bool {
	if h.HookOrder[id] == 0 || h.tables[id].BuiltinChains[h.Hook] == HookUnset {
		return true
	}
	return h.it.check(h.tables[id], h.Hook, h.Packet, h.Route, h.addressEP, h.inName, h.outName)
}

func (h *IPTablesHook) CheckLegacy() bool {
	if (h.Hook == Input || h.Hook == Postrouting) && h.Packet.IsConnTrackConfigured() {
		defer h.Packet.ReleaseConnTrack()
	}
	if h.it == nil {
		return true
	}
	switch h.Hook {
	case Prerouting, Output:
		if !h.CheckTable(RawID) {
			return false
		}
		if h.connTrack.legacy && !h.Packet.IsConnTrackConfigured() {
			h.it.connections.GetConnAndUpdatePkt(h.Packet, h.Hook == Output)
		}
	}
	if !h.CheckTable(MangleID) {
		return false
	}
	if h.Hook == Input || h.Hook == Forward {
		if !h.CheckTable(FilterID) {
			return false
		}
	}
	if h.nat.legacy && h.Hook != Forward && !h.CheckNAT() {
		return false
	}
	switch h.Hook {
	case Output:
		return h.CheckTable(FilterID)
	case Input, Postrouting:
		return !h.connTrack.legacy || h.Packet.FinalizeConnTrack()
	}
	return true
}

func (h *IPTablesHook) CheckNAT() bool {
	pkt := h.Packet
	nt := NfHookToNATType(NFHook(h.Hook))
	if !pkt.IsConnTrackConfigured() || pkt.NATDone(nt) {
		return true
	}
	if IPTHandlePacket(pkt, h.Hook, h.Route) {
		if !pkt.NATDone(nt) {
			NFTApplyNAT(pkt, NFHook(h.Hook), h.Route)
		}
		return true
	}
	if !pkt.IsNewConnection() {
		return true
	}
	if !h.CheckTable(NATID) {
		return false
	}
	if !pkt.NATDone(nt) {
		IPTMaybePerformNoopNAT(pkt, h.Hook, h.Route, nt == DNAT)
	}
	return true
}

// check runs the packet through the rules in the specified table for the
// hook. It returns true if the packet should continue to traverse through the
// network stack or tables, or false when it must be dropped.
//
// Precondition: The packet's network and transport header must be set.
func (it *IPTables) check(table Table, hook Hook, pkt *PacketBuffer, r *Route, addressEP AddressableEndpoint, inNicName, outNicName string) bool {
	ruleIdx := table.BuiltinChains[hook]
	switch verdict := it.checkChain(hook, pkt, table, ruleIdx, r, addressEP, inNicName, outNicName, 0 /* depth */); verdict {
	// If the table returns Accept, move on to the next table.
	case chainAccept:
		return true
	// The Drop verdict is final.
	case chainDrop:
		return false
	case chainReturn:
		// Any Return from a built-in chain means we have to
		// call the underflow.
		underflow := table.Rules[table.Underflows[hook]]
		switch v, _ := underflow.Target.Action(pkt, hook, r, addressEP); v {
		case RuleAccept:
			return true
		case RuleDrop:
			return false
		case RuleJump, RuleReturn:
			panic("Underflows should only return RuleAccept or RuleDrop.")
		default:
			panic(fmt.Sprintf("Unknown verdict: %d", v))
		}
	default:
		panic(fmt.Sprintf("Unknown verdict %v.", verdict))
	}
}

// beforeSave is invoked by stateify.
func (it *IPTables) beforeSave() {
	// Ensure the reaper exits cleanly.
	if it.reaper != nil {
		it.reaper.Stop()
	}
	// Prevent others from modifying the connection table.
	it.connections.mu.Lock()
}

// afterLoad is invoked by stateify.
func (it *IPTables) afterLoad(context.Context) {
	it.connections.mu.RLock()
	defer it.connections.mu.RUnlock()
	if len(it.connections.buckets) != 0 {
		it.startReaper(reaperDelay)
	}
}

// startReaper periodically reaps timed out connections.
func (it *IPTables) startReaper(interval time.Duration) {
	bucket := 0
	it.reaper = it.connections.clock.AfterFunc(interval, func() {
		bucket, interval = it.connections.reapUnused(bucket, interval)
		it.reaper.Reset(interval)
	})
}

// maxJumps is the maximum allowed depth of recursion when jumping between
// chains in iptables. This prevents stack overflows from jump loops or deep
// recursion. Linux kernel uses XT_JUMP_STACK_MAX = 16.
const maxJumps = 16

// Preconditions:
//   - pkt is a IPv4 packet of at least length header.IPv4MinimumSize.
//   - pkt.NetworkHeader is not nil.
func (it *IPTables) checkChain(hook Hook, pkt *PacketBuffer, table Table, ruleIdx int, r *Route, addressEP AddressableEndpoint, inNicName, outNicName string, depth int) chainVerdict {
	if depth >= maxJumps {
		log.Warningf("iptables: jump depth exceeded max %d", maxJumps)
		return chainDrop
	}
	// Start from ruleIdx and walk the list of rules until a rule gives us
	// a verdict.
	for ruleIdx < len(table.Rules) {
		switch verdict, jumpTo := it.checkRule(hook, pkt, table, ruleIdx, r, addressEP, inNicName, outNicName); verdict {
		case RuleAccept:
			return chainAccept

		case RuleDrop:
			return chainDrop

		case RuleReturn:
			return chainReturn

		case RuleContinue:
			ruleIdx++
			continue

		case RuleJump:
			// "Jumping" to the next rule just means we're
			// continuing on down the list.
			if jumpTo == ruleIdx+1 {
				ruleIdx++
				continue
			}
			switch verdict := it.checkChain(hook, pkt, table, jumpTo, r, addressEP, inNicName, outNicName, depth+1); verdict {
			case chainAccept:
				return chainAccept
			case chainDrop:
				return chainDrop
			case chainReturn:
				ruleIdx++
				continue
			default:
				panic(fmt.Sprintf("Unknown verdict: %d", verdict))
			}

		default:
			panic(fmt.Sprintf("Unknown verdict: %d", verdict))
		}

	}

	// We got through the entire table without a decision. Default to DROP
	// for safety.
	return chainDrop
}

// Preconditions:
//   - pkt is a IPv4 packet of at least length header.IPv4MinimumSize.
//   - pkt.NetworkHeader is not nil.
//
// * pkt is a IPv4 packet of at least length header.IPv4MinimumSize.
// * pkt.NetworkHeader is not nil.
func (it *IPTables) checkRule(hook Hook, pkt *PacketBuffer, table Table, ruleIdx int, r *Route, addressEP AddressableEndpoint, inNicName, outNicName string) (RuleVerdict, int) {
	rule := table.Rules[ruleIdx]

	// Check whether the packet matches the IP header filter.
	if !rule.Filter.match(pkt, hook, inNicName, outNicName) {
		// Continue on to the next rule.
		return RuleJump, ruleIdx + 1
	}

	// Go through each rule matcher. If they all match, run
	// the rule target.
	for _, matcher := range rule.Matchers {
		matches, hotdrop := matcher.Match(hook, pkt, inNicName, outNicName)
		if hotdrop {
			return RuleDrop, 0
		}
		if !matches {
			// Continue on to the next rule.
			return RuleJump, ruleIdx + 1
		}
	}

	// All the matchers matched, so run the target.
	return rule.Target.Action(pkt, hook, r, addressEP)
}

// OriginalDst returns the tracked connection's original destination.
func (it *IPTables) OriginalDst(epID TransportEndpointID, netProto tcpip.NetworkProtocolNumber, transProto tcpip.TransportProtocolNumber) (netip.Addr, uint16, tcpip.Error) {
	return it.connections.originalDst(epID, netProto, transProto)
}
