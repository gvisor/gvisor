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
	"errors"
	"iter"
	"net/netip"
	"slices"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// This file holds the policy routing of a stack: the routing rules, the lookup
// that applies them, and the insert and delete operations of a netlink client.
// The routes of all tables share the list routeTable, sorted by prefix length
// (longest first), TOS (exact before wildcard), then metric. A rule selects
// the routes of one table.
// The rules and the lookup follow net/core/fib_rules.c and net/ipv4/fib_trie.c
// of Linux.

// RuleAction is the action of a routing rule. The values are the FR_ACT_*
// constants of Linux.
type RuleAction uint8

// PolicyRule actions.
const (
	// RuleActionToTable looks up the table of the rule.
	RuleActionToTable RuleAction = 1
	// RuleActionGoto continues the rule walk at the rule with the priority
	// PolicyRule.Goto.
	RuleActionGoto RuleAction = 2
	// RuleActionNop does nothing, so the next rule applies.
	RuleActionNop RuleAction = 3
	// RuleActionBlackhole ends the lookup like a blackhole route.
	RuleActionBlackhole RuleAction = 6
	// RuleActionUnreachable ends the lookup with "network unreachable".
	RuleActionUnreachable RuleAction = 7
	// RuleActionProhibit ends the lookup like a prohibit route.
	RuleActionProhibit RuleAction = 8
)

// PolicyRule is one routing rule of an IP family. The fields hold the values that
// "ip rule" prints. An unset match field matches every lookup.
//
// +stateify savable
type PolicyRule struct {
	// Priority orders the rules. The rule with the lowest value applies first.
	Priority uint32
	Action   RuleAction
	// Table is the table of RuleActionToTable.
	Table uint32
	// Goto is the priority that RuleActionGoto jumps to.
	Goto uint32
	// Invert makes the rule match when its conditions do not match.
	Invert bool

	// Src and Dst match the source and the destination address of a lookup
	// with their first SrcLen and DstLen bits. A length of 0 matches all.
	Src, Dst       netip.Addr
	SrcLen, DstLen uint8

	// InputName and OutputName match the name of the input and the output
	// device. Local traffic enters through the loopback device.
	InputName, OutputName string

	// Mark and MarkMask match the firewall mark: a lookup matches when
	// (mark ^ Mark) & MarkMask is 0. A MarkMask of 0 matches every mark.
	Mark, MarkMask uint32

	// SuppressPrefixLen makes the rule ignore a route of the table whose
	// prefix length is not longer than the value. -1 turns the check off.
	SuppressPrefixLen int32

	// Protocol is the origin of the rule, as RTPROT_* of Linux.
	Protocol uint8
	// TOS matches the IPv4 legacy TOS or IPv6 DSCP. Zero matches any flow.
	TOS uint8
	// Flags keeps the FIB_RULE_* flags that the stack does not interpret.
	Flags uint32

	src, dst netip.Prefix
}

var (
	// ErrRuleExists reports a rule that the table already holds.
	ErrRuleExists = errors.New("routing rule exists")
	// ErrRuleNotFound reports a delete request that matches no rule.
	ErrRuleNotFound = errors.New("routing rule not found")
	// ErrRuleInvalid reports a rule with inconsistent fields.
	ErrRuleInvalid = errors.New("invalid routing rule")
	// ErrRouteExists reports a route that the table already holds.
	ErrRouteExists = errors.New("route exists")
	// ErrRouteNotFound reports a replace request without a route to replace.
	ErrRouteNotFound      = errors.New("route not found")
	errInvalidRouteSource = errors.New("preferred route source is not assigned")
)

// fibRules holds the routing rules of a stack. The custom4 and custom6
// flags say whether the corresponding slice holds custom rules; without
// the flag, the default rules apply, so a stack needs no setup code. Both
// slices are sorted by priority, and Stack.routeMu guards them.
//
// +stateify savable
type fibRules struct {
	rules4, rules6   []PolicyRule
	custom4, custom6 bool
}

// fibState holds the policies, the counters, and the snapshots of a stack that
// a reader uses without routeMu. Every field is atomic.
//
// +stateify savable
type fibState struct {
	// routeGen counts changes to routes and rules, and routeTables holds the
	// count of routes in each table at one generation. See tablecount.go.
	routeGen    atomicbitops.Uint64
	routeTables atomic.Pointer[routeTableCounts] `state:"nosave"`
}

var (
	defaultRules4 = []PolicyRule{
		{Priority: 0, Action: RuleActionToTable, Table: tcpip.RouteTableLocal, SuppressPrefixLen: -1},
		{Priority: 32766, Action: RuleActionToTable, Table: tcpip.RouteTableMain, SuppressPrefixLen: -1},
		{Priority: 32767, Action: RuleActionToTable, Table: tcpip.RouteTableDefault, SuppressPrefixLen: -1},
	}
	defaultRules6 = defaultRules4[:2]
)

func (f *fibRules) rulesOf(v6 bool) []PolicyRule {
	switch {
	case v6 && f.custom6:
		return f.rules6
	case v6:
		return defaultRules6
	case f.custom4:
		return f.rules4
	}
	return defaultRules4
}

func (f *fibRules) setRules(v6 bool, rules []PolicyRule) {
	if v6 {
		f.rules6 = rules
		f.custom6 = true
	} else {
		f.rules4 = rules
		f.custom4 = true
	}
}

func isV6Protocol(proto tcpip.NetworkProtocolNumber) bool {
	return proto == header.IPv6ProtocolNumber
}

// RouteGeneration changes whenever a route or rule changes. A cache must
// sample it before lookup so concurrent changes cannot validate a stale route.
func (s *Stack) RouteGeneration() uint64 {
	return s.fib.routeGen.Load()
}

// Rules returns the routing rules of the IP family, in lookup order.
func (s *Stack) Rules(proto tcpip.NetworkProtocolNumber) []PolicyRule {
	s.routeMu.RLock()
	defer s.routeMu.RUnlock()
	return slices.Clone(s.fibRules.rulesOf(isV6Protocol(proto)))
}

// RuleInsert tells AddRule how to treat an equal rule.
type RuleInsert struct {
	// Excl fails with ErrRuleExists when the table holds a rule that
	// rule_exists() of Linux calls the same: the action, the table, the
	// priority, the device names, the mark and its mask, the suppress length,
	// the protocol, the inversion, and the goto target must be equal. The
	// source, the destination, and the type of service count only when the new
	// rule sets them.
	Excl bool
	// AutoPriority sets the priority of the rule to the priority of the
	// second rule minus 1, when there is a second rule with a positive
	// priority, before the rule is prepared.
	AutoPriority bool
}

// AddRule inserts the rule after the rules with the same or a lower priority.
func (s *Stack) AddRule(proto tcpip.NetworkProtocolNumber, r PolicyRule, mode RuleInsert) error {
	v6 := isV6Protocol(proto)
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	rules := s.fibRules.rulesOf(v6)
	if mode.AutoPriority && len(rules) > 1 && rules[1].Priority > 0 {
		r.Priority = rules[1].Priority - 1
	}
	if err := r.prepare(v6); err != nil {
		return err
	}
	if mode.Excl && slices.ContainsFunc(rules, func(have PolicyRule) bool { return have.sameAs(&r) }) {
		return ErrRuleExists
	}
	at := len(rules)
	for i := range rules {
		if rules[i].Priority > r.Priority {
			at = i
			break
		}
	}
	s.fibRules.setRules(v6, slices.Insert(slices.Clone(rules), at, r))
	s.fib.routesChanged()
	return nil
}

// sameAs reports whether the rule is the same as n in the sense of
// rule_exists() and fib4_rule_compare() of Linux.
func (r *PolicyRule) sameAs(n *PolicyRule) bool {
	switch {
	case r.Action != n.Action,
		r.Table != n.Table,
		r.Priority != n.Priority,
		r.InputName != n.InputName,
		r.OutputName != n.OutputName,
		r.Mark != n.Mark,
		r.MarkMask != n.MarkMask,
		r.SuppressPrefixLen != n.SuppressPrefixLen,
		r.Protocol != n.Protocol,
		r.Invert != n.Invert,
		n.Action == RuleActionGoto && r.Goto != n.Goto,
		n.SrcLen != 0 && (r.SrcLen != n.SrcLen || r.Src != n.Src),
		n.DstLen != 0 && (r.DstLen != n.DstLen || r.Dst != n.Dst),
		n.TOS != 0 && r.TOS != n.TOS:
		return false
	}
	return true
}

// RuleMatch selects the rule that DeleteRule removes. A field that the client
// left out matches every rule, as in rule_find() of Linux.
type RuleMatch struct {
	Action    RuleAction
	Table     uint32
	HasTable  bool
	Priority  uint32
	HasPrio   bool
	InputName *string
	OutName   *string
	Mark      *uint32
	MarkMask  *uint32
	Goto      *uint32
	Protocol  *uint8
	Suppress  *int32
	Src, Dst  *netip.Addr
	SrcLen    uint8
	DstLen    uint8
	TOS       uint8
}

// DeleteRule removes the first rule that matches and returns it.
func (s *Stack) DeleteRule(proto tcpip.NetworkProtocolNumber, m RuleMatch) (PolicyRule, error) {
	v6 := isV6Protocol(proto)
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	rules := s.fibRules.rulesOf(v6)
	i := slices.IndexFunc(rules, func(r PolicyRule) bool { return m.matches(&r) })
	if i < 0 {
		return PolicyRule{}, ErrRuleNotFound
	}
	removed := rules[i]
	s.fibRules.setRules(v6, slices.Delete(slices.Clone(rules), i, i+1))
	s.fib.routesChanged()
	return removed, nil
}

func (m *RuleMatch) matches(r *PolicyRule) bool {
	switch {
	case m.Action != 0 && m.Action != r.Action,
		m.HasTable && m.Table != r.Table,
		m.HasPrio && m.Priority != r.Priority,
		m.InputName != nil && *m.InputName != r.InputName,
		m.OutName != nil && *m.OutName != r.OutputName,
		m.Mark != nil && *m.Mark != r.Mark,
		m.MarkMask != nil && *m.MarkMask != r.MarkMask,
		m.Goto != nil && *m.Goto != r.Goto,
		m.Protocol != nil && *m.Protocol != r.Protocol,
		m.Suppress != nil && *m.Suppress != r.SuppressPrefixLen,
		m.SrcLen != 0 && m.SrcLen != r.SrcLen,
		m.DstLen != 0 && m.DstLen != r.DstLen,
		m.SrcLen != 0 && m.Src != nil && *m.Src != r.Src,
		m.DstLen != 0 && m.Dst != nil && *m.Dst != r.Dst,
		m.TOS != 0 && m.TOS != r.TOS:
		return false
	}
	return true
}

// routingTOSMask excludes ECN for both families and precedence for IPv4.
func routingTOSMask(v6 bool) uint8 {
	if v6 {
		return 0xfc
	}
	return 0x1c
}

// prepare validates the rule and fills the fields that the lookup uses.
func (r *PolicyRule) prepare(v6 bool) error {
	bits := uint8(header.IPv4AddressSizeBits)
	if v6 {
		bits = header.IPv6AddressSizeBits
	}
	if r.SrcLen > bits || r.DstLen > bits || r.TOS&^routingTOSMask(v6) != 0 {
		return ErrRuleInvalid
	}
	switch r.Action {
	case RuleActionToTable:
		if r.Table == 0 {
			return ErrRuleInvalid
		}
	case RuleActionGoto:
		if r.Goto <= r.Priority {
			return ErrRuleInvalid
		}
	case RuleActionNop, RuleActionBlackhole, RuleActionUnreachable, RuleActionProhibit:
	default:
		return ErrRuleInvalid
	}
	var err error
	if r.src, err = ruleSubnet(r.Src, r.SrcLen, int(bits)); err != nil {
		return err
	}
	if r.dst, err = ruleSubnet(r.Dst, r.DstLen, int(bits)); err != nil {
		return err
	}
	return nil
}

func ruleSubnet(addr netip.Addr, length uint8, wantBits int) (netip.Prefix, error) {
	if length == 0 {
		return netip.Prefix{}, nil
	}
	if addr.BitLen() != wantBits {
		return netip.Prefix{}, ErrRuleInvalid
	}
	return netip.PrefixFrom(addr, int(length)).Masked(), nil
}

// RouteFlow carries the inputs of a lookup that the routing rules can match.
type RouteFlow struct {
	// Mark is the firewall mark of the packet or the socket.
	Mark uint32
	// TOS is the IP type of service of the packet or the socket.
	TOS uint8
	// InputNIC is the NIC where a forwarded packet arrived. It is 0 for a
	// packet that a local socket sends.
	InputNIC tcpip.NICID
	// BoundNIC is the socket's SO_BINDTODEVICE output constraint. Unlike
	// a source NIC it cannot be overridden by forwarding.
	BoundNIC tcpip.NICID
	// Source is the source address of a forwarded packet. A rule that matches
	// the source address uses it when the lookup has no local address.
	Source netip.Addr
}

func (f RouteFlow) outputNIC(id tcpip.NICID) (tcpip.NICID, tcpip.Error) {
	if f.BoundNIC == 0 {
		return id, nil
	}
	if id != 0 && id != f.BoundNIC {
		return 0, &tcpip.ErrHostUnreachable{}
	}
	return f.BoundNIC, nil
}

// routeLookup is the state of one lookup through the rules.
type routeLookup struct {
	flow     RouteFlow
	outputID tcpip.NICID
	src, dst netip.Addr
	v6       bool
	// localProto enables implicit host routes for a packet lookup.
	localProto tcpip.NetworkProtocolNumber
	localRoute *Route
	// minScope is the minimum IPv4 scope for a gateway lookup.
	minScope uint8
	// err is set when a reject route or rule ends the lookup.
	err tcpip.Error
}

func newRouteLookup(flow RouteFlow, outputID tcpip.NICID, src, dst netip.Addr, proto tcpip.NetworkProtocolNumber) routeLookup {
	if src.IsValid() {
		flow.Source = src
	}
	v6 := isV6Protocol(proto)
	flow.TOS &= routingTOSMask(v6)
	return routeLookup{flow: flow, outputID: outputID, src: src, dst: dst, v6: v6}
}

// ruleMatches reports whether the rule applies to the lookup.
//
// +checklocksread:s.mu
func (s *Stack) ruleMatches(r *PolicyRule, l *routeLookup) bool {
	return s.ruleConditionsHold(r, l) != r.Invert
}

// +checklocksread:s.mu
func (s *Stack) ruleConditionsHold(r *PolicyRule, l *routeLookup) bool {
	if r.InputName != "" {
		id := l.flow.InputNIC
		if id == 0 && s.loopbackNIC != nil {
			id = s.loopbackNIC.id
		}
		if n, ok := s.nics[id]; !ok || n.Name() != r.InputName {
			return false
		}
	}
	if r.OutputName != "" {
		if n, ok := s.nics[l.outputID]; !ok || n.Name() != r.OutputName {
			return false
		}
	}
	if r.MarkMask != 0 && (l.flow.Mark^r.Mark)&r.MarkMask != 0 {
		return false
	}
	if r.TOS != 0 && r.TOS != l.flow.TOS {
		return false
	}
	if r.SrcLen != 0 && !r.src.Contains(l.flow.Source) {
		return false
	}
	if r.DstLen != 0 && (l.dst.BitLen() == 0 || !r.dst.Contains(l.dst)) {
		return false
	}
	return true
}

// rejectError returns the error that a lookup returns for a route type.
func rejectError(t tcpip.RouteType) tcpip.Error {
	switch t {
	case tcpip.RouteTypeBlackhole:
		return &tcpip.ErrRouteBlackhole{}
	case tcpip.RouteTypeUnreachable:
		return &tcpip.ErrHostUnreachable{}
	case tcpip.RouteTypeProhibit:
		return &tcpip.ErrRouteProhibited{}
	}
	return &tcpip.ErrNetworkUnreachable{}
}

// fibRoutes yields the routes that a lookup may use, in the order of Linux: the
// rules in priority order and, for each rule that applies, the routes of its
// table that contain the destination, longest prefix first. A route that is
// not a unicast route ends the walk of its table. A reject route also stops
// the lookup and leaves its error in l.err.
//
// The caller holds s.mu for reading and s.routeMu for reading.
//
// +checklocksread:s.mu
// +checklocksread:s.routeMu
func (s *Stack) fibRoutes(l *routeLookup) iter.Seq[*tcpip.Route] {
	return func(yield func(*tcpip.Route) bool) {
		rules := s.fibRules.rulesOf(l.v6) // +checklocksforce: the caller of fibRoutes holds s.routeMu
		for i := 0; i < len(rules); i++ {
			r := &rules[i]
			if !s.ruleMatches(r, l) { // +checklocksforce: the caller of fibRoutes holds s.mu
				continue
			}
			switch r.Action {
			case RuleActionToTable:
				if r.Table == tcpip.RouteTableLocal && l.localProto != 0 && int32(l.dst.BitLen()) > r.SuppressPrefixLen {
					l.localRoute = s.findLocalRouteRLocked(l) // +checklocksforce: the caller of fibRoutes holds s.mu
					if l.localRoute != nil {
						return
					}
				}
				// Skip the list scan for tables without explicit routes.
				if !s.tableHasRoutes(r.Table) { // +checklocksforce: the caller of fibRoutes holds s.routeMu
					continue
				}
				if !s.walkTable(r.Table, r.SuppressPrefixLen, l, yield) { // +checklocksforce: the caller of fibRoutes holds s.routeMu
					return
				}
			case RuleActionGoto:
				j := slices.IndexFunc(rules[i+1:], func(t PolicyRule) bool { return t.Priority == r.Goto })
				if j >= 0 {
					i += j // The loop adds 1 to land on the target.
				}
			case RuleActionBlackhole:
				l.err = rejectError(tcpip.RouteTypeBlackhole)
				return
			case RuleActionUnreachable:
				l.err = &tcpip.ErrNetworkUnreachable{}
				return
			case RuleActionProhibit:
				l.err = rejectError(tcpip.RouteTypeProhibit)
				return
			}
		}
	}
}

// walkTable yields the matching routes of one table. It returns false when the
// lookup is over.
//
// +checklocksread:s.routeMu
func (s *Stack) walkTable(table uint32, suppress int32, l *routeLookup, yield func(*tcpip.Route) bool) bool {
	for route := s.routeTable.Front(); route != nil; route = route.Next() {
		if route.TableID() != table || (route.TOS != 0 && route.TOS != l.flow.TOS) {
			continue
		}
		if !route.Destination.IsValid() || route.Destination.Addr().Is6() != l.v6 {
			continue
		}
		if l.dst.BitLen() != 0 && !route.Destination.Contains(l.dst) {
			continue
		}
		if l.minScope != 0 && route.EffectiveScope(route.Gateway.IsValid() && !route.Gateway.IsUnspecified()) < l.minScope {
			continue
		}
		switch t := route.RouteType(); {
		case t == tcpip.RouteTypeThrow:
			if l.dst.BitLen() == 0 {
				continue
			}
			return true
		case t.IsReject():
			if l.dst.BitLen() == 0 {
				continue
			}
			l.err = rejectError(t)
			return false
		}
		if l.flow.BoundNIC != 0 && route.NIC != l.flow.BoundNIC {
			continue
		}
		if suppress >= 0 && int32(route.Destination.Bits()) <= suppress {
			return true
		}
		if !yield(route) {
			return false
		}
	}
	return true
}

// RouteInsert describes how InsertRoute treats an existing route.
type RouteInsert struct {
	// Create allows the call to add a route.
	Create bool
	// Excl fails when a route with the same key exists.
	Excl bool
	// Replace overwrites the first route with the same key.
	Replace bool
	// Append puts a new route after the routes with the same key. Without it
	// the new route goes before them.
	Append bool
}

// RouteInsertResult tells what InsertRoute did.
type RouteInsertResult struct {
	// Added is set when the route is new, Replaced when it overwrote another.
	Added, Replaced bool
	// SameDestination is set when another route to the same destination
	// existed before the call.
	SameDestination bool
}

// sameRouteKey reports whether two routes have the same table, destination,
// type of service, and metric. Linux keeps one route for each key unless the
// client appends.
func sameRouteKey(a, b *tcpip.Route) bool {
	return a.TableID() == b.TableID() && a.Destination == b.Destination && a.TOS == b.TOS && a.Metric == b.Metric
}

// acquireRouteSourceRLocked returns the configured owner of a preferred
// source. A temporary address or a subnet broadcast match is not ownership.
//
// +checklocksread:s.mu
func (s *Stack) acquireRouteSourceRLocked(route *tcpip.Route) (*nic, AddressEndpoint) {
	src := route.SourceHint
	if src.BitLen() != route.Destination.Addr().BitLen() || src.IsMulticast() || src.IsUnspecified() || src == header.IPv4Broadcast {
		return nil, nil
	}
	proto := header.IPv4ProtocolNumber
	if src.Is6() {
		proto = header.IPv6ProtocolNumber
	}
	acquire := func(n *nic) AddressEndpoint {
		if !n.Enabled() {
			return nil
		}
		ep := n.getAddressOrCreateTempInner(proto, src, false /* createTemp */, NeverPrimaryEndpoint)
		if ep != nil && (ep.GetKind() != Permanent || ep.AddressWithPrefix().Addr() != src) {
			ep.DecRef()
			return nil
		}
		return ep
	}
	if n := s.nics[route.NIC]; n != nil {
		if ep := acquire(n); ep != nil {
			return n, ep
		}
	}
	if header.IsV6LinkLocalUnicastAddress(src) {
		return nil, nil
	}
	for id, n := range s.nics {
		if id == route.NIC {
			continue
		}
		if ep := acquire(n); ep != nil {
			return n, ep
		}
	}
	return nil, nil
}

// InsertRoute adds the route like fib_table_insert() of Linux. It returns
// ErrRouteExists for a route that mode.Excl rejects, and ErrRouteNotFound when
// the route is new and mode.Create is not set.
func (s *Stack) InsertRoute(route tcpip.Route, mode RouteInsert) (RouteInsertResult, error) {
	// Keep source validation and insertion together with respect to address removal.
	s.mu.RLock()
	defer s.mu.RUnlock()
	route.Destination = route.Destination.Masked()
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	if route.SourceHint.IsValid() {
		_, ep := s.acquireRouteSourceRLocked(&route)
		if ep == nil {
			return RouteInsertResult{}, errInvalidRouteSource
		}
		ep.DecRef()
	}

	var res RouteInsertResult
	var first *tcpip.Route
	duplicate := false
	for r := s.routeTable.Front(); r != nil; r = r.Next() {
		if r.TableID() != route.TableID() || r.Destination != route.Destination {
			continue
		}
		res.SameDestination = true
		if !sameRouteKey(r, &route) {
			continue
		}
		if first == nil {
			first = r
		}
		duplicate = duplicate || sameRouteNextHop(r, &route)
	}
	if first != nil {
		if mode.Excl {
			return res, ErrRouteExists
		}
		if mode.Replace {
			route.RouteEntry = first.RouteEntry
			*first = route
			s.fib.routesChanged()
			res.Replaced = true
			return res, nil
		}
		if duplicate {
			return res, ErrRouteExists
		}
	}
	if !mode.Create {
		return res, ErrRouteNotFound
	}
	s.insertRouteLocked(&route, !mode.Append)
	res.Added = true
	return res, nil
}

// sameRouteNextHop reports whether two routes with the same key also send
// packets the same way, so that adding the second one changes nothing.
func sameRouteNextHop(a, b *tcpip.Route) bool {
	return a.RouteType() == b.RouteType() && a.NIC == b.NIC && a.Gateway == b.Gateway &&
		a.SourceHint == b.SourceHint && a.Protocol == b.Protocol && a.EffectiveScope(a.Gateway.BitLen() != 0) == b.EffectiveScope(b.Gateway.BitLen() != 0) &&
		a.MTU == b.MTU && a.Flags == b.Flags
}

// insertRouteLocked orders routes by longest prefix, highest TOS, then lowest metric.
// A route that goes first lands before the routes with the same key.
//
// +checklocks:s.routeMu
func (s *Stack) insertRouteLocked(route *tcpip.Route, first bool) {
	s.fib.routesChanged()
	route.Destination = route.Destination.Masked()
	prefix := route.Destination.Bits()
	for n := s.routeTable.Front(); n != nil; n = n.Next() {
		np := n.Destination.Bits()
		switch {
		case np != prefix:
			if np > prefix {
				continue
			}
		case n.TOS != route.TOS:
			if n.TOS > route.TOS {
				continue
			}
		case n.Metric < route.Metric || (n.Metric == route.Metric && !first):
			continue
		}
		s.routeTable.InsertBefore(n, route)
		return
	}
	s.routeTable.PushBack(route)
}

// RouteMatch selects the route that DeleteRoute removes. A field that the
// client left out matches every route, as in fib_table_delete() of Linux.
type RouteMatch struct {
	Table       uint32
	Destination netip.Prefix
	TOS         uint8
	Metric      uint32
	Type        tcpip.RouteType
	// Scope is matched unless HasScope is false.
	Scope    uint8
	HasScope bool
	Protocol uint8
	// Gateway and NIC are matched when set.
	Gateway netip.Addr
	NIC     tcpip.NICID
	// PrefSrc is matched when set.
	PrefSrc netip.Addr
}

// DeleteRoute removes the first route that matches and returns it.
func (s *Stack) DeleteRoute(m RouteMatch) (tcpip.Route, bool) {
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	s.fib.routesChanged()
	for r := s.routeTable.Front(); r != nil; r = r.Next() {
		if !m.matches(r) {
			continue
		}
		removed := *r
		s.routeTable.Remove(r)
		return removed, true
	}
	return tcpip.Route{}, false
}

func (m *RouteMatch) matches(r *tcpip.Route) bool {
	switch {
	case r.TableID() != m.Table,
		r.Destination != m.Destination.Masked(),
		r.TOS != m.TOS,
		m.Metric != 0 && r.Metric != m.Metric,
		m.Type != 0 && r.RouteType() != m.Type,
		m.HasScope && r.EffectiveScope(r.Gateway.BitLen() != 0) != m.Scope,
		m.Protocol != 0 && r.Protocol != m.Protocol,
		m.Gateway.BitLen() != 0 && m.Gateway != r.Gateway,
		m.NIC != 0 && m.NIC != r.NIC,
		m.PrefSrc.BitLen() != 0 && m.PrefSrc != r.SourceHint:
		return false
	}
	return true
}

// FindRouteForConnect selects a route for an active connection. An unbound
// IPv4 socket first selects its source, then applies policy to that source.
func (s *Stack) FindRouteForConnect(flow RouteFlow, id tcpip.NICID, localAddr, remoteAddr netip.Addr, netProto tcpip.NetworkProtocolNumber, multicastLoop bool) (*Route, tcpip.Error) {
	r, err := s.FindRouteFlow(flow, id, localAddr, remoteAddr, netProto, multicastLoop)
	if err != nil || netProto != header.IPv4ProtocolNumber || localAddr.IsValid() {
		return r, err
	}

	// The default rules and rules without a source prefix cannot change
	// their decision when the selected source becomes known.
	s.routeMu.RLock()
	hasSourceRule := slices.ContainsFunc(s.fibRules.rules4, func(rule PolicyRule) bool { return rule.SrcLen != 0 })
	s.routeMu.RUnlock()
	if !hasSourceRule {
		return r, nil
	}
	localAddr = r.LocalAddress()
	r.Release()
	return s.FindRouteFlow(flow, id, localAddr, remoteAddr, netProto, multicastLoop)
}

// LookupGateway finds the output device for a route's next hop. IPv4
// checks a non-main target table first; IPv6 also checks the main table
// directly. A miss in that table falls back to the routing rules.
func (s *Stack) LookupGateway(route *tcpip.Route) (tcpip.NICID, tcpip.Error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.routeMu.RLock()
	defer s.routeMu.RUnlock()

	l := routeLookup{
		flow:     RouteFlow{BoundNIC: route.NIC},
		outputID: route.NIC,
		dst:      route.Gateway,
		v6:       route.Gateway.Is6(),
	}
	if !l.v6 {
		const linkScope = 253
		l.minScope = max(linkScope, route.EffectiveScope(true)+1)
	}

	var id tcpip.NICID
	takeDirect := func(r *tcpip.Route) bool {
		if !r.Gateway.IsValid() || r.Gateway.IsUnspecified() {
			id = r.NIC
		}
		return false
	}
	if table := route.TableID(); l.v6 || table != tcpip.RouteTableMain {
		s.walkTable(table, -1, &l, takeDirect)
		if id != 0 {
			return id, nil
		}
		l.err = nil
	}
	s.fibRoutes(&l)(takeDirect)
	switch {
	case id != 0:
		return id, nil
	case l.v6:
		return 0, &tcpip.ErrHostUnreachable{}
	case l.err != nil:
		return 0, l.err
	default:
		return 0, &tcpip.ErrNetworkUnreachable{}
	}
}

// LookupRoute returns the route that the rules and the tables select for the
// flow, without a NIC or an address check. It returns the error of a reject
// route or rule when one ends the lookup, and a network unreachable error when
// no route matches. outputNIC and src stay unset when the caller has no values.
func (s *Stack) LookupRoute(flow RouteFlow, outputNIC tcpip.NICID, src, dst netip.Addr, proto tcpip.NetworkProtocolNumber) (tcpip.Route, tcpip.Error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lookupRouteRLocked(flow, outputNIC, src, dst, proto)
}

// +checklocksread:s.mu
func (s *Stack) lookupRouteRLocked(flow RouteFlow, outputNIC tcpip.NICID, src, dst netip.Addr, proto tcpip.NetworkProtocolNumber) (tcpip.Route, tcpip.Error) {
	outputNIC, err := flow.outputNIC(outputNIC)
	if err != nil {
		return tcpip.Route{}, err
	}
	s.routeMu.RLock()
	defer s.routeMu.RUnlock()

	l := newRouteLookup(flow, outputNIC, src, dst, proto)
	for route := range s.fibRoutes(&l) {
		if outputNIC != 0 && route.NIC != outputNIC {
			continue
		}
		if nic, ok := s.nics[route.NIC]; !ok || !nic.Enabled() { // +checklocksforce: the loop body runs with s.mu held
			continue
		}
		return *route, nil
	}
	if l.err != nil {
		return tcpip.Route{}, l.err
	}
	return tcpip.Route{}, &tcpip.ErrNetworkUnreachable{}
}
