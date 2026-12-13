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

package netfilter

import (
	"encoding/binary"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/netstack"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	nfulnlPacket = iota
	nfulnlConfig
)

const (
	_ = iota
	nfulaConfigCommand
	nfulaConfigMode
	nfulaConfigBufferSize
	nfulaConfigTimeout
	nfulaConfigThreshold
	nfulaConfigFlags
	nfulaConfigCount
)

const (
	_ = iota
	nfulnlBind
	nfulnlUnbind
	nfulnlPFBind
	nfulnlPFUnbind
)

const (
	nfulnlCopyNone = iota
	nfulnlCopyMeta
	nfulnlCopyPacket
)

const (
	nfulnlSeq = 1 << iota
	nfulnlSeqGlobal
	nfulnlConntrack
)

const (
	nfulnlFlagMask      = nfulnlSeq | nfulnlSeqGlobal | nfulnlConntrack
	nfulnlPacketType    = linux.NFNL_SUBSYS_ULOG << 8
	nfulnlDoneSize      = linux.NetlinkMessageHeaderSize + linux.SizeOfNetfilterGenMsg
	nfulnlMaxRange      = 1<<16 - 1 - linux.NetlinkAttrHeaderSize
	nfulnlDefaultBuffer = 3776 // NLMSG_GOODSIZE for the Linux 4 KiB-page x86-64 skb layout.
	nfulnlMaxBuffer     = 128 << 10
	nfulnlMaxPending    = 4 << 20
	nfulnlErrNotSupp    = 524 // Linux internal ENOTSUPP, not EOPNOTSUPP.
)

type ulogConfig [nfulaConfigCount][]byte

func parseULogConfig(view nlmsg.AttrsView) (ulogConfig, *syserr.Error) {
	var attrs ulogConfig
	minimum := [nfulaConfigCount]int{0, 1, 6, 4, 4, 4, 2}
	for len(view) >= linux.NetlinkAttrHeaderSize {
		var hdr linux.NetlinkAttrHeader
		hdr.UnmarshalUnsafe(view[:linux.NetlinkAttrHeaderSize])
		length := int(hdr.Length)
		if length < linux.NetlinkAttrHeaderSize || length > len(view) {
			break
		}
		typ := hdr.Type & linux.NLA_TYPE_MASK
		if typ > 0 && typ < nfulaConfigCount {
			value := view[linux.NetlinkAttrHeaderSize:length]
			if len(value) < minimum[typ] {
				return attrs, syserr.ErrRange
			}
			if typ == nfulaConfigFlags && binary.BigEndian.Uint16(value)&^nfulnlFlagMask != 0 {
				return attrs, syserr.ErrInvalidArgument
			}
			attrs[typ] = value
		}
		// nla_parse_deprecated ignores trailing bytes, including missing padding.
		view = view[min(len(view), nlmsg.AttrSize(length-linux.NetlinkAttrHeaderSize)):]
	}
	return attrs, nil
}

func hasULogRequest(buf []byte) bool {
	for len(buf) != 0 {
		msg, rest, ok := nlmsg.ParseMessage(buf)
		if !ok {
			break
		}
		hdr := msg.Header()
		if hdr.NetFilterSubsysID() == linux.NFNL_SUBSYS_ULOG {
			return true
		}
		if hdr.Type == linux.NFNL_MSG_BATCH_BEGIN {
			var gen linux.NetFilterGenMsg
			if _, ok := msg.GetData(&gen); ok && nlmsg.NetToHostU16(gen.ResourceID) == linux.NFNL_SUBSYS_ULOG {
				return true
			}
		}
		buf = rest
	}
	return false
}

func processULog(s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	file := s.FileCredentials()
	hdr := msg.Header()
	var gen linux.NetFilterGenMsg
	view, ok := msg.GetData(&gen)
	if !ok || hdr.Flags&linux.NLM_F_REQUEST == 0 {
		return nil
	}
	switch hdr.NetFilterMsgType() {
	case nfulnlPacket:
		netlink.DumpWireErrorMessage(hdr, ms, nfulnlErrNotSupp)
		return nil
	case nfulnlConfig:
	default:
		return syserr.ErrInvalidArgument
	}
	attrs, err := parseULogConfig(view)
	if err != nil {
		return err
	}
	st := s.Stack().(*netstack.Stack).Stack
	r, ok := st.PacketLogger().(*ulogRegistry)
	if !ok {
		r = st.InstallPacketLogger(newULogRegistry(st.Clock(), s.NetworkNamespace())).(*ulogRegistry)
	}
	return r.configure(s, file.UserNamespace, hdr, ms, gen, attrs)
}

// ulogRegistry serializes ownership, batches, and callback transitions under
// mu. It only enters the synchronous receive queue, never socket mu or dump
// locks.
type ulogRegistry struct {
	mu                    sync.Mutex
	clock                 tcpip.Clock
	netns                 *inet.Namespace
	send                  func(*netlink.Socket, []byte)
	groups                map[uint16]*ulogGroup
	owners                map[*netlink.Socket]map[uint16]*ulogGroup
	pendingCapacity       int
	globalSeq             uint32
	defaultLoggerFamilies uint16
}

type ulogGroup struct {
	owner      *netlink.Socket
	userNS     *auth.UserNamespace
	mode       byte
	number     uint16
	copyRange  uint32
	threshold  uint32
	timeout    time.Duration
	bufferSize int
	flags      uint16
	seq        uint32
	batch      []byte
	records    uint32
	timer      tcpip.Timer
	// armed also covers an expired timer whose callback has not acquired r.mu.
	armed     bool
	paused    bool
	deadline  tcpip.MonotonicTime
	remaining time.Duration
}

func newULogRegistry(clock tcpip.Clock, netns *inet.Namespace) *ulogRegistry {
	return &ulogRegistry{
		clock:  clock,
		netns:  netns,
		send:   (*netlink.Socket).SendKernelDatagram,
		groups: make(map[uint16]*ulogGroup),
		owners: make(map[*netlink.Socket]map[uint16]*ulogGroup),
	}
}

// NFLogSelectedFamilies implements inet.NFLogInventory.
func (r *ulogRegistry) NFLogSelectedFamilies() uint16 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.defaultLoggerFamilies
}

func (r *ulogRegistry) configure(owner *netlink.Socket, userNS *auth.UserNamespace, hdr linux.NetlinkMessageHeader, ms *nlmsg.MessageSet, gen linux.NetFilterGenMsg, attrs ulogConfig) *syserr.Error {
	r.mu.Lock()
	defer r.mu.Unlock()

	command := attrs[nfulaConfigCommand]
	if len(command) != 0 {
		switch command[0] {
		case nfulnlPFBind:
			if gen.Family >= inet.NFLogFamilyCount {
				return syserr.ErrInvalidArgument
			}
			r.defaultLoggerFamilies |= 1 << gen.Family
			return nil
		case nfulnlPFUnbind:
			if gen.Family < inet.NFLogFamilyCount {
				r.defaultLoggerFamilies &^= 1 << gen.Family
			}
			return nil
		}
	}

	group := nlmsg.NetToHostU16(gen.ResourceID)
	g := r.groups[group]
	if g != nil && g.owner != owner {
		return syserr.ErrNotPermitted
	}
	if len(command) != 0 {
		switch command[0] {
		case nfulnlBind:
			if g != nil {
				return syserr.ErrBusy
			}
			g = &ulogGroup{
				owner: owner, userNS: userNS, mode: nfulnlCopyPacket, number: group,
				copyRange: nfulnlMaxRange, threshold: 100, timeout: time.Second,
				bufferSize: nfulnlDefaultBuffer,
			}
			r.groups[group] = g
			if r.owners[owner] == nil {
				r.owners[owner] = make(map[uint16]*ulogGroup)
			}
			r.owners[owner][group] = g
		case nfulnlUnbind:
			if g == nil {
				return syserr.ErrNoDevice
			}
			r.remove(group, g)
			return nil
		default:
			netlink.DumpWireErrorMessage(hdr, ms, nfulnlErrNotSupp)
			return nil
		}
	}
	if g == nil {
		return syserr.ErrNoDevice
	}
	g.apply(attrs)
	return nil
}

func (g *ulogGroup) apply(attrs ulogConfig) {
	if mode := attrs[nfulaConfigMode]; mode != nil {
		switch mode[4] {
		case nfulnlCopyNone, nfulnlCopyMeta:
			g.mode, g.copyRange = mode[4], 0
		case nfulnlCopyPacket:
			g.mode, g.copyRange = mode[4], binary.BigEndian.Uint32(mode[:4])
			if g.copyRange == 0 || g.copyRange > nfulnlMaxRange {
				g.copyRange = nfulnlMaxRange
			}
		}
	}
	if v := attrs[nfulaConfigBufferSize]; v != nil {
		n := binary.BigEndian.Uint32(v)
		if n >= nfulnlDefaultBuffer && n <= nfulnlMaxBuffer {
			g.bufferSize = int(n)
		}
	}
	if v := attrs[nfulaConfigTimeout]; v != nil {
		g.timeout = time.Duration(binary.BigEndian.Uint32(v)) * (time.Second / 100)
	}
	if v := attrs[nfulaConfigThreshold]; v != nil {
		g.threshold = binary.BigEndian.Uint32(v)
	}
	if v := attrs[nfulaConfigFlags]; v != nil {
		g.flags = binary.BigEndian.Uint16(v)
	}
}

// ReleaseSocket implements the netlink protocol release hook for owner. It
// drops every ulog group registered to owner, flushing any pending batch and
// stopping its timer before the socket is torn down.
func (p *Protocol) ReleaseSocket(owner *netlink.Socket) {
	if r, ok := owner.Stack().(*netstack.Stack).Stack.PacketLogger().(*ulogRegistry); ok {
		r.mu.Lock()
		for group, g := range r.owners[owner] {
			r.remove(group, g)
		}
		r.mu.Unlock()
	}
}

// PauseSocketForSave returns completed datagrams for the checkpoint, not
// subscriptions. Their backing buffers stay frozen until the source resumes.
func (p *Protocol) PauseSocketForSave(owner *netlink.Socket) ([][]byte, func()) {
	r, ok := owner.Stack().(*netstack.Stack).Stack.PacketLogger().(*ulogRegistry)
	if !ok {
		return nil, nil
	}
	return r.pause(owner)
}

func (r *ulogRegistry) pause(owner *netlink.Socket) ([][]byte, func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	groups := r.owners[owner]
	if len(groups) == 0 {
		return nil, nil
	}
	var pending [][]byte
	for _, g := range groups {
		g.paused = true
		if len(g.batch) != 0 {
			g.remaining = max(0, g.deadline.Sub(r.clock.NowMonotonic()))
			r.stop(g)
			pending = append(pending, g.datagram())
		}
	}
	return pending, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		for group, g := range r.owners[owner] {
			g.paused = false
			if len(g.batch) != 0 {
				g.deadline = r.clock.NowMonotonic().Add(g.remaining)
				r.arm(group, g, g.remaining)
			}
		}
	}
}

func (r *ulogRegistry) remove(group uint16, g *ulogGroup) {
	delete(r.groups, group)
	groups := r.owners[g.owner]
	delete(groups, group)
	if len(groups) == 0 {
		delete(r.owners, g.owner)
	}
	r.flush(g)
}

func (r *ulogRegistry) arm(group uint16, g *ulogGroup, d time.Duration) {
	if g.armed {
		return
	}
	g.armed = true
	if g.timer == nil {
		g.timer = r.clock.AfterFunc(d, func() { r.expire(group, g) })
		return
	}
	g.timer.Reset(d)
}

func (r *ulogRegistry) stop(g *ulogGroup) {
	if g.armed && g.timer.Stop() {
		g.armed = false
	}
}

func (r *ulogRegistry) expire(group uint16, g *ulogGroup) {
	r.mu.Lock()
	defer r.mu.Unlock()
	g.armed = false
	if r.groups[group] != g || g.paused || len(g.batch) == 0 {
		return
	}
	if left := g.deadline.Sub(r.clock.NowMonotonic()); left > 0 {
		r.arm(group, g, left)
		return
	}
	r.flush(g)
}

func (g *ulogGroup) datagram() []byte {
	data := g.batch
	if g.records > 1 {
		start := len(data)
		data = data[:start+nfulnlDoneSize]
		done := linux.NetlinkMessageHeader{Length: nfulnlDoneSize, Type: linux.NLMSG_DONE}
		done.MarshalUnsafe(data[start:])
		gen := linux.NetFilterGenMsg{ResourceID: nlmsg.HostToNetU16(g.number)}
		gen.MarshalUnsafe(data[start+linux.NetlinkMessageHeaderSize:])
	}
	return data[:len(data):len(data)]
}

func (r *ulogRegistry) flush(g *ulogGroup) {
	r.stop(g)
	if len(g.batch) != 0 && !g.paused {
		r.send(g.owner, g.datagram())
	}
	r.pendingCapacity -= cap(g.batch)
	g.batch = nil
	g.records = 0
}

func (r *ulogRegistry) LogPacket(pkt *stack.PacketBuffer, ctx stack.TargetContext, rule *stack.PacketLogRule) {
	r.mu.Lock()
	defer r.mu.Unlock()
	g := r.groups[rule.Group]
	if g == nil || g.paused {
		return
	}
	var storage [512]byte
	m := nlmsg.NewMessageIn(storage[:], linux.NetlinkMessageHeader{Type: nfulnlPacketType})
	r.putPacketMetadata(&m, g, pkt, ctx, rule)
	size := 0
	if g.mode == nfulnlCopyPacket {
		copyRange := g.copyRange
		if rule.LimitPayload {
			copyRange = min(copyRange, rule.CopyLength)
		}
		size = min(int(copyRange), pkt.NetworkPacketSize())
	}
	// Metadata is aligned; reserve room for a terminator even on the first record.
	need := len(m.Buffer()) + nfulnlDoneSize
	if size > 0 {
		need += nlmsg.AttrSize(size)
	}
	if need > nfulnlMaxBuffer {
		return
	}
	if cap(g.batch)-len(g.batch) < need {
		r.flush(g)
		capacity := max(g.bufferSize, need)
		if int64(r.pendingCapacity+capacity) > nfulnlMaxPending-r.netns.RestoredNetlinkBytes.Load() {
			return
		}
		g.batch = make([]byte, 0, capacity)
		r.pendingCapacity += capacity
	}
	batch, payload, ok := m.AppendWithAttr(g.batch, nfulaPayload, size)
	if !ok {
		return
	}
	if size != 0 {
		pkt.CopyNetworkPacket(payload)
	}
	g.batch = batch
	if g.flags&nfulnlSeq != 0 {
		g.seq++
	}
	if g.flags&nfulnlSeqGlobal != 0 {
		r.globalSeq++
	}
	g.records++
	threshold := g.threshold
	if rule.Threshold != 0 {
		threshold = min(threshold, uint32(rule.Threshold))
	}
	if g.records >= threshold {
		r.flush(g)
		return
	}
	if g.records == 1 {
		g.deadline = r.clock.NowMonotonic().Add(g.timeout)
		r.arm(rule.Group, g, g.timeout)
	}
}
