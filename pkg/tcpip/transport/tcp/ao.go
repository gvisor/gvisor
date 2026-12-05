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

package tcp

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"slices"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// This file has the TCP Authentication Option (RFC 5925) with the algorithms
// of RFC 5926. It uses the same places in the endpoint as the TCP MD5 option,
// which is in auth.go.
//
// The traffic keys of a connection depend on the initial sequence numbers of
// both ends, and so on the state of the handshake.

const (
	aoDefaultMACLen = 12

	// aoMaxMACLen is the longest MAC for which the option fits in a SYN
	// beside the MSS, window scale, SACK-permitted and timestamp options.
	aoMaxMACLen = 16

	// aoBufLen is the length of the sequence number extension, the IPv6
	// pseudo-header and the longest TCP header.
	aoBufLen = 4 + authPseudoHeaderMaxLen + header.TCPHeaderMaximumSize
)

// subnetsOverlap reports whether an address can be in both a and b.
func subnetsOverlap(a, b tcpip.Subnet) bool {
	return a.Contains(b.ID()) || b.Contains(a.ID())
}

// aoKey is a TCP-AO master key tuple, per RFC 5925 section 3.1. It is
// immutable.
//
// +stateify savable
type aoKey struct {
	subnet         tcpip.Subnet
	sendID, recvID uint8
	alg            tcpip.TCPAOAlgorithm
	macLen         int
	excludeOptions bool

	// key is the key of the KDF: the master key, or for AES-128-CMAC the key
	// that RFC 5926 section 3.1.1.2 derives from it.
	key []byte
}

// equal reports whether k and o are the same master key tuple.
func (k *aoKey) equal(o *aoKey) bool {
	return k == o || (k.subnet == o.subnet && k.sendID == o.sendID && k.recvID == o.recvID && k.alg == o.alg &&
		k.macLen == o.macLen && k.excludeOptions == o.excludeOptions && bytes.Equal(k.key, o.key))
}

// optionLen returns the length of the TCP-AO option of the key, with its
// padding.
func (k *aoKey) optionLen() int {
	return (header.TCPOptionAOMinimumLength + k.macLen + 3) &^ 3
}

// newMAC returns the MAC of the algorithm of k, with the given key.
func (k *aoKey) newMAC(key []byte) hash.Hash {
	if k.alg == tcpip.TCPAOAES128CMAC {
		return newCMAC(key)
	}
	return hmac.New(sha1.New, key)
}

// trafficKey derives the traffic key for the segments from src to dst, per
// RFC 5926 section 3.1.1. sisn and disn are the initial sequence numbers of
// src and dst.
func (k *aoKey) trafficKey(src, dst tcpip.Address, srcPort, dstPort uint16, sisn, disn seqnum.Value) []byte {
	kdf := k.newMAC(k.key)
	b := make([]byte, 0, 1+6+2*header.IPv6AddressSize+2+2+4+4+2)
	b = append(b, 1)
	b = append(b, "TCP-AO"...)
	b = append(b, src.AsSlice()...)
	b = append(b, dst.AsSlice()...)
	b = binary.BigEndian.AppendUint16(b, srcPort)
	b = binary.BigEndian.AppendUint16(b, dstPort)
	b = binary.BigEndian.AppendUint32(b, uint32(sisn))
	b = binary.BigEndian.AppendUint32(b, uint32(disn))
	b = binary.BigEndian.AppendUint16(b, uint16(kdf.Size()*8))
	kdf.Write(b)
	return kdf.Sum(nil)
}

// trafficMAC returns the MAC that has the traffic key for the segments from
// src to dst.
func (k *aoKey) trafficMAC(src, dst tcpip.Address, srcPort, dstPort uint16, sisn, disn seqnum.Value) hash.Hash {
	return k.newMAC(k.trafficKey(src, dst, srcPort, dstPort, sisn, disn))
}

// mac returns the TCP-AO MAC of a segment, per RFC 5925 section 5.1. m has
// the traffic key. hdr is the TCP header with its options, and the MAC of the
// segment is at hdr[macOff:]. b is working memory, and the next use of b
// overwrites the MAC that mac returns.
func (k *aoKey) mac(m hash.Hash, sne uint32, src, dst tcpip.Address, hdr header.TCP, macOff int, payload stack.PacketData, b *[aoBufLen]byte) []byte {
	m.Reset()
	binary.BigEndian.PutUint32(b[:], sne)
	n := 4 + putAuthPseudoHeader(b[4:], src, dst, len(hdr)+payload.Size())
	// The MAC covers the TCP header with a checksum and a MAC of zero. Of
	// the options, it covers all, or only the TCP-AO option.
	h := header.TCP(b[n:])
	if k.excludeOptions {
		n += copy(b[n:], hdr[:header.TCPMinimumSize])
		n += copy(b[n:], hdr[macOff-header.TCPOptionAOMinimumLength:macOff+k.macLen])
		clear(b[n-k.macLen : n])
	} else {
		n += copy(b[n:], hdr)
		clear(h[macOff : macOff+k.macLen])
	}
	h.SetChecksum(0)
	m.Write(b[:n])
	payload.ReadTo(m, true /* peek */)
	return m.Sum(b[:0])[:k.macLen]
}

// aoFor returns the TCP-AO keys for peer.
func (k *authKeys) aoFor(peer tcpip.Address) []*aoKey {
	if k == nil {
		return nil
	}
	peer = authAddress(peer)
	var keys []*aoKey
	for _, c := range k.ao {
		if c.subnet.Contains(peer) {
			keys = append(keys, c)
		}
	}
	return keys
}

func aoKeyBySendID(keys []*aoKey, id uint8) *aoKey {
	for _, k := range keys {
		if k.sendID == id {
			return k
		}
	}
	return nil
}

func aoKeyByRecvID(keys []*aoKey, id uint8) *aoKey {
	for _, k := range keys {
		if k.recvID == id {
			return k
		}
	}
	return nil
}

// sneState is a sequence number with its sequence number extension, per RFC
// 5925 section 6.2.
//
// +stateify savable
type sneState struct {
	sne uint32
	seq seqnum.Value
}

// advance moves the state to seq, which is not before the sequence number of
// the state.
func (s *sneState) advance(seq seqnum.Value) {
	if seq < s.seq {
		s.sne++
	}
	s.seq = seq
}

// of returns the extension of seq, which is within 2^31 of the sequence
// number of the state.
func (s sneState) of(seq seqnum.Value) uint32 {
	if seq.LessThan(s.seq) {
		if seq > s.seq {
			return s.sne - 1
		}
	} else if seq < s.seq {
		return s.sne + 1
	}
	return s.sne
}

// aoSigner signs a segment with a TCP-AO key.
type aoSigner struct {
	key *aoKey
	// mac has the traffic key.
	mac        hash.Hash
	rNextKeyID uint8
	// sne gives the sequence number extension of the segment.
	sne sneState
	buf [aoBufLen]byte
}

// optionLen implements segmentSigner.optionLen.
func (a *aoSigner) optionLen() int {
	return a.key.optionLen()
}

// encode implements segmentSigner.encode.
func (a *aoSigner) encode(b []byte) {
	l := header.TCPOptionAOMinimumLength + a.key.macLen
	b[0], b[1], b[2], b[3] = header.TCPOptionAO, uint8(l), a.key.sendID, a.rNextKeyID
	header.AddTCPOptionPadding(b, l)
}

// sign implements segmentSigner.sign.
func (a *aoSigner) sign(src, dst tcpip.Address, hdr header.TCP, payload stack.PacketData) {
	sne := a.sne.of(seqnum.Value(hdr.SequenceNumber()))
	copy(hdr[authDigestOffset:], a.key.mac(a.mac, sne, src, dst, hdr, authDigestOffset, payload, &a.buf))
}

// aoAvoidZeroChecksum changes a segment that auth signed and whose checksum
// is zero, if auth signs with TCP-AO. It reports whether it changed the
// segment, which then has a checksum field of zero and a new MAC.
//
// A receiver can take a checksum field of zero to mean that the segment has
// no checksum, and then it does not accept the MAC. A retransmission of the
// segment has the same checksum. The change is one that has no effect on
// the connection: a SYN has a window that is smaller by one, and another
// segment has the PSH flag changed.
func aoAvoidZeroChecksum(auth segmentSigner, src, dst tcpip.Address, hdr header.TCP, payload stack.PacketData) bool {
	if _, ok := auth.(*aoSigner); !ok {
		return false
	}
	if hdr.Flags().Contains(header.TCPFlagSyn) && hdr.WindowSize() != 0 {
		hdr.SetWindowSize(hdr.WindowSize() - 1)
	} else {
		hdr.SetFlags(uint8(hdr.Flags() ^ header.TCPFlagPsh))
	}
	auth.sign(src, dst, hdr, payload)
	return true
}

// aoOption is the TCP-AO option of a received segment.
type aoOption struct {
	keyID, rNextKeyID uint8
	// macOff is the offset of the MAC in the TCP header, and macLen its
	// length.
	macOff, macLen int
}

// aoOptionOf returns the TCP-AO option of s and the TCP header of s. It
// returns false if s has no TCP-AO option, or has options that are not valid.
func aoOptionOf(s *segment) (aoOption, header.TCP, bool) {
	opt, ok := header.ParseTCPAuthOption(s.options)
	if !ok || opt.Kind != header.TCPOptionAO {
		return aoOption{}, nil, false
	}
	hdr := s.tcpHeader()
	off := header.TCPMinimumSize + opt.Offset
	return aoOption{
		keyID:      hdr[off+2],
		rNextKeyID: hdr[off+3],
		macOff:     off + header.TCPOptionAOMinimumLength,
		macLen:     opt.Length - header.TCPOptionAOMinimumLength,
	}, hdr, true
}

// valid reports whether the received segment s has the MAC that k gives it.
// m has the traffic key, and sne is the sequence number extension of s.
func (o aoOption) valid(k *aoKey, m hash.Hash, sne uint32, s *segment, hdr header.TCP, b *[aoBufLen]byte) bool {
	if o.macLen != k.macLen {
		return false
	}
	want := k.mac(m, sne, s.id.RemoteAddress, s.id.LocalAddress, hdr, o.macOff, s.pkt.Data(), b)
	return subtle.ConstantTimeCompare(want, hdr[o.macOff:][:o.macLen]) == 1
}

// aoConn is the TCP-AO state of a connection, per RFC 5925 section 4.
//
// +stateify savable
type aoConn struct {
	// keys has the keys for the peer.
	keys []*aoKey

	// current is the key for the segments that the endpoint sends. rnext is
	// the key that the endpoint asks the peer to send with.
	current, rnext *aoKey

	// iss and irs are the initial sequence numbers. snd follows the oldest
	// unacknowledged sequence number, and rcv the next sequence number to
	// receive. They are valid when Endpoint.aoEstablished is true.
	iss, irs seqnum.Value
	snd, rcv sneState

	// maxOptionLen is the option space that the maximum payload size of the
	// connection leaves for the option.
	maxOptionLen int

	// send and recv have the MACs with the traffic keys of the established
	// connection, for the keys that the connection has used.
	send map[*aoKey]hash.Hash `state:"nosave"`
	recv map[*aoKey]hash.Hash `state:"nosave"`

	// signer signs the segment that the endpoint sends, and rcvBuf is the
	// working memory for the MAC of a received segment.
	signer aoSigner       `state:"nosave"`
	rcvBuf [aoBufLen]byte `state:"nosave"`
}

// newAOConn returns the state of a connection to a peer with the given keys,
// or nil if there are none. The connection starts with the first key.
func newAOConn(keys []*aoKey) *aoConn {
	if len(keys) == 0 {
		return nil
	}
	ao := &aoConn{keys: keys, current: keys[0], rnext: keys[0]}
	for _, k := range keys {
		ao.maxOptionLen = max(ao.maxOptionLen, k.optionLen())
	}
	return ao
}

// aoSelectKeysLocked selects the keys of a connection that the peer opened
// with the SYN s. The endpoint sends with the key that s asks for, and asks
// for the key that the peer sent s with.
//
// +checklocks:e.mu
func (e *Endpoint) aoSelectKeysLocked(s *segment) {
	ao := e.ao
	if ao == nil {
		return
	}
	o, _, ok := aoOptionOf(s)
	if !ok {
		return
	}
	if k := aoKeyBySendID(ao.keys, o.rNextKeyID); k != nil {
		ao.current = k
	}
	if k := aoKeyByRecvID(ao.keys, o.keyID); k != nil {
		ao.rnext = k
	}
}

// aoKeysChangedLocked reports whether the connection, whose handshake is in
// progress, has other keys than a listening endpoint that has keys for the
// peer now wants. The connection keeps its keys while the listening endpoint
// has them: a key that the listening endpoint got later is for the
// connections that start later.
//
// +checklocks:e.mu
func (e *Endpoint) aoKeysChangedLocked(keys []*aoKey) bool {
	if e.ao == nil {
		return len(keys) != 0
	}
	for _, k := range e.ao.keys {
		if !slices.ContainsFunc(keys, k.equal) {
			return true
		}
	}
	return false
}

// aoEstablishLocked records the initial sequence numbers of the connection
// when the handshake completes. It has no effect on a connection without
// TCP-AO.
//
// +checklocks:e.mu
func (e *Endpoint) aoEstablishLocked(iss, irs seqnum.Value) {
	ao := e.ao
	if ao == nil {
		return
	}
	ao.iss, ao.irs = iss, irs
	ao.snd = sneState{seq: iss}
	ao.rcv = sneState{seq: irs}
	e.aoEstablished.Store(true)
}

// aoTrafficMACLocked returns the MAC that has the traffic key of k for the
// segments that the established connection sends, or for the segments that
// it receives.
//
// +checklocks:e.mu
func (e *Endpoint) aoTrafficMACLocked(k *aoKey, send bool) hash.Hash {
	ao := e.ao
	macs := &ao.recv
	if send {
		macs = &ao.send
	}
	if m := (*macs)[k]; m != nil {
		return m
	}
	if *macs == nil {
		*macs = make(map[*aoKey]hash.Hash, len(ao.keys))
	}
	id := e.TransportEndpointInfo.ID
	var m hash.Hash
	if send {
		m = k.trafficMAC(id.LocalAddress, id.RemoteAddress, id.LocalPort, id.RemotePort, ao.iss, ao.irs)
	} else {
		m = k.trafficMAC(id.RemoteAddress, id.LocalAddress, id.RemotePort, id.LocalPort, ao.irs, ao.iss)
	}
	(*macs)[k] = m
	return m
}

// aoSignerLocked returns the signer for the next segment that the endpoint
// sends.
//
// Preconditions: e.ao is not nil.
//
// +checklocks:e.mu
func (e *Endpoint) aoSignerLocked() *aoSigner {
	ao := e.ao
	a := &ao.signer
	a.key, a.rNextKeyID = ao.current, ao.rnext.recvID
	if e.aoEstablished.Load() {
		ao.snd.advance(e.snd.SndUna)
		a.mac, a.sne = e.aoTrafficMACLocked(ao.current, true /* send */), ao.snd
		return a
	}
	// Per RFC 5925 section 5.2, the traffic key of a SYN has zero for the
	// initial sequence number of the peer. So has the key of any segment
	// that the endpoint sends before it has that number.
	var iss, irs seqnum.Value
	if h := e.h; h != nil {
		iss = h.iss
		if h.flags.Contains(header.TCPFlagAck) {
			irs = h.ackNum - 1
		}
	}
	id := e.TransportEndpointInfo.ID
	a.mac = ao.current.trafficMAC(id.LocalAddress, id.RemoteAddress, id.LocalPort, id.RemotePort, iss, irs)
	a.sne = sneState{seq: iss}
	return a
}

// aoAcceptsLocked reports whether the endpoint accepts a received segment.
// It counts a segment that the endpoint does not accept. If the endpoint
// accepts the segment, it sends from then on with the key that the segment
// asks for.
//
// Preconditions:
// * e.ao is not nil.
// * The endpoint is not listening.
//
// +checklocks:e.mu
func (e *Endpoint) aoAcceptsLocked(s *segment) bool {
	ao := e.ao
	o, hdr, ok := aoOptionOf(s)
	if !ok {
		e.stack.Stats().TCP.AORequired.Increment()
		return false
	}
	k := aoKeyByRecvID(ao.keys, o.keyID)
	if k == nil {
		e.stack.Stats().TCP.AOKeyNotFound.Increment()
		return false
	}

	id := e.TransportEndpointInfo.ID
	established := e.aoEstablished.Load()
	synOnly := s.flags.Contains(header.TCPFlagSyn) && !s.flags.Contains(header.TCPFlagAck)
	var (
		m   hash.Hash
		sne uint32
	)
	switch {
	case synOnly:
		m = k.trafficMAC(id.RemoteAddress, id.LocalAddress, id.RemotePort, id.LocalPort, s.sequenceNumber, 0)
	case established:
		ao.rcv.advance(e.rcv.RcvNxt)
		m, sne = e.aoTrafficMACLocked(k, false /* send */), ao.rcv.of(s.sequenceNumber)
	default:
		// The handshake is in progress.
		var iss, irs seqnum.Value
		if h := e.h; h != nil {
			iss = h.iss
			switch {
			case h.state != handshakeSynSent:
				irs = h.ackNum - 1
			case s.flags.Intersects(header.TCPFlagSyn | header.TCPFlagRst):
				// A SYN-ACK has the initial sequence number of the
				// peer. A reset that answers the SYN has a sequence
				// number of zero.
				irs = s.sequenceNumber
			}
		}
		m = k.trafficMAC(id.RemoteAddress, id.LocalAddress, id.RemotePort, id.LocalPort, irs, iss)
		sne = sneState{seq: irs}.of(s.sequenceNumber)
	}
	if !o.valid(k, m, sne, s, hdr, &ao.rcvBuf) {
		e.stack.Stats().TCP.AOBad.Increment()
		return false
	}

	// Per RFC 5925 section 7.5, the peer selects the key that the endpoint
	// sends with. A SYN and a segment that is not new do not: another party
	// can send again a SYN of the peer, and the old segments of the
	// connection.
	if established && !synOnly && o.rNextKeyID != ao.current.sendID && !s.sequenceNumber.LessThan(e.rcv.RcvNxt) && !s.ackNumber.LessThan(e.snd.SndUna) {
		if k := aoKeyBySendID(ao.keys, o.rNextKeyID); k != nil {
			ao.current = k
		}
	}
	return true
}

// listenAOAccepts reports whether a listening endpoint accepts a received
// segment. It counts a SYN that the endpoint does not accept. keys has the
// keys for the peer.
//
// Preconditions: keys is not empty.
func (e *Endpoint) listenAOAccepts(keys []*aoKey, s *segment) bool {
	// Only a SYN has the initial sequence number that its traffic key is
	// derived from. Another segment is of a connection that the endpoint
	// does not have, and cannot be checked.
	if s.flags&(header.TCPFlagSyn|header.TCPFlagAck|header.TCPFlagRst) != header.TCPFlagSyn {
		return false
	}
	o, hdr, ok := aoOptionOf(s)
	if !ok {
		e.stack.Stats().TCP.AORequired.Increment()
		return false
	}
	k := aoKeyByRecvID(keys, o.keyID)
	// The endpoint sends the SYN-ACK with the key that the SYN asks for.
	if k == nil || aoKeyBySendID(keys, o.rNextKeyID) == nil {
		e.stack.Stats().TCP.AOKeyNotFound.Increment()
		return false
	}
	m := k.trafficMAC(s.id.RemoteAddress, s.id.LocalAddress, s.id.RemotePort, s.id.LocalPort, s.sequenceNumber, 0)
	var b [aoBufLen]byte
	if !o.valid(k, m, 0 /* sne */, s, hdr, &b) {
		e.stack.Stats().TCP.AOBad.Increment()
		return false
	}
	return true
}

// aoIgnoresError reports whether the endpoint ignores an ICMP error, and
// counts the error if so: per RFC 5925 section 7.8, an established TCP-AO
// connection ignores the ICMPv4 errors of type 3 with codes 2 to 4, and the
// ICMPv6 error of type 1 with code 4.
func (e *Endpoint) aoIgnoresError(kind stack.TransportErrorKind, netProto tcpip.NetworkProtocolNumber) bool {
	if !e.aoEstablished.Load() {
		return false
	}
	switch kind {
	case stack.DestinationPortUnreachableTransportError, stack.DestinationProtoUnreachableTransportError:
	case stack.PacketTooBigTransportError:
		if netProto != header.IPv4ProtocolNumber {
			return false
		}
	default:
		return false
	}
	e.stack.Stats().TCP.AODroppedICMP.Increment()
	return true
}

// newAOKey returns the key that o describes, or nil if o is not valid.
func newAOKey(o *tcpip.TCPAOAddKeyOption) *aoKey {
	subnet, ok := authSubnet(o.Prefix)
	k := &aoKey{
		subnet:         subnet,
		sendID:         o.SendID,
		recvID:         o.RecvID,
		alg:            o.Algorithm,
		macLen:         o.MACLen,
		excludeOptions: o.ExcludeOptions,
		key:            slices.Clone(o.Key),
	}
	if k.macLen == 0 {
		k.macLen = aoDefaultMACLen
	}
	switch {
	case !ok, len(k.key) == 0, len(k.key) > tcpip.TCPAOMaxKeyLen, k.macLen < 4, k.macLen > aoMaxMACLen:
		return nil
	case k.alg == tcpip.TCPAOAES128CMAC:
		if len(k.key) != aes.BlockSize {
			h := newCMAC(make([]byte, aes.BlockSize))
			h.Write(k.key)
			k.key = h.Sum(nil)
		}
	case k.alg != tcpip.TCPAOHMACSHA1:
		return nil
	}
	return k
}

// addAOKey implements SetSockOpt for tcpip.TCPAOAddKeyOption.
//
// +checklocksexclude:e.segmentQueue.mu
// +checklocksexclude:e.pendingProcessingMu
func (e *Endpoint) addAOKey(o *tcpip.TCPAOAddKeyOption) tcpip.Error {
	k := newAOKey(o)
	if k == nil {
		return &tcpip.ErrInvalidOptionValue{}
	}

	e.LockUser()
	defer e.UnlockUser()
	keys := e.authKeys.Load().clone()
	// A peer has one kind of key: per RFC 5925 section 8, a connection
	// does not use both options.
	if slices.ContainsFunc(keys.md5, func(m md5SigKey) bool { return subnetsOverlap(m.subnet, k.subnet) }) {
		return &tcpip.ErrInvalidOptionValue{}
	}
	if slices.ContainsFunc(keys.ao, func(c *aoKey) bool {
		return subnetsOverlap(c.subnet, k.subnet) && (c.sendID == k.sendID || c.recvID == k.recvID)
	}) {
		return &tcpip.ErrDuplicateAddress{}
	}
	if ao := e.ao; ao != nil {
		// A connection that uses TCP-AO takes another key for its peer, if
		// the option of the key fits the maximum payload size of the
		// connection.
		if !k.subnet.Contains(authAddress(e.TransportEndpointInfo.ID.RemoteAddress)) || k.optionLen() > ao.maxOptionLen {
			return &tcpip.ErrInvalidOptionValue{}
		}
		ao.keys = append(slices.Clone(ao.keys), k)
	} else if !e.authSettableLocked() {
		return &tcpip.ErrInvalidEndpointState{}
	}
	keys.ao = append(keys.ao, k)
	e.authKeys.Store(keys)
	return nil
}

// delAOKey implements SetSockOpt for tcpip.TCPAODelKeyOption.
//
// +checklocksexclude:e.segmentQueue.mu
// +checklocksexclude:e.pendingProcessingMu
func (e *Endpoint) delAOKey(o *tcpip.TCPAODelKeyOption) tcpip.Error {
	subnet, ok := authSubnet(o.Prefix)
	if !ok {
		return &tcpip.ErrInvalidOptionValue{}
	}
	e.LockUser()
	defer e.UnlockUser()
	keys := e.authKeys.Load().clone()
	i := slices.IndexFunc(keys.ao, func(k *aoKey) bool {
		return k.subnet == subnet && k.sendID == o.SendID && k.recvID == o.RecvID
	})
	if i < 0 {
		return &tcpip.ErrNoSuchFile{}
	}
	k := keys.ao[i]
	if ao := e.ao; ao != nil {
		if k == ao.current || k == ao.rnext {
			return &tcpip.ErrEndpointBusy{}
		}
		ao.keys = slices.DeleteFunc(slices.Clone(ao.keys), func(c *aoKey) bool { return c == k })
		delete(ao.send, k)
		delete(ao.recv, k)
	} else if !e.authSettableLocked() {
		return &tcpip.ErrInvalidEndpointState{}
	}
	keys.ao = slices.Delete(keys.ao, i, i+1)
	e.authKeys.Store(keys)
	return nil
}

// setAORNextKey implements SetSockOpt for tcpip.TCPAORNextKeyOption.
//
// +checklocksexclude:e.segmentQueue.mu
// +checklocksexclude:e.pendingProcessingMu
func (e *Endpoint) setAORNextKey(recvID uint8) tcpip.Error {
	e.LockUser()
	defer e.UnlockUser()
	if e.ao == nil {
		return &tcpip.ErrInvalidEndpointState{}
	}
	k := aoKeyByRecvID(e.ao.keys, recvID)
	if k == nil {
		return &tcpip.ErrNoSuchFile{}
	}
	e.ao.rnext = k
	return nil
}

// aoKeyIDs implements GetSockOpt for tcpip.TCPAOCurrentKeyOption and
// tcpip.TCPAORNextKeyOption: it returns the SendID of the key that the
// connection sends with, and the RecvID of the key that it asks the peer to
// send with.
//
// +checklocksexclude:e.segmentQueue.mu
// +checklocksexclude:e.pendingProcessingMu
func (e *Endpoint) aoKeyIDs() (current, rnext uint8, err tcpip.Error) {
	e.LockUser()
	defer e.UnlockUser()
	if e.ao == nil {
		return 0, 0, &tcpip.ErrInvalidEndpointState{}
	}
	return e.ao.current.sendID, e.ao.rnext.recvID, nil
}
