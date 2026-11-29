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
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"slices"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// This file has the TCP MD5 Signature option (RFC 2385).
//
// ao.go has the TCP Authentication Option (RFC 5925), which uses the same
// places in the endpoint.
//
// buildTCPHdr signs a segment. An endpoint checks the signature of a received
// segment when it takes the segment from its segment queue, because the check
// uses state that the lock of the endpoint protects.
//
// An endpoint that has no key for a peer sends and receives the segments of
// that peer as an endpoint without keys does.

const (
	// md5OptionLen is the length of the TCP MD5 option with its padding.
	md5OptionLen = 20

	// authDigestOffset is the offset of the digest in the TCP header of a
	// segment that buildTCPHdr signs. The option is the first option, and
	// the digest is 4 bytes into the option with its padding.
	authDigestOffset = header.TCPMinimumSize + 4

	// authPseudoHeaderMaxLen is the length of the IPv6 pseudo-header.
	authPseudoHeaderMaxLen = 2*header.IPv6AddressSize + 8
)

// authAddress returns addr as the key lookup uses it: an IPv4-mapped IPv6
// address is its IPv4 address.
func authAddress(addr tcpip.Address) tcpip.Address {
	if a4 := addr.To4(); a4.Len() != 0 {
		return a4
	}
	return addr
}

// authSubnet returns the subnet of the peers that a key for p applies to. It
// returns false if p is not the prefix of an IP address.
func authSubnet(p tcpip.AddressWithPrefix) (tcpip.Subnet, bool) {
	p.Address = authAddress(p.Address)
	if p.Address.Len() == 0 || p.PrefixLen < 0 || p.PrefixLen > p.Address.BitLen() {
		return tcpip.Subnet{}, false
	}
	return p.Subnet(), true
}

// md5SigKey is a TCP MD5 key for the peers in a subnet.
//
// +stateify savable
type md5SigKey struct {
	subnet tcpip.Subnet
	key    []byte
}

// authKeys has the keys that socket options set on an endpoint. It is
// immutable after the endpoint stores it.
//
// +stateify savable
type authKeys struct {
	md5 []md5SigKey
	ao  []*aoKey
}

func (k *authKeys) clone() *authKeys {
	if k == nil {
		return &authKeys{}
	}
	return &authKeys{md5: slices.Clone(k.md5), ao: slices.Clone(k.ao)}
}

// md5For returns the TCP MD5 key for peer: the key with the longest prefix
// that contains it. It returns nil if there is none.
func (k *authKeys) md5For(peer tcpip.Address) []byte {
	if k == nil {
		return nil
	}
	peer = authAddress(peer)
	var best *md5SigKey
	for i := range k.md5 {
		if c := &k.md5[i]; c.subnet.Contains(peer) && (best == nil || c.subnet.Prefix() > best.subnet.Prefix()) {
			best = c
		}
	}
	if best == nil {
		return nil
	}
	return best.key
}

// putAuthPseudoHeader writes the pseudo-header that a signature covers to b,
// and returns its length. length is the length of the TCP header and payload.
func putAuthPseudoHeader(b []byte, src, dst tcpip.Address, length int) int {
	n := copy(b, src.AsSlice())
	n += copy(b[n:], dst.AsSlice())
	if src.Len() == header.IPv4AddressSize {
		b[n], b[n+1] = 0, uint8(header.TCPProtocolNumber)
		binary.BigEndian.PutUint16(b[n+2:], uint16(length))
		return n + 4
	}
	binary.BigEndian.PutUint32(b[n:], uint32(length))
	b[n+4], b[n+5], b[n+6], b[n+7] = 0, 0, 0, uint8(header.TCPProtocolNumber)
	return n + 8
}

// segmentSigner signs a segment to send. The option of the signature is the
// first option of the segment.
type segmentSigner interface {
	// optionLen returns the length of the option with its padding.
	optionLen() int

	// encode writes the option, without the digest, to the first optionLen
	// bytes of b.
	encode(b []byte)

	// sign writes the digest to the option in hdr, the TCP header of the
	// segment with its options.
	sign(src, dst tcpip.Address, hdr header.TCP, payload stack.PacketData)
}

// md5Signer computes TCP MD5 signatures with a key. A connection has one for
// the segments that it sends and receives.
//
// +stateify savable
type md5Signer struct {
	key []byte

	// h and buf are the working memory of signature. h is nil until the
	// first signature.
	h   hash.Hash                                            `state:"nosave"`
	buf [authPseudoHeaderMaxLen + header.TCPMinimumSize]byte `state:"nosave"`
}

// signature returns the TCP MD5 signature of a segment, per RFC 2385 section
// 2.0. hdr is the TCP header with its options. The next call overwrites the
// signature that signature returns.
func (m *md5Signer) signature(src, dst tcpip.Address, hdr header.TCP, payload stack.PacketData) []byte {
	if m.h == nil {
		m.h = md5.New()
	}
	m.h.Reset()
	// The signature covers the TCP header without its options, and with a
	// checksum of zero.
	b := m.buf[:]
	n := putAuthPseudoHeader(b, src, dst, len(hdr)+payload.Size())
	fixed := header.TCP(b[n:][:header.TCPMinimumSize])
	copy(fixed, hdr)
	fixed.SetChecksum(0)
	m.h.Write(b[:n+len(fixed)])
	payload.ReadTo(m.h, true /* peek */)
	m.h.Write(m.key)
	return m.h.Sum(b[:0])
}

// optionLen implements segmentSigner.optionLen.
func (*md5Signer) optionLen() int {
	return md5OptionLen
}

// encode implements segmentSigner.encode.
func (*md5Signer) encode(b []byte) {
	b[0], b[1], b[2], b[3] = header.TCPOptionNOP, header.TCPOptionNOP, header.TCPOptionMD5, header.TCPOptionMD5Length
}

// sign implements segmentSigner.sign.
func (m *md5Signer) sign(src, dst tcpip.Address, hdr header.TCP, payload stack.PacketData) {
	copy(hdr[authDigestOffset:], m.signature(src, dst, hdr, payload))
}

// verify reports whether the received segment s has a TCP MD5 option, and
// whether the option has the signature of s. Options that are not valid have
// no TCP MD5 option.
func (m *md5Signer) verify(s *segment) (found, valid bool) {
	opt, ok := header.ParseTCPAuthOption(s.options)
	if !ok || opt.Kind != header.TCPOptionMD5 {
		return false, false
	}
	hdr := s.tcpHeader()
	want := m.signature(s.id.RemoteAddress, s.id.LocalAddress, hdr, s.pkt.Data())
	got := hdr[header.TCPMinimumSize+opt.Offset+2:][:md5.Size]
	return true, subtle.ConstantTimeCompare(want, got) == 1
}

// md5Accepts reports whether the endpoint accepts s from a peer for which it
// has the key of m. It counts a segment that the endpoint does not accept.
func (e *Endpoint) md5Accepts(m *md5Signer, s *segment) bool {
	found, valid := m.verify(s)
	switch {
	case !found:
		e.stack.Stats().TCP.MD5NotFound.Increment()
	case !valid:
		e.stack.Stats().TCP.MD5Failure.Increment()
	}
	return valid
}

// signedLocked reports whether the segments of the connection have
// signatures.
//
// +checklocks:e.mu
func (e *Endpoint) signedLocked() bool {
	return e.md5 != nil || e.ao != nil
}

// authOptionLenLocked returns the option space that the signatures of the
// connection use.
//
// +checklocks:e.mu
func (e *Endpoint) authOptionLenLocked() int {
	if e.md5 != nil {
		return md5OptionLen
	}
	if e.ao != nil {
		return e.ao.maxOptionLen
	}
	return 0
}

// setConnAuthLocked selects the keys of a new connection: the keys that the
// endpoint has for the peer.
//
// +checklocks:e.mu
func (e *Endpoint) setConnAuthLocked() {
	keys := e.authKeys.Load()
	peer := e.TransportEndpointInfo.ID.RemoteAddress
	e.md5 = nil
	if key := keys.md5For(peer); key != nil {
		e.md5 = &md5Signer{key: key}
	}
	e.ao = newAOConn(keys.aoFor(peer))
	e.aoEstablished.Store(false)
}

// sendAuthLocked returns the signer for the next segment that the endpoint
// sends, or nil if the connection has no signatures.
//
// +checklocks:e.mu
func (e *Endpoint) sendAuthLocked() segmentSigner {
	if e.md5 != nil {
		return e.md5
	}
	if e.ao != nil {
		return e.aoSignerLocked()
	}
	return nil
}

// segmentAuthenticLocked reports whether the endpoint accepts the signature
// of a received segment, or its absence.
//
// Preconditions: The endpoint is not listening.
//
// +checklocks:e.mu
func (e *Endpoint) segmentAuthenticLocked(s *segment) bool {
	return !e.signedLocked() || e.signatureValidLocked(s)
}

// signatureValidLocked reports whether the endpoint accepts the signature of
// a received segment.
//
// Preconditions: The connection of the endpoint has signatures.
//
// +checklocks:e.mu
func (e *Endpoint) signatureValidLocked(s *segment) bool {
	if e.md5 != nil {
		return e.md5Accepts(e.md5, s)
	}
	return e.aoAcceptsLocked(s)
}

// listenerAuthChangedLocked reports whether the listening endpoint of the
// handshake has other keys for the peer than it had when it received the SYN.
// The listening endpoint checked the SYN with the keys of that time, and the
// connection has them.
//
// +checklocks:h.ep.mu
func (h *handshake) listenerAuthChangedLocked() bool {
	if h.listenEP == nil {
		return false
	}
	keys := h.listenEP.authKeys.Load()
	if keys == h.ep.authKeys.Load() {
		return false
	}
	peer := h.ep.TransportEndpointInfo.ID.RemoteAddress
	var key []byte
	if h.ep.md5 != nil {
		key = h.ep.md5.key
	}
	if !bytes.Equal(keys.md5For(peer), key) {
		return true
	}
	return h.ep.aoKeysChangedLocked(keys.aoFor(peer))
}

// checkListenAuth reports whether the listening endpoint has a key for the
// peer of s, and whether it accepts the signature of s, or its absence.
func (e *Endpoint) checkListenAuth(s *segment) (signed, ok bool) {
	keys := e.authKeys.Load()
	if keys == nil {
		return false, true
	}
	peer := s.id.RemoteAddress
	if key := keys.md5For(peer); key != nil {
		return true, e.md5Accepts(&md5Signer{key: key}, s)
	}
	if aoKeys := keys.aoFor(peer); len(aoKeys) != 0 {
		return true, e.listenAOAccepts(aoKeys, s)
	}
	return false, true
}

// resetSigner returns the signer for a reset that answers s when s belongs to
// no connection, and reports whether to send the reset. keys has the keys of
// the endpoint that answers, and can be nil.
func resetSigner(keys *authKeys, s *segment) (segmentSigner, bool) {
	peer := s.id.RemoteAddress
	if key := keys.md5For(peer); key != nil {
		// The peer ignores a reset that has no signature. Answer only a
		// segment that has the signature that the reset will have: a
		// segment that the peer did not send gets no signed answer.
		m := &md5Signer{key: key}
		if _, valid := m.verify(s); !valid {
			return nil, false
		}
		return m, true
	}
	if len(keys.aoFor(peer)) != 0 {
		// Only a connection has the traffic keys to sign a reset that a
		// TCP-AO peer accepts, per RFC 5925 section 7.7.
		return nil, false
	}
	return nil, true
}

// authSettableLocked reports whether the endpoint is in a state in which
// socket options set the keys of the connections that start later.
//
// +checklocks:e.mu
func (e *Endpoint) authSettableLocked() bool {
	switch e.EndpointState() {
	case StateInitial, StateBound, StateListen:
		return true
	}
	return false
}

// setMD5Sig implements SetSockOpt for tcpip.TCPMD5SigOption.
//
// +checklocksexclude:e.segmentQueue.mu
// +checklocksexclude:e.pendingProcessingMu
func (e *Endpoint) setMD5Sig(o *tcpip.TCPMD5SigOption) tcpip.Error {
	subnet, ok := authSubnet(o.Prefix)
	if !ok || len(o.Key) > tcpip.TCPMD5SigMaxKeyLen {
		return &tcpip.ErrInvalidOptionValue{}
	}
	e.LockUser()
	defer e.UnlockUser()
	if !e.authSettableLocked() {
		return &tcpip.ErrInvalidEndpointState{}
	}
	keys := e.authKeys.Load().clone()
	had := len(keys.md5)
	keys.md5 = slices.DeleteFunc(keys.md5, func(k md5SigKey) bool { return k.subnet == subnet })
	if len(o.Key) == 0 {
		if len(keys.md5) == had {
			return &tcpip.ErrNoSuchFile{}
		}
	} else {
		// A peer has one kind of key: per RFC 5925 section 8, a connection
		// does not use both options.
		if slices.ContainsFunc(keys.ao, func(k *aoKey) bool { return subnetsOverlap(k.subnet, subnet) }) {
			return &tcpip.ErrInvalidOptionValue{}
		}
		keys.md5 = append(keys.md5, md5SigKey{subnet: subnet, key: slices.Clone(o.Key)})
	}
	e.authKeys.Store(keys)
	return nil
}
