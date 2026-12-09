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

package nftables

import (
	"math"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// masqOp corresponds to the NFT_MASQ expression.
type masqOp struct {
	// Index of the source register for the minimum protocol in the register set.
	sregProtoMinIdx int8
	// Index of the source register for the maximum protocol in the register set.
	sregProtoMaxIdx int8
	// Flags for the NAT operation.
	flags uint32
}

// newMasqOp creates a new masquerade operation.
func newMasqOp(sregProtoMin, sregProtoMax int, flags uint32) (*masqOp, *syserr.AnnotatedError) {
	masq := &masqOp{
		flags: flags,
	}
	var err *syserr.AnnotatedError
	if masq.sregProtoMinIdx, masq.sregProtoMaxIdx, err = parseProtoRegIndices(sregProtoMin, sregProtoMax); err != nil {
		return nil, err
	}
	return masq, nil
}

// targetPortRangeForTCPAndUDP returns the default port range for TCP/UDP masquerade.
// TODO: b/486197011 - Unify this function with
// the iptables_targets.go:targetPortRangeForTCPAndUDP.
func targetPortRangeForTCPAndUDP(originalSrcPort uint16) stack.PortOrIdentRange {
	switch {
	case originalSrcPort < 512:
		return stack.PortOrIdentRange{Start: 1, Size: 511}
	case originalSrcPort < 1024:
		return stack.PortOrIdentRange{Start: 600, Size: 1023}
	default:
		return stack.PortOrIdentRange{Start: 1024, Size: math.MaxUint16 - 1023}
	}
}

// evaluate implements operation.evaluate.
// Ref: net/netfilter/nft_masq.c:nft_masq_eval()
func (m *masqOp) evaluate(regs *registerSet, evalCtx opEvalCtx) {
	pkt := evalCtx.pkt
	ports, changePort := evalProtoRange(regs, m.sregProtoMinIdx, m.sregProtoMaxIdx)
	if !changePort {
		// Fallback to default port range handling if not specified.
		switch pkt.TransportProtocolNumber {
		case header.UDPProtocolNumber:
			ports = targetPortRangeForTCPAndUDP(header.UDP(pkt.TransportHeader().Slice()).SourcePort())
		case header.TCPProtocolNumber:
			ports = targetPortRangeForTCPAndUDP(header.TCP(pkt.TransportHeader().Slice()).SourcePort())
		case header.ICMPv4ProtocolNumber, header.ICMPv6ProtocolNumber:
			ports = stack.PortOrIdentRange{Start: 0, Size: math.MaxUint16 + 1}
		}
		// We want to change port to the selected range even if not specified in expr.
		changePort = true
	}

	// Configure NAT for the packet to change the source address.
	if !pkt.ConfigureMasquerade(ports, evalCtx.route, evalCtx.outNICID, evalCtx.nftState.stack, changePort) {
		regs.verdict.Code = VC(linux.NF_DROP)
		return
	}

	regs.verdict.Code = VC(linux.NF_ACCEPT)
}

// GetExprName implements operation.GetExprName.
func (m *masqOp) GetExprName() string {
	return OpTypeMasq.String()
}

// deepCopy implements operation.deepCopy.
func (m *masqOp) deepCopy() operation {
	opCopy := *m
	return &opCopy
}

// updateReferences implements operation.updateReferences.
func (m *masqOp) updateReferences(table *Table, sourceTable *Table, sourceOp operation) {}

// destroy implements operation.destroy.
func (m *masqOp) destroy() {}

// Dump implements operation.Dump.
func (m *masqOp) Dump() ([]byte, *syserr.AnnotatedError) {
	msg := &nlmsg.Message{}
	if m.flags != 0 {
		msg.PutAttr(linux.NFTA_MASQ_FLAGS, nlmsg.PutU32(m.flags))
	}
	if m.sregProtoMinIdx >= 0 {
		msg.PutAttr(linux.NFTA_MASQ_REG_PROTO_MIN, formatRegIdxForDump(int(m.sregProtoMinIdx)))
		msg.PutAttr(linux.NFTA_MASQ_REG_PROTO_MAX, formatRegIdxForDump(int(m.sregProtoMaxIdx)))
	}
	return msg.Buffer(), nil
}

// checkCompatibility ensures that the masquerade operation is used in a valid chain.
// Ref: net/netfilter/nft_masq.c:nft_masq_validate()
func (m *masqOp) checkCompatibility(cCtx *opCompatCtx) *syserr.AnnotatedError {
	chain := cCtx.chain
	if !chain.IsBaseChain() {
		return nil
	}
	if chain.baseChainInfo.Hook != stack.NFPostrouting {
		return syserr.NewAnnotatedError(syserr.ErrNotSupported, "masq expression is only valid in postrouting hook")
	}
	if chain.baseChainInfo.BcType != BaseChainTypeNat {
		return syserr.NewAnnotatedError(syserr.ErrNotSupported, "masq expression is only valid in NAT chains")
	}
	return nil
}

// Ref: net/netfilter/nft_masq.c:nft_masq_policy
var masqAttrPolicy = []NlaPolicy{
	linux.NFTA_MASQ_FLAGS:         {nlaType: linux.NLA_BE32, validator: AttrMaskValidator[uint32](linux.NF_NAT_RANGE_MASK)},
	linux.NFTA_MASQ_REG_PROTO_MIN: {nlaType: linux.NLA_BE32, validator: AttrMaxValidator[uint32](255)},
	linux.NFTA_MASQ_REG_PROTO_MAX: {nlaType: linux.NLA_BE32, validator: AttrMaxValidator[uint32](255)},
}

// initMasqOp initializes a masquerade operation from the given expression information.
// Ref: net/netfilter/nft_masq.c:nft_masq_init()
func initMasqOp(tab *Table, exprInfo ExprInfo) (*masqOp, *syserr.AnnotatedError) {
	attrs, err := NfParseWithOpts(exprInfo.ExprData, &NfParseOpts{
		Policy: masqAttrPolicy,
	})
	if err != nil {
		return nil, err
	}

	// Use flag value as `0` if not set; so the err can be ignored here.
	flags, _ := AttrNetToHost[uint32](linux.NFTA_MASQ_FLAGS, attrs)
	sregProtoMin, sregProtoMax, _ := parseProtoRegAttrs(attrs, linux.NFTA_MASQ_REG_PROTO_MIN, linux.NFTA_MASQ_REG_PROTO_MAX)

	return newMasqOp(sregProtoMin, sregProtoMax, flags)
}
