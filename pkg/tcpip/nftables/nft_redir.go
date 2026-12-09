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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// redirOp corresponds to the NFT_REDIR expression for local destination NAT.
type redirOp struct {
	// Index of the source register for the minimum port in the register set.
	sregProtoMinIdx int8
	// Index of the source register for the maximum port in the register set.
	sregProtoMaxIdx int8
	// Flags for the NAT operation.
	flags uint32
}

// newRedirOp creates a new redirect operation.
func newRedirOp(sregProtoMin, sregProtoMax int, flags uint32) (*redirOp, *syserr.AnnotatedError) {
	rd := &redirOp{flags: flags}
	var err *syserr.AnnotatedError
	if rd.sregProtoMinIdx, rd.sregProtoMaxIdx, err = parseProtoRegIndices(sregProtoMin, sregProtoMax); err != nil {
		return nil, err
	}
	return rd, nil
}

// evaluate implements operation.evaluate.
func (rd *redirOp) evaluate(regs *registerSet, evalCtx opEvalCtx) {
	pkt := evalCtx.pkt
	if pkt.NetworkProtocolNumber != header.IPv4ProtocolNumber && pkt.NetworkProtocolNumber != header.IPv6ProtocolNumber {
		return
	}
	if evalCtx.hook != stack.NFOutput && evalCtx.hook != stack.NFPrerouting {
		return
	}
	var ports stack.PortOrIdentRange
	var changePort bool
	if (rd.flags & linux.NF_NAT_RANGE_PROTO_SPECIFIED) != 0 {
		ports, changePort = evalProtoRange(regs, rd.sregProtoMinIdx, rd.sregProtoMaxIdx)
		if !changePort {
			ports = stack.PortOrIdentRange{Start: 0, Size: 1}
			changePort = true
		}
	}
	if !pkt.ConfigureRedirect(ports, evalCtx.hook, evalCtx.nftState.stack, changePort) {
		regs.verdict.Code = VC(linux.NF_DROP)
		return
	}
	regs.verdict.Code = VC(linux.NF_ACCEPT)
}

// GetExprName implements operation.GetExprName.
func (rd *redirOp) GetExprName() string {
	return OpTypeRedir.String()
}

// deepCopy implements operation.deepCopy.
func (rd *redirOp) deepCopy() operation {
	opCopy := *rd
	return &opCopy
}

// updateReferences implements operation.updateReferences.
func (rd *redirOp) updateReferences(table *Table, sourceTable *Table, sourceOp operation) {}

// destroy implements operation.destroy.
func (rd *redirOp) destroy() {}

// Dump implements operation.Dump.
func (rd *redirOp) Dump() ([]byte, *syserr.AnnotatedError) {
	msg := &nlmsg.Message{}
	if rd.sregProtoMinIdx >= 0 {
		msg.PutAttr(linux.NFTA_REDIR_REG_PROTO_MIN, formatRegIdxForDump(int(rd.sregProtoMinIdx)))
		msg.PutAttr(linux.NFTA_REDIR_REG_PROTO_MAX, formatRegIdxForDump(int(rd.sregProtoMaxIdx)))
	}
	if rd.flags != 0 {
		msg.PutAttr(linux.NFTA_REDIR_FLAGS, nlmsg.PutU32(rd.flags))
	}
	return msg.Buffer(), nil
}

// checkCompatibility ensures the redirect operation is used in a valid chain.
func (rd *redirOp) checkCompatibility(cCtx *opCompatCtx) *syserr.AnnotatedError {
	chain := cCtx.chain
	if !chain.IsBaseChain() {
		return nil
	}
	hook := chain.baseChainInfo.Hook
	if hook != stack.NFPrerouting && hook != stack.NFOutput {
		return syserr.NewAnnotatedError(syserr.ErrNotSupported, "redir expression is only valid in prerouting and output hooks")
	}
	if chain.baseChainInfo.BcType != BaseChainTypeNat {
		return syserr.NewAnnotatedError(syserr.ErrNotSupported, "redir expression is only valid in NAT chains")
	}
	return nil
}

var redirAttrPolicy = []NlaPolicy{
	linux.NFTA_REDIR_REG_PROTO_MIN: {nlaType: linux.NLA_BE32},
	linux.NFTA_REDIR_REG_PROTO_MAX: {nlaType: linux.NLA_BE32},
	linux.NFTA_REDIR_FLAGS:         {nlaType: linux.NLA_BE32, validator: AttrMaskValidator[uint32](linux.NF_NAT_RANGE_MASK)},
}

// initRedirOp initializes a redirect operation from the given expression info.
func initRedirOp(tab *Table, exprInfo ExprInfo) (*redirOp, *syserr.AnnotatedError) {
	switch tab.GetAddressFamily() {
	case stack.IP, stack.IP6, stack.Inet:
	default:
		return nil, syserr.NewAnnotatedError(syserr.ErrNoFileOrDir, "redir expression is only valid in IPv4, IPv6, and Inet tables")
	}

	attrs, err := NfParseWithOpts(exprInfo.ExprData, &NfParseOpts{
		Policy: redirAttrPolicy,
	})
	if err != nil {
		return nil, err
	}

	var flags uint32
	sregProtoMin, sregProtoMax, ok := parseProtoRegAttrs(attrs, linux.NFTA_REDIR_REG_PROTO_MIN, linux.NFTA_REDIR_REG_PROTO_MAX)
	if ok {
		flags |= linux.NF_NAT_RANGE_PROTO_SPECIFIED
	}
	if f, hasFlags := AttrNetToHost[uint32](linux.NFTA_REDIR_FLAGS, attrs); hasFlags {
		flags = f
	}

	return newRedirOp(sregProtoMin, sregProtoMax, flags)
}
