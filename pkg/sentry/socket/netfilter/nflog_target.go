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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	nflogTargetName = "NFLOG"
	nflogTargetSize = linux.SizeOfXTEntryTarget + 80 // XT_ALIGN(sizeof(xt_nflog_info))
	nflogCopyLength = 1
)

func init() {
	registerTargetMaker(nflogTargetMaker{header.IPv4ProtocolNumber})
	registerTargetMaker(nflogTargetMaker{header.IPv6ProtocolNumber})
}

// +stateify savable
type nflogTarget struct {
	rule            stack.PacketLogRule
	networkProtocol tcpip.NetworkProtocolNumber
	padding         uint16
}

func (t *nflogTarget) id() targetID {
	return targetID{name: nflogTargetName, networkProtocol: t.networkProtocol}
}

func (t *nflogTarget) Action(pkt *stack.PacketBuffer, ctx stack.TargetContext) (stack.RuleVerdict, int) {
	if logger := ctx.PacketLogger(); logger != nil {
		logger.LogPacket(pkt, ctx, &t.rule)
	}
	return stack.RuleContinue, 0
}

type nflogTargetMaker struct {
	networkProtocol tcpip.NetworkProtocolNumber
}

func (m nflogTargetMaker) id() targetID {
	return targetID{name: nflogTargetName, networkProtocol: m.networkProtocol}
}

func (nflogTargetMaker) marshal(target target) []byte {
	t := target.(*nflogTarget)
	b := make([]byte, nflogTargetSize)
	xt := linux.XTEntryTarget{TargetSize: nflogTargetSize}
	copy(xt.Name[:], nflogTargetName)
	xt.MarshalUnsafe(b)
	info := b[linux.SizeOfXTEntryTarget:]
	hostarch.ByteOrder.PutUint32(info[0:4], t.rule.CopyLength)
	hostarch.ByteOrder.PutUint16(info[4:6], t.rule.Group)
	hostarch.ByteOrder.PutUint16(info[6:8], t.rule.Threshold)
	if t.rule.LimitPayload {
		hostarch.ByteOrder.PutUint16(info[8:10], nflogCopyLength)
	}
	hostarch.ByteOrder.PutUint16(info[10:12], t.padding)
	copy(info[12:76], t.rule.Prefix[:])
	return b
}

func (m nflogTargetMaker) unmarshal(b []byte, _ stack.IPHeaderFilter) (target, *syserr.Error) {
	if len(b) != nflogTargetSize {
		return nil, syserr.ErrInvalidArgument
	}
	info := b[linux.SizeOfXTEntryTarget:]
	flags := hostarch.ByteOrder.Uint16(info[8:10])
	if flags&^nflogCopyLength != 0 || info[75] != 0 {
		return nil, syserr.ErrInvalidArgument
	}
	t := &nflogTarget{
		networkProtocol: m.networkProtocol,
		padding:         hostarch.ByteOrder.Uint16(info[10:12]),
		rule: stack.PacketLogRule{
			CopyLength:   hostarch.ByteOrder.Uint32(info[0:4]),
			Group:        hostarch.ByteOrder.Uint16(info[4:6]),
			Threshold:    hostarch.ByteOrder.Uint16(info[6:8]),
			LimitPayload: flags&nflogCopyLength != 0,
		},
	}
	copy(t.rule.Prefix[:], info[12:76])
	return t, nil
}
