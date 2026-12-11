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

package route

import (
	"encoding/binary"
	"net/netip"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// struct ndmsg, flags and attributes from include/uapi/linux/neighbour.h.
const (
	ndMsgSize   = 12
	ntfProxy    = 1 << 3
	ndaDst      = 1
	ndaIfindex  = 8
	ndaMaster   = 9
	ndaProtocol = 12
	ndaFlagsExt = 15
)

func processProxyNeighbor(st *stack.Stack, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	b := msg.Buffer()[linux.NetlinkMessageHeaderSize:]
	if len(b) < ndMsgSize {
		return syserr.ErrInvalidArgument
	}
	if b[10]&ntfProxy == 0 {
		return syserr.ErrNotSupported
	}
	attrs, ok := nlmsg.AttrsView(b[ndMsgSize:]).Parse()
	if !ok {
		return syserr.ErrInvalidArgument
	}
	hdr := msg.Header()
	if hdr.Type == linux.RTM_GETNEIGH && hdr.Flags&linux.NLM_F_DUMP != 0 {
		if b[0] != linux.AF_UNSPEC && b[0] != linux.AF_INET {
			return syserr.ErrNotSupported
		}
		return dumpProxyNeighbors(st, attrs, ms)
	}
	if b[0] != linux.AF_INET {
		return syserr.ErrAddressFamilyNotSupported
	}
	dst := attrs[ndaDst]
	if len(dst) < 4 || len(dst) > 32 {
		return syserr.ErrInvalidArgument
	}
	id := tcpip.NICID(binary.NativeEndian.Uint32(b[4:]))
	addr := netip.AddrFrom4([4]byte(dst))
	switch hdr.Type {
	case linux.RTM_NEWNEIGH:
		entry := stack.ProxyARPEntry{NIC: id, Address: addr, Flags: b[10]}
		if value, present := attrs[ndaProtocol]; present {
			if len(value) != 1 {
				return syserr.ErrInvalidArgument
			}
			entry.Protocol = value[0]
		}
		if value, present := attrs[ndaFlagsExt]; present {
			// NTF_EXT_MANAGED cannot be combined with NTF_PROXY.
			if flags, ok := value.Uint32(); !ok || flags != 0 {
				return syserr.ErrInvalidArgument
			}
		}
		return syserr.TranslateNetstackError(st.AddProxyARPEntry(entry))
	case linux.RTM_DELNEIGH:
		return syserr.TranslateNetstackError(st.RemoveProxyARPEntry(id, addr))
	case linux.RTM_GETNEIGH:
		if len(dst) != 4 || len(attrs) != 1 || b[10] != ntfProxy || b[11] != 0 ||
			b[1] != 0 || binary.NativeEndian.Uint16(b[2:]) != 0 || binary.NativeEndian.Uint16(b[8:]) != 0 {
			return syserr.ErrInvalidArgument
		}
		entry, err := st.ProxyARPEntry(id, addr)
		if err != nil {
			return syserr.TranslateNetstackError(err)
		}
		putProxyNeighbor(ms, entry, 0)
		return nil
	default:
		return syserr.ErrNotSupported
	}
}

func dumpProxyNeighbors(st *stack.Stack, attrs map[uint16]nlmsg.BytesView, ms *nlmsg.MessageSet) *syserr.Error {
	var id, master tcpip.NICID
	for typ, value := range attrs {
		if typ != ndaIfindex && typ != ndaMaster {
			continue
		}
		index, ok := value.Uint32()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		if typ == ndaIfindex {
			id = tcpip.NICID(index)
		} else {
			master = tcpip.NICID(index)
		}
	}
	var flags uint16
	if id != 0 || master != 0 {
		const nlmFDumpFiltered = 0x20
		flags = nlmFDumpFiltered
	}
	ms.Multi = true
	for _, entry := range st.ProxyARPEntries(id, master) {
		putProxyNeighbor(ms, entry, flags)
	}
	return nil
}

func putProxyNeighbor(ms *nlmsg.MessageSet, entry stack.ProxyARPEntry, flags uint16) {
	m := ms.AddMessage(linux.NetlinkMessageHeader{Type: linux.RTM_NEWNEIGH, Flags: flags})
	b := [ndMsgSize]byte{0: linux.AF_INET, 10: entry.Flags | ntfProxy, 11: linux.RTN_UNICAST}
	binary.NativeEndian.PutUint32(b[4:], uint32(entry.NIC))
	m.Put(primitive.AsByteSlice(b[:]))
	m.PutAttr(ndaDst, primitive.AsByteSlice(entry.Address.AsSlice()))
	if entry.Protocol != 0 {
		m.PutAttr(ndaProtocol, primitive.AllocateUint8(entry.Protocol))
	}
}
