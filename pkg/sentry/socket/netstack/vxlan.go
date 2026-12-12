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

package netstack

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/packetsocket"
	"gvisor.dev/gvisor/pkg/tcpip/link/vxlan"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Attributes of IFLA_INFO_DATA for the kind "vxlan", from include/uapi/linux/if_link.h.
const (
	iflaVxlanID             = 1
	iflaVxlanGroup          = 2
	iflaVxlanLink           = 3
	iflaVxlanLocal          = 4
	iflaVxlanTTL            = 5
	iflaVxlanTOS            = 6
	iflaVxlanLearning       = 7
	iflaVxlanAgeing         = 8
	iflaVxlanLimit          = 9
	iflaVxlanPortRange      = 10
	iflaVxlanProxy          = 11
	iflaVxlanRSC            = 12
	iflaVxlanL2Miss         = 13
	iflaVxlanL3Miss         = 14
	iflaVxlanPort           = 15
	iflaVxlanGroup6         = 16
	iflaVxlanLocal6         = 17
	iflaVxlanUDPCsum        = 18
	iflaVxlanUDPZeroCsum6Tx = 19
	iflaVxlanUDPZeroCsum6Rx = 20
	iflaVxlanRemcsumTx      = 21
	iflaVxlanRemcsumRx      = 22
	iflaVxlanGBP            = 23
	iflaVxlanRemcsumNoPart  = 24
	iflaVxlanCollectMeta    = 25
	iflaVxlanLabel          = 26
	iflaVxlanGPE            = 27
	iflaVxlanTTLInherit     = 28
	iflaVxlanDF             = 29
	iflaVxlanVNIFilter      = 30
	iflaVxlanLocalBypass    = 31
)

// vxlanDFInherit is the largest value of IFLA_VXLAN_DF (VXLAN_DF_INHERIT).
const vxlanDFInherit = 2

// vxlanAttrs reads the attributes of IFLA_INFO_DATA.
type vxlanAttrs map[uint16]nlmsg.BytesView

func (a vxlanAttrs) u8(typ uint16) (v uint8, present bool, err *syserr.Error) {
	b, ok := a[typ]
	if !ok {
		return 0, false, nil
	}
	if v, ok = b.Uint8(); !ok {
		return 0, true, syserr.ErrInvalidArgument
	}
	return v, true, nil
}

func (a vxlanAttrs) u32(typ uint16) (v uint32, present bool, err *syserr.Error) {
	b, ok := a[typ]
	if !ok {
		return 0, false, nil
	}
	if v, ok = b.Uint32(); !ok {
		return 0, true, syserr.ErrInvalidArgument
	}
	return v, true, nil
}

// flag reports whether the flag attribute is present.
func (a vxlanAttrs) flag(typ uint16) bool {
	_, ok := a[typ]
	return ok
}

// addr reads an IPv4 or IPv6 address attribute. It returns the address of
// length 0 when the attribute is absent.
func (a vxlanAttrs) addr(typ uint16, size int) (netip.Addr, *syserr.Error) {
	b, ok := a[typ]
	if !ok {
		return netip.Addr{}, nil
	}
	if len(b) != size {
		return netip.Addr{}, syserr.ErrInvalidArgument
	}
	addr, _ := netip.AddrFromSlice(b)
	return addr, nil
}

// parseVxlanConfig translates IFLA_INFO_DATA to the configuration of the link.
// It follows vxlan_nl2conf and vxlan_config_validate of Linux for the
// attributes that the sandbox supports.
func parseVxlanConfig(s *Stack, id tcpip.NICID, data map[uint16]nlmsg.BytesView) (vxlan.Config, *syserr.Error) {
	a := vxlanAttrs(data)
	cfg := vxlan.Config{ID: id, Learning: true, AgeingSeconds: vxlan.DefaultAgeing, UDPCsum: true}
	var err *syserr.Error

	vni, ok, err := a.u32(iflaVxlanID)
	if err != nil {
		return cfg, err
	}
	if !ok {
		return cfg, syserr.ErrInvalidArgument
	}
	if vni > vxlan.MaxVNI {
		return cfg, syserr.ErrRange
	}
	cfg.VNI = vni

	if a.flag(iflaVxlanGroup) && a.flag(iflaVxlanGroup6) || a.flag(iflaVxlanLocal) && a.flag(iflaVxlanLocal6) {
		return cfg, syserr.ErrInvalidArgument
	}
	if a.flag(iflaVxlanGPE) || a.flag(iflaVxlanRemcsumNoPart) || a.flag(iflaVxlanTTLInherit) || a.flag(iflaVxlanLocalBypass) {
		return cfg, syserr.ErrNotSupported
	}
	for typ := range a {
		if typ > iflaVxlanLocalBypass {
			return cfg, syserr.ErrNotSupported
		}
	}
	for _, typ := range []uint16{
		iflaVxlanCollectMeta, iflaVxlanVNIFilter, iflaVxlanProxy, iflaVxlanRSC,
		iflaVxlanL2Miss, iflaVxlanL3Miss, iflaVxlanUDPZeroCsum6Rx, iflaVxlanRemcsumTx, iflaVxlanRemcsumRx,
	} {
		if v, _, err := a.u8(typ); err != nil {
			return cfg, err
		} else if v != 0 {
			return cfg, syserr.ErrNotSupported
		}
	}
	for _, p := range []struct {
		typ  uint16
		size int
		dst  *netip.Addr
	}{
		{iflaVxlanGroup, header.IPv4AddressSize, &cfg.Group},
		{iflaVxlanGroup6, header.IPv6AddressSize, &cfg.Group},
		{iflaVxlanLocal, header.IPv4AddressSize, &cfg.Local},
		{iflaVxlanLocal6, header.IPv6AddressSize, &cfg.Local},
	} {
		v, err := a.addr(p.typ, p.size)
		if err != nil {
			return cfg, err
		}
		if v.IsValid() {
			*p.dst = v
		}
	}
	if cfg.Local.IsValid() && cfg.Group.IsValid() && cfg.Local.BitLen() != cfg.Group.BitLen() {
		return cfg, syserr.ErrInvalidArgument
	}

	if b, ok := a[iflaVxlanPort]; ok {
		if len(b) != 2 {
			return cfg, syserr.ErrInvalidArgument
		}
		cfg.Port = binary.BigEndian.Uint16(b)
	}
	if b, ok := a[iflaVxlanPortRange]; ok {
		if len(b) != 4 {
			return cfg, syserr.ErrInvalidArgument
		}
		cfg.PortLow, cfg.PortHigh = binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
		if cfg.PortLow > cfg.PortHigh {
			return cfg, syserr.ErrInvalidArgument
		}
	}
	if v, ok, err := a.u32(iflaVxlanLink); err != nil {
		return cfg, err
	} else if ok && v != 0 {
		if _, found := s.Stack.SingleNICInfo(tcpip.NICID(v)); !found {
			return cfg, syserr.ErrNoDevice
		}
		cfg.Link = tcpip.NICID(v)
	}

	u8s := []struct {
		typ uint16
		dst *uint8
	}{{iflaVxlanTTL, &cfg.TTL}, {iflaVxlanTOS, &cfg.TOS}, {iflaVxlanDF, &cfg.DF}}
	for _, p := range u8s {
		v, ok, err := a.u8(p.typ)
		if err != nil {
			return cfg, err
		}
		if ok {
			*p.dst = v
		}
	}
	if cfg.DF > vxlanDFInherit {
		return cfg, syserr.ErrInvalidArgument
	}
	if cfg.DF == vxlanDFInherit || cfg.TOS == 1 {
		return cfg, syserr.ErrNotSupported
	}
	bools := []struct {
		typ uint16
		dst *bool
	}{
		{iflaVxlanLearning, &cfg.Learning},
		{iflaVxlanUDPCsum, &cfg.UDPCsum},
		{iflaVxlanUDPZeroCsum6Tx, &cfg.UDPZeroCsum6Tx},
	}
	for _, p := range bools {
		v, ok, err := a.u8(p.typ)
		if err != nil {
			return cfg, err
		}
		if ok {
			*p.dst = v != 0
		}
	}
	cfg.GBP = a.flag(iflaVxlanGBP)

	if v, ok, err := a.u32(iflaVxlanAgeing); err != nil {
		return cfg, err
	} else if ok {
		cfg.AgeingSeconds = v
	}
	if v, _, err := a.u32(iflaVxlanLimit); err != nil {
		return cfg, err
	} else {
		cfg.Limit = v
	}
	if b, ok := a[iflaVxlanLabel]; ok {
		if len(b) != 4 {
			return cfg, syserr.ErrInvalidArgument
		}
		if binary.BigEndian.Uint32(b) != 0 {
			return cfg, syserr.ErrNotSupported
		}
	}
	return cfg, nil
}

// newVxlan creates a tunnel in the network namespace that owns its underlay.
func (s *Stack) newVxlan(ctx context.Context, msg *nlmsg.Message, attrs, info map[uint16]nlmsg.BytesView) *syserr.Error {
	data, ok := parseLinkAttrs(nlmsg.AttrsView(info[linux.IFLA_INFO_DATA]))
	if !ok {
		return syserr.ErrInvalidArgument
	}
	req := linux.InterfaceInfoMessage{}
	if _, ok := msg.GetData(&req); !ok {
		return syserr.ErrInvalidArgument
	}
	dst, err := s.lockSrcAndDst(ctx, attrs)
	if err != nil {
		return err
	}
	defer s.unlockSrcAndDst(ctx, dst)
	if dst != nil {
		return syserr.ErrNotSupported
	}
	name := attrs[linux.IFLA_IFNAME]
	ifname := name.String()
	if ifname == "" {
		ifname = s.allocDeviceName("vxlan", dst)
	}
	id := s.Stack.NextNICID()
	cfg, err := parseVxlanConfig(s, id, data)
	if err != nil {
		return err
	}
	if mtu, ok := attrs[linux.IFLA_MTU]; ok {
		value, ok := mtu.Uint32()
		if !ok || value < vxlan.MinMTU || value > cfg.MaxMTU() {
			return syserr.ErrInvalidArgument
		}
		cfg.MTU = value
		delete(attrs, linux.IFLA_MTU)
	}
	ep, verr := vxlan.New(s.Stack, cfg)
	if verr != nil {
		return VxlanSyserr(verr)
	}
	if terr := s.Stack.CreateNICWithOptions(id, packetsocket.New(ep), stack.NICOptions{
		Name:      ifname,
		Kind:      "vxlan",
		Multicast: true,
		Disabled:  true,
		MinMTU:    vxlan.MinMTU,
		MaxMTU:    cfg.MaxMTU(),
	}); terr != nil {
		ep.Close()
		return syserr.TranslateNetstackError(terr)
	}
	if err := s.setLinkLocked(ctx, id, attrs, req.Flags, req.Change, dst); err != nil {
		s.Stack.RemoveNIC(id)
		return err
	}
	return nil
}

// unwrapVxlan returns the vxlan endpoint inside the wrappers of ep, or nil.
func unwrapVxlan(ep stack.NetworkLinkEndpoint) *vxlan.Endpoint {
	for ep != nil {
		switch e := ep.(type) {
		case *vxlan.Endpoint:
			return e
		case interface{ Child() stack.LinkEndpoint }:
			ep = e.Child()
		default:
			return nil
		}
	}
	return nil
}

// VxlanSyserr returns the errno for an error of the vxlan package.
func VxlanSyserr(err error) *syserr.Error {
	var se *vxlan.StackError
	switch {
	case errors.Is(err, vxlan.ErrDuplicate), errors.Is(err, vxlan.ErrExists):
		return syserr.ErrExists
	case errors.As(err, &se):
		return syserr.TranslateNetstackError(se.Err)
	case errors.Is(err, vxlan.ErrNotFound):
		return syserr.ErrNoFileOrDir
	case errors.Is(err, vxlan.ErrNotSupported):
		return syserr.ErrNotSupported
	case errors.Is(err, vxlan.ErrNoSpace):
		return syserr.ErrNoSpace
	case errors.Is(err, vxlan.ErrBadAddress):
		return syserr.ErrAddressFamilyNotSupported
	}
	return syserr.ErrInvalidArgument
}

// VxlanLink returns the vxlan endpoint of the interface, or nil when the
// interface is not a vxlan link.
func (s *Stack) VxlanLink(id tcpip.NICID) *vxlan.Endpoint {
	nic, err := s.Stack.GetNICByID(id)
	if err != nil {
		return nil
	}
	return unwrapVxlan(nic.NetworkLinkEndpoint)
}

// VxlanInfoData appends IFLA_INFO_DATA with the configuration of the vxlan
// link, in the attributes that vxlan_fill_info writes.
func (s *Stack) VxlanInfoData(id tcpip.NICID, info *nlmsg.NestedAttr) {
	ep := s.VxlanLink(id)
	if ep == nil {
		return
	}
	c := ep.Config()
	var d nlmsg.NestedAttr
	u8 := func(typ uint16, v uint8) { d.PutAttr(typ, primitive.AllocateUint8(v)) }
	boolean := func(typ uint16, v bool) {
		if v {
			u8(typ, 1)
		} else {
			u8(typ, 0)
		}
	}
	be16 := func(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }

	d.PutAttr(iflaVxlanID, primitive.AllocateUint32(c.VNI))
	if c.Group.IsValid() && !c.Group.IsUnspecified() {
		typ := uint16(iflaVxlanGroup)
		if c.Group.Is6() {
			typ = iflaVxlanGroup6
		}
		d.PutAttr(typ, primitive.AsByteSlice(c.Group.AsSlice()))
	}
	if c.Link != 0 {
		d.PutAttr(iflaVxlanLink, primitive.AllocateUint32(uint32(c.Link)))
	}
	if c.Local.IsValid() && !c.Local.IsUnspecified() {
		typ := uint16(iflaVxlanLocal)
		if c.Local.Is6() {
			typ = iflaVxlanLocal6
		}
		d.PutAttr(typ, primitive.AsByteSlice(c.Local.AsSlice()))
	}
	u8(iflaVxlanTTL, c.TTL)
	u8(iflaVxlanTOS, c.TOS)
	u8(iflaVxlanDF, c.DF)
	boolean(iflaVxlanLearning, c.Learning)
	d.PutAttr(iflaVxlanAgeing, primitive.AllocateUint32(c.AgeingSeconds))
	d.PutAttr(iflaVxlanLimit, primitive.AllocateUint32(c.Limit))
	low, high := c.PortLow, c.PortHigh
	if low == 0 && high == 0 {
		low, high = 32768, 60999
	}
	d.PutAttr(iflaVxlanPortRange, primitive.AsByteSlice(append(be16(low), be16(high)...)))
	d.PutAttr(iflaVxlanPort, primitive.AsByteSlice(be16(c.Port)))
	boolean(iflaVxlanUDPCsum, c.UDPCsum)
	boolean(iflaVxlanUDPZeroCsum6Tx, c.UDPZeroCsum6Tx)
	if c.GBP {
		d.PutAttr(iflaVxlanGBP, primitive.AsByteSlice(nil))
	}
	info.PutAttr(linux.IFLA_INFO_DATA, primitive.AsByteSlice(d))
}
