// Copyright 2020 The gVisor Authors.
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

package tun

import (
	"fmt"
	"io"
	"math"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/packetsocket"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	// drivers/net/tun.c:tun_net_init()
	defaultDevMtu = 1500

	// drivers/net/tun.c:MAX_MTU
	maxMTU = 65535

	// Queue length for outbound packet, arriving at fd side for read. Overflow
	// causes packet drops. gVisor implementation-specific.
	defaultDevOutQueueLen = 1024
)

var zeroMAC [6]byte

// Device is an opened /dev/net/tun device.
//
// File lifetime must exclude final Release from concurrent file operations.
// Capturing the endpoint under mu does not take an additional reference.
//
// +stateify savable
type Device struct {
	waiter.Queue

	mu deviceRWMutex `state:"nosave"`
	// +checklocks:mu
	endpoint *tunEndpoint
	// +checklocks:mu
	notifyHandle *channel.NotificationHandle
	closeEntry   waiter.Entry

	// flags is set by SetIff and immutable for that association.
	//
	// +checklocks:mu
	flags Flags
}

// Flags set properties of a Device
//
// +stateify savable
type Flags struct {
	TUN          bool
	TAP          bool
	NoPacketInfo bool
	Exclusive    bool
}

// SetPersistent sets whether the attached interface persists without open files.
//
// +checklocksexclude:d.mu
// +checklocksexclude:d.endpoint.mu
func (d *Device) SetPersistent(v bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.endpoint == nil {
		return linuxerr.EBADFD
	}

	return d.endpoint.setPersistent(v)
}

// Release releases the device's reference to its attached endpoint.
//
// +checklocksexclude:d.mu
func (d *Device) Release(ctx context.Context) {
	d.mu.Lock()
	defer d.mu.Unlock()

	// Decrease refcount if there is an endpoint associated with this file.
	if d.endpoint != nil {
		d.endpoint.Drain()
		d.endpoint.RemoveNotify(d.notifyHandle)
		d.endpoint.closeQueue.EventUnregister(&d.closeEntry)
		d.endpoint.DecRef(ctx)
		d.endpoint = nil
	}
}

// SetIff services TUNSETIFF ioctl(2) request.
//
// +checklocksexclude:d.mu
func (d *Device) SetIff(ctx context.Context, s *stack.Stack, name string, flags Flags) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.endpoint != nil {
		return linuxerr.EINVAL
	}

	// Input validation.
	if (flags.TAP && flags.TUN) || (!flags.TAP && !flags.TUN) {
		return linuxerr.EINVAL
	}

	prefix := "tun"
	if flags.TAP {
		prefix = "tap"
	}

	linkCaps := stack.CapabilitySaveRestore
	if flags.TAP {
		linkCaps |= stack.CapabilityResolutionRequired
	}

	endpoint, err := attachOrCreateNIC(ctx, s, name, prefix, linkCaps, flags)
	if err != nil {
		return err
	}

	d.endpoint = endpoint
	d.notifyHandle = d.endpoint.AddNotify(d)
	d.closeEntry.Init(d, waiter.EventErr|waiter.EventHUp)
	d.endpoint.closeQueue.EventRegister(&d.closeEntry)
	d.flags = flags
	return nil
}

func attachOrCreateNIC(ctx context.Context, s *stack.Stack, name, prefix string, linkCaps stack.LinkEndpointCapabilities, flags Flags) (*tunEndpoint, error) {
	for {
		// 1. Try to attach to an existing NIC.
		if name != "" && !flags.Exclusive {
			if linkEP := s.GetLinkEndpointByName(name); linkEP != nil {
				packetEndpoint, ok := linkEP.(*packetsocket.Endpoint)
				if !ok {
					// Not a NIC created by tun device.
					return nil, linuxerr.EOPNOTSUPP
				}
				endpoint, ok := packetEndpoint.Child().(*tunEndpoint)
				if !ok {
					// Not a NIC created by tun device.
					return nil, linuxerr.EOPNOTSUPP
				}
				if !endpoint.TryIncRef() {
					// Race detected: NIC got deleted in between.
					continue
				}
				return endpoint, nil
			}
		}

		// 2. Creating a new NIC.
		id := s.NextNICID()
		endpoint := &tunEndpoint{
			Endpoint: channel.New(defaultDevOutQueueLen, defaultDevMtu, ""),
			name:     name,
			isTap:    prefix == "tap",
		}
		if endpoint.isTap {
			endpoint.SetLinkAddress(tcpip.GetRandMacAddr())
		}
		endpoint.InitRefs()
		endpoint.Endpoint.LinkEPCapabilities = linkCaps
		if endpoint.name == "" {
			endpoint.name = fmt.Sprintf("%s%d", prefix, id)
		}
		// Linux's tun_net_initialize sets IFF_MULTICAST for TUN and uses
		// ether_setup for TAP.
		err := s.CreateNICWithOptions(id, packetsocket.New(endpoint), stack.NICOptions{
			Name:       endpoint.name,
			Kind:       "tun",
			DeferredTX: &endpoint.tx,
			Multicast:  true,
			MinMTU:     header.IPv4MinimumMTU,
			// Linux drivers/net/tun.c:tun_net_initialize sets max_mtu to
			// MAX_MTU minus hard_header_len, excluding packet-info bytes.
			MaxMTU: maxMTU - uint32(endpoint.MaxHeaderLength()),
		})
		switch err.(type) {
		case nil:
			return endpoint, nil
		case *tcpip.ErrDuplicateNICID:
			endpoint.DecRef(ctx)
			if !flags.Exclusive {
				// Race detected: A NIC has been created in between.
				continue
			}
			return nil, linuxerr.EEXIST
		default:
			endpoint.DecRef(ctx)
			return nil, linuxerr.EINVAL
		}
	}
}

// MTU returns the tun endpoint MTU (maximum transmission unit).
//
// +checklocksexclude:d.mu
func (d *Device) MTU() (uint32, error) {
	d.mu.RLock()
	endpoint := d.endpoint
	d.mu.RUnlock()
	if endpoint == nil {
		return 0, linuxerr.EBADFD
	}
	if !endpoint.IsAttached() {
		return 0, linuxerr.EIO
	}
	return endpoint.MTU(), nil
}

// Write takes ownership of data and injects one inbound packet into the network
// interface.
//
// +checklocksexclude:d.mu
func (d *Device) Write(data buffer.Buffer) (int64, error) {
	defer data.Release()
	d.mu.RLock()
	endpoint := d.endpoint
	flags := d.flags
	d.mu.RUnlock()
	if endpoint == nil {
		return 0, linuxerr.EBADFD
	}
	if !endpoint.IsAttached() {
		return 0, linuxerr.EIO
	}

	dataLen := data.Size()
	if dataLen == 0 {
		if flags.TUN && flags.NoPacketInfo {
			endpoint.driverRxDropped.Increment()
		}
		return 0, linuxerr.EINVAL
	}

	// ReadAt may return io.EOF with a complete header, so check the count.
	var pktInfoHdr PacketInfoHeader
	if !flags.NoPacketInfo {
		var hdr [PacketInfoHeaderSize]byte
		if n, _ := data.ReadAt(hdr[:], 0); n != len(hdr) {
			// Ignore bad packet.
			return dataLen, nil
		}
		pktInfoHdr = PacketInfoHeader(hdr[:])
	}

	// Ethernet header (TAP only).
	var ethHdr header.Ethernet
	if flags.TAP {
		var hdr [header.EthernetMinimumSize]byte
		if n, _ := data.ReadAt(hdr[:], int64(len(pktInfoHdr))); n != len(hdr) {
			// Ignore bad packet.
			return dataLen, nil
		}
		ethHdr = header.Ethernet(hdr[:])
	}

	// Try to determine network protocol number, default zero.
	var protocol tcpip.NetworkProtocolNumber
	switch {
	case pktInfoHdr != nil:
		protocol = pktInfoHdr.Protocol()
	case ethHdr != nil:
		protocol = ethHdr.Type()
	case flags.TUN:
		// TUN interface with IFF_NO_PI enabled, thus
		// we need to determine protocol from version field
		var first [1]byte
		data.ReadAt(first[:], 0)
		version := first[0] >> 4
		switch version {
		case 4:
			protocol = header.IPv4ProtocolNumber
		case 6:
			protocol = header.IPv6ProtocolNumber
		default:
			endpoint.driverRxDropped.Increment()
			return 0, linuxerr.EINVAL
		}
	}

	data.TrimFront(int64(len(pktInfoHdr) + len(ethHdr)))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: len(ethHdr),
	})
	defer pkt.DecRef()
	pkt.Data().MergeBuffer(&data)
	copy(pkt.LinkHeader().Push(len(ethHdr)), ethHdr)
	if ethHdr != nil {
		pkt.PktType = ethHdr.PacketType(endpoint.LinkAddress())
	}
	endpoint.InjectInbound(protocol, pkt)
	return dataLen, nil
}

type outboundFrame struct {
	data buffer.Buffer
	size int64
	tx   *stack.DeferredTX
}

// Read reads one outgoing packet from the network interface. The caller owns
// the returned buffer.
//
// +checklocksexclude:d.mu
func (d *Device) Read() (buffer.Buffer, error) {
	frame, err := d.readFrame(math.MaxInt64)
	if err != nil {
		return buffer.Buffer{}, err
	}
	frame.tx.Complete(uint64(frame.size))
	return frame.data, nil
}

// ReadToWriter copies up to count bytes of one outbound frame to dst.
//
// +checklocksexclude:d.mu
func (d *Device) ReadToWriter(dst io.Writer, count int64) (int64, error) {
	frame, err := d.readFrame(count)
	if err != nil || count == 0 {
		return 0, err
	}
	defer frame.data.Release()
	infoSize := frame.data.Size() - frame.size
	if count < infoSize {
		return 0, linuxerr.EINVAL
	}
	n, err := frame.data.ReadToWriter(dst, count)
	if n < infoSize {
		return 0, err
	}
	frame.tx.Complete(uint64(frame.size))
	return n, err
}

// +checklocksexclude:d.mu
func (d *Device) readFrame(count int64) (outboundFrame, error) {
	d.mu.RLock()
	endpoint := d.endpoint
	noPacketInfo := d.flags.NoPacketInfo
	d.mu.RUnlock()
	if endpoint == nil || endpoint.closed.Load() {
		return outboundFrame{}, linuxerr.EBADFD
	}
	if count == 0 {
		return outboundFrame{}, nil
	}
	pkt := endpoint.Read()
	if pkt == nil {
		return outboundFrame{}, linuxerr.ErrWouldBlock
	}
	data := pkt.ToBuffer()
	size := data.Size()
	protocol := pkt.NetworkProtocolNumber
	pkt.DecRef()

	// Packet information.
	if !noPacketInfo {
		view := buffer.NewViewSize(PacketInfoHeaderSize)
		hdr := PacketInfoHeader(view.AsSlice())
		info := PacketInfoFields{Protocol: protocol}
		if count < PacketInfoHeaderSize+size {
			info.Flags = tunPktStrip
		}
		hdr.Encode(&info)
		data.Prepend(view)
	}

	return outboundFrame{data: data, size: size, tx: &endpoint.tx}, nil
}

// Name returns the name of the attached network interface. Empty string if
// unattached.
//
// +checklocksexclude:d.mu
func (d *Device) Name() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.endpoint != nil {
		return d.endpoint.name
	}
	return ""
}

// Flags returns the flags set for d. Zero value if unset.
//
// +checklocksexclude:d.mu
func (d *Device) Flags() Flags {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.flags
}

// Readiness implements waiter.Waitable.Readiness.
//
// +checklocksexclude:d.mu
func (d *Device) Readiness(mask waiter.EventMask) waiter.EventMask {
	d.mu.RLock()
	endpoint := d.endpoint
	d.mu.RUnlock()
	if endpoint != nil {
		if endpoint.closed.Load() {
			return waiter.EventErr
		}
		if mask&waiter.ReadableEvents != 0 && endpoint.NumQueued() == 0 {
			mask &^= waiter.ReadableEvents
		}
	}
	return mask & (waiter.ReadableEvents | waiter.WritableEvents)
}

// WriteNotify implements channel.Notification.WriteNotify.
func (d *Device) WriteNotify() {
	d.Notify(waiter.ReadableEvents)
}

// NotifyEvent forwards endpoint shutdown to the file's waiters.
func (d *Device) NotifyEvent(mask waiter.EventMask) {
	d.Notify(mask)
}

// tunEndpoint is the link endpoint for the NIC created by the tun device.
//
// It is ref-counted as multiple opening files can attach to the same NIC.
// The last owner is responsible for deleting the NIC.
//
// +stateify savable
type tunEndpoint struct {
	tunEndpointRefs
	*channel.Endpoint

	name  string
	isTap bool
	tx    stack.DeferredTX

	driverRxDropped tcpip.StatCounter
	closeQueue      waiter.Queue
	closed          atomicbitops.Bool

	mu endpointMutex `state:"nosave"`
	// +checklocks:mu
	onCloseAction func() `state:"nosave"`
	// The endpoint owns a reference while persistent is true.
	//
	// +checklocks:mu
	persistent bool
}

// DriverRxDropped returns the number of frames rejected before network ingress.
func (e *tunEndpoint) DriverRxDropped() uint64 {
	return e.driverRxDropped.Value()
}

// +checklocksexclude:e.mu
func (e *tunEndpoint) setPersistent(v bool) error {
	e.mu.Lock()
	if e.closed.Load() {
		e.mu.Unlock()
		return linuxerr.EBADFD
	}
	if e.persistent == v {
		e.mu.Unlock()
		return nil
	}
	if v {
		e.IncRef()
	}
	e.persistent = v
	e.mu.Unlock()
	if !v {
		e.DecRef(context.Background())
	}
	return nil
}

// Close detaches the endpoint and wakes all attached files.
//
// +checklocksexclude:e.mu
func (e *tunEndpoint) Close() {
	e.mu.Lock()
	if e.closed.Load() {
		e.mu.Unlock()
		return
	}
	e.closed.Store(true)
	decref := e.persistent
	e.persistent = false
	action := e.onCloseAction
	e.onCloseAction = nil
	e.mu.Unlock()
	e.closeQueue.Notify(waiter.EventErr | waiter.EventHUp)
	if decref {
		e.DecRef(context.Background())
	}
	if action != nil {
		action()
	}
	e.Endpoint.Close()
}

// SetOnCloseAction implements stack.LinkEndpoint.
//
// +checklocksexclude:e.mu
func (e *tunEndpoint) SetOnCloseAction(action func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onCloseAction = action
}

// DecRef decrements refcount of e, removing NIC if it reaches 0.
//
// The final reference must be dropped without holding e.mu because
// destruction calls Close. checklocks cannot express a precondition that
// applies only to the final decrement.
func (e *tunEndpoint) DecRef(ctx context.Context) {
	e.tunEndpointRefs.DecRef(func() {
		e.Close()
	})
}

// ARPHardwareType implements stack.LinkEndpoint.ARPHardwareType.
func (e *tunEndpoint) ARPHardwareType() header.ARPHardwareType {
	if e.isTap {
		return header.ARPHardwareEther
	}
	return header.ARPHardwareNone
}

// AddHeader implements stack.LinkEndpoint.AddHeader.
func (e *tunEndpoint) AddHeader(pkt *stack.PacketBuffer) {
	if !e.isTap {
		return
	}
	eth := header.Ethernet(pkt.LinkHeader().Push(header.EthernetMinimumSize))
	eth.Encode(&header.EthernetFields{
		SrcAddr: pkt.EgressRoute.LocalLinkAddress,
		DstAddr: pkt.EgressRoute.RemoteLinkAddress,
		Type:    pkt.NetworkProtocolNumber,
	})
}

// MaxHeaderLength returns the maximum size of the link layer header.
func (e *tunEndpoint) MaxHeaderLength() uint16 {
	if e.isTap {
		return header.EthernetMinimumSize
	}
	return 0
}
