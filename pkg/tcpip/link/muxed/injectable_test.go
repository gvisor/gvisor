// Copyright 2019 The gVisor Authors.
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

package muxed

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestInjectableEndpointMTU(t *testing.T) {
	endpoint, _, _ := makeTestInjectableEndpoint(t)

	mtus := []uint32{100, 200}
	for _, mtu := range mtus {
		endpoint.SetMTU(mtu)

		if want, v := mtu, endpoint.MTU(); want != v {
			t.Errorf("MTU() = %v, want %v", v, want)
		}
	}
}

func TestInjectableEndpointRawDispatch(t *testing.T) {
	endpoint, sock, dstIP := makeTestInjectableEndpoint(t)

	v := buffer.NewViewWithData([]byte{0xFA})
	defer v.Release()
	endpoint.InjectOutbound(dstIP, v)

	buf := make([]byte, ipv4.MaxTotalSize)
	bytesRead, err := sock.Read(buf)
	if err != nil {
		t.Fatalf("Unable to read from socketpair: %v", err)
	}
	if got, want := buf[:bytesRead], []byte{0xFA}; !bytes.Equal(got, want) {
		t.Fatalf("Read %v from the socketpair, wanted %v", got, want)
	}
}

func TestInjectableEndpointDispatch(t *testing.T) {
	endpoint, sock, dstIP := makeTestInjectableEndpoint(t)

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: 1,
		Payload:            buffer.MakeWithData([]byte{0xFB}),
	})
	defer pkt.DecRef()
	pkt.TransportHeader().Push(1)[0] = 0xFA
	pkt.EgressRoute.RemoteAddress = dstIP
	pkt.NetworkProtocolNumber = ipv4.ProtocolNumber

	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	if _, err := endpoint.WritePackets(pkts); err != nil {
		t.Fatalf("Unable to write packets: %s", err)
	}

	buf := make([]byte, 6500)
	bytesRead, err := sock.Read(buf)
	if err != nil {
		t.Fatalf("Unable to read from socketpair: %v", err)
	}
	if got, want := buf[:bytesRead], []byte{0xFA, 0xFB}; !bytes.Equal(got, want) {
		t.Fatalf("Read %v from the socketpair, wanted %v", got, want)
	}
}

func TestInjectableEndpointDispatchHdrOnly(t *testing.T) {
	endpoint, sock, dstIP := makeTestInjectableEndpoint(t)

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: 1,
	})
	defer pkt.DecRef()
	pkt.TransportHeader().Push(1)[0] = 0xFA
	pkt.EgressRoute.RemoteAddress = dstIP
	pkt.NetworkProtocolNumber = ipv4.ProtocolNumber

	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	if _, err := endpoint.WritePackets(pkts); err != nil {
		t.Fatalf("Unable to write packets: %s", err)
	}
	buf := make([]byte, 6500)
	bytesRead, err := sock.Read(buf)
	if err != nil {
		t.Fatalf("Unable to read from socketpair: %v", err)
	}
	if got, want := buf[:bytesRead], []byte{0xFA}; !bytes.Equal(got, want) {
		t.Fatalf("Read %v from the socketpair, wanted %v", got, want)
	}
}

func makeTestInjectableEndpoint(t *testing.T) (*InjectableEndpoint, *os.File, tcpip.Address) {
	dstIP := tcpip.AddrFromSlice(net.ParseIP("1.2.3.4").To4())
	pair, err := unix.Socketpair(unix.AF_UNIX,
		unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal("Failed to create socket pair:", err)
	}
	underlyingEndpoint, err := fdbased.NewInjectable(pair[1], 6500, stack.CapabilityNone)
	if err != nil {
		t.Fatalf("fdbased.NewInjectable(%d, 6500, stack.CapabilityNone) failed: %s", pair[1], err)
	}
	routes := map[tcpip.Address]stack.InjectableLinkEndpoint{dstIP: underlyingEndpoint}
	endpoint := NewInjectableEndpoint(routes)
	return endpoint, os.NewFile(uintptr(pair[0]), "test route end"), dstIP
}

func readUDPDatagram(t *testing.T, peer *os.File, remote tcpip.Address, wantPayload []byte) {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	frame := make([]byte, 6500)
	n, err := peer.Read(frame)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	ip := header.IPv4(frame[:n])
	if !ip.IsValid(n) {
		t.Fatalf("received an invalid IPv4 packet of %d bytes", n)
	}
	if got := ip.DestinationAddress(); got != remote {
		t.Errorf("IPv4 destination = %v, want %v", got, remote)
	}
	if got := ip.Protocol(); got != uint8(header.UDPProtocolNumber) {
		t.Fatalf("IPv4 protocol = %d, want UDP", got)
	}
	udp := header.UDP(ip.Payload())
	if got := udp.DestinationPort(); got != 9999 {
		t.Errorf("UDP destination port = %d, want 9999", got)
	}
	if got := udp.Payload(); !bytes.Equal(got, wantPayload) {
		t.Errorf("UDP payload = %v, want %v", got, wantPayload)
	}
}

func TestUDPGSOPreservesRemoteAddress(t *testing.T) {
	link, peer, remote := makeTestInjectableEndpoint(t)
	defer peer.Close()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	defer s.Destroy()
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	local := tcpip.AddrFrom4([4]byte{1, 2, 3, 1})
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: local, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: remote.WithPrefix().Subnet(), NIC: 1}})
	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	defer ep.Close()
	for _, test := range []struct {
		name    string
		gsoSize uint16
		size    int
	}{
		{name: "ordinary control", size: 100},
		{name: "two GSO segments", gsoSize: 100, size: 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := make([]byte, test.size)
			for i := range payload {
				payload[i] = byte(i)
			}
			n, err := ep.Write(bytes.NewReader(payload), tcpip.WriteOptions{
				To:              &tcpip.FullAddress{Addr: remote, Port: 9999},
				ControlMessages: tcpip.SendableControlMessages{GSOSize: test.gsoSize},
			})
			if err != nil || n != int64(test.size) {
				t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, test.size)
			}
			segmentCount := 1
			if test.gsoSize != 0 {
				segmentCount = (test.size + int(test.gsoSize) - 1) / int(test.gsoSize)
			}
			for i := 0; i < segmentCount; i++ {
				begin := i * int(test.gsoSize)
				end := min(begin+int(test.gsoSize), len(payload))
				if test.gsoSize == 0 {
					begin, end = 0, len(payload)
				}
				readUDPDatagram(t, peer, remote, payload[begin:end])
			}
			if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			extraBytes, readErr := peer.Read(make([]byte, 6500))
			if readErr == nil {
				t.Fatalf("received an unexpected extra datagram of %d bytes", extraBytes)
			}
			if !errors.Is(readErr, os.ErrDeadlineExceeded) {
				t.Fatalf("extra read error = %v, want deadline exceeded", readErr)
			}
		})
	}
}

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	refs.DoLeakCheck()
	os.Exit(code)
}

type checkpointAttempt struct {
	first *checkpointInjectable
	calls int
	err   error
}

type checkpointInjectable struct {
	stack.InjectableLinkEndpoint
	err              error
	attempt          *checkpointAttempt
	resumeGeneration uint64
}

func (c *checkpointInjectable) ValidateCheckpoint(generation uint64) error {
	if c.attempt != nil {
		c.attempt.calls++
		if c.attempt.calls == 1 {
			c.attempt.first = c
			return nil
		}
		return c.attempt.err
	}
	return c.err
}

func (c *checkpointInjectable) ResumeCheckpoint(generation uint64) {
	c.resumeGeneration = generation
}

func TestInjectableEndpointValidateCheckpoint(t *testing.T) {
	want := errors.New("checkpoint rejected")
	child := &checkpointInjectable{err: want}
	endpoint := NewInjectableEndpoint(map[tcpip.Address]stack.InjectableLinkEndpoint{tcpip.Address{}: child})
	validator, ok := stack.LinkEndpoint(endpoint).(stack.CheckpointValidator)
	if !ok {
		t.Fatal("InjectableEndpoint does not forward checkpoint validation")
	}
	if got := validator.ValidateCheckpoint(1); !errors.Is(got, want) {
		t.Fatalf("ValidateCheckpoint = %v, want %v", got, want)
	}
}

func TestInjectableEndpointValidationReleasesPartialGates(t *testing.T) {
	attempt := &checkpointAttempt{err: errors.New("second child rejected")}
	children := map[tcpip.Address]stack.InjectableLinkEndpoint{
		tcpip.AddrFrom4([4]byte{192, 0, 2, 1}): &checkpointInjectable{attempt: attempt},
		tcpip.AddrFrom4([4]byte{192, 0, 2, 2}): &checkpointInjectable{attempt: attempt},
	}
	endpoint := NewInjectableEndpoint(children)
	validator := stack.LinkEndpoint(endpoint).(stack.CheckpointValidator)
	const generation = uint64(7)
	if err := validator.ValidateCheckpoint(generation); err == nil {
		t.Fatal("ValidateCheckpoint succeeded, want second-child rejection")
	}
	if attempt.first == nil {
		t.Fatal("no child validated before the failure")
	}
	if got := attempt.first.resumeGeneration; got != generation {
		t.Errorf("first child resume generation = %d, want %d", got, generation)
	}
	validator.ResumeCheckpoint(generation)
	for address, endpoint := range children {
		child := endpoint.(*checkpointInjectable)
		if child.resumeGeneration != generation {
			t.Errorf("child %s resume generation = %d, want %d", address, child.resumeGeneration, generation)
		}
	}
}
