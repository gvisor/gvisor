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

package control

import (
	stdcontext "context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netstack"
	sentrytime "gvisor.dev/gvisor/pkg/sentry/time"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sentry/watchdog"
	pkgstate "gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/state/wire"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/urpc"
)

type restoreNetworkArgs struct{}

func (restoreNetworkArgs) ConfigureNetwork(inet.Stack) error { return nil }

type restoreClocks struct {
	mu        sync.Mutex
	monotonic int64
	realtime  int64
}

func (*restoreClocks) Update(bool) sentrytime.UpdateResult { return sentrytime.UpdateResult{} }
func (*restoreClocks) MonotonicRawEnabled() bool           { return false }
func (*restoreClocks) TSCSnapshot() (sentrytime.TSCSnapshot, bool) {
	return sentrytime.TSCSnapshot{}, false
}

func (c *restoreClocks) GetTime(id sentrytime.ClockID) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch id {
	case sentrytime.Monotonic:
		return c.monotonic, nil
	case sentrytime.Realtime:
		return c.realtime, nil
	default:
		return 0, linuxerr.EINVAL
	}
}

func (c *restoreClocks) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.monotonic += d.Nanoseconds()
	c.realtime += d.Nanoseconds()
}

type restoreMulticastDispatcher struct{}

func (*restoreMulticastDispatcher) StateTypeName() string {
	return "gvisor.dev/gvisor/pkg/sentry/control.restoreMulticastDispatcher"
}

func (*restoreMulticastDispatcher) StateFields() []string   { return nil }
func (*restoreMulticastDispatcher) StateSave(pkgstate.Sink) {}
func (*restoreMulticastDispatcher) StateLoad(stdcontext.Context, pkgstate.Source) {
}
func (restoreMulticastDispatcher) OnMissingRoute(stack.MulticastPacketContext) {}
func (restoreMulticastDispatcher) OnUnexpectedInputInterface(stack.MulticastPacketContext, tcpip.NICID) {
}

func init() {
	pkgstate.Register((*restoreMulticastDispatcher)(nil))
}

func newRestoreNetworkStack(clock tcpip.Clock) (*stack.Stack, stack.PendingUDPWriteNetworkProtocol, *channel.Endpoint) {
	var protocol stack.NetworkProtocol
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			arp.NewProtocol,
			func(s *stack.Stack) stack.NetworkProtocol {
				protocol = ipv4.NewProtocol(s)
				return protocol
			},
		},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		Clock:              clock,
	})
	link := channel.New(8, 1500, "")
	if err := s.CreateNIC(1, link); err != nil {
		panic(err)
	}
	localAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: localAddr, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		panic(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		panic(err)
	}
	if _, err := s.SetNICMulticastForwarding(1, ipv4.ProtocolNumber, true); err != nil {
		panic(err)
	}
	if _, err := s.EnableMulticastForwardingForProtocol(ipv4.ProtocolNumber, &restoreMulticastDispatcher{}); err != nil {
		panic(err)
	}
	return s, protocol.(stack.PendingUDPWriteNetworkProtocol), link
}

func injectRestoreUDPPacket(link *channel.Endpoint, destination tcpip.Address, fragmentOffset, payloadLength int, more bool) {
	const headerSize = header.IPv4MinimumSize + header.UDPMinimumSize
	frame := make([]byte, headerSize+payloadLength)
	ip := header.IPv4(frame)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(frame)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
		DstAddr:     destination,
	})
	if more || fragmentOffset != 0 {
		ip.SetFlagsFragmentOffset(header.IPv4FlagMoreFragments, uint16(fragmentOffset))
	}
	ip.SetChecksum(^ip.CalculateChecksum())
	udpHeader := header.UDP(ip.Payload())
	udpHeader.Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  uint16(header.UDPMinimumSize + payloadLength),
	})
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	link.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

func TestRestoreDefersNetworkTimerArmingUntilPostClock(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	defer k.Timekeeper().Destroy()
	s, protocol, link := newRestoreNetworkStack(k.Timekeeper())
	defer s.Destroy()
	injectRestoreUDPPacket(link, tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), 0, 8, true)
	injectRestoreUDPPacket(link, tcpip.AddrFrom4([4]byte{224, 0, 0, 1}), 0, 8, false)
	pending := protocol.PendingUDPWritePackets()
	if len(pending) != 2 {
		t.Fatalf("pending packets before checkpoint = %d, want fragment and multicast packet", len(pending))
	}
	for _, pkt := range pending {
		pkt.DecRef()
	}

	k.RootNetworkNamespace().RestoreRootStack(netstack.NewStack(s, 1))
	k.GlobalInit().Release(k.SupervisorContext())
	k.TestOnlySetGlobalInit(nil)
	w := watchdog.New(k, watchdog.Opts{TaskTimeout: time.Minute})
	defer w.Stop()
	statePath := filepath.Join(t.TempDir(), "checkpoint.img")
	outFile, err := os.Create(statePath)
	if err != nil {
		t.Fatalf("os.Create(%s) failed: %v", statePath, err)
	}
	defer outFile.Close()
	opts := &controlapi.SaveOpts{
		FilePayload: urpc.FilePayload{Files: []*os.File{outFile}},
		Metadata:    statefile.CompressionLevelFlateBestSpeed.ToMetadata(),
		Resume:      false,
	}
	saveOpts, err := ConvertToStateSaveOpts(opts)
	if err != nil {
		t.Fatalf("ConvertToStateSaveOpts() failed: %v", err)
	}
	defer saveOpts.Close()
	if err := Save(k, w, saveOpts, &opts.ExecOpts); err != nil {
		t.Fatalf("Save() failed: %v", err)
	}

	inFile, err := os.Open(statePath)
	if err != nil {
		t.Fatalf("os.Open(%s) failed: %v", statePath, err)
	}
	defer inFile.Close()
	reader, _, err := statefile.NewReader(inFile, nil)
	if err != nil {
		t.Fatalf("statefile.NewReader failed: %v", err)
	}
	defer reader.Close()
	restoredKernel, err := testutil.Boot()
	if err != nil {
		t.Fatalf("restored testutil.Boot() failed: %v", err)
	}
	defer restoredKernel.Timekeeper().Destroy()
	restoredKernel.GlobalInit().Release(restoredKernel.SupervisorContext())
	restoredKernel.TestOnlySetGlobalInit(nil)
	clocks := &restoreClocks{monotonic: time.Now().UnixNano(), realtime: time.Now().UnixNano()}
	result := make(chan error, 1)
	go func() {
		result <- restoredKernel.LoadFrom(restoredKernel.SupervisorContext(), reader, nil, nil, restoreNetworkArgs{}, clocks, &vfs.CompleteRestoreOptions{}, nil)
	}()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("LoadFrom() failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("LoadFrom() blocked before clocks were restored")
	}

	restoredKernel.Timekeeper().Resume(nil)
	restoredStack := restoredKernel.RootNetworkNamespace().Stack().(*netstack.Stack).Stack
	restoredProtocol := restoredStack.NetworkProtocolInstance(ipv4.ProtocolNumber).(stack.PendingUDPWriteNetworkProtocol)
	advanceAndWait := func(d time.Duration, wantUnicast, wantMulticast int) {
		clocks.Advance(d)
		deadline := time.Now().Add(time.Second)
		for {
			// An already-expired timer wakes the scheduler even when its next
			// expiration is before the externally advanced clock.
			restoredKernel.Timekeeper().AfterFunc(-time.Hour, func() {})
			unicast, multicast := 0, 0
			pending := restoredProtocol.PendingUDPWritePackets()
			for _, pkt := range pending {
				if h := pkt.NetworkHeader().Slice(); len(h) >= header.IPv4MinimumSize && header.IsV4MulticastAddress(header.IPv4(h).DestinationAddress()) {
					multicast++
				} else {
					unicast++
				}
				pkt.DecRef()
			}
			if unicast == wantUnicast && multicast == wantMulticast {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("restored pending packets = %d unicast and %d multicast, want %d unicast and %d multicast", unicast, multicast, wantUnicast, wantMulticast)
			}
			time.Sleep(time.Millisecond)
		}
	}
	advanceAndWait(11*time.Second, 1, 0)
	advanceAndWait(30*time.Second, 0, 0)
}

func TestSaveGraphEngineOverride(t *testing.T) {
	prevEngine := pkgstate.GraphEngineEnabled()
	defer pkgstate.EnableGraphEngine(prevEngine)

	for _, tc := range []struct {
		name           string
		processDefault bool
		override       bool
	}{
		{
			name:           "override_wire_with_graph",
			processDefault: false,
			override:       true,
		},
		{
			name:           "override_graph_with_wire",
			processDefault: true,
			override:       false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkgstate.EnableGraphEngine(tc.processDefault)
			defer pkgstate.EnableGraphEngine(prevEngine)

			k, err := testutil.Boot()
			if err != nil {
				t.Fatalf("testutil.Boot() failed: %v", err)
			}
			defer k.Timekeeper().Destroy()
			k.GlobalInit().Release(k.SupervisorContext())
			k.TestOnlySetGlobalInit(nil)
			w := watchdog.New(k, watchdog.Opts{TaskTimeout: time.Minute})
			defer w.Stop()

			statePath := filepath.Join(t.TempDir(), "checkpoint.img")
			outFile, err := os.Create(statePath)
			if err != nil {
				t.Fatalf("os.Create(%s) failed: %v", statePath, err)
			}
			defer outFile.Close()

			override := tc.override
			opts := &controlapi.SaveOpts{
				FilePayload: urpc.FilePayload{
					Files: []*os.File{outFile},
				},
				Metadata:    statefile.CompressionLevelFlateBestSpeed.ToMetadata(),
				Resume:      true,
				GraphEngine: &override,
			}

			saveOpts, err := ConvertToStateSaveOpts(opts)
			if err != nil {
				t.Fatalf("ConvertToStateSaveOpts() failed: %v", err)
			}
			defer saveOpts.Close()
			if err := Save(k, w, saveOpts, &opts.ExecOpts); err != nil {
				t.Fatalf("Save() failed: %v", err)
			}
			if err := PostResume(k, nil /* timeline */); err != nil {
				t.Fatalf("PostResume() failed: %v", err)
			}

			if got := pkgstate.GraphEngineEnabled(); got != tc.processDefault {
				t.Errorf("GraphEngineEnabled() after Save = %v, want preserved process default %v", got, tc.processDefault)
			}

			inFile, err := os.Open(statePath)
			if err != nil {
				t.Fatalf("os.Open(%s) failed: %v", statePath, err)
			}
			defer inFile.Close()
			rc, _, err := statefile.NewReader(inFile, nil)
			if err != nil {
				t.Fatalf("statefile.NewReader failed: %v", err)
			}
			defer rc.Close()

			hdr, err := pkgstate.ReadHeaderMode(&wire.Reader{Reader: rc})
			if err != nil {
				t.Fatalf("ReadHeaderMode failed: %v", err)
			}
			if !hdr.Object || hdr.Graph != tc.override {
				t.Errorf("saved header = %+v, want Object=true Graph=%v", hdr, tc.override)
			}
		})
	}
}
