// Copyright 2018 The gVisor Authors.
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

package tcp_timestamp_test

import (
	"bytes"
	"math"
	"math/rand"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checker"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp/test/e2e"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp/testing/context"
	"gvisor.dev/gvisor/pkg/waiter"
)

// createConnectedWithTimestampOption creates and connects c.ep with the
// timestamp option enabled.
func createConnectedWithTimestampOption(c *context.Context) *context.RawEndpoint {
	return c.CreateConnectedWithOptionsNoDelay(header.TCPSynOptions{TS: true, TSVal: 1})
}

// TestTimeStampEnabledConnect tests that netstack sends the timestamp option on
// an active connect and sets the TS Echo Reply fields correctly when the
// SYN-ACK also indicates support for the TS option and provides a TSVal.
func TestTimeStampEnabledConnect(t *testing.T) {
	c := context.New(t, e2e.DefaultMTU)
	defer c.Cleanup()

	rep := createConnectedWithTimestampOption(c)

	// Register for read and validate that we have data to read.
	we, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	c.WQ.EventRegister(&we)
	defer c.WQ.EventUnregister(&we)

	// The following tests ensure that TS option once enabled behaves
	// correctly as described in
	// https://tools.ietf.org/html/rfc7323#section-4.3.
	//
	// We are not testing delayed ACKs here, but we do test out of order
	// packet delivery and filling the sequence number hole created due to
	// the out of order packet.
	//
	// The test also verifies that the sequence numbers and timestamps are
	// as expected.
	data := []byte{1, 2, 3}

	// First we increment tsVal by a small amount.
	tsVal := rep.TSVal + 100
	rep.SendPacketWithTS(data, tsVal)
	rep.VerifyACKWithTS(tsVal)

	// Next we send an out of order packet.
	rep.NextSeqNum += 3
	tsVal += 200
	rep.SendPacketWithTS(data, tsVal)

	// The ACK should contain the original sequenceNumber and an older TS.
	rep.NextSeqNum -= 6
	rep.VerifyACKWithTS(tsVal - 200)

	// Next we fill the hole and the returned ACK should contain the
	// cumulative sequence number acking all data sent till now and have the
	// latest timestamp sent below in its TSEcr field.
	tsVal -= 100
	rep.SendPacketWithTS(data, tsVal)
	rep.NextSeqNum += 3
	rep.VerifyACKWithTS(tsVal)

	// Increment tsVal by a large value that doesn't result in a wrap around.
	tsVal += 0x7fffffff
	rep.SendPacketWithTS(data, tsVal)
	rep.VerifyACKWithTS(tsVal)

	// Increment tsVal again by a large value which should cause the
	// timestamp value to wrap around. The returned ACK should contain the
	// wrapped around timestamp in its tsEcr field and not the tsVal from
	// the previous packet sent above.
	tsVal += 0x7fffffff
	rep.SendPacketWithTS(data, tsVal)
	rep.VerifyACKWithTS(tsVal)

	select {
	case <-ch:
	case <-time.After(1 * time.Second):
		t.Fatalf("Timed out waiting for data to arrive")
	}

	// There should be 5 views to read and each of them should
	// contain the same data.
	for i := 0; i < 5; i++ {
		buf := make([]byte, len(data))
		w := tcpip.SliceWriter(buf)
		result, err := c.EP.Read(&w, tcpip.ReadOptions{})
		if err != nil {
			t.Fatalf("Unexpected error from Read: %v", err)
		}
		if diff := cmp.Diff(tcpip.ReadResult{
			Count: len(buf),
			Total: len(buf),
		}, result, checker.IgnoreCmpPath("ControlMessages"), cmpopts.EquateComparable(netip.Addr{})); diff != "" {
			t.Errorf("Read: unexpected result (-want +got):\n%s", diff)
		}
		if got, want := buf, data; !bytes.Equal(got, want) {
			t.Fatalf("Data is different: got: %v, want: %v", got, want)
		}
	}
}

// TestOldTimestamp tests which segments with an older timestamp than the most
// recent one are accepted.
func TestOldTimestamp(t *testing.T) {
	const recent = 1 << 31
	for _, tc := range []struct {
		name     string
		recent   uint32
		tsVal    uint32
		idle     time.Duration
		accepted bool
		tsEcr    uint32
	}{
		{name: "one tick", recent: recent, tsVal: recent - 1, accepted: true, tsEcr: recent},
		{name: "two ticks", recent: recent, tsVal: recent - 2, tsEcr: recent},
		{name: "half of the range", recent: recent, tsVal: recent - math.MaxInt32, tsEcr: recent},
		{name: "across zero", recent: 1, tsVal: math.MaxUint32, tsEcr: 1},
		{name: "recent is zero", recent: 0, tsVal: math.MaxUint32, accepted: true, tsEcr: math.MaxUint32},
		{name: "before expiry", recent: recent, tsVal: recent - 2, idle: 24*24*time.Hour - 1, tsEcr: recent},
		{name: "after expiry", recent: recent, tsVal: recent - 2, idle: 24 * 24 * time.Hour, accepted: true, tsEcr: recent - 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := faketime.NewManualClock()
			c := context.NewWithOpts(t, context.Options{
				EnableV4: true,
				MTU:      e2e.DefaultMTU,
				Clock:    clock,
			})
			defer c.Cleanup()
			rep := c.CreateConnectedWithOptionsNoDelay(header.TCPSynOptions{TS: true, TSVal: tc.recent})
			clock.Advance(tc.idle)

			data := []byte{1, 2, 3}
			seq := rep.NextSeqNum
			rep.SendPacketWithTS(data, tc.tsVal)
			if !tc.accepted {
				rep.NextSeqNum = seq
			}
			rep.VerifyACKWithTS(tc.tsEcr)
		})
	}
}

// connectWithClosedWindow creates and connects c.EP, and fills its receive
// window. The most recent timestamp of the connection is tsVal.
func connectWithClosedWindow(t *testing.T, c *context.Context, tsVal uint32) *context.RawEndpoint {
	t.Helper()
	// The endpoint advertises half of its receive buffer, so a single
	// rcvBufSize segment closes the window while leaving room in the buffer
	// for a zero-window probe to be queued.
	const rcvBufSize = 4096
	rcvBufOpt := tcpip.TCPReceiveBufferSizeRangeOption{Min: 1, Default: rcvBufSize * 2, Max: rcvBufSize * 2}
	if err := c.Stack().SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBufOpt); err != nil {
		t.Fatalf("SetTransportProtocolOption(%d, &%#v) failed: %s", tcp.ProtocolNumber, rcvBufOpt, err)
	}
	c.WindowScale = uint8(tcp.FindWndScale(rcvBufSize * 2))

	rep := createConnectedWithTimestampOption(c)

	// Fill the receive window without reading from the endpoint.
	rep.SendPacketWithTS(make([]byte, rcvBufSize), tsVal)
	ack := rep.VerifyAndReturnACKWithTS(tsVal)
	defer ack.Release()
	checker.IPv4(t, ack, checker.TCP(checker.TCPWindow(0)))
	return rep
}

// TestForgedTimestamp tests that a segment with an ACK number that the peer
// cannot send does not change the recent timestamp. Otherwise the endpoint would
// reject the next segments of the peer.
func TestForgedTimestamp(t *testing.T) {
	const recent = 1000
	for _, ack := range []struct {
		name  string
		delta seqnum.Size
	}{
		{name: "old", delta: math.MaxUint32},
		{name: "future", delta: 1},
	} {
		t.Run(ack.name, func(t *testing.T) {
			t.Run("pure ACK", func(t *testing.T) {
				c := context.New(t, e2e.DefaultMTU)
				defer c.Cleanup()
				rep := c.CreateConnectedWithOptionsNoDelay(header.TCPSynOptions{TS: true, TSVal: recent})

				ackNum := rep.AckNum
				rep.AckNum = ackNum.Add(ack.delta)
				rep.SendPacketWithTS(nil, recent+math.MaxInt32)
				rep.AckNum = ackNum
				rep.SendPacketWithTS([]byte{1}, recent+1)
				rep.VerifyACKWithTS(recent + 1)
			})
			t.Run("zero window probe", func(t *testing.T) {
				c := context.New(t, e2e.DefaultMTU)
				defer c.Cleanup()
				rep := connectWithClosedWindow(t, c, recent)

				rcvNxt := rep.NextSeqNum
				ackNum := rep.AckNum
				rep.AckNum = ackNum.Add(ack.delta)
				rep.SendPacketWithTS([]byte{1}, recent+math.MaxInt32)
				rep.AckNum = ackNum
				rep.NextSeqNum = rcvNxt
				rep.VerifyACKWithTS(recent)
			})
		})
	}
}

// TestOldTimestampDuplicateACK tests which duplicate ACKs with an old timestamp
// add to the SACK scoreboard.
func TestOldTimestampDuplicateACK(t *testing.T) {
	const recent = 1 << 31
	const rto = 200
	for _, tc := range []struct {
		name        string
		age         uint32
		windowDelta int
		ackDelta    seqnum.Size
		flags       header.TCPFlags
		accepted    bool
	}{
		{name: "within RTO", age: rto, accepted: true},
		{name: "beyond RTO", age: rto + 1},
		{name: "smaller window", age: rto, windowDelta: -1},
		{name: "larger window", age: rto, windowDelta: 1},
		{name: "new ACK number", age: rto, ackDelta: 1},
		{name: "FIN", age: rto, flags: header.TCPFlagFin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := context.NewWithOpts(t, context.Options{
				EnableV4: true,
				MTU:      e2e.DefaultMTU,
				Clock:    faketime.NewManualClock(),
			})
			defer c.Cleanup()
			// The clock never advances, so the RTO is the minimum.
			minRTO := tcpip.TCPMinRTOOption(rto * time.Millisecond)
			if err := c.Stack().SetTransportProtocolOption(tcp.ProtocolNumber, &minRTO); err != nil {
				t.Fatalf("SetTransportProtocolOption(%d, &%T(%d)): %s", tcp.ProtocolNumber, minRTO, minRTO, err)
			}
			// Without RACK, three SACK blocks start fast recovery at once.
			recovery := tcpip.TCPRecovery(0)
			if err := c.Stack().SetTransportProtocolOption(tcp.ProtocolNumber, &recovery); err != nil {
				t.Fatalf("SetTransportProtocolOption(%d, &%T(%d)): %s", tcp.ProtocolNumber, recovery, recovery, err)
			}
			rep := c.CreateConnectedWithOptionsNoDelay(header.TCPSynOptions{TS: true, TSVal: recent, SACKPermitted: true})

			const payload = 100
			write := func() {
				t.Helper()
				if _, err := c.EP.Write(bytes.NewReader(make([]byte, payload)), tcpip.WriteOptions{}); err != nil {
					t.Fatalf("Write failed: %s", err)
				}
				c.GetPacket().Release()
			}
			// The endpoint starts fast recovery only after it got an ACK for
			// data.
			write()
			rep.AckNum = rep.AckNum.Add(payload)
			rep.SendPacketWithTS(nil, recent)
			for i := 0; i < 6; i++ {
				write()
			}

			options := make([]byte, header.TCPOptionsMaximumSize)
			n := header.EncodeNOP(options)
			n += header.EncodeNOP(options[n:])
			n += header.EncodeTSOption(recent-tc.age, rep.RecentTS, options[n:])
			n += header.EncodeNOP(options[n:])
			n += header.EncodeNOP(options[n:])
			// Every second segment is lost.
			n += header.EncodeSACKBlocks([]header.SACKBlock{
				{Start: rep.AckNum.Add(1 * payload), End: rep.AckNum.Add(2 * payload)},
				{Start: rep.AckNum.Add(3 * payload), End: rep.AckNum.Add(4 * payload)},
				{Start: rep.AckNum.Add(5 * payload), End: rep.AckNum.Add(6 * payload)},
			}, options[n:])
			rep.WndSize += seqnum.Size(tc.windowDelta)
			rep.AckNum = rep.AckNum.Add(tc.ackDelta)
			rep.Flags |= tc.flags
			rep.SendPacket(nil, options[:n])

			// The endpoint retransmits the first segment, or answers a
			// segment that it rejects.
			pkt := c.GetPacket()
			defer pkt.Release()
			checker.IPv4(t, pkt, checker.TCP(checker.TCPAckNum(uint32(rep.NextSeqNum))))
			retransmitted := len(header.TCP(header.IPv4(pkt.AsSlice()).Payload()).Payload()) != 0
			if retransmitted != tc.accepted {
				t.Errorf("got retransmitted = %t, want %t", retransmitted, tc.accepted)
			}
		})
	}
}

// TestOldTimestampReset tests that a RST closes the connection if its timestamp
// is old. A RST does not get to the timestamp check of other segments; this
// test guards against moving that check to a place where it does.
func TestOldTimestampReset(t *testing.T) {
	c := context.New(t, e2e.DefaultMTU)
	defer c.Cleanup()
	const recent = 1 << 31
	rep := c.CreateConnectedWithOptionsNoDelay(header.TCPSynOptions{TS: true, TSVal: recent})

	flags := rep.Flags
	rep.Flags = header.TCPFlagRst
	rep.SendPacketWithTS(nil, recent-1<<30)

	// The endpoint would answer this segment with an ACK if it was still open.
	rep.Flags = flags
	rep.SendPacketWithTS([]byte{1}, recent)
	pkt := c.GetPacket()
	defer pkt.Release()
	checker.IPv4(t, pkt, checker.TCP(checker.TCPFlagsMatch(header.TCPFlagRst, header.TCPFlagRst)))
}

// TestOldTimestampDuplicateData tests that a segment with an old timestamp that
// starts with received data is dropped, also if new data follows, and that the
// received data is reported as a duplicate.
func TestOldTimestampDuplicateData(t *testing.T) {
	c := context.New(t, e2e.DefaultMTU)
	defer c.Cleanup()
	rep := c.CreateConnectedWithOptionsNoDelay(header.TCPSynOptions{TS: true, TSVal: 1000, SACKPermitted: true})

	data := []byte{1, 2, 3}
	start := rep.NextSeqNum
	rep.SendPacketWithTS(data, 2000)
	rep.VerifyACKWithTS(2000)

	end := rep.NextSeqNum
	rep.NextSeqNum = start
	rep.SendPacketWithTS(append(data, 4), 1000)
	rep.NextSeqNum = end
	rep.VerifyACKHasSACK([]header.SACKBlock{{Start: start, End: end}})
}

// TestTimeStampZeroWindowProbe tests that the ACK of a zero-window probe at
// RCV.NXT echoes the probe's TSval, as RFC 7323 section 4.3 rule 2 requires.
func TestTimeStampZeroWindowProbe(t *testing.T) {
	c := context.New(t, e2e.DefaultMTU)
	defer c.Cleanup()
	const recent = 1000
	rep := connectWithClosedWindow(t, c, recent)

	// Send a one byte zero-window probe at RCV.NXT with a newer TSval.
	rcvNxt := rep.NextSeqNum
	const tsVal = recent + 100
	rep.SendPacketWithTS([]byte{1}, tsVal)
	ack := c.GetPacket()
	defer ack.Release()
	checker.IPv4(t, ack,
		checker.TCP(
			checker.DstPort(rep.SrcPort),
			checker.TCPFlags(header.TCPFlagAck),
			checker.TCPAckNum(uint32(rcvNxt)),
			checker.TCPWindow(0),
			checker.TCPTimestampChecker(true, 0, tsVal),
		),
	)
}

// TestTimeStampDisabledConnect tests that netstack sends timestamp option on an
// active connect but if the SYN-ACK doesn't specify the TS option then
// timestamp option is not enabled and future packets do not contain a
// timestamp.
func TestTimeStampDisabledConnect(t *testing.T) {
	c := context.New(t, e2e.DefaultMTU)
	defer c.Cleanup()

	c.CreateConnectedWithOptionsNoDelay(header.TCPSynOptions{})
}

func timeStampEnabledAccept(t *testing.T, cookieEnabled bool, wndScale int, wndSize uint16) {
	c := context.New(t, e2e.DefaultMTU)
	defer c.Cleanup()

	if cookieEnabled {
		opt := tcpip.TCPAlwaysUseSynCookies(true)
		if err := c.Stack().SetTransportProtocolOption(tcp.ProtocolNumber, &opt); err != nil {
			t.Fatalf("SetTransportProtocolOption(%d, &%T(%t)): %s", tcp.ProtocolNumber, opt, opt, err)
		}
	}

	t.Logf("Test w/ CookieEnabled = %v", cookieEnabled)
	tsVal := rand.Uint32()
	c.AcceptWithOptionsNoDelay(wndScale, header.TCPSynOptions{MSS: e2e.DefaultIPv4MSS, TS: true, TSVal: tsVal})

	// Now send some data and validate that timestamp is echoed correctly in the ACK.
	data := []byte{1, 2, 3}

	var r bytes.Reader
	r.Reset(data)
	if _, err := c.EP.Write(&r, tcpip.WriteOptions{}); err != nil {
		t.Fatalf("Unexpected error from Write: %s", err)
	}

	// Check that data is received and that the timestamp option TSEcr field
	// matches the expected value.
	b := c.GetPacket()
	defer b.Release()
	checker.IPv4(t, b,
		// Add 12 bytes for the timestamp option + 2 NOPs to align at 4
		// byte boundary.
		checker.PayloadLen(len(data)+header.TCPMinimumSize+12),
		checker.TCP(
			checker.DstPort(context.TestPort),
			checker.TCPSeqNum(uint32(c.IRS)+1),
			checker.TCPAckNum(790),
			checker.TCPWindow(wndSize),
			checker.TCPFlagsMatch(header.TCPFlagAck, ^header.TCPFlagPsh),
			checker.TCPTimestampChecker(true, 0, tsVal+1),
		),
	)
}

// TestTimeStampEnabledAccept tests that if the SYN on a passive connect
// specifies the Timestamp option then the Timestamp option is sent on a SYN-ACK
// and echoes the tsVal field of the original SYN in the tcEcr field of the
// SYN-ACK. We cover the cases where SYN cookies are enabled/disabled and verify
// that Timestamp option is enabled in both cases if requested in the original
// SYN.
func TestTimeStampEnabledAccept(t *testing.T) {
	testCases := []struct {
		cookieEnabled bool
		wndScale      int
		wndSize       uint16
	}{
		{true, -1, 0xffff}, // When cookie is used window scaling is disabled.
		// DefaultReceiveBufferSize is 1MB >> 5. Advertised window will be 1/2 of that.
		{false, 5, 0x4000},
	}
	for _, tc := range testCases {
		timeStampEnabledAccept(t, tc.cookieEnabled, tc.wndScale, tc.wndSize)
	}
}

func timeStampDisabledAccept(t *testing.T, cookieEnabled bool, wndScale int, wndSize uint16) {
	c := context.New(t, e2e.DefaultMTU)
	defer c.Cleanup()

	if cookieEnabled {
		opt := tcpip.TCPAlwaysUseSynCookies(true)
		if err := c.Stack().SetTransportProtocolOption(tcp.ProtocolNumber, &opt); err != nil {
			t.Fatalf("SetTransportProtocolOption(%d, &%T(%t)): %s", tcp.ProtocolNumber, opt, opt, err)
		}
	}

	t.Logf("Test w/ CookieEnabled = %v", cookieEnabled)
	c.AcceptWithOptionsNoDelay(wndScale, header.TCPSynOptions{MSS: e2e.DefaultIPv4MSS})

	// Now send some data with the accepted connection endpoint and validate
	// that no timestamp option is sent in the TCP segment.
	data := []byte{1, 2, 3}

	var r bytes.Reader
	r.Reset(data)
	if _, err := c.EP.Write(&r, tcpip.WriteOptions{}); err != nil {
		t.Fatalf("Unexpected error from Write: %s", err)
	}

	// Check that data is received and that the timestamp option is disabled
	// when SYN cookies are enabled/disabled.
	b := c.GetPacket()
	defer b.Release()
	checker.IPv4(t, b,
		checker.PayloadLen(len(data)+header.TCPMinimumSize),
		checker.TCP(
			checker.DstPort(context.TestPort),
			checker.TCPSeqNum(uint32(c.IRS)+1),
			checker.TCPAckNum(790),
			checker.TCPWindow(wndSize),
			checker.TCPFlagsMatch(header.TCPFlagAck, ^header.TCPFlagPsh),
			checker.TCPTimestampChecker(false, 0, 0),
		),
	)
}

// TestTimeStampDisabledAccept tests that Timestamp option is not used when the
// peer doesn't advertise it and connection is established with Accept().
func TestTimeStampDisabledAccept(t *testing.T) {
	testCases := []struct {
		cookieEnabled bool
		wndScale      int
		wndSize       uint16
	}{
		{true, -1, 0xffff}, // When cookie is used window scaling is disabled.
		// DefaultReceiveBufferSize is 1MB >> 5. Advertised window will be half of
		// that.
		{false, 5, 0x4000},
	}
	for _, tc := range testCases {
		timeStampDisabledAccept(t, tc.cookieEnabled, tc.wndScale, tc.wndSize)
	}
}

func TestSendGreaterThanMTUWithOptions(t *testing.T) {
	const maxPayload = 100
	c := context.New(t, uint32(header.TCPMinimumSize+header.IPv4MinimumSize+maxPayload))
	defer c.Cleanup()

	createConnectedWithTimestampOption(c)
	e2e.CheckBrokenUpWrite(t, c, maxPayload)
}

func TestSegmentNotDroppedWhenTimestampMissing(t *testing.T) {
	const maxPayload = 100
	c := context.New(t, uint32(header.TCPMinimumSize+header.IPv4MinimumSize+maxPayload))
	defer c.Cleanup()

	rep := createConnectedWithTimestampOption(c)

	// Register for read.
	we, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	c.WQ.EventRegister(&we)
	defer c.WQ.EventUnregister(&we)

	droppedPacketsStat := c.Stack().Stats().DroppedPackets
	droppedPackets := droppedPacketsStat.Value()
	data := []byte{1, 2, 3}
	// Send a packet with no TCP options/timestamp.
	rep.SendPacket(data, nil)

	select {
	case <-ch:
	case <-time.After(1 * time.Second):
		t.Fatalf("Timed out waiting for data to arrive")
	}

	// Assert that DroppedPackets was not incremented.
	if got, want := droppedPacketsStat.Value(), droppedPackets; got != want {
		t.Fatalf("incorrect number of dropped packets, got: %v, want: %v", got, want)
	}

	// Issue a read and we should data.
	var buf bytes.Buffer
	result, err := c.EP.Read(&buf, tcpip.ReadOptions{})
	if err != nil {
		t.Fatalf("Unexpected error from Read: %v", err)
	}
	if diff := cmp.Diff(tcpip.ReadResult{
		Count: buf.Len(),
		Total: buf.Len(),
	}, result, checker.IgnoreCmpPath("ControlMessages"), cmpopts.EquateComparable(netip.Addr{})); diff != "" {
		t.Errorf("Read: unexpected result (-want +got):\n%s", diff)
	}
	if got, want := buf.Bytes(), data; !bytes.Equal(got, want) {
		t.Fatalf("Data is different: got: %v, want: %v", got, want)
	}
}

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	// Allow TCP async work to complete to avoid false reports of leaks.
	// TODO(gvisor.dev/issue/5940): Use fake clock in tests.
	time.Sleep(1 * time.Second)
	refs.DoLeakCheck()
	os.Exit(code)
}
