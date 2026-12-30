// Copyright 2024 The gVisor Authors.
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

package gvisor2pcap_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/sniffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/test/testutil"
)

// TestGvisor2PCAP ensures that gVisor packet logs remain compatible with
// gvisor2pcap.
func TestGvisor2PCAP(t *testing.T) {
	tempDir := t.TempDir()
	tempIn := path.Join(tempDir, "in.log")
	in, err := os.Create(tempIn)
	if err != nil {
		t.Fatalf("couldn't create input file: %v", err)
	}

	// Capture sniffer output.
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: in}})

	// Run packets through the sniffer generate output.
	snfr := sniffer.New(nil)
	pkts := buildPackets()
	defer pkts.Reset()
	for _, pkt := range pkts.AsSlice() {
		if err := snfr.DumpPacket(sniffer.DirectionRecv, pkt.NetworkProtocolNumber, pkt, nil); err != nil {
			t.Fatalf("DumpPacket: %v", err)
		}
	}
	for _, pkt := range pkts.AsSlice() {
		if err := snfr.DumpPacket(sniffer.DirectionSend, pkt.NetworkProtocolNumber, pkt, nil); err != nil {
			t.Fatalf("DumpPacket: %v", err)
		}
	}

	testBinary(t, tempIn, tempDir)
}

func buildPackets() stack.PacketBufferList {
	// The various sizes and fields of generated packets are arbitrary.
	var pbl stack.PacketBufferList
	for _, ipGen := range []func([]byte, tcpip.TransportProtocolNumber) *stack.PacketBuffer{genIPv4, genIPv6} {
		for _, transportGen := range []func() ([]byte, tcpip.TransportProtocolNumber){genTCP, genUDP} {
			transHdr, proto := transportGen()
			pbl.PushBack(ipGen(transHdr, proto))
		}
	}
	return pbl
}

func genTCP() ([]byte, tcpip.TransportProtocolNumber) {
	tcp := header.TCP(make([]byte, header.TCPMinimumSize))
	tcp.Encode(&header.TCPFields{
		SeqNum:     800,
		AckNum:     902,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 4096,
	})
	return []byte(tcp), header.TCPProtocolNumber
}

func genUDP() ([]byte, tcpip.TransportProtocolNumber) {
	udp := header.UDP(make([]byte, header.UDPMinimumSize))
	udp.Encode(&header.UDPFields{
		SrcPort:  343,
		DstPort:  2401,
		Length:   uint16(len(udp)),
		Checksum: 0,
	})
	return []byte(udp), header.UDPProtocolNumber
}

func genIPv4(payload []byte, proto tcpip.TransportProtocolNumber) *stack.PacketBuffer {
	pktLen := uint16(header.IPv4MinimumSize + len(payload))
	pktData := make([]byte, header.IPv4MinimumSize)
	ip := header.IPv4(pktData)
	ip.Encode(&header.IPv4Fields{
		TOS:            0,
		TotalLength:    pktLen,
		ID:             1,
		Flags:          0,
		FragmentOffset: 0,
		TTL:            48,
		Protocol:       uint8(proto),
		SrcAddr:        netip.AddrFrom4([4]byte{1, 2, 3, 4}),
		DstAddr:        netip.AddrFrom4([4]byte{5, 6, 7, 8}),
	})
	ip.SetChecksum(42)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(append(pktData, payload...)),
	})
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	return pkt
}

func genIPv6(payload []byte, proto tcpip.TransportProtocolNumber) *stack.PacketBuffer {
	pktData := make([]byte, header.IPv6MinimumSize)
	ip := header.IPv6(pktData)
	ip.Encode(&header.IPv6Fields{
		TrafficClass:      1,
		FlowLabel:         2,
		PayloadLength:     uint16(len(payload)),
		TransportProtocol: proto,
		HopLimit:          78,
		SrcAddr:           netip.MustParseAddr("102:304:102:304:102:304:102:304"),
		DstAddr:           netip.MustParseAddr("506:708:506:708:506:708:506:708"),
		ExtensionHeaders:  header.IPv6ExtHdrSerializer{},
	})
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(append(pktData, payload...)),
	})
	pkt.NetworkProtocolNumber = header.IPv6ProtocolNumber
	return pkt
}

// TestGolden runs against the packet logs from `wget`. This is a larger,
// more realistic log than we could reasonably generate ourselves.
//
// One way to generate a new golden is via docker configured to run `runsc`
// with `--log-packets`. Build an image with wget and run
// `docker run --runtime runsc wget-image wget -4 google.com`
func TestGolden(t *testing.T) {
	tempDir := t.TempDir()
	packetLogFile, err := testutil.FindFile("tools/gvisor2pcap/wget.log")
	if err != nil {
		t.Fatalf("couldn't get log path: %v", err)
	}

	testBinary(t, packetLogFile, tempDir)
}

// TestGolden6 runs against the packet logs from `wget -6`. This is a larger,
// more realistic log than we could reasonably generate ourselves.
//
// One way to generate a new golden is via docker configured to run `runsc`
// with `--log-packets`. Build an image with wget and run
// `docker run --runtime runsc wget-image wget -6 google.com`
func TestGolden6(t *testing.T) {
	tempDir := t.TempDir()
	packetLogFile, err := testutil.FindFile("tools/gvisor2pcap/wget6.log")
	if err != nil {
		t.Fatalf("couldn't get log path: %v", err)
	}

	testBinary(t, packetLogFile, tempDir)
}

// allowedErrors matches output for packets that are known to be unhandled.
var allowedErrors = regexp.MustCompile("unhandled protocol (udp|arp|icmp)")

// logPrefix is the start of each line of sniffer output.
const logPrefix = "I0903 14:40:00.429095       1 sniffer.go:388] "

// Addresses, options and lengths for tcpLine. The data lengths are the largest
// ones for a packet without TCP options.
const (
	ipv4Addr    = "192.0.2.1"
	ipv6Addr    = "2001:db8::1"
	noOptions   = "options:{TS:false TSVal:0 TSEcr:0 SACKBlocks:[]}"
	maxIPv4Data = math.MaxUint16 - header.IPv4MinimumSize - header.TCPMinimumSize
	maxIPv6Data = header.IPv6MaximumPayloadSize - header.TCPMinimumSize
)

// tcpLine returns the sniffer output for a TCP packet.
func tcpLine(src, dst string, dataLen int, options string) string {
	return logPrefix + fmt.Sprintf("send tcp %s:45751 -> %s:80 len:%d id:0x0000 flags:    A    seqnum:1 ack:2 win:228 xsum:0x877a %s", src, dst, dataLen, options)
}

// TestPacketSize checks the size of the packet that a line of sniffer output is
// converted to.
func TestPacketSize(t *testing.T) {
	for _, tc := range []struct {
		name string
		line string
		want int
	}{
		{
			name: "largest IPv4 packet",
			line: tcpLine(ipv4Addr, ipv4Addr, maxIPv4Data, noOptions),
			want: math.MaxUint16,
		},
		{
			name: "largest IPv6 packet",
			line: tcpLine(ipv6Addr, ipv6Addr, maxIPv6Data, noOptions),
			want: header.IPv6MinimumSize + header.IPv6MaximumPayloadSize,
		},
		{
			name: "no window scale",
			line: tcpLine(ipv4Addr, ipv4Addr, 0, "options:{MSS:1460 WS:-1 TS:false TSVal:0 TSEcr:0 SACKPermitted:false Flags:        }"),
			want: header.IPv4MinimumSize + header.TCPMinimumSize + header.TCPOptionMSSLength,
		},
		{
			name: "window scale",
			line: tcpLine(ipv4Addr, ipv4Addr, 0, "options:{MSS:1460 WS:14 TS:false TSVal:0 TSEcr:0 SACKPermitted:false Flags:        }"),
			// A NOP aligns the window scale option.
			want: header.IPv4MinimumSize + header.TCPMinimumSize + header.TCPOptionMSSLength + 1 + header.TCPOptionWSLength,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tempDir := t.TempDir()
			tempIn := path.Join(tempDir, "in.log")
			if err := os.WriteFile(tempIn, []byte(tc.line+"\n"), 0644); err != nil {
				t.Fatalf("couldn't write input file: %v", err)
			}
			if got, want := testBinary(t, tempIn, tempDir), []int{tc.want}; !slices.Equal(got, want) {
				t.Errorf("got packets of sizes %d, want %d", got, want)
			}
		})
	}
}

// TestMalformedInput ensures that malformed packet log lines are skipped
// instead of crashing gvisor2pcap.
func TestMalformedInput(t *testing.T) {
	const tcp = "tcp 192.168.9.2:45751 -> 142.251.46.174:80 len:0 id:0x0000 flags:    A    seqnum:1 ack:2 win:228 xsum:0x877a "
	for _, tc := range []struct {
		name string
		line string
		want string
	}{
		{
			name: "multiple SACKBlocks terminators",
			line: logPrefix + "send " + tcp + "options:{TS:true TSVal:1 TSEcr:2 SACKBlocks:[] ] ]}",
			want: `unknown option "]"`,
		},
		{
			name: "unterminated SACKBlocks",
			line: logPrefix + "send " + tcp + "options:{TS:true TSVal:1 TSEcr:2 SACKBlocks:[",
			want: "unterminated SACKBlocks field",
		},
		{
			name: "missing SACKBlocks",
			line: logPrefix + "send " + tcp + "options:{TS:true TSVal:1 TSEcr:2",
			want: "bad missing SACKBlocks field",
		},
		{
			name: "missing window scale",
			line: logPrefix + "send " + tcp + "options:{MSS:1460",
			want: "bad window scale: ",
		},
		{
			name: "missing Flags",
			line: logPrefix + "send " + tcp + "options:{MSS:1460 WS:7 TS:true TSVal:1 TSEcr:0 SACKPermitted:true",
			want: `bad "Flags:"`,
		},
		{
			name: "unknown direction",
			line: logPrefix + "sending " + tcp + "options:{TS:true TSVal:1 TSEcr:2 SACKBlocks:[]}",
			want: "unknown direction ",
		},
		{
			name: "window scale too large",
			line: logPrefix + "send " + tcp + "options:{MSS:1460 WS:15 TS:true TSVal:1 TSEcr:0 SACKPermitted:true Flags:        }",
			want: "window scale 15 is larger than 14",
		},
		{
			name: "IPv4 source and IPv6 destination",
			line: tcpLine(ipv4Addr, ipv6Addr, 0, noOptions),
			want: "source 192.0.2.1 and destination 2001:db8::1 have different IP versions",
		},
		{
			name: "IPv6 source and IPv4 destination",
			line: tcpLine(ipv6Addr, ipv4Addr, 0, noOptions),
			want: "source 2001:db8::1 and destination 192.0.2.1 have different IP versions",
		},
		{
			name: "IPv4 packet too large",
			line: tcpLine(ipv4Addr, ipv4Addr, maxIPv4Data+1, noOptions),
			want: "IPv4 total length 65536 is larger than 65535",
		},
		{
			name: "IPv6 packet too large",
			line: tcpLine(ipv6Addr, ipv6Addr, maxIPv6Data+1, noOptions),
			want: "IPv6 payload length 65536 is larger than 65535",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tempDir := t.TempDir()
			tempIn := path.Join(tempDir, "in.log")
			if err := os.WriteFile(tempIn, []byte(tc.line+"\n"), 0644); err != nil {
				t.Fatalf("couldn't write input file: %v", err)
			}
			gvisor2pcap, err := testutil.FindFile("tools/gvisor2pcap/gvisor2pcap")
			if err != nil {
				t.Fatalf("couldn't get binary: %v", err)
			}
			cmd := exec.Command(gvisor2pcap, "--out", path.Join(tempDir, "out.pcap"), "--in", tempIn)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("command %v failed: %v: %s", cmd, err, output)
			}
			if want := "skipping line: " + tc.want; !strings.Contains(string(output), want) {
				t.Errorf("output does not contain %q: %s", want, output)
			}
		})
	}
}

// Sizes in the pcap format.
const (
	pcapFileHeaderSize   = 24
	pcapPacketHeaderSize = 16
)

// TestWriteError checks that gvisor2pcap fails if it can write the header of
// the output, but not the first packet.
func TestWriteError(t *testing.T) {
	gvisor2pcap, err := testutil.FindFile("tools/gvisor2pcap/gvisor2pcap")
	if err != nil {
		t.Fatalf("couldn't get binary: %v", err)
	}
	packetLogFile, err := testutil.FindFile("tools/gvisor2pcap/wget.log")
	if err != nil {
		t.Fatalf("couldn't get log path: %v", err)
	}

	// Only the header fits in a file that is as large as the header and that is
	// sealed against growth. A write beyond its end fails with EPERM.
	fd, err := unix.MemfdCreate("out.pcap", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatalf("MemfdCreate: %v", err)
	}
	out := os.NewFile(uintptr(fd), "out.pcap")
	defer func() {
		if err := out.Close(); err != nil {
			t.Errorf("couldn't close output: %v", err)
		}
	}()
	if err := out.Truncate(pcapFileHeaderSize); err != nil {
		t.Fatalf("couldn't resize output: %v", err)
	}
	if _, err := unix.FcntlInt(out.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_GROW); err != nil {
		t.Fatalf("couldn't seal output: %v", err)
	}

	cmd := exec.Command(gvisor2pcap, "--in", packetLogFile)
	var stderr bytes.Buffer
	cmd.Stdout = out
	cmd.Stderr = &stderr
	err = cmd.Run()
	if cmd.ProcessState.ExitCode() != 1 {
		t.Errorf("command %v = %v, want exit status 1; stderr: %s", cmd, err, &stderr)
	}
	if want := unix.EPERM.Error(); !strings.Contains(stderr.String(), want) {
		t.Errorf("command %v did not report %q; stderr: %s", cmd, want, &stderr)
	}
	var magic [4]byte
	if _, err := out.ReadAt(magic[:], 0); err != nil {
		t.Fatalf("couldn't read output: %v", err)
	}
	if magic == [4]byte{} {
		t.Errorf("command %v did not write the header; stderr: %s", cmd, &stderr)
	}
}

// tcpPacket matches the sniffer output for a packet that gvisor2pcap converts.
var tcpPacket = regexp.MustCompile(` (send|recv) tcp `)

// packetSizes returns the original size of each packet in a pcap file. It checks
// that the length in the IP header of the packet agrees.
func packetSizes(t *testing.T, pcap []byte) []int {
	t.Helper()
	if len(pcap) < pcapFileHeaderSize {
		t.Fatalf("pcap file has %d bytes, want at least %d", len(pcap), pcapFileHeaderSize)
	}
	var sizes []int
	for rest := pcap[pcapFileHeaderSize:]; len(rest) != 0; {
		if len(rest) < pcapPacketHeaderSize {
			t.Fatalf("header of packet %d has %d bytes, want %d", len(sizes), len(rest), pcapPacketHeaderSize)
		}
		size := pcapPacketHeaderSize + int(binary.LittleEndian.Uint32(rest[8:]))
		if len(rest) < size {
			t.Fatalf("packet %d has %d bytes, want %d", len(sizes), len(rest), size)
		}
		packet := rest[pcapPacketHeaderSize:size]
		var ipLen int
		switch version := header.IPVersion(packet); {
		case version == header.IPv4Version && len(packet) >= header.IPv4MinimumSize:
			ipLen = int(header.IPv4(packet).TotalLength())
		case version == header.IPv6Version && len(packet) >= header.IPv6MinimumSize:
			ipLen = header.IPv6MinimumSize + int(header.IPv6(packet).PayloadLength())
		default:
			t.Fatalf("packet %d does not start with an IP header: %x", len(sizes), packet)
		}
		originalSize := int(binary.LittleEndian.Uint32(rest[12:]))
		if ipLen != originalSize {
			t.Errorf("packet %d has length %d in its IP header, want %d", len(sizes), ipLen, originalSize)
		}
		sizes = append(sizes, originalSize)
		rest = rest[size:]
	}
	return sizes
}

// testBinary runs gvisor2pcap with an input and checks that packets are either
// handled or in the set of known unhandled packet types. It returns the sizes of
// the packets in the output.
func testBinary(t *testing.T, inputPath, outDir string) []int {
	t.Helper()
	// Run gvisor2pcap.
	gvisor2pcap, err := testutil.FindFile("tools/gvisor2pcap/gvisor2pcap")
	if err != nil {
		t.Fatalf("couldn't get binary: %v", err)
	}

	tempOut := path.Join(outDir, "out.pcap")
	cmd := exec.Command(gvisor2pcap, "--out", tempOut, "--in", inputPath)
	binaryOutput, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("couldn't start command %v: %v: %v", cmd, err, string(binaryOutput))
	}

	// Ensure that the output has every packet that gvisor2pcap can convert.
	input, err := os.ReadFile(inputPath)
	if err != nil {
		t.Fatalf("couldn't read input file %q: %v", inputPath, err)
	}
	output, err := os.ReadFile(tempOut)
	if err != nil {
		t.Fatalf("couldn't read output file %q: %v", tempOut, err)
	}
	want := len(tcpPacket.FindAll(input, -1))
	if want == 0 {
		t.Fatalf("input file %q has no TCP packets", inputPath)
	}
	sizes := packetSizes(t, output)
	if got := len(sizes); got != want {
		t.Errorf("got %d packets in %q, want %d", got, tempOut, want)
	}

	for _, line := range strings.Split(string(binaryOutput), "\n") {
		if len(line) > 0 && !allowedErrors.MatchString(line) {
			t.Errorf("unexpected error output: %q", line)
		}
	}
	return sizes
}
