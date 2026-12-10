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

package stack

import (
	"math/rand/v2"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// TestConnTrackSYNReopenUnlinksRetiredTuples checks that repeated reopens of
// one tuple unlink the retired connection's tuples instead of leaving them
// for the reaper, so the table holds only the live connection no matter how
// many times the tuple reopens.
func TestConnTrackSYNReopenUnlinksRetiredTuples(t *testing.T) {
	clock := faketime.NewManualClock()
	ct := ConnTrack{clock: clock}
	ct.init()

	reopenSyn := ctSegment{fromClient: true, flags: header.TCPFlagSyn, seq: 9000}
	complete := []ctSegment{
		{flags: header.TCPFlagSyn | header.TCPFlagAck, seq: 5000, ack: 9001},
		{fromClient: true, flags: header.TCPFlagAck, seq: 9001, ack: 5001},
	}
	reset := ctSegment{fromClient: true, flags: header.TCPFlagRst | header.TCPFlagAck, seq: 9001, ack: 5001}

	prev := ctSend(t, &ct, reopenSyn)
	for i := 0; i < 16; i++ {
		for _, s := range complete {
			if cn := ctSend(t, &ct, s); cn != prev {
				t.Fatalf("iteration %d: handshake segment started a new connection", i)
			}
		}
		if cn := ctSend(t, &ct, reset); cn != prev {
			t.Fatalf("iteration %d: reset started a new connection", i)
		}
		next := ctSend(t, &ct, reopenSyn)
		if next == prev {
			t.Fatalf("iteration %d: reopen SYN did not start a new connection", i)
		}
		prev = next
	}
	// Each reopen unlinks the retired connection's tuples, so the table
	// holds only the live connection instead of one dead pair per reopen.
	ct.checkNumTuples(t, 2)
	ct.reapEverything()
	ct.checkNumTuples(t, 2)
}

func TestConnTrackConcurrentReopenKeepsOneNATBinding(t *testing.T) {
	ct := ConnTrack{clock: faketime.NewManualClock(), rng: rand.New(rand.NewPCG(0, 0))}
	ct.init()
	pkt := ctPacket(ctHandshake[0])
	tid, disposition := getTupleID(pkt)
	pkt.DecRef()
	if disposition != getTupleIDOKAndAllowNewConn {
		t.Fatal("test SYN cannot start a connection")
	}

	// Exercise the ordered unlock path regardless of the hash of the fixture.
	replyBucket, originalBucket := 0, 0
	for seed := range uint32(numBuckets) {
		ct.seed = seed
		replyBucket = ct.bucketWithTableLength(tid.reply(), numBuckets)
		originalBucket = ct.bucketWithTableLength(tid, numBuckets)
		if replyBucket < originalBucket {
			break
		}
	}
	if replyBucket >= originalBucket {
		t.Fatal("could not place reply before original in the table")
	}

	old := ctSend(t, &ct, ctHandshake[0])
	refused := ctSegment{flags: header.TCPFlagRst | header.TCPFlagAck, ack: 1001}
	if got := ctSend(t, &ct, refused); got != old {
		t.Fatal("refusal did not track the original connection")
	}

	ct.mu.RLock()
	lower := &ct.buckets[replyBucket]
	ct.mu.RUnlock()
	lower.mu.Lock()
	reopen := ctSegment{fromClient: true, flags: header.TCPFlagSyn, seq: 9000}
	replacements := make(chan *tuple, 2)
	for range 2 {
		go func() {
			pkt := ctPacket(reopen)
			tup := ct.getConnAndUpdate(pkt, true /* skipChecksumValidation */)
			pkt.DecRef()
			replacements <- tup
		}()
	}
	// One SYN has to release the original bucket while waiting to unlink the
	// old reply. The other can publish a replacement while that lock is free.
	first := <-replacements
	lower.mu.Unlock()
	second := <-replacements

	for i, tup := range []*tuple{first, second} {
		if tup == nil || tup.conn == old {
			t.Fatalf("SYN %d did not get a replacement: %p", i, tup)
		}
		ports := PortOrIdentRange{Start: 7000 + uint16(i), Size: 1}
		if !tup.conn.ConfigureNAT(ports, netip.Addr{}, DNAT, true, false) || !tup.conn.finalize() {
			t.Fatalf("SYN %d could not confirm its NAT binding", i)
		}
	}
	ct.checkNumTuples(t, 2)
	if first != second || ct.connForTID(tid) != first {
		t.Fatal("concurrent reopen SYNs did not share the published original")
	}
	mappedReply := tid.reply()
	mappedReply.srcPortOrEchoRequestIdent = 7000
	if got := ct.connForTID(mappedReply); got == nil || got.conn != first.conn {
		t.Fatal("first NAT binding is not reachable in the reply direction")
	}
	mappedReply.srcPortOrEchoRequestIdent = 7001
	if ct.connForTID(mappedReply) != nil {
		t.Fatal("a second reply binding survived for the same original")
	}
}

func TestConnTrackKeepsConfirmedReplyKey(t *testing.T) {
	for _, natType := range []NATType{DNAT, SNAT} {
		t.Run(natType.String(), func(t *testing.T) {
			ct := ConnTrack{clock: faketime.NewManualClock()}
			ct.init()
			cn := ctRun(t, &ct, ctHandshake)
			replyID := cn.original.tupleID.reply()

			pkt := ctPacket(ctHandshake[2])
			defer pkt.DecRef()
			ct.GetConnAndUpdatePkt(pkt, true /* skipChecksumValidation */)
			if !pkt.IsNATConfigured(natType) {
				t.Fatal("confirmed flow would revisit the NAT rules")
			}
			if !pkt.ConfigureNAT(PortOrIdentRange{Size: 1}, netip.MustParseAddr("1.0.0.3"), natType, false, true) {
				t.Fatal("a newly added NAT rule rejected a confirmed flow")
			}
			if pkt.IsNATApplied(natType) {
				t.Fatal("a newly added NAT rule changed a confirmed flow")
			}
			hook := NFOutput
			if natType == SNAT {
				hook = NFPostrouting
			}
			if NFTApplyNAT(pkt, hook, nil) {
				t.Fatal("the confirmed flow unexpectedly has a NAT binding to apply")
			}
			if got := ct.connForTID(replyID); got != &cn.reply {
				t.Fatalf("lookup of confirmed reply = %p, want %p", got, &cn.reply)
			}

			reset := ctSegment{fromClient: true, flags: header.TCPFlagRst | header.TCPFlagAck, seq: 1001, ack: 5001}
			if got := ctSend(t, &ct, reset); got != cn {
				t.Fatal("reset did not use the existing binding")
			}
			reopen := ctSegment{fromClient: true, flags: header.TCPFlagSyn, seq: 9000}
			if got := ctSend(t, &ct, reopen); got == cn {
				t.Fatal("reopen SYN reused the confirmed flow")
			}
			ct.checkNumTuples(t, 2)
		})
	}
}

func TestConnTrackExpiredBindingCannotReviveAfterReplacement(t *testing.T) {
	clock := faketime.NewManualClock()
	ct := ConnTrack{clock: clock, rng: rand.New(rand.NewPCG(0, 0))}
	ct.init()
	old := ctRun(t, &ct, ctHandshake)
	reset := ctSegment{fromClient: true, flags: header.TCPFlagRst | header.TCPFlagAck, seq: 1001, ack: 5001}
	if got := ctSend(t, &ct, reset); got != old {
		t.Fatal("reset did not use the original binding")
	}

	late := ctPacket(ctHandshake[2])
	defer late.DecRef()
	inFlight := ct.connForTID(old.original.tupleID)
	if inFlight == nil || inFlight.conn != old {
		t.Fatal("could not acquire the old binding before expiration")
	}
	clock.Advance(unestablishedTimeout + unestablishedTimeout/2)

	syn := ctPacket(ctSegment{fromClient: true, flags: header.TCPFlagSyn, seq: 9000})
	defer syn.DecRef()
	ct.GetConnAndUpdatePkt(syn, true /* skipChecksumValidation */)
	if syn.tuple == nil || syn.tuple.conn == old {
		t.Fatal("retry SYN did not replace the expired binding")
	}
	if !syn.ConfigureNAT(PortOrIdentRange{Start: 7000, Size: 1}, netip.Addr{}, DNAT, true, false) || !syn.FinalizeConnTrack() {
		t.Fatal("could not confirm the new binding")
	}

	inFlight.conn.update(late, inFlight.reply)
	if got := old.expiresIn(); got != 0 {
		t.Errorf("in-flight update revived the expired binding for %v", got)
	}
	oldReplyID := old.original.tupleID.reply()
	if got := ct.connForTID(oldReplyID); got != nil {
		t.Errorf("old reply key is still reachable through tuple %p", got)
	}
	newReplyID := oldReplyID
	newReplyID.srcPortOrEchoRequestIdent = 7000
	if got := ct.connForTID(newReplyID); got == nil || got.conn != syn.tuple.conn {
		t.Errorf("new reply key did not find the replacement: %p", got)
	}
	ct.checkNumTuples(t, 2)
}

func TestConnTrackDoesNotConfirmReapedOriginal(t *testing.T) {
	clock := faketime.NewManualClock()
	ct := ConnTrack{clock: clock}
	ct.init()
	pkt := ctPacket(ctHandshake[0])
	defer pkt.DecRef()
	ct.GetConnAndUpdatePkt(pkt, true /* skipChecksumValidation */)
	if !pkt.IsConnTrackConfigured() {
		t.Fatal("test SYN did not start a connection")
	}

	clock.Advance(2 * unestablishedTimeout)
	ct.reapEverything()
	ct.checkNumTuples(t, 0)
	if pkt.FinalizeConnTrack() {
		t.Fatal("confirmed a connection after reaping its original tuple")
	}
	ct.checkNumTuples(t, 0)
}

func TestConnTrackReapsAdjacentTuplesInOneBucket(t *testing.T) {
	clock := faketime.NewManualClock()
	ct := ConnTrack{clock: clock}
	// The minimum table size scanned by one reaper call is 128 buckets.
	const tableSize = 128
	ct.buckets = make([]bucket, tableSize)
	pkt := ctPacket(ctHandshake[0])
	defer pkt.DecRef()
	tcp := header.TCP(pkt.TransportHeader().Slice())
	var bucketID int
	for i := range 2 {
		found := false
		for port := 1 + i*32768; port < (i+1)*32768; port++ {
			tcp.SetDestinationPort(uint16(port))
			tid, _ := getTupleID(pkt)
			n := ct.bucketWithTableLength(tid, tableSize)
			if n != ct.bucketWithTableLength(tid.reply(), tableSize) || (i == 1 && n != bucketID) {
				continue
			}
			bucketID = n
			found = true
			break
		}
		if !found {
			t.Fatalf("could not place connection %d and its reply in the shared bucket", i)
		}
		tup := ct.getConnAndUpdate(pkt, true /* skipChecksumValidation */)
		if tup == nil || !tup.conn.finalize() {
			t.Fatalf("could not confirm connection %d", i)
		}
	}
	ct.checkNumTuples(t, 4)
	clock.Advance(2 * unestablishedTimeout)
	ct.reapUnused(bucketID, 0)
	ct.checkNumTuples(t, 0)
}
