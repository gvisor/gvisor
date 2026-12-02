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

package stack_test

import (
	"bytes"
	"context"
	"reflect"
	"testing"
	"unsafe"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/qdisc/fifo"
	"gvisor.dev/gvisor/pkg/tcpip/link/qdisc/tbf"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func qdiscForRestoreTest(nic any) stack.QueueingDiscipline {
	field := reflect.ValueOf(nic).Elem().FieldByName("qDisc")
	return *(*stack.QueueingDiscipline)(unsafe.Pointer(field.UnsafeAddr()))
}

func TestRestoredQdiscCloseReleasesPacketsOnce(t *testing.T) {
	for _, test := range []struct {
		name    string
		useFIFO bool
	}{
		{name: "fifo", useFIFO: true},
		{name: "tbf"},
	} {
		t.Run(test.name, func(t *testing.T) {
			clock := faketime.NewManualClock()
			original := stack.New(stack.Options{Clock: clock})
			defer original.Destroy()
			link := channel.New(1, 1500, "")
			link.LinkEPCapabilities |= stack.CapabilitySaveRestore
			var qdisc stack.QueueingDiscipline
			if test.useFIFO {
				qdisc = fifo.New(link, 1, 1)
			} else {
				var err error
				qdisc, err = tbf.New(link, clock, 1, 1500, 1)
				if err != nil {
					t.Fatalf("tbf.New: %v", err)
				}
			}
			if err := original.CreateNICWithOptions(1, link, stack.NICOptions{Kind: "tun", QDisc: qdisc}); err != nil {
				t.Fatalf("CreateNICWithOptions: %v", err)
			}
			original.Pause()
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{})
			if err := qdisc.WritePacket(pkt); err != nil {
				t.Fatalf("WritePacket: %v", err)
			}
			pkt.DecRef()
			var saved bytes.Buffer
			if _, err := state.Save(context.Background(), &saved, original); err != nil {
				t.Fatalf("state.Save: %v", err)
			}
			restored := stack.New(stack.Options{})
			if _, err := state.Load(context.Background(), &saved, restored); err != nil {
				t.Fatalf("state.Load: %v", err)
			}
			restored.Restore()
			nic, err := restored.GetNICByID(1)
			if err != nil {
				t.Fatalf("GetNICByID: %v", err)
			}
			restoredQdisc := qdiscForRestoreTest(nic)
			pending := restoredQdisc.(stack.PendingUDPWriteQueueingDiscipline).PendingUDPWritePackets()
			if len(pending) != 1 {
				t.Fatalf("restored pending packets = %d, want 1", len(pending))
			}
			if got := pending[0].ReadRefs(); got != 2 {
				t.Fatalf("reference count before closes = %d, want queue and test references", got)
			}
			restoredQdisc.Close()
			if got := pending[0].ReadRefs(); got != 1 {
				t.Errorf("reference count after first close = %d, want 1", got)
			}
			restoredQdisc.Close()
			if got := pending[0].ReadRefs(); got != 1 {
				t.Errorf("reference count after second close = %d, want 1", got)
			}
			if pending[0].ReadRefs() > 0 {
				pending[0].DecRef()
				restored.Destroy()
			}
		})
	}
}
