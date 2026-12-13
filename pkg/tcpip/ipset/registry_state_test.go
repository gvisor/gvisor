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

package ipset

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
)

func TestRegistryRestoreRetainsRemainingLifetime(t *testing.T) {
	clock := faketime.NewManualClock()
	reg := NewRegistryWithClock(clock)
	create(t, reg, "timed", "hash:ip", FamilyIPv4, func(p *CreateParams) {
		p.Timeout, p.Given = 10, GivenTimeout
	})
	other := NewRegistryWithClock(clock)
	create(t, other, "timed", "hash:ip", FamilyIPv4, nil)
	entry := hostElem("192.0.2.42")
	if got := uadt(reg, "timed", AdtAdd, entry, 0); got != 0 {
		t.Fatalf("add timed entry: %d", got)
	}
	if got := uadt(other, "timed", AdtTest, entry, 0); got > 0 {
		t.Fatal("another namespace contains the added entry")
	}
	clock.Advance(3 * time.Second)

	var image bytes.Buffer
	if _, err := state.Save(t.Context(), &image, &reg); err != nil {
		t.Fatalf("save timed registry: %v", err)
	}
	var restored *Registry
	if _, err := state.Load(t.Context(), &image, &restored); err != nil {
		t.Fatalf("load timed registry: %v", err)
	}
	restoredClock := restored.clockSource.(*faketime.ManualClock)
	restoredClock.Advance(6 * time.Second)
	if got := uadt(restored, "timed", AdtTest, entry, 0); got <= 0 {
		t.Fatal("entry did not retain the remainder of its lifetime")
	}
	restoredClock.Advance(2 * time.Second)
	if got := uadt(restored, "timed", AdtTest, entry, 0); got > 0 {
		t.Fatal("entry is still present after its remaining lifetime")
	}
}

func TestRestoreDumpAfterSlotReuse(t *testing.T) {
	r, _ := newTestRegistry(t)
	const maxElem = 4
	create(t, r, "s", "hash:ip", FamilyIPv4, func(p *CreateParams) {
		p.Given, p.MaxElem = GivenMaxElem, maxElem
	})
	if got := uadt(r, "s", AdtAdd, netElem("192.0.2.0", 30), 0); got != 0 {
		t.Fatalf("seed = %d", got)
	}
	d, err := r.NewDump("s", true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, _, ok, err := d.Next(); err != nil || !ok {
		t.Fatalf("start dump: ok=%t err=%v", ok, err)
	}
	c := d.Cursor()
	if e, ok := c.Peek(); !ok || e.IP != ip4("192.0.2.0") {
		t.Fatalf("first element = %v, %t", e.IP, ok)
	}
	c.Advance()
	if e, ok := c.Peek(); !ok || e.IP != ip4("192.0.2.1") {
		t.Fatalf("second element = %v, %t", e.IP, ok)
	}
	if got := uadt(r, "s", AdtDel, hostElem("192.0.2.0"), 0); got != 0 {
		t.Fatalf("delete consumed element = %d", got)
	}
	if got := uadt(r, "s", AdtAdd, hostElem("192.0.2.4"), 0); got != 0 {
		t.Fatalf("add replacement = %d", got)
	}

	var image bytes.Buffer
	if _, err := state.Save(t.Context(), &image, &d); err != nil {
		t.Fatal(err)
	}
	var restored *Dump
	if _, err := state.Load(t.Context(), &image, &restored); err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	c = restored.Cursor()
	replace := func(from, to byte) {
		t.Helper()
		old := Element{Has: HasIP, IP: Addr{192, 0, 2, from}}
		next := Element{Has: HasIP, IP: Addr{192, 0, 2, to}}
		if got := uadt(restored.reg, "s", AdtDel, old, 0); got != 0 {
			t.Fatalf("delete restored %v = %d", old.IP, got)
		}
		if got := uadt(restored.reg, "s", AdtAdd, next, 0); got != 0 {
			t.Fatalf("insert restored %v = %d", next.IP, got)
		}
		s := restored.cur
		s.mu.Lock()
		slots, capacity := len(s.store.entries), cap(s.store.entries)
		s.mu.Unlock()
		if slots != maxElem || capacity > 2*maxElem {
			t.Fatalf("replacement %v retained %d slots (capacity %d) for maxelem %d", next.IP, slots, capacity, maxElem)
		}
	}
	replace(1, 5)
	for range 16 {
		replace(4, 6)
		replace(6, 4)
	}
	for _, want := range []string{"192.0.2.2", "192.0.2.3"} {
		if e, ok := c.Peek(); !ok || e.IP != ip4(want) {
			t.Fatalf("restored dump returned %v, %t; want %s", e.IP, ok, want)
		}
		c.Advance()
	}
	if e, ok := c.Peek(); ok {
		t.Fatalf("restored dump returned replacement %v", e.IP)
	}
	got := listAll(t, restored.reg, "s")
	want := []string{"192.0.2.2", "192.0.2.3", "192.0.2.5", "192.0.2.4"}
	if len(got) != len(want) {
		t.Fatalf("fresh dump = %v, want %v", got, want)
	}
	for i, ip := range want {
		if got[i].IP != ip4(ip) {
			t.Errorf("fresh dump entry %d = %v, want %s", i, got[i].IP, ip)
		}
	}
}

func TestRestoredBitmapCursorSurvivesCompaction(t *testing.T) {
	r := NewRegistry(1, nil)
	create(t, r, "ports", "bitmap:port", FamilyUnspec, func(p *CreateParams) {
		p.Given, p.PortTo = GivenPortFrom|GivenPortTo, 3
	})
	for _, port := range []uint16{0, 2, 3, 1} {
		if got := uadt(r, "ports", AdtAdd, Element{Has: HasPort, Port: port}, 0); got != 0 {
			t.Fatalf("add port %d: %d", port, got)
		}
	}
	d, err := r.NewDump("ports", true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, _, ok, err := d.Next(); err != nil || !ok {
		t.Fatalf("start dump: ok=%t err=%v", ok, err)
	}
	if e, ok := d.Cursor().Peek(); !ok || e.Port != 0 {
		t.Fatalf("first port = %d, %t; want 0", e.Port, ok)
	}
	d.Cursor().Advance()
	var image bytes.Buffer
	if _, err := state.Save(t.Context(), &image, &d); err != nil {
		t.Fatal(err)
	}
	var restored *Dump
	if _, err := state.Load(t.Context(), &image, &restored); err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	for _, op := range []Adt{AdtDel, AdtAdd} {
		if got := uadt(restored.reg, "ports", op, Element{Has: HasPort, Port: 2}, 0); got != 0 {
			t.Fatalf("operation %d on port 2: %d", op, got)
		}
	}
	c := restored.Cursor()
	for _, want := range []uint16{1, 3} {
		if e, ok := c.Peek(); !ok || e.Port != want {
			t.Fatalf("resumed port = %d, %t; want %d", e.Port, ok, want)
		}
		c.Advance()
	}
	if e, ok := c.Peek(); ok {
		t.Fatalf("unexpected port %d after dump", e.Port)
	}
}

func TestNamedDumpRejectsReusedSlot(t *testing.T) {
	reg := NewRegistry(1, nil)
	create(t, reg, "original", "hash:ip", FamilyIPv4, nil)
	dump, err := reg.NewDump("original", true)
	if err != nil {
		t.Fatalf("start named dump: %v", err)
	}
	t.Cleanup(dump.Close)
	if err := reg.Destroy("original", false, false); err != nil {
		t.Fatalf("destroy original: %v", err)
	}
	create(t, reg, "replacement", "hash:ip", FamilyIPv4, nil)
	info, _, ok, err := dump.Next()
	var ipsetErr *Error
	if ok || !errors.As(err, &ipsetErr) || ipsetErr.Code != errnoENOENT {
		t.Fatalf("dump of removed set returned %+v, %t, %v; want ENOENT", info, ok, err)
	}
}
