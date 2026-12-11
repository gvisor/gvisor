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
