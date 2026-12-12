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
	"fmt"
	"slices"
	"testing"
)

// newListWithFourMembers creates a list:set of size 4 that holds the hash:ip sets
// m0 to m3, and a fifth hash:ip set named "extra".
func newListWithFourMembers(t *testing.T, r *Registry, forceadd bool) {
	t.Helper()
	for i := range 4 {
		create(t, r, fmt.Sprintf("m%d", i), "hash:ip", FamilyIPv4, nil)
	}
	create(t, r, "extra", "hash:ip", FamilyIPv4, nil)
	create(t, r, "list", "list:set", FamilyUnspec, func(p *CreateParams) {
		p.Given |= GivenSize
		p.Size = 4
		if forceadd {
			p.Given |= GivenCadtFlags
			p.CadtFlags = CadtWithForceadd
		}
	})
	for i := range 4 {
		if got := uadt(r, "list", AdtAdd, Element{Has: HasName, Name: fmt.Sprintf("m%d", i)}, 0); got != 0 {
			t.Fatalf("add m%d = %d", i, got)
		}
	}
}

func memberNames(t *testing.T, r *Registry, name string) []string {
	t.Helper()
	var names []string
	for _, e := range listAll(t, r, name) {
		names = append(names, e.Name)
	}
	return names
}

func TestListSetDumpKeepsOriginalMembersInOrder(t *testing.T) {
	r, _ := newTestRegistry(t)
	newListWithFourMembers(t, r, false)
	d, err := r.NewDump("list", true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, _, ok, err := d.Next(); !ok || err != nil {
		t.Fatalf("Next: ok=%v err=%v", ok, err)
	}
	c := d.Cursor()
	read := func(want string) {
		t.Helper()
		if got, ok := c.Peek(); !ok || got.Name != want {
			t.Fatalf("Peek = %q, %t, want %q", got.Name, ok, want)
		}
		c.Advance()
	}
	read("m0")
	if got := uadt(r, "list", AdtDel, Element{Has: HasName, Name: "m0"}, 0); got != 0 {
		t.Fatalf("delete m0 = %d", got)
	}
	read("m1")
	before := Element{Has: HasName | HasNameRef | HasCadtFlags, Name: "extra", NameRef: "m1", CadtFlags: CadtBefore}
	if got := uadt(r, "list", AdtAdd, before, 0); got != 0 {
		t.Fatalf("insert before m1 = %d", got)
	}
	m2 := Element{Has: HasName, Name: "m2"}
	for _, op := range []Adt{AdtDel, AdtAdd} {
		if got := uadt(r, "list", op, m2, 0); got != 0 {
			t.Fatalf("operation %d on m2 = %d", op, got)
		}
	}
	read("m3")
	if got, ok := c.Peek(); ok {
		t.Errorf("unexpected member %q after m3", got.Name)
	}
}

func TestListSetSizeDoesNotLimitMembership(t *testing.T) {
	for _, forceadd := range []bool{false, true} {
		t.Run(fmt.Sprintf("forceadd=%t", forceadd), func(t *testing.T) {
			r, _ := newTestRegistry(t)
			newListWithFourMembers(t, r, forceadd)
			e := Element{Has: HasName | HasNameRef, Name: "extra", NameRef: "m1"}
			if got := uadt(r, "list", AdtAdd, e, 0); got != 0 {
				t.Fatalf("insert fifth member = %d", got)
			}
			want := []string{"m0", "m1", "extra", "m2", "m3"}
			if got := memberNames(t, r, "list"); !slices.Equal(got, want) {
				t.Errorf("members = %v, want %v", got, want)
			}
			for _, name := range want {
				if got := code(r.Destroy(name, false, false)); got != ErrBusy {
					t.Errorf("destroy %s = %d, want ErrBusy", name, got)
				}
			}
		})
	}
}

func TestListSetRefreshPreservesOmittedCounters(t *testing.T) {
	r, _ := newTestRegistry(t)
	create(t, r, "member", "hash:ip", FamilyIPv4, nil)
	create(t, r, "list", "list:set", FamilyUnspec, func(p *CreateParams) {
		p.Given, p.CadtFlags = GivenCadtFlags, CadtWithCounters|CadtWithComment
	})
	e := Element{Has: HasName | HasPackets | HasBytes, Name: "member", Packets: 5, Bytes: 70}
	if got := uadt(r, "list", AdtAdd, e, 0); got != 0 {
		t.Fatalf("initial add = %d", got)
	}
	for _, tc := range []struct {
		fields         Present
		packets, bytes uint64
	}{
		{HasComment, 5, 70},
		{HasPackets, 9, 70},
		{HasBytes, 9, 120},
	} {
		e := Element{Has: HasName | tc.fields, Name: "member", Comment: "new", Packets: 9, Bytes: 120}
		if got := uadt(r, "list", AdtAdd, e, FlagExist); got != 0 {
			t.Fatalf("refresh with fields %x = %d", tc.fields, got)
		}
		got := listAll(t, r, "list")
		if len(got) != 1 || got[0].Packets != tc.packets || got[0].Bytes != tc.bytes {
			t.Errorf("refresh with fields %x: got %+v, want %d packets, %d bytes", tc.fields, got, tc.packets, tc.bytes)
		}
	}
	if err := r.Destroy("list", false, false); err != nil {
		t.Fatal(err)
	}
	if err := r.Destroy("member", false, false); err != nil {
		t.Errorf("refresh leaked a member reference: %v", err)
	}
}

func TestListSetSizeHasOnlyAMinimum(t *testing.T) {
	r, _ := newTestRegistry(t)
	for _, tc := range []struct {
		name string
		size uint32
		want uint32
	}{
		{"small", 1, listMinSize},
		{"exact", 100, 100},
		{"huge", 1 << 30, 1 << 30},
	} {
		create(t, r, tc.name, "list:set", FamilyUnspec, func(p *CreateParams) {
			p.Given |= GivenSize
			p.Size = tc.size
		})
		d, err := r.NewDump(tc.name, true)
		if err != nil {
			t.Fatalf("NewDump(%s): %v", tc.name, err)
		}
		_, head, ok, _ := d.Next()
		d.Close()
		if !ok || !head.HasSize || head.Size != tc.want {
			t.Errorf("%s: header size = %d (present %v), want %d", tc.name, head.Size, head.HasSize, tc.want)
		}
	}
}

func TestListSetPositionTestSkipsTimedOutMembers(t *testing.T) {
	r, clock := newTestRegistry(t)
	for _, name := range []string{"a", "b", "c"} {
		create(t, r, name, "hash:ip", FamilyIPv4, nil)
	}
	create(t, r, "list", "list:set", FamilyUnspec, func(p *CreateParams) {
		p.Given |= GivenTimeout
		p.Timeout = 1000
	})
	add := func(name string, timeout uint32) {
		t.Helper()
		e := Element{Has: HasName | HasTimeout, Name: name, Timeout: timeout}
		if got := uadt(r, "list", AdtAdd, e, 0); got != 0 {
			t.Fatalf("add %s = %d", name, got)
		}
	}
	add("a", 1000)
	add("b", 5)
	add("c", 1000)

	before := Element{Has: HasName | HasNameRef | HasCadtFlags, Name: "a", NameRef: "c", CadtFlags: CadtBefore}
	if got := uadt(r, "list", AdtTest, before, 0); got != 0 {
		t.Fatalf("test of a before c while b lives = %d, want 0", got)
	}
	clock.now += 10 * 1e9
	if got := uadt(r, "list", AdtTest, before, 0); got != 1 {
		t.Errorf("test of a before c after b timed out = %d, want 1", got)
	}
}
