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

package genetlink

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
)

func noop(context.Context, *Request, *Reply) *syserr.Error { return nil }

// testRuns makes the family names unique for each run, so that -count=2 does
// not register a name twice.
var testRuns atomic.Int32

// uniqueName returns a family name that no other run of the tests uses.
func uniqueName(base string) string {
	return fmt.Sprintf("%s-%d", base, testRuns.Add(1))
}

// registerTestFamily registers f and removes it when the test ends.
func registerTestFamily(t *testing.T, f *Family) {
	t.Helper()
	RegisterFamily(f)
	t.Cleanup(func() {
		registryMu.Lock()
		defer registryMu.Unlock()
		delete(byID, f.id)
		delete(byName, f.Name)
		if nextID == f.id+1 {
			nextID = f.id
		}
	})
}

func TestRegisterFamilyAssignsIDsAfterTheController(t *testing.T) {
	f := &Family{Name: uniqueName("test-assign"), Version: 3, Ops: []Op{{Cmd: 1, Do: noop}}}
	registerTestFamily(t, f)
	if got := f.ID(); got != 0x13 {
		t.Errorf("first dynamic family ID = %#x, want 0x13", got)
	}
	registerTestFamily(t, &Family{Name: uniqueName("test-next")})
	for _, id := range []uint16{0x11, 0x12} {
		if fam := lookupID(id); fam != nil {
			t.Errorf("reserved ID %#x assigned to %q", id, fam.Name)
		}
	}
	if lookupID(f.ID()) != f || lookupName(f.Name) != f {
		t.Error("the registry does not find the family by ID and by name")
	}
	if c := lookupName("nlctrl"); c == nil || c.ID() != ControllerID {
		t.Errorf("nlctrl = %+v, want the ID %#x", c, ControllerID)
	}
	ids := map[uint16]bool{}
	for _, fam := range families() {
		if ids[fam.ID()] {
			t.Errorf("family ID %#x appears twice", fam.ID())
		}
		ids[fam.ID()] = true
	}
}

func TestRegisterFamilyRejectsInvalidFamilies(t *testing.T) {
	twice := uniqueName("test-twice")
	registerTestFamily(t, &Family{Name: twice})
	for name, f := range map[string]*Family{
		"duplicate name":  {Name: twice},
		"empty name":      {},
		"name too long":   {Name: strings.Repeat("x", maxNameLen)},
		"command no code": {Name: uniqueName("test-nocode"), Ops: []Op{{Cmd: 1}}},
		"duplicate command": {
			Name: uniqueName("t-dup"),
			Ops: []Op{
				{Cmd: 1, Do: noop},
				{Cmd: 1, Dump: ctrlDumpFamilies},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("RegisterFamily did not panic")
				}
			}()
			RegisterFamily(f)
		})
	}
}

func TestFillFamilyEncodesTheAttributesOfTheController(t *testing.T) {
	f := &Family{Name: "test-fill", Version: 4, HdrSize: 8, MaxAttr: 9, id: 0x42, Ops: []Op{
		{Cmd: 0, Flags: OpNetAdmin, Dump: nil, Do: noop},
		{Cmd: 5, Flags: OpNetAdmin, Do: nil, Dump: func(context.Context, *Request) (Dumper, *syserr.Error) { return nil, nil }},
	}}
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{})
	fillFamily(m, f)
	attrs, ok := ParseAttrs(nlmsg.AttrsView(m.Buffer()[linux.NetlinkMessageHeaderSize:]))
	if !ok {
		t.Fatal("ParseAttrs failed")
	}
	u32 := func(typ uint16) uint32 {
		v := attrs[typ]
		n, ok := v.Uint32()
		if !ok {
			t.Fatalf("attribute %d is not a u32", typ)
		}
		return n
	}
	id := attrs[ctrlAttrFamilyID]
	if got, _ := id.Uint16(); got != 0x42 {
		t.Errorf("family ID = %#x, want 0x42", got)
	}
	name := attrs[ctrlAttrFamilyName]
	if name.String() != "test-fill" {
		t.Errorf("family name = %q", name.String())
	}
	if u32(ctrlAttrVersion) != 4 || u32(ctrlAttrHdrSize) != 8 || u32(ctrlAttrMaxAttr) != 9 {
		t.Errorf("version, header size, and max attr = %d, %d, %d", u32(ctrlAttrVersion), u32(ctrlAttrHdrSize), u32(ctrlAttrMaxAttr))
	}
	entries, ok := ParseAttrs(nlmsg.AttrsView(attrs[ctrlAttrOps]))
	if !ok || len(entries) != 2 {
		t.Fatalf("ops = %v, %v, want two entries", entries, ok)
	}
	// Each entry has the 1-based position as its type.
	for pos, want := range map[uint16][2]uint32{1: {0, uint32(OpNetAdmin | opCapDo)}, 2: {5, uint32(OpNetAdmin | opCapDump)}} {
		op, ok := ParseAttrs(nlmsg.AttrsView(entries[pos]))
		if !ok {
			t.Fatalf("entry %d does not parse", pos)
		}
		idAttr, flagsAttr := op[ctrlAttrOpID], op[ctrlAttrOpFlags]
		gotID, _ := idAttr.Uint32()
		gotFlags, _ := flagsAttr.Uint32()
		if gotID != want[0] || gotFlags != want[1] {
			t.Errorf("entry %d = command %d with flags %#x, want command %d with flags %#x", pos, gotID, gotFlags, want[0], want[1])
		}
	}
}

func TestControllerFamilyMetadata(t *testing.T) {
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: ControllerID, Flags: linux.NLM_F_REQUEST})
	m.Put(primitive.AsByteSlice([]byte{ctrlCmdGetFamily, 2, 0, 0}))
	m.PutAttrString(ctrlAttrFamilyName, "nlctrl")
	ms := nlmsg.NewMessageSet(1, 2)
	if err := (&Protocol{}).ProcessMessage(context.Background(), nil, m, ms); err != nil {
		t.Fatalf("GETFAMILY: %v", err)
	}
	if len(ms.Messages) != 1 {
		t.Fatalf("got %d replies, want 1", len(ms.Messages))
	}
	parse := func(data []byte) map[uint16]nlmsg.BytesView {
		t.Helper()
		attrs, ok := ParseAttrs(nlmsg.AttrsView(data))
		if !ok {
			t.Fatalf("malformed attributes: %x", data)
		}
		return attrs
	}
	attrs := parse(ms.Messages[0].Buffer()[linux.NetlinkMessageHeaderSize+headerSize:])
	maxAttr := attrs[ctrlAttrMaxAttr]
	if n, ok := maxAttr.Uint32(); !ok || n != 0 {
		t.Errorf("nlctrl maxattr = %x, want u32 0", maxAttr)
	}
	op := parse(parse(attrs[ctrlAttrOps])[1])
	cmd, flags := op[ctrlAttrOpID], op[ctrlAttrOpFlags]
	if n, ok := cmd.Uint32(); !ok || n != ctrlCmdGetFamily {
		t.Fatalf("first nlctrl command = %x, want GETFAMILY", cmd)
	}
	if n, ok := flags.Uint32(); !ok || n != 0x0e {
		t.Errorf("GETFAMILY flags = %x, want DO | DUMP | HASPOL (0x0e)", flags)
	}
	groups := parse(attrs[7])
	if len(groups) != 1 {
		t.Fatalf("nlctrl multicast groups = %v, want only notify", groups)
	}
	group := parse(groups[1])
	name, id := group[1], group[2]
	if n, ok := id.Uint32(); !ok || n != 16 || string(name) != "notify\x00" {
		t.Errorf("nlctrl multicast group = %v, want notify with ID 16", group)
	}
}

func TestControllerFamilySelectors(t *testing.T) {
	tests := []struct {
		name   string
		id     uint16
		family string
		want   *syserr.Error
	}{
		{"missing", 0, "", syserr.ErrInvalidArgument},
		{"by id", ControllerID, "", nil},
		{"unknown id", 0xffff, "", syserr.ErrNoFileOrDir},
		{"name overrides id", 0xffff, "nlctrl", nil},
		{"unknown name overrides id", ControllerID, "not-registered", syserr.ErrNoFileOrDir},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: ControllerID})
			m.Put(primitive.AsByteSlice([]byte{ctrlCmdGetFamily, 2, 0, 0}))
			if tc.id != 0 {
				m.PutAttr(ctrlAttrFamilyID, primitive.AllocateUint16(tc.id))
			}
			if tc.family != "" {
				m.PutAttrString(ctrlAttrFamilyName, tc.family)
			}
			ms := nlmsg.NewMessageSet(1, 2)
			err := (&Protocol{}).ProcessMessage(context.Background(), nil, m, ms)
			if err != tc.want {
				t.Fatalf("ProcessMessage() = %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				return
			}
			if len(ms.Messages) != 1 {
				t.Fatalf("ProcessMessage() produced %d messages, want 1", len(ms.Messages))
			}
			reply := ms.Messages[0].Buffer()
			if got := ms.Messages[0].Header().Type; got != ControllerID {
				t.Errorf("reply type = %#x, want %#x", got, ControllerID)
			}
			if got := reply[linux.NetlinkMessageHeaderSize]; got != ctrlCmdNewFamily {
				t.Errorf("reply command = %#x, want %#x (CTRL_CMD_NEWFAMILY)", got, ctrlCmdNewFamily)
			}
		})
	}
}

func TestControllerLiberalAttributePolicy(t *testing.T) {
	type attr struct {
		typ   uint16
		value []byte
	}
	id := attr{ctrlAttrFamilyID, binary.NativeEndian.AppendUint16(nil, ControllerID)}
	wideID := attr{ctrlAttrFamilyID, binary.NativeEndian.AppendUint16(id.value, 0xffff)}
	shortID := attr{ctrlAttrFamilyID, []byte{0x10}}
	name := attr{ctrlAttrFamilyName, []byte("nlctrl\x00")}
	unknown := attr{ctrlAttrFamilyName, []byte("unknown\x00")}
	unterminated := attr{ctrlAttrFamilyName, []byte("nlctrl")}
	for _, tc := range []struct {
		name  string
		attrs []attr
		tail  []byte
		want  *syserr.Error
	}{
		{"wide ID", []attr{wideID}, nil, nil},
		{"short ID", []attr{shortID}, nil, syserr.ErrRange},
		{"short ID shadowed by ID", []attr{shortID, id}, nil, syserr.ErrRange},
		{"short ID overridden by name", []attr{shortID, name}, nil, syserr.ErrRange},
		{"unterminated name shadowed by name", []attr{unterminated, name}, nil, syserr.ErrInvalidArgument},
		{"overlong terminated name", []attr{{ctrlAttrFamilyName, []byte("nlctrl\x00more bytes")}}, nil, syserr.ErrRange},
		{"last name wins", []attr{unknown, name}, nil, nil},
		{"last name not found", []attr{name, unknown}, nil, syserr.ErrNoFileOrDir},
		{"name overrides later ID", []attr{unknown, id}, nil, syserr.ErrNoFileOrDir},
		{"trailing bytes", []attr{name}, []byte{1, 2, 3}, nil},
		{"trailing invalid attribute", []attr{id}, []byte{0, 0, 0, 0}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: ControllerID, Flags: linux.NLM_F_REQUEST})
			m.Put(primitive.AsByteSlice([]byte{ctrlCmdGetFamily, 2, 0, 0}))
			for _, a := range tc.attrs {
				m.PutAttr(a.typ, primitive.AsByteSlice(a.value))
			}
			m.Put(primitive.AsByteSlice(tc.tail))
			ms := nlmsg.NewMessageSet(1, 2)
			if err := (&Protocol{}).ProcessMessage(context.Background(), nil, m, ms); err != tc.want {
				t.Fatalf("GETFAMILY = %v, want %v", err, tc.want)
			}
			if tc.want == nil && (len(ms.Messages) != 1 || ms.Messages[0].Buffer()[linux.NetlinkMessageHeaderSize] != ctrlCmdNewFamily) {
				t.Error("GETFAMILY did not return a NEWFAMILY reply")
			}
		})
	}
}

func TestControllerDumpAttributePolicy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		typ   uint16
		value []byte
		tail  []byte
		want  *syserr.Error
	}{
		{"short ID", ctrlAttrFamilyID, []byte{16}, nil, syserr.ErrInvalidArgument},
		{"wide ID", ctrlAttrFamilyID, []byte{16, 0, 0, 0}, nil, syserr.ErrInvalidArgument},
		{"nested ID", ctrlAttrFamilyID | linux.NLA_F_NESTED, []byte{16, 0}, nil, syserr.ErrInvalidArgument},
		{"unterminated name", ctrlAttrFamilyName, []byte("nlctrl"), nil, syserr.ErrInvalidArgument},
		{"overlong name", ctrlAttrFamilyName, []byte("nlctrl\x00more bytes"), nil, syserr.ErrRange},
		{"unknown attribute", ctrlAttrVersion, []byte{2, 0, 0, 0}, nil, syserr.ErrInvalidArgument},
		{"trailing bytes", ctrlAttrFamilyID, []byte{16, 0}, []byte{1}, syserr.ErrInvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attrs nlmsg.NestedAttr
			attrs.PutAttr(tc.typ, primitive.AsByteSlice(tc.value))
			req := &Request{Attrs: nlmsg.AttrsView(append(attrs, tc.tail...))}
			dumper, err := ctrlDumpFamilies(context.Background(), req)
			if err != tc.want || dumper != nil {
				t.Fatalf("GETFAMILY dump = (%v, %v), want (nil, %v)", dumper, err, tc.want)
			}
		})
	}
}

func TestFamilyHeaderInRequest(t *testing.T) {
	var attrs nlmsg.NestedAttr
	attrs.PutAttr(7, nlmsg.PutU8(42))
	for _, tc := range []struct {
		name      string
		flags     uint16
		payload   []byte
		wantAttrs []byte
		wantErr   *syserr.Error
	}{
		{name: "truncated", payload: []byte{1}, wantErr: syserr.ErrInvalidArgument},
		{name: "unpadded", payload: []byte{1, 2}},
		{name: "dump with attributes", flags: linux.NLM_F_DUMP, payload: append([]byte{1, 2, 3, 4}, attrs...), wantAttrs: attrs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			check := func(req *Request) {
				t.Helper()
				called = true
				if !slices.Equal(req.FamilyHeader, []byte{1, 2}) || !slices.Equal(req.Attrs, tc.wantAttrs) {
					t.Errorf("family header = %x, attrs = %x; want 0102, %x", req.FamilyHeader, req.Attrs, tc.wantAttrs)
				}
			}
			f := &Family{Name: uniqueName("t-hdr"), HdrSize: 2, Ops: []Op{{
				Cmd: 1,
				Do: func(_ context.Context, req *Request, _ *Reply) *syserr.Error {
					check(req)
					return nil
				},
				Dump: func(_ context.Context, req *Request) (Dumper, *syserr.Error) {
					check(req)
					return &countDump{}, nil
				},
			}}}
			registerTestFamily(t, f)
			m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: f.ID(), Flags: linux.NLM_F_REQUEST | tc.flags})
			m.Put(primitive.AsByteSlice([]byte{1, 0, 0, 0}))
			m.Put(primitive.AsByteSlice(tc.payload))
			p := &Protocol{}
			s := netlink.NewTestSocket(t, p)
			err := p.ProcessMessage(context.Background(), s, m, nlmsg.NewMessageSet(1, 2))
			if err != tc.wantErr || called != (tc.wantErr == nil) {
				t.Fatalf("ProcessMessage = %v, handler called = %t; want %v, %t", err, called, tc.wantErr, tc.wantErr == nil)
			}
		})
	}
}

func TestFamilyHeaderInReplies(t *testing.T) {
	f := &Family{id: 0x42, Version: 3, HdrSize: 2}
	ms := nlmsg.NewMessageSet(1, 2)
	reply := &Reply{family: f, ms: ms}
	chunk := NewChunk(f, ms, 512)
	for _, m := range []*nlmsg.Message{reply.Message(1), chunk.Message(1)} {
		m.PutAttr(7, nlmsg.PutU8(42))
		body := m.Buffer()[linux.NetlinkMessageHeaderSize:]
		if len(body) < 8 || !slices.Equal(body[:8], []byte{1, 3, 0, 0, 0, 0, 0, 0}) {
			t.Fatalf("missing aligned family header: %x", body)
		}
		attrs, ok := ParseAttrs(body[8:])
		if !ok || !slices.Equal(attrs[7], []byte{42}) {
			t.Errorf("attributes after family header = %x, want type 7 with value 42", body[8:])
		}
	}
}

func TestControllerFinalAttributeLength(t *testing.T) {
	for _, tc := range []struct {
		name   string
		length uint16
		want   *syserr.Error
	}{
		{"unpadded", 11, nil},
		{"truncated payload", 12, syserr.ErrInvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Length: 31, Type: ControllerID, Flags: linux.NLM_F_REQUEST})
			m.Put(primitive.AsByteSlice([]byte{ctrlCmdGetFamily, 2, 0, 0}))
			m.Put(&linux.NetlinkAttrHeader{Length: tc.length, Type: ctrlAttrFamilyName})
			m.Put(primitive.AsByteSlice([]byte("nlctrl\x00")))
			msg, rest, ok := nlmsg.ParseMessage(m.Buffer())
			if !ok || len(rest) != 0 {
				t.Fatalf("ParseMessage: ok = %t, rest = %v", ok, rest)
			}
			ms := nlmsg.NewMessageSet(1, 2)
			if err := (&Protocol{}).ProcessMessage(context.Background(), nil, msg, ms); err != tc.want {
				t.Fatalf("ProcessMessage() = %v, want %v", err, tc.want)
			}
			if tc.want == nil && (len(ms.Messages) != 1 || ms.Messages[0].Buffer()[linux.NetlinkMessageHeaderSize] != ctrlCmdNewFamily) {
				t.Error("GETFAMILY did not return a NEWFAMILY reply")
			}
		})
	}
}

func TestParseAttrsClearsTheNestedFlag(t *testing.T) {
	var n nlmsg.NestedAttr
	n.PutAttr(7|linux.NLA_F_NESTED, nlmsg.PutU8(1))
	attrs, ok := ParseAttrs(nlmsg.AttrsView(n))
	if _, found := attrs[7]; !ok || !found {
		t.Errorf("ParseAttrs = %v, %v, want an attribute of type 7", attrs, ok)
	}
	if _, ok := ParseAttrs(nlmsg.AttrsView([]byte{9, 0, 1})); ok {
		t.Error("ParseAttrs accepted a truncated attribute")
	}
}

// countDump is a Dumper that adds messages of 200 bytes, numbered from zero,
// and records the size of each chunk.
type countDump struct {
	total, next int
	sizes       []int
	done        int
}

func (d *countDump) DumpChunk(_ context.Context, chunk *Chunk) (bool, *syserr.Error) {
	for d.next < d.total {
		m := chunk.Message(1)
		payload := make([]byte, 200)
		payload[0], payload[1], payload[2], payload[3] = byte(d.next), byte(d.next>>8), byte(d.next>>16), byte(d.next>>24)
		m.Put(primitive.AsByteSlice(payload))
		if chunk.Size() > chunk.Limit() && chunk.Count() > 1 {
			chunk.Discard()
			break
		}
		d.next++
	}
	d.sizes = append(d.sizes, chunk.Size())
	return d.next < d.total, nil
}

func (d *countDump) DumpDone() { d.done++ }

// messageNumbers returns the numbers in the payloads of the messages that a
// chunk holds.
func messageNumbers(ms *nlmsg.MessageSet) []int {
	var out []int
	for _, m := range ms.Messages {
		b := m.Buffer()[linux.NetlinkMessageHeaderSize+headerSize:]
		out = append(out, int(b[0])|int(b[1])<<8|int(b[2])<<16|int(b[3])<<24)
	}
	return out
}

// TestDumpOfAnySizeFitsOneChunkAtATime checks that a dump of 4 MiB, far above
// the 192 KiB that the old dump accepted, ends without an error. Each call of
// the adapter produces one chunk that stays within the limit of the reader.
func TestDumpOfAnySizeFitsOneChunkAtATime(t *testing.T) {
	f := &Family{Name: uniqueName("t-large"), id: 0x77}
	d := &countDump{total: 20000}
	a := &dumpAdapter{family: f, dumper: d}
	const limit = 3776
	next := 0
	for chunks := 0; ; chunks++ {
		ms := nlmsg.NewMessageSet(1, 2)
		ms.Multi = true
		more, err := a.DumpChunk(context.Background(), ms, limit)
		if err != nil {
			t.Fatalf("chunk %d failed with %v", chunks, err)
		}
		for _, n := range messageNumbers(ms) {
			if n != next {
				t.Fatalf("message %d has the number %d", next, n)
			}
			next++
		}
		if !more {
			break
		}
	}
	if next != d.total {
		t.Errorf("the dump sent %d messages, want %d", next, d.total)
	}
	for i, size := range d.sizes[:len(d.sizes)-1] {
		if size > limit {
			t.Errorf("chunk %d has %d bytes, want at most %d", i, size, limit)
		}
	}
	a.DumpDone()
	if d.done != 1 {
		t.Errorf("DumpDone ran %d times, want 1", d.done)
	}
}

// TestControllerDumpListsEveryFamilyAcrossChunks checks that the dump of
// nlctrl continues in later chunks when the chunk is small, and that it keeps
// the order of the family IDs.
func TestControllerDumpListsEveryFamilyAcrossChunks(t *testing.T) {
	want := []uint16{ControllerID}
	for range 5 {
		f := &Family{Name: uniqueName("t-chunks"), Ops: []Op{{Cmd: 1, Do: noop}}}
		registerTestFamily(t, f)
		want = append(want, f.ID())
	}
	slices.Sort(want)
	var attrs nlmsg.NestedAttr
	attrs.PutAttr(ctrlAttrFamilyID, primitive.AllocateUint16(0xffff))
	dumper, err := ctrlDumpFamilies(context.Background(), &Request{Attrs: nlmsg.AttrsView(attrs)})
	if err != nil {
		t.Fatalf("ctrlDumpFamilies failed with %v", err)
	}
	a := &dumpAdapter{family: lookupName("nlctrl"), dumper: dumper}
	var ids []uint16
	chunks := 0
	for {
		ms := nlmsg.NewMessageSet(1, 2)
		ms.Multi = true
		more, err := a.DumpChunk(context.Background(), ms, 300)
		if err != nil {
			t.Fatalf("chunk %d failed with %v", chunks, err)
		}
		chunks++
		for _, m := range ms.Messages {
			attrs, ok := ParseAttrs(nlmsg.AttrsView(m.Buffer()[linux.NetlinkMessageHeaderSize+headerSize:]))
			if !ok {
				t.Fatal("a family message does not parse")
			}
			v := attrs[ctrlAttrFamilyID]
			id, ok := v.Uint16()
			if !ok {
				t.Fatalf("invalid family ID in chunk %d: %x", chunks, v)
			}
			ids = append(ids, id)
		}
		if !more {
			break
		}
	}
	if !slices.Equal(ids, want) {
		t.Errorf("dumped family IDs = %#x, want %#x", ids, want)
	}
	if chunks < 2 {
		t.Errorf("the dump used %d chunks, want several for a 300-byte limit", chunks)
	}
	var _ netlink.Dumper = a
}
