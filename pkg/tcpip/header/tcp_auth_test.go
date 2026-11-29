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

package header_test

import (
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func TestParseTCPAuthOption(t *testing.T) {
	md5 := append([]byte{header.TCPOptionMD5, header.TCPOptionMD5Length}, make([]byte, 16)...)
	ao := append([]byte{header.TCPOptionAO, 16, 1, 2}, make([]byte, 12)...)
	ts := append([]byte{header.TCPOptionNOP, header.TCPOptionNOP, header.TCPOptionTS, header.TCPOptionTSLength}, make([]byte, 8)...)
	cat := func(parts ...[]byte) []byte {
		var b []byte
		for _, p := range parts {
			b = append(b, p...)
		}
		return b
	}
	for _, test := range []struct {
		name string
		opts []byte
		want header.TCPAuthOption
		ok   bool
	}{
		{name: "none", opts: nil, ok: true},
		{name: "others only", opts: ts, ok: true},
		{name: "md5", opts: cat(ts, md5), want: header.TCPAuthOption{Kind: header.TCPOptionMD5, Offset: 12, Length: 18}, ok: true},
		{name: "md5 after the end of the options", opts: cat([]byte{header.TCPOptionEOL}, md5), ok: true},
		{name: "md5 twice", opts: cat(md5, md5)},
		{name: "md5 of the wrong length", opts: append([]byte{header.TCPOptionMD5, 16}, make([]byte, 14)...)},
		{name: "md5 cut off", opts: md5[:10]},
		{name: "md5 with no length", opts: cat(ts, []byte{header.TCPOptionMD5})},
		{name: "md5 before a malformed option", opts: cat(md5, []byte{header.TCPOptionWS, 0})},
		{name: "option of length zero", opts: []byte{header.TCPOptionWS, 0, 0, 0}},
		{name: "ao", opts: cat(ao, ts), want: header.TCPAuthOption{Kind: header.TCPOptionAO, Offset: 0, Length: 16}, ok: true},
		{name: "ao without a MAC", opts: []byte{header.TCPOptionAO, 4, 1, 2}, want: header.TCPAuthOption{Kind: header.TCPOptionAO, Offset: 0, Length: 4}, ok: true},
		{name: "ao and md5", opts: cat(md5, ao)},
		{name: "ao twice", opts: cat(ao, ao)},
		{name: "ao too short", opts: []byte{header.TCPOptionAO, 3, 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := header.ParseTCPAuthOption(test.opts)
			if got != test.want || ok != test.ok {
				t.Errorf("ParseTCPAuthOption(% x) = %+v, %t, want %+v, %t", test.opts, got, ok, test.want, test.ok)
			}
		})
	}
}

func FuzzParseTCPAuthOption(f *testing.F) {
	f.Add([]byte{})
	f.Add(append([]byte{header.TCPOptionNOP, header.TCPOptionNOP, header.TCPOptionMD5, header.TCPOptionMD5Length}, make([]byte, 16)...))
	f.Add([]byte{header.TCPOptionMSS, 4, 5, 0xb4, header.TCPOptionEOL, header.TCPOptionMD5})
	f.Add(append([]byte{header.TCPOptionAO, 16, 1, 2}, make([]byte, 12)...))
	f.Add([]byte{header.TCPOptionAO, 4, 1, 2, header.TCPOptionAO, 4, 1, 2})
	f.Fuzz(func(t *testing.T, opts []byte) {
		if len(opts) > header.TCPOptionsMaximumSize {
			return
		}
		opt, ok := header.ParseTCPAuthOption(opts)
		if !ok {
			if opt != (header.TCPAuthOption{}) {
				t.Fatalf("ParseTCPAuthOption(% x) failed and returned %+v", opts, opt)
			}
			return
		}
		switch opt.Kind {
		case 0:
			return
		case header.TCPOptionMD5:
			if opt.Length != header.TCPOptionMD5Length {
				t.Fatalf("ParseTCPAuthOption(% x) = %+v: wrong length", opts, opt)
			}
		case header.TCPOptionAO:
			if opt.Length < header.TCPOptionAOMinimumLength {
				t.Fatalf("ParseTCPAuthOption(% x) = %+v: too short", opts, opt)
			}
		default:
			t.Fatalf("ParseTCPAuthOption(% x) = %+v: unknown kind", opts, opt)
		}
		// The option is where it says, whole.
		if opt.Offset < 0 || opt.Offset+opt.Length > len(opts) || opts[opt.Offset] != opt.Kind || int(opts[opt.Offset+1]) != opt.Length {
			t.Fatalf("ParseTCPAuthOption(% x) = %+v: not there", opts, opt)
		}
	})
}
