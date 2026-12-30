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

package listeners

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for _, ls := range [][]Listener{
		{},
		{{Port: 80, IPv4: true}},
		{
			{Port: 80, IPv4: true, IPv6: true},
			{Port: 53, UDP: true, IPv6: true},
			{Port: 65535, IPv4: true, Addr: netip.MustParseAddr("10.0.0.1")},
			{Port: 1, UDP: true, IPv6: true, Addr: netip.MustParseAddr("fd00::1")},
		},
	} {
		got, err := Unmarshal(Marshal(ls))
		if err != nil {
			t.Errorf("Unmarshal(Marshal(%v)): %v", ls, err)
		} else if !slices.Equal(got, ls) {
			t.Errorf("Unmarshal(Marshal(%v)) = %v", ls, got)
		}
	}
}

func TestMarshalMax(t *testing.T) {
	ls := make([]Listener, Max+1)
	for i := range ls {
		ls[i] = Listener{Port: uint16(i + 1), IPv4: true}
	}
	b := Marshal(ls)
	if len(b) != MaxMessageSize {
		t.Errorf("len(Marshal()) = %d, want %d", len(b), MaxMessageSize)
	}
	got, err := Unmarshal(b)
	if err != nil {
		t.Fatalf("Unmarshal(): %v", err)
	}
	if !slices.Equal(got, ls[:Max]) {
		t.Errorf("Unmarshal() did not return the first %d listeners", Max)
	}
}

func TestUnmarshalInvalid(t *testing.T) {
	valid := Marshal([]Listener{{Port: 80, IPv4: true}})
	mutate := func(i int, v byte) []byte {
		b := slices.Clone(valid)
		b[i] = v
		return b
	}
	for name, b := range map[string][]byte{
		"empty":         {},
		"short header":  {version, 0, 0},
		"version":       mutate(0, version+1),
		"unknown flag":  mutate(headerSize, 0x80|flagIPv4),
		"no IP version": mutate(headerSize, 0),
		"padding":       mutate(headerSize+1, 1),
		"port 0":        mutate(headerSize+3, 0),
		"truncated":     valid[:len(valid)-1],
		"too many":      append(slices.Clone(valid), bytes.Repeat(valid[headerSize:], Max)...),
	} {
		if ls, err := Unmarshal(b); err == nil {
			t.Errorf("%s: Unmarshal() = %v, want error", name, ls)
		}
	}
}

func FuzzUnmarshal(f *testing.F) {
	f.Add(Marshal([]Listener{{Port: 80, IPv4: true}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		ls, err := Unmarshal(b)
		if err != nil {
			return
		}
		again, err := Unmarshal(Marshal(ls))
		if err != nil || !slices.Equal(ls, again) {
			t.Errorf("round trip of %v = %v, %v", ls, again, err)
		}
	})
}
