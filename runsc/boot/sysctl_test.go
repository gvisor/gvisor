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

package boot

import (
	"math"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/sentry/socket/hostinet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netstack"
	"gvisor.dev/gvisor/pkg/tcpip"
)

func TestParsePortRange(t *testing.T) {
	for _, test := range []struct {
		val       string
		wantStart uint16
		wantEnd   uint16
		wantErr   bool
	}{
		{val: "32768 60999", wantStart: 32768, wantEnd: 60999},
		{val: "16000 65535", wantStart: 16000, wantEnd: 65535},
		{val: "1024 65535", wantStart: 1024, wantEnd: 65535},
		{val: "65535 65535", wantStart: 65535, wantEnd: 65535},
		{val: "  32768\t60999\n", wantStart: 32768, wantEnd: 60999},
		{val: "", wantErr: true},
		{val: "1023 65535", wantErr: true},
		{val: "1000 2000", wantErr: true},
		{val: "0 65535", wantErr: true},
		{val: "0 0", wantErr: true},
		{val: "32768", wantErr: true},
		{val: "32768 60999 61000", wantErr: true},
		{val: "abc def", wantErr: true},
		{val: "32768 abc", wantErr: true},
		{val: "-1 65535", wantErr: true},
		{val: "0 -1", wantErr: true},
		{val: "65536 65537", wantErr: true},
		{val: "0 65536", wantErr: true},
		{val: "40000 30000", wantErr: true},
	} {
		t.Run(test.val, func(t *testing.T) {
			start, end, err := parsePortRange(test.val)
			if (err != nil) != test.wantErr {
				t.Fatalf("parsePortRange(%q) = (%d, %d, %v), wantErr = %t", test.val, start, end, err, test.wantErr)
			}
			if err == nil && (start != test.wantStart || end != test.wantEnd) {
				t.Errorf("parsePortRange(%q) = (%d, %d), want (%d, %d)", test.val, start, end, test.wantStart, test.wantEnd)
			}
		})
	}
}

func TestSetPortRangeFromSpec(t *testing.T) {
	creator := &sandboxNetstackCreator{
		clock: tcpip.NewStdClock(),
		uid:   &testUniqueIDProvider{},
	}
	inetStack, err := creator.CreateStack()
	if err != nil {
		t.Fatalf("CreateStack(): %v", err)
	}
	s := inetStack.(*netstack.Stack)
	defer s.Stack.Destroy()

	for _, test := range []struct {
		name      string
		sysctl    map[string]string
		wantStart uint16
		wantEnd   uint16
		wantErr   bool
	}{
		{
			name:      "NoSysctl",
			wantStart: 16000,
			wantEnd:   math.MaxUint16,
		},
		{
			name:      "OtherSysctl",
			sysctl:    map[string]string{"fs.nr_open": "1024"},
			wantStart: 16000,
			wantEnd:   math.MaxUint16,
		},
		{
			name:      "PortRange",
			sysctl:    map[string]string{portRangeSysctl: "40000 40100"},
			wantStart: 40000,
			wantEnd:   40100,
		},
		{
			name:      "LowStart",
			sysctl:    map[string]string{portRangeSysctl: "1000 2000"},
			wantStart: 16000,
			wantEnd:   math.MaxUint16,
			wantErr:   true,
		},
		{
			// A start of 0 with end 65535 would overflow the uint16
			// ephemeral port count in PortManager.SetPortRange.
			name:      "ZeroStart",
			sysctl:    map[string]string{portRangeSysctl: "0 65535"},
			wantStart: 16000,
			wantEnd:   math.MaxUint16,
			wantErr:   true,
		},
		{
			name:      "InvalidRange",
			sysctl:    map[string]string{portRangeSysctl: "40000 30000"},
			wantStart: 16000,
			wantEnd:   math.MaxUint16,
			wantErr:   true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Reset to the default range before each case.
			if err := s.Stack.SetPortRange(16000, math.MaxUint16); err != nil {
				t.Fatalf("SetPortRange(16000, %d): %v", math.MaxUint16, err)
			}
			spec := &specs.Spec{Linux: &specs.Linux{Sysctl: test.sysctl}}
			err := setPortRangeFromSpec(s, spec)
			if (err != nil) != test.wantErr {
				t.Fatalf("setPortRangeFromSpec() = %v, wantErr = %t", err, test.wantErr)
			}
			if start, end := s.PortRange(); start != test.wantStart || end != test.wantEnd {
				t.Errorf("PortRange() = (%d, %d), want (%d, %d)", start, end, test.wantStart, test.wantEnd)
			}
		})
	}

	// A spec without a Linux section leaves the range unchanged.
	if err := setPortRangeFromSpec(s, &specs.Spec{}); err != nil {
		t.Errorf("setPortRangeFromSpec() with no Linux section: %v", err)
	}

	// The host network stack does not allow changing the port range.
	hostSpec := &specs.Spec{Linux: &specs.Linux{Sysctl: map[string]string{portRangeSysctl: "40000 40100"}}}
	if err := setPortRangeFromSpec(hostinet.NewStack(), hostSpec); err == nil {
		t.Errorf("setPortRangeFromSpec() with host network stack: got nil, want error")
	}
}
