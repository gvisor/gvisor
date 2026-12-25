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

package cmd

import (
	"errors"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/flag"
)

func TestPIDFlags(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    int32
		wantErr error
	}{
		{value: "1", want: 1},
		{value: "2147483647", want: 2147483647},
		{value: "2147483648", wantErr: strconv.ErrRange},
		{value: "4294967296", wantErr: strconv.ErrRange},
		{value: "x", wantErr: strconv.ErrSyntax},
	} {
		var k Kill
		var w Wait
		for _, flagTC := range []struct {
			command string
			flag    string
			set     func(*flag.FlagSet)
			got     *int32
		}{
			{command: "kill", flag: "pid", set: k.SetFlags, got: &k.pid},
			{command: "kill", flag: "pgid", set: k.SetFlags, got: &k.pgid},
			{command: "wait", flag: "pid", set: w.SetFlags, got: &w.pid},
			{command: "wait", flag: "rootpid", set: w.SetFlags, got: &w.rootPID},
		} {
			t.Run(flagTC.command+"/"+flagTC.flag+"/"+tc.value, func(t *testing.T) {
				f := flag.NewFlagSet(flagTC.command, flag.ContinueOnError)
				flagTC.set(f)
				// Parse does not wrap the error from Set.
				err := f.Lookup(flagTC.flag).Value.Set(tc.value)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Set() = %v, want error: %v", err, tc.wantErr)
				}
				if err == nil && *flagTC.got != tc.want {
					t.Errorf("got %d, want %d", *flagTC.got, tc.want)
				}
			})
		}
	}
}

func TestParseSignal(t *testing.T) {
	for _, tc := range []struct {
		signal  string
		want    unix.Signal
		wantErr error
	}{
		{signal: "9", want: unix.SIGKILL},
		{signal: "KILL", want: unix.SIGKILL},
		{signal: "sigkill", want: unix.SIGKILL},
		{signal: "0", wantErr: errUnknownSignal},
		{signal: "4294967305", wantErr: errUnknownSignal}, // 9 if truncated to 32 bits.
		{signal: "x", wantErr: errUnknownSignal},
	} {
		t.Run(tc.signal, func(t *testing.T) {
			got, err := parseSignal(tc.signal)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("parseSignal() = %v, want error: %v", err, tc.wantErr)
			}
			if err == nil && got != tc.want {
				t.Errorf("parseSignal() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestParseContainerPort(t *testing.T) {
	for _, tc := range []struct {
		port    string
		want    uint16
		wantErr error
	}{
		{port: "1", want: 1},
		{port: "65535", want: 65535},
		{port: "0", wantErr: strconv.ErrRange},
		{port: "-1", wantErr: strconv.ErrSyntax},
		{port: "65536", wantErr: strconv.ErrRange},
		{port: "", wantErr: strconv.ErrSyntax},
	} {
		t.Run(tc.port, func(t *testing.T) {
			got, err := parseContainerPort(tc.port)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("parseContainerPort() = %v, want error: %v", err, tc.wantErr)
			}
			if err == nil && got != tc.want {
				t.Errorf("parseContainerPort() = %d, want %d", got, tc.want)
			}
		})
	}
}
