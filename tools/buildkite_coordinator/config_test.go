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

package main

import (
	"testing"
	"time"
)

func TestParseMaxJobTimeout(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{in: defaultJobTimeout.String(), want: defaultJobTimeout},
		{in: "1h", want: time.Hour},
		{in: "7h30m", want: 450 * time.Minute},
		{in: "11h59m", want: maxJobTimeoutLimit},
		{in: "12h", wantErr: true},
		{in: "59m", wantErr: true},
		{in: "0", wantErr: true},
		{in: "-2h", wantErr: true},
		{in: "8", wantErr: true},
		{in: "", wantErr: true},
	} {
		got, err := parseMaxJobTimeout(tc.in)
		if gotErr := err != nil; gotErr != tc.wantErr || got != tc.want {
			t.Errorf("parseMaxJobTimeout(%q) = %v, %v; want %v, error: %t", tc.in, got, err, tc.want, tc.wantErr)
		}
	}
}
