// Copyright 2018 The gVisor Authors.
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

package log

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

type testWriter struct {
	lines []string
	fail  bool
	limit int
}

func (w *testWriter) Write(bytes []byte) (int, error) {
	if w.fail {
		return 0, fmt.Errorf("simulated failure")
	}
	if w.limit > 0 && len(w.lines) >= w.limit {
		return len(bytes), nil
	}
	w.lines = append(w.lines, string(bytes))
	return len(bytes), nil
}

func (w *testWriter) clear() {
	w.lines = nil
}

func TestDropMessages(t *testing.T) {
	tw := &testWriter{}
	w := Writer{Next: tw}
	if _, err := w.Write([]byte("line 1\n")); err != nil {
		t.Fatalf("Write failed, err: %v", err)
	}

	tw.fail = true
	if _, err := w.Write([]byte("error\n")); err == nil {
		t.Fatalf("Write should have failed")
	}
	if _, err := w.Write([]byte("error\n")); err == nil {
		t.Fatalf("Write should have failed")
	}

	tw.fail = false
	if _, err := w.Write([]byte("line 2\n")); err != nil {
		t.Fatalf("Write failed, err: %v", err)
	}

	expected := []string{
		"line 1\n",
		"line 2\n",
		"\n*** Dropped 2 log messages ***\n",
	}
	if !slices.Equal(tw.lines, expected) {
		t.Fatalf("Writer output = %q, want %q", tw.lines, expected)
	}
}

// debugfFromHelper logs through bl at depth 1, so the line gives the location
// of the call to debugfFromHelper.
func debugfFromHelper(bl *BasicLogger) {
	bl.DebugfAtDepth(1, "testing...")
}

// callerLine returns the "file:line" of the line before the caller's line.
func callerLine() string {
	_, file, line, _ := runtime.Caller(1)
	return fmt.Sprintf("%s:%d]", file[strings.LastIndexByte(file, '/')+1:], line-1)
}

func TestCaller(t *testing.T) {
	tw := &testWriter{}
	e := GoogleEmitter{Writer: &Writer{Next: tw}}
	direct := &BasicLogger{Emitter: e, Level: Debug}
	multi := &BasicLogger{Emitter: &MultiEmitter{e}, Level: Debug}
	// Log from each call site two times, to check the cached location too.
	for range 2 {
		for _, tc := range []struct {
			name string
			log  func() string
		}{
			{"Debugf", func() string {
				direct.Debugf("testing...")
				return callerLine()
			}},
			{"DebugfAtDepth", func() string {
				debugfFromHelper(direct)
				return callerLine()
			}},
			{"MultiEmitter", func() string {
				multi.Debugf("testing...")
				return callerLine()
			}},
			{"MultiEmitter DebugfAtDepth", func() string {
				debugfFromHelper(multi)
				return callerLine()
			}},
		} {
			tw.clear()
			want := tc.log()
			if len(tw.lines) != 1 || !strings.Contains(tw.lines[0], " "+want+" ") {
				t.Errorf("%s wrote %q, want location %q", tc.name, tw.lines, want)
			}
		}
	}
}

func TestFormatThreadID(t *testing.T) {
	for _, tc := range []struct {
		pid  int
		want string
	}{
		{1, "       1 "},
		{42, "      42 "},
		{123456, "  123456 "},
		{1234567, "  1234567 "},
		{12345678, "  12345678 "},
	} {
		if got := formatThreadID(tc.pid); got != tc.want {
			t.Errorf("formatThreadID(%d) = %q, want %q", tc.pid, got, tc.want)
		}
	}
}

func TestGoogleEmitterFormat(t *testing.T) {
	for _, tc := range []struct {
		level     Level
		timestamp time.Time
		format    string
		args      []any
	}{
		{Debug, time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC), "hello %d, %s", []any{1, "world"}},
		{Info, time.Date(2026, 12, 31, 23, 59, 59, 999999999, time.UTC), "no args", nil},
		{Warning, time.Date(2026, 10, 10, 10, 10, 10, 0, time.UTC), "%v\n", []any{[]int{1, 2}}},
		{Level(7), time.Date(2026, 5, 6, 0, 0, 0, 123456000, time.UTC), "%q", []any{"x"}},
		{Info, time.Date(2026, 3, 1, 23, 2, 3, 4000, time.FixedZone("UTC-7", -7*60*60)), "zone", nil},
	} {
		tw := &testWriter{}
		e := GoogleEmitter{Writer: &Writer{Next: tw}}
		e.Emit(0, tc.level, tc.timestamp, tc.format, tc.args...)
		_, file, line, _ := runtime.Caller(0)
		file = file[strings.LastIndexByte(file, '/')+1:]
		line-- // Emit is on the previous line.

		prefix := map[Level]byte{Debug: 'D', Info: 'I', Warning: 'W'}[tc.level]
		if prefix == 0 {
			prefix = '?'
		}
		ts := tc.timestamp
		want := fmt.Sprintf("%c%02d%02d %02d:%02d:%02d.%06d % 7d %s:%d] %s\n", prefix, int(ts.Month()), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), ts.Nanosecond()/1000, os.Getpid(), file, line, fmt.Sprintf(tc.format, tc.args...))
		if len(tw.lines) != 1 || tw.lines[0] != want {
			t.Errorf("Emit(%q) wrote %q, want %q", tc.format, tw.lines, []string{want})
		}
	}
}

func BenchmarkGoogleLogging(b *testing.B) {
	b.ReportAllocs()
	tw := &testWriter{
		limit: 1, // Only record one message.
	}
	e := GoogleEmitter{Writer: &Writer{Next: tw}}
	bl := &BasicLogger{
		Emitter: e,
		Level:   Debug,
	}
	for i := 0; i < b.N; i++ {
		bl.Debugf("hello %d, %d, %d", 1, 2, 3)
	}
}

func TestStacksUpTo(t *testing.T) {
	for _, tc := range []struct {
		name     string
		maxBytes int
		wantCut  bool
	}{
		{name: "below default size", maxBytes: 100, wantCut: true},
		{name: "fits", maxBytes: maxStackSize, wantCut: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := StacksUpTo(false, tc.maxBytes)
			if cut := strings.HasSuffix(string(got), stacksTruncatedNote); cut != tc.wantCut {
				t.Fatalf("got truncated %t, want %t", cut, tc.wantCut)
			}
			if tc.wantCut && len(got) != tc.maxBytes+len(stacksTruncatedNote) {
				t.Errorf("got %d bytes, want %d", len(got), tc.maxBytes+len(stacksTruncatedNote))
			}
			if !strings.HasPrefix(string(got), "goroutine ") {
				t.Errorf("got stacks that start with %q, want %q", got[:min(len(got), 20)], "goroutine ")
			}
		})
	}
}
