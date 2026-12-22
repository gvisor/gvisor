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
	"strconv"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/sync"
)

// GoogleEmitter is a wrapper that emits logs in a format compatible with
// package github.com/golang/glog.
type GoogleEmitter struct {
	*Writer
}

// pid is used for the threadid component of the header.
var pid = os.Getpid()

// maxPooledLineBytes is the largest capacity of a line buffer that
// putLineBuffer puts back into linePool. Larger buffers, such as for stack
// traces, are released to the garbage collector.
const maxPooledLineBytes = 64 << 10

// linePool holds *[]byte buffers for log lines.
var linePool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 256)
		return &b
	},
}

// callerLocations maps a program counter to the "file:line" location of the
// call that it identifies, with the directory removed from the file name.
var callerLocations sync.Map

// callerLocation returns the "file:line" of the frame skip frames above the
// caller of callerLocation, as runtime.Caller(skip) does.
func callerLocation(skip int) string {
	var pc [1]uintptr
	// 0 identifies runtime.Callers and 1 identifies callerLocation.
	if runtime.Callers(skip+2, pc[:]) < 1 {
		return "???:0"
	}
	if loc, ok := callerLocations.Load(pc[0]); ok {
		return loc.(string)
	}
	// Copy pc so that it does not escape to the heap.
	frame, _ := runtime.CallersFrames([]uintptr{pc[0]}).Next()
	loc := "???:0"
	if frame.PC != 0 {
		// Trim any directory path from the file.
		file := frame.File
		if slash := strings.LastIndexByte(file, '/'); slash >= 0 {
			file = file[slash+1:]
		}
		loc = file + ":" + strconv.Itoa(frame.Line)
	}
	callerLocations.Store(pc[0], loc)
	return loc
}

// appendPadded appends v in decimal, with zeros on the left to make at least
// width digits.
func appendPadded(b []byte, v, width int) []byte {
	var digits [20]byte
	d := strconv.AppendInt(digits[:0], int64(v), 10)
	for i := len(d); i < width; i++ {
		b = append(b, '0')
	}
	return append(b, d...)
}

// Emit emits the message, google-style.
//
// Log lines have this form:
//
//	Lmmdd hh:mm:ss.uuuuuu threadid file:line] msg...
//
// where the fields are defined as follows:
//
//	L                A single character, representing the log level (eg 'I' for INFO)
//	mm               The month (zero padded; ie May is '05')
//	dd               The day (zero padded)
//	hh:mm:ss.uuuuuu  Time in hours, minutes and fractional seconds
//	threadid         The space-padded thread ID as returned by GetTID()
//	file             The file name
//	line             The line number
//	msg              The user-supplied message
func (g GoogleEmitter) Emit(depth int, level Level, timestamp time.Time, format string, args ...any) {
	// 0 = this frame.
	location := callerLocation(depth + 1)

	bp := linePool.Get().(*[]byte)
	defer putLineBuffer(bp)
	*bp = appendLine((*bp)[:0], level, timestamp, location, format, args)

	// Emit the formatted result.
	g.Writer.Write(*bp)
}

// putLineBuffer puts bp back into linePool, unless it is too large.
func putLineBuffer(bp *[]byte) {
	if cap(*bp) <= maxPooledLineBytes {
		linePool.Put(bp)
	}
}

// appendLine appends to b the log line, in the form that Emit gives, of the
// message format and args at level, at timestamp, from location ("file:line").
// It returns the extended buffer.
func appendLine(b []byte, level Level, timestamp time.Time, location, format string, args []any) []byte {
	// Log level.
	prefix := byte('?')
	switch level {
	case Debug:
		prefix = byte('D')
	case Info:
		prefix = byte('I')
	case Warning:
		prefix = byte('W')
	}

	// Timestamp.
	_, month, day := timestamp.Date()
	hour, minute, second := timestamp.Clock()
	microsecond := int(timestamp.Nanosecond() / 1000)

	b = append(b, prefix)
	b = appendPadded(b, int(month), 2)
	b = appendPadded(b, day, 2)
	b = append(b, ' ')
	b = appendPadded(b, hour, 2)
	b = append(b, ':')
	b = appendPadded(b, minute, 2)
	b = append(b, ':')
	b = appendPadded(b, second, 2)
	b = append(b, '.')
	b = appendPadded(b, microsecond, 6)
	b = append(b, ' ')
	// The thread ID has a leading space and is right-aligned in 7 columns,
	// like fmt's "% 7d".
	var tid [20]byte
	t := strconv.AppendInt(append(tid[:0], ' '), int64(pid), 10)
	for i := len(t); i < 7; i++ {
		b = append(b, ' ')
	}
	b = append(b, t...)
	b = append(b, ' ')
	b = append(b, location...)
	b = append(b, "] "...)
	b = fmt.Appendf(b, format, args...)
	return append(b, '\n')
}
