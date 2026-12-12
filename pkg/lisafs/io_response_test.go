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

package lisafs

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
)

func TestLegacyIOResponseFraming(t *testing.T) {
	const count = 3
	read := PReadResp{NumBytes: count, Buf: []byte("abc")}
	wantRead := append(binary.NativeEndian.AppendUint64(nil, count), "abc"...)
	gotRead := make([]byte, read.SizeBytes())
	if rest := read.MarshalBytes(gotRead); len(rest) != 0 || !bytes.Equal(gotRead, wantRead) {
		t.Errorf("PRead response = %x, want %x (unused bytes: %d)", gotRead, wantRead, len(rest))
	}
	decodedRead := PReadResp{Buf: make([]byte, count)}
	if rest, ok := decodedRead.CheckedUnmarshal(wantRead); !ok || len(rest) != 0 || decodedRead.NumBytes != count || string(decodedRead.Buf) != "abc" {
		t.Errorf("decoding %x: read result %+v, remaining %x, valid %v", wantRead, decodedRead, rest, ok)
	}

	write := PWriteResp{Count: count}
	wantWrite := binary.NativeEndian.AppendUint64(nil, count)
	gotWrite := make([]byte, write.SizeBytes())
	if rest := write.MarshalBytes(gotWrite); len(rest) != 0 || !bytes.Equal(gotWrite, wantWrite) {
		t.Errorf("PWrite response = %x, want %x (unused bytes: %d)", gotWrite, wantWrite, len(rest))
	}
	var decodedWrite PWriteResp
	if rest, ok := decodedWrite.CheckedUnmarshal(wantWrite); !ok || len(rest) != 0 || decodedWrite.Count != count {
		t.Errorf("decoding %x: write result %+v, remaining %x, valid %v", wantWrite, decodedWrite, rest, ok)
	}
}

func TestIOResponseFraming(t *testing.T) {
	for _, tc := range []struct {
		name    string
		word    uint64
		wantErr unix.Errno
	}{
		{name: "success", word: 3},
		{name: "positive progress with error", word: 0x8000000000000003 | uint64(unix.ENOSPC)<<32, wantErr: unix.ENOSPC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const count = 3
			data := []byte("abc")
			read := PReadProgressResp{NumBytes: count, Buf: data, errno: tc.wantErr}
			write := PWriteProgressResp{Count: count, errno: tc.wantErr}
			wantRead := append(binary.NativeEndian.AppendUint64(nil, tc.word), data...)
			wantWrite := binary.NativeEndian.AppendUint64(nil, tc.word)
			gotRead, gotWrite := make([]byte, read.SizeBytes()), make([]byte, write.SizeBytes())
			if rest := read.MarshalBytes(gotRead); len(rest) != 0 || !bytes.Equal(gotRead, wantRead) {
				t.Errorf("PReadProgress response = %x, want %x (unused bytes: %d)", gotRead, wantRead, len(rest))
			}
			if rest := write.MarshalBytes(gotWrite); len(rest) != 0 || !bytes.Equal(gotWrite, wantWrite) {
				t.Errorf("PWriteProgress response = %x, want %x (unused bytes: %d)", gotWrite, wantWrite, len(rest))
			}
			decodedRead := PReadProgressResp{Buf: make([]byte, count)}
			if rest, ok := decodedRead.CheckedUnmarshal(wantRead); !ok || len(rest) != 0 || decodedRead.errno != tc.wantErr || decodedRead.NumBytes != count || !bytes.Equal(decodedRead.Buf, data) {
				t.Errorf("decoding %x: read result %+v, remaining %x, valid %v", wantRead, decodedRead, rest, ok)
			}
			decodedWrite := PWriteProgressResp{requestCount: count}
			if rest, ok := decodedWrite.CheckedUnmarshal(wantWrite); !ok || len(rest) != 0 || decodedWrite.errno != tc.wantErr || decodedWrite.Count != count {
				t.Errorf("decoding %x: write result %+v, remaining %x, valid %v", wantWrite, decodedWrite, rest, ok)
			}
		})
	}
}

func TestPWriteProgressResponseLargestCount(t *testing.T) {
	var req PWriteReq
	// The socket transport represents header plus payload length in uint32.
	count := uint64(math.MaxUint32 - sockHeaderLen - uint32(req.SizeBytes()))
	const maxLinuxErrno = 4095
	wire := binary.NativeEndian.AppendUint64(nil, 0x80000fff00000000|count)
	resp := PWriteProgressResp{requestCount: count}
	if _, ok := resp.CheckedUnmarshal(wire); !ok || uint64(resp.Count) != count || resp.errno != maxLinuxErrno {
		t.Fatalf("PWriteProgress response valid = %v, count = %d, errno = %d; want valid count %d and errno %d", ok, resp.Count, resp.errno, count, maxLinuxErrno)
	}
	response := PWriteProgressResp{Count: primitive.Uint64(count), errno: maxLinuxErrno}
	encoded := make([]byte, response.SizeBytes())
	if rest := response.MarshalBytes(encoded); len(rest) != 0 || !bytes.Equal(encoded, wire) {
		t.Errorf("PWriteProgress response = %x, want %x (unused bytes: %d)", encoded, wire, len(rest))
	}
}

func TestIOResponseRejectsInvalidProgress(t *testing.T) {
	const errnoBits = uint64(unix.ENOSPC) << 32
	const taggedErrno = 0x8000000000000000 | errnoBits
	for _, tc := range []struct {
		name string
		word uint64
		data string
		tail string
	}{
		{name: "count exceeds fragment", word: taggedErrno | 4, data: "abcd"},
		{name: "tag without errno", word: 0x8000000000000002, data: "ab"},
		{name: "errno without tag", word: errnoBits | 2, data: "ab"},
		{name: "errno without progress", word: taggedErrno},
		{name: "errno above Linux range", word: taggedErrno | 0x0000100000000002, data: "ab"},
		{name: "reserved high bit", word: taggedErrno | 0x4000000000000002, data: "ab"},
		{name: "trailing tagged bytes", word: taggedErrno | 2, data: "ab", tail: "x"},
		{name: "trailing success bytes", word: 2, data: "ab", tail: "x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readBytes := append(binary.NativeEndian.AppendUint64(nil, tc.word), tc.data...)
			readBytes = append(readBytes, tc.tail...)
			writeBytes := append(binary.NativeEndian.AppendUint64(nil, tc.word), tc.tail...)
			buffer := []byte("xyz")
			read := PReadProgressResp{Buf: buffer}
			if _, ok := read.CheckedUnmarshal(readBytes); ok || string(buffer) != "xyz" {
				t.Errorf("invalid read reply %x: valid = %v, destination = %q", readBytes, ok, buffer)
			}
			write := PWriteProgressResp{requestCount: uint64(len(buffer))}
			if _, ok := write.CheckedUnmarshal(writeBytes); ok {
				t.Errorf("invalid write reply %x accepted", writeBytes)
			}
		})
	}
}

func TestPReadProgressResponseRejectsTruncatedData(t *testing.T) {
	wire := binary.NativeEndian.AppendUint64(nil, 0x8000000000000003|uint64(unix.ENOSPC)<<32)
	wire = append(wire, "ab"...)
	buffer := []byte("xyz")
	resp := PReadProgressResp{Buf: buffer}
	if _, ok := resp.CheckedUnmarshal(wire); ok || string(buffer) != "xyz" {
		t.Errorf("truncated read reply %x: valid = %v, destination = %q", wire, ok, buffer)
	}
}

type readBudgetControlFD struct{ ControlFDImpl }

func (readBudgetControlFD) Close() {}

type readBudgetFile struct {
	OpenFDImpl
	data  string
	errno unix.Errno
}

func (f readBudgetFile) Read(buf []byte, _ uint64) (uint64, error) {
	n := uint64(copy(buf, f.data))
	if f.errno != 0 {
		return n, f.errno
	}
	return n, nil
}

func (readBudgetFile) Close() {}

func TestPReadFullPayloadBudget(t *testing.T) {
	const maxPayload = 512
	const count = maxPayload - 8
	for _, tc := range []struct {
		name    string
		mid     MID
		count   uint32
		data    string
		errno   unix.Errno
		wantMID MID
	}{
		{name: "progress short success", mid: PReadProgress, count: count, data: "x", wantMID: PReadProgress},
		{name: "progress full success", mid: PReadProgress, count: count, data: strings.Repeat("x", count), wantMID: PReadProgress},
		{name: "progress full progress with error", mid: PReadProgress, count: count, data: strings.Repeat("y", count), errno: unix.ENOSPC, wantMID: PReadProgress},
		{name: "progress error without progress", mid: PReadProgress, count: count, errno: unix.ENOSPC, wantMID: Error},
		{name: "progress request exceeds payload budget", mid: PReadProgress, count: count + 1, data: "x", errno: unix.ENOBUFS, wantMID: Error},
		{name: "legacy short success", mid: PRead, count: count, data: "x", wantMID: PRead},
		{name: "legacy full success", mid: PRead, count: count, data: strings.Repeat("x", count), wantMID: PRead},
		{name: "legacy full progress with error", mid: PRead, count: count, data: strings.Repeat("y", count), errno: unix.ENOSPC, wantMID: Error},
		{name: "legacy request exceeds payload budget", mid: PRead, count: count + 1, data: "x", errno: unix.ENOBUFS, wantMID: Error},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Connection{
				server:         NewServer(),
				maxMessageSize: maxPayload,
				nextFDID:       InvalidFDID + 1,
				fds:            make(map[FDID]genericFD),
				supported:      make([]bool, PReadProgress+1),
			}
			defer c.server.Destroy()
			c.supported[PRead] = true
			c.supported[PReadProgress] = true
			var control ControlFD
			c.server.renameMu.RLock()
			c.server.root.IncRef()
			control.Init(c, c.server.root, unix.S_IFREG, readBudgetControlFD{})
			c.server.renameMu.RUnlock()
			defer control.DecRef(nil)
			var file OpenFD
			file.Init(&control, unix.O_RDONLY, readBudgetFile{data: tc.data, errno: tc.errno})
			fd := c.publishFD(&file)
			defer c.removeFD(fd)

			var comm sockCommunicator
			req := PReadReq{FD: fd, Count: tc.count}
			reqLen := uint32(req.SizeBytes())
			req.MarshalUnsafe(comm.PayloadBuf(reqLen))
			mid, respLen, _ := c.handleMsg(&comm, tc.mid, reqLen)
			if mid != tc.wantMID {
				t.Fatalf("%v count %d with payload limit %d: response MID = %d, want %d", tc.mid, tc.count, maxPayload, mid, tc.wantMID)
			}
			wire := comm.PayloadBuf(respLen)
			if mid == Error {
				if len(wire) != 4 || unix.Errno(binary.NativeEndian.Uint32(wire)) != tc.errno {
					t.Errorf("%v without legacy or progress reply: error payload = %x, want %v", tc.mid, wire, tc.errno)
				}
				return
			}
			if tc.mid == PRead {
				resp := PReadResp{Buf: make([]byte, tc.count)}
				if _, ok := resp.CheckedUnmarshal(wire); !ok || respLen != uint32(8+len(tc.data)) || uint64(resp.NumBytes) != uint64(len(tc.data)) || string(resp.Buf) != tc.data {
					t.Fatalf("PRead count %d: valid = %v, reply length = %d, returned count = %d; want valid reply length %d and count %d", tc.count, ok, respLen, resp.NumBytes, 8+len(tc.data), len(tc.data))
				}
				return
			}
			resp := PReadProgressResp{Buf: make([]byte, tc.count)}
			if _, ok := resp.CheckedUnmarshal(wire); !ok || respLen != uint32(8+len(tc.data)) || uint64(resp.NumBytes) != uint64(len(tc.data)) || string(resp.Buf) != tc.data {
				t.Fatalf("PReadProgress count %d: valid = %v, reply length = %d, returned count = %d; want valid reply length %d and count %d", tc.count, ok, respLen, resp.NumBytes, 8+len(tc.data), len(tc.data))
			}
			if resp.errno != tc.errno {
				t.Errorf("PReadProgress errno = %d, want %d", resp.errno, tc.errno)
			}
		})
	}
}
