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

package erofs

import (
	"bytes"
	"io"
	"testing"
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

func BenchmarkEROFSSequentialRead(b *testing.B) {
	const fullPages, tailBytes = 4, 37
	pageBytes := int(hostarch.PageSize)
	readBytes := pageBytes / 8
	payload := make([]byte, fullPages*pageBytes+tailBytes)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	image := newInlineTailImage(uint8(hostarch.PageShift), payload)
	for _, mode := range []struct {
		name       string
		readFromFD bool
	}{
		{name: "mapped"},
		{name: "preadv2", readFromFD: true},
	} {
		b.Run(mode.name, func(b *testing.B) {
			fd := openTestFile(b, image)
			fd.inode().fs.useReadForIO = mode.readFromFD
			ctx := context.Background()
			opts := vfs.ReadOptions{}
			buf := make([]byte, len(payload)+readBytes-tailBytes)
			dsts := make([]usermem.IOSequence, fullPages*8+1)
			for i := range dsts {
				dsts[i] = usermem.BytesIOSequence(buf[i*readBytes : (i+1)*readBytes])
			}
			tail := dsts[len(dsts)-1]

			b.ReportAllocs()
			b.SetBytes(int64(len(payload)))
			for b.Loop() {
				if off, err := fd.Seek(ctx, 0, linux.SEEK_SET); err != nil || off != 0 {
					b.Fatalf("rewind = (%d, %v), want (0, nil)", off, err)
				}
				for i, dst := range dsts[:len(dsts)-1] {
					n, err := fd.Read(ctx, dst, opts)
					if n != int64(readBytes) || err != nil {
						b.Fatalf("Read chunk %d = (%d, %v), want (%d, nil)", i, n, err, readBytes)
					}
				}
				if n, err := fd.Read(ctx, tail, opts); n != tailBytes || err != io.EOF {
					b.Fatalf("Read tail = (%d, %v), want (%d, EOF)", n, err, tailBytes)
				}
			}
			b.ReportMetric(float64(unsafe.Sizeof(*fd)), "B/fd")
			if !bytes.Equal(buf[:len(payload)], payload) {
				b.Fatal("sequential reads returned incorrect data")
			}
		})
	}
}

func BenchmarkEROFSReadEOF(b *testing.B) {
	const payload = "erofs eof"
	fd := openTestFile(b, newInlineTailImage(uint8(hostarch.PageShift), []byte(payload)))
	ctx := context.Background()
	if off, err := fd.Seek(ctx, 0, linux.SEEK_END); err != nil || off != int64(len(payload)) {
		b.Fatalf("seek to EOF = (%d, %v), want (%d, nil)", off, err, len(payload))
	}
	dst := usermem.BytesIOSequence(make([]byte, 512))
	b.ReportAllocs()
	for b.Loop() {
		if n, err := fd.Read(ctx, dst, vfs.ReadOptions{}); n != 0 || err != io.EOF {
			b.Fatalf("Read at EOF = (%d, %v), want (0, EOF)", n, err)
		}
	}
}
