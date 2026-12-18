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

package fsutil

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safecopy"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
)

func newFillTestMemoryFile(t *testing.T, diskBacked bool) (*pgalloc.MemoryFile, *os.File) {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "fill-test")
	if err != nil {
		t.Fatal(err)
	}
	mf, err := pgalloc.NewMemoryFile(file, pgalloc.MemoryFileOpts{
		DiskBackedFile:          diskBacked,
		DisableMemoryAccounting: true,
	})
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	t.Cleanup(mf.Destroy)
	return mf, file
}

func TestFileRangeSetFillInitializedPrefix(t *testing.T) {
	page := uint64(hostarch.PageSize)
	for _, tc := range []struct {
		name       string
		fileSize   uint64
		readBytes  uint64
		readErr    error
		wantLength uint64
	}{
		{name: "EOF tail", fileSize: 2 * page, readBytes: 17, readErr: io.EOF, wantLength: page},
		{name: "short reads to file size", fileSize: page + 17, readBytes: page + 17, wantLength: 2 * page},
		{name: "page boundary EOF", fileSize: 2 * page, readBytes: page, readErr: io.EOF, wantLength: page},
		{name: "error discards partial page", fileSize: 2 * page, readBytes: page + 17, readErr: io.ErrUnexpectedEOF, wantLength: page},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mf, _ := newFillTestMemoryFile(t, false)
			var set FileRangeSet
			t.Cleanup(func() { set.DropAll(mf) })
			mr := memmap.MappableRange{Start: page, End: 3 * page}
			var read uint64
			pages, err := set.Fill(context.Background(), mr, mr, mr.Start+tc.fileSize, mf, pgalloc.AllocOpts{
				Mode: pgalloc.AllocateAndWritePopulate,
			}, func(_ context.Context, dsts safemem.BlockSeq, offset uint64) (uint64, error) {
				if want := mr.Start + read; offset != want {
					t.Fatalf("readAt offset = %d, want %d", offset, want)
				}
				if limit := mr.Start + tc.fileSize; limit < mr.End && dsts.NumBytes() > limit-offset {
					t.Fatalf("readAt destination crosses fileSize: %d bytes at offset %d", dsts.NumBytes(), offset)
				}
				// A source may modify bytes beyond its reported prefix. EOF
				// padding must initialize those bytes explicitly.
				for it := dsts; !it.IsEmpty(); it = it.Tail() {
					bs := it.Head().ToSlice()
					for i := range bs {
						bs[i] = 0xa5
					}
				}
				n := min(tc.readBytes-read, dsts.NumBytes(), 791)
				read += n
				if read == tc.readBytes {
					return n, tc.readErr
				}
				return n, nil
			})
			if err != tc.readErr {
				t.Fatalf("Fill error = %v, want %v", err, tc.readErr)
			}
			if want := tc.wantLength / page; pages != want {
				t.Fatalf("Fill allocated %d pages, want %d", pages, want)
			}
			seg := set.FirstSegment()
			wantRange := memmap.MappableRange{Start: mr.Start, End: mr.Start + tc.wantLength}
			if !seg.Ok() || seg.Range() != wantRange || seg.NextSegment().Ok() {
				t.Fatalf("unexpected initialized coverage: %v", set.ExportSlice())
			}
			blocks, err := mf.MapInternal(seg.FileRange(), hostarch.Read)
			if err != nil {
				t.Fatal(err)
			}
			if got := blocks.NumBytes(); got != tc.wantLength {
				t.Fatalf("mapped %d bytes, want %d", got, tc.wantLength)
			}
			want := make([]byte, tc.wantLength)
			for i := range want[:min(tc.readBytes, tc.wantLength)] {
				want[i] = 0xa5
			}
			var off int
			for ; !blocks.IsEmpty(); blocks = blocks.Tail() {
				got := blocks.Head().ToSlice()
				if !bytes.Equal(got, want[off:off+len(got)]) {
					t.Fatalf("mapped contents differ at offset %d", off)
				}
				off += len(got)
			}
		})
	}
}

func TestFileRangeSetFillEOFPaddingFault(t *testing.T) {
	mf, file := newFillTestMemoryFile(t, true)
	var set FileRangeSet
	t.Cleanup(func() { set.DropAll(mf) })
	mr := memmap.MappableRange{Start: 0, End: uint64(hostarch.PageSize)}
	pages, err := set.Fill(context.Background(), mr, mr, 1, mf, pgalloc.AllocOpts{
		Mode: pgalloc.AllocateAndWritePopulate,
	}, func(_ context.Context, dsts safemem.BlockSeq, _ uint64) (uint64, error) {
		dsts.Head().ToSlice()[0] = 1
		if err := file.Truncate(0); err != nil {
			t.Fatal(err)
		}
		return 1, io.EOF
	})
	var busErr safecopy.BusError
	if !errors.As(err, &busErr) {
		t.Fatalf("Fill error = %v, want safecopy.BusError", err)
	}
	if pages != 0 {
		t.Fatalf("Fill allocated %d pages, want 0", pages)
	}
	if set.FirstSegment().Ok() {
		t.Fatalf("Fill published a page after EOF padding fault: %v", set.ExportSlice())
	}
}
