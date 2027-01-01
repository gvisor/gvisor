// Copyright 2027 The gVisor Authors.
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

package vfs

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

func TestCopyRegularFileDataBufSizeFor(t *testing.T) {
	tests := []struct {
		pageSize uintptr
		want     int
	}{
		{pageSize: 4 << 10, want: 256 << 10},
		{pageSize: 16 << 10, want: 256 << 10},
		{pageSize: 64 << 10, want: 1 << 20},
	}
	for _, tc := range tests {
		if got := copyRegularFileDataBufSizeFor(tc.pageSize); got != tc.want {
			t.Errorf("copyRegularFileDataBufSizeFor(%d) = %d, want %d", tc.pageSize, got, tc.want)
		}
	}
	wantHost := copyRegularFileDataBufSizeFor(hostarch.PageSize)
	if copyRegularFileDataBufSize != wantHost {
		t.Errorf("copyRegularFileDataBufSize = %d, want %d for hostarch.PageSize=%d", copyRegularFileDataBufSize, wantHost, hostarch.PageSize)
	}
}

func TestCopyRegularFileData(t *testing.T) {
	bufSize := copyRegularFileDataBufSize
	tests := []struct {
		name           string
		size           int
		eofWithData    bool
		wantReadCount  int
		wantWriteSizes []int64
	}{
		{
			name:          "empty",
			size:          0,
			wantReadCount: 1,
		},
		{
			name:           "small",
			size:           4096,
			wantReadCount:  2,
			wantWriteSizes: []int64{4096},
		},
		{
			name:           "exact_buf_size",
			size:           bufSize,
			wantReadCount:  2,
			wantWriteSizes: []int64{int64(bufSize)},
		},
		{
			name:           "multi_chunk",
			size:           2*bufSize + 137,
			wantReadCount:  4,
			wantWriteSizes: []int64{int64(bufSize), int64(bufSize), 137},
		},
		{
			name:           "eof_with_data",
			size:           bufSize + 512,
			eofWithData:    true,
			wantReadCount:  2,
			wantWriteSizes: []int64{int64(bufSize), 512},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			want := makePatternBytes(tc.size, 0)
			src := &copySrcFD{
				data:        want,
				eofWithData: tc.eofWithData,
			}
			dst := &copyDstFD{}
			initCopyFDs(ctx, t, src, dst)

			gotN, err := CopyRegularFileData(ctx, &dst.vfsfd, &src.vfsfd)
			if err != nil || gotN != int64(tc.size) {
				t.Fatalf("CopyRegularFileData(size=%d, eofWithData=%t) = (%d, %v), want (%d, nil)", tc.size, tc.eofWithData, gotN, err, tc.size)
			}
			if err := diffBytes(dst.data, want); err != nil {
				t.Errorf("CopyRegularFileData(size=%d, eofWithData=%t) output: %v", tc.size, tc.eofWithData, err)
			}
			if len(src.readSizes) != tc.wantReadCount {
				t.Errorf("CopyRegularFileData(size=%d, eofWithData=%t) read count = %d, want %d", tc.size, tc.eofWithData, len(src.readSizes), tc.wantReadCount)
			}
			for i, size := range src.readSizes {
				if size != int64(bufSize) {
					t.Errorf("CopyRegularFileData(size=%d) src.Read[%d] requested %d bytes, want %d", tc.size, i, size, bufSize)
				}
			}
			if !slices.Equal(dst.writeSizes, tc.wantWriteSizes) {
				t.Errorf("CopyRegularFileData(size=%d, eofWithData=%t) write sizes = %v, want %v", tc.size, tc.eofWithData, dst.writeSizes, tc.wantWriteSizes)
			}
		})
	}
}

func TestCopyRegularFileDataShortReadsAndWrites(t *testing.T) {
	ctx := contexttest.Context(t)
	size := copyRegularFileDataBufSize + 1000
	const (
		maxRead  = 19999
		maxWrite = 7777
	)
	want := makePatternBytes(size, 0)
	src := &copySrcFD{
		data:    want,
		maxRead: maxRead,
	}
	dst := &copyDstFD{maxWrite: maxWrite}
	initCopyFDs(ctx, t, src, dst)

	gotN, err := CopyRegularFileData(ctx, &dst.vfsfd, &src.vfsfd)
	if err != nil || gotN != int64(size) {
		t.Fatalf("CopyRegularFileData(size=%d, maxRead=%d, maxWrite=%d) = (%d, %v), want (%d, nil)", size, maxRead, maxWrite, gotN, err, size)
	}
	if err := diffBytes(dst.data, want); err != nil {
		t.Errorf("CopyRegularFileData(size=%d, maxRead=%d, maxWrite=%d) output: %v", size, maxRead, maxWrite, err)
	}
}

func TestCopyRegularFileDataErrors(t *testing.T) {
	bufSize := copyRegularFileDataBufSize
	const (
		shortWrite   = 4096
		partialBytes = 1234
	)
	tests := []struct {
		name        string
		size        int
		failOnRead  int
		readErr     error
		maxWrite    int64
		failOnWrite int
		failBytes   int64
		writeErr    error
		wantN       int64
		wantErr     *errors.Error
	}{
		{
			name:       "read_error_after_first_chunk",
			size:       2 * bufSize,
			failOnRead: 2,
			readErr:    linuxerr.EIO,
			wantN:      int64(bufSize),
			wantErr:    linuxerr.EIO,
		},
		{
			name:        "write_error_after_short_write_and_partial_write",
			size:        bufSize,
			maxWrite:    shortWrite,
			failOnWrite: 2,
			failBytes:   partialBytes,
			writeErr:    linuxerr.ENOSPC,
			wantN:       shortWrite + partialBytes,
			wantErr:     linuxerr.ENOSPC,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			data := makePatternBytes(tc.size, 0)
			src := &copySrcFD{
				data:       data,
				failOnRead: tc.failOnRead,
				readErr:    tc.readErr,
			}
			dst := &copyDstFD{
				maxWrite:    tc.maxWrite,
				failOnWrite: tc.failOnWrite,
				failBytes:   tc.failBytes,
				writeErr:    tc.writeErr,
			}
			initCopyFDs(ctx, t, src, dst)

			gotN, err := CopyRegularFileData(ctx, &dst.vfsfd, &src.vfsfd)
			if !linuxerr.Equals(tc.wantErr, err) || gotN != tc.wantN {
				t.Fatalf("CopyRegularFileData(%s) = (%d, %v), want (%d, %v)", tc.name, gotN, err, tc.wantN, tc.wantErr)
			}
			if err := diffBytes(dst.data, data[:tc.wantN]); err != nil {
				t.Errorf("CopyRegularFileData(%s) prefix output: %v", tc.name, err)
			}
		})
	}
}

func TestCopyRegularFileDataConcurrent(t *testing.T) {
	const workers = 4
	ctx := contexttest.Context(t)
	size := copyRegularFileDataBufSize + 333

	type workerState struct {
		want []byte
		src  *copySrcFD
		dst  *copyDstFD
		gotN int64
		err  error
	}
	states := make([]workerState, workers)
	for i := range states {
		want := makePatternBytes(size, i+1)
		src := &copySrcFD{data: want}
		dst := &copyDstFD{}
		initCopyFDs(ctx, t, src, dst)
		states[i] = workerState{want: want, src: src, dst: dst}
	}

	var wg sync.WaitGroup
	for i := range states {
		wg.Add(1)
		go func(st *workerState) {
			defer wg.Done()
			st.gotN, st.err = CopyRegularFileData(ctx, &st.dst.vfsfd, &st.src.vfsfd)
		}(&states[i])
	}
	wg.Wait()

	for i, st := range states {
		if st.err != nil || st.gotN != int64(size) {
			t.Errorf("worker %d: CopyRegularFileData(size=%d) = (%d, %v), want (%d, nil)", i, size, st.gotN, st.err, size)
			continue
		}
		if err := diffBytes(st.dst.data, st.want); err != nil {
			t.Errorf("worker %d: CopyRegularFileData(size=%d) output: %v", i, size, err)
		}
	}
}

type copySrcFD struct {
	fileDescription
	DentryMetadataFileDescriptionImpl
	data        []byte
	off         int
	maxRead     int64
	eofWithData bool
	failOnRead  int // 1-based read call index to fail; 0 disables.
	readErr     error
	readSizes   []int64
}

func (fd *copySrcFD) Release(context.Context) {}

func (fd *copySrcFD) Read(ctx context.Context, dst usermem.IOSequence, _ ReadOptions) (int64, error) {
	fd.readSizes = append(fd.readSizes, dst.NumBytes())
	if fd.failOnRead > 0 && len(fd.readSizes) == fd.failOnRead {
		return 0, fd.readErr
	}
	if fd.off >= len(fd.data) {
		return 0, io.EOF
	}
	limit := min(dst.NumBytes(), int64(len(fd.data)-fd.off))
	if fd.maxRead > 0 {
		limit = min(limit, fd.maxRead)
	}
	n, err := dst.CopyOut(ctx, fd.data[fd.off:fd.off+int(limit)])
	fd.off += n
	if err != nil {
		return int64(n), err
	}
	if fd.eofWithData && fd.off >= len(fd.data) {
		return int64(n), io.EOF
	}
	return int64(n), nil
}

type copyDstFD struct {
	fileDescription
	DentryMetadataFileDescriptionImpl
	data        []byte
	maxWrite    int64
	failOnWrite int   // 1-based write call index to fail; 0 disables.
	failBytes   int64 // bytes written before returning writeErr on failOnWrite.
	writeErr    error
	writeSizes  []int64
}

func (fd *copyDstFD) Release(context.Context) {}

func (fd *copyDstFD) Write(ctx context.Context, src usermem.IOSequence, _ WriteOptions) (int64, error) {
	fd.writeSizes = append(fd.writeSizes, src.NumBytes())
	limit := src.NumBytes()
	if fd.maxWrite > 0 {
		limit = min(limit, fd.maxWrite)
	}
	var retErr error
	if fd.failOnWrite > 0 && len(fd.writeSizes) == fd.failOnWrite {
		limit = min(limit, fd.failBytes)
		retErr = fd.writeErr
	}
	buf := make([]byte, limit)
	n, err := src.CopyIn(ctx, buf)
	fd.data = append(fd.data, buf[:n]...)
	if err != nil {
		return int64(n), err
	}
	return int64(n), retErr
}

func initCopyFDs(ctx context.Context, t *testing.T, src *copySrcFD, dst *copyDstFD) {
	t.Helper()
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfsObj.Init() = %v, want nil", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })

	creds := auth.CredentialsFromContext(ctx)
	srcVD := vfsObj.NewAnonVirtualDentry("copySrc")
	defer srcVD.DecRef(ctx)
	if err := src.vfsfd.Init(src, linux.O_RDONLY, creds, srcVD.Mount(), srcVD.Dentry(), &FileDescriptionOptions{}); err != nil {
		t.Fatalf("src.vfsfd.Init() = %v, want nil", err)
	}
	t.Cleanup(func() { src.vfsfd.DecRef(ctx) })

	dstVD := vfsObj.NewAnonVirtualDentry("copyDst")
	defer dstVD.DecRef(ctx)
	if err := dst.vfsfd.Init(dst, linux.O_WRONLY, creds, dstVD.Mount(), dstVD.Dentry(), &FileDescriptionOptions{}); err != nil {
		t.Fatalf("dst.vfsfd.Init() = %v, want nil", err)
	}
	t.Cleanup(func() { dst.vfsfd.DecRef(ctx) })
}

func makePatternBytes(size, seed int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte((i*31+17+seed*13)%251 + 1)
	}
	return b
}

func diffBytes(got, want []byte) error {
	if len(got) != len(want) {
		return fmt.Errorf("len = %d, want %d", len(got), len(want))
	}
	if bytes.Equal(got, want) {
		return nil
	}
	for i := range got {
		if got[i] != want[i] {
			return fmt.Errorf("mismatch at byte %d: got %#x, want %#x", i, got[i], want[i])
		}
	}
	return nil
}
