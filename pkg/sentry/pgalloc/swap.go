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

package pgalloc

import (
	"bytes"
	"compress/zlib"
	"io"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
)

// Bound both compressed data and metadata, even for a stream of zero pages.
const (
	maxSwapBytes = 64 << 20
	maxSwapPages = 64 << 10
)

// swapStore belongs to one MemoryFile. Its mutex also serializes reuse of the
// codec workspace. Slots live with the corresponding memory accounting entries.
type swapStore struct {
	bytes int
	pages int
	out   bytes.Buffer
	in    bytes.Reader
	enc   *zlib.Writer
	dec   io.ReadCloser
}

// Each slot has its own identity so that equal adjacent pages remain distinct.
//
// +stateify savable
type swapPage struct {
	data []byte
}

func (s *swapStore) reserve(data []byte) (*swapPage, error) {
	if s.pages >= maxSwapPages || len(data) > maxSwapBytes-s.bytes {
		return nil, linuxerr.ENOSPC
	}
	if len(data) == 0 || len(data) > int(hostarch.PageSize)*3/4 {
		return nil, linuxerr.E2BIG
	}
	s.bytes += len(data)
	s.pages++
	return &swapPage{data: bytes.Clone(data)}, nil
}

func (s *swapStore) put(page []byte) (*swapPage, error) {
	if len(page) != int(hostarch.PageSize) {
		return nil, linuxerr.EINVAL
	}
	if s.pages >= maxSwapPages || s.bytes >= maxSwapBytes {
		return nil, linuxerr.ENOSPC
	}
	s.out.Reset()
	if s.enc == nil {
		w, err := zlib.NewWriterLevel(&s.out, zlib.BestSpeed)
		if err != nil {
			return nil, err
		}
		s.enc = w
	} else {
		s.enc.Reset(&s.out)
	}
	if _, err := s.enc.Write(page); err != nil {
		return nil, err
	}
	if err := s.enc.Close(); err != nil {
		return nil, err
	}
	return s.reserve(s.out.Bytes())
}

// read verifies the checksum and exact page length before the caller can
// publish the mapping. On failure the slot still owns the original data.
func (s *swapStore) read(slot *swapPage, dst []byte) error {
	if len(dst) != int(hostarch.PageSize) {
		return linuxerr.EINVAL
	}
	s.in.Reset(slot.data)
	defer s.in.Reset(nil)
	if s.dec == nil {
		r, err := zlib.NewReader(&s.in)
		if err != nil {
			return err
		}
		s.dec = r
	} else if err := s.dec.(zlib.Resetter).Reset(&s.in, nil); err != nil {
		return err
	}
	if _, err := io.ReadFull(s.dec, dst); err != nil {
		return err
	}
	var extra [1]byte
	if n, err := s.dec.Read(extra[:]); n != 0 || err != io.EOF || s.in.Len() != 0 {
		return linuxerr.EIO
	}
	return s.dec.Close()
}

func (s *swapStore) release(slot *swapPage) {
	s.bytes -= len(slot.data)
	s.pages--
}
