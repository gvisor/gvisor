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

package pipe

import (
	"bytes"
	"math/rand/v2"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func runTest(t *testing.T, sizeBytes int64, tester func(ctx context.Context, r, w *vfs.FileDescription)) {
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	vd := vfsObj.NewAnonVirtualDentry("pipe")
	defer vd.DecRef(ctx)

	vp := NewVFSPipe(false /* isNamed */, sizeBytes)
	r, w, err := vp.ReaderWriterPair(ctx, vd.Mount(), vd.Dentry(), 0)
	if err != nil {
		t.Fatalf("ReaderWriterPair failed: %v", err)
	}
	defer r.DecRef(ctx)
	defer w.DecRef(ctx)

	tester(ctx, r, w)
}

func TestPipeRW(t *testing.T) {
	runTest(t, 65536, func(ctx context.Context, r *vfs.FileDescription, w *vfs.FileDescription) {
		msg := []byte("here's some bytes")
		wantN := int64(len(msg))
		n, err := w.Write(ctx, usermem.BytesIOSequence(msg), vfs.WriteOptions{})
		if n != wantN || err != nil {
			t.Fatalf("Writev: got (%d, %v), wanted (%d, nil)", n, err, wantN)
		}

		buf := make([]byte, len(msg))
		n, err = r.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if n != wantN || err != nil || !bytes.Equal(buf, msg) {
			t.Fatalf("Readv: got (%d, %v) %q, wanted (%d, nil) %q", n, err, buf, wantN, msg)
		}
	})
}

func TestPipeReadBlock(t *testing.T) {
	runTest(t, 65536, func(ctx context.Context, r *vfs.FileDescription, w *vfs.FileDescription) {
		n, err := r.Read(ctx, usermem.BytesIOSequence(make([]byte, 1)), vfs.ReadOptions{})
		if n != 0 || err != linuxerr.ErrWouldBlock {
			t.Fatalf("Readv: got (%d, %v), wanted (0, %v)", n, err, linuxerr.ErrWouldBlock)
		}
	})
}

func TestPipeWriteBlock(t *testing.T) {
	const atomicIOBytes = 2
	capacity := MinimumPipeSize

	runTest(t, capacity, func(ctx context.Context, r *vfs.FileDescription, w *vfs.FileDescription) {
		msg := make([]byte, capacity+1)
		n, err := w.Write(ctx, usermem.BytesIOSequence(msg), vfs.WriteOptions{})
		if wantN, wantErr := int64(capacity), linuxerr.ErrWouldBlock; n != wantN || err != wantErr {
			t.Fatalf("Writev: got (%d, %v), wanted (%d, %v)", n, err, wantN, wantErr)
		}
	})
}

func TestPipeWriteUntilEnd(t *testing.T) {
	const atomicIOBytes = 2
	runTest(t, atomicIOBytes, func(ctx context.Context, r *vfs.FileDescription, w *vfs.FileDescription) {
		msg := []byte("here's some bytes")

		wDone := make(chan struct{})
		rDone := make(chan struct{})
		defer func() {
			// Signal the reader to stop and wait until it does so.
			close(wDone)
			<-rDone
		}()

		go func() {
			defer close(rDone)
			// Read from r until done is closed.
			ctx := contexttest.Context(t)
			buf := make([]byte, len(msg)+1)
			dst := usermem.BytesIOSequence(buf)
			e, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
			r.EventRegister(&e)
			defer r.EventUnregister(&e)
			for {
				n, err := r.Read(ctx, dst, vfs.ReadOptions{})
				dst = dst.DropFirst64(n)
				if err == linuxerr.ErrWouldBlock {
					select {
					case <-ch:
						continue
					case <-wDone:
						// We expect to have 1 byte left in dst since len(buf) ==
						// len(msg)+1.
						if dst.NumBytes() != 1 || !bytes.Equal(buf[:len(msg)], msg) {
							t.Errorf("Reader: got %q (%d bytes remaining), wanted %q", buf, dst.NumBytes(), msg)
						}
						return
					}
				}
				if err != nil {
					t.Errorf("Readv: got unexpected error %v", err)
					return
				}
			}
		}()

		src := usermem.BytesIOSequence(msg)
		e, ch := waiter.NewChannelEntry(waiter.WritableEvents)
		w.EventRegister(&e)
		defer w.EventUnregister(&e)
		for src.NumBytes() != 0 {
			n, err := w.Write(ctx, src, vfs.WriteOptions{})
			src = src.DropFirst64(n)
			if err == linuxerr.ErrWouldBlock {
				<-ch
				continue
			}
			if err != nil {
				t.Fatalf("Writev: got (%d, %v)", n, err)
			}
		}
	})
}

// TestFreePages checks that the position of the unread data within its page does
// not depend on the size of the buffer or on the position in the buffer.
func TestFreePages(t *testing.T) {
	const maxPages = 4
	pageSize := int64(hostarch.PageSize)
	runTest(t, maxPages*pageSize, func(ctx context.Context, r *vfs.FileDescription, w *vfs.FileDescription) {
		p := r.Impl().(*VFSPipeFD).pipe
		rng := rand.New(rand.NewPCG(1, 2))
		capacity := maxPages * pageSize
		// The unread data is [head, tail). Position 0 starts a page.
		var head, tail int64
		occupied := func() int64 {
			if head == tail {
				return 0
			}
			return ((tail-1)/pageSize - head/pageSize + 1) * pageSize
		}
		check := func(op string) {
			t.Helper()
			want := max(capacity-occupied(), 0)
			p.mu.Lock()
			got, size, buf := p.freePagesLocked(), p.size, len(p.buf)
			p.mu.Unlock()
			if got != want || size != tail-head {
				t.Fatalf("after %s: freePagesLocked() = %d, size = %d; want %d, %d (head %d, tail %d, capacity %d, buffer %d)", op, got, size, want, tail-head, head, tail, capacity, buf)
			}
		}
		check("creation")
		for range 20000 {
			switch n := 1 + rng.Int64N([]int64{16, pageSize, 2 * pageSize}[rng.IntN(3)]); rng.IntN(8) {
			default:
				done, err := w.Write(ctx, usermem.BytesIOSequence(make([]byte, n)), vfs.WriteOptions{})
				if err != nil && !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
					t.Fatalf("Write(%d): %v", n, err)
				}
				tail += done
				check("write")
			case 0, 1, 2:
				done, err := r.Read(ctx, usermem.BytesIOSequence(make([]byte, n)), vfs.ReadOptions{})
				if err != nil && !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
					t.Fatalf("Read(%d): %v", n, err)
				}
				if head += done; head == tail {
					// An empty pipe starts a new page.
					head, tail = 0, 0
				}
				check("read")
			case 3:
				size := pageSize << rng.IntN(3)
				got, err := p.SetFifoSize(size)
				if size < capacity && size < occupied() {
					if !linuxerr.Equals(linuxerr.EBUSY, err) {
						t.Fatalf("SetFifoSize(%d) with occupied pages of %d bytes: %v, want EBUSY", size, occupied(), err)
					}
				} else if err != nil || got != size {
					t.Fatalf("SetFifoSize(%d) = (%d, %v)", size, got, err)
				} else {
					capacity = size
				}
				check("resize")
			}
		}
		// Small reads free all pages.
		for head != tail {
			if n, err := r.Read(ctx, usermem.BytesIOSequence(make([]byte, 7)), vfs.ReadOptions{}); err != nil {
				t.Fatalf("Read: %v", err)
			} else if head += n; head == tail {
				head, tail = 0, 0
			}
			check("small read")
		}
	})
}
