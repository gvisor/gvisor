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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func newTestPipe(t *testing.T, sizeBytes int64) (context.Context, *vfs.FileDescription, *vfs.FileDescription) {
	t.Helper()
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	vd := vfsObj.NewAnonVirtualDentry("pipe")
	t.Cleanup(func() { vd.DecRef(ctx) })

	vp := NewVFSPipe(false /* isNamed */, sizeBytes)
	r, w, err := vp.ReaderWriterPair(ctx, vd.Mount(), vd.Dentry(), 0)
	if err != nil {
		t.Fatalf("ReaderWriterPair failed: %v", err)
	}
	return ctx, r, w
}

func runTest(t *testing.T, sizeBytes int64, tester func(ctx context.Context, r, w *vfs.FileDescription)) {
	ctx, r, w := newTestPipe(t, sizeBytes)
	defer r.DecRef(ctx)
	defer w.DecRef(ctx)

	tester(ctx, r, w)
}

type interruptOnBlockContext struct {
	context.Context
	blocked bool
}

// Block records an unexpected wait and interrupts it.
func (c *interruptOnBlockContext) Block(<-chan struct{}) error {
	c.blocked = true
	return linuxerr.ErrInterrupted
}

func TestLastReaderCloseWakesWriterRegisteringOnFullPipe(t *testing.T) {
	ctx, r, w := newTestPipe(t, MinimumPipeSize)
	defer w.DecRef(ctx)
	if n, err := w.Write(ctx, usermem.BytesIOSequence([]byte{1}), vfs.WriteOptions{}); n != 1 || err != nil {
		r.DecRef(ctx)
		t.Fatalf("Write = (%d, %v), want (1, nil)", n, err)
	}

	e, ch := waiter.NewChannelEntry(waiter.WritableEvents)
	if err := w.EventRegister(&e); err != nil {
		r.DecRef(ctx)
		t.Fatal(err)
	}
	defer w.EventUnregister(&e)

	writer := w.Impl().(*VFSPipeFD)
	waitCtx := &interruptOnBlockContext{Context: ctx}
	writer.pipe.mu.Lock()
	before := writer.waitWritableLocked(waitCtx, linux.SPLICE_F_NONBLOCK)
	r.DecRef(ctx)
	after := writer.pipe.waitForSpaceLocked(waitCtx)
	writer.pipe.mu.Unlock()
	if before != linuxerr.ErrWouldBlock {
		t.Errorf("full pipe with reader: got %v, want ErrWouldBlock", before)
	}
	if !linuxerr.Equals(linuxerr.EPIPE, after) || waitCtx.blocked {
		t.Errorf("wait after close = %v, blocked = %t, want EPIPE without blocking", after, waitCtx.blocked)
	}
	select {
	case <-ch:
	default:
		t.Fatal("last reader closed without waking the writer")
	}
}

type spliceLookupFile struct {
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	onLookup func()
}

func (f *spliceLookupFile) Release(context.Context) {}

func (f *spliceLookupFile) SplicePreservesPageOffset() bool {
	f.onLookup()
	return true
}

func TestSpliceChecksPipeBeforeAndAfterSourceLookup(t *testing.T) {
	for _, change := range []string{"fill", "close"} {
		t.Run(change, func(t *testing.T) {
			ctx, r, w := newTestPipe(t, MinimumPipeSize)
			defer w.DecRef(ctx)
			file := &spliceLookupFile{}
			var in vfs.FileDescription
			if err := in.Init(file, linux.O_RDONLY, w.Credentials(), w.Mount(), w.Dentry(), &vfs.FileDescriptionOptions{SpliceFromPageCache: true}); err != nil {
				r.DecRef(ctx)
				t.Fatal(err)
			}
			defer in.DecRef(ctx)

			want := linuxerr.ErrWouldBlock
			if change == "close" {
				want = linuxerr.EPIPE
				file.onLookup = func() { r.DecRef(ctx) }
			} else {
				defer r.DecRef(ctx)
				file.onLookup = func() {
					if n, err := w.Write(ctx, usermem.BytesIOSequence([]byte{1}), vfs.WriteOptions{}); n != 1 || err != nil {
						t.Fatalf("Write during lookup = (%d, %v), want (1, nil)", n, err)
					}
				}
			}

			writer := w.Impl().(*VFSPipeFD)
			for attempt := range 2 {
				src := NewSpliceSource(ctx, &in, MinimumPipeSize-1)
				n, err := writer.SpliceFromNonPipe(ctx, &src, 2, linux.SPLICE_F_NONBLOCK)
				if n != 0 || !linuxerr.Equals(want, err) || src.Offset != MinimumPipeSize-1 {
					t.Fatalf("splice %d = (%d, %v), offset %d; want (0, %v), offset %d", attempt, n, err, src.Offset, want, MinimumPipeSize-1)
				}
				file.onLookup = func() { t.Fatal("source lookup on an unwritable pipe") }
			}
		})
	}
}

func TestPipeTransferPreservesBufferBoundaries(t *testing.T) {
	for _, op := range []struct {
		name     string
		transfer func(context.Context, *VFSPipeFD, *VFSPipeFD, int64) (int64, error)
		wantErr  error
	}{
		{"splice", Splice, nil},
		{"tee", Tee, linuxerr.ErrWouldBlock},
	} {
		t.Run(op.name, func(t *testing.T) {
			ctx, r, w := newTestPipe(t, 2*MinimumPipeSize)
			defer r.DecRef(ctx)
			defer w.DecRef(ctx)
			_, dr, dw := newTestPipe(t, MinimumPipeSize)
			defer dr.DecRef(ctx)
			defer dw.DecRef(ctx)
			for _, size := range []int64{MinimumPipeSize - 1, 2} {
				if n, err := w.Write(ctx, usermem.BytesIOSequence(make([]byte, size)), vfs.WriteOptions{}); n != size || err != nil {
					t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, size)
				}
			}
			n, err := op.transfer(ctx, dw.Impl().(*VFSPipeFD), r.Impl().(*VFSPipeFD), MinimumPipeSize)
			if n != MinimumPipeSize-1 || err != nil {
				t.Fatalf("%s = (%d, %v), want (%d, nil)", op.name, n, err, MinimumPipeSize-1)
			}
			if got := dw.Readiness(waiter.WritableEvents); got != 0 {
				t.Errorf("full destination reports writable events: %v", got)
			}
			if n, err := dw.Write(ctx, usermem.IOSequence{}, vfs.WriteOptions{}); n != 0 || err != nil {
				t.Errorf("empty write to full pipe = (%d, %v), want (0, nil)", n, err)
			}
			if _, err := dw.Write(ctx, usermem.BytesIOSequence([]byte{1}), vfs.WriteOptions{}); err != op.wantErr {
				t.Errorf("write after %s: got %v, want %v", op.name, err, op.wantErr)
			}
		})
	}
}

func TestPipeVectoredCopyCallsOnce(t *testing.T) {
	ctx, r, w := newTestPipe(t, MinimumPipeSize)
	defer r.DecRef(ctx)
	defer w.DecRef(ctx)
	ars := hostarch.AddrRangeSeqFromSlice([]hostarch.AddrRange{
		{Start: 0, End: 1},
		{Start: 1, End: 1},
		{Start: 1, End: 4},
	})

	var reads int
	src := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
		reads++
		return safemem.CopySeq(dsts, safemem.BlockSeqOf(safemem.BlockFromSafeSlice([]byte("abc"))))
	})
	writer := w.Impl().(*VFSPipeFD)
	writer.pipe.mu.Lock()
	n, err := writer.CopyOutFrom(ctx, ars, src, usermem.IOOpts{})
	if n > 0 {
		writer.pipe.pushBufferLocked(pipeBuffer{length: n})
	}
	writer.pipe.mu.Unlock()
	if n != 3 || err != nil || reads != 1 {
		t.Fatalf("CopyOutFrom = (%d, %v), %d reads; want (3, nil), 1 read", n, err, reads)
	}

	var got [3]byte
	var writes int
	dst := safemem.WriterFunc(func(srcs safemem.BlockSeq) (uint64, error) {
		writes++
		return safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(got[:2])), srcs)
	})
	reader := r.Impl().(*VFSPipeFD)
	reader.pipe.mu.Lock()
	n, err = reader.CopyInTo(ctx, ars.TakeFirst64(3), dst, usermem.IOOpts{})
	m, tailErr := reader.CopyIn(ctx, 2, got[2:], usermem.IOOpts{})
	reader.pipe.mu.Unlock()
	if n != 2 || err != nil || writes != 1 {
		t.Fatalf("CopyInTo = (%d, %v), %d writes; want (2, nil), 1 write", n, err, writes)
	}
	if m != 1 || tailErr != nil || string(got[:]) != "abc" {
		t.Errorf("CopyIn after short copy = (%d, %v), data %q; want (1, nil), data abc", m, tailErr, got)
	}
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
