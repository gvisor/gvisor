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
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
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

// hookContext runs a hook when a blocking open is about to sleep. This makes a
// race that is otherwise rare happen every time.
type hookContext struct {
	context.Context

	// hook runs before the first sleep.
	hook func()

	// interrupt makes the sleep end as if a signal had arrived.
	interrupt bool

	// stuck is set if the open would have slept with nothing left to wake it.
	stuck bool
}

// Block implements context.Context.Block.
func (c *hookContext) Block(ch <-chan struct{}) error {
	hook := c.hook
	c.hook = func() {}
	hook()
	if c.interrupt {
		return linuxerr.ErrInterrupted
	}
	select {
	case <-ch:
		return nil
	default:
		c.stuck = true
		return linuxerr.ErrInterrupted
	}
}

// BlockOn implements context.Context.BlockOn, so that the hook runs no matter
// which of the two an open uses to sleep.
func (c *hookContext) BlockOn(w waiter.Waitable, mask waiter.EventMask) bool {
	e, ch := waiter.NewChannelEntry(mask)
	w.EventRegister(&e)
	defer w.EventUnregister(&e)
	return c.Block(ch) == nil
}

// openFunc opens one FIFO with the given flags.
type openFunc func(ctx context.Context, flags uint32) (*vfs.FileDescription, error)

// newOpenableFIFO returns a FIFO and a function that opens it.
func newOpenableFIFO(t *testing.T) (context.Context, *Pipe, openFunc) {
	t.Helper()
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	vd := vfsObj.NewAnonVirtualDentry("fifo")
	t.Cleanup(func() { vd.DecRef(ctx) })
	vp := NewVFSPipe(true /* isNamed */, DefaultPipeSize)
	return ctx, vp.Pipe(), func(ctx context.Context, flags uint32) (*vfs.FileDescription, error) {
		return vp.Open(ctx, vd.Mount(), vd.Dentry(), flags, &vfs.FileLocks{})
	}
}

// A blocking open must return once the other end has been opened, even if the
// other end has already closed again. Otherwise it can sleep forever.
func TestBlockingFIFOOpen(t *testing.T) {
	for _, end := range []struct {
		name        string
		flags, peer uint32
	}{
		{"Reader", linux.O_RDONLY, linux.O_WRONLY},
		{"Writer", linux.O_WRONLY, linux.O_RDONLY},
	} {
		for _, test := range []struct {
			name      string
			peerOpens bool
			interrupt bool
			wantErr   error
		}{
			{name: "PeerOpensAndCloses", peerOpens: true},
			// The peer has seen this open, so this open must succeed too.
			{name: "InterruptedAfterPeer", peerOpens: true, interrupt: true},
			{name: "InterruptedWithoutPeer", interrupt: true, wantErr: linuxerr.EINTR},
		} {
			t.Run(end.name+test.name, func(t *testing.T) {
				ctx, p, open := newOpenableFIFO(t)
				hookCtx := &hookContext{Context: ctx, interrupt: test.interrupt, hook: func() {
					if !test.peerOpens {
						return
					}
					peer, err := open(ctx, end.peer|linux.O_NONBLOCK)
					if err != nil {
						t.Fatalf("peer open failed: %v", err)
					}
					peer.DecRef(ctx)
				}}
				fd, err := open(hookCtx, end.flags)
				if hookCtx.stuck {
					t.Error("open would sleep forever")
				}
				if err != test.wantErr {
					t.Errorf("open: got error %v, want %v", err, test.wantErr)
				}
				if err == nil {
					fd.DecRef(ctx)
				}
				if p.HasReaders() || p.HasWriters() {
					t.Error("FIFO still has an open end")
				}
			})
		}
	}
}

// A second reader wakes a reader that is waiting for a writer. The first reader
// must go back to sleep, because there is still no writer.
func TestBlockingFIFOOpenIgnoresSameEnd(t *testing.T) {
	ctx, _, open := newOpenableFIFO(t)
	hookCtx := &hookContext{Context: ctx, hook: func() {
		fd, err := open(ctx, linux.O_RDONLY|linux.O_NONBLOCK)
		if err != nil {
			t.Fatalf("second reader's open failed: %v", err)
		}
		fd.DecRef(ctx)
	}}
	if fd, err := open(hookCtx, linux.O_RDONLY); err == nil {
		fd.DecRef(ctx)
		t.Error("open succeeded without a writer")
	}
	if !hookCtx.stuck {
		t.Error("open did not go back to sleep")
	}
}

// A blocking open must ask to be woken before it checks for the other end. A
// peer that comes and goes between the two would otherwise be missed.
func TestBlockingFIFOOpenListensBeforeChecking(t *testing.T) {
	ctx, p, open := newOpenableFIFO(t)

	// Pause the open after it is counted and before it starts to wait.
	counted, resume := make(chan struct{}), make(chan struct{})
	pause := waiter.NewFunctionEntry(waiter.EventInternal, func(waiter.EventMask) {
		close(counted)
		<-resume
	})
	p.queue.EventRegister(&pause)
	opened := make(chan error, 1)
	go func() {
		_, err := open(&hookContext{Context: ctx, interrupt: true, hook: func() {}}, linux.O_RDONLY)
		opened <- err
	}()
	<-counted

	// The open needs this lock to check for the other end.
	p.mu.Lock()
	close(resume)
	p.queue.EventUnregister(&pause)
	for deadline := time.Now().Add(10 * time.Second); p.queue.IsEmpty(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Error("open checks for the other end before it can be woken")
			break
		}
	}
	p.mu.Unlock()
	if err := <-opened; err != linuxerr.EINTR {
		t.Errorf("open: got error %v, want %v", err, linuxerr.EINTR)
	}
}

// A writer's open wakes a reader that is waiting for it. That reader can return
// and close at once, and the writer must still count it as having been there.
func TestBlockingFIFOOpenWakesReaderThatCloses(t *testing.T) {
	ctx, p, open := newOpenableFIFO(t)
	p.rOpen()
	reader := waiter.NewFunctionEntry(waiter.EventInternal, func(waiter.EventMask) { p.rClose() })
	p.queue.EventRegister(&reader)
	defer p.queue.EventUnregister(&reader)

	hookCtx := &hookContext{Context: ctx, hook: func() {}}
	fd, err := open(hookCtx, linux.O_WRONLY)
	if hookCtx.stuck {
		t.Fatal("open would sleep forever")
	}
	if err != nil {
		t.Fatalf("open failed: %v", err)
	}
	fd.DecRef(ctx)
}

// An open must not give up while a peer is in the middle of opening, because
// the peer may already count on it. A woken writer must wait too: if it closed
// before the reader had looked for it, the reader would wait for another writer.
func TestFIFOOpenWaitsForPeer(t *testing.T) {
	for _, test := range []struct {
		name      string
		flags     uint32
		interrupt bool
	}{
		{"ReaderInterrupted", linux.O_RDONLY, true},
		{"WriterWoken", linux.O_WRONLY, false},
		{"WriterInterrupted", linux.O_WRONLY, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, p, open := newOpenableFIFO(t)
			asleep, wake := make(chan struct{}), make(chan struct{})
			hookCtx := &hookContext{Context: ctx, interrupt: test.interrupt, hook: func() {
				close(asleep)
				<-wake
			}}
			opened := make(chan error, 1)
			go func() {
				fd, err := open(hookCtx, test.flags)
				if err == nil {
					fd.DecRef(ctx)
				}
				opened <- err
			}()
			<-asleep

			// Stand in for a peer that holds the lock while it opens. A woken
			// writer sees the peer counted; an interrupted open does not yet.
			count := func() {
				if test.flags == linux.O_RDONLY {
					p.writers.Add(1)
					p.writerGeneration.Add(1)
				} else {
					p.readers.Add(1)
					p.totalReaders.Add(1)
				}
			}
			p.mu.Lock()
			if !test.interrupt {
				count()
				p.queue.Notify(waiter.EventInternal)
			}
			close(wake)
			// Give an open that ignores the lock time to return. A correct one
			// cannot return yet, so a slow machine does not fail this test.
			select {
			case err := <-opened:
				p.mu.Unlock()
				t.Fatalf("open returned %v before its peer had finished opening", err)
			case <-time.After(50 * time.Millisecond):
			}
			if test.interrupt {
				count()
			}
			p.mu.Unlock()
			if err := <-opened; err != nil {
				t.Errorf("open: got error %v after the peer opened, want success", err)
			}
		})
	}
}
