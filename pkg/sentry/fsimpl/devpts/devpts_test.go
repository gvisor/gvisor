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

package devpts

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestSimpleMasterToReplica(t *testing.T) {
	ld := newLineDiscipline(linux.DefaultReplicaTermios, nil)
	ctx := contexttest.Context(t)
	inBytes := []byte("hello, tty\n")
	src := usermem.BytesIOSequence(inBytes)
	outBytes := make([]byte, 32)
	dst := usermem.BytesIOSequence(outBytes)

	// Write to the input queue.
	nw, err := ld.inputQueueWrite(ctx, src)
	if err != nil {
		t.Fatalf("error writing to input queue: %v", err)
	}
	if nw != int64(len(inBytes)) {
		t.Fatalf("wrote wrong length: got %d, want %d", nw, len(inBytes))
	}

	// Read from the input queue.
	nr, err := ld.inputQueueRead(ctx, dst)
	if err != nil {
		t.Fatalf("error reading from input queue: %v", err)
	}
	if nr != int64(len(inBytes)) {
		t.Fatalf("read wrong length: got %d, want %d", nr, len(inBytes))
	}

	outStr := string(outBytes[:nr])
	inStr := string(inBytes)
	if outStr != inStr {
		t.Fatalf("written and read strings do not match: got %q, want %q", outStr, inStr)
	}
}

func TestEchoDeadlock(t *testing.T) {
	ctx := contexttest.Context(t)
	termios := linux.DefaultReplicaTermios
	termios.LocalFlags |= linux.ECHO
	ld := newLineDiscipline(termios, nil)
	outBytes := make([]byte, 32)
	dst := usermem.BytesIOSequence(outBytes)
	entry := waiter.NewFunctionEntry(waiter.ReadableEvents, func(waiter.EventMask) {
		// Read synchronously without notifying this waiter queue again.
		ld.termiosMu.RLock()
		defer ld.termiosMu.RUnlock()
		_, _, _, _, _ = ld.inQueue.read(ctx, dst, ld, false /* packet */)
	})
	ld.masterWaiter.EventRegister(&entry)
	defer ld.masterWaiter.EventUnregister(&entry)
	inBytes := []byte("hello, tty\n")
	n, err := ld.inputQueueWrite(ctx, usermem.BytesIOSequence(inBytes))
	if err != nil {
		t.Fatalf("inputQueueWrite: %v", err)
	}
	if int(n) != len(inBytes) {
		t.Fatalf("read wrong length: got %d, want %d", n, len(inBytes))
	}
	outStr := string(outBytes[:n])
	inStr := string(inBytes)
	if outStr != inStr {
		t.Fatalf("written and read strings do not match: got %q, want %q", outStr, inStr)
	}
}

func TestEndOfFileHandling(t *testing.T) {
	ctx := contexttest.Context(t)
	termios := linux.DefaultReplicaTermios
	ld := newLineDiscipline(termios, nil)

	// EOF with non-empty read buffer.
	inBytes := []byte("hello, tty")
	inBytes = append(inBytes, termios.ControlCharacters[linux.VEOF])
	outBytes := make([]byte, 32)
	dst := usermem.BytesIOSequence(outBytes)
	// Write to the input queue.
	nw, err := ld.inputQueueWrite(ctx, usermem.BytesIOSequence(inBytes))
	if err != nil {
		t.Fatalf("error writing to input queue: %v", err)
	}
	if nw != int64(len(inBytes)) {
		t.Fatalf("wrote wrong length: got %d, want %d", nw, len(inBytes))
	}

	// Read from the input queue.
	nr, err := ld.inputQueueRead(ctx, dst)
	if err != nil {
		t.Fatalf("error reading from input queue: %v", err)
	}
	if nr != int64(len(inBytes)-1) {
		t.Fatalf("read wrong length: got %d, want %d", nr, len(inBytes)-1)
	}

	// EOF with empty read buffer.
	inBytes = []byte{termios.ControlCharacters[linux.VEOF]}
	outBytes = make([]byte, 32)
	dst = usermem.BytesIOSequence(outBytes)
	// Write to the input queue.
	nw, err = ld.inputQueueWrite(ctx, usermem.BytesIOSequence(inBytes))
	if err != nil {
		t.Fatalf("error writing to input queue: %v", err)
	}
	if nw != int64(len(inBytes)) {
		t.Fatalf("wrote wrong length: got %d, want %d", nw, len(inBytes))
	}

	// Read from the input queue.
	nr, err = ld.inputQueueRead(ctx, dst)
	if err != nil {
		t.Fatalf("error reading from input queue: %v", err)
	}
	if nr != 0 {
		t.Fatalf("read length should be zero: got %d", nr)
	}
}

// The mode and gid mount options name the mode and group of replicas, not of
// the root directory, which keeps a fixed mode. See
// fs/devpts/inode.c:devpts_fill_super() and fs/devpts/inode.c:devpts_pty_new().
func TestReplicaModeAndOwner(t *testing.T) {
	ctx := contexttest.Context(t)
	creds := auth.CredentialsFromContext(ctx)

	for _, test := range []struct {
		name     string
		opts     fileSystemOpts
		wantMode linux.FileMode
		wantGID  auth.KGID
	}{
		{
			name:     "replica takes mode and gid from the mount options",
			opts:     fileSystemOpts{mode: 0620, gid: auth.KGID(5), setgid: true},
			wantMode: 0620,
			wantGID:  auth.KGID(5),
		},
		{
			name:     "replica falls back to the creating process without gid",
			opts:     fileSystemOpts{mode: 0620},
			wantMode: 0620,
			wantGID:  creds.EffectiveKGID,
		},
		{
			// The mode option names replicas, so its default is the one Linux
			// gives them rather than the one it gives the root directory.
			name:     "replica takes 0600 without the mode option",
			opts:     fileSystemOpts{mode: defaultReplicaMode},
			wantMode: 0600,
			wantGID:  creds.EffectiveKGID,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := &rootInode{
				opts:     test.opts,
				replicas: make(map[uint32]*replicaInode),
			}
			root.InodeAttrs.InitWithIDs(ctx, test.opts.uid, test.opts.gid, linux.UNNAMED_MAJOR, 0 /* devMinor */, 1, linux.ModeDirectory|rootMode)

			term, err := root.allocateTerminal(ctx, creds)
			if err != nil {
				t.Fatalf("allocateTerminal: %v", err)
			}
			replica, ok := root.replicas[term.n]
			if !ok {
				t.Fatalf("no replica for terminal %d", term.n)
			}

			if got := replica.InodeAttrs.Mode().Permissions(); got != test.wantMode {
				t.Errorf("replica mode: got %#o, want %#o", got, test.wantMode)
			}
			if got := replica.InodeAttrs.GID(); got != test.wantGID {
				t.Errorf("replica gid: got %d, want %d", got, test.wantGID)
			}
			if got := root.InodeAttrs.Mode().Permissions(); got != rootMode {
				t.Errorf("root mode: got %#o, want %#o", got, rootMode)
			}
		})
	}
}

func TestNonCanonTarget(t *testing.T) {
	for _, test := range []struct {
		vmin     uint8
		reqBytes int64
		want     int64
	}{
		{0, 64, 1},
		{1, 64, 1},
		{3, 64, 3},
		{3, 2, 2},
		{255, 1 << 20, 255},
	} {
		if got := nonCanonTarget(test.vmin, test.reqBytes); got != test.want {
			t.Errorf("nonCanonTarget(%d, %d) = %d, want %d", test.vmin, test.reqBytes, got, test.want)
		}
	}
}

func TestReadInputOnceSnapshotsTermios(t *testing.T) {
	ctx := contexttest.Context(t)
	ld := newLineDiscipline(linux.DefaultReplicaTermios, nil)
	buf := make([]byte, 32)
	dst := usermem.BytesIOSequence(buf)

	// Write a canonical line and read it back.
	if _, err := ld.inputQueueWrite(ctx, usermem.BytesIOSequence([]byte("a\n"))); err != nil {
		t.Fatalf("inputQueueWrite: %v", err)
	}
	n, canon, _, _, _, err := ld.readInputOnce(ctx, dst)
	if err != nil {
		t.Fatalf("readInputOnce: %v", err)
	}
	if n != 2 || !canon {
		t.Errorf("readInputOnce on canonical line: got (%d, %t), want (2, true)", n, canon)
	}
	if buf[0] != 'a' || buf[1] != '\n' {
		t.Errorf("readInputOnce: got %q, want %q", buf[:2], "a\n")
	}

	// Switch to non-canonical mode with VMIN=3 and VTIME=5.
	ld.termiosMu.Lock()
	ld.termios.LocalFlags &^= linux.ICANON
	ld.termios.ControlCharacters[linux.VMIN] = 3
	ld.termios.ControlCharacters[linux.VTIME] = 5
	ld.termiosMu.Unlock()

	if _, err := ld.inputQueueWrite(ctx, usermem.BytesIOSequence([]byte("a"))); err != nil {
		t.Fatalf("inputQueueWrite: %v", err)
	}

	n, canon, vmin, vtime, _, err := ld.readInputOnce(ctx, dst)
	if err != nil {
		t.Fatalf("readInputOnce: %v", err)
	}
	if n != 1 || canon || vmin != 3 || vtime != 5 {
		t.Errorf("readInputOnce: got (%d, %t, %d, %d), want (1, false, 3, 5)", n, canon, vmin, vtime)
	}
	if buf[0] != 'a' {
		t.Errorf("readInputOnce: got buf[0] = %q, want 'a'", buf[0])
	}
}

func TestInputQueueReadSharesReadInputOnce(t *testing.T) {
	ctx := contexttest.Context(t)
	ld := newLineDiscipline(linux.DefaultReplicaTermios, nil)
	buf := make([]byte, 32)
	dst := usermem.BytesIOSequence(buf)

	// Switch to non-canonical mode with VMIN=3 and VTIME=5.
	ld.termiosMu.Lock()
	ld.termios.LocalFlags &^= linux.ICANON
	ld.termios.ControlCharacters[linux.VMIN] = 3
	ld.termios.ControlCharacters[linux.VTIME] = 5
	ld.termiosMu.Unlock()

	if _, err := ld.inputQueueWrite(ctx, usermem.BytesIOSequence([]byte("a"))); err != nil {
		t.Fatalf("inputQueueWrite: %v", err)
	}

	n, err := ld.inputQueueRead(ctx, dst)
	if err != nil {
		t.Fatalf("inputQueueRead: %v", err)
	}
	if n != 1 {
		t.Errorf("inputQueueRead: got %d, want 1", n)
	}
	if buf[0] != 'a' {
		t.Errorf("inputQueueRead: got buf[0] = %q, want 'a'", buf[0])
	}

	// The queue is now empty, so a read would block.
	n, err = ld.inputQueueRead(ctx, dst)
	if !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		t.Fatalf("inputQueueRead on empty queue: got (%d, %v), want (0, ErrWouldBlock)", n, err)
	}
	if n != 0 {
		t.Errorf("inputQueueRead on empty queue: got %d, want 0", n)
	}
}

func TestTermiosChangeWakesNewlyReadyReaders(t *testing.T) {
	ctx := contexttest.Context(t)
	termios := linux.DefaultReplicaTermios
	termios.LocalFlags &^= linux.ICANON
	termios.ControlCharacters[linux.VMIN] = 4
	termios.ControlCharacters[linux.VTIME] = 0
	ld := newLineDiscipline(termios, nil)

	if _, err := ld.inputQueueWrite(ctx, usermem.BytesIOSequence([]byte("a"))); err != nil {
		t.Fatalf("inputQueueWrite: %v", err)
	}

	ch := make(chan waiter.EventMask, 1)
	entry := waiter.NewFunctionEntry(waiter.ReadableEvents, func(mask waiter.EventMask) {
		select {
		case ch <- mask:
		default:
		}
	})
	ld.replicaWaiter.EventRegister(&entry)
	defer ld.replicaWaiter.EventUnregister(&entry)

	// One byte is not enough to satisfy VMIN=4, so the replica must not
	// be reported readable.
	ld.termiosMu.Lock()
	oldReady := ld.replicaReadinessLocked()
	newReady := ld.replicaReadinessLocked()
	ld.termiosMu.Unlock()

	ld.notifyNewlyReadable(oldReady, newReady)
	select {
	case mask := <-ch:
		t.Fatalf("unexpected readiness event with VMIN=4 and 1 byte available: %v", mask)
	default:
	}

	// Lowering VMIN to 1 makes the available byte readable, so a termios
	// change must wake readers.
	ld.termiosMu.Lock()
	oldReady = ld.replicaReadinessLocked()
	ld.termios.ControlCharacters[linux.VMIN] = 1
	newReady = ld.replicaReadinessLocked()
	ld.termiosMu.Unlock()

	ld.notifyNewlyReadable(oldReady, newReady)
	select {
	case <-ch:
	default:
		t.Fatalf("expected readiness event after lowering VMIN to 1 with 1 byte available")
	}
}

func TestNonCanonSlowHangupReportsEIO(t *testing.T) {
	ctx := contexttest.Context(t)
	termios := linux.DefaultReplicaTermios
	termios.LocalFlags &^= linux.ICANON
	termios.ControlCharacters[linux.VMIN] = 4
	termios.ControlCharacters[linux.VTIME] = 0
	ld := newLineDiscipline(termios, nil)
	term := &Terminal{
		ld: ld,
	}
	term.masterClosed.Store(1)
	fd := &replicaFileDescription{
		inode: &replicaInode{
			t: term,
		},
	}
	buf := make([]byte, 32)
	dst := usermem.BytesIOSequence(buf)

	n, err := fd.readNonCanonSlow(ctx, dst, int64(len(buf)), 0, 4, 0)
	if !linuxerr.Equals(linuxerr.EIO, err) {
		t.Fatalf("readNonCanonSlow with total 0 after hangup: got (%d, %v), want (0, EIO)", n, err)
	}
	if n != 0 {
		t.Errorf("readNonCanonSlow with total 0 after hangup: got %d, want 0", n)
	}

	n, err = fd.readNonCanonSlow(ctx, dst, int64(len(buf)), 2, 4, 0)
	if err != nil {
		t.Fatalf("readNonCanonSlow with total 2 after hangup: got (%d, %v), want (2, nil)", n, err)
	}
	if n != 2 {
		t.Errorf("readNonCanonSlow with total 2 after hangup: got %d, want 2", n)
	}
}

func TestReplicaReadAcceptsAppendFlag(t *testing.T) {
	ctx := contexttest.Context(t)
	termios := linux.DefaultReplicaTermios
	termios.LocalFlags &^= linux.ICANON
	termios.ControlCharacters[linux.VMIN] = 0
	termios.ControlCharacters[linux.VTIME] = 0
	ld := newLineDiscipline(termios, nil)
	term := &Terminal{
		ld: ld,
	}
	fd := &replicaFileDescription{
		inode: &replicaInode{
			t: term,
		},
	}
	buf := make([]byte, 32)
	dst := usermem.BytesIOSequence(buf)

	n, err := fd.readReplica(ctx, dst, vfs.ReadOptions{Flags: rwfAppend})
	if err != nil {
		t.Fatalf("readReplica with rwfAppend on empty queue: got (%d, %v), want (0, nil)", n, err)
	}
	if n != 0 {
		t.Errorf("readReplica with rwfAppend on empty queue: got %d, want 0", n)
	}

	for _, flags := range []uint32{0x8, 0x8000} {
		n, err = fd.readReplica(ctx, dst, vfs.ReadOptions{Flags: flags})
		if !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			t.Fatalf("readReplica with flags %#x on empty queue: got (%d, %v), want (0, EOPNOTSUPP)", flags, n, err)
		}
		if n != 0 {
			t.Errorf("readReplica with flags %#x on empty queue: got %d, want 0", flags, n)
		}
	}
}

// stageThenFault is a usermem.IO whose CopyOutFrom stages the offered bytes
// into a bounded temporary buffer and then faults, reporting accept bytes
// copied. It simulates a partial copy to user memory that fails with EFAULT.
type stageThenFault struct {
	usermem.IO
	accept int64
}

func (f stageThenFault) CopyOutFrom(ctx context.Context, ars hostarch.AddrRangeSeq, src safemem.Reader, opts usermem.IOOpts) (int64, error) {
	var tmp [4096]byte
	staged := int64(0)
	for staged < int64(len(tmp)) {
		c, err := src.ReadToBlocks(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(tmp[staged:])))
		staged += int64(c)
		if err != nil || c == 0 {
			break
		}
	}
	return f.accept, linuxerr.EFAULT
}

func TestReplicaReadPartialDestinationFault(t *testing.T) {
	ctx := contexttest.Context(t)
	termios := linux.DefaultReplicaTermios
	termios.LocalFlags &^= linux.ICANON
	termios.ControlCharacters[linux.VMIN] = 4
	termios.ControlCharacters[linux.VTIME] = 0
	ld := newLineDiscipline(termios, nil)
	term := &Terminal{
		ld: ld,
	}
	fd := &replicaFileDescription{
		inode: &replicaInode{
			t: term,
		},
	}

	if _, err := ld.inputQueueWrite(ctx, usermem.BytesIOSequence([]byte("abcd"))); err != nil {
		t.Fatalf("error writing to input queue: %v", err)
	}

	dst := usermem.IOSequence{IO: stageThenFault{accept: 2}, Addrs: hostarch.AddrRangeSeqOf(hostarch.AddrRange{0, 32})}

	n, err := fd.readReplica(ctx, dst, vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("readReplica with partial destination fault: got (%d, %v), want (2, nil)", n, err)
	}
	if n != 2 {
		t.Fatalf("readReplica with partial destination fault: got %d, want 2", n)
	}

	outBytes := make([]byte, 32)
	nr, err := ld.inputQueueRead(ctx, usermem.BytesIOSequence(outBytes))
	if err != nil {
		t.Fatalf("error reading remainder from input queue: %v", err)
	}
	if nr != 2 {
		t.Fatalf("read remainder wrong length: got %d, want 2", nr)
	}
	if outStr := string(outBytes[:nr]); outStr != "cd" {
		t.Fatalf("written and read strings do not match: got %q, want %q", outStr, "cd")
	}
}

func TestReplicaReadPartialFaultNotifiesWaiters(t *testing.T) {
	t.Run("echo_and_waitbuf", func(t *testing.T) {
		ctx := contexttest.Context(t)
		termios := linux.DefaultReplicaTermios
		termios.LocalFlags &^= linux.ICANON
		termios.LocalFlags |= linux.ECHO
		termios.ControlCharacters[linux.VMIN] = 1
		termios.ControlCharacters[linux.VTIME] = 0
		ld := newLineDiscipline(termios, nil)

		// Fill the input queue until the master is no longer writable. The
		// writable bit clears only when the wait buffer holds 128 KiB.
		chunk := make([]byte, canonMaxBytes)
		for i := range chunk {
			chunk[i] = 'a'
		}
		for ld.masterReadiness()&waiter.WritableEvents != 0 {
			n, err := ld.inputQueueWrite(ctx, usermem.BytesIOSequence(chunk))
			if err != nil || n == 0 {
				t.Fatalf("fill input queue: got (%d, %v), want progress", n, err)
			}
		}

		// Register waiters after filling the queues so that any notifications
		// observed below are caused by the partial read.
		masterWritable := make(chan waiter.EventMask, 1)
		masterWritableEntry := waiter.NewFunctionEntry(waiter.WritableEvents, func(mask waiter.EventMask) {
			select {
			case masterWritable <- mask:
			default:
			}
		})
		ld.masterWaiter.EventRegister(&masterWritableEntry)
		defer ld.masterWaiter.EventUnregister(&masterWritableEntry)

		masterReadable := make(chan waiter.EventMask, 1)
		masterReadableEntry := waiter.NewFunctionEntry(waiter.ReadableEvents, func(mask waiter.EventMask) {
			select {
			case masterReadable <- mask:
			default:
			}
		})
		ld.masterWaiter.EventRegister(&masterReadableEntry)
		defer ld.masterWaiter.EventUnregister(&masterReadableEntry)

		replicaReadable := make(chan waiter.EventMask, 1)
		replicaReadableEntry := waiter.NewFunctionEntry(waiter.ReadableEvents, func(mask waiter.EventMask) {
			select {
			case replicaReadable <- mask:
			default:
			}
		})
		ld.replicaWaiter.EventRegister(&replicaReadableEntry)
		defer ld.replicaWaiter.EventUnregister(&replicaReadableEntry)

		term := &Terminal{
			ld: ld,
		}
		fd := &replicaFileDescription{
			inode: &replicaInode{
				t: term,
			},
		}

		if ld.masterReadiness()&waiter.WritableEvents != 0 {
			t.Fatalf("master is writable with a full input queue")
		}
		dst := usermem.IOSequence{IO: stageThenFault{accept: 1024}, Addrs: hostarch.AddrRangeSeqOf(hostarch.AddrRange{0, 4096})}

		n, err := fd.readReplica(ctx, dst, vfs.ReadOptions{})
		if err != nil {
			t.Fatalf("readReplica with partial destination fault: got (%d, %v), want (1024, nil)", n, err)
		}
		if n != 1024 {
			t.Fatalf("readReplica with partial destination fault: got %d, want 1024", n)
		}
		if ld.masterReadiness()&waiter.WritableEvents == 0 {
			t.Errorf("master is not writable after the partial read freed input space")
		}

		select {
		case <-masterWritable:
		default:
			t.Fatalf("expected master writable notification after partial read")
		}
		select {
		case <-masterReadable:
		default:
			t.Fatalf("expected master readable notification after partial read")
		}
		select {
		case <-replicaReadable:
		default:
			t.Fatalf("expected replica readable notification after partial read")
		}
	})

	t.Run("zero_accepted_no_notify", func(t *testing.T) {
		ctx := contexttest.Context(t)
		termios := linux.DefaultReplicaTermios
		termios.LocalFlags &^= linux.ICANON
		termios.LocalFlags &^= linux.ECHO
		termios.ControlCharacters[linux.VMIN] = 1
		termios.ControlCharacters[linux.VTIME] = 0
		ld := newLineDiscipline(termios, nil)

		if _, err := ld.inputQueueWrite(ctx, usermem.BytesIOSequence([]byte("0123456789abcdef"))); err != nil {
			t.Fatalf("inputQueueWrite: %v", err)
		}

		masterCh := make(chan waiter.EventMask, 1)
		masterEntry := waiter.NewFunctionEntry(waiter.WritableEvents|waiter.ReadableEvents, func(mask waiter.EventMask) {
			select {
			case masterCh <- mask:
			default:
			}
		})
		ld.masterWaiter.EventRegister(&masterEntry)
		defer ld.masterWaiter.EventUnregister(&masterEntry)

		replicaCh := make(chan waiter.EventMask, 1)
		replicaEntry := waiter.NewFunctionEntry(waiter.ReadableEvents, func(mask waiter.EventMask) {
			select {
			case replicaCh <- mask:
			default:
			}
		})
		ld.replicaWaiter.EventRegister(&replicaEntry)
		defer ld.replicaWaiter.EventUnregister(&replicaEntry)

		term := &Terminal{
			ld: ld,
		}
		fd := &replicaFileDescription{
			inode: &replicaInode{
				t: term,
			},
		}

		dst := usermem.IOSequence{IO: stageThenFault{accept: 0}, Addrs: hostarch.AddrRangeSeqOf(hostarch.AddrRange{0, 16})}

		n, err := fd.readReplica(ctx, dst, vfs.ReadOptions{})
		if n != 0 {
			t.Fatalf("readReplica with zero accepted destination fault: got (%d, %v), want (0, EFAULT)", n, err)
		}
		if !linuxerr.Equals(linuxerr.EFAULT, err) {
			t.Fatalf("readReplica with zero accepted destination fault: got (%d, %v), want (0, EFAULT)", n, err)
		}

		select {
		case mask := <-masterCh:
			t.Fatalf("unexpected master notification when no bytes were accepted: %v", mask)
		default:
		}
		select {
		case mask := <-replicaCh:
			t.Fatalf("unexpected replica notification when no bytes were accepted: %v", mask)
		default:
		}
	})
}
