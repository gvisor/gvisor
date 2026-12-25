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

package fuse

import (
	"bytes"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/linux/errno"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func marshalIoctlRetry(inIovs, outIovs []linux.FUSEIoctlIovec) []byte {
	out := linux.FUSEIoctlOut{
		Flags:   linux.FUSE_IOCTL_RETRY,
		InIovs:  uint32(len(inIovs)),
		OutIovs: uint32(len(outIovs)),
	}
	buf := make([]byte, out.SizeBytes()+(len(inIovs)+len(outIovs))*int(linux.SizeOfFUSEIoctlIovec))
	pos := out.MarshalUnsafe(buf)
	for i := range inIovs {
		pos = inIovs[i].MarshalUnsafe(pos)
	}
	for i := range outIovs {
		pos = outIovs[i].MarshalUnsafe(pos)
	}
	return buf
}

func marshalIoctlOut(out linux.FUSEIoctlOut) []byte {
	buf := make([]byte, out.SizeBytes())
	out.MarshalUnsafe(buf)
	return buf
}

func marshalIoctlFinal(result int32, payload []byte) []byte {
	out := linux.FUSEIoctlOut{Result: result}
	buf := make([]byte, out.SizeBytes()+len(payload))
	pos := out.MarshalUnsafe(buf)
	copy(pos, payload)
	return buf
}

func readDevPacket(ctx context.Context, fd *vfs.FileDescription, buf []byte, stop <-chan struct{}) (int64, bool, error) {
	w, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	if err := fd.EventRegister(&w); err != nil {
		return 0, false, err
	}
	defer fd.EventUnregister(&w)

	for {
		n, err := fd.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if err != linuxerr.ErrWouldBlock {
			return n, false, err
		}
		select {
		case <-ch:
		case <-stop:
			return 0, true, nil
		}
	}
}

func writeDevReply(ctx context.Context, fd *vfs.FileDescription, unique linux.FUSEOpID, errno int32, payload []byte) error {
	hdr := linux.FUSEHeaderOut{
		Len:    linux.SizeOfFUSEHeaderOut + uint32(len(payload)),
		Error:  errno,
		Unique: unique,
	}
	buf := make([]byte, hdr.Len)
	hdr.MarshalUnsafe(buf[:linux.SizeOfFUSEHeaderOut])
	copy(buf[linux.SizeOfFUSEHeaderOut:], payload)
	_, err := fd.Write(ctx, usermem.BytesIOSequence(buf), vfs.WriteOptions{})
	return err
}

func TestFuseIoctlUnrestrictedAndRestricted(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	ctx := s.Ctx

	conn, devFD, err := newTestConnection(s, maxActiveRequestsDefault)
	if err != nil {
		t.Fatalf("newTestConnection: %v", err)
	}
	defer devFD.DecRef(ctx)
	conn.minor = linux.FUSE_KERNEL_MINOR_VERSION
	conn.maxWrite = 128 * 1024
	conn.maxPages = fuseDefaultMaxPagesPerReq
	conn.setInitialized()

	initialTermios := linux.Termios{
		InputFlags:   linux.ICRNL | linux.IXON,
		OutputFlags:  linux.OPOST | linux.ONLCR,
		ControlFlags: linux.B38400 | linux.CS8 | linux.CREAD,
		LocalFlags:   linux.ISIG | linux.ICANON | linux.ECHO,
	}
	initialTermios.ControlCharacters[linux.VEOF] = 4
	initialTermios.ControlCharacters[linux.VINTR] = 3
	termios := initialTermios
	termiosSize := uint64(termios.SizeBytes())
	kTermiosSize := uint64((*linux.KernelTermios)(nil).SizeBytes())
	winsizeSize := uint64((*linux.Winsize)(nil).SizeBytes())
	tiocsigCmd := linux.IOW('T', 0x36, 4)
	scatterCmd := linux.IOWR('T', 0x80, 7)

	var (
		mu             sync.Mutex
		tcgetsRetries  int
		tcsetswRetries int
		winszRetries   int
		tcgets2Direct  int
		scatterRetries int
	)

	stop := make(chan struct{})
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		buf := make([]byte, 256*1024)
		for {
			n, stopped, err := readDevPacket(ctx, devFD, buf, stop)
			if stopped || err != nil {
				return
			}
			var hdr linux.FUSEHeaderIn
			body := hdr.UnmarshalUnsafe(buf[:n])
			if hdr.Opcode != linux.FUSE_IOCTL {
				_ = writeDevReply(ctx, devFD, hdr.Unique, -int32(unix.ENOSYS), nil)
				continue
			}
			var in linux.FUSEIoctlIn
			inData := in.UnmarshalUnsafe(body)

			mu.Lock()
			switch in.Cmd {
			case linux.TCGETS:
				if uint64(in.OutSize) < termiosSize {
					tcgetsRetries++
					reply := marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: termiosSize}})
					mu.Unlock()
					_ = writeDevReply(ctx, devFD, hdr.Unique, 0, reply)
					continue
				}
				payload := make([]byte, termiosSize)
				termios.MarshalUnsafe(payload)
				mu.Unlock()
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(0, payload))
			case linux.TCSETSW:
				if uint64(len(inData)) < termiosSize {
					tcsetswRetries++
					reply := marshalIoctlRetry([]linux.FUSEIoctlIovec{{Base: in.Arg, Len: termiosSize}}, nil)
					mu.Unlock()
					_ = writeDevReply(ctx, devFD, hdr.Unique, 0, reply)
					continue
				}
				termios.UnmarshalUnsafe(inData[:termiosSize])
				mu.Unlock()
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(0, nil))
			case linux.TCGETS2:
				if uint64(in.OutSize) < kTermiosSize {
					mu.Unlock()
					_ = writeDevReply(ctx, devFD, hdr.Unique, -int32(unix.EINVAL), nil)
					continue
				}
				tcgets2Direct++
				kt := linux.KernelTermios{
					InputFlags:        termios.InputFlags,
					OutputFlags:       termios.OutputFlags,
					ControlFlags:      termios.ControlFlags,
					LocalFlags:        termios.LocalFlags,
					LineDiscipline:    termios.LineDiscipline,
					ControlCharacters: termios.ControlCharacters,
				}
				payload := make([]byte, kTermiosSize)
				kt.MarshalUnsafe(payload)
				mu.Unlock()
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(0, payload))
			case linux.TIOCGWINSZ:
				if uint64(in.OutSize) < winsizeSize {
					winszRetries++
					reply := marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: winsizeSize}})
					mu.Unlock()
					_ = writeDevReply(ctx, devFD, hdr.Unique, 0, reply)
					continue
				}
				ws := linux.Winsize{Row: 24, Col: 80}
				payload := make([]byte, winsizeSize)
				ws.MarshalUnsafe(payload)
				mu.Unlock()
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(0, payload))
			case linux.TIOCGPGRP:
				mu.Unlock()
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(-int32(unix.ENOSYS), nil))
			case tiocsigCmd:
				mu.Unlock()
				if in.InSize != 0 || in.OutSize != 0 || in.Flags&linux.FUSE_IOCTL_UNRESTRICTED == 0 {
					_ = writeDevReply(ctx, devFD, hdr.Unique, -int32(unix.EINVAL), nil)
					continue
				}
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(42, nil))
			case scatterCmd:
				if in.InSize == 0 && in.OutSize == 0 {
					scatterRetries++
					reply := marshalIoctlRetry(
						[]linux.FUSEIoctlIovec{{Base: 64, Len: 4}, {Base: 128, Len: 3}},
						[]linux.FUSEIoctlIovec{{Base: 256, Len: 3}, {Base: 320, Len: 5}},
					)
					mu.Unlock()
					_ = writeDevReply(ctx, devFD, hdr.Unique, 0, reply)
					continue
				}
				mu.Unlock()
				if string(inData) != "ABCDxyz" || in.OutSize != 8 {
					_ = writeDevReply(ctx, devFD, hdr.Unique, -int32(unix.EINVAL), nil)
					continue
				}
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(8, []byte("12345678")))
			default:
				mu.Unlock()
				_ = writeDevReply(ctx, devFD, hdr.Unique, -int32(unix.ENOSYS), nil)
			}
		}
	}()
	defer func() {
		close(stop)
		conn.Abort(ctx)
		<-srvDone
	}()

	userMem := &usermem.BytesIO{Bytes: make([]byte, 4096)}
	const bufAddr = 64

	// 1. Unencoded TCGETS (0x5401) round-trips 36 bytes via FUSE_IOCTL_RETRY.
	if ret, err := fuseIoctl(ctx, conn, 0, 7, userMem, linux.TCGETS, bufAddr, true); err != nil || ret != 0 {
		t.Fatalf("TCGETS = (%d, %v), want (0, nil)", ret, err)
	}
	var gotTermios linux.Termios
	gotTermios.UnmarshalUnsafe(userMem.Bytes[bufAddr : bufAddr+int(termiosSize)])
	if gotTermios != initialTermios {
		t.Fatalf("TCGETS = %+v, want %+v", gotTermios, initialTermios)
	}

	// 2. Unencoded TCSETSW (0x5403) copies 36 bytes in via FUSE_IOCTL_RETRY.
	wantUpdated := initialTermios
	wantUpdated.LocalFlags &^= linux.ECHO
	wantUpdated.ControlCharacters[linux.VEOF] = 0x1a
	wantUpdated.MarshalUnsafe(userMem.Bytes[bufAddr : bufAddr+int(termiosSize)])
	if ret, err := fuseIoctl(ctx, conn, 0, 7, userMem, linux.TCSETSW, bufAddr, true); err != nil || ret != 0 {
		t.Fatalf("TCSETSW = (%d, %v), want (0, nil)", ret, err)
	}

	// 3. Encoded TCGETS2 completes in 1 RTT even in restricted mode.
	clear(userMem.Bytes[bufAddr : bufAddr+int(kTermiosSize)])
	if ret, err := fuseIoctl(ctx, conn, 0, 7, userMem, linux.TCGETS2, bufAddr, false); err != nil || ret != 0 {
		t.Fatalf("TCGETS2 (restricted) = (%d, %v), want (0, nil)", ret, err)
	}
	var gotKT linux.KernelTermios
	gotKT.UnmarshalUnsafe(userMem.Bytes[bufAddr : bufAddr+int(kTermiosSize)])
	if gotKT.LocalFlags != wantUpdated.LocalFlags || gotKT.ControlCharacters[linux.VEOF] != 0x1a {
		t.Fatalf("TCGETS2 = %+v, want LocalFlags=%#x VEOF=0x1a", gotKT, wantUpdated.LocalFlags)
	}

	// 4. Unencoded TIOCGWINSZ (0x5413) round-trips 8 bytes via FUSE_IOCTL_RETRY.
	if ret, err := fuseIoctl(ctx, conn, 0, 7, userMem, linux.TIOCGWINSZ, bufAddr, true); err != nil || ret != 0 {
		t.Fatalf("TIOCGWINSZ = (%d, %v), want (0, nil)", ret, err)
	}
	var gotWS linux.Winsize
	gotWS.UnmarshalUnsafe(userMem.Bytes[bufAddr : bufAddr+int(winsizeSize)])
	if gotWS.Row != 24 || gotWS.Col != 80 {
		t.Fatalf("TIOCGWINSZ = %+v, want 24x80", gotWS)
	}

	// 5. ENOSYS in FUSEIoctlOut.Result or header maps to ENOTTY.
	if _, err := fuseIoctl(ctx, conn, 0, 7, userMem, linux.TIOCGPGRP, bufAddr, true); err != linuxerr.ENOTTY {
		t.Errorf("TIOCGPGRP (Result=-ENOSYS) = %v, want ENOTTY", err)
	}
	if _, err := fuseIoctl(ctx, conn, 0, 7, userMem, 0x5499, bufAddr, true); err != linuxerr.ENOTTY {
		t.Errorf("unknown ioctl (hdr=-ENOSYS) = %v, want ENOTTY", err)
	}

	// 6. Unrestricted _IOW with a by-value non-pointer arg arrives with
	// in_size=0 (no EFAULT) and propagates a positive Result.
	if ret, err := fuseIoctl(ctx, conn, 0, 7, userMem, tiocsigCmd, 0xdeadbeef, true); err != nil || ret != 42 {
		t.Fatalf("TIOCSIG by-value = (%d, %v), want (42, nil)", ret, err)
	}

	// 7. Multi-iovec scatter/gather copies disjoint input and output slices.
	copy(userMem.Bytes[64:68], "ABCD")
	copy(userMem.Bytes[128:131], "xyz")
	clear(userMem.Bytes[256:328])
	if ret, err := fuseIoctl(ctx, conn, 0, 7, userMem, scatterCmd, 0, true); err != nil || ret != 8 {
		t.Fatalf("scatter/gather = (%d, %v), want (8, nil)", ret, err)
	}
	if got1, got2 := string(userMem.Bytes[256:259]), string(userMem.Bytes[320:325]); got1 != "123" || got2 != "45678" {
		t.Fatalf("scatter/gather out = (%q, %q), want (\"123\", \"45678\")", got1, got2)
	}

	mu.Lock()
	defer mu.Unlock()
	if tcgetsRetries != 1 || tcsetswRetries != 1 || winszRetries != 1 || tcgets2Direct != 1 || scatterRetries != 1 {
		t.Errorf("counts = (tcgets=%d tcsetsw=%d winsz=%d tcgets2=%d scatter=%d), want (1,1,1,1,1)",
			tcgetsRetries, tcsetswRetries, winszRetries, tcgets2Direct, scatterRetries)
	}
}

func TestFuseIoctlRestrictedDirections(t *testing.T) {
	// FS_IOC_GETFLAGS and FS_IOC_SETFLAGS from include/uapi/linux/fs.h are
	// _IOR('f', 1, long) and _IOW('f', 2, long); sizeof(long) is 8 on 64-bit.
	fsIocGetFlags := linux.IOR('f', 1, 8)
	fsIocSetFlags := linux.IOW('f', 2, 8)

	tests := []struct {
		name        string
		cmd         uint32
		initMem     []byte
		wantInSize  uint32
		wantOutSize uint32
		wantInData  []byte
		reply       []byte
		wantMem     []byte
	}{
		{
			name:        "IOW",
			cmd:         linux.IOW('X', 1, 6),
			initMem:     []byte("abcdef"),
			wantInSize:  6,
			wantOutSize: 0,
			wantInData:  []byte("abcdef"),
			wantMem:     []byte("abcdef"),
		},
		{
			name:        "IOWR",
			cmd:         linux.IOWR('X', 2, 6),
			initMem:     []byte("abcdef"),
			wantInSize:  6,
			wantOutSize: 6,
			wantInData:  []byte("abcdef"),
			reply:       []byte("UVWXYZ"),
			wantMem:     []byte("UVWXYZ"),
		},
		{
			name:        "FS_IOC_GETFLAGS",
			cmd:         fsIocGetFlags,
			initMem:     make([]byte, 8),
			wantInSize:  0,
			wantOutSize: 8,
			reply:       []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88},
			wantMem:     []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88},
		},
		{
			name:        "FS_IOC_SETFLAGS",
			cmd:         fsIocSetFlags,
			initMem:     []byte{0x80, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04},
			wantInSize:  8,
			wantOutSize: 0,
			wantInData:  []byte{0x80, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04},
			wantMem:     []byte{0x80, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := setup(t)
			defer s.Destroy()
			ctx := s.Ctx

			conn, devFD, err := newTestConnection(s, maxActiveRequestsDefault)
			if err != nil {
				t.Fatalf("newTestConnection: %v", err)
			}
			defer devFD.DecRef(ctx)
			conn.minor = linux.FUSE_KERNEL_MINOR_VERSION
			conn.maxWrite = 128 * 1024
			conn.maxPages = fuseDefaultMaxPagesPerReq
			conn.setInitialized()
			defer conn.Abort(ctx)

			var (
				gotIn     linux.FUSEIoctlIn
				gotInData []byte
				calls     int
				writeErr  error
			)
			stop := make(chan struct{})
			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				buf := make([]byte, 256*1024)
				for {
					n, stopped, err := readDevPacket(ctx, devFD, buf, stop)
					if stopped || err != nil {
						return
					}
					var hdr linux.FUSEHeaderIn
					body := hdr.UnmarshalUnsafe(buf[:n])
					inData := gotIn.UnmarshalUnsafe(body)
					gotInData = append([]byte(nil), inData...)
					calls++
					writeErr = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(0, tc.reply))
				}
			}()

			const arg = 64
			userMem := &usermem.BytesIO{Bytes: make([]byte, 4096)}
			copy(userMem.Bytes[arg:], tc.initMem)

			ret, err := fuseIoctl(ctx, conn, 0, 1, userMem, tc.cmd, arg, false /* unrestricted */)
			close(stop)
			<-srvDone

			if writeErr != nil {
				t.Errorf("writeDevReply() = %v, want nil", writeErr)
			}
			if ret != 0 || err != nil {
				t.Fatalf("fuseIoctl() = (%d, %v), want (0, nil)", ret, err)
			}
			if calls != 1 {
				t.Fatalf("server calls = %d, want 1", calls)
			}
			if gotIn.Flags&linux.FUSE_IOCTL_UNRESTRICTED != 0 {
				t.Errorf("flags = %#x, want FUSE_IOCTL_UNRESTRICTED clear", gotIn.Flags)
			}
			if gotIn.InSize != tc.wantInSize || gotIn.OutSize != tc.wantOutSize {
				t.Errorf("(InSize, OutSize) = (%d, %d), want (%d, %d)", gotIn.InSize, gotIn.OutSize, tc.wantInSize, tc.wantOutSize)
			}
			if !bytes.Equal(gotInData, tc.wantInData) {
				t.Errorf("input payload = %x, want %x", gotInData, tc.wantInData)
			}
			if gotMem := userMem.Bytes[arg : arg+len(tc.wantMem)]; !bytes.Equal(gotMem, tc.wantMem) {
				t.Errorf("user memory at arg = %x, want %x", gotMem, tc.wantMem)
			}
		})
	}
}

func TestFuseIoctlSafetyLimits(t *testing.T) {
	const maxPages = fuseDefaultMaxPagesPerReq
	maxPayload := uint64(maxPages) << hostarch.PageShift
	tests := []struct {
		name         string
		minor        uint32
		unrestricted bool
		cmd          uint32
		arg          uint64
		replyErrno   int32
		replyFn      func(call int, in linux.FUSEIoctlIn) []byte
		wantRet      int64
		wantErr      error
		wantCalls    int
		wantMem      []byte
	}{
		{
			name:         "RetryRejectedWhenRestricted",
			unrestricted: false,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				return marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: 36}})
			},
			wantErr:   linuxerr.EIO,
			wantCalls: 1,
		},
		{
			name:         "TooManyInIovs",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlOut(linux.FUSEIoctlOut{
					Flags:  linux.FUSE_IOCTL_RETRY,
					InIovs: linux.FUSE_IOCTL_MAX_IOV + 1,
				})
			},
			wantErr:   linuxerr.ENOMEM,
			wantCalls: 1,
		},
		{
			name:         "TooManyCombinedIovs",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlOut(linux.FUSEIoctlOut{
					Flags:   linux.FUSE_IOCTL_RETRY,
					InIovs:  129,
					OutIovs: 128,
				})
			},
			wantErr:   linuxerr.ENOMEM,
			wantCalls: 1,
		},
		{
			name:         "IovCountUint32Overflow",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlOut(linux.FUSEIoctlOut{
					Flags:   linux.FUSE_IOCTL_RETRY,
					InIovs:  1,
					OutIovs: ^uint32(0),
				})
			},
			wantErr:   linuxerr.ENOMEM,
			wantCalls: 1,
		},
		{
			name:         "InIovCountUint32Overflow",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlOut(linux.FUSEIoctlOut{
					Flags:   linux.FUSE_IOCTL_RETRY,
					InIovs:  ^uint32(0),
					OutIovs: 1,
				})
			},
			wantErr:   linuxerr.ENOMEM,
			wantCalls: 1,
		},
		{
			name:         "OversizedInIovecLen",
			unrestricted: true,
			cmd:          linux.TCSETSW,
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				return marshalIoctlRetry([]linux.FUSEIoctlIovec{{Base: in.Arg, Len: 1 << 30}}, nil)
			},
			wantErr:   linuxerr.ENOMEM,
			wantCalls: 1,
		},
		{
			name:         "OversizedIovecLen",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				return marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: 1 << 30}})
			},
			wantErr:   linuxerr.ENOMEM,
			wantCalls: 1,
		},
		{
			name:         "CumulativeInIovecLenOverflow",
			unrestricted: true,
			cmd:          linux.TCSETSW,
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				halfPlusOne := maxPayload/2 + 1
				return marshalIoctlRetry([]linux.FUSEIoctlIovec{
					{Base: in.Arg, Len: halfPlusOne},
					{Base: in.Arg, Len: halfPlusOne},
				}, nil)
			},
			wantErr:   linuxerr.ENOMEM,
			wantCalls: 1,
		},
		{
			name:         "CumulativeOutIovecLenOverflow",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				halfPlusOne := maxPayload/2 + 1
				return marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{
					{Base: in.Arg, Len: halfPlusOne},
					{Base: in.Arg, Len: halfPlusOne},
				})
			},
			wantErr:   linuxerr.ENOMEM,
			wantCalls: 1,
		},
		{
			name:         "TruncatedRetryIovecs",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				out := linux.FUSEIoctlOut{
					Flags:   linux.FUSE_IOCTL_RETRY,
					OutIovs: 2,
				}
				buf := make([]byte, out.SizeBytes()+int(linux.SizeOfFUSEIoctlIovec))
				out.MarshalUnsafe(buf)
				return buf
			},
			wantErr:   linuxerr.EIO,
			wantCalls: 1,
		},
		{
			name:         "Minor15ZeroIovecRetry",
			minor:        15,
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlOut(linux.FUSEIoctlOut{Flags: linux.FUSE_IOCTL_RETRY})
			},
			wantErr:   linuxerr.EINVAL,
			wantCalls: 1,
		},
		{
			name:         "Minor15CompatIovecRetry",
			minor:        15,
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				out := linux.FUSEIoctlOut{
					Flags:   linux.FUSE_IOCTL_RETRY,
					OutIovs: 1,
				}
				buf := make([]byte, out.SizeBytes()+8)
				out.MarshalUnsafe(buf)
				return buf
			},
			wantErr:   linuxerr.EINVAL,
			wantCalls: 1,
		},
		{
			name:         "Minor15ValidIovecRetry",
			minor:        15,
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(call int, in linux.FUSEIoctlIn) []byte {
				if call == 1 {
					return marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: 36}})
				}
				return marshalIoctlFinal(0, make([]byte, 36))
			},
			wantCalls: 2,
		},
		{
			name:         "Minor16ZeroIovecRetry",
			minor:        16,
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(call int, _ linux.FUSEIoctlIn) []byte {
				if call == 1 {
					return marshalIoctlOut(linux.FUSEIoctlOut{Flags: linux.FUSE_IOCTL_RETRY})
				}
				return marshalIoctlFinal(0, nil)
			},
			wantCalls: 2,
		},
		{
			name:         "BadUserPointerEFAULT",
			unrestricted: true,
			cmd:          linux.TCSETSW,
			arg:          0x100000, // out of BytesIO bounds
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				return marshalIoctlRetry([]linux.FUSEIoctlIovec{{Base: in.Arg, Len: 36}}, nil)
			},
			wantErr:   linuxerr.EFAULT,
			wantCalls: 1,
		},
		{
			name:         "InIovecAddrWraparoundEFAULT",
			unrestricted: true,
			cmd:          linux.TCSETSW,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlRetry([]linux.FUSEIoctlIovec{{Base: ^uint64(0) - 8, Len: 36}}, nil)
			},
			wantErr:   linuxerr.EFAULT,
			wantCalls: 1,
		},
		{
			name:         "OutIovecAddrWraparoundEFAULT",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(call int, _ linux.FUSEIoctlIn) []byte {
				if call == 1 {
					return marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: ^uint64(0) - 8, Len: 36}})
				}
				return marshalIoctlFinal(0, make([]byte, 36))
			},
			wantErr:   linuxerr.EFAULT,
			wantCalls: 2,
		},
		{
			name:         "OutIovecBeyondReplyIgnored",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(call int, in linux.FUSEIoctlIn) []byte {
				if call == 1 {
					return marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{
						{Base: in.Arg, Len: 8},
						{Base: ^uint64(0) - 8, Len: 36},
					})
				}
				return marshalIoctlFinal(0, []byte("abcdefgh"))
			},
			wantCalls: 2,
			wantMem:   []byte("abcdefgh"),
		},
		{
			name:         "OutIovecPartialWriteBeforeWraparoundEFAULT",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(call int, in linux.FUSEIoctlIn) []byte {
				if call == 1 {
					return marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{
						{Base: in.Arg, Len: 8},
						{Base: ^uint64(0) - 8, Len: 36},
					})
				}
				// 16 bytes reach the second iovec so ^uint64(0)-8 + 16 wraps.
				return marshalIoctlFinal(0, []byte("abcdefgh0123456789abcdef"))
			},
			wantErr:   linuxerr.EFAULT,
			wantCalls: 2,
			wantMem:   []byte("abcdefgh"),
		},
		{
			name:         "OversizedOutputPayload",
			unrestricted: false,
			cmd:          linux.TCGETS2,
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				return marshalIoctlFinal(0, make([]byte, in.OutSize+1))
			},
			wantErr:   linuxerr.EIO,
			wantCalls: 1,
		},
		{
			name:         "HeaderErrorEPERM",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyErrno:   -int32(unix.EPERM),
			wantErr:      linuxerr.EPERM,
			wantCalls:    1,
		},
		{
			name:         "ResultEINVAL",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlFinal(-int32(unix.EINVAL), nil)
			},
			wantErr:   linuxerr.EINVAL,
			wantCalls: 1,
		},
		{
			name:         "ResultUntranslatableErrno",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlFinal(-200, nil)
			},
			wantRet:   -200,
			wantCalls: 1,
		},
		{
			name:         "ResultERESTARTSYS",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlFinal(-errno.ERESTARTSYS, nil)
			},
			wantRet:   -errno.ERESTARTSYS,
			wantCalls: 1,
		},
		{
			name:         "ResultENOIOCTLCMD",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlFinal(-errno.ENOIOCTLCMD, nil)
			},
			wantErr:   linuxerr.ENOTTY,
			wantCalls: 1,
		},
		{
			name:         "ResultMaxErrnoBoundary",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlFinal(-4095, nil)
			},
			wantRet:   -4095,
			wantCalls: 1,
		},
		{
			name:         "ResultBelowMaxErrnoBoundary",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlFinal(-4096, nil)
			},
			wantRet:   -4096,
			wantCalls: 1,
		},
		{
			name:         "NegativeResultOutsideErrnoRange",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlFinal(-9999, nil)
			},
			wantRet:   -9999,
			wantCalls: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := setup(t)
			defer s.Destroy()
			ctx := s.Ctx

			conn, devFD, err := newTestConnection(s, maxActiveRequestsDefault)
			if err != nil {
				t.Fatalf("newTestConnection: %v", err)
			}
			defer devFD.DecRef(ctx)
			conn.minor = tc.minor
			if conn.minor == 0 {
				conn.minor = linux.FUSE_KERNEL_MINOR_VERSION
			}
			conn.maxWrite = 128 * 1024
			conn.maxPages = maxPages
			conn.setInitialized()
			defer conn.Abort(ctx)

			var (
				calls     atomic.Int32
				writeErrs []error
			)
			stop := make(chan struct{})
			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				buf := make([]byte, 256*1024)
				for {
					n, stopped, err := readDevPacket(ctx, devFD, buf, stop)
					if stopped || err != nil {
						return
					}
					var hdr linux.FUSEHeaderIn
					body := hdr.UnmarshalUnsafe(buf[:n])
					var in linux.FUSEIoctlIn
					in.UnmarshalUnsafe(body)
					call := int(calls.Add(1))
					var payload []byte
					if tc.replyFn != nil {
						payload = tc.replyFn(call, in)
					}
					writeErrs = append(writeErrs, writeDevReply(ctx, devFD, hdr.Unique, tc.replyErrno, payload))
				}
			}()

			userMem := &usermem.BytesIO{Bytes: make([]byte, 4096)}
			arg := tc.arg
			if arg == 0 {
				arg = 64
			}
			ret, err := fuseIoctl(ctx, conn, 0, 1, userMem, tc.cmd, arg, tc.unrestricted)
			close(stop)
			<-srvDone
			for i, werr := range writeErrs {
				if werr != nil {
					t.Errorf("writeDevReply() call %d = %v, want nil", i+1, werr)
				}
			}
			if err != tc.wantErr || ret != uintptr(tc.wantRet) {
				t.Errorf("fuseIoctl() = (%d, %v), want (%d, %v)", int64(ret), err, tc.wantRet, tc.wantErr)
			}
			if tc.wantCalls > 0 && int(calls.Load()) != tc.wantCalls {
				t.Errorf("server calls = %d, want %d", calls.Load(), tc.wantCalls)
			}
			if len(tc.wantMem) > 0 {
				if got := userMem.Bytes[arg : arg+uint64(len(tc.wantMem))]; !bytes.Equal(got, tc.wantMem) {
					t.Errorf("user memory at arg = %x, want %x", got, tc.wantMem)
				}
			}
		})
	}
}

func TestFuseIoctlReplySizeLimit(t *testing.T) {
	pageSize := int(hostarch.PageSize)
	tests := []struct {
		name         string
		outSize      int
		replyErrno   int32
		payload      []byte
		wantWriteErr error
		wantErr      error
	}{
		{
			name:         "ShortReplyHeaderOnly",
			wantWriteErr: linuxerr.EINVAL,
			wantErr:      linuxerr.EIO,
		},
		{
			name:         "ShortReplyTruncatedIoctlOut",
			payload:      make([]byte, int(linux.SizeOfFUSEIoctlOut)-1),
			wantWriteErr: linuxerr.EINVAL,
			wantErr:      linuxerr.EIO,
		},
		{
			name:         "ErrorReplyWithPayload",
			replyErrno:   -int32(unix.EPERM),
			payload:      marshalIoctlFinal(0, nil),
			wantWriteErr: linuxerr.EINVAL,
			wantErr:      linuxerr.EIO,
		},
		{
			name:    "InitialRoundAtPage",
			payload: marshalIoctlFinal(0, make([]byte, pageSize)),
			wantErr: linuxerr.EIO,
		},
		{
			name:         "InitialRoundExceedsPage",
			payload:      marshalIoctlFinal(0, make([]byte, pageSize+1)),
			wantWriteErr: linuxerr.EINVAL,
			wantErr:      linuxerr.EIO,
		},
		{
			name:    "RetryRoundAtOutSize",
			outSize: 2 * pageSize,
			payload: marshalIoctlFinal(0, make([]byte, 2*pageSize)),
		},
		{
			name:         "RetryRoundExceedsOutSize",
			outSize:      2 * pageSize,
			payload:      marshalIoctlFinal(0, make([]byte, 2*pageSize+1)),
			wantWriteErr: linuxerr.EINVAL,
			wantErr:      linuxerr.EIO,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := setup(t)
			defer s.Destroy()
			ctx := s.Ctx

			conn, devFD, err := newTestConnection(s, maxActiveRequestsDefault)
			if err != nil {
				t.Fatalf("newTestConnection: %v", err)
			}
			defer devFD.DecRef(ctx)
			conn.minor = linux.FUSE_KERNEL_MINOR_VERSION
			conn.maxWrite = 128 * 1024
			conn.maxPages = fuseDefaultMaxPagesPerReq
			conn.setInitialized()
			defer conn.Abort(ctx)

			stop := make(chan struct{})
			srvDone := make(chan struct{})
			var (
				retryWriteErr error
				finalWriteErr error
				wroteFinal    bool
			)
			go func() {
				defer close(srvDone)
				buf := make([]byte, 256*1024)
				if tc.outSize > 0 {
					n, stopped, err := readDevPacket(ctx, devFD, buf, stop)
					if stopped || err != nil {
						return
					}
					var hdr linux.FUSEHeaderIn
					hdr.UnmarshalUnsafe(buf[:n])
					reply := marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: 0, Len: uint64(tc.outSize)}})
					if err := writeDevReply(ctx, devFD, hdr.Unique, 0, reply); err != nil {
						retryWriteErr = err
						conn.Abort(ctx)
						return
					}
				}
				n, stopped, err := readDevPacket(ctx, devFD, buf, stop)
				if stopped || err != nil {
					return
				}
				var hdr linux.FUSEHeaderIn
				hdr.UnmarshalUnsafe(buf[:n])
				finalWriteErr = writeDevReply(ctx, devFD, hdr.Unique, tc.replyErrno, tc.payload)
				wroteFinal = true
			}()

			userMem := &usermem.BytesIO{Bytes: make([]byte, max(pageSize, tc.outSize))}
			ret, err := fuseIoctl(ctx, conn, 0, 1, userMem, linux.TCGETS, 0, true)
			close(stop)
			<-srvDone

			if retryWriteErr != nil {
				t.Fatalf("retry writeDevReply() = %v, want nil", retryWriteErr)
			}
			if !wroteFinal {
				t.Fatalf("server did not write final reply")
			}
			if finalWriteErr != tc.wantWriteErr {
				t.Errorf("writeDevReply() = %v, want %v", finalWriteErr, tc.wantWriteErr)
			}
			if ret != 0 || err != tc.wantErr {
				t.Errorf("fuseIoctl() = (%d, %v), want (0, %v)", ret, err, tc.wantErr)
			}

			conn.mu.Lock()
			active := conn.numActiveRequests
			pending := len(conn.completions)
			conn.mu.Unlock()
			if active != 0 || pending != 0 {
				t.Errorf("after reply: numActiveRequests = %d, len(completions) = %d, want (0, 0)", active, pending)
			}
		})
	}
}

func TestFuseIoctlRestrictedSizeLimitENOMEM(t *testing.T) {
	const maxIOCSize = (1 << linux.IOC_SIZEBITS) - 1
	size := 2 * int(hostarch.PageSize)
	if size > maxIOCSize {
		t.Skipf("2*PageSize (%d) exceeds max _IOC_SIZE (%d)", size, maxIOCSize)
	}

	s := setup(t)
	defer s.Destroy()
	ctx := s.Ctx

	conn, devFD, err := newTestConnection(s, maxActiveRequestsDefault)
	if err != nil {
		t.Fatalf("newTestConnection: %v", err)
	}
	defer devFD.DecRef(ctx)
	conn.minor = linux.FUSE_KERNEL_MINOR_VERSION
	conn.maxPages = 1 // maxPayload = hostarch.PageSize
	conn.setInitialized()
	// Abort so any regression that reaches conn.Call fails fast instead of
	// blocking without a server goroutine.
	conn.Abort(ctx)

	userMem := &usermem.BytesIO{Bytes: make([]byte, size)}
	for _, tc := range []struct {
		name string
		cmd  uint32
	}{
		{name: "Write", cmd: linux.IOW('X', 1, uint32(size))},
		{name: "Read", cmd: linux.IOR('X', 2, uint32(size))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ret, err := fuseIoctl(ctx, conn, 0, 1, userMem, tc.cmd, 0, false)
			if ret != 0 || err != linuxerr.ENOMEM {
				t.Errorf("fuseIoctl() = (%d, %v), want (0, ENOMEM)", ret, err)
			}
		})
	}
}
