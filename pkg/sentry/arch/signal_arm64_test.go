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

//go:build arm64
// +build arm64

package arch

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
	"gvisor.dev/gvisor/pkg/usermem"
)

// signalFrameFixture holds the context and the signal frame of one delivery.
type signalFrameFixture struct {
	ctx      *Context64
	st       *Stack
	buf      []byte
	ucAddr   hostarch.Addr
	infoAddr hostarch.Addr
	mask     linux.SignalSet
}

func (f *signalFrameFixture) restore() error {
	_, err := f.ctx.SignalRestore(f.st, true, cpuid.FeatureSet{}, func(mask linux.SignalSet) {
		f.mask = mask
	})
	return err
}

func deliverSignalWithFPRegs(t *testing.T) *signalFrameFixture {
	t.Helper()
	return deliverFaultWithFPRegs(t, linux.SIGSEGV, HardwareFault{})
}

// deliverFaultWithFPRegs delivers sig after a user fault described by fault.
func deliverFaultWithFPRegs(t *testing.T, sig linux.Signal, fault HardwareFault) *signalFrameFixture {
	t.Helper()
	ctx := New(ARM64)
	var fp FpsimdContext
	fp.Head = aarch64Ctx{Magic: fpsimdMagic, Size: fpsimdContextSize}
	fp.Fpsr = 0x11
	fp.Fpcr = 0x22
	for i := range fp.Vregs {
		fp.Vregs[i] = 0x0101010101010101 * uint64(i+1)
	}
	putFPState(ctx.fpState, fp)

	buf := make([]byte, 1<<14)
	st := &Stack{Arch: ctx, IO: &usermem.BytesIO{Bytes: buf}, Bottom: hostarch.Addr(len(buf))}
	act := &linux.SigAction{Handler: 0x1000, Restorer: 0x2000, Flags: linux.SA_SIGINFO}
	info := &linux.SignalInfo{Signo: int32(sig), Code: 1}
	info.SetAddr(0x7fff00001234)
	if fault.Valid {
		fault.Address = 0x7fff00001234
	}
	// The sentry records the fault on the task before delivery.
	ctx.SetFaultInfo(fault)
	if err := ctx.SignalSetup(st, act, info, &linux.SignalStack{}, 0, cpuid.FeatureSet{}); err != nil {
		t.Fatalf("SignalSetup: %v", err)
	}
	// Linux order puts siginfo at SP and ucontext at SP+128.
	return &signalFrameFixture{
		ctx:      ctx,
		st:       st,
		buf:      buf,
		ucAddr:   hostarch.Addr(ctx.Regs.Regs[2]),
		infoAddr: hostarch.Addr(ctx.Regs.Regs[1]),
	}
}

// Test-only DFSC values for constructing ESR syndromes in testHardwareFault.
const (
	esrDFSCTrans = 0x07
	esrDFSCPerm  = 0x0f
)

// testHardwareFault constructs a hardware fault carrying a real ESR_ELx
// syndrome: a data abort (EC 0x24), or an instruction abort (EC 0x20) for an
// execute access. Bit 25 is set (IL), and bit 6 (WnR) is set for writes.
func testHardwareFault(access hostarch.AccessType, dfsc uint64) HardwareFault {
	ec := uint64(0x24)
	if access.Execute {
		ec = 0x20
	}
	syndrome := (ec << 26) | (1 << 25) | dfsc
	if access.Write {
		syndrome |= 1 << 6
	}
	return HardwareFault{Valid: true, Syndrome: syndrome}
}

// putFPState writes fp into state in the canonical fpu.State layout. It uses
// the fpsimdOff constants rather than the FpsimdContext ABI layout because the
// canonical layout has no record header and stores FPSR and FPCR in 8-byte
// slots.
func putFPState(state fpu.State, fp FpsimdContext) {
	binary.LittleEndian.PutUint64(state[fpsimdOffFPSR:], uint64(fp.Fpsr))
	binary.LittleEndian.PutUint64(state[fpsimdOffFPCR:], uint64(fp.Fpcr))
	for i, v := range fp.Vregs {
		binary.LittleEndian.PutUint64(state[fpsimdOffV+8*i:], v)
	}
}

// getFPState reads state in the canonical fpu.State layout. See putFPState.
func getFPState(state fpu.State) FpsimdContext {
	var fp FpsimdContext
	fp.Head = aarch64Ctx{Magic: fpsimdMagic, Size: fpsimdContextSize}
	fp.Fpsr = binary.LittleEndian.Uint32(state[fpsimdOffFPSR:])
	fp.Fpcr = binary.LittleEndian.Uint32(state[fpsimdOffFPCR:])
	for i := range fp.Vregs {
		fp.Vregs[i] = binary.LittleEndian.Uint64(state[fpsimdOffV+8*i:])
	}
	return fp
}

// TestSignalSetupBuildsLinuxABIFrameAndRegisters verifies that SignalSetup
// populates the handler registers, siginfo, and ucontext on the user stack and
// that SignalRestore recovers the interrupted context.
func TestSignalSetupBuildsLinuxABIFrameAndRegisters(t *testing.T) {
	ctx := New(ARM64)
	for i := range ctx.Regs.Regs {
		ctx.Regs.Regs[i] = 0x1000_0000_0000_0000 | uint64(i+1)
	}
	ctx.Regs.Sp = 0x4000
	ctx.Regs.Pc = 0x800400
	ctx.Regs.Pstate = linux.PSR_MODE_EL0t | linux.PSR_N_BIT | linux.PSR_C_BIT
	wantRegs := ctx.Regs

	var fp FpsimdContext
	fp.Head = aarch64Ctx{Magic: fpsimdMagic, Size: fpsimdContextSize}
	fp.Fpsr = 0x15
	fp.Fpcr = 0x01000000
	for i := range fp.Vregs {
		fp.Vregs[i] = 0xfeedface00000000 | uint64(i)
	}
	putFPState(ctx.fpState, fp)

	buf := make([]byte, 1<<14)
	st := &Stack{Arch: ctx, IO: &usermem.BytesIO{Bytes: buf}, Bottom: hostarch.Addr(len(buf))}
	act := &linux.SigAction{Handler: 0x550000, Restorer: 0x660000, Flags: linux.SA_SIGINFO}
	info := &linux.SignalInfo{Signo: int32(linux.SIGSEGV), Code: linux.SEGV_ACCERR}
	const faultAddr = 0x7fff12345678
	info.SetAddr(faultAddr)
	alt := &linux.SignalStack{Addr: 0x1000, Size: 0x3000, Flags: linux.SS_ONSTACK}
	const wantSigset = linux.SignalSet(0x1234)

	// A write to a present readable page is a permission fault.
	fault := testHardwareFault(hostarch.Write, esrDFSCPerm)
	fault.Address = faultAddr
	ctx.SetFaultInfo(fault)
	if err := ctx.SignalSetup(st, act, info, alt, wantSigset, cpuid.FeatureSet{}); err != nil {
		t.Fatalf("SignalSetup: %v", err)
	}
	if ctx.Regs.Sp != uint64(st.Bottom) || ctx.Regs.Sp%16 != 0 {
		t.Fatalf("handler Sp = %#x (st.Bottom %#x), want 16-byte aligned frame bottom", ctx.Regs.Sp, st.Bottom)
	}
	if ctx.Regs.Pc != act.Handler {
		t.Errorf("handler Pc = %#x, want %#x", ctx.Regs.Pc, act.Handler)
	}
	if ctx.Regs.Regs[0] != uint64(linux.SIGSEGV) {
		t.Errorf("handler X0 (signo) = %d, want %d", ctx.Regs.Regs[0], linux.SIGSEGV)
	}
	if ctx.Regs.Regs[1] != uint64(st.Bottom) {
		t.Fatalf("handler X1 (siginfo) = %#x, want %#x", ctx.Regs.Regs[1], st.Bottom)
	}
	if ctx.Regs.Regs[2] != uint64(st.Bottom)+128 {
		t.Fatalf("handler X2 (ucontext) = %#x, want %#x", ctx.Regs.Regs[2], uint64(st.Bottom)+128)
	}
	raw := buf[hostarch.Addr(ctx.Regs.Regs[2]):]
	var uc UContext64
	uc.UnmarshalBytes(raw)
	if uc.MContext.Pc != wantRegs.Pc || uc.MContext.Sp != wantRegs.Sp || uc.Sigset != wantSigset {
		t.Errorf("ucontext at X2: PC = %#x, SP = %#x, mask = %#x, want %#x, %#x, %#x", uc.MContext.Pc, uc.MContext.Sp, uc.Sigset, wantRegs.Pc, wantRegs.Sp, wantSigset)
	}
	if got := binary.LittleEndian.Uint64(raw[176:184]); got != faultAddr {
		t.Errorf("ucontext fault address at offset 176 = %#x, want %#x", got, faultAddr)
	}
	if got := binary.LittleEndian.Uint32(raw[464:468]); got != fpsimdMagic {
		t.Errorf("ucontext fpsimd magic at offset 464 = %#x, want %#x", got, fpsimdMagic)
	}
	if got := binary.LittleEndian.Uint32(raw[468:472]); got != fpsimdContextSize {
		t.Errorf("ucontext fpsimd size at offset 468 = %#x, want %#x", got, fpsimdContextSize)
	}
	if got := binary.LittleEndian.Uint32(raw[992:996]); got != esrMagic {
		t.Errorf("ucontext esr magic at offset 992 = %#x, want %#x", got, esrMagic)
	}
	fpAddr := ctx.Regs.Regs[29]
	if fpAddr != ctx.Regs.Regs[2]+464+4096 {
		t.Fatalf("handler X29 (unwind record) = %#x, want %#x (end of ucontext)", fpAddr, ctx.Regs.Regs[2]+464+4096)
	}
	if got := binary.LittleEndian.Uint64(buf[fpAddr:]); got != wantRegs.Regs[29] {
		t.Errorf("unwind record X29 = %#x, want %#x", got, wantRegs.Regs[29])
	}
	if got := binary.LittleEndian.Uint64(buf[fpAddr+8:]); got != wantRegs.Regs[30] {
		t.Errorf("unwind record X30 = %#x, want %#x", got, wantRegs.Regs[30])
	}
	if ctx.Regs.Regs[30] != act.Restorer {
		t.Errorf("handler X30 (restorer) = %#x, want %#x", ctx.Regs.Regs[30], act.Restorer)
	}
	if got := getFPState(ctx.fpState); got != fp {
		t.Errorf("handler floating point state = %+v, want %+v", got, fp)
	}

	var gotInfo linux.SignalInfo
	gotInfo.UnmarshalBytes(buf[ctx.Regs.Regs[1]:])
	if gotInfo.Signo != int32(linux.SIGSEGV) || gotInfo.Code != linux.SEGV_ACCERR || gotInfo.Addr() != faultAddr {
		t.Errorf("siginfo = {signo:%d code:%d addr:%#x}, want {signo:%d code:%d addr:%#x}",
			gotInfo.Signo, gotInfo.Code, gotInfo.Addr(), linux.SIGSEGV, linux.SEGV_ACCERR, uint64(faultAddr))
	}

	var gotSet linux.SignalSet
	gotStack, err := ctx.SignalRestore(st, true, cpuid.FeatureSet{}, func(mask linux.SignalSet) {
		gotSet = mask
	})
	if err != nil {
		t.Fatalf("SignalRestore: %v", err)
	}
	if gotSet != wantSigset {
		t.Errorf("restored sigset = %#x, want %#x", gotSet, wantSigset)
	}
	if gotStack != *alt {
		t.Errorf("restored stack = %+v, want %+v", gotStack, *alt)
	}
	if ctx.Regs != wantRegs {
		t.Errorf("restored Regs = %+v, want %+v", ctx.Regs, wantRegs)
	}
}

func TestSignalSetupFitsFullAlternateStackContext(t *testing.T) {
	// Linux rt_sigframe contains siginfo and the entire ucontext,
	// followed by a separate 16-byte unwind record holding X29/X30.
	const frameSize = 128 + 464 + 4096 + 16
	const stackTop = 8192
	for _, tc := range []struct {
		name     string
		flags    uint64
		headroom uint64
		wantErr  error
	}{
		{"headroom above base", linux.SA_ONSTACK, frameSize + 16, nil},
		{"initial frame would start at base", linux.SA_ONSTACK, frameSize, unix.EFAULT},
		{"nested frame would start at base", 0, frameSize, unix.EFAULT},
		{"short initial", linux.SA_ONSTACK, frameSize - 16, unix.EFAULT},
		{"short nested", 0, frameSize - 16, unix.EFAULT},
		{"nested at base", 0, 0, unix.EFAULT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := New(ARM64)
			// Keep the user stack mapped beyond the declared alternate
			// stack range to exercise the declared bound.
			buf := make([]byte, stackTop)
			st := &Stack{Arch: ctx, IO: &usermem.BytesIO{Bytes: buf}}
			st.Bottom = stackTop
			act := &linux.SigAction{}
			act.Flags = tc.flags
			// SP starts inside the declared altstack, not at its top:
			// headroom bytes remain below SP within the altstack,
			// while the declared range extends 16 bytes above SP.
			alt := &linux.SignalStack{Addr: stackTop - tc.headroom, Size: tc.headroom + 16}
			info := &linux.SignalInfo{Signo: int32(linux.SIGUSR1)}
			if err := ctx.SignalSetup(st, act, info, alt, 0, cpuid.FeatureSet{}); err != tc.wantErr {
				t.Fatalf("SignalSetup error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if end := ctx.Regs.Regs[2] + 464 + 4096 + 16; end != stackTop {
				t.Fatalf("end of complete signal frame = %#x, want %#x", end, stackTop)
			}
			if got, want := ctx.Regs.Sp, alt.Addr+16; got != want {
				t.Fatalf("handler SP = %#x, want %#x (16 bytes above alternate stack base)", got, want)
			}
			if err := ctx.SignalSetup(st, act, info, alt, 0, cpuid.FeatureSet{}); err != unix.EFAULT {
				t.Fatalf("nested SignalSetup on exhausted alternate stack = %v, want EFAULT", err)
			}
		})
	}
}

// A sigreturn from a misaligned stack pointer is rejected. This copies a
// valid frame to a misaligned SP without modifying its records, so only the
// alignment of the frame address is at fault.
func TestSigreturnRejectsMisalignedFrame(t *testing.T) {
	f := deliverSignalWithFPRegs(t)
	frameAddr := f.infoAddr - 8
	copy(f.buf[frameAddr:], f.buf[f.infoAddr:])
	f.st.Bottom = frameAddr
	regs, fp := f.ctx.Regs, getFPState(f.ctx.fpState)
	if err := f.restore(); err != unix.EFAULT {
		t.Fatalf("SignalRestore error = %v, want %v", err, unix.EFAULT)
	}
	if f.ctx.Regs != regs {
		t.Errorf("rejected sigreturn changed registers: got %+v, want %+v", f.ctx.Regs, regs)
	}
	if got := getFPState(f.ctx.fpState); got != fp {
		t.Errorf("rejected sigreturn changed floating point state: got %+v, want %+v", got, fp)
	}
}

func TestSigreturnFixedFrameAtUserLimit(t *testing.T) {
	const frameSize = 128 + 464 + 4096
	for _, tc := range []struct {
		name    string
		room    hostarch.Addr
		wantErr error
	}{
		{"exact fit", frameSize, nil},
		{"unused suffix crosses limit", frameSize - 16, unix.EFAULT},
		{"registers beyond limit", 16, unix.EFAULT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := deliverSignalWithFPRegs(t)
			uc := f.frame()
			uc.Sigset = linux.SignalSetOf(linux.SIGUSR2)
			uc.MContext.Sp = 0x1230
			uc.MContext.Pc = 0x4560
			uc.MContext.Fpsimd64.Fpsr ^= 1
			uc.MarshalBytes(f.buf[f.ucAddr:])
			prefix := f.buf[f.infoAddr : f.ucAddr+hostarch.Addr(uc.SizeBytes())+8]
			f.st.Bottom = maxAddr64 - tc.room
			f.st.IO = &readableFromIO{BytesIO: usermem.BytesIO{Bytes: prefix[:min(len(prefix), int(tc.room))]}, start: f.st.Bottom}
			f.ctx.Regs.Sp = uint64(f.st.Bottom)
			regs, fp := f.ctx.Regs, getFPState(f.ctx.fpState)
			if err := f.restore(); err != tc.wantErr {
				t.Fatalf("SignalRestore error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if f.ctx.Regs != regs || f.mask != 0 || getFPState(f.ctx.fpState) != fp {
					t.Errorf("out-of-range frame changed registers, mask or FP state: SP = %#x, PC = %#x, mask = %#x", f.ctx.Regs.Sp, f.ctx.Regs.Pc, f.mask)
				}
				return
			}
			if f.ctx.Regs.Sp != uc.MContext.Sp || f.ctx.Regs.Pc != uc.MContext.Pc || f.mask != uc.Sigset || getFPState(f.ctx.fpState) != uc.MContext.Fpsimd64 {
				t.Errorf("exact-fit frame not restored: SP = %#x, PC = %#x, mask = %#x", f.ctx.Regs.Sp, f.ctx.Regs.Pc, f.mask)
			}
		})
	}
}

// A signal and its sigreturn leave every floating point register as it was.
// A record header written over the state once set FPCR to 0x210, which enables
// the divide-by-zero trap, and FPSR to the magic number.
func TestSignalRoundTripKeepsTheFloatingPointState(t *testing.T) {
	f := deliverSignalWithFPRegs(t)
	clear(f.ctx.fpState)
	f.st.Bottom = f.infoAddr
	if err := f.restore(); err != nil {
		t.Fatalf("SignalRestore: %v", err)
	}
	got := getFPState(f.ctx.fpState)
	if got.Fpsr != 0x11 || got.Fpcr != 0x22 {
		t.Errorf("fpsr, fpcr after sigreturn = %#x, %#x, want 0x11, 0x22", got.Fpsr, got.Fpcr)
	}
	for i, v := range got.Vregs {
		if want := 0x0101010101010101 * uint64(i+1); v != want {
			t.Fatalf("vregs[%d] after sigreturn = %#x, want %#x", i, v, want)
		}
	}
}

func (f *signalFrameFixture) frame() UContext64 {
	var uc UContext64
	uc.UnmarshalBytes(f.buf[f.ucAddr:])
	return uc
}

// walkReservedRecords checks the records in the full Linux reserved area.
func (f *signalFrameFixture) walkReservedRecords(t *testing.T) []aarch64Ctx {
	t.Helper()
	raw := f.reservedArea()
	var records []aarch64Ctx
	for off := 0; off+8 <= len(raw); {
		var hdr aarch64Ctx
		hdr.UnmarshalBytes(raw[off:])
		if hdr.Magic == 0 {
			if hdr.Size != 0 {
				t.Fatalf("terminator record at offset %d has size %d, want 0", off, hdr.Size)
			}
			return records
		}
		if hdr.Size < 8 || hdr.Size%16 != 0 || off+int(hdr.Size) > len(raw) {
			t.Fatalf("invalid record header {%#x, %d} at offset %d (len %d)", hdr.Magic, hdr.Size, off, len(raw))
		}
		records = append(records, hdr)
		off += int(hdr.Size)
	}
	t.Fatalf("reserved area of %d bytes lacks a zero terminator record", len(raw))
	return nil
}

// Linux puts the floating point registers of the interrupted thread in the
// signal frame, under a header with the magic FPSIMD_MAGIC. A handler reads
// the header and the registers to find the interrupted thread's state.
func TestSignalFrameHasTheFloatingPointRecord(t *testing.T) {
	f := deliverSignalWithFPRegs(t)
	rec := f.frame().MContext.Fpsimd64
	if rec.Head.Magic != fpsimdMagic || rec.Head.Size != fpsimdContextSize {
		t.Errorf("record head = {%#x, %#x}, want {%#x, %#x}", rec.Head.Magic, rec.Head.Size, fpsimdMagic, fpsimdContextSize)
	}
	if rec.Fpsr != 0x11 || rec.Fpcr != 0x22 {
		t.Errorf("fpsr, fpcr = %#x, %#x, want 0x11, 0x22", rec.Fpsr, rec.Fpcr)
	}
	for i, v := range rec.Vregs {
		if want := 0x0101010101010101 * uint64(i+1); v != want {
			t.Fatalf("vregs[%d] = %#x, want %#x", i, v, want)
		}
	}
}

// A handler that edits the registers in the frame changes the registers after
// sigreturn.
func TestSigreturnLoadsTheFloatingPointRecordOfTheFrame(t *testing.T) {
	f := deliverSignalWithFPRegs(t)
	uc := f.frame()
	uc.MContext.Fpsimd64.Vregs[3] = 0xdeadbeef
	uc.MContext.Fpsimd64.Fpcr = 0x33
	uc.MarshalBytes(f.buf[f.ucAddr:])

	f.st.Bottom = f.infoAddr
	if err := f.restore(); err != nil {
		t.Fatalf("SignalRestore: %v", err)
	}
	got := getFPState(f.ctx.fpState)
	if got.Vregs[3] != 0xdeadbeef || got.Fpcr != 0x33 {
		t.Errorf("vregs[3], fpcr = %#x, %#x, want 0xdeadbeef, 0x33", got.Vregs[3], got.Fpcr)
	}
	if got.Vregs[4] != 0x0101010101010101*5 || got.Fpsr != 0x11 {
		t.Errorf("registers that the frame did not change differ: vregs[4], fpsr = %#x, %#x", got.Vregs[4], got.Fpsr)
	}
}

// A frame without a valid fpsimd record is rejected, as on Linux, instead
// of silently falling back to the saved registers. A rejected sigreturn
// preserves the handler FP state. Restoring the valid frame afterwards still
// recovers the interrupted state.
func TestSigreturnRejectsFrameWithoutARecord(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*FpsimdContext)
	}{
		{"missing", func(fp *FpsimdContext) { *fp = FpsimdContext{} }},
		{"bad magic", func(fp *FpsimdContext) { fp.Head.Magic = 0xdeadbeef }},
		{"bad size", func(fp *FpsimdContext) { fp.Head.Size = fpsimdContextSize - 16 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := deliverSignalWithFPRegs(t)
			good := f.frame()
			handlerFP := good.MContext.Fpsimd64
			handlerFP.Fpcr = 0x00800000
			handlerFP.Vregs[3] = 0xdeadbeef
			putFPState(f.ctx.fpState, handlerFP)
			bad := good
			tc.mutate(&bad.MContext.Fpsimd64)
			bad.MarshalBytes(f.buf[f.ucAddr:])

			f.st.Bottom = f.infoAddr
			if err := f.restore(); err == nil {
				t.Fatalf("SignalRestore accepted a frame with a %s fpsimd record, want rejection", tc.name)
			}
			if got := getFPState(f.ctx.fpState); got != handlerFP {
				t.Errorf("rejected sigreturn changed floating point state: got %+v, want %+v", got, handlerFP)
			}

			// The valid frame still restores the interrupted registers.
			good.MarshalBytes(f.buf[f.ucAddr:])
			f.st.Bottom = f.infoAddr
			if err := f.restore(); err != nil {
				t.Fatalf("SignalRestore of the valid frame: %v", err)
			}
			got := getFPState(f.ctx.fpState)
			if got.Fpsr != 0x11 || got.Fpcr != 0x22 || got.Vregs[3] != 0x0101010101010101*4 {
				t.Errorf("valid sigreturn recovered fpsr, fpcr, vregs[3] = %#x, %#x, %#x, want 0x11, 0x22, %#x", got.Fpsr, got.Fpcr, got.Vregs[3], 0x0101010101010101*4)
			}
		})
	}
}

// trailer returns the bytes that follow the floating point record.
func (f *signalFrameFixture) trailer() []byte {
	start := f.ucAddr + hostarch.Addr((*UContext64)(nil).SizeBytes())
	return f.buf[start : start+sigFrameTrailerSize]
}

// A handler walks the records of the reserved area until it finds the end
// marker, so a signal frame has to end the records. A frame without the marker
// would make such a walk run past the records.
func TestSignalFrameEndsTheRecordsWithoutAFault(t *testing.T) {
	f := deliverSignalWithFPRegs(t)
	records := f.walkReservedRecords(t)
	if len(records) != 1 || records[0] != (aarch64Ctx{Magic: fpsimdMagic, Size: fpsimdContextSize}) {
		t.Fatalf("reserved records = %+v, want only fpsimd_context", records)
	}
	if got := binary.LittleEndian.Uint32(f.trailer()); got != 0 {
		t.Errorf("magic after the floating point record = %#x, want 0, the end marker", got)
	}
}

// Linux puts the ESR of a fault in the record after the floating point
// record. A handler reads it to tell a read from a write and from an
// instruction fetch.
func TestSignalFrameReportsTheFaultAccess(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sig    linux.Signal
		access hostarch.AccessType
		dfsc   uint64
	}{
		{"read translation", linux.SIGSEGV, hostarch.Read, esrDFSCTrans},
		{"write permission", linux.SIGSEGV, hostarch.Write, esrDFSCPerm},
		{"write translation", linux.SIGSEGV, hostarch.Write, esrDFSCTrans},
		{"execute", linux.SIGSEGV, hostarch.Execute, esrDFSCTrans},
		{"read through SIGBUS", linux.SIGBUS, hostarch.Read, esrDFSCTrans},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fault := testHardwareFault(tc.access, tc.dfsc)
			if tc.name == "write permission" {
				// Set a valid ISS bit outside the access and DFSC fields
				// so the raw-syndrome check below proves the whole ESR
				// is preserved, not reconstructed from access and DFSC.
				fault.Syndrome |= 1 << 24
			}
			f := deliverFaultWithFPRegs(t, tc.sig, fault)
			records := f.walkReservedRecords(t)
			wantRecords := []aarch64Ctx{
				{Magic: fpsimdMagic, Size: fpsimdContextSize},
				{Magic: esrMagic, Size: esrContextSize},
			}
			if len(records) != len(wantRecords) || records[0] != wantRecords[0] || records[1] != wantRecords[1] {
				t.Fatalf("reserved records = %+v, want %+v", records, wantRecords)
			}
			trailer := f.trailer()
			esr := binary.LittleEndian.Uint64(trailer[8:])
			if got := hostarch.ESRAccessType(esr); got != tc.access {
				t.Errorf("ESR %#x reports the access %v, want %v", esr, got, tc.access)
			}
			if got := esr & 0x3f; got != tc.dfsc {
				t.Errorf("ESR %#x reports DFSC %#x, want %#x", esr, got, tc.dfsc)
			}
			if esr != fault.Syndrome {
				t.Errorf("ESR %#x, want the original hardware syndrome %#x", esr, fault.Syndrome)
			}
			if end := binary.LittleEndian.Uint32(trailer[esrContextSize:]); end != 0 {
				t.Errorf("magic after the ESR record = %#x, want 0, the end marker", end)
			}
		})
	}
}

// The hardware fault recorded on the task is retained across signals: a
// later, unrelated signal still carries the same fault address and ESR
// syndrome in its frame, followed by the end record.
func TestSignalFrameRetainsHardwareFaultAcrossSignals(t *testing.T) {
	fault := testHardwareFault(hostarch.Write, esrDFSCPerm)
	f := deliverFaultWithFPRegs(t, linux.SIGSEGV, fault)
	st := &Stack{Arch: f.ctx, IO: &usermem.BytesIO{Bytes: f.buf}, Bottom: hostarch.Addr(len(f.buf))}
	info := &linux.SignalInfo{Signo: int32(linux.SIGUSR1)}
	// A changed siginfo address must not displace the retained hardware
	// fault address in the second frame.
	info.SetAddr(0x7fff00005678)
	if err := f.ctx.SignalSetup(st, &linux.SigAction{Handler: 0x1000}, info, &linux.SignalStack{}, 0, cpuid.FeatureSet{}); err != nil {
		t.Fatalf("SignalSetup: %v", err)
	}
	f.ucAddr = hostarch.Addr(f.ctx.Regs.Regs[2])
	f.infoAddr = hostarch.Addr(f.ctx.Regs.Regs[1])

	var gotInfo linux.SignalInfo
	gotInfo.UnmarshalBytes(f.buf[f.infoAddr:])
	if got := f.frame().MContext.FaultAddr; got != 0x7fff00001234 {
		t.Errorf("second frame fault address = %#x, want %#x, the retained hardware fault address", got, uint64(0x7fff00001234))
	}
	if got := gotInfo.Addr(); got != 0x7fff00005678 {
		t.Errorf("second frame siginfo address = %#x, want %#x, the signal's own address", got, uint64(0x7fff00005678))
	}
	records := f.walkReservedRecords(t)
	wantRecords := []aarch64Ctx{
		{Magic: fpsimdMagic, Size: fpsimdContextSize},
		{Magic: esrMagic, Size: esrContextSize},
	}
	if len(records) != len(wantRecords) || records[0] != wantRecords[0] || records[1] != wantRecords[1] {
		t.Fatalf("reserved records on second signal = %+v, want %+v", records, wantRecords)
	}
	trailer := f.trailer()
	if got := binary.LittleEndian.Uint64(trailer[8:]); got != fault.Syndrome {
		t.Errorf("second frame ESR = %#x, want the retained hardware syndrome %#x", got, fault.Syndrome)
	}
	if got := binary.LittleEndian.Uint32(trailer[esrContextSize:]); got != 0 {
		t.Errorf("magic after the ESR record = %#x, want 0, the end marker", got)
	}
}

func TestSigreturnRestoresReadablePrefix(t *testing.T) {
	for _, tc := range []struct {
		name     string
		readable hostarch.Addr
		wantSP   uint64
	}{
		{"through signal mask", 48, 0},
		{"through general registers", 464, 0x1230},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := deliverSignalWithFPRegs(t)
			uc := f.frame()
			uc.Sigset = linux.SignalSetOf(linux.SIGUSR2)
			uc.MContext.Sp = 0x1230
			uc.MarshalBytes(f.buf[f.ucAddr:])
			f.st.IO = &usermem.BytesIO{Bytes: f.buf[:f.ucAddr+tc.readable]}
			if err := f.restore(); err == nil {
				t.Fatal("SignalRestore accepted a truncated frame")
			}
			if f.mask != uc.Sigset {
				t.Errorf("restored mask = %#x, want %#x", f.mask, uc.Sigset)
			}
			if tc.wantSP != 0 && f.ctx.Regs.Sp != tc.wantSP {
				t.Errorf("restored SP = %#x, want %#x", f.ctx.Regs.Sp, tc.wantSP)
			}
		})
	}
}

// readableFromIO exposes the first byte of Bytes at start for reads.
type readableFromIO struct {
	usermem.BytesIO
	start hostarch.Addr
}

// CopyIn implements usermem.IO.CopyIn.
func (r *readableFromIO) CopyIn(ctx context.Context, addr hostarch.Addr, dst []byte, opts usermem.IOOpts) (int, error) {
	if addr < r.start {
		return 0, unix.EFAULT
	}
	return r.BytesIO.CopyIn(ctx, addr-r.start, dst, opts)
}

// A frame whose x0 to x8 end an inaccessible page still restores the
// registers on the next page, so that the SIGSEGV for the bad frame is
// delivered on the saved stack. The unreadable registers are restored as
// zero.
func TestSigreturnRestoresRegistersAfterAnInaccessiblePage(t *testing.T) {
	f := deliverSignalWithFPRegs(t)
	uc := f.frame()
	for i := range uc.MContext.Regs {
		uc.MContext.Regs[i] = 0x100 + uint64(i)
	}
	uc.MContext.Sp = 0x1230
	uc.MContext.Pc = 0x4560
	uc.MarshalBytes(f.buf[f.ucAddr:])
	x9 := f.ucAddr + hostarch.Addr(unsafe.Offsetof(uc.MContext)+unsafe.Offsetof(uc.MContext.Regs)+9*8)
	f.st.IO = &readableFromIO{BytesIO: usermem.BytesIO{Bytes: f.buf[x9:]}, start: x9}
	if err := f.restore(); err == nil {
		t.Fatal("SignalRestore accepted a frame with unreadable registers")
	}
	want := uc.MContext.Regs
	clear(want[:9])
	if f.ctx.Regs.Regs != want || f.ctx.Regs.Sp != uc.MContext.Sp || f.ctx.Regs.Pc != uc.MContext.Pc {
		t.Errorf("restored registers = %+v, want zero x0 to x8, and x9 to x30, SP and PC of the frame", f.ctx.Regs)
	}
}

// Bad frames restore general registers but leave the handler FP state intact.
func TestSigreturnBadFrameRestoresGeneralRegisters(t *testing.T) {
	for _, tc := range []struct {
		name   string
		esr    bool
		mutate func(uc *UContext64, trailer []byte)
	}{
		{"end record with size", false, func(_ *UContext64, trailer []byte) {
			binary.LittleEndian.PutUint32(trailer[4:], 16)
		}},
		{"misaligned esr record", true, func(_ *UContext64, trailer []byte) {
			binary.LittleEndian.PutUint32(trailer[4:], 8)
		}},
		{"unknown record", false, func(_ *UContext64, trailer []byte) {
			binary.LittleEndian.PutUint32(trailer[0:], 0x7f000001)
			binary.LittleEndian.PutUint32(trailer[4:], 16)
		}},
		{"missing end record", true, func(_ *UContext64, trailer []byte) {
			binary.LittleEndian.PutUint32(trailer[16:], esrMagic)
			binary.LittleEndian.PutUint32(trailer[20:], sigFrameReservedSize-fpsimdContextSize-esrContextSize)
		}},
		{"bad fpsimd magic", false, func(uc *UContext64, _ []byte) {
			uc.MContext.Fpsimd64.Head.Magic = 0xdeadbeef
		}},
		{"invalid pstate", false, func(uc *UContext64, _ []byte) {
			uc.MContext.Pstate |= linux.PSR_I_BIT
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fault HardwareFault
			if tc.esr {
				fault = testHardwareFault(hostarch.Read, esrDFSCPerm)
			}
			f := deliverFaultWithFPRegs(t, linux.SIGSEGV, fault)
			uc := f.frame()
			uc.MContext.Regs[5] = 0xbad
			uc.MContext.Sp = 0xbad5
			uc.MContext.Pc = 0xbad0
			uc.MContext.Pstate = linux.PSR_C_BIT
			uc.MContext.Fpsimd64.Fpsr ^= 1
			tc.mutate(&uc, f.trailer())
			uc.MarshalBytes(f.buf[f.ucAddr:])

			want := &uc.MContext
			want.Pstate = linux.PSR_C_BIT
			fpBefore := getFPState(f.ctx.fpState)
			f.st.Bottom = f.infoAddr
			if err := f.restore(); err == nil {
				t.Fatalf("SignalRestore accepted a malformed frame, want rejection")
			}
			if f.ctx.Regs.Regs != want.Regs || f.ctx.Regs.Sp != want.Sp || f.ctx.Regs.Pc != want.Pc || f.ctx.Regs.Pstate != want.Pstate {
				t.Errorf("bad frame registers = %+v, want frame GPRs, SP, PC and sanitized PSTATE", f.ctx.Regs)
			}
			if got := getFPState(f.ctx.fpState); got != fpBefore {
				t.Errorf("rejected sigreturn changed floating point state: got %+v, want %+v", got, fpBefore)
			}
		})
	}
}

// reservedArea returns all bytes of Linux sigcontext.__reserved.
func (f *signalFrameFixture) reservedArea() []byte {
	var uc UContext64
	reservedOff := int(unsafe.Offsetof(uc.MContext) + unsafe.Offsetof(uc.MContext.Fpsimd64))
	return f.buf[int(f.ucAddr)+reservedOff : int(f.ucAddr)+reservedOff+sigFrameReservedSize]
}

// TestSignalRestoreAcceptsRecordsInAnyBoundedOrder verifies that SignalRestore
// decodes the fpsimd record wherever it appears among the bounded reserved
// records, and rejects frames in which it is missing, duplicated, or preceded
// by the end record.
func TestSignalRestoreAcceptsRecordsInAnyBoundedOrder(t *testing.T) {
	var rec FpsimdContext
	rec.Head = aarch64Ctx{Magic: fpsimdMagic, Size: fpsimdContextSize}
	rec.Fpsr = 0x33
	rec.Fpcr = 0x44
	for i := range rec.Vregs {
		rec.Vregs[i] = 0x0202020202020202 * uint64(i+1)
	}
	recBytes := make([]byte, 528)
	rec.MarshalBytes(recBytes)

	esr := make([]byte, 16)
	binary.LittleEndian.PutUint32(esr[0:], esrMagic)
	binary.LittleEndian.PutUint32(esr[4:], esrContextSize)
	binary.LittleEndian.PutUint64(esr[8:], 0x96000045)

	for _, tc := range []struct {
		name  string
		place func(area, rec, esr []byte)
		ok    bool
	}{
		{
			name: "fpsimd then esr",
			place: func(area, rec, esr []byte) {
				copy(area[0:], rec)
				copy(area[fpsimdContextSize:], esr)
			},
			ok: true,
		},
		{
			name: "esr then fpsimd",
			place: func(area, rec, esr []byte) {
				copy(area[0:], esr)
				copy(area[esrContextSize:], rec)
			},
			ok: true,
		},
		{
			name: "fpsimd only",
			place: func(area, rec, esr []byte) {
				copy(area[0:], rec)
			},
			ok: true,
		},
		{
			name: "esr then fpsimd with a nonzero terminator size",
			place: func(area, rec, esr []byte) {
				copy(area, esr)
				copy(area[esrContextSize:], rec)
				binary.LittleEndian.PutUint32(area[esrContextSize+fpsimdContextSize+4:], 16)
			},
			ok: false,
		},
		{
			name: "end before fpsimd",
			place: func(area, rec, esr []byte) {
				copy(area[esrContextSize:], rec)
			},
			ok: false,
		},
		{
			name: "duplicate fpsimd",
			place: func(area, rec, esr []byte) {
				copy(area[0:], rec)
				copy(area[fpsimdContextSize:], rec)
			},
			ok: false,
		},
		{
			name: "duplicate esr",
			place: func(area, rec, esr []byte) {
				copy(area[0:], esr)
				copy(area[esrContextSize:], esr)
				copy(area[2*esrContextSize:], rec)
			},
			ok: true,
		},
		{
			name: "larger esr",
			place: func(area, rec, esr []byte) {
				copy(area, esr)
				binary.LittleEndian.PutUint32(area[4:], 32)
				copy(area[32:], rec)
			},
			ok: true,
		},
		{
			name: "zero sized esr",
			place: func(area, rec, esr []byte) {
				copy(area, rec)
				binary.LittleEndian.PutUint32(area[fpsimdContextSize:], esrMagic)
			},
			ok: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := deliverSignalWithFPRegs(t)
			area := f.reservedArea()
			clear(area)
			tc.place(area, recBytes, esr)
			fpBefore := getFPState(f.ctx.fpState)
			f.st.Bottom = f.infoAddr
			err := f.restore()
			if (err == nil) != tc.ok {
				t.Fatalf("SignalRestore error = %v, want ok = %v", err, tc.ok)
			}
			if tc.ok {
				got := getFPState(f.ctx.fpState)
				if got.Fpsr != 0x33 || got.Fpcr != 0x44 {
					t.Errorf("fpsr, fpcr = %#x, %#x, want 0x33, 0x44", got.Fpsr, got.Fpcr)
				}
				for i, v := range got.Vregs {
					if want := 0x0202020202020202 * uint64(i+1); v != want {
						t.Fatalf("vregs[%d] = %#x, want %#x", i, v, want)
					}
				}
			} else if got := getFPState(f.ctx.fpState); got != fpBefore {
				t.Errorf("rejected sigreturn changed floating point state: got %+v, want %+v", got, fpBefore)
			}
		})
	}
}

func TestSigreturnExtraContext(t *testing.T) {
	const extraOff = sigFrameReservedSize - 32 - 16
	for _, tc := range []struct {
		name    string
		dataGap uint64
		size    uint32
		marker  uint32
		magic   uint32
		ok      bool
	}{
		{"contiguous extension", 0, 32, 0, esrMagic, true},
		{"displaced extension", 16, 32, 0, esrMagic, false},
		{"missing inner terminator", 0, 16, 0, esrMagic, false},
		{"misaligned size", 0, 33, 0, esrMagic, false},
		{"oversized frame", 0, sigFrameMaxSize, 0, esrMagic, false},
		{"missing outer terminator", 0, 32, esrMagic, esrMagic, false},
		{"unknown extra record", 0, 32, 0, 0xabcd, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := deliverSignalWithFPRegs(t)
			f.buf = append(f.buf, make([]byte, 16)...)
			f.st.IO = &usermem.BytesIO{Bytes: f.buf}
			area := f.reservedArea()
			binary.LittleEndian.PutUint32(area[fpsimdContextSize:], esrMagic)
			binary.LittleEndian.PutUint32(area[fpsimdContextSize+4:], extraOff-fpsimdContextSize)
			data := int(f.ucAddr) + 464 + sigFrameReservedSize
			extra := extraContext{
				Head: aarch64Ctx{Magic: extraMagic, Size: 32},
				Data: uint64(data) + tc.dataGap,
				Size: tc.size,
			}
			extra.MarshalBytes(area[extraOff:])
			binary.LittleEndian.PutUint32(area[extraOff+32:], tc.marker)
			binary.LittleEndian.PutUint32(f.buf[data:], tc.magic)
			binary.LittleEndian.PutUint32(f.buf[data+4:], 16)
			f.st.Bottom = f.infoAddr
			err := f.restore()
			if (err == nil) != tc.ok {
				t.Fatalf("SignalRestore error = %v, want ok = %v", err, tc.ok)
			}
		})
	}
}
