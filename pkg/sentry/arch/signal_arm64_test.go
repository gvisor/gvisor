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

	"gvisor.dev/gvisor/pkg/abi/linux"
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
}

func deliverSignalWithFPRegs(t *testing.T) *signalFrameFixture {
	t.Helper()
	return deliverFaultWithFPRegs(t, linux.SIGSEGV, FaultInfo{})
}

// deliverFaultWithFPRegs delivers sig after a user fault described by fault.
func deliverFaultWithFPRegs(t *testing.T, sig linux.Signal, fault FaultInfo) *signalFrameFixture {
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
	act := &linux.SigAction{Handler: 0x1000, Restorer: 0x2000}
	info := &linux.SignalInfo{Signo: int32(sig), Code: 1}
	info.SetAddr(0x7fff00001234)
	if err := ctx.SignalSetup(st, act, info, &linux.SignalStack{}, 0, cpuid.FeatureSet{}, fault); err != nil {
		t.Fatalf("SignalSetup: %v", err)
	}
	return &signalFrameFixture{
		ctx:      ctx,
		st:       st,
		buf:      buf,
		ucAddr:   st.Bottom,
		infoAddr: hostarch.Addr(ctx.Regs.Regs[1]),
	}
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

// TestFPSIMDLayoutMatchesRing0 verifies that the fpu.State offset constants
// match the ring0 in-memory layout (pkg/ring0/lib_arm64.s
// SaveFloatingPoint/LoadFloatingPoint and entry_arm64.s FPSTATE_EL0_LOAD),
// and that FpsimdContext matches the Linux uapi record layout the signal frame
// must carry. The two layouts differ: fpu.State has no record header and
// stores FPSR and FPCR in 8-byte slots, so this test pins both sides of the
// translation explicitly.
func TestFPSIMDLayoutMatchesRing0(t *testing.T) {
	if fpsimdOffFPSR != 0 || fpsimdOffFPCR != 8 || fpsimdOffV != 16 {
		t.Fatalf("fpu.State offsets = (%d, %d, %d), want ring0 layout (0, 8, 16)", fpsimdOffFPSR, fpsimdOffFPCR, fpsimdOffV)
	}
	if fpsimdBodySize != len(fpu.NewState()) {
		t.Fatalf("fpsimdBodySize = %d, want len(fpu.NewState()) = %d", fpsimdBodySize, len(fpu.NewState()))
	}
	var fp FpsimdContext
	if got := unsafe.Offsetof(fp.Head); got != 0 {
		t.Fatalf("offsetof(FpsimdContext.Head) = %d, want 0", got)
	}
	if got := unsafe.Offsetof(fp.Fpsr); got != 8 {
		t.Fatalf("offsetof(FpsimdContext.Fpsr) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(fp.Fpcr); got != 12 {
		t.Fatalf("offsetof(FpsimdContext.Fpcr) = %d, want 12", got)
	}
	if got := unsafe.Offsetof(fp.Vregs); got != 16 {
		t.Fatalf("offsetof(FpsimdContext.Vregs) = %d, want 16", got)
	}
	if got := fp.SizeBytes(); got != fpsimdContextSize {
		t.Fatalf("FpsimdContext.SizeBytes() = %#x, want %#x", got, fpsimdContextSize)
	}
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
	act := &linux.SigAction{Handler: 0x550000, Restorer: 0x660000}
	info := &linux.SignalInfo{Signo: int32(linux.SIGSEGV), Code: linux.SEGV_ACCERR}
	const faultAddr = 0x7fff12345678
	info.SetAddr(faultAddr)
	alt := &linux.SignalStack{Addr: 0x1000, Size: 0x3000, Flags: linux.SS_ONSTACK}
	const wantSigset = linux.SignalSet(0x1234)

	// A write to a present readable page is a permission fault.
	if err := ctx.SignalSetup(st, act, info, alt, wantSigset, cpuid.FeatureSet{}, FaultInfo{Access: hostarch.Write, PermissionFault: true}); err != nil {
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
	if ctx.Regs.Regs[2] != uint64(st.Bottom) {
		t.Errorf("handler X2 (ucontext) = %#x, want %#x", ctx.Regs.Regs[2], st.Bottom)
	}
	if ctx.Regs.Regs[30] != act.Restorer {
		t.Errorf("handler X30 (restorer) = %#x, want %#x", ctx.Regs.Regs[30], act.Restorer)
	}
	for i, b := range ctx.fpState[:fpsimdBodySize] {
		if b != 0 {
			t.Fatalf("handler fpState[%d] = %#x, want 0", i, b)
		}
	}

	var gotInfo linux.SignalInfo
	gotInfo.UnmarshalBytes(buf[ctx.Regs.Regs[1]:])
	if gotInfo.Signo != int32(linux.SIGSEGV) || gotInfo.Code != linux.SEGV_ACCERR || gotInfo.Addr() != faultAddr {
		t.Errorf("siginfo = {signo:%d code:%d addr:%#x}, want {signo:%d code:%d addr:%#x}",
			gotInfo.Signo, gotInfo.Code, gotInfo.Addr(), linux.SIGSEGV, linux.SEGV_ACCERR, uint64(faultAddr))
	}

	gotSet, gotStack, err := ctx.SignalRestore(st, true, cpuid.FeatureSet{})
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

// A signal and its sigreturn leave every floating point register as it was.
// A record header written over the state once set FPCR to 0x210, which enables
// the divide-by-zero trap, and FPSR to the magic number.
func TestSignalRoundTripKeepsTheFloatingPointState(t *testing.T) {
	f := deliverSignalWithFPRegs(t)
	f.st.Bottom = f.ucAddr
	if _, _, err := f.ctx.SignalRestore(f.st, true, cpuid.FeatureSet{}); err != nil {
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

// walkReservedRecords walks the Linux arm64 __reserved context records in the
// raw stack frame starting at the fpsimd_context offset inside ucontext up to
// the siginfo boundary.
func (f *signalFrameFixture) walkReservedRecords(t *testing.T) []aarch64Ctx {
	t.Helper()
	var uc UContext64
	reservedOff := int(unsafe.Offsetof(uc.MContext) + unsafe.Offsetof(uc.MContext.Fpsimd64))
	raw := f.buf[int(f.ucAddr)+reservedOff : f.infoAddr]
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
	t.Fatalf("reserved area [%#x, %#x) lacks a zero terminator record", int(f.ucAddr)+reservedOff, f.infoAddr)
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

	f.st.Bottom = f.ucAddr
	if _, _, err := f.ctx.SignalRestore(f.st, true, cpuid.FeatureSet{}); err != nil {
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
// of silently falling back to the saved registers. The rejected sigreturn pops
// nothing and mutates nothing, so restoring the valid frame afterwards still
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
			bad := good
			tc.mutate(&bad.MContext.Fpsimd64)
			bad.MarshalBytes(f.buf[f.ucAddr:])

			f.st.Bottom = f.ucAddr
			if _, _, err := f.ctx.SignalRestore(f.st, true, cpuid.FeatureSet{}); err == nil {
				t.Fatalf("SignalRestore accepted a frame with a %s fpsimd record, want rejection", tc.name)
			}
			// The rejected restore leaves the handler state and the saved
			// state stack untouched.
			if got := getFPState(f.ctx.fpState); got.Fpsr != 0 || got.Fpcr != 0 || got.Vregs[3] != 0 {
				t.Errorf("rejected sigreturn mutated fpstate: fpsr, fpcr, vregs[3] = %#x, %#x, %#x", got.Fpsr, got.Fpcr, got.Vregs[3])
			}
			if got := len(f.ctx.sigFPState); got != 1 {
				t.Errorf("rejected sigreturn popped the saved state: %d entries left, want 1", got)
			}

			// The valid frame still restores the interrupted registers.
			good.MarshalBytes(f.buf[f.ucAddr:])
			f.st.Bottom = f.ucAddr
			if _, _, err := f.ctx.SignalRestore(f.st, true, cpuid.FeatureSet{}); err != nil {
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
		name  string
		sig   linux.Signal
		fault FaultInfo
		dfsc  uint64
	}{
		{"read translation", linux.SIGSEGV, FaultInfo{Access: hostarch.Read}, esrDFSCTrans},
		{"write permission", linux.SIGSEGV, FaultInfo{Access: hostarch.Write, PermissionFault: true}, esrDFSCPerm},
		{"write translation", linux.SIGSEGV, FaultInfo{Access: hostarch.Write}, esrDFSCTrans},
		{"execute", linux.SIGSEGV, FaultInfo{Access: hostarch.Execute}, esrDFSCTrans},
		{"read through SIGBUS", linux.SIGBUS, FaultInfo{Access: hostarch.Read}, esrDFSCTrans},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := deliverFaultWithFPRegs(t, tc.sig, tc.fault)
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
			if got := hostarch.ESRAccessType(esr); got != tc.fault.Access {
				t.Errorf("ESR %#x reports the access %v, want %v", esr, got, tc.fault.Access)
			}
			if got := esr & 0x3f; got != tc.dfsc {
				t.Errorf("ESR %#x reports DFSC %#x, want %#x", esr, got, tc.dfsc)
			}
			if end := binary.LittleEndian.Uint32(trailer[esrContextSize:]); end != 0 {
				t.Errorf("magic after the ESR record = %#x, want 0, the end marker", end)
			}
		})
	}
}

// The ESR of one fault does not leak into the frame of a later signal.
func TestSignalFrameForgetsTheFaultAccess(t *testing.T) {
	f := deliverFaultWithFPRegs(t, linux.SIGSEGV, FaultInfo{Access: hostarch.Write, PermissionFault: true})
	st := &Stack{Arch: f.ctx, IO: &usermem.BytesIO{Bytes: f.buf}, Bottom: hostarch.Addr(len(f.buf))}
	info := &linux.SignalInfo{Signo: int32(linux.SIGSEGV)}
	if err := f.ctx.SignalSetup(st, &linux.SigAction{Handler: 0x1000}, info, &linux.SignalStack{}, 0, cpuid.FeatureSet{}, FaultInfo{}); err != nil {
		t.Fatalf("SignalSetup: %v", err)
	}
	f.ucAddr = st.Bottom
	f.infoAddr = hostarch.Addr(f.ctx.Regs.Regs[1])
	if records := f.walkReservedRecords(t); len(records) != 1 {
		t.Fatalf("reserved records on second signal = %+v, want only fpsimd_context", records)
	}
	if got := binary.LittleEndian.Uint32(f.trailer()); got != 0 {
		t.Errorf("magic after the floating point record = %#x, want 0: the frame has a stale ESR", got)
	}
}

// Smaller task sizes use the largest address space layout that fits in them.
func TestLayoutTaskSize(t *testing.T) {
	for _, tc := range []struct{ in, want uintptr }{
		{1 << 52, 1 << 52},
		{1 << 48, 1 << 48},
		{1<<48 - 1<<41, 1 << 39},
		{1<<52 - 1<<45, 1 << 48},
		{1 << 39, 1 << 39},
		{1<<39 - 1<<32, 1<<39 - 1<<32},
	} {
		if got := layoutTaskSize(tc.in); got != tc.want {
			t.Errorf("layoutTaskSize(%#x) = %#x, want %#x", tc.in, got, tc.want)
		}
	}
}

// A sigreturn that fails frame validation leaves the interrupted registers, the floating point state, and the saved state stack as they were, so the task keeps its context when the kernel rejects the frame.
func TestSigreturnRejectionKeepsTheContext(t *testing.T) {
	for _, tc := range []struct {
		name   string
		esr    bool
		mutate func(uc *UContext64, trailer []byte)
	}{
		{"end record with size", false, func(_ *UContext64, trailer []byte) {
			binary.LittleEndian.PutUint32(trailer[4:], 16)
		}},
		{"esr record with wrong size", true, func(_ *UContext64, trailer []byte) {
			binary.LittleEndian.PutUint32(trailer[4:], 8)
		}},
		{"unknown record", false, func(_ *UContext64, trailer []byte) {
			binary.LittleEndian.PutUint32(trailer[0:], 0x7f000001)
			binary.LittleEndian.PutUint32(trailer[4:], 16)
		}},
		{"missing end record", true, func(_ *UContext64, trailer []byte) {
			binary.LittleEndian.PutUint32(trailer[16:], esrMagic)
			binary.LittleEndian.PutUint32(trailer[20:], esrContextSize)
		}},
		{"bad fpsimd magic", false, func(uc *UContext64, _ []byte) {
			uc.MContext.Fpsimd64.Head.Magic = 0xdeadbeef
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fault FaultInfo
			if tc.esr {
				fault = FaultInfo{Access: hostarch.AccessType{Read: true}, PermissionFault: true}
			}
			f := deliverFaultWithFPRegs(t, linux.SIGSEGV, fault)
			uc := f.frame()
			uc.MContext.Regs[5] = 0xbad
			uc.MContext.Sp = 0xbad5
			uc.MContext.Pc = 0xbad0
			tc.mutate(&uc, f.trailer())
			uc.MarshalBytes(f.buf[f.ucAddr:])

			before := f.ctx.Regs
			fpBefore := getFPState(f.ctx.fpState)
			f.st.Bottom = f.ucAddr
			if _, _, err := f.ctx.SignalRestore(f.st, true, cpuid.FeatureSet{}); err == nil {
				t.Fatalf("SignalRestore accepted a malformed frame, want rejection")
			}
			if f.ctx.Regs.Regs != before.Regs || f.ctx.Regs.Sp != before.Sp || f.ctx.Regs.Pc != before.Pc || f.ctx.Regs.Pstate != before.Pstate {
				t.Errorf("rejected sigreturn changed registers: got %+v, want %+v", f.ctx.Regs, before)
			}
			if got := getFPState(f.ctx.fpState); got != fpBefore {
				t.Errorf("rejected sigreturn changed floating point state: got %+v, want %+v", got, fpBefore)
			}
			if got := len(f.ctx.sigFPState); got != 1 {
				t.Errorf("rejected sigreturn popped the saved state: len(sigFPState) = %d, want 1", got)
			}
		})
	}
}

// reservedArea returns the reserved area in the signal frame: the fpsimd
// record followed by the trailer, which ends right before the siginfo.
func (f *signalFrameFixture) reservedArea() []byte {
	return f.buf[int(f.infoAddr)-sigFrameReservedSize : int(f.infoAddr)]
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
			name: "second fpsimd overflows the area",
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
			ok: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := deliverSignalWithFPRegs(t)
			area := f.reservedArea()
			clear(area)
			tc.place(area, recBytes, esr)
			f.st.Bottom = f.ucAddr
			_, _, err := f.ctx.SignalRestore(f.st, true, cpuid.FeatureSet{})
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
			} else if got := len(f.ctx.sigFPState); got != 1 {
				t.Errorf("rejected sigreturn popped the saved state: %d entries left, want 1", got)
			}
		})
	}
}
