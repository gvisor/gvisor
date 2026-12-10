// Copyright 2020 The gVisor Authors.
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
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
)

// SignalContext64 is equivalent to struct sigcontext, the type passed as the
// second argument to signal handlers set by signal(2).
//
// +marshal
type SignalContext64 struct {
	FaultAddr uint64
	Regs      [31]uint64
	Sp        uint64
	Pc        uint64
	Pstate    uint64
	_pad      [8]byte       // __attribute__((__aligned__(16)))
	Fpsimd64  FpsimdContext // size = 528
}

// +marshal
type aarch64Ctx struct {
	Magic uint32
	Size  uint32
}

// FpsimdContext is equivalent to struct fpsimd_context on arm64
// (arch/arm64/include/uapi/asm/sigcontext.h).
//
// +marshal
type FpsimdContext struct {
	Head  aarch64Ctx
	Fpsr  uint32
	Fpcr  uint32
	Vregs [64]uint64 // actually [32]uint128
}

// UContext64 is equivalent to ucontext on arm64(arch/arm64/include/uapi/asm/ucontext.h).
//
// +marshal
type UContext64 struct {
	Flags  uint64
	Link   uint64
	Stack  linux.SignalStack
	Sigset linux.SignalSet
	// glibc uses a 1024-bit sigset_t
	_pad [120]byte // (1024 - 64) / 8 = 120
	// sigcontext must be aligned to 16-byte
	_pad2 [8]byte
	// last for future expansion
	MContext SignalContext64
}

const (
	// fpsimdMagic is the magic number of the fpsimd record in a signal frame
	// (FPSIMD_MAGIC in arch/arm64/include/uapi/asm/sigcontext.h).
	fpsimdMagic = 0x46508001

	// fpsimdContextSize is the size of the fpsimd record.
	fpsimdContextSize = 0x210

	// esrMagic is the magic number of the ESR record (ESR_MAGIC in the same
	// header).
	esrMagic = 0x45535201

	// esrContextSize is the size of the ESR record.
	esrContextSize = 16

	// sigFrameTrailerSize is the size of the records after the fpsimd
	// record: a slot for an esr_context, or the end marker with padding in
	// its place.
	sigFrameTrailerSize = esrContextSize + 16

	// sigFrameReservedSize is the size of the reserved area of a signal
	// frame: the fpsimd record, which ends the ucontext, followed by the
	// trailer.
	sigFrameReservedSize = fpsimdContextSize + sigFrameTrailerSize

	// Offsets of FPSR, FPCR, and V0..V31 in fpu.State.
	//
	// fpu.State uses the ring0 in-memory layout (pkg/ring0/lib_arm64.s
	// SaveFloatingPoint/LoadFloatingPoint and entry_arm64.s
	// FPSTATE_EL0_LOAD): FPSR and FPCR each occupy an 8-byte slot, with
	// only the low 4 bytes significant, and V0..V31 follow at offset 16.
	// The systrap and ptrace platforms translate their stub and host
	// layouts into this canonical layout at the platform boundary, so
	// this code sees identical bytes on every platform.
	fpsimdOffFPSR = 0
	fpsimdOffFPCR = 8
	fpsimdOffV    = 16

	// fpsimdBodySize is the size of the fpsimd record body: FPSR, FPCR, and
	// V0 to V31.
	fpsimdBodySize = fpsimdOffV + 32*16

	// Fields of the ESR_EL1 value that Linux reports for a fault.
	esrECShift   = 26
	esrECIABTLow = 0x20 // Instruction abort from a lower exception level.
	esrECDABTLow = 0x24 // Data abort from a lower exception level.
	esrIL        = 1 << 25
	esrWnR       = 1 << 6
	esrDFSCTrans = 0x07 // Translation fault, level 3.
	esrDFSCPerm  = 0x0f // Permission fault, level 3.
)

// faultESR returns the ESR_EL1 value for the fault described by fault, or
// false when fault describes no fault or the signal is not a SIGSEGV or
// SIGBUS. fault is bound to the exact signal being delivered (see FaultInfo),
// so the ESR of one fault can neither leak into another signal's frame nor be
// stolen by an intervening signal.
func (c *Context64) faultESR(info *linux.SignalInfo, fault FaultInfo) (uint64, bool) {
	if !fault.Access.Any() || (info.Signo != int32(linux.SIGSEGV) && info.Signo != int32(linux.SIGBUS)) {
		return 0, false
	}
	esr := uint64(esrIL)
	switch {
	case fault.Access.Execute:
		esr |= esrECIABTLow << esrECShift
	case fault.Access.Write:
		esr |= esrECDABTLow<<esrECShift | esrWnR
	default:
		esr |= esrECDABTLow << esrECShift
	}
	// A PROT_NONE page has no valid PTE, so like an unmapped page it reports
	// a translation fault even though si_code is SEGV_ACCERR. Only a fault on
	// a present page whose permissions deny the access reports a permission
	// fault.
	if fault.PermissionFault && info.Signo == int32(linux.SIGSEGV) {
		esr |= esrDFSCPerm
	} else {
		esr |= esrDFSCTrans
	}
	return esr, true
}

// signalFrameTrailer returns the records after the fpsimd record: the ESR
// record when esr is valid, then the end record. The trailer's zero value is
// the end record that terminates the reserved area.
func signalFrameTrailer(esr uint64, haveESR bool) [sigFrameTrailerSize]byte {
	var trailer [sigFrameTrailerSize]byte
	if haveESR {
		binary.LittleEndian.PutUint32(trailer[0:], esrMagic)
		binary.LittleEndian.PutUint32(trailer[4:], esrContextSize)
		binary.LittleEndian.PutUint64(trailer[8:], esr)
	}
	return trailer
}

// fpStateToSignalFrame writes the floating point registers of c, and the
// record header that Linux writes, into the fpsimd record of a signal frame.
// fpu.State holds FPSR, FPCR, and V0..V31 in the canonical ring0 layout (see
// fpsimdOffFPSR).
func (c *Context64) fpStateToSignalFrame(frame *FpsimdContext) {
	s := c.fpState
	frame.Head = aarch64Ctx{Magic: fpsimdMagic, Size: fpsimdContextSize}
	if len(s) < fpsimdBodySize {
		return
	}
	frame.Fpsr = binary.LittleEndian.Uint32(s[fpsimdOffFPSR:])
	frame.Fpcr = binary.LittleEndian.Uint32(s[fpsimdOffFPCR:])
	for i := range frame.Vregs {
		frame.Vregs[i] = binary.LittleEndian.Uint64(s[fpsimdOffV+8*i:])
	}
}

// fpStateFromSignalFrame reads the floating point registers from the fpsimd
// record of a signal frame into state. The caller has validated the record
// with fpsimdRecordOffset; the check here only defends against a short state.
// FPSR and FPCR are written as full slots so the padding bytes of the
// canonical layout stay zero.
func fpStateFromSignalFrame(state fpu.State, frame *FpsimdContext) {
	if len(state) < fpsimdBodySize {
		return
	}
	binary.LittleEndian.PutUint64(state[fpsimdOffFPSR:], uint64(frame.Fpsr))
	binary.LittleEndian.PutUint64(state[fpsimdOffFPCR:], uint64(frame.Fpcr))
	for i, v := range frame.Vregs {
		binary.LittleEndian.PutUint64(state[fpsimdOffV+8*i:], v)
	}
}

// SignalSetup implements Context.SignalSetup.
func (c *Context64) SignalSetup(st *Stack, act *linux.SigAction, info *linux.SignalInfo, alt *linux.SignalStack, sigset linux.SignalSet, featureSet cpuid.FeatureSet, fault FaultInfo) error {
	sp := st.Bottom

	// Construct the UContext64 now since we need its size.
	uc := &UContext64{
		Flags: 0,
		Stack: *alt,
		MContext: SignalContext64{
			Regs:   c.Regs.Regs,
			Sp:     c.Regs.Sp,
			Pc:     c.Regs.Pc,
			Pstate: c.Regs.Pstate,
		},
		Sigset: sigset,
	}
	if linux.Signal(info.Signo) == linux.SIGSEGV || linux.Signal(info.Signo) == linux.SIGBUS {
		uc.MContext.FaultAddr = info.Addr()
	}
	c.fpStateToSignalFrame(&uc.MContext.Fpsimd64)

	ucSize := uc.SizeBytes()
	trailer := signalFrameTrailer(c.faultESR(info, fault))

	// frameSize = ucSize + trailer + sizeof(siginfo).
	// sizeof(siginfo) == 128.
	// R30 stores the restorer address.
	frameSize := ucSize + len(trailer) + 128
	frameBottom := (sp - hostarch.Addr(frameSize)) & ^hostarch.Addr(15)
	sp = frameBottom + hostarch.Addr(frameSize)
	st.Bottom = sp

	// Prior to proceeding, figure out if the frame will exhaust the range
	// for the signal stack. This is not allowed, and should immediately
	// force signal delivery (reverting to the default handler).
	if act.Flags&linux.SA_ONSTACK != 0 && alt.IsEnabled() && !alt.Contains(frameBottom) {
		return unix.EFAULT
	}

	// Adjust the code.
	info.FixSignalCodeForUser()

	// Set up the stack frame. The trailer sits between the ucontext and the
	// siginfo, so it continues the reserved area of the ucontext.
	if _, err := info.CopyOut(st, StackBottomMagic); err != nil {
		return err
	}
	infoAddr := st.Bottom
	if _, err := st.CopyOutBytes(StackBottomMagic, trailer[:]); err != nil {
		return err
	}
	if _, err := uc.CopyOut(st, StackBottomMagic); err != nil {
		return err
	}
	ucAddr := st.Bottom

	// Set up registers.
	c.Regs.Sp = uint64(st.Bottom)
	c.Regs.Pc = act.Handler
	c.Regs.Regs[0] = uint64(info.Signo)
	c.Regs.Regs[1] = uint64(infoAddr)
	c.Regs.Regs[2] = uint64(ucAddr)
	c.Regs.Regs[30] = act.Restorer

	// Save the thread's floating point state.
	c.sigFPState = append(c.sigFPState, c.fpState)
	// Signal handler gets a clean floating point state.
	c.fpState = fpu.NewState()
	return nil
}

// SPSR_ELx bits which are always architecturally RES0 per ARM DDI 0487D.a.
const _SPSR_EL1_AARCH64_RES0_BITS = uint64(0xffffffff0cdfe020)

func (regs *Registers) userMode() bool {
	return (regs.Pstate & linux.PSR_MODE_MASK) == linux.PSR_MODE_EL0t
}

func (regs *Registers) validRegs() bool {
	regs.Pstate &= ^_SPSR_EL1_AARCH64_RES0_BITS

	if regs.userMode() && (regs.Pstate&linux.PSR_MODE32_BIT) == 0 &&
		(regs.Pstate&linux.PSR_D_BIT) == 0 &&
		(regs.Pstate&linux.PSR_A_BIT) == 0 &&
		(regs.Pstate&linux.PSR_I_BIT) == 0 &&
		(regs.Pstate&linux.PSR_F_BIT) == 0 {
		return true
	}

	// Force PSR to a valid 64-bit EL0t
	regs.Pstate &= linux.PSR_N_BIT | linux.PSR_Z_BIT | linux.PSR_C_BIT | linux.PSR_V_BIT
	return false
}

// fpsimdRecordOffset parses the records of the reserved area of a signal
// frame. Records may appear in any order inside the area; the walk ends at
// the zero end record, which must have size 0. It returns the offset of the
// single fpsimd record, or false on any malformed record.
func fpsimdRecordOffset(reserved []byte) (int, bool) {
	fpsimdOff := -1
	seenESR := false
	off := 0
	for {
		if len(reserved)-off < 8 {
			return 0, false
		}
		magic := binary.LittleEndian.Uint32(reserved[off:])
		size := binary.LittleEndian.Uint32(reserved[off+4:])
		switch magic {
		case 0:
			if size != 0 || fpsimdOff < 0 {
				return 0, false
			}
			return fpsimdOff, true
		case fpsimdMagic:
			if fpsimdOff >= 0 || size != fpsimdContextSize || len(reserved)-off < fpsimdContextSize {
				return 0, false
			}
			fpsimdOff = off
		case esrMagic:
			if seenESR || size != esrContextSize || len(reserved)-off < esrContextSize {
				return 0, false
			}
			seenESR = true
		default:
			return 0, false
		}
		off += int(size)
	}
}

// SignalRestore implements Context.SignalRestore. The frame is validated in full before the context changes: a rejected sigreturn returns EFAULT and leaves the registers, the floating point state, and the saved state stack untouched.
func (c *Context64) SignalRestore(st *Stack, rt bool, featureSet cpuid.FeatureSet) (linux.SignalSet, linux.SignalStack, error) {
	var uc UContext64
	if _, err := uc.CopyIn(st, StackBottomMagic); err != nil {
		return 0, linux.SignalStack{}, err
	}
	var reserved [sigFrameReservedSize]byte
	uc.MContext.Fpsimd64.MarshalBytes(reserved[:fpsimdContextSize])
	if _, err := st.CopyInBytes(StackBottomMagic, reserved[fpsimdContextSize:]); err != nil {
		return 0, linux.SignalStack{}, err
	}
	var info linux.SignalInfo
	if _, err := info.CopyIn(st, StackBottomMagic); err != nil {
		return 0, linux.SignalStack{}, err
	}

	regs := c.Regs
	regs.Regs = uc.MContext.Regs
	regs.Pc = uc.MContext.Pc
	regs.Sp = uc.MContext.Sp
	regs.Pstate = uc.MContext.Pstate
	if !regs.validRegs() {
		return 0, linux.SignalStack{}, unix.EFAULT
	}

	// The records of the reserved area are read from the frame bytes, so a
	// handler may reorder them; validation happens before any register
	// state is committed.
	fpsimdOff, ok := fpsimdRecordOffset(reserved[:])
	if !ok {
		return 0, linux.SignalStack{}, unix.EFAULT
	}
	var fpsimd FpsimdContext
	fpsimd.UnmarshalBytes(reserved[fpsimdOff:])

	l := len(c.sigFPState)
	if l == 0 {
		// This might happen if sigreturn(2) calls are unbalanced with
		// respect to signal handler entries. This is not expected so
		// don't bother to do anything fancy with the floating point
		// state.
		log.Warningf("sigreturn unable to restore application fpstate")
		return 0, linux.SignalStack{}, unix.EFAULT
	}

	// Every check has passed; commit the context from here on.
	c.Regs = regs
	// Restore floating point state. The registers come from the frame, so a
	// handler that edits the frame changes them after sigreturn.
	fp := c.sigFPState[l-1]
	fpStateFromSignalFrame(fp, &fpsimd)
	c.fpState = fp
	// NOTE(cl/133042258): State save requires that any slice
	// elements from '[len:cap]' to be zero value.
	c.sigFPState[l-1] = nil
	c.sigFPState = c.sigFPState[0 : l-1]

	return uc.Sigset, uc.Stack, nil
}
