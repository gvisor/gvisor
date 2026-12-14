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
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
)

// SignalContext64 is the Linux ARM64 sigcontext prefix through the first
// FPSIMD-sized portion of __reserved.
//
// +marshal
type SignalContext64 struct {
	FaultAddr uint64
	Regs      [31]uint64
	Sp        uint64
	Pc        uint64
	Pstate    uint64
	_         [8]byte
	// Fpsimd64 is the first record of the reserved area at the
	// uc_mcontext.__reserved offset that handlers and unwinders read
	// with the system headers.
	Fpsimd64 FpsimdContext // size = 528
}

// +marshal
type aarch64Ctx struct {
	Magic uint32
	Size  uint32
}

// extraContext is struct extra_context in the arm64 signal ABI.
//
// +marshal
type extraContext struct {
	Head aarch64Ctx
	Data uint64
	Size uint32
	_    [3]uint32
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

// UContext64 is the Linux ARM64 ucontext prefix ending at SignalContext64.
//
// +marshal
type UContext64 struct {
	Flags  uint64
	Link   uint64
	Stack  linux.SignalStack
	Sigset linux.SignalSet
	// glibc uses a 1024-bit sigset_t
	_pad [120]byte // (1024 - 64) / 8 = 120
	_    [8]byte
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

	// extraMagic identifies the extension descriptor (EXTRA_MAGIC).
	extraMagic = 0x45585401

	// Linux's SIGFRAME_MAXSZ includes the fixed frame and any extra records.
	sigFrameMaxSize = 256 << 10

	// sigFrameTrailerSize is the size of the records after the fpsimd
	// record: a slot for an esr_context, or the end marker with padding in
	// its place.
	sigFrameTrailerSize = esrContextSize + 16

	// sigFrameReservedSize is sizeof(sigcontext.__reserved) in the Linux ABI.
	sigFrameReservedSize = 4096

	// ucStackOffset is the offset of uc_stack in struct ucontext, after
	// uc_flags and uc_link.
	ucStackOffset = 16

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
)

// MissingInstructionTranslation does not apply the x86 non-present
// instruction fetch resolution rule to ARM64.
func (HardwareFault) MissingInstructionTranslation() bool { return false }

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
// record of a signal frame into state. The caller has validated the FPSIMD
// record; the check here only defends against a short state.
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
func (c *Context64) SignalSetup(st *Stack, act *linux.SigAction, info *linux.SignalInfo, alt *linux.SignalStack, sigset linux.SignalSet, featureSet cpuid.FeatureSet) error {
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
	uc.MContext.FaultAddr = c.fault.Address
	c.fpStateToSignalFrame(&uc.MContext.Fpsimd64)

	trailer := signalFrameTrailer(c.fault.Syndrome, c.fault.Valid && c.fault.Syndrome != 0)

	const frameRecordSize = 16

	// Reserve the full ABI frame, including the unused reserved suffix.
	frameSize := uc.SizeBytes() - fpsimdContextSize + sigFrameReservedSize + 128
	if sp < hostarch.Addr(frameSize+frameRecordSize) {
		return unix.EFAULT
	}
	frameEnd := (sp - frameRecordSize) &^ hostarch.Addr(15)
	frameBottom := (frameEnd - hostarch.Addr(frameSize)) &^ hostarch.Addr(15)

	onAltStack := sp >= hostarch.Addr(alt.Addr) && sp <= alt.Top()

	// A handler's SP must stay above the altstack base so nested delivery
	// recognizes the active stack instead of reusing its top.
	if alt.IsEnabled() && (act.Flags&linux.SA_ONSTACK != 0 || onAltStack) && (!alt.Contains(frameBottom) || sp > alt.Top()) {
		return unix.EFAULT
	}

	var frameRecord [frameRecordSize]byte
	binary.LittleEndian.PutUint64(frameRecord[0:], c.Regs.Regs[29])
	binary.LittleEndian.PutUint64(frameRecord[8:], c.Regs.Regs[30])
	st.Bottom = frameEnd + frameRecordSize
	if _, err := st.CopyOutBytes(StackBottomMagic, frameRecord[:]); err != nil {
		return err
	}

	st.Bottom = frameBottom + hostarch.Addr(uc.SizeBytes()+len(trailer)+128)

	// Adjust the code.
	info.FixSignalCodeForUser()

	// Set up the stack frame in Linux order: the siginfo at SP and the
	// ucontext at SP+128, with the trailer continuing the reserved area
	// after the ucontext.
	if _, err := st.CopyOutBytes(StackBottomMagic, trailer[:]); err != nil {
		return err
	}
	if _, err := uc.CopyOut(st, StackBottomMagic); err != nil {
		return err
	}
	ucAddr := st.Bottom
	if _, err := info.CopyOut(st, StackBottomMagic); err != nil {
		return err
	}
	infoAddr := st.Bottom

	// Set up registers.
	c.Regs.Sp = uint64(st.Bottom)
	c.Regs.Pc = act.Handler
	c.Regs.Regs[0] = uint64(info.Signo)
	c.Regs.Regs[1] = uint64(infoAddr)
	c.Regs.Regs[2] = uint64(ucAddr)
	c.Regs.Regs[29] = uint64(frameEnd)
	c.Regs.Regs[30] = act.Restorer

	// The frame itself carries the interrupted floating point state for
	// sigreturn, so nothing is retained when a handler exits without
	// sigreturn.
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

// readFPSIMDRecords reads only the populated records within the ABI bound.
// st.Bottom points to the start of sigcontext.__reserved.
func readFPSIMDRecords(st *Stack, frame hostarch.Addr, fpsimd *FpsimdContext) error {
	start := st.Bottom
	var hdr aarch64Ctx
	limit := sigFrameReservedSize
	var seenFPSIMD, seenExtra bool
	for off := 0; off <= limit-hdr.SizeBytes(); {
		addr := start + hostarch.Addr(off)
		st.Bottom = addr
		if _, err := hdr.CopyIn(st, StackBottomMagic); err != nil {
			return err
		}
		size := int(hdr.Size)
		if size > limit-off || size%16 != 0 {
			return unix.EFAULT
		}
		switch hdr.Magic {
		case 0:
			if hdr.Size != 0 || !seenFPSIMD {
				return unix.EFAULT
			}
			return nil
		case fpsimdMagic:
			if seenFPSIMD || hdr.Size != fpsimdContextSize {
				return unix.EFAULT
			}
			seenFPSIMD = true
			st.Bottom = addr
			if _, err := fpsimd.CopyIn(st, StackBottomMagic); err != nil {
				return err
			}
		case esrMagic:
			// Linux ignores ESR payloads, including repeated records.
			if size == 0 {
				return unix.EFAULT
			}
		case extraMagic:
			var extra extraContext
			if seenExtra || size < extra.SizeBytes() || size+16 > limit-off {
				return unix.EFAULT
			}
			seenExtra = true
			st.Bottom = addr
			if _, err := extra.CopyIn(st, StackBottomMagic); err != nil {
				return err
			}
			// Extra records immediately follow a padded end marker in
			// __reserved. Never follow a user-chosen pointer.
			st.Bottom = addr + hostarch.Addr(size)
			var end aarch64Ctx
			if _, err := end.CopyIn(st, StackBottomMagic); err != nil {
				return err
			}
			off += size + 16
			data := start + hostarch.Addr(off)
			if end != (aarch64Ctx{}) || extra.Data != uint64(data) || extra.Size%16 != 0 {
				return unix.EFAULT
			}
			limit = off + int(extra.Size)
			if int(start-frame)+limit > sigFrameMaxSize || hostarch.UntaggedUserAddr(start)+hostarch.Addr(limit) > maxAddr64 {
				return unix.EFAULT
			}
			continue
		default:
			return unix.EFAULT
		}
		off += size
	}
	return unix.EFAULT
}

// SignalRestore implements Context.SignalRestore.
func (c *Context64) SignalRestore(st *Stack, rt bool, featureSet cpuid.FeatureSet, restoreMask func(linux.SignalSet)) (linux.SignalStack, error) {
	frame := st.Bottom
	if frame&15 != 0 || hostarch.UntaggedUserAddr(frame) >= maxAddr64 {
		return linux.SignalStack{}, unix.EFAULT
	}

	// Restore the signal mask and the general registers before the
	// records, each if it is readable. A bad record raises SIGSEGV with
	// them.
	var uc UContext64
	ucAddr := frame + hostarch.Addr((*linux.SignalInfo)(nil).SizeBytes())
	stackAddr := ucAddr + ucStackOffset
	st.Bottom = stackAddr + hostarch.Addr(uc.Stack.SizeBytes())
	_, maskErr := uc.Sigset.CopyIn(st, StackBottomMagic)
	if maskErr == nil {
		restoreMask(uc.Sigset)
	}

	mcontext := ucAddr + hostarch.Addr(uc.SizeBytes()-uc.MContext.SizeBytes())
	st.Bottom = mcontext
	_, regsErr := uc.MContext.CopyInN(st, StackBottomMagic, uc.MContext.SizeBytes()-fpsimdContextSize)
	if regsErr != nil {
		// Restore each register that is readable on its own, so that an
		// inaccessible page in the frame loses only the registers on it.
		addr := mcontext + 8 // The registers follow FaultAddr.
		for i := range uc.MContext.Regs {
			uc.MContext.Regs[i] = copyInRegister(st, &addr)
		}
		uc.MContext.Sp = copyInRegister(st, &addr)
		uc.MContext.Pc = copyInRegister(st, &addr)
		uc.MContext.Pstate = copyInRegister(st, &addr)
	}
	c.Regs.Regs = uc.MContext.Regs
	c.Regs.Pc = uc.MContext.Pc
	c.Regs.Sp = uc.MContext.Sp
	c.Regs.Pstate = uc.MContext.Pstate
	if !c.Regs.validRegs() {
		return linux.SignalStack{}, unix.EFAULT
	}
	if regsErr != nil {
		return linux.SignalStack{}, regsErr
	}
	if maskErr != nil {
		return linux.SignalStack{}, maskErr
	}

	if err := readFPSIMDRecords(st, frame, &uc.MContext.Fpsimd64); err != nil {
		return linux.SignalStack{}, err
	}
	fpStateFromSignalFrame(c.fpState, &uc.MContext.Fpsimd64)

	st.Bottom = stackAddr
	if _, err := uc.Stack.CopyIn(st, StackBottomMagic); err != nil {
		return linux.SignalStack{}, err
	}
	return uc.Stack, nil
}

// copyInRegister returns the register saved at *addr and advances *addr past
// it. As on Linux, an unreadable register is restored as zero.
func copyInRegister(st *Stack, addr *hostarch.Addr) uint64 {
	var reg [8]byte
	st.Bottom = *addr
	*addr += hostarch.Addr(len(reg))
	if _, err := st.CopyInBytes(StackBottomMagic, reg[:]); err != nil {
		return 0
	}
	return binary.LittleEndian.Uint64(reg[:])
}
