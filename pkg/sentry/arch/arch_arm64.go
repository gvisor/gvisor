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
	"fmt"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
	"gvisor.dev/gvisor/pkg/sentry/limits"
)

// Host specifies the host architecture.
const Host = ARM64

type addressSpaceLayout struct {
	taskSize                hostarch.Addr
	mapWindow               hostarch.Addr
	maxMmapRand             hostarch.Addr
	minMmapRand             hostarch.Addr
	maxStackRand            hostarch.Addr
	preferredTopDownBaseMin hostarch.Addr
	pieLoadAddr             hostarch.Addr
}

var activeAddressSpaceLayout = layoutForTaskSize(1<<48, hostarch.PageSize)

func layoutForTaskSize(nativeTaskSize, pageSize uintptr) addressSpaceLayout {
	taskSize := GuestTaskSize(nativeTaskSize, pageSize)
	page := hostarch.Addr(pageSize)
	layout := addressSpaceLayout{
		taskSize:     hostarch.Addr(taskSize),
		mapWindow:    hostarch.Addr(taskSize),
		maxMmapRand:  (1 << 28) * page,
		minMmapRand:  1 << 30,
		maxStackRand: 0x3ffff * page,
	}
	pieWindow := layout.taskSize
	if pageSize == 16<<10 {
		// 16 KiB uses the STACK_RND_MASK in Linux arch/arm64/include/asm/elf.h.
		layout.maxStackRand = (0x3ffff >> 2) * page
		layout.maxMmapRand = (1 << 31) * page
	}
	switch taskSize {
	case 1 << 36:
		layout.maxMmapRand = (1 << 19) * page
	case 1 << 39:
		layout.maxMmapRand = (1 << 24) * page
		layout.minMmapRand = (1 << 18) * page
		layout.preferredTopDownBaseMin = 0x5800000000 + (16 << 30)
	case 1 << 47:
		layout.maxMmapRand = (1 << 30) * page
	case 1 << 48:
		layout.preferredTopDownBaseMin = 0xfc8000000000 + (128 << 30)
	case 1 << 52:
		layout.preferredTopDownBaseMin = 0x7e80000000000 + (128 << 30)
		// Linux uses DEFAULT_MAP_WINDOW_64 for ELF_ET_DYN_BASE unless
		// CONFIG_ARM64_FORCE_52BIT is enabled.
		pieWindow = 1 << 48
		if pageSize == 16<<10 {
			layout.mapWindow = 1 << 47
			pieWindow = layout.mapWindow
		}
	default:
		panic(fmt.Sprintf("unsupported ARM64 task size: %#x", taskSize))
	}
	layout.pieLoadAddr = pieWindow / 3 * 2
	return layout
}

var (
	// CPUIDInstruction doesn't exist on ARM64.
	CPUIDInstruction = []byte{}
)

// ConfigureAddressSpace sets the ARM64 guest layout for the platform's task
// size. Call it during platform initialization, before creating contexts.
func ConfigureAddressSpace(taskSize uintptr) {
	activeAddressSpaceLayout = layoutForTaskSize(taskSize, hostarch.PageSize)
}

// Context64 represents an ARM64 context.
//
// +stateify savable
type Context64 struct {
	State
	sigFPState []fpu.State // fpstate to be restored on sigreturn.
}

// Arch implements Context.Arch.
func (c *Context64) Arch() Arch {
	return ARM64
}

func (c *Context64) copySigFPState() []fpu.State {
	var sigfps []fpu.State
	for _, s := range c.sigFPState {
		sigfps = append(sigfps, s.Fork())
	}
	return sigfps
}

// Fork returns an exact copy of this context.
func (c *Context64) Fork() *Context64 {
	return &Context64{
		State:      c.State.Fork(),
		sigFPState: c.copySigFPState(),
	}
}

// General purpose registers usage on Arm64:
// R0...R7: parameter/result registers.
// R8: indirect result location register.
// R9...R15: temporary registers.
// R16: the first intra-procedure-call scratch register.
// R17: the second intra-procedure-call scratch register.
// R18: the platform register.
// R19...R28: callee-saved registers.
// R29: the frame pointer.
// R30: the link register.

// Return returns the current syscall return value.
func (c *Context64) Return() uintptr {
	return uintptr(c.Regs.Regs[0])
}

// SetReturn sets the syscall return value.
func (c *Context64) SetReturn(value uintptr) {
	c.Regs.Regs[0] = uint64(value)
}

// IP returns the current instruction pointer.
func (c *Context64) IP() uintptr {
	return uintptr(c.Regs.Pc)
}

// SetIP sets the current instruction pointer.
func (c *Context64) SetIP(value uintptr) {
	c.Regs.Pc = uint64(value)
}

// Stack returns the current stack pointer.
func (c *Context64) Stack() uintptr {
	return uintptr(c.Regs.Sp)
}

// SetStack sets the current stack pointer.
func (c *Context64) SetStack(value uintptr) {
	c.Regs.Sp = uint64(value)
}

// FramePointer returns the current frame pointer.
func (c *Context64) FramePointer() uintptr {
	return uintptr(c.Regs.Regs[29])
}

// TLS returns the current TLS pointer.
func (c *Context64) TLS() uintptr {
	return uintptr(c.Regs.TPIDR_EL0)
}

// SetTLS sets the current TLS pointer.
// ARM64 does not validate the TLS pointer.
func (c *Context64) SetTLS(value uintptr) bool {
	c.Regs.TPIDR_EL0 = uint64(value)
	return true
}

// GS returns the current GS pointer.
func (c *Context64) GS() uintptr {
	return 0
}

// SetGS sets the current GS pointer. Returns false if value is invalid.
func (c *Context64) SetGS(value uintptr) bool {
	return false
}

// SetOldRSeqInterruptedIP implements Context.SetOldRSeqInterruptedIP.
func (c *Context64) SetOldRSeqInterruptedIP(value uintptr) {
	c.Regs.Regs[3] = uint64(value)
}

// Native returns the native type for the given val.
func (c *Context64) Native(val uintptr) marshal.Marshallable {
	v := primitive.Uint64(val)
	return &v
}

// Value returns the generic val for the given native type.
func (c *Context64) Value(val marshal.Marshallable) uintptr {
	return uintptr(*val.(*primitive.Uint64))
}

// Width returns the byte width of this architecture.
func (c *Context64) Width() uint {
	return 8
}

// mmapRand returns a random adjustment for randomizing an mmap layout.
func mmapRand(max uint64) hostarch.Addr {
	if max == 0 {
		return 0
	}
	return hostarch.Addr(rand.Int63n(int64(max))).RoundDown()
}

func (l *MmapLayout) DefaultMapWindow() hostarch.Addr {
	return min(l.MaxAddr, activeAddressSpaceLayout.mapWindow)
}

// NewMmapLayout implements Context.NewMmapLayout consistently with Linux.
func (c *Context64) NewMmapLayout(min, max hostarch.Addr, r *limits.LimitSet) (MmapLayout, error) {
	return activeAddressSpaceLayout.newMmapLayout(min, max, r)
}

func (a addressSpaceLayout) newMmapLayout(minAddr, maxAddr hostarch.Addr, r *limits.LimitSet) (MmapLayout, error) {
	minAddr, ok := minAddr.RoundUp()
	if !ok {
		return MmapLayout{}, unix.EINVAL
	}
	maxUserAddr := min(maxAddr, a.taskSize).RoundDown()
	maxAddr = min(maxUserAddr, a.mapWindow)

	if minAddr > maxAddr {
		return MmapLayout{}, unix.EINVAL
	}

	stackSize := r.Get(limits.Stack)

	// MAX_GAP in Linux.
	maxGap := (maxAddr / 6) * 5
	gap := hostarch.Addr(stackSize.Cur)
	if minGap := (128 << 20) + a.maxStackRand; gap < minGap {
		gap = minGap
	}
	if gap > maxGap {
		gap = maxGap
	}
	defaultDir := MmapTopDown
	if stackSize.Cur == limits.Infinity {
		defaultDir = MmapBottomUp
	}

	topDownBase := maxAddr - gap
	if topDownBase < minAddr {
		return MmapLayout{}, unix.EINVAL
	}
	bottomUpBase := max(minAddr, (maxAddr / 3).RoundDown())
	maxRand := min(a.maxMmapRand, topDownBase-minAddr, maxAddr-bottomUpBase)
	topDownMin := topDownBase - maxRand
	if topDownMin < a.preferredTopDownBaseMin {
		// Keep TopDownBase above the platform's preferred minimum when possible.
		maxAdjust := maxRand - min(maxRand, a.minMmapRand)
		needAdjust := a.preferredTopDownBaseMin - topDownMin
		if needAdjust <= maxAdjust {
			maxRand -= needAdjust
		}
	}

	rnd := mmapRand(uint64(maxRand))
	l := MmapLayout{
		MinAddr: minAddr,
		MaxAddr: maxUserAddr,
		// TASK_UNMAPPED_BASE in Linux.
		BottomUpBase:     bottomUpBase + rnd,
		TopDownBase:      (topDownBase - rnd).RoundDown(),
		DefaultDirection: defaultDir,
		MaxStackRand:     uint64(a.maxStackRand),
	}

	// Final sanity check on the layout.
	if !l.Valid() {
		panic(fmt.Sprintf("Invalid MmapLayout: %+v", l))
	}

	return l, nil
}

// PIELoadAddress implements Context.PIELoadAddress.
func (c *Context64) PIELoadAddress(l MmapLayout) hostarch.Addr {
	return activeAddressSpaceLayout.pieLoadAddress(l)
}

func (a addressSpaceLayout) pieLoadAddress(l MmapLayout) hostarch.Addr {
	base := a.pieLoadAddr
	preferredEnd, ok := base.AddLength(uint64(a.maxMmapRand))
	if !ok {
		panic(fmt.Sprintf("preferredPIELoadAddr %#x too large", base))
	}

	if preferredEnd > l.MaxAddr {
		// Approximate Linux's PIE base within the platform's smaller limit.
		base = max(l.MinAddr, l.TopDownBase/3*2)
	}

	return base + mmapRand(uint64(min(a.maxMmapRand, l.MaxAddr-base)))
}

// PtracePeekUser implements Context.PtracePeekUser.
func (c *Context64) PtracePeekUser(addr uintptr) (marshal.Marshallable, error) {
	// TODO(gvisor.dev/issue/1239): Full ptrace supporting for Arm64.
	return c.Native(0), nil
}

// PtracePokeUser implements Context.PtracePokeUser.
func (c *Context64) PtracePokeUser(addr, data uintptr) error {
	// TODO(gvisor.dev/issue/1239): Full ptrace supporting for Arm64.
	return nil
}

// FloatingPointData returns the state of the floating-point unit.
func (c *Context64) FloatingPointData() *fpu.State {
	return &c.State.fpState
}
