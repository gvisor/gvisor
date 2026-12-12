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

//go:build amd64
// +build amd64

package usertrap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/usermem"
)

var (
	errNoTable  = errors.New("the trap table is not mapped")
	errNoFrames = errors.New("the site has no frames")
)

// pinnedSiteMM is a memoryManager whose whole address space holds the frames
// of one patch site.
type pinnedSiteMM struct {
	usermem.IO
	blocks []safemem.Block
	// pinErr makes WithPinnedMappings drop the frames and fail, as a pin does
	// when the application unmapped the site after it was validated.
	pinErr error
	pins   int
	addr   hostarch.Addr
	length int
}

func (*pinnedSiteMM) MMap(context.Context, memmap.MMapOpts) (hostarch.Addr, error) {
	return 0, nil
}

func (*pinnedSiteMM) FindVMAByName(hostarch.AddrRange, string) (hostarch.Addr, uint64, error) {
	return 0, 0, errNoTable
}

// CopyIn implements usermem.IO.CopyIn. It reads the frames at any address, and
// fails once they are gone.
func (m *pinnedSiteMM) CopyIn(_ context.Context, _ hostarch.Addr, dst []byte, _ usermem.IOOpts) (int, error) {
	n, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(dst)), safemem.BlockSeqFromSlice(m.blocks))
	if err == nil && n < uint64(len(dst)) {
		return int(n), errNoFrames
	}
	return int(n), err
}

func (m *pinnedSiteMM) WithPinnedMappings(_ context.Context, addr hostarch.Addr, length int, f func(safemem.BlockSeq) error) error {
	m.pins++
	m.addr = addr
	m.length = length
	if m.pinErr != nil {
		m.blocks = nil
		return m.pinErr
	}
	return f(safemem.BlockSeqFromSlice(m.blocks))
}

// readOnlyFrame returns a frame that holds code, reads correctly and faults on
// every store through safemem.
func readOnlyFrame(t *testing.T, code []byte) safemem.Block {
	t.Helper()
	page, err := unix.Mmap(-1, 0, hostarch.PageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatalf("Mmap: %v", err)
	}
	t.Cleanup(func() { unix.Munmap(page) })
	copy(page, code)
	if err := unix.Mprotect(page, unix.PROT_READ); err != nil {
		t.Fatalf("Mprotect: %v", err)
	}
	return safemem.BlockFromUnsafeSlice(page[:len(code)])
}

func jumpTargetCode(trapAddr uint32) [jmpInstLen]uint8 {
	var code [jmpInstLen]uint8
	copy(code[:jmpInstOpcodeLen], jmpInst[:jmpInstOpcodeLen])
	binary.LittleEndian.PutUint32(code[jmpInstOpcodeLen:], trapAddr)
	return code
}

func TestPatchSyscallSiteWritesJumpAcrossSplitBlocksInOnePin(t *testing.T) {
	const (
		sysno     = 39 // getpid
		siteAddr  = uintptr(0x401ffd)
		trapEntry = uint32(0x60050)
	)
	orig := origSyscallCode(sysno)
	frameA := bytes.Clone(orig[:3])
	frameB := bytes.Clone(orig[3:])
	mm := &pinnedSiteMM{
		blocks: []safemem.Block{
			safemem.BlockFromSafeSlice(frameA),
			safemem.BlockFromSafeSlice(frameB),
		},
	}
	want := jumpTargetCode(trapEntry)

	applied, err := patchSyscallSite(context.Background(), mm, siteAddr, sysno, want)
	if err != nil {
		t.Fatalf("patchSyscallSite: %v", err)
	}
	if !applied {
		t.Fatal("patchSyscallSite = false, want true")
	}
	if mm.pins != 1 || mm.addr != hostarch.Addr(siteAddr) || mm.length != jmpInstLen {
		t.Fatalf("pin call = (count=%d, addr=%#x, len=%d), want (1, %#x, %d)", mm.pins, mm.addr, mm.length, siteAddr, jmpInstLen)
	}
	got := append(bytes.Clone(frameA), frameB...)
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("patched bytes = % x, want % x", got, want)
	}
	if !isPatchedWith(got, hostarch.Addr(trapEntry)) {
		t.Fatalf("isPatchedWith(% x, %#x) = false, want true", got, trapEntry)
	}
}

func TestPatchSyscallSiteSkipsModifiedSiteWithoutWriting(t *testing.T) {
	const (
		expectedSysno = 39
		otherSysno    = 60
		siteAddr      = uintptr(0x402000)
	)
	modified := origSyscallCode(otherSysno)
	backing := bytes.Clone(modified[:])
	mm := &pinnedSiteMM{
		blocks: []safemem.Block{safemem.BlockFromSafeSlice(backing)},
	}

	applied, err := patchSyscallSite(context.Background(), mm, siteAddr, expectedSysno, jumpTargetCode(0x60050))
	if err != nil {
		t.Fatalf("patchSyscallSite: %v", err)
	}
	if applied {
		t.Fatal("patchSyscallSite = true on mismatched syscall site, want false")
	}
	if !bytes.Equal(backing, modified[:]) {
		t.Fatalf("backing bytes changed to % x, want untouched % x", backing, modified)
	}
}

func TestUnpatchSyscallSiteRestoresOriginalCodeAndPropagatesPinError(t *testing.T) {
	const (
		sysno     = 1
		siteAddr  = hostarch.Addr(0x403ffc)
		trapEntry = hostarch.Addr(0x600a0)
	)
	patched := jumpTargetCode(uint32(trapEntry))
	frameA := bytes.Clone(patched[:4])
	frameB := bytes.Clone(patched[4:])
	mm := &pinnedSiteMM{
		blocks: []safemem.Block{
			safemem.BlockFromSafeSlice(frameA),
			safemem.BlockFromSafeSlice(frameB),
		},
	}
	want := origSyscallCode(sysno)

	if _, err := unpatchSyscallSite(context.Background(), mm, siteAddr, trapEntry, want); err != nil {
		t.Fatalf("unpatchSyscallSite: %v", err)
	}
	if mm.pins != 1 {
		t.Fatalf("WithPinnedMappings count = %d, want 1", mm.pins)
	}
	got := append(bytes.Clone(frameA), frameB...)
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("unpatched bytes = % x, want % x", got, want)
	}

	reused := jumpTargetCode(0x60140)
	reusedBacking := bytes.Clone(reused[:])
	reusedMM := &pinnedSiteMM{
		blocks: []safemem.Block{safemem.BlockFromSafeSlice(reusedBacking)},
	}
	if _, err := unpatchSyscallSite(context.Background(), reusedMM, siteAddr, trapEntry, want); err != nil {
		t.Fatalf("unpatchSyscallSite on reused site: %v", err)
	}
	if !bytes.Equal(reusedBacking, reused[:]) {
		t.Fatalf("reused site mutated to % x, want untouched % x", reusedBacking, reused)
	}

	errPin := errors.New("unmapped page")
	failMM := &pinnedSiteMM{pinErr: errPin}
	if written, err := unpatchSyscallSite(context.Background(), failMM, siteAddr, trapEntry, want); !errors.Is(err, errPin) || written {
		t.Fatalf("unpatchSyscallSite = (written %t, %v), want (false, %v)", written, err, errPin)
	}
}

// TestUnpatchSyscallsFailsAfterAStoreReachedTheSite tests that a failed
// unpatch returns an error and leaves patching enabled once one of its stores
// reached the site, because the site then holds a damaged instruction. A site
// that no store reached is skipped only if it became unreadable.
func TestUnpatchSyscallsFailsAfterAStoreReachedTheSite(t *testing.T) {
	const (
		sysno     = 39 // getpid
		siteAddr  = hostarch.Addr(0x404000)
		trapEntry = hostarch.Addr(0x600b0)
	)
	orig := origSyscallCode(sysno)
	patched := jumpTargetCode(uint32(trapEntry))
	// The marker and the first three restored bytes reach the writable frame.
	// The rest of the second store faults on the read-only frame.
	damaged := append([]byte{faultInst[0]}, orig[1:4]...)
	damaged = append(damaged, patched[4:]...)

	for _, test := range []struct {
		name     string
		mm       func(t *testing.T) *pinnedSiteMM
		wantErr  bool
		wantSite []byte // nil if the site must be unreadable afterwards
	}{
		{
			name: "second store faults after the marker reached the site",
			mm: func(t *testing.T) *pinnedSiteMM {
				return &pinnedSiteMM{blocks: []safemem.Block{
					safemem.BlockFromSafeSlice(bytes.Clone(patched[:4])),
					readOnlyFrame(t, patched[4:]),
				}}
			},
			wantErr:  true,
			wantSite: damaged,
		},
		{
			name: "site unmapped after validation",
			mm: func(*testing.T) *pinnedSiteMM {
				return &pinnedSiteMM{
					blocks: []safemem.Block{safemem.BlockFromSafeSlice(bytes.Clone(patched[:]))},
					pinErr: errNoFrames,
				}
			},
		},
		{
			name: "intact site rejects the marker",
			mm: func(t *testing.T) *pinnedSiteMM {
				return &pinnedSiteMM{blocks: []safemem.Block{readOnlyFrame(t, patched[:])}}
			},
			wantErr:  true,
			wantSite: patched[:],
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			mm := test.mm(t)
			s := New(false /* disabled */)
			s.patches[siteAddr] = syscallPatch{sysno: sysno, trapAddr: trapEntry}

			err := s.UnpatchSyscalls(context.Background(), mm)
			if (err != nil) != test.wantErr {
				t.Errorf("UnpatchSyscalls = %v, want error %t", err, test.wantErr)
			}
			if disabled := s.Disabled(); disabled != !test.wantErr {
				t.Errorf("Disabled() = %t after UnpatchSyscalls, want %t", disabled, !test.wantErr)
			}

			got := make([]byte, jmpInstLen)
			_, readErr := mm.CopyIn(context.Background(), siteAddr, got, usermem.IOOpts{})
			if test.wantSite == nil {
				if readErr == nil {
					t.Errorf("the site reads as % x after it was unmapped, want an error", got)
				}
				return
			}
			if readErr != nil {
				t.Fatalf("reading the site after UnpatchSyscalls: %v", readErr)
			}
			if !bytes.Equal(got, test.wantSite) {
				t.Errorf("the site holds % x after UnpatchSyscalls, want % x", got, test.wantSite)
			}
		})
	}
}
