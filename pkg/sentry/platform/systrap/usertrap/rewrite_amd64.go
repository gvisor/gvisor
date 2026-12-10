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
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
)

// siteWrite describes one step of a syscall patch or unpatch within the
// jmpInstLen bytes of a patch site.
type siteWrite struct {
	off  int
	data []byte
}

// rewriteSite writes each step in order to the frames that back addr.
// WithPinnedMappings blocks concurrent unmap or remap calls until all steps
// finish. That lock prevents split writes across old and new frames.
// rewriteSite first reads the bytes at addr and passes them to allow. If allow
// returns false, it returns false without modifying memory. matched reports
// whether the bytes passed allow. written reports
// whether a step stored bytes at addr. An error with written set leaves a
// damaged instruction at addr, because the steps after the failing one did not
// run.
func rewriteSite(ctx context.Context, mm memoryManager, addr hostarch.Addr, allow func([jmpInstLen]uint8) bool, writes ...siteWrite) (matched, written bool, err error) {
	err = mm.WithPinnedMappings(ctx, addr, jmpInstLen, func(ims safemem.BlockSeq) error {
		var current [jmpInstLen]uint8
		if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(current[:])), ims); err != nil {
			return err
		}
		if !allow(current) {
			matched = false
			return nil
		}
		matched = true
		for _, w := range writes {
			n, err := safemem.CopySeq(ims.DropFirst(w.off), safemem.BlockSeqOf(safemem.BlockFromSafeSlice(w.data)))
			written = written || n > 0
			if err != nil {
				return err
			}
		}
		return nil
	})
	return matched, written, err
}

// patchSyscallSite writes newCode over a verified syscall sequence at patchAddr
// in one pinned pass. It writes 0x06 at faultInstOffset, then bytes 1..6, and
// last byte 0.
func patchSyscallSite(ctx context.Context, mm memoryManager, patchAddr uintptr, sysno uintptr, newCode [jmpInstLen]uint8) (bool, error) {
	prev := origSyscallCode(uint32(sysno))
	applied, _, err := rewriteSite(ctx, mm, hostarch.Addr(patchAddr), func(cur [jmpInstLen]uint8) bool {
		return cur == prev
	},
		siteWrite{off: int(faultInstOffset), data: faultInst[:]},
		siteWrite{off: 1, data: newCode[1:]},
		siteWrite{off: 0, data: newCode[0:1]})
	if err == nil && !applied {
		ctx.Debugf("The code at %x changed before the patch, skip it", patchAddr)
	}
	return applied, err
}

// unpatchSyscallSite restores origCode at patchAddr in one pinned pass when the
// pinned bytes still jump to trapAddr. It writes 0x06 at offset 0, then bytes
// 1..6, and last byte 0. written reports whether a step stored bytes at
// patchAddr.
func unpatchSyscallSite(ctx context.Context, mm memoryManager, patchAddr, trapAddr hostarch.Addr, origCode [jmpInstLen]uint8) (written bool, err error) {
	_, written, err = rewriteSite(ctx, mm, patchAddr, func(cur [jmpInstLen]uint8) bool {
		return isPatchedWith(cur[:], trapAddr)
	},
		siteWrite{off: 0, data: faultInst[:]},
		siteWrite{off: 1, data: origCode[1:]},
		siteWrite{off: 0, data: origCode[0:1]})
	return written, err
}
