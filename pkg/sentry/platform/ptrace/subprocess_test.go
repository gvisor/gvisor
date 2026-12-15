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

package ptrace

import (
	"testing"
	"testing/synctest"

	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sync"
)

type faultAccountingContext struct {
	pkgcontext.Context
	starts, finishes int
}

func (c *faultAccountingContext) PlatformFaultStart()  { c.starts++ }
func (c *faultAccountingContext) PlatformFaultFinish() { c.finishes++ }

func TestGuestEntryAccounting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &subprocess{running: make(map[*thread]struct{})}
		s.faultCond = sync.NewCond(&s.faultMu)
		ctx := &faultAccountingContext{Context: pkgcontext.Background()}
		var owner, peer thread
		s.enterGuest(ctx, &owner)
		if ctx.starts != 0 || ctx.finishes != 0 {
			t.Errorf("uncontended entry: starts = %d, finishes = %d, want 0, 0", ctx.starts, ctx.finishes)
		}
		s.beginFaultCapture(&owner)
		go s.enterGuest(ctx, &peer)
		synctest.Wait()
		if ctx.starts != 1 || ctx.finishes != 0 {
			t.Errorf("entry blocked by capture: starts = %d, finishes = %d, want 1, 0", ctx.starts, ctx.finishes)
		}
		s.faultCond.Broadcast()
		synctest.Wait()
		if ctx.starts != 1 || ctx.finishes != 0 {
			t.Errorf("entry blocked by capture: starts = %d, finishes = %d, want 1, 0", ctx.starts, ctx.finishes)
		}
		s.finishFaultCapture()
		synctest.Wait()
		if ctx.starts != 1 || ctx.finishes != 1 {
			t.Errorf("entry after capture: starts = %d, finishes = %d, want 1, 1", ctx.starts, ctx.finishes)
		}
		s.leaveGuest(&peer)
	})
}
