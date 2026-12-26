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

package stack

import (
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/socket"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestConcurrentReadiness(t *testing.T) {
	// Include a high bit to catch truncation of the full-width cache.
	const common = waiter.EventErr | waiter.EventHUp | waiter.EventMask(1<<40)
	const initial = waiter.EventIn | waiter.EventOut | common
	var s socketOperations
	s.eventInfo.Ready.Store(uint64(initial))

	// Each caller consumes a different I/O bit, so neither needs to query C.
	masks := [...]waiter.EventMask{waiter.EventIn | common, waiter.EventOut | common}
	var got [len(masks)]waiter.EventMask
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, mask := range masks {
		wg.Go(func() {
			<-start
			got[i] = s.Readiness(mask)
		})
	}
	close(start)
	wg.Wait()
	for i, mask := range masks {
		if got[i] != mask {
			t.Errorf("Readiness(%#x) = %#x, want %#x", mask, got[i], mask)
		}
	}
	if got := s.eventInfo.Ready.Load(); got != uint64(common) {
		t.Errorf("cached readiness = %#x, want %#x", got, common)
	}
}

// The plugin calls panic without a plugin, so this also checks that nothing
// reaches it.
func TestUDPSegmentIsRefused(t *testing.T) {
	var s socketOperations
	if err := s.SetSockOpt(nil, linux.SOL_UDP, linux.UDP_SEGMENT, make([]byte, 4)); err != syserr.ErrProtocolNotAvailable {
		t.Errorf("got SetSockOpt(...) = %v, want %v", err, syserr.ErrProtocolNotAvailable)
	}
	if _, err := s.GetSockOpt(nil, linux.SOL_UDP, linux.UDP_SEGMENT, 0, 4); err != syserr.ErrProtocolNotAvailable {
		t.Errorf("got GetSockOpt(...) = %v, want %v", err, syserr.ErrProtocolNotAvailable)
	}
	cms := socket.ControlMessages{IP: socket.IPControlMessages{HasGSOSize: true, GSOSize: 600}}
	if _, err := s.SendMsg(nil, usermem.BytesIOSequence(make([]byte, 1200)), nil, 0, false, ktime.Time{}, cms); err != syserr.ErrInvalidArgument {
		t.Errorf("got SendMsg(...) = %v, want %v", err, syserr.ErrInvalidArgument)
	}
}
