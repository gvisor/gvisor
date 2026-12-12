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

package tundev

import (
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/tcpip/link/tun"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/usermem"
)

// TestZeroLengthWrite checks which framing modes count an empty write as a receive drop.
func TestZeroLengthWrite(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags tun.Flags
		drops uint64
	}{
		{"tun_no_pi", tun.Flags{TUN: true, NoPacketInfo: true}, 1},
		{"tun_pi", tun.Flags{TUN: true}, 0},
		{"tap_no_pi", tun.Flags{TAP: true, NoPacketInfo: true}, 0},
		{"tap_pi", tun.Flags{TAP: true}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s := stack.New(stack.Options{})
			defer s.Destroy()
			var fd tunFD
			if err := fd.device.SetIff(ctx, s, tc.name, tc.flags); err != nil {
				t.Fatalf("SetIff: %v", err)
			}
			defer fd.Release(ctx)
			if n, err := fd.Write(ctx, usermem.IOSequence{}, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("empty write = (%d, %v), want (0, EINVAL)", n, err)
			}
			if got := s.NICInfo()[1]; got.RxPackets != 0 || got.RxBytes != 0 || got.RxDropped != tc.drops {
				t.Errorf("RX = %d packets/%d bytes/%d drops, want 0/0/%d", got.RxPackets, got.RxBytes, got.RxDropped, tc.drops)
			}
		})
	}
}
