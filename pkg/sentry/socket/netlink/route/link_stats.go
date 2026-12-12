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

package route

import (
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
)

func (p *Protocol) addNewLinkMessageWithStats(ms *nlmsg.MessageSet, idx int32, i inet.Interface) {
	m := ms.AddMessage(linux.NetlinkMessageHeader{
		Type: linux.RTM_NEWLINK,
	})
	writeLinkInfo(m, idx, i)

	if i.Stats != nil {
		var counters [len(inet.LinkStats{}) * 8]byte
		for j, count := range i.Stats {
			binary.NativeEndian.PutUint64(counters[j*8:], count)
		}
		m.PutAttr(linux.IFLA_STATS64, primitive.AsByteSlice(counters[:]))
		const legacyFields = 24
		var legacy [legacyFields * 4]byte
		for j, count := range i.Stats[:legacyFields] {
			binary.NativeEndian.PutUint32(legacy[j*4:], uint32(count))
		}
		m.PutAttr(linux.IFLA_STATS, primitive.AsByteSlice(legacy[:]))
	}
}
