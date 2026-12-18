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

package vfs

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// landlockNetLayers is a set of layers for each network right. Bit i of a
// field stands for layer i.
//
// +stateify savable
type landlockNetLayers struct {
	bindTCP    uint16
	connectTCP uint16
}

// add adds layer to the set of each right in access.
func (l *landlockNetLayers) add(layer uint, access uint64) {
	if access&linux.LANDLOCK_ACCESS_NET_BIND_TCP != 0 {
		l.bindTCP |= 1 << layer
	}
	if access&linux.LANDLOCK_ACCESS_NET_CONNECT_TCP != 0 {
		l.connectTCP |= 1 << layer
	}
}

// of returns the set of layers of access, which is a single network right.
func (l landlockNetLayers) of(access uint64) uint16 {
	switch access {
	case linux.LANDLOCK_ACCESS_NET_BIND_TCP:
		return l.bindTCP
	case linux.LANDLOCK_ACCESS_NET_CONNECT_TCP:
		return l.connectTCP
	default:
		panic("not a single Landlock network right")
	}
}

// HandlesNet returns true if any layer of d handles access, which is a single
// network right. A nil d handles none.
func (d *LandlockDomain) HandlesNet(access uint64) bool {
	return d != nil && d.handledNet.of(access) != 0
}

// CheckNetPort returns EACCES if d does not allow access, which is a single
// network right, on the TCP port, and nil otherwise. Every layer that handles
// access must have a rule granting it on port. A nil d allows all access.
func (d *LandlockDomain) CheckNetPort(port uint16, access uint64) error {
	if d == nil {
		return nil
	}
	if d.handledNet.of(access)&^d.netRules[port].of(access) != 0 {
		return linuxerr.EACCES
	}
	return nil
}
