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

package socket

import (
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// sockAddrInet6MinSize is the size of struct sockaddr_in6 without
// sin6_scope_id (SIN6_LEN_RFC2133), the shortest IPv6 address that Linux
// accepts.
const sockAddrInet6MinSize = 24

// CheckLandlockNet checks a bind or connect of s to the socket address addr
// against the Landlock domain of t. access is the network right that the
// operation needs, LANDLOCK_ACCESS_NET_BIND_TCP or
// LANDLOCK_ACCESS_NET_CONNECT_TCP. Only TCP sockets are restricted.
//
// Every path by which a task binds or connects a TCP socket must call
// CheckLandlockNet with the same copy of the address that it passes to the
// socket. The domain is that of the calling task, whichever task created s.
//
// The errors and their order follow current_check_access_socket() in Linux's
// security/landlock/net.c.
func CheckLandlockNet(t *kernel.Task, s Socket, addr []byte, access uint64) error {
	dom := vfs.LandlockDomainOf(t.Credentials())
	if !dom.HandlesNet(access) || !IsTCP(s) {
		return nil
	}
	if len(addr) < 2 {
		return linuxerr.EINVAL
	}
	bind := access == linux.LANDLOCK_ACCESS_NET_BIND_TCP
	sockFamily, _, _ := s.Type()
	family := int(hostarch.ByteOrder.Uint16(addr))
	switch family {
	case linux.AF_UNSPEC:
		if !bind {
			// This disconnects the socket.
			return nil
		}
		// Linux binds an IPv4 socket to INADDR_ANY if the family is
		// AF_UNSPEC, and so does the host for hostinet.
		if sockFamily == linux.AF_INET {
			if len(addr) < linux.SockAddrInetSize {
				return linuxerr.EINVAL
			}
			if binary.BigEndian.Uint32(addr[4:8]) != 0 {
				return linuxerr.EAFNOSUPPORT
			}
		} else {
			if len(addr) < sockAddrInet6MinSize {
				return linuxerr.EINVAL
			}
			return linuxerr.EAFNOSUPPORT
		}
	case linux.AF_INET:
		if len(addr) < linux.SockAddrInetSize {
			return linuxerr.EINVAL
		}
	case linux.AF_INET6:
		if len(addr) < sockAddrInet6MinSize {
			return linuxerr.EINVAL
		}
	default:
		// Fail closed, with the errors that Linux's TCP bind and connect give
		// after the hook, so that no socket implementation can take a port
		// from such an address.
		minLen := linux.SockAddrInetSize
		if sockFamily == linux.AF_INET6 {
			minLen = sockAddrInet6MinSize
		}
		if len(addr) < minLen {
			return linuxerr.EINVAL
		}
		return linuxerr.EAFNOSUPPORT
	}
	if family != linux.AF_UNSPEC && family != sockFamily {
		return linuxerr.EINVAL
	}
	// sin_port and sin6_port are in network byte order at the same offset.
	return dom.CheckNetPort(binary.BigEndian.Uint16(addr[2:4]), access)
}
