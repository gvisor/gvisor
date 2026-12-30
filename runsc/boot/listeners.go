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

package boot

import (
	"fmt"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/runsc/boot/listeners"
)

// listenerRetryInterval is the time between attempts to send the listeners to
// netgofer.
const listenerRetryInterval = time.Second

// startListenerUpdates tracks the listeners of n.Stack and sends them to
// netgofer on a copy of the socket fd. nic is the NIC that netgofer serves. The
// returned function stops the updates and closes the copy.
func (n *Network) startListenerUpdates(fd int, nic tcpip.NICID) (func(), error) {
	newFD, err := unix.Dup(fd)
	if err != nil {
		return nil, fmt.Errorf("failed to dup listeners FD: %w", err)
	}
	stopped := make(chan struct{})
	stop := sync.OnceFunc(func() {
		// This also interrupts a write that waits for netgofer.
		_ = unix.Shutdown(newFD, unix.SHUT_RDWR)
		close(stopped)
	})
	tracker := stack.NewListenerTracker()
	n.Stack.SetListenerTracker(tracker)
	limitLog := log.BasicRateLimitedLogger(time.Minute)
	sendLog := log.BasicRateLimitedLogger(time.Minute)
	go func() { // S/R-SAFE: only uses the tracker and a host socket.
		defer func() {
			// Until then, stop uses newFD.
			<-stopped
			_ = unix.Close(newFD)
		}()
		var retry <-chan time.Time
		for {
			select {
			case <-stopped:
				return
			case <-tracker.Changed():
			case <-retry:
			}
			retry = nil
			ls := externalListeners(tracker.Listeners(), nic)
			if len(ls) > listeners.Max {
				limitLog.Warningf("The sandbox has %d listeners, but only the oldest %d are reachable from outside", len(ls), listeners.Max)
			}
			switch err := sendListeners(newFD, ls); err {
			case nil:
			case unix.EPIPE:
				// netgofer or this sandbox is exiting.
				return
			default:
				sendLog.Warningf("Sending listeners to netgofer: %v", err)
				retry = time.After(listenerRetryInterval)
			}
		}
	}()
	return stop, nil
}

// externalListeners returns the listeners in ls that accept packets from nic.
func externalListeners(ls []stack.Listener, nic tcpip.NICID) []listeners.Listener {
	var out []listeners.Listener
	for _, l := range ls {
		if (l.NIC != 0 && l.NIC != nic) || l.Addr.IsLoopback() || l.Addr.IsMulticast() {
			continue
		}
		out = append(out, listeners.Listener{
			UDP:  l.Protocol == udp.ProtocolNumber,
			Port: l.Port,
			Addr: l.Addr,
			IPv4: l.IPv4,
			IPv6: l.IPv6,
		})
	}
	return out
}

func sendListeners(fd int, ls []listeners.Listener) error {
	msg := listeners.Marshal(ls)
	for {
		if _, err := unix.Write(fd, msg); err != unix.EINTR {
			return err
		}
	}
}

// netgoferClosed kills all containers after the link to netgofer closed with
// err. A sandbox without a network cannot recover, but its container manager
// can start it again.
func (n *Network) netgoferClosed(err tcpip.Error) {
	if err == nil {
		// The sandbox itself removed the link.
		return
	}
	log.Warningf("Netgofer disconnected (%v), killing all containers", err)
	// A checkpoint can hold the lock that Kill needs until this link is closed.
	go n.killSandbox() // S/R-SAFE: the sandbox is exiting.
}
