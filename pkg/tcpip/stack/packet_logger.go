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

// PacketLogRule holds the options of a legacy NFLOG target. Prefix must end in NUL.
//
// +stateify savable
type PacketLogRule struct {
	Group        uint16
	Threshold    uint16
	CopyLength   uint32
	LimitPayload bool
	Prefix       [64]byte
}

// PacketLogger observes a packet while it is traversing a legacy rule. It
// must neither modify nor retain the packet or the hook context.
type PacketLogger interface {
	LogPacket(*PacketBuffer, TargetContext, *PacketLogRule)
}

// PacketLogger returns the logger of the stack that owns the hook's devices.
func (ctx TargetContext) PacketLogger() PacketLogger {
	// A restored NIC can retain network protocol endpoints from the donor stack.
	if in, ok := ctx.InNIC.(*nic); ok {
		return in.stack.PacketLogger()
	}
	if ctx.Route != nil && ctx.Route.outgoingNIC != nil {
		return ctx.Route.outgoingNIC.stack.PacketLogger()
	}
	if ctx.Stack != nil {
		return ctx.Stack.PacketLogger()
	}
	return nil
}

type packetLoggerSlot struct {
	logger PacketLogger
}

// PacketLogger returns the live packet logger, if installed.
func (s *Stack) PacketLogger() PacketLogger {
	if slot := s.packetLogger.Load(); slot != nil {
		return slot.logger
	}
	return nil
}

// InstallPacketLogger installs the live logger once and returns the winner.
// It is not copied by ReplaceConfig or serialized by checkpoint.
func (s *Stack) InstallPacketLogger(logger PacketLogger) PacketLogger {
	slot := &packetLoggerSlot{logger: logger}
	if s.packetLogger.CompareAndSwap(nil, slot) {
		return logger
	}
	return s.packetLogger.Load().logger
}
