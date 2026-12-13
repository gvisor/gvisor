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

// Package genetlink provides a NETLINK_GENERIC socket protocol.
//
// The package implements the dispatcher of net/netlink/genetlink.c and the
// controller family "nlctrl" of CTRL_CMD_GETFAMILY. Other packages add a
// family with RegisterFamily from an init function.
package genetlink

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/syserr"
)

const (
	// ControllerID is GENL_ID_CTRL, the family ID of the controller.
	ControllerID = linux.GENL_ID_CTRL

	// firstDynamicID is the first family ID that RegisterFamily assigns.
	firstDynamicID = ControllerID + 3

	// maxFamilyID is the largest family ID. It is GENL_MAX_ID.
	maxFamilyID = 1023

	// headerSize is GENL_HDRLEN, the size of struct genlmsghdr.
	headerSize = 4

	// maxNameLen is GENL_NAMSIZ, the size of a family name with its NUL byte.
	maxNameLen = 16
)

// OpFlags are the GENL_* command flags of include/uapi/linux/genetlink.h.
type OpFlags uint32

const (
	// OpNetAdmin is GENL_UNS_ADMIN_PERM. The caller needs CAP_NET_ADMIN in
	// the user namespace of its network namespace.
	OpNetAdmin OpFlags = 0x10

	// opCapDo is GENL_CMD_CAP_DO. The controller reports it for a command
	// with a Do function.
	opCapDo OpFlags = 0x02

	// opCapDump is GENL_CMD_CAP_DUMP. The controller reports it for a command
	// with a Dump function.
	opCapDump OpFlags = 0x04

	opCapHasPol OpFlags = 0x08
)

// Request is one generic netlink request that the dispatcher accepted.
type Request struct {
	// Socket is the socket that sent the request. Its network namespace is
	// the namespace of the request.
	Socket *netlink.Socket

	// Header is the netlink header of the request.
	Header linux.NetlinkMessageHeader

	// Cmd and Version are the fields of struct genlmsghdr.
	Cmd     uint8
	Version uint8

	// FamilyHeader holds the HdrSize bytes after struct genlmsghdr, without padding.
	FamilyHeader []byte

	// Attrs holds the attributes after the generic and the family header.
	Attrs nlmsg.AttrsView
}

// Reply collects the answer of a command without the NLM_F_DUMP flag.
type Reply struct {
	family *Family
	ms     *nlmsg.MessageSet
}

// Message starts a reply message for the command cmd. The caller adds the
// attributes to the returned message.
func (r *Reply) Message(cmd uint8) *nlmsg.Message {
	return newMessage(r.ms, r.family, cmd)
}

// Chunk is the part of a dump that one datagram carries. A Dumper adds
// messages to it until the chunk is full.
type Chunk struct {
	family *Family
	ms     *nlmsg.MessageSet
	limit  int
}

// NewChunk returns a chunk of the family f that adds its messages to ms. The
// socket makes chunks itself. A test of a Dumper uses NewChunk to run the
// Dumper without a socket.
func NewChunk(f *Family, ms *nlmsg.MessageSet, limit int) *Chunk {
	return &Chunk{family: f, ms: ms, limit: limit}
}

// Message starts a message for the command cmd in the chunk. The caller adds
// the attributes to the returned message.
func (c *Chunk) Message(cmd uint8) *nlmsg.Message {
	return newMessage(c.ms, c.family, cmd)
}

// Limit returns the size at which the chunk is full. It is the size of the
// buffer that the reader of the socket offered, within the bounds of Linux. A
// reader with that buffer reads the chunk whole, so the Dumper SHOULD keep the
// chunk within it.
func (c *Chunk) Limit() int {
	return c.limit
}

// Discard removes the last message of the chunk. A Dumper calls it for a
// message that took the chunk over Limit, and it sends that message in the
// next chunk. It does nothing for an empty chunk.
func (c *Chunk) Discard() {
	if n := len(c.ms.Messages); n > 0 {
		c.ms.Messages[n-1] = nil
		c.ms.Messages = c.ms.Messages[:n-1]
	}
}

// Count returns the count of messages in the chunk, with the message in
// progress.
func (c *Chunk) Count() int {
	return len(c.ms.Messages)
}

// Size returns the size of all messages of the chunk, with the padding of
// each message and with the message in progress.
func (c *Chunk) Size() int {
	n := 0
	for _, m := range c.ms.Messages {
		n += netlink.MessageSize(m)
	}
	return n
}

// Dumper produces the answer of one command with the NLM_F_DUMP flag. The
// socket asks it for one chunk each time that the reader consumes a datagram,
// so a dump of any size needs no more room than one chunk, and a slow reader
// never makes the dump fail. The socket calls the methods of one Dumper one at
// a time.
type Dumper interface {
	// DumpChunk adds messages to chunk. It SHOULD stop once chunk.Size()
	// reaches chunk.Limit(), and it MUST add a message when it has one
	// left, so that the dump makes progress. It reports true when a later
	// call can add more messages. It reports false after the last message,
	// and a call that adds nothing and reports false ends the dump. An error
	// ends the dump with NLMSG_DONE after any messages added to the chunk.
	DumpChunk(ctx context.Context, chunk *Chunk) (more bool, err *syserr.Error)

	// DumpDone releases the state of the dump. The socket calls it once,
	// after the last DumpChunk call or when the socket closes before the dump
	// ends.
	DumpDone()
}

// dumpAdapter runs a Dumper of a family as a netlink.Dumper.
type dumpAdapter struct {
	family *Family
	dumper Dumper
}

var _ netlink.Dumper = (*dumpAdapter)(nil)

// DumpChunk implements netlink.Dumper.DumpChunk.
func (a *dumpAdapter) DumpChunk(ctx context.Context, ms *nlmsg.MessageSet, limit int) (bool, *syserr.Error) {
	return a.dumper.DumpChunk(ctx, &Chunk{family: a.family, ms: ms, limit: limit})
}

// DumpDone implements netlink.Dumper.DumpDone.
func (a *dumpAdapter) DumpDone() {
	a.dumper.DumpDone()
}

// newMessage adds the generic header and reserves the aligned family header.
func newMessage(ms *nlmsg.MessageSet, f *Family, cmd uint8) *nlmsg.Message {
	m := ms.AddMessage(linux.NetlinkMessageHeader{Type: f.id})
	hdr := make([]byte, headerSize+int(f.HdrSize))
	hdr[0], hdr[1] = cmd, f.Version
	m.PutAlignedBytes(hdr)
	return m
}

// Op is one command of a family.
type Op struct {
	// Cmd is the command number in the field cmd of struct genlmsghdr.
	Cmd uint8

	// Flags adds permission requirements to the command.
	Flags OpFlags

	// Do answers a request without the NLM_F_DUMP flag. It is nil when the
	// command has no such form.
	Do func(ctx context.Context, req *Request, reply *Reply) *syserr.Error

	// Dump starts the answer to a request with the NLM_F_DUMP flag. It
	// returns the Dumper that produces the messages. It is nil when the
	// command has no such form. Dump MUST NOT keep req after it returns,
	// because the family header and attributes point into the socket buffer.
	Dump func(ctx context.Context, req *Request) (Dumper, *syserr.Error)
}

// Family is one generic netlink family. A registered family never changes.
type Family struct {
	// Name is the family name. It has at most 15 bytes.
	Name string

	// Version is the version of the family.
	Version uint8

	// HdrSize is the size of the family header after struct genlmsghdr.
	HdrSize uint32

	// MaxAttr is the largest attribute type that the family accepts.
	MaxAttr uint32

	// Ops lists the commands of the family.
	Ops []Op

	// id is the family ID that RegisterFamily assigned.
	id uint16
}

// ID returns the family ID that RegisterFamily assigned.
func (f *Family) ID() uint16 {
	return f.id
}

var (
	registryMu sync.RWMutex
	byID       = map[uint16]*Family{}
	byName     = map[string]*Family{}
	nextID     = uint16(firstDynamicID)
)

// RegisterFamily adds f to NETLINK_GENERIC and assigns its family ID. The ID
// is stable for the life of the process, but it depends on the order of the
// registrations, as it does on Linux.
//
// Preconditions: The name is unique and has 1 to 15 bytes. Command numbers
// are unique. Each command has a Do function, a Dump function, or both.
func RegisterFamily(f *Family) {
	if f.Name == "" || len(f.Name) >= maxNameLen {
		panic(fmt.Sprintf("genetlink: invalid family name %q", f.Name))
	}
	var seen [1 << 8]bool
	for i := range f.Ops {
		op := &f.Ops[i]
		if op.Do == nil && op.Dump == nil {
			panic(fmt.Sprintf("genetlink: command %d of %q has no handler", op.Cmd, f.Name))
		}
		if seen[op.Cmd] {
			panic(fmt.Sprintf("genetlink: duplicate command %d in %q", op.Cmd, f.Name))
		}
		seen[op.Cmd] = true
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, ok := byName[f.Name]; ok {
		panic(fmt.Sprintf("genetlink: family %q is already registered", f.Name))
	}
	if nextID > maxFamilyID {
		panic("genetlink: no free family ID")
	}
	f.id = nextID
	nextID++
	byID[f.id] = f
	byName[f.Name] = f
}

// lookupID returns the family with the given ID, or nil.
func lookupID(id uint16) *Family {
	registryMu.RLock()
	defer registryMu.RUnlock()
	return byID[id]
}

// lookupName returns the family with the given name, or nil.
func lookupName(name string) *Family {
	registryMu.RLock()
	defer registryMu.RUnlock()
	return byName[name]
}

// families returns every family in the order of the family IDs.
func families() []*Family {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]*Family, 0, len(byID))
	for id := uint16(ControllerID); id < nextID; id++ {
		if f, ok := byID[id]; ok {
			out = append(out, f)
		}
	}
	return out
}

// Protocol implements netlink.Protocol for NETLINK_GENERIC.
//
// +stateify savable
type Protocol struct{}

var _ netlink.Protocol = (*Protocol)(nil)

// NewProtocol creates a NETLINK_GENERIC netlink.Protocol.
func NewProtocol(t *kernel.Task) (netlink.Protocol, *syserr.Error) {
	return &Protocol{}, nil
}

// Protocol implements netlink.Protocol.Protocol.
func (p *Protocol) Protocol() int {
	return linux.NETLINK_GENERIC
}

// CanSend implements netlink.Protocol.CanSend.
func (p *Protocol) CanSend() bool {
	return true
}

// Receive implements netlink.Protocol.Receive.
func (p *Protocol) Receive(ctx context.Context, s *netlink.Socket, buf []byte) *syserr.Error {
	return s.ProcessMessages(ctx, buf)
}

// ProcessMessage implements netlink.Protocol.ProcessMessage.
//
// From net/netlink/genetlink.c:genl_rcv_msg. The netlink message type is the
// family ID.
func (p *Protocol) ProcessMessage(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	hdr := msg.Header()
	f := lookupID(hdr.Type)
	if f == nil {
		return syserr.ErrNoFileOrDir
	}

	gh := make(primitive.ByteSlice, headerSize)
	attrs, ok := msg.GetData(&gh)
	if !ok {
		return syserr.ErrInvalidArgument
	}
	size := int(f.HdrSize)
	if len(attrs) < size {
		return syserr.ErrInvalidArgument
	}
	req := &Request{
		Socket:       s,
		Header:       hdr,
		Cmd:          gh[0],
		Version:      gh[1],
		FamilyHeader: attrs[:size:size],
		Attrs:        attrs[min((size+3)&^3, len(attrs)):],
	}

	var op *Op
	for i := range f.Ops {
		if f.Ops[i].Cmd == req.Cmd {
			op = &f.Ops[i]
			break
		}
	}
	if op == nil {
		return syserr.ErrNotSupported
	}
	if op.Flags&OpNetAdmin != 0 && !s.NetworkNamespace().HasCapability(ctx, linux.CAP_NET_ADMIN) {
		return syserr.ErrNotPermitted
	}

	if hdr.Flags&linux.NLM_F_DUMP == linux.NLM_F_DUMP {
		if op.Dump == nil {
			return syserr.ErrNotSupported
		}
		dumper, err := op.Dump(ctx, req)
		if err != nil {
			return err
		}
		if err := s.StartDump(ctx, ms, &dumpAdapter{family: f, dumper: dumper}); err != nil {
			dumper.DumpDone()
			return err
		}
		return nil
	}
	if op.Do == nil {
		return syserr.ErrNotSupported
	}
	return op.Do(ctx, req, &Reply{family: f, ms: ms})
}

func init() {
	netlink.RegisterProvider(linux.NETLINK_GENERIC, NewProtocol)
	registerController()
}
