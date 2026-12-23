// Copyright 2021 The gVisor Authors.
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

package connection_test

import (
	"fmt"
	"math"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/unet"
)

const (
	dynamicMsgID = lisafs.Channel + 1
	versionMsgID = dynamicMsgID + 1
)

var handlers = [...]lisafs.RPCHandler{
	lisafs.Error:   lisafs.ErrorHandler,
	lisafs.Mount:   lisafs.MountHandler,
	lisafs.Channel: lisafs.ChannelHandler,
	dynamicMsgID:   dynamicMsgHandler,
	versionMsgID:   versionHandler,
}

type testControlFD struct {
	lisafs.ControlFD
	lisafs.ControlFDImpl
}

func (fd *testControlFD) FD() *lisafs.ControlFD {
	return &fd.ControlFD
}

func (fd *testControlFD) Close() {}

// testConnImpl implements lisafs.ConnectionImpl.
type testConnImpl struct{}

var _ lisafs.ConnectionImpl = (*testConnImpl)(nil)

// Mount implements lisafs.ConnectionImpl.Mount.
//
// +checklocksread:c.server.renameMu
// +checklocksexclude:c.fdsMu
// +checklocksexclude:mountNode.controlFDsMu
func (s *testConnImpl) Mount(c *lisafs.Connection, mountNode *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
	dummyRoot := &testControlFD{}
	mountNode.IncRef() // Ref is transferred to ControlFD.
	dummyRoot.Init(c, mountNode, linux.ModeDirectory, dummyRoot)
	return dummyRoot.FD(), lisafs.Statx{Mode: uint16(linux.S_IFDIR)}, -1, nil
}

// MaxMessageSize implements lisafs.ConnectionImpl.MaxMessageSize.
func (s *testConnImpl) MaxMessageSize() uint32 {
	return lisafs.MaxMessageSize()
}

// SupportedMessages implements lisafs.ConnectionImpl.SupportedMessages.
func (s *testConnImpl) SupportedMessages() []lisafs.MID {
	return []lisafs.MID{
		lisafs.Mount,
		lisafs.Channel,
		dynamicMsgID,
		versionMsgID,
	}
}

func runServerClient(t testing.TB, clientFn func(c *lisafs.Client)) {
	runServerClientWithImpl(t, handlers[:], &testConnImpl{}, func(c *lisafs.Client, _ lisafs.Inode) {
		clientFn(c)
	})
}

func runServerClientWithImpl(t testing.TB, handlers []lisafs.RPCHandler, impl lisafs.ConnectionImpl, clientFn func(c *lisafs.Client, root lisafs.Inode)) {
	serverSocket, clientSocket, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("socketpair got err %v expected nil", err)
	}

	ts := lisafs.NewServer()
	ts.SetHandlers(handlers)
	conn, err := ts.CreateConnection(serverSocket, "/" /* mountPath */, lisafs.ConnectionOpts{}, impl)
	if err != nil {
		t.Fatalf("starting connection failed: %v", err)
		return
	}
	ts.StartConnection(conn)

	c, root, _, err := lisafs.NewClient(clientSocket)
	if err != nil {
		t.Fatalf("client creation failed: %v", err)
	}
	if err := c.StartChannels(); err != nil {
		t.Fatalf("failed to start channels: %v", err)
	}

	clientFn(c, root)

	c.Close() // This should trigger client and server shutdown.
	ts.Wait()
	ts.Destroy()
}

// TestStartUp tests that the server and client can be started up correctly.
func TestStartUp(t *testing.T) {
	runServerClient(t, func(c *lisafs.Client) {
		if c.IsSupported(lisafs.Error) {
			t.Errorf("sending error messages should not be supported")
		}
	})
}

// TestMountTwice tests that a mounted connection refuses the Mount RPC.
func TestMountTwice(t *testing.T) {
	runServerClient(t, func(c *lisafs.Client) {
		var (
			req  lisafs.MountReq
			resp lisafs.MountResp
		)
		if err := c.SndRcvMessage(lisafs.Mount, uint32(req.SizeBytes()), req.MarshalBytes, resp.CheckedUnmarshal, nil, req.String, resp.String); err != unix.EBUSY {
			t.Errorf("second Mount got error %v, want EBUSY", err)
		}
	})
}

func TestUnsupportedMessage(t *testing.T) {
	unsupportedM := lisafs.MID(len(handlers))
	var em lisafs.EmptyMessage
	runServerClient(t, func(c *lisafs.Client) {
		if err := c.SndRcvMessage(unsupportedM, uint32(em.SizeBytes()), em.MarshalBytes, em.CheckedUnmarshal, nil, em.String, em.String); err != unix.EOPNOTSUPP {
			t.Errorf("expected EOPNOTSUPP but got err: %v", err)
		}
	})
}

func dynamicMsgHandler(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
	var req lisafs.MsgDynamic
	if _, ok := req.CheckedUnmarshal(comm.PayloadBuf(payloadLen)); !ok {
		return 0, unix.EIO
	}

	// Just echo back the message.
	respPayloadLen := uint32(req.SizeBytes())
	req.MarshalBytes(comm.PayloadBuf(respPayloadLen))
	return respPayloadLen, nil
}

// TestStress stress tests sending many messages from various goroutines.
func TestStress(t *testing.T) {
	runServerClient(t, func(c *lisafs.Client) {
		concurrency := 8
		numMsgPerGoroutine := 5000
		var clientWg sync.WaitGroup
		for i := 0; i < concurrency; i++ {
			clientWg.Add(1)
			go func() {
				defer clientWg.Done()

				for j := 0; j < numMsgPerGoroutine; j++ {
					// Create a massive random message.
					var req lisafs.MsgDynamic
					req.Randomize(100)

					var resp lisafs.MsgDynamic
					if err := c.SndRcvMessage(dynamicMsgID, uint32(req.SizeBytes()), req.MarshalBytes, resp.CheckedUnmarshal, nil, req.String, resp.String); err != nil {
						t.Errorf("SndRcvMessage: received unexpected error %v", err)
						return
					}
					if !reflect.DeepEqual(&req, &resp) {
						t.Errorf("response should be the same as request: request = %+v, response = %+v", req, resp)
					}
				}
			}()
		}

		clientWg.Wait()
	})
}

func versionHandler(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
	// To be fair, usually handlers will create their own objects and return a
	// pointer to those. Might be tempting to reuse above variables, but don't.
	var rv lisafs.P9Version
	if _, ok := rv.CheckedUnmarshal(comm.PayloadBuf(payloadLen)); !ok {
		return 0, unix.EIO
	}

	// Create a new response.
	sv := lisafs.P9Version{
		MSize:   rv.MSize,
		Version: "9P2000.L.Google.11",
	}
	respPayloadLen := uint32(sv.SizeBytes())
	sv.MarshalBytes(comm.PayloadBuf(respPayloadLen))
	return respPayloadLen, nil
}

// walkTestConnImpl is a testConnImpl that also supports the Walk and Close
// messages, so that tests can serve them with custom handlers.
type walkTestConnImpl struct {
	testConnImpl
}

// SupportedMessages implements lisafs.ConnectionImpl.SupportedMessages.
func (*walkTestConnImpl) SupportedMessages() []lisafs.MID {
	return []lisafs.MID{
		lisafs.Mount,
		lisafs.Channel,
		lisafs.Walk,
		lisafs.Close,
	}
}

// TestWalkMultipleResponseValidation tests that the client rejects Walk
// responses that are inconsistent with the requested path components, and
// closes the control FDs contained in them.
func TestWalkMultipleResponseValidation(t *testing.T) {
	names := []string{"a", "b"}
	for _, tc := range []struct {
		name      string
		status    lisafs.WalkStatus
		numInodes int
		wantErr   error
	}{
		{
			name:      "success",
			status:    lisafs.WalkSuccess,
			numInodes: 2,
		},
		{
			name:      "component does not exist",
			status:    lisafs.WalkComponentDoesNotExist,
			numInodes: 1,
		},
		{
			name:      "first component does not exist",
			status:    lisafs.WalkComponentDoesNotExist,
			numInodes: 0,
		},
		{
			name:      "component symlink",
			status:    lisafs.WalkComponentSymlink,
			numInodes: 1,
		},
		{
			name:      "more inodes than path components",
			status:    lisafs.WalkSuccess,
			numInodes: 3,
			wantErr:   unix.EIO,
		},
		{
			name:      "success with fewer inodes than path components",
			status:    lisafs.WalkSuccess,
			numInodes: 1,
			wantErr:   unix.EIO,
		},
		{
			name:      "component does not exist with all inodes",
			status:    lisafs.WalkComponentDoesNotExist,
			numInodes: 2,
			wantErr:   unix.EIO,
		},
		{
			name:      "component symlink with more inodes than path components",
			status:    lisafs.WalkComponentSymlink,
			numInodes: 3,
			wantErr:   unix.EIO,
		},
		{
			name:      "unknown status",
			status:    lisafs.WalkComponentSymlink + 1,
			numInodes: 1,
			wantErr:   unix.EIO,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inodes := make([]lisafs.Inode, tc.numInodes)
			for i := range inodes {
				inodes[i] = lisafs.Inode{
					ControlFD: lisafs.FDID(100 + i),
					Stat:      lisafs.Statx{Mode: uint16(linux.S_IFDIR)},
				}
			}
			var (
				closedMu sync.Mutex
				closed   = make(map[lisafs.FDID]bool)
			)
			walkHandlers := make([]lisafs.RPCHandler, lisafs.Close+1)
			walkHandlers[lisafs.Error] = lisafs.ErrorHandler
			walkHandlers[lisafs.Mount] = lisafs.MountHandler
			walkHandlers[lisafs.Channel] = lisafs.ChannelHandler
			walkHandlers[lisafs.Walk] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
				resp := lisafs.WalkResp{Status: tc.status, Inodes: inodes}
				respPayloadLen := uint32(resp.SizeBytes())
				resp.MarshalBytes(comm.PayloadBuf(respPayloadLen))
				return respPayloadLen, nil
			}
			walkHandlers[lisafs.Close] = func(c *lisafs.Connection, comm lisafs.Communicator, payloadLen uint32) (uint32, error) {
				var req lisafs.CloseReq
				if _, ok := req.CheckedUnmarshal(comm.PayloadBuf(payloadLen)); !ok {
					return 0, unix.EIO
				}
				closedMu.Lock()
				defer closedMu.Unlock()
				for _, fd := range req.FDs {
					closed[fd] = true
				}
				return 0, nil
			}

			runServerClientWithImpl(t, walkHandlers, &walkTestConnImpl{}, func(c *lisafs.Client, root lisafs.Inode) {
				ctx := context.Background()
				rootFD := c.NewFD(root.ControlFD)
				status, gotInodes, err := rootFD.WalkMultiple(ctx, names)
				if err != tc.wantErr {
					t.Errorf("WalkMultiple(%q) error = %v, want %v", names, err, tc.wantErr)
					return
				}
				if err == nil {
					if status != tc.status || len(gotInodes) != tc.numInodes {
						t.Errorf("WalkMultiple(%q) = (status %d, %d inodes), want (status %d, %d inodes)", names, status, len(gotInodes), tc.status, tc.numInodes)
					}
					return
				}
				if len(gotInodes) != 0 {
					t.Errorf("WalkMultiple(%q) returned %d inodes with error, want 0", names, len(gotInodes))
				}
				// Flush the control FDs queued to be closed by WalkMultiple.
				c.CloseFD(ctx, root.ControlFD, true /* flush */)
				closedMu.Lock()
				defer closedMu.Unlock()
				for _, inode := range inodes {
					if !closed[inode.ControlFD] {
						t.Errorf("control FD %d from invalid Walk response was not closed", inode.ControlFD)
					}
				}
			})
		})
	}
}

// unlinkRaceFD implements lisafs.ControlFDImpl for TestUnlinkCloseRace.
type unlinkRaceFD struct {
	testControlFD
	onWalk   func(parent *unlinkRaceFD, name string) (*unlinkRaceFD, bool)
	onUnlink func(parent *unlinkRaceFD, name string) error
}

// Walk implements lisafs.ControlFDImpl.Walk.
func (fd *unlinkRaceFD) Walk(name string) (*lisafs.ControlFD, lisafs.Statx, error) {
	if fd.onWalk != nil {
		if childFD, ok := fd.onWalk(fd, name); ok {
			return childFD.FD(), lisafs.Statx{Mode: uint16(linux.S_IFDIR)}, nil
		}
	}
	childFD := fd.allocateChild(name)
	return childFD.FD(), lisafs.Statx{Mode: uint16(linux.S_IFDIR)}, nil
}

func (fd *unlinkRaceFD) allocateChild(name string) *unlinkRaceFD {
	parentNode := fd.Node()
	var childNode *lisafs.Node
	parentNode.WithChildrenMu(func() {
		// WithChildrenMu holds childrenMu throughout this callback; checklocks
		// cannot propagate that lock state through the callback.
		childNode = parentNode.LookupChildLocked(name) // +checklocksignore
		if childNode != nil {
			childNode.IncRef()
			return
		}
		childNode = &lisafs.Node{}
		childNode.InitLocked(name, parentNode) // +checklocksignore
	})
	childFD := &unlinkRaceFD{onWalk: fd.onWalk, onUnlink: fd.onUnlink}
	childFD.Init(fd.Conn(), childNode, linux.ModeDirectory, childFD) // +checklocksignore
	return childFD
}

// Open implements lisafs.ControlFDImpl.Open.
func (fd *unlinkRaceFD) Open(flags uint32) (*lisafs.OpenFD, int, error) {
	return nil, -1, unix.EPERM
}

// Unlink implements lisafs.ControlFDImpl.Unlink.
func (fd *unlinkRaceFD) Unlink(name string, flags uint32) error {
	if fd.onUnlink != nil {
		return fd.onUnlink(fd, name)
	}
	return nil
}

type unlinkRaceConnImpl struct {
	testConnImpl
	onWalk   func(parent *unlinkRaceFD, name string) (*unlinkRaceFD, bool)
	onUnlink func(parent *unlinkRaceFD, name string) error
}

// Mount implements lisafs.ConnectionImpl.Mount.
//
// +checklocksread:c.server.renameMu
// +checklocksexclude:c.fdsMu
func (u *unlinkRaceConnImpl) Mount(c *lisafs.Connection, mountNode *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
	root := &unlinkRaceFD{onWalk: u.onWalk, onUnlink: u.onUnlink}
	mountNode.IncRef()
	root.Init(c, mountNode, linux.ModeDirectory, root)
	return root.FD(), lisafs.Statx{Mode: uint16(linux.S_IFDIR)}, -1, nil
}

// SupportedMessages implements lisafs.ConnectionImpl.SupportedMessages.
func (*unlinkRaceConnImpl) SupportedMessages() []lisafs.MID {
	return []lisafs.MID{
		lisafs.Mount,
		lisafs.Channel,
		lisafs.Walk,
		lisafs.OpenAt,
		lisafs.Close,
		lisafs.UnlinkAt,
	}
}

// TestUnlinkCloseRace tests that UnlinkAtHandler holds a reference on the
// unlinked child Node across Unlink and marks any Node at the unlinked name as
// deleted even when CloseHandler runs concurrently.
func TestUnlinkCloseRace(t *testing.T) {
	unlinkHandlers := make([]lisafs.RPCHandler, lisafs.UnlinkAt+1)
	unlinkHandlers[lisafs.Error] = lisafs.ErrorHandler
	unlinkHandlers[lisafs.Mount] = lisafs.MountHandler
	unlinkHandlers[lisafs.Channel] = lisafs.ChannelHandler
	unlinkHandlers[lisafs.Walk] = lisafs.WalkHandler
	unlinkHandlers[lisafs.OpenAt] = lisafs.OpenAtHandler
	unlinkHandlers[lisafs.Close] = lisafs.CloseHandler
	unlinkHandlers[lisafs.UnlinkAt] = lisafs.UnlinkAtHandler

	unlinkEntered := make(chan struct{})
	closeDone := make(chan struct{})
	var retainedSubFD *unlinkRaceFD

	impl := &unlinkRaceConnImpl{
		onWalk: func(_ *unlinkRaceFD, name string) (*unlinkRaceFD, bool) {
			if name == "retained_sub" && retainedSubFD != nil {
				return retainedSubFD, true
			}
			return nil, false
		},
		onUnlink: func(parent *unlinkRaceFD, name string) error {
			close(unlinkEntered)
			<-closeDone
			// Simulate an Unlink implementation that looks up or allocates the child
			// node while the original ControlFD on name was just closed.
			tempChildFD := parent.allocateChild(name)
			retainedSubFD = tempChildFD.allocateChild("sub")
			tempChildFD.DecRefLocked() // +checklocksignore
			return nil
		},
	}

	runServerClientWithImpl(t, unlinkHandlers, impl, func(c *lisafs.Client, root lisafs.Inode) {
		ctx := context.Background()
		rootFD := c.NewFD(root.ControlFD)

		status, inodes, err := rootFD.WalkMultiple(ctx, []string{"dir"})
		if err != nil || status != lisafs.WalkSuccess || len(inodes) != 1 {
			t.Fatalf("WalkMultiple([\"dir\"]) = (%v, %v, %v), want WalkSuccess with 1 inode", status, inodes, err)
		}
		dirFDID := inodes[0].ControlFD

		var unlinkWg sync.WaitGroup
		unlinkWg.Add(1)
		go func() {
			defer unlinkWg.Done()
			if err := rootFD.UnlinkAt(ctx, "dir", unix.AT_REMOVEDIR); err != nil {
				t.Errorf("UnlinkAt(\"dir\") failed: %v", err)
			}
		}()

		<-unlinkEntered
		c.CloseFD(ctx, dirFDID, true /* flush */)
		close(closeDone)
		unlinkWg.Wait()

		status, subInodes, err := rootFD.WalkMultiple(ctx, []string{"retained_sub"})
		if err != nil || status != lisafs.WalkSuccess || len(subInodes) != 1 {
			t.Fatalf("WalkMultiple([\"retained_sub\"]) = (%v, %v, %v), want WalkSuccess with 1 inode", status, subInodes, err)
		}
		retainedClientFD := c.NewFD(subInodes[0].ControlFD)
		defer c.CloseFD(ctx, subInodes[0].ControlFD, true /* flush */)

		// retainedSubFD's node must have been marked deleted by UnlinkAtHandler, so
		// OpenAt on it must return EINVAL rather than reaching unlinkRaceFD.Open (EPERM).
		if _, _, err := retainedClientFD.OpenAt(ctx, unix.O_RDONLY); err != unix.EINVAL {
			t.Errorf("OpenAt on child under unlinked node got err = %v, want %v (EINVAL)", err, unix.EINVAL)
		}
	})
}

// getdentsControlFD implements lisafs.ControlFDImpl for a directory that
// contains one dirent for each name in names. Reads of the directory fail with
// err after they record all the dirents.
type getdentsControlFD struct {
	testControlFD
	names []string
	err   error
}

// Open implements lisafs.ControlFDImpl.Open.
func (fd *getdentsControlFD) Open(flags uint32) (*lisafs.OpenFD, int, error) {
	openFD := &getdentsOpenFD{names: fd.names, err: fd.err}
	openFD.Init(fd.FD(), flags, openFD)
	return openFD.FD(), -1, nil
}

// getdentsOpenFD implements lisafs.OpenFDImpl for a getdentsControlFD.
type getdentsOpenFD struct {
	lisafs.OpenFD
	lisafs.OpenFDImpl
	names []string
	err   error
}

// FD implements lisafs.OpenFDImpl.FD.
func (fd *getdentsOpenFD) FD() *lisafs.OpenFD {
	return &fd.OpenFD
}

// Close implements lisafs.OpenFDImpl.Close.
func (fd *getdentsOpenFD) Close() {}

// Getdent64 implements lisafs.OpenFDImpl.Getdent64. It records all the
// dirents of the directory on each call, ignores count, and returns fd.err.
func (fd *getdentsOpenFD) Getdent64(count uint32, seek0 bool, recordDirent func(lisafs.Dirent64)) error {
	for _, name := range fd.names {
		recordDirent(lisafs.Dirent64{Name: lisafs.SizedString(name)})
	}
	return fd.err
}

// getdentsConnImpl is a testConnImpl with a configurable max message size. Its
// root is a getdentsControlFD.
type getdentsConnImpl struct {
	testConnImpl
	maxMessageSize uint32
	names          []string
	err            error
}

// Mount implements lisafs.ConnectionImpl.Mount.
//
// +checklocksread:c.server.renameMu
// +checklocksexclude:c.fdsMu
func (g *getdentsConnImpl) Mount(c *lisafs.Connection, mountNode *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
	root := &getdentsControlFD{names: g.names, err: g.err}
	mountNode.IncRef()
	root.Init(c, mountNode, linux.ModeDirectory, root)
	return root.FD(), lisafs.Statx{Mode: uint16(linux.S_IFDIR)}, -1, nil
}

// MaxMessageSize implements lisafs.ConnectionImpl.MaxMessageSize.
func (g *getdentsConnImpl) MaxMessageSize() uint32 {
	return g.maxMessageSize
}

// SupportedMessages implements lisafs.ConnectionImpl.SupportedMessages.
func (*getdentsConnImpl) SupportedMessages() []lisafs.MID {
	return []lisafs.MID{
		lisafs.Mount,
		lisafs.Channel,
		lisafs.OpenAt,
		lisafs.Close,
		lisafs.Getdents64,
	}
}

// direntNames returns n distinct names of nameLen bytes each.
func direntNames(n, nameLen int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("%0*d", nameLen, i)
	}
	return names
}

// getdentsRespSize returns the payload size of the Getdents64 response that
// contains one dirent for each name in names.
func getdentsRespSize(names []string) uint32 {
	resp := lisafs.Getdents64Resp{Dirents: make([]lisafs.Dirent64, len(names))}
	for i, name := range names {
		resp.Dirents[i].Name = lisafs.SizedString(name)
	}
	return uint32(resp.SizeBytes())
}

// TestGetdents64ResponseBounds tests that Getdents64Handler returns all the
// dirents that the implementation records when they fit in one message, and
// fails with EIO when they do not.
func TestGetdents64ResponseBounds(t *testing.T) {
	getdentsHandlers := make([]lisafs.RPCHandler, lisafs.Getdents64+1)
	getdentsHandlers[lisafs.Error] = lisafs.ErrorHandler
	getdentsHandlers[lisafs.Mount] = lisafs.MountHandler
	getdentsHandlers[lisafs.Channel] = lisafs.ChannelHandler
	getdentsHandlers[lisafs.OpenAt] = lisafs.OpenAtHandler
	getdentsHandlers[lisafs.Close] = lisafs.CloseHandler
	getdentsHandlers[lisafs.Getdents64] = lisafs.Getdents64Handler

	// initialBufSize is the size of the payload buffer that Getdents64Handler
	// requests before it records the first dirent. bufGrowth is the minimum
	// number of bytes that it adds each time it requests a larger buffer.
	const (
		bufGrowth      = 10 * 280
		initialBufSize = 2 + bufGrowth
	)

	// few fits in a buffer smaller than initialBufSize.
	few := direntNames(2, 484)
	// many needs several requests for a larger buffer.
	many := direntNames(40, 250)
	// longFirst starts with a dirent larger than initialBufSize.
	longFirst := direntNames(1, 2*initialBufSize)
	// longLast fills most of the initial buffer, then ends with a dirent larger
	// than bufGrowth.
	longLast := append(direntNames(10, 250), direntNames(1, 2*bufGrowth)...)

	for _, tc := range []struct {
		name           string
		names          []string
		maxMessageSize uint32
		// readErr is the error that the implementation returns after it records
		// the dirents.
		readErr error
		wantErr error
	}{
		{
			name:           "ExactFitBelowInitialBufSize",
			names:          few,
			maxMessageSize: getdentsRespSize(few),
		},
		{
			name:           "OneByteOverBelowInitialBufSize",
			names:          few,
			maxMessageSize: getdentsRespSize(few) - 1,
			wantErr:        unix.EIO,
		},
		{
			name:           "ExactFitAfterGrowth",
			names:          many,
			maxMessageSize: getdentsRespSize(many),
		},
		{
			name:           "OneByteOverAfterGrowth",
			names:          many,
			maxMessageSize: getdentsRespSize(many) - 1,
			wantErr:        unix.EIO,
		},
		{
			name:           "FarOverMaxMessageSize",
			names:          direntNames(2000, 250),
			maxMessageSize: 2 * initialBufSize,
			wantErr:        unix.EIO,
		},
		{
			name:           "LongFirstDirent",
			names:          longFirst,
			maxMessageSize: 4 * getdentsRespSize(longFirst),
		},
		{
			name:           "LongDirentAfterGrowth",
			names:          longLast,
			maxMessageSize: 4 * getdentsRespSize(longLast),
		},
		{
			name:           "MaxDirentCount",
			names:          direntNames(math.MaxUint16, 5),
			maxMessageSize: 4 << 20,
		},
		{
			name:           "DirentCountOverflow",
			names:          direntNames(math.MaxUint16+1, 5),
			maxMessageSize: 4 << 20,
			wantErr:        unix.EIO,
		},
		{
			name:           "ReadErrorAfterFit",
			names:          few,
			maxMessageSize: getdentsRespSize(few),
			readErr:        unix.ENOMEM,
			wantErr:        unix.ENOMEM,
		},
		{
			name:           "ReadErrorAfterSizeOverflow",
			names:          few,
			maxMessageSize: getdentsRespSize(few) - 1,
			readErr:        unix.ENOMEM,
			wantErr:        unix.EIO,
		},
		{
			name:           "ReadErrorAfterDirentCountOverflow",
			names:          direntNames(math.MaxUint16+1, 5),
			maxMessageSize: 4 << 20,
			readErr:        unix.ENOMEM,
			wantErr:        unix.EIO,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			impl := &getdentsConnImpl{maxMessageSize: tc.maxMessageSize, names: tc.names, err: tc.readErr}
			runServerClientWithImpl(t, getdentsHandlers, impl, func(c *lisafs.Client, root lisafs.Inode) {
				ctx := context.Background()
				rootFD := c.NewFD(root.ControlFD)
				openFDID, _, err := rootFD.OpenAt(ctx, unix.O_RDONLY)
				if err != nil {
					t.Fatalf("OpenAt failed: %v", err)
				}
				defer c.CloseFD(ctx, openFDID, true /* flush */)
				openFD := c.NewFD(openFDID)

				dirents, err := openFD.Getdents64(ctx, math.MaxInt32)
				if err != tc.wantErr {
					t.Fatalf("Getdents64 got err = %v, want %v", err, tc.wantErr)
				}
				if err != nil {
					return
				}
				if len(dirents) != len(tc.names) {
					t.Fatalf("Getdents64 returned %d dirents, want %d", len(dirents), len(tc.names))
				}
				for i, dirent := range dirents {
					if got := string(dirent.Name); got != tc.names[i] {
						t.Fatalf("dirent %d has name %q, want %q", i, got, tc.names[i])
					}
				}
			})
		})
	}
}

// BenchmarkSendRecv exists to compete against p9's BenchmarkSendRecvChannel.
func BenchmarkSendRecv(b *testing.B) {
	b.ReportAllocs()
	sendV := lisafs.P9Version{
		MSize:   1 << 20,
		Version: "9P2000.L.Google.12",
	}

	var recvV lisafs.P9Version
	runServerClient(b, func(c *lisafs.Client) {
		for i := 0; i < b.N; i++ {
			if err := c.SndRcvMessage(versionMsgID, uint32(sendV.SizeBytes()), sendV.MarshalBytes, recvV.CheckedUnmarshal, nil, sendV.String, recvV.String); err != nil {
				b.Fatalf("unexpected error occurred: %v", err)
			}
		}
	})
}
