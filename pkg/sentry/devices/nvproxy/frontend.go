// Copyright 2023 The gVisor Authors.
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

package nvproxy

import (
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fdnotifier"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// frontendDevice implements vfs.Device for /dev/nvidia# and /dev/nvidiactl.
//
// +stateify savable
type frontendDevice struct {
	nvp   *nvproxy
	minor uint32
}

func (dev *frontendDevice) isCtlDevice() bool {
	return dev.minor == nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE
}

func (dev *frontendDevice) basename() string {
	if dev.isCtlDevice() {
		return "nvidiactl"
	}
	return fmt.Sprintf("nvidia%d", dev.minor)
}

// Open implements vfs.Device.Open.
func (dev *frontendDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &frontendFD{
		dev: dev,
	}
	var err error
	fd.hostFD, fd.containerName, err = openHostDevFile(ctx, dev.basename(), dev.nvp.useDevGofer, opts.Flags)
	if err != nil {
		return nil, err
	}
	fd.internalEntry.Init(fd, waiter.AllEvents)
	fd.internalQueue.EventRegister(&fd.internalEntry)
	if err := fdnotifier.AddFD(fd.hostFD, &fd.internalQueue); err != nil {
		unix.Close(int(fd.hostFD))
		return nil, err
	}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		fdnotifier.RemoveFD(fd.hostFD)
		unix.Close(int(fd.hostFD))
		return nil, err
	}
	fd.memmapFile.SetFD(int(fd.hostFD))
	fd.gpuOpened = hostGPUsNow()
	fd.dev.nvp.fdsMu.Lock()
	defer fd.dev.nvp.fdsMu.Unlock()
	fd.dev.nvp.frontendFDs[fd] = struct{}{}
	return &fd.vfsfd, nil
}

// frontendFD implements vfs.FileDescriptionImpl for /dev/nvidia# and
// /dev/nvidiactl.
//
// +stateify savable
type frontendFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	memmap.MappableNoTrackMappings
	memmap.MappableNoHugepages

	dev           *frontendDevice
	containerName string
	hostFD        int32
	memmapFile    frontendFDMemmapFile

	// The driver's implementation of poll() for these files,
	// kernel-open/nvidia/nv.c:nvidia_poll(), unsets
	// nv_linux_file_private_t::dataless_event_pending if it's set. This makes
	// notifications from dataless_event_pending edge-triggered; a host poll()
	// or epoll_wait() that returns the notification consumes it, preventing
	// future calls to poll() or epoll_wait() from observing the same
	// notification again.
	//
	// This is problematic in gVisor: fdnotifier, which epoll_wait()s on an
	// epoll instance that includes our hostFD, will forward notifications to
	// registered waiters, but this typically only wakes up blocked task
	// goroutines which will later call vfs.FileDescription.Readiness() to get
	// the FD's most up-to-date state. If our implementation of Readiness()
	// just polls the underlying host FD, it will no longer observe the
	// consumed notification.
	//
	// To work around this, intercept all events from fdnotifier and cache them
	// for the first following call to Readiness(), essentially replicating the
	// driver's behavior.
	internalQueue waiter.Queue
	internalEntry waiter.Entry
	cachedEvents  atomicbitops.Uint64
	appQueue      waiter.Queue

	// clients are handles of clients owned by this frontendFD. clients is
	// protected by dev.nvp.clientsMu.
	clients map[*rootClient]struct{}

	// registerMu is locked for writing during an NV_ESC_REGISTER_FD on this
	// frontendFD, and for reading during the allocation of a client on it
	// or on a frontendFD that is registered to it, during a read of
	// memmapFile.ctlFD, and during the checks of access to a GPU. It
	// protects memmapFile.ctlFD while requests can be issued on this
	// frontendFD.
	registerMu sync.RWMutex `state:"nosave"`

	// gpu is the identity of the GPU of this frontendFD, or nil if it is
	// not known. It is not saved: a restore can change it.
	gpu atomic.Pointer[gpuIdentity] `state:"nosave"`
	// gpuOpened is the time at which the host file was opened. It changes
	// only at a restore.
	gpuOpened time.Time `state:"nosave"`
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *frontendFD) Release(ctx context.Context) {
	fdnotifier.RemoveFD(fd.hostFD)
	fd.appQueue.Notify(waiter.EventHUp)

	fd.dev.nvp.fdsMu.Lock()
	delete(fd.dev.nvp.frontendFDs, fd)
	fd.dev.nvp.fdsMu.Unlock()

	fd.memmapFile.MmapFileRefs.Closer = &fd.memmapFile
	fd.memmapFile.nvp = fd.dev.nvp
	fd.dev.nvp.clientsMu.Lock()
	fd.memmapFile.clients = fd.clients
	fd.clients = nil
	fd.dev.nvp.clientsMu.Unlock()
	if ctlFD := fd.memmapFile.ctlFD; ctlFD != nil {
		// No request can use the registration now. memmapFile still keeps
		// the host file of ctlFD open.
		ctlFD.vfsfd.DecRef(ctx)
	}
	fd.memmapFile.MappableRelease() // eventually closes fd.hostFD, releases clients
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *frontendFD) EventRegister(e *waiter.Entry) error {
	fd.appQueue.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *frontendFD) EventUnregister(e *waiter.Entry) {
	fd.appQueue.EventUnregister(e)
}

// Readiness implements waiter.Waitable.Readiness.
func (fd *frontendFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	for {
		cachedEvents := waiter.EventMask(fd.cachedEvents.Load())
		maskedEvents := cachedEvents & mask
		if maskedEvents == 0 {
			// Poll for all events and cache any not consumed by this call.
			events := fdnotifier.NonBlockingPoll(fd.hostFD, waiter.AllEvents)
			if unmaskedEvents := events &^ mask; unmaskedEvents != 0 {
				fd.cacheEvents(unmaskedEvents)
			}
			return events & mask
		}
		if fd.cachedEvents.CompareAndSwap(uint64(cachedEvents), uint64(cachedEvents&^maskedEvents)) {
			return maskedEvents
		}
	}
}

func (fd *frontendFD) cacheEvents(mask waiter.EventMask) {
	for {
		oldEvents := waiter.EventMask(fd.cachedEvents.Load())
		newEvents := oldEvents | mask
		if oldEvents == newEvents {
			break
		}
		if fd.cachedEvents.CompareAndSwap(uint64(oldEvents), uint64(newEvents)) {
			break
		}
	}
}

// NotifyEvent implements waiter.EventListener.NotifyEvent.
func (fd *frontendFD) NotifyEvent(mask waiter.EventMask) {
	// Events must be cached before notifying fd.appQueue, in order to ensure
	// that the first notified waiter to call fd.Readiness() sees the
	// newly-cached events.
	fd.cacheEvents(mask)
	fd.appQueue.Notify(mask)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *frontendFD) Epollable() bool {
	return true
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
func (fd *frontendFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	cmd := args[1].Uint()
	nr := linux.IOC_NR(cmd)
	argPtr := args[2].Pointer()
	argSize := linux.IOC_SIZE(cmd)

	t := kernel.TaskFromContext(ctx)
	if t == nil {
		panic("Ioctl should be called from a task context")
	}

	if ctx.IsLogging(log.Debug) {
		ctx.Debugf("nvproxy: frontend ioctl: nr = %d = %#x, argSize = %d", nr, nr, argSize)
	}

	fi := frontendIoctlState{
		fd:              fd,
		ctx:             ctx,
		t:               t,
		nr:              nr,
		ioctlParamsAddr: argPtr,
		ioctlParamsSize: argSize,
	}

	// nr determines the argument type.
	// Implementers:
	// - To map nr to a symbol, look in
	// src/nvidia/arch/nvalloc/unix/include/nv_escape.h,
	// kernel-open/common/inc/nv-ioctl-numbers.h, and
	// kernel-open/common/inc/nv-ioctl-numa.h.
	// - To determine the parameter type, find the implementation in
	// kernel-open/nvidia/nv.c:nvidia_ioctl() or
	// src/nvidia/arch/nvalloc/unix/src/escape.c:RmIoctl().
	// - Add symbol and parameter type definitions to //pkg/abi/nvgpu.
	// - Add filter to seccomp_filters.go.
	// - Add handling below.
	result, err := fd.dev.nvp.abi.frontendIoctl[nr].handle(&fi)
	if err != nil {
		if handleErr, ok := err.(*errHandler); ok {
			if fi.nr != nr {
				fi.ctx.Warningf("nvproxy: %v for frontend ioctl %d == %#x (argSize=%d) in transfer (cmd=%#x)", handleErr, fi.nr, fi.nr, fi.ioctlParamsSize, cmd)
			} else {
				fi.ctx.Warningf("nvproxy: %v for frontend ioctl %d == %#x (argSize=%d, cmd=%#x)", handleErr, nr, nr, argSize, cmd)
			}
			return 0, linuxerr.EINVAL
		}
	}
	return result, err
}

// IsNvidiaDeviceFD implements NvidiaDeviceFD.IsNvidiaDeviceFD.
func (fd *frontendFD) IsNvidiaDeviceFD() {}

func frontendIoctlCmd(nr, argSize uint32) uintptr {
	return uintptr(linux.IOWR(nvgpu.NV_IOCTL_MAGIC, nr, argSize))
}

// frontendIoctlState holds the state of a call to frontendFD.Ioctl().
type frontendIoctlState struct {
	fd              *frontendFD
	ctx             context.Context
	t               *kernel.Task
	nr              uint32
	ioctlParamsAddr hostarch.Addr
	ioctlParamsSize uint32

	// clientsToLock are the clients to lock during the request to the host
	// driver, as nvproxy.lockClients specifies. clientsBuf is its first
	// buffer, so that a request that names one client allocates nothing.
	clientsToLock []clientCheck
	clientsBuf    [1]clientCheck
	// clientFile is the result of requestFile, or nil.
	clientFile *frontendFD
	// reqClient is the last client that requestClient returned, with its
	// handle, or nil.
	reqClient  *rootClient
	reqClientH nvgpu.Handle
	// heldFiles are the frontend files in the FD table of the task, if
	// heldRead is true.
	heldFiles []*frontendFD
	heldRead  bool
	// If quietCheck is true, checkClients writes no log line for clients
	// that the task cannot name. The request is then not refused.
	quietCheck bool
	// If lockedRefs is not nil, the request stores a clientRef there for
	// each of clientsToLock while they are locked.
	lockedRefs *[]clientRef
	// If whileLocked is not nil, the request calls it with clientsToLock
	// locked, before the request to the host driver.
	whileLocked func()
	// If afterHost is not nil, the request calls it after the request to
	// the host driver, with clientsToLock still locked. failed is true if
	// the host driver gave an error number.
	afterHost func(failed bool)
	// If objsCheck is not nil, an allocation also locks the objsMu of the
	// client with the handle objsWith during the request to the host
	// driver, and first calls objsCheck with both clients locked. It fails
	// with the status that objsCheck returns, if that is not NV_OK.
	objsWith  nvgpu.Handle
	objsCheck func(client, other *rootClient) uint32
}

// frontendIoctlXfer implements NV_ESC_IOCTL_XFER_CMD by dispatching the
// enclosed ioctl to its own handler, as if the application had issued it
// directly.
func frontendIoctlXfer(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.IoctlXfer
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	// Handlers forward the enclosed ioctl to the host as a direct ioctl, so it
	// cannot be another transfer, and its number and size must fit in the
	// IOC_NRBITS and IOC_SIZEBITS fields of an ioctl request. The host driver
	// also accepts a size of exactly NV_ABSOLUTE_MAX_IOCTL_SIZE
	// (1 << IOC_SIZEBITS), which this check rejects.
	if ioctlParams.Cmd == nvgpu.NV_ESC_IOCTL_XFER_CMD || ioctlParams.Cmd >= 1<<linux.IOC_NRBITS || ioctlParams.Size >= 1<<linux.IOC_SIZEBITS {
		return 0, linuxerr.EINVAL
	}
	fi.nr = ioctlParams.Cmd
	fi.ioctlParamsAddr = addrFromP64(ioctlParams.Ptr)
	fi.ioctlParamsSize = ioctlParams.Size
	if fi.ctx.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: frontend ioctl in transfer: nr = %d = %#x, argSize = %d", fi.nr, fi.nr, fi.ioctlParamsSize)
	}
	return fi.fd.dev.nvp.abi.frontendIoctl[fi.nr].handle(fi)
}

// frontendIoctlSimple implements a frontend ioctl whose parameters don't
// contain any pointers requiring translation, file descriptors, or special
// cases or effects. The parameters name the client of the request.
func frontendIoctlSimple[Params any, PtrParams hasClientAndStatusPtr[Params]](fi *frontendIoctlState) (uintptr, error) {
	return frontendIoctlSimpleChecked[Params, PtrParams](fi, func(ioctlParams PtrParams) uint32 {
		if fi.fd.dev.nvp.knownClient(ioctlParams.GetClient()) == nil {
			return unknownClientStatus(fi.nr)
		}
		if !fi.checkClients(clientOwned, ioctlParams.GetClient()) {
			return nvgpu.NV_ERR_INVALID_CLIENT
		}
		return nvgpu.NV_OK
	})
}

// frontendIoctlSimpleMapping is frontendIoctlSimple for an ioctl that changes
// a mapping of memory into the address space of a process. The host driver
// only finds the mappings of the process of the request. Up to the
// version 615.78.08 it also makes the context of a mapping only for the
// process of the client. See rm_create_mmap_context() in
// src/nvidia/arch/nvalloc/unix/src/osapi.c.
func frontendIoctlSimpleMapping[Params any, PtrParams hasClientAndStatusPtr[Params]](fi *frontendIoctlState) (uintptr, error) {
	return frontendIoctlSimpleChecked[Params, PtrParams](fi, func(ioctlParams PtrParams) uint32 {
		client := fi.fd.dev.nvp.knownClient(ioctlParams.GetClient())
		if client == nil {
			return unknownClientStatus(fi.nr)
		}
		if !fi.checkClients(clientSameProcess, ioctlParams.GetClient()) {
			// For NV_ESC_RM_UNMAP_MEMORY the host driver first checks the
			// client against the file of the request.
			if fi.nr == nvgpu.NV_ESC_RM_UNMAP_MEMORY && client.params.fd != fi.requestFile() {
				return nvgpu.NV_ERR_INVALID_CLIENT
			}
			return nvgpu.NV_ERR_OBJECT_NOT_FOUND
		}
		return nvgpu.NV_OK
	})
}

// unknownClientStatus returns the status that the host driver gives for the
// frontend ioctl nr if the request names a client that does not exist. The
// values are from driver version 590.48.01.
func unknownClientStatus(nr uint32) uint32 {
	switch nr {
	case nvgpu.NV_ESC_RM_ALLOC_MEMORY,
		nvgpu.NV_ESC_RM_FREE,
		nvgpu.NV_ESC_RM_ALLOC,
		nvgpu.NV_ESC_RM_DUP_OBJECT,
		nvgpu.NV_ESC_RM_SHARE,
		nvgpu.NV_ESC_RM_VID_HEAP_CONTROL,
		nvgpu.NV_ESC_RM_MAP_MEMORY,
		nvgpu.NV_ESC_RM_UNMAP_MEMORY,
		nvgpu.NV_ESC_RM_MAP_MEMORY_DMA,
		nvgpu.NV_ESC_RM_UNMAP_MEMORY_DMA,
		nvgpu.NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO,
		nvgpu.NV_ESC_EXPORT_TO_DMABUF_FD:
		return nvgpu.NV_ERR_INVALID_OBJECT_HANDLE
	default:
		return nvgpu.NV_ERR_INVALID_CLIENT
	}
}

// frontendIoctlSimpleNoClient is frontendIoctlSimple for an ioctl whose
// parameters name no client.
func frontendIoctlSimpleNoClient[Params any, PtrParams hasStatusPtr[Params]](fi *frontendIoctlState) (uintptr, error) {
	return frontendIoctlSimpleChecked[Params, PtrParams](fi, nil)
}

// frontendIoctlSimpleChecked refuses the ioctl with the status that
// check returns for the parameters, if check is not nil and the status
// is not NV_OK.
func frontendIoctlSimpleChecked[Params any, PtrParams hasStatusPtr[Params]](fi *frontendIoctlState, check func(ioctlParams PtrParams) uint32) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	if check != nil {
		if status := check(ioctlParams); status != nvgpu.NV_OK {
			return 0, frontendFailWithStatus(fi, ioctlParams, status)
		}
	}

	n, err := frontendIoctlInvoke(fi, ioctlParams)
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// frontendIoctlSimpleNoStatus is the same as frontendIoctlSimple, but for
// ioctls whose parameters don't contain a NvStatus field.
func frontendIoctlSimpleNoStatus[Params any, PtrParams marshalPtr[Params]](fi *frontendIoctlState) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	n, err := frontendIoctlInvokeNoStatus(fi, ioctlParams)
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func rmGetEventData(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS41_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS41Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	var event nvgpu.NvUnixEvent
	// The driver dequeues events before accessing the event buffer, so a failed copy-in
	// must not prevent the host from processing the queue.
	_, _ = event.CopyIn(fi.t, addrFromP64(ioctlParams.PEvent))
	n, err := rmGetEventDataInvoke(fi, &ioctlParams, &event)
	if err != nil {
		return n, err
	}
	if ioctlParams.Status == nvgpu.NV_OK {
		if _, err := event.CopyOut(fi.t, addrFromP64(ioctlParams.PEvent)); err != nil {
			return n, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INVALID_ADDRESS)
		}
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// frontendIoctlBytes is like frontendIoctlSimple, but for "simple" ioctls that
// don't have a fixed-size parameter type (like NvU32 array). So these can be
// directly copied into byte buffers and proxied to the host.
func frontendIoctlBytes(fi *frontendIoctlState) (uintptr, error) {
	if fi.ioctlParamsSize == 0 {
		return frontendIoctlInvokeNoStatus[byte](fi, nil)
	}

	ioctlParams := make([]byte, fi.ioctlParamsSize)
	if _, err := fi.t.CopyInBytes(fi.ioctlParamsAddr, ioctlParams); err != nil {
		return 0, err
	}
	n, err := frontendIoctlInvokeNoStatus(fi, &ioctlParams[0])
	if err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(fi.ioctlParamsAddr, ioctlParams); err != nil {
		return n, err
	}
	return n, nil
}

func rmNumaInfo(fi *frontendIoctlState) (uintptr, error) {
	// The CPU topology seen by the host driver differs from the CPU
	// topology presented by the sentry to the application, so reject this
	// ioctl; doing so is non-fatal.
	log.Debugf("nvproxy: ignoring NV_ESC_NUMA_INFO")
	return 0, linuxerr.EINVAL
}

// registerFDFileRange is the range of a control file that a file that is
// registered to it holds a reference on.
var registerFDFileRange = memmap.FileRange{Start: 0, End: uint64(hostarch.PageSize)}

func frontendRegisterFD(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.IoctlRegisterFD
	if fi.ioctlParamsSize != nvgpu.SizeofIoctlRegisterFD {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	ctlFileGeneric, _ := fi.t.FDTable().Get(ioctlParams.CtlFD)
	if ctlFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	ctlFile, ok := ctlFileGeneric.Impl().(*frontendFD)
	if !ok {
		ctlFileGeneric.DecRef(fi.ctx)
		return 0, linuxerr.EINVAL
	}
	ioctlParams.CtlFD = ctlFile.hostFD
	// The release of ctlFile can free clients on the host, so it must not
	// run while registerMu is locked.
	registered := false
	defer func() {
		if !registered {
			ctlFileGeneric.DecRef(fi.ctx)
		}
	}()
	fi.fd.registerMu.Lock()
	defer fi.fd.registerMu.Unlock()
	if fi.fd.memmapFile.ctlFD != nil {
		// The host driver refuses a second registration of a file. nvproxy
		// does not rely on that, because a second registration would lose
		// the references that this file holds for the first one.
		return 0, linuxerr.EINVAL
	}
	nvp := fi.fd.dev.nvp
	nvp.clientsMu.RLock()
	hasClients := len(fi.fd.clients) != 0
	for _, r := range nvp.reservedClients {
		// See clientReservation.holder.
		hasClients = hasClients || r.holder == fi.fd
	}
	nvp.clientsMu.RUnlock()
	if hasClients {
		// After this request, the host driver checks the requests on this
		// file against the other file. With strict client validation, it
		// then refuses to free the clients that were allocated on this
		// file before, and frontendFDMemmapFile.Close could not free them
		// either.
		refusalLog.Warningf("nvproxy: NV_ESC_REGISTER_FD on a file that has clients")
		return 0, linuxerr.EINVAL
	}
	// The returned ctl_fd can't change, so skip copying out.
	n, err := frontendIoctlInvokeNoStatus(fi, &ioctlParams)
	if err != nil {
		return n, err
	}
	// The host driver now keeps the host file of ctlFile open until it
	// releases the host file of this file.
	ctlFile.memmapFile.IncRef(registerFDFileRange, 0 /* memCgID */)
	fi.fd.memmapFile.ctlFD = ctlFile
	registered = true
	return n, nil
}

// frontendExportToDMABufFD handles NV_ESC_EXPORT_TO_DMABUF_FD. CUDA uses this
// to export GPU memory as a dma-buf fd for ibv_reg_dmabuf_mr (GPUDirect RDMA).
func frontendExportToDMABufFD[Params any, PtrParams hasFrontendFDClientAndStatusPtr[Params]](fi *frontendIoctlState) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	// The host driver does not check that the request can use the client.
	if fi.fd.dev.nvp.knownClient(ioctlParams.GetClient()) == nil {
		return 0, frontendFailWithStatus(fi, ioctlParams, unknownClientStatus(fi.nr))
	}
	if !fi.checkClients(clientOwned, ioctlParams.GetClient()) {
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}

	// The FD field is both input and output (see nv_dma_buf_export() in
	// kernel-open/nvidia/nv-dmabuf.c):
	//   - FD == -1: the driver creates a new dma-buf and returns its fd by
	//     updating the ioctlParams. We wrap that host fd in a new application
	//     FD installed in the task's fd table and return it via ioctlParams to
	//     the app, so the app can hand it to the RDMA verbs library.
	//   - FD >= 0: the app is appending more handles to a dma-buf it exported
	//     in an earlier call, identified by that fd. The value is an app FD,
	//     we translate it back to the host fd of the dma-buf we wrapped
	//     before. The driver leaves the host fd unchanged, so we restore the
	//     app fd on the way out.
	if appFD := ioctlParams.GetFrontendFD(); appFD >= 0 {
		fileGeneric, _ := fi.t.FDTable().Get(appFD)
		if fileGeneric == nil {
			return 0, linuxerr.EINVAL
		}
		defer fileGeneric.DecRef(fi.ctx)
		wrapper, ok := fileGeneric.Impl().(*dmaBufFDWrapper)
		if !ok {
			return 0, linuxerr.EINVAL
		}
		ioctlParams.SetFrontendFD(wrapper.hostFD)
		n, err := frontendIoctlInvoke(fi, ioctlParams)
		ioctlParams.SetFrontendFD(appFD)
		if err != nil {
			return n, err
		}
		if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
			return n, err
		}
		return n, nil
	}

	// Create path: FD == -1 (any other negative value is rejected by the
	// driver, so FD < -1 will fail below).
	n, err := frontendIoctlInvoke(fi, ioctlParams)
	if err != nil {
		return n, err
	}

	// The driver only allocates a dma-buf fd when the export succeeded.
	if ioctlParams.GetStatus() == nvgpu.NV_OK && ioctlParams.GetFrontendFD() >= 0 {
		sandboxFD, err := newDMABufFDWrapper(fi.t, ioctlParams.GetFrontendFD(), dmaBufMmapDontFork(fi.fd.dev.nvp.version))
		if err != nil {
			return n, err
		}
		ioctlParams.SetFrontendFD(sandboxFD)
		if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
			// Roll back the fd we installed so the guest doesn't retain a
			// dma-buf it never learned the number of. Remove drops the table's
			// reference; DecRef releases it (closing the host fd).
			if removed := fi.t.FDTable().Remove(fi.ctx, sandboxFD); removed != nil {
				removed.DecRef(fi.ctx)
			}
			return n, err
		}
		return n, nil
	}

	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// dmaBufFDWrapper wraps a host dma-buf fd returned by the NVIDIA driver's
// export operation as an application FD. It implements vfs.DMABufProvider so
// that rdmaproxy can recover the host fd to hand to ibv_reg_dmabuf_mr, and
// memmap.Mappable so that the application can mmap the dma-buf.
//
// +stateify savable
type dmaBufFDWrapper struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	memmap.MappableNoTrackMappings
	memmap.MappableNoHugepages

	hostFD int32

	// dontFork is true if application mappings of the dma-buf are not
	// inherited across fork. It is immutable.
	dontFork bool

	// memmapFile owns hostFD. It closes hostFD when the wrapper is released
	// and no mappings of the dma-buf remain.
	memmapFile fsutil.MmapNoInternalFile
}

// DMABufHostFD implements vfs.DMABufProvider.DMABufHostFD.
func (fd *dmaBufFDWrapper) DMABufHostFD() int {
	return int(fd.hostFD)
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *dmaBufFDWrapper) Release(ctx context.Context) {
	fd.memmapFile.MmapFileRefs.Closer = &fd.memmapFile
	fd.memmapFile.MappableRelease() // eventually closes fd.hostFD
}

// newDMABufFDWrapper takes ownership of hostFD, wraps it in an application
// FileDescription and installs it in t's FD table. It returns the application
// FD number.
func newDMABufFDWrapper(t *kernel.Task, hostFD int32, dontFork bool) (int32, error) {
	vfsObj := t.Kernel().VFS()
	vd := vfsObj.NewAnonVirtualDentry("[nvidia-dmabuf]")
	defer vd.DecRef(t)
	w := &dmaBufFDWrapper{hostFD: hostFD, dontFork: dontFork}
	w.memmapFile.SetFD(int(hostFD))
	if err := w.vfsfd.Init(w, linux.O_RDWR, t.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
	}); err != nil {
		unix.Close(int(hostFD))
		return -1, err
	}
	defer w.vfsfd.DecRef(t)
	return t.NewFDFrom(0, &w.vfsfd, kernel.FDFlags{CloseOnExec: true})
}

func frontendIoctlHasFD[Params any, PtrParams hasFrontendFDClientAndStatusPtr[Params]](fi *frontendIoctlState) (uintptr, error) {
	var ioctlParamsValue Params
	ioctlParams := PtrParams(&ioctlParamsValue)
	if int(fi.ioctlParamsSize) != ioctlParams.SizeBytes() {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	// The host driver does not check that the request can use the client.
	if !fi.checkClients(clientOwned, ioctlParams.GetClient()) {
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}

	origFD := ioctlParams.GetFrontendFD()
	eventFileGeneric, _ := fi.t.FDTable().Get(origFD)
	if eventFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer eventFileGeneric.DecRef(fi.ctx)
	eventFile, ok := eventFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	ioctlParams.SetFrontendFD(eventFile.hostFD)
	n, err := frontendIoctlInvoke(fi, ioctlParams)
	ioctlParams.SetFrontendFD(origFD)
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocContextDMA2(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS39_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS39Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	if log.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: NV_ESC_RM_ALLOC_CONTEXT_DMA2 class %v", ioctlParams.HClass)
	}
	// See src/nvidia/interface/deprecated/rmapi_deprecated_misc.c:RmDeprecatedAllocContextDma().
	// HObjectParent acts as the client ...
	client, unlock, status := fi.lockRequestClient(ioctlParams.HObjectParent)
	if client == nil {
		return 0, frontendFailWithStatus(fi, &ioctlParams, status)
	}
	n, err := frontendIoctlInvoke(fi, &ioctlParams)
	if err == nil && ioctlParams.Status == nvgpu.NV_OK {
		// ... and HMemory's parent acts as the parent of the new object.
		if hMemory := client.getObject(fi.ctx, ioctlParams.HMemory); hMemory != nil {
			// A restore drops an imported object, so nvproxy does not
			// record an object that needs it.
			if _, ok := hMemory.impl.(*importedObject); !ok {
				fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, &miscObject{}, hMemory.parent)
			}
		}
	}
	unlock()
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocMemory(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.IoctlNVOS02ParametersWithFD
	if fi.ioctlParamsSize != nvgpu.SizeofIoctlNVOS02ParametersWithFD {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	if log.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: NV_ESC_RM_ALLOC_MEMORY class %v", ioctlParams.Params.HClass)
	}
	// See src/nvidia/arch/nvalloc/unix/src/escape.c:RmIoctl() and
	// src/nvidia/interface/deprecated/rmapi_deprecated_allocmemory.c:rmAllocMemoryTable
	// for implementation.
	switch ioctlParams.Params.HClass {
	case nvgpu.NV01_MEMORY_SYSTEM:
		return rmAllocMemorySystem(fi, &ioctlParams)
	case nvgpu.NV01_MEMORY_LOCAL_PRIVILEGED, nvgpu.NV01_MEMORY_LOCAL_USER:
		return rmAllocMemorySimple(fi, &ioctlParams)
	case nvgpu.NV01_MEMORY_SYSTEM_OS_DESCRIPTOR:
		return rmAllocOSDescriptor(fi, &ioctlParams)
	default:
		fi.ctx.Warningf("nvproxy: %s for NV_ESC_RM_ALLOC_MEMORY class %v", errUndefinedHandler.Error(), ioctlParams.Params.HClass)
		return 0, linuxerr.EINVAL
	}
}

func rmAllocMemorySystem(fi *frontendIoctlState, ioctlParams *nvgpu.IoctlNVOS02ParametersWithFD) (uintptr, error) {
	// In src/nvidia/arch/nvalloc/unix/src/escape.c:RmIoctl(), see case
	// cmd == NV_ESC_RM_ALLOC_MEMORY with pParms->hClass == NV01_MEMORY_SYSTEM.
	mapFileGeneric, _ := fi.t.FDTable().Get(ioctlParams.FD)
	if mapFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer mapFileGeneric.DecRef(fi.ctx)
	mapFile, ok := mapFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	// "If the system memory is going to be mapped immediately, create the mmap
	// context for it now."
	createMmapCtx :=
		// !FLD_TEST_DRF(OS02, _FLAGS, _ALLOC, _NONE, flags))
		((ioctlParams.Params.Flags>>nvgpu.NVOS02_FLAGS_ALLOC_SHIFT)&nvgpu.NVOS02_FLAGS_ALLOC_MASK) != nvgpu.NVOS02_FLAGS_ALLOC_NONE &&
			// !FLD_TEST_DRF(OS02, _FLAGS, _MAPPING, _NO_MAP, flags))
			((ioctlParams.Params.Flags>>nvgpu.NVOS02_FLAGS_MAPPING_SHIFT)&nvgpu.NVOS02_FLAGS_MAPPING_MASK) != nvgpu.NVOS02_FLAGS_MAPPING_NO_MAP

	// Look for the client before mmapMu is locked, so that the FD table
	// is not read with mmapMu locked. lockRequestClient decides below.
	requestFile := fi.requestFile()
	fi.requestClient(ioctlParams.Params.HRoot)
	if createMmapCtx {
		mapFile.memmapFile.mmapMu.Lock()
		defer mapFile.memmapFile.mmapMu.Unlock()
		if mapFile.memmapFile.mmapLength != 0 {
			fi.ctx.Warningf("nvproxy: attempted to reuse FD %d for NV_ESC_RM_MAP_MEMORY", ioctlParams.FD)
			return 0, linuxerr.EINVAL
		}
	}

	origFD := ioctlParams.FD
	ioctlParams.FD = mapFile.hostFD
	client, unlock, status := fi.lockRequestClient(ioctlParams.Params.HRoot)
	if client == nil {
		ioctlParams.FD = origFD
		return 0, frontendFailWithStatus(fi, ioctlParams, status)
	}
	if createMmapCtx && !client.owner.sameProcess(fi.identity()) {
		// Up to the version 615.78.08, the host driver makes the mmap
		// context only for the process of the client. See
		// rm_create_mmap_context() in
		// src/nvidia/arch/nvalloc/unix/src/osapi.c.
		onClientFile := client.params.fd == requestFile
		unlock()
		ioctlParams.FD = origFD
		refusalLog.Warningf("nvproxy: NV_ESC_RM_ALLOC_MEMORY with a mapping for the client %v of another process", ioctlParams.Params.HRoot)
		if !onClientFile {
			// The host driver first checks the client against the file of
			// the request, or the file that it is registered to.
			return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
		}
		// The host driver fails the ioctl after it allocated the memory.
		// See RmIoctl() in src/nvidia/arch/nvalloc/unix/src/escape.c.
		return 0, linuxerr.EINVAL
	}
	n, err := frontendIoctlInvoke(fi, ioctlParams)
	if err == nil && ioctlParams.Params.Status == nvgpu.NV_OK {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.Params.HObjectNew, ioctlParams.Params.HClass, &miscObject{}, ioctlParams.Params.HObjectParent)
		if createMmapCtx {
			mapFile.memmapFile.mmapLength = ioctlParams.Params.Limit + 1
			mapFile.memmapFile.memType = getMemoryType(fi.ctx, mapFile.dev, nvgpu.NVOS33_FLAGS_CACHING_TYPE_DEFAULT)
		}
	}
	unlock()
	ioctlParams.FD = origFD
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocMemorySimple(fi *frontendIoctlState, ioctlParams *nvgpu.IoctlNVOS02ParametersWithFD) (uintptr, error) {
	// These shouldn't use ioctlParams.FD; clobber it to be sure.
	origFD := ioctlParams.FD
	ioctlParams.FD = -1
	client, unlock, status := fi.lockRequestClient(ioctlParams.Params.HRoot)
	if client == nil {
		ioctlParams.FD = origFD
		return 0, frontendFailWithStatus(fi, ioctlParams, status)
	}
	n, err := frontendIoctlInvoke(fi, ioctlParams)
	if err == nil && ioctlParams.Params.Status == nvgpu.NV_OK {
		o := &miscObject{}
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.Params.HObjectNew, ioctlParams.Params.HClass, o, ioctlParams.Params.HObjectParent)
		if ioctlParams.Params.HClass == nvgpu.NV01_MEMORY_LOCAL_USER {
			o.setVideoMemory(ioctlParams.Params.Limit + 1)
		}
	}
	unlock()
	ioctlParams.FD = origFD
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

var madvPopulateDisabled atomicbitops.Bool

// appMirror is application memory that is pinned and mapped contiguously into
// the sentry's address space. The host driver pins pages by walking the
// caller's address space from a single base address, so callers pass it the
// mirror's address in place of the application's.
type appMirror struct {
	pinnedRanges []mm.PinnedRange

	// If m is non-zero, it is the start address of a mapping of length len
	// that is unmapped when the appMirror is released. The host driver only
	// needs the mapping while it pins the pages, but unmapping can be very
	// expensive and pinning tends to be on a critical path, so unmapping is
	// deferred.
	m   uintptr
	len uintptr
}

func (am *appMirror) release(ctx context.Context) {
	if am.m != 0 {
		if _, _, errno := unix.RawSyscall(unix.SYS_MUNMAP, am.m, am.len, 0); errno != 0 {
			ctx.Warningf("nvproxy: failed to unmap %#x-%#x: %v", am.m, am.m+am.len, errno)
		}
	}
	mm.Unpin(am.pinnedRanges)
}

// mirrorAppRange pins the application memory in ar, which must be
// page-aligned, and maps it contiguously into the sentry's address space. It
// returns the sentry address of the mirror.
func mirrorAppRange(ctx context.Context, t *kernel.Task, ar hostarch.AddrRange, at hostarch.AccessType) (appMirror, uintptr, error) {
	prs, err := t.MemoryManager().Pin(ctx, ar, at, false /* ignorePermissions */)
	am := appMirror{pinnedRanges: prs}
	releaseMirror := cleanup.Make(func() {
		am.release(ctx)
	})
	defer releaseMirror.Clean()
	if err != nil {
		return appMirror{}, 0, err
	}
	var m uintptr
	if len(prs) == 1 {
		pr := prs[0]
		ims, err := pr.File.MapInternal(memmap.FileRange{pr.Offset, pr.Offset + uint64(pr.Source.Length())}, at)
		if err != nil {
			return appMirror{}, 0, err
		}
		if ims.NumBlocks() == 1 {
			// We can use this singular internal mapping directly.
			m = ims.Head().Addr()
		}
	}
	if m == 0 {
		// Reserve a range in our address space. If ar spans at least one whole
		// huge page, give the mirror the same offset within a huge page as ar,
		// to preserve alignment for mirrored huge pages.
		resLen := uintptr(ar.Length())
		align := false
		if hugeStart, ok := ar.Start.HugeRoundUp(); ok && hugeStart < ar.End.HugeRoundDown() {
			if paddedLen := resLen + hostarch.HugePageSize - hostarch.PageSize; resLen < paddedLen {
				resLen = paddedLen
				align = true
			}
		}
		res, _, errno := unix.RawSyscall6(unix.SYS_MMAP, 0 /* addr */, resLen, unix.PROT_NONE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS, ^uintptr(0) /* fd */, 0 /* offset */)
		if errno != 0 {
			return appMirror{}, 0, errno
		}
		am.m = res
		am.len = resLen
		m = res
		if align {
			m += hostarch.HugePageOffset(uintptr(ar.Start) - res)
		}
		// Mirror application mappings into the reserved range.
		sentryAddr := m
		for _, pr := range prs {
			ims, err := pr.File.MapInternal(memmap.FileRange{pr.Offset, pr.Offset + uint64(pr.Source.Length())}, at)
			if err != nil {
				return appMirror{}, 0, err
			}
			for !ims.IsEmpty() {
				im := ims.Head()
				if _, _, errno := unix.RawSyscall6(unix.SYS_MREMAP, im.Addr(), 0 /* old_size */, uintptr(im.Len()), linux.MREMAP_MAYMOVE|linux.MREMAP_FIXED, sentryAddr, 0); errno != 0 {
					return appMirror{}, 0, errno
				}
				sentryAddr += uintptr(im.Len())
				ims = ims.Tail()
			}
		}
	}
	if !madvPopulateDisabled.Load() {
		// The host driver pins mirrored pages with NV_PIN_USER_PAGES() =>
		// (Linux) mm/gup.c:pin_user_pages(), e.g. in
		// src/nvidia/arch/nvalloc/unix/src/escape.c:RmAllocOsDescriptor() =>
		// RmCreateOsDescriptor() =>
		// kernel-open/nvidia/os-mlock.c:os_lock_user_pages() and
		// kernel-open/nvidia-uvm/uvm_tools.c:map_user_pages().
		// pin_user_pages() calls is_valid_gup_args(locked=NULL), so
		// FOLL_UNLOCKABLE is *not* added to gup_flags. Consequently, if
		// pin_user_pages() needs to fault in pages, it will not unlock
		// mmap_lock while doing so.
		//
		// If another thread attempts to lock mmap_lock for writing (in this
		// context, this typically occurs when another process also tries to
		// mirror application memory and calls mmap or mremap above), that
		// thread will block until mmap_lock is released, and will also prevent
		// other threads from locking mmap_lock for reading.
		//
		// To avoid this, fault in these pages via MADV_POPULATE_READ or
		// MADV_POPULATE_WRITE, matching the access type of the pin;
		// mm/madvise.c:madvise_populate() => mm/gup.c:faultin_page_range()
		// does pass FOLL_UNLOCKABLE to __get_user_pages_locked().
		advice := unix.MADV_POPULATE_READ
		if at.Write {
			advice = unix.MADV_POPULATE_WRITE
		}
		if _, _, errno := unix.Syscall(unix.SYS_MADVISE, m, uintptr(ar.Length()), uintptr(advice)); errno != 0 {
			if !madvPopulateDisabled.Swap(true) {
				log.Infof("PERF: nvproxy: disabling MADV_POPULATE_READ/WRITE before host driver pinning: %s", errno)
			}
		}
	}
	releaseMirror.Release()
	return am, m, nil
}

func rmAllocOSDescriptor(fi *frontendIoctlState, ioctlParams *nvgpu.IoctlNVOS02ParametersWithFD) (uintptr, error) {
	// Compare src/nvidia/arch/nvalloc/unix/src/escape.c:RmAllocOsDescriptor()
	// => RmCreateOsDescriptor().
	if ioctlParams.Params.HObjectNew.Val == nvgpu.NV01_NULL_OBJECT {
		// The driver would generate a handle for the descriptor without
		// returning it, so we couldn't track the pinned memory.
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE)
	}
	at := hostarch.Read
	if (ioctlParams.Params.Flags>>nvgpu.NVOS02_FLAGS_ALLOC_USER_READ_ONLY_SHIFT)&nvgpu.NVOS02_FLAGS_ALLOC_USER_READ_ONLY_MASK != nvgpu.NVOS02_FLAGS_ALLOC_USER_READ_ONLY_YES {
		at.Write = true
	}
	obj, m, status, err := pinOSDescriptor(fi, ioctlParams.Params.PMemory, ioctlParams.Params.Limit, at)
	if err != nil {
		return 0, err
	}
	if status != nvgpu.NV_OK {
		return 0, frontendFailWithStatus(fi, ioctlParams, status)
	}
	releaseObj := cleanup.Make(obj.Release(fi.ctx))
	defer releaseObj.Clean()

	origPMemory := ioctlParams.Params.PMemory
	ioctlParams.Params.PMemory = nvgpu.P64(uint64(m))
	// NV01_MEMORY_SYSTEM_OS_DESCRIPTOR shouldn't use ioctlParams.FD; clobber
	// it to be sure.
	origFD := ioctlParams.FD
	ioctlParams.FD = -1

	client, unlock, clientStatus := fi.lockRequestClient(ioctlParams.Params.HRoot)
	if client == nil {
		ioctlParams.Params.PMemory = origPMemory
		ioctlParams.FD = origFD
		return 0, frontendFailWithStatus(fi, ioctlParams, clientStatus)
	}
	n, err := frontendIoctlInvoke(fi, ioctlParams)
	if err == nil && ioctlParams.Params.Status == nvgpu.NV_OK {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.Params.HObjectNew, ioctlParams.Params.HClass, obj, ioctlParams.Params.HObjectParent)
		releaseObj.Release()
		if fi.ctx.IsLogging(log.Debug) {
			fi.ctx.Debugf("nvproxy: pinned %d bytes for OS descriptor with handle %v", ioctlParams.Params.Limit+1, ioctlParams.Params.HObjectNew)
		}
	}
	unlock()
	ioctlParams.Params.PMemory = origPMemory
	ioctlParams.FD = origFD
	if err != nil {
		return n, err
	}

	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}

	return n, nil
}

// pinOSDescriptor pins the application memory described by an
// NV01_MEMORY_SYSTEM_OS_DESCRIPTOR allocation's address and limit, and returns
// an osDescMem owning the pin and the address of an equivalent contiguous
// mapping in the sentry. If the address or limit is invalid, it returns the
// status that the host driver would.
func pinOSDescriptor(fi *frontendIoctlState, pMemory nvgpu.P64, limit uint64, at hostarch.AccessType) (*osDescMem, uintptr, uint32, error) {
	// Compare src/nvidia/arch/nvalloc/unix/src/escape.c:RmCreateOsDescriptor().
	appAddr := addrFromP64(pMemory)
	if !appAddr.IsPageAligned() {
		return nil, 0, nvgpu.NV_ERR_NOT_SUPPORTED, nil
	}
	arLen := limit + 1
	if arLen == 0 { // integer overflow
		return nil, 0, nvgpu.NV_ERR_INVALID_LIMIT, nil
	}
	var ok bool
	arLen, ok = hostarch.PageRoundUp(arLen)
	if !ok {
		return nil, 0, nvgpu.NV_ERR_INVALID_ADDRESS, nil
	}
	appAR, ok := appAddr.ToRange(arLen)
	if !ok {
		return nil, 0, nvgpu.NV_ERR_INVALID_ADDRESS, nil
	}
	am, m, err := mirrorAppRange(fi.ctx, fi.t, appAR, at)
	if err != nil {
		return nil, 0, nvgpu.NV_OK, err
	}
	return &osDescMem{
		appMirror:      am,
		pinnedWritable: at.Write,
	}, m, nvgpu.NV_OK, nil
}

func rmDupObject(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS55_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS55Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	nvp := fi.fd.dev.nvp
	// The destination client is the client of the request. The source
	// client can be any client whose object gives the destination client
	// the right to duplicate it. See
	// src/nvidia/src/libraries/resserv/src/rs_client.c:clientCopyResource_IMPL().
	dst, status := fi.requestClient(ioctlParams.HClient)
	if dst == nil {
		return 0, frontendFailWithStatus(fi, &ioctlParams, status)
	}
	// Make the check first with only the source client locked. A request
	// without the right then does not hold the objsMu of the source client
	// while it waits for another lock. dst.handle, dst.id and dst.owner do
	// not change.
	if src := nvp.knownClient(ioctlParams.HClientSrc); src != nil && src != dst {
		src.objsMu.Lock()
		ok := src.released || src.sharesDupRight(ioctlParams.HObjectSrc, dst, dst.owner)
		src.unlockObjs()
		if !ok {
			refusalLog.Warningf("nvproxy: the client %v has no right to duplicate the object %v:%v", ioctlParams.HClient, ioctlParams.HClientSrc, ioctlParams.HObjectSrc)
			return 0, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS)
		}
	}
	clientDst, clientSrc, unlock := nvp.getClientsWithLock(fi.ctx, ioctlParams.HClient, ioctlParams.HClientSrc)
	if clientDst == nil || clientSrc == nil {
		return 0, frontendFailWithStatus(fi, &ioctlParams, unknownClientStatus(fi.nr))
	}
	if clientDst != dst {
		// Another client has the handle now.
		unlock()
		return 0, frontendFailWithStatus(fi, &ioctlParams, unknownClientStatus(fi.nr))
	}
	if clientDst != clientSrc && !clientSrc.sharesDupRight(ioctlParams.HObjectSrc, clientDst, clientDst.owner) {
		unlock()
		refusalLog.Warningf("nvproxy: the client %v has no right to duplicate the object %v:%v", ioctlParams.HClient, ioctlParams.HClientSrc, ioctlParams.HObjectSrc)
		return 0, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS)
	}
	n, err := frontendIoctlInvoke(fi, &ioctlParams)
	if err == nil && ioctlParams.Status == nvgpu.NV_OK {
		nvp.objDup(fi.ctx, clientDst, clientSrc, ioctlParams.HObject, ioctlParams.HParent, ioctlParams.HObjectSrc)
	}
	unlock()
	if err != nil {
		return n, err
	}

	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// rmShare implements NV_ESC_RM_SHARE, which changes the share policy list
// of an object. See
// src/nvidia/src/libraries/resserv/src/rs_server.c:serverShareResourceAccess().
func rmShare(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS57_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS57Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	nvp := fi.fd.dev.nvp
	if nvp.knownClient(ioctlParams.HClient) == nil {
		return 0, frontendFailWithStatus(fi, &ioctlParams, unknownClientStatus(fi.nr))
	}
	var targets []clientRef
	if ioctlParams.SharePolicy.Type == nvgpu.RS_SHARE_TYPE_CLIENT {
		// The client that the object is shared with only has to exist. It
		// comes first in fi.clientsToLock.
		targetH := nvgpu.Handle{Val: ioctlParams.SharePolicy.Target}
		if nvp.knownClient(targetH) == nil {
			return 0, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE)
		}
		fi.lockedRefs = &targets
		if !fi.checkClients(clientKnown, targetH) {
			return 0, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
		}
	}
	// For a policy of the type RS_SHARE_TYPE_CLIENT, the host driver does
	// not check that the request can use the client that has the object.
	if !fi.checkClients(clientOwned, ioctlParams.HClient) {
		return 0, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	client, unlock, status := fi.lockRequestClient(ioctlParams.HClient)
	if client == nil {
		return 0, frontendFailWithStatus(fi, &ioctlParams, status)
	}
	n, err := frontendIoctlInvoke(fi, &ioctlParams)
	if err == nil && ioctlParams.Status == nvgpu.NV_OK {
		var targetID uint64
		if len(targets) != 0 {
			targetID = targets[0].id
		}
		// The host driver also changes the list of the object for a
		// policy that shares with the client of the object itself.
		client.shareObject(ioctlParams.HObject, &ioctlParams.SharePolicy, targetID)
	}
	unlock()
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

// ctrlClientSetInheritedSharePolicy implements
// NV0000_CTRL_CMD_CLIENT_SET_INHERITED_SHARE_POLICY, which changes the share
// policy list of the client itself. The objects of the client use this list
// until they or one of their ancestors get a list of their own. See
// cliresCtrlCmdClientSetInheritedSharePolicy_IMPL() in
// src/nvidia/src/kernel/rmapi/client_resource.c. nvproxy has no handler
// for NV0000_CTRL_CMD_CLIENT_SHARE_OBJECT, which also changes a list.
func ctrlClientSetInheritedSharePolicy(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV0000_CTRL_CLIENT_SET_INHERITED_SHARE_POLICY_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	var targets []clientRef
	if others := ctrlParams.OtherClients(); len(others) != 0 {
		if fi.fd.dev.nvp.knownClient(others[0]) == nil {
			return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_OBJECT_HANDLE)
		}
		// The client that the policy shares with only has to exist. It comes first
		// in fi.clientsToLock, before the client of the request.
		fi.clientsToLock = fi.clientsToLock[:0]
		fi.lockedRefs = &targets
		if !fi.checkClients(clientKnown, others[0]) || !fi.checkClients(clientOwned, ioctlParams.HClient) {
			return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
		}
	}
	client, unlock, status := fi.lockRequestClient(ioctlParams.HClient)
	if client == nil {
		return 0, frontendFailWithStatus(fi, ioctlParams, status)
	}
	// Record the change before the copy to the application, which can
	// fail after the host driver made the change.
	n, err := rmControlInvokeHost(fi, ioctlParams, &ctrlParams)
	if err == nil && ioctlParams.Status == nvgpu.NV_OK {
		var targetID uint64
		if len(targets) != 0 {
			targetID = targets[0].id
		}
		client.shareObject(ioctlParams.HClient, &ctrlParams.SharePolicy, targetID)
	}
	unlock()
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

func rmFree(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS00_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS00Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	// requestFile locks registerMu, which comes before objsMu.
	file := fi.requestFile()
	client, unlock, status := fi.lockRequestClient(ioctlParams.HRoot)
	if client == nil {
		return 0, frontendFailWithStatus(fi, &ioctlParams, status)
	}
	var (
		n             uintptr
		err           error
		deferReleases []func()
	)
	free := func() bool {
		n, err = frontendIoctlInvoke(fi, &ioctlParams)
		if err != nil || ioctlParams.Status != nvgpu.NV_OK {
			return false
		}
		deferReleases = fi.fd.dev.nvp.objFree(fi.ctx, client, ioctlParams.HObjectOld)
		return true
	}
	if ioctlParams.HObjectOld == ioctlParams.HRoot {
		// freeMu makes the requests that name the client wait until the
		// host driver has decided. If it freed the client, they fail.
		client.freeMu.Lock()
		if free() {
			client.freed = true
			if client.params.fd != file {
				// With strict client validation, the host driver frees a
				// client only for a request on the file of the client, or
				// on a file that is registered to it.
				noticeLog.Warningf("nvproxy: the host driver freed the client %v for a request on another file", ioctlParams.HRoot)
			}
			fi.fd.dev.nvp.holdReservedClient(ioctlParams.HRoot)
		}
		client.freeMu.Unlock()
	} else {
		free()
	}
	unlock()
	for _, release := range deferReleases {
		release()
	}
	if err != nil {
		return n, err
	}

	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	return n, nil
}

func rmControl(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS54_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS54Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	// The host driver does not check that the request can use the client
	// if it has the result of the control in its cache, or if the control
	// is a legacy GSS control. See
	// src/nvidia/src/kernel/rmapi/control.c:_rmapiRmControl() and
	// RmGssLegacyRpcCmd() in
	// src/nvidia/interface/deprecated/rmapi_gss_legacy_control.c.
	if !fi.checkClients(clientOwned, ioctlParams.HClient) {
		return 0, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}

	// Cmd determines the type of Params.
	if log.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: control command %#x, object %#x", ioctlParams.Cmd, ioctlParams.HObject.Val)
	}
	if ioctlParams.Cmd&nvgpu.RM_GSS_LEGACY_MASK != 0 {
		// This is a "legacy GSS control" that is implemented by the GPU System
		// Processor (GSP). Consequently, its parameters cannot reasonably
		// contain application pointers, and the control is in any case
		// undocumented.
		// See
		// src/nvidia/src/kernel/rmapi/entry_points.c:_nv04ControlWithSecInfo()
		// =>
		// src/nvidia/interface/deprecated/rmapi_deprecated_control.c:RmDeprecatedGetControlHandler()
		// =>
		// src/nvidia/interface/deprecated/rmapi_gss_legacy_control.c:RmGssLegacyRpcCmd().
		return rmControlSimple(fi, &ioctlParams)
	}
	if (ioctlParams.Cmd>>16)&0xffff == nvgpu.NV2081_BINAPI {
		// NV2081_BINAPI forwards all control commands to the GSP in
		// src/nvidia/src/kernel/rmapi/binary_api.c:binapiControl_IMPL().
		// Consequently, its parameters cannot reasonably contain pointers.
		return rmControlSimple(fi, &ioctlParams)
	}
	// Implementers:
	// - Top two bytes of Cmd specifies class; third byte specifies category;
	// fourth byte specifies "message ID" (command within class/category).
	//   e.g. 0x800288:
	//   - Class 0x0080 => look in
	//   src/common/sdk/nvidia/inc/ctrl/ctrl0080/ctrl0080base.h for categories.
	//   - Category 0x02 => NV0080_CTRL_GPU => look in
	//   src/common/sdk/nvidia/inc/ctrl/ctrl0080/ctrl0080gpu.h for
	//   `#define NV0080_CTRL_CMD_GPU_QUERY_SW_STATE_PERSISTENCE (0x800288)`
	//   and accompanying documentation, parameter type.
	// - If this fails, or to find implementation, grep for `methodId=.*0x<Cmd
	// in lowercase hex without leading 0s>` to find entry in g_*_nvoc.c;
	// implementing function is is "pFunc".
	// - Add symbol definition to //pkg/abi/nvgpu. Parameter type definition is
	// only required for non-simple commands.
	// - Add handling below.
	result, err := fi.fd.dev.nvp.abi.controlCmd[ioctlParams.Cmd].handle(fi, &ioctlParams)
	if err != nil {
		if handleErr, ok := err.(*errHandler); ok {
			fi.ctx.Warningf("nvproxy: %v for control command %#x (paramsSize=%d)", handleErr, ioctlParams.Cmd, ioctlParams.ParamsSize)
			// See src/nvidia/src/libraries/resserv/src/rs_resource.c:resControlLookup_IMPL()
			// when pEntry is null.
			ioctlParams.Status = nvgpu.NV_ERR_NOT_SUPPORTED
			_, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr)
			return 0, err
		}
	}
	return result, err
}

func rmControlSimple(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	if ioctlParams.ParamsSize == 0 {
		if ioctlParams.Params != 0 {
			return 0, linuxerr.EINVAL
		}
		return rmControlInvoke[byte](fi, ioctlParams, nil)
	}
	if ioctlParams.Params == 0 {
		return 0, linuxerr.EINVAL
	}
	if ioctlParams.ParamsSize > nvgpu.RMAPI_PARAM_COPY_MAX_PARAMS_SIZE {
		return 0, linuxerr.EINVAL
	}

	ctrlParams := make([]byte, ioctlParams.ParamsSize)
	if _, err := fi.t.CopyInBytes(addrFromP64(ioctlParams.Params), ctrlParams); err != nil {
		return 0, err
	}
	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams[0])
	if err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ioctlParams.Params), ctrlParams); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlHasFrontendFD[Params any, PtrParams hasFrontendFDPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParamsValue Params
	ctrlParams := PtrParams(&ctrlParamsValue)
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}

	origFD := ctrlParams.GetFrontendFD()
	ctlFileGeneric, _ := fi.t.FDTable().Get(origFD)
	if ctlFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer ctlFileGeneric.DecRef(fi.ctx)
	ctlFile, ok := ctlFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	ctrlParams.SetFrontendFD(ctlFile.hostFD)
	n, err := rmControlInvoke(fi, ioctlParams, ctrlParams)
	ctrlParams.SetFrontendFD(origFD)
	if err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

// ctrlImportFromFD is ctrlHasFrontendFD for a control command that imports
// objects from the file into the client of the request. See RmImportObject()
// in src/nvidia/arch/nvalloc/unix/src/rmobjexportimport.c.
func ctrlImportFromFD[Params any, PtrParams hasFrontendFDAndImportedObjectsPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParamsValue Params
	ctrlParams := PtrParams(&ctrlParamsValue)
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}

	origFD := ctrlParams.GetFrontendFD()
	ctlFileGeneric, _ := fi.t.FDTable().Get(origFD)
	if ctlFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	// The file is released after unlock: its release can free clients.
	defer ctlFileGeneric.DecRef(fi.ctx)
	ctlFile, ok := ctlFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	nvp := fi.fd.dev.nvp
	client, unlock, clientStatus := fi.lockRequestClient(ioctlParams.HClient)
	if client == nil {
		return 0, frontendFailWithStatus(fi, ioctlParams, clientStatus)
	}
	// If the request fails, the host driver can free the objects that the
	// request names. Refuse a request that names the client or an object
	// of the client, so that the host driver frees no object that nvproxy
	// has a record of. The statuses are from
	// clientValidateNewResourceHandle_IMPL() in
	// src/nvidia/src/libraries/resserv/src/rs_client.c.
	for _, h := range ctrlParams.ObjectsFreedOnFailure() {
		status := uint32(nvgpu.NV_OK)
		if h.Val != 0 && h == ioctlParams.HClient {
			status = nvgpu.NV_ERR_INVALID_OBJECT_HANDLE
		} else if _, ok := client.resources[h]; ok {
			status = nvgpu.NV_ERR_INSERT_DUPLICATE_NAME
		}
		if status != nvgpu.NV_OK {
			unlock()
			return 0, frontendFailWithStatus(fi, ioctlParams, status)
		}
	}
	ctrlParams.SetFrontendFD(ctlFile.hostFD)
	// Record the objects before the copy to the application, which can
	// fail after the host driver imported them.
	n, err := rmControlInvokeHost(fi, ioctlParams, ctrlParams)
	ctrlParams.SetFrontendFD(origFD)
	if err == nil && ioctlParams.Status == nvgpu.NV_OK {
		parentH, objects := ctrlParams.ImportedObjects()
		// nvproxy does not know the class of an imported object.
		if _, ok := client.resources[parentH]; ok {
			for _, h := range objects {
				nvp.objAdd(fi.ctx, client, h, 0 /* c */, &importedObject{}, parentH)
			}
		} else {
			noticeLog.Warningf("nvproxy: imported objects of the client %v have the unknown parent %v", ioctlParams.HClient, parentH)
		}
	} else {
		// The host driver can have freed objects with these handles,
		// and the objects below them. Their share policy lists must
		// not apply to later objects.
		for _, h := range ctrlParams.ObjectsFreedOnFailure() {
			delete(client.unknownShares, h)
			client.forgetUnknownShares()
		}
	}
	unlock()
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

// ctrlOsUnixMemacctGetLimits translates cgroupFd. Compare
// src/nvidia/arch/nvalloc/unix/src/os.c:cliresCtrlCmdOsUnixMemacctGetLimits_IMPL().
func ctrlOsUnixMemacctGetLimits(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV0000_CTRL_OS_UNIX_MEMACCT_GET_LIMITS_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}

	origCgroupFD := ctrlParams.CgroupFD
	if origCgroupFD != nvgpu.NV0000_CTRL_CMD_OS_UNIX_MEMACCT_CURRENT_PROCESS {
		// The driver only accepts cgroup v2 directory FDs; see (Linux)
		// kernel/cgroup/cgroup.c:cgroup_get_from_fd().
		if _, err := fi.t.GetCgroup2NodeFromFD(uint64(origCgroupFD)); err != nil {
			return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
		}
		// The sentry's cgroup is the nearest host ancestor of every sandbox
		// cgroup, and is what the driver uses for CURRENT_PROCESS.
		ctrlParams.CgroupFD = nvgpu.NV0000_CTRL_CMD_OS_UNIX_MEMACCT_CURRENT_PROCESS
	}

	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams)
	ctrlParams.CgroupFD = origCgroupFD
	if err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlMemoryMulticastFabricAttachGPU(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV00FD_CTRL_ATTACH_GPU_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}

	origDevDescriptor := ctrlParams.DevDescriptor
	devDescriptor, _ := fi.t.FDTable().Get(int32(origDevDescriptor))
	if devDescriptor == nil {
		return 0, linuxerr.EINVAL
	}
	defer devDescriptor.DecRef(fi.ctx)
	devDesc, ok := devDescriptor.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	ctrlParams.DevDescriptor = uint64(devDesc.hostFD)
	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams)
	ctrlParams.DevDescriptor = origDevDescriptor
	// Note that ctrlParams.CopyOut() is not called here because
	// NV00FD_CTRL_ATTACH_GPU_PARAMS is an input-only parameter.
	return n, err
}

// Check parameter size against the limit of how much can be copied in. It
// returns true if the param size is within limit. If not, caller should return
// NV_ERR_INVALID_ARGUMENT status to the application. Compare
// src/nvidia/src/kernel/rmapi/param_copy.c:rmapiParamsAcquire().
// To find `numElems` and `sizeOfElem` values for a given control command, see
// src/nvidia/src/kernel/rmapi/embedded_param_copy.c:embeddedParamCopyIn() =>
// case <CONTROL CMD> => RMAPI_PARAM_COPY_INIT(..., numElems, sizeOfElem).
func rmapiParamsSizeCheck(numElems uint32, sizeOfElem uint32) bool {
	if numElems == 0 {
		// The individual implementations of rmapi commands return
		// NV_ERR_INVALID_ARGUMENT when numElems is 0. Some examples are:
		// - subdeviceCtrlCmdFbGetInfo_IMPL()
		// - deviceCtrlCmdKGrGetInfo_IMPL() => _kgraphicsCtrlCmdGrGetInfoV2()
		return false
	}
	// Cast to uint64 to handle overflows. In the driver, this is handled by
	// portSafeMulU32().
	return uint64(numElems)*uint64(sizeOfElem) <= nvgpu.RMAPI_PARAM_COPY_MAX_PARAMS_SIZE
}

func ctrlClientSystemGetBuildVersion(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV0000_CTRL_SYSTEM_GET_BUILD_VERSION_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}

	if ctrlParams.PDriverVersionBuffer == 0 || ctrlParams.PVersionBuffer == 0 || ctrlParams.PTitleBuffer == 0 {
		// No strings are written if any are null. See
		// src/nvidia/interface/deprecated/rmapi_deprecated_control.c:V2_CONVERTER(_NV0000_CTRL_CMD_SYSTEM_GET_BUILD_VERSION).
		return ctrlClientSystemGetBuildVersionInvoke(fi, ioctlParams, &ctrlParams, nil, nil, nil)
	}

	// Need to buffer strings for copy-out.
	if ctrlParams.SizeOfStrings == 0 {
		return 0, linuxerr.EINVAL
	}
	// The driver internally uses NV0000_CTRL_CMD_SYSTEM_GET_BUILD_VERSION_V2 to
	// fetch the version strings, which has a maximum string size limit. Any
	// extra buffer space provided by the user is ignored.
	ctrlParams.SizeOfStrings = min(ctrlParams.SizeOfStrings, nvgpu.NV0000_CTRL_SYSTEM_GET_BUILD_VERSION_V2_MAX_STRING_SIZE)
	driverVersionBuf := make([]byte, ctrlParams.SizeOfStrings)
	versionBuf := make([]byte, ctrlParams.SizeOfStrings)
	titleBuf := make([]byte, ctrlParams.SizeOfStrings)
	n, err := ctrlClientSystemGetBuildVersionInvoke(fi, ioctlParams, &ctrlParams, &driverVersionBuf[0], &versionBuf[0], &titleBuf[0])
	if err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ctrlParams.PDriverVersionBuffer), driverVersionBuf); err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ctrlParams.PVersionBuffer), versionBuf); err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ctrlParams.PTitleBuffer), titleBuf); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlGetNvU32List(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.RmapiParamNvU32List
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	var list []uint32
	if ctrlParams.List != 0 {
		if !rmapiParamsSizeCheck(ctrlParams.NumElems, 4 /* sizeof(NvU32) */) {
			return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
		}
		list = make([]uint32, ctrlParams.NumElems)
		if _, err := primitive.CopyUint32SliceIn(fi.t, addrFromP64(ctrlParams.List), list); err != nil {
			return 0, err
		}
	}
	return ctrlGetNvU32ListInvoke(fi, ioctlParams, &ctrlParams, list)
}

func ctrlDevGetCaps(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV0080_CTRL_GET_CAPS_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	if !rmapiParamsSizeCheck(ctrlParams.CapsTblSize, 1) {
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
	}
	capsTbl := make([]byte, ctrlParams.CapsTblSize)
	// No need to copy into capsTbl from ctrlParams.CapsTbl. All callers specify
	// RMAPI_PARAM_COPY_FLAGS_SKIP_COPYIN and RMAPI_PARAM_COPY_FLAGS_ZERO_BUFFER
	// in src/nvidia/src/kernel/rmapi/embedded_param_copy.c:embeddedParamCopyIn().
	return ctrlDevGRGetCapsInvoke(fi, ioctlParams, &ctrlParams, capsTbl)
}

func ctrlRegisterVASpace(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV503C_CTRL_REGISTER_VA_SPACE_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	client, unlock, status := fi.lockRequestClient(ioctlParams.HClient)
	if client == nil {
		return 0, frontendFailWithStatus(fi, ioctlParams, status)
	}
	// The copies to the application come after unlock: they can wait for
	// a lock of the MM that is held while objsMu is locked.
	n, err := rmControlInvokeHost(fi, ioctlParams, &ctrlParams)
	if err == nil && ioctlParams.Status == nvgpu.NV_OK {
		// src/nvidia/src/kernel/gpu/bus/third_party_p2p.c:CliAddThirdPartyP2PVASpace()
		// => refAddDependant()
		// CliDelThirdPartyP2PVASpace() retains this dependency on unregister.
		client.objAddDep(ioctlParams.HObject, ctrlParams.HVASpace)
	}
	unlock()
	if err != nil {
		return n, err
	}
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

// ctrlNvencSwSessionUpdateInfo translates the embedded timestamp buffer. Compare
// src/nvidia/src/kernel/gpu/nvenc/nvencsessionctrl.c:nvencsessionCtrlCmdNvencSwSessionUpdateInfo_IMPL().
func ctrlNvencSwSessionUpdateInfo(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NVA0BC_CTRL_NVENC_SW_SESSION_UPDATE_INFO_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	// rmapi/param_copy.c:rmapiParamsAcquire() requires the embedded pointer
	// and size to be either both zero or both nonzero.
	if ctrlParams.TimestampBufferSize > nvgpu.NVA0BC_CTRL_CMD_NVENC_MAX_BUFFER_ENTRIES ||
		(ctrlParams.TimestampBufferSize == 0) != (ctrlParams.TimestampBuffer == 0) {
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
	}
	var timestampBuffer []byte
	if ctrlParams.TimestampBufferSize != 0 {
		timestampBuffer = make([]byte, int(ctrlParams.TimestampBufferSize)*(*nvgpu.NVA0BC_CTRL_NVENC_TIMESTAMP)(nil).SizeBytes())
	}
	n, err := ctrlNvencSwSessionUpdateInfoInvoke(fi, ioctlParams, &ctrlParams, timestampBuffer)
	if err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlSubdevFIFODisableChannels(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV2080_CTRL_FIFO_DISABLE_CHANNELS_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	// This pointer must be NULL; see
	// src/nvidia/src/kernel/gpu/fifo/kernel_fifo_ctrl.c:subdeviceCtrlCmdFifoDisableChannels_IMPL().
	// Consequently, we don't need to translate it, but we do want to ensure
	// that it actually is NULL.
	if ctrlParams.PRunlistPreemptEvent != 0 {
		return 0, linuxerr.EINVAL
	}
	numChannels := min(int(ctrlParams.NumChannels), len(ctrlParams.HClientList))
	if !fi.checkOtherClients(clientOwned, ioctlParams.HClient, ctrlParams.HClientList[:numChannels]...) {
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams)
	if err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlGpuGetIDInfo(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParams nvgpu.NV0000_CTRL_GPU_GET_ID_INFO_PARAMS
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}

	// szName is not used anywhere in the driver, so we explicitly set it to null.
	// See src/nvidia/src/kernel/gpu_mgr/gpu_mgr.c::gpumgrGetGpuIdInfo().
	ctrlParams.SzName = 0

	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParams)
	if err != nil {
		return n, err
	}
	_, err = ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params))
	return n, err
}

func rmAlloc(fi *frontendIoctlState) (uintptr, error) {
	var isNVOS64 bool
	switch fi.ioctlParamsSize {
	case nvgpu.SizeofNVOS21Parameters:
	case nvgpu.SizeofNVOS64Parameters:
		isNVOS64 = true
	default:
		return 0, linuxerr.EINVAL
	}
	// Copy in parameters and convert to NVOS64Parameters, which is a super
	// set of all parameter types we support.
	buf := nvgpu.GetRmAllocParamObj(isNVOS64)
	if _, err := buf.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	ioctlParams := buf.ToOS64()

	// hClass determines the type of pAllocParms.
	if err := fixupHClass(fi, &ioctlParams); err != nil {
		return 0, err
	}
	if log.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: allocation class %v", ioctlParams.HClass)
	}
	if !ioctlParams.HClass.IsRootClient() {
		if _, status := fi.requestClient(ioctlParams.HRoot); status != nvgpu.NV_OK {
			return 0, rmAllocFailWithStatus(fi, &ioctlParams, isNVOS64, status)
		}
	}
	// Implementers:
	// - To map hClass to a symbol, look in
	// src/nvidia/generated/g_allclasses.h.
	// - See src/nvidia/src/kernel/rmapi/resource_list.h for table mapping class
	// ("External Class") to the type of pAllocParms ("Alloc Param Info") and
	// the class whose constructor interprets it ("Internal Class").
	// - Add symbol and parameter type definitions to //pkg/abi/nvgpu.
	// - Check constructor for calls to refAddDependant(),
	// sessionAddDependant(), or sessionAddDependency(), which need to be
	// mirrored by dependencies in the call to nvproxy.objAddLocked().
	// - Add handling below.
	result, err := fi.fd.dev.nvp.abi.allocationClass[ioctlParams.HClass].handle(fi, &ioctlParams, isNVOS64)
	if err != nil {
		if handleErr, ok := err.(*errHandler); ok {
			fi.ctx.Warningf("nvproxy: %v for allocation class %v", handleErr, ioctlParams.HClass)
			// Compare
			// src/nvidia/src/kernel/rmapi/alloc_free.c:serverAllocResourceUnderLock(),
			// when RsResInfoByExternalClassId() is null.
			ioctlParams.Status = nvgpu.NV_ERR_INVALID_CLASS
			outIoctlParams := nvgpu.GetRmAllocParamObj(isNVOS64)
			outIoctlParams.FromOS64(ioctlParams)
			// Any copy-out error from
			// src/nvidia/src/kernel/rmapi/alloc_free.c:serverAllocApiCopyOut() is
			// discarded.
			outIoctlParams.CopyOut(fi.t, fi.ioctlParamsAddr)
			return 0, nil
		}
	}
	return result, err
}

// See src/nvidia/src/kernel/rmapi/alloc_free.c:_fixupAllocParams().
func fixupHClass(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS) error {
	// "NV01_EVENT isn't a valid class to allocate so overwrite it with the
	// subclass from the event params."
	if ioctlParams.HClass == nvgpu.NV01_EVENT {
		var allocParams nvgpu.NV0005_ALLOC_PARAMETERS
		if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
			return err
		}
		if ioctlParams.HClass != allocParams.HClass {
			if log.IsLogging(log.Debug) {
				fi.ctx.Debugf("nvproxy: overwriting allocation class %#08x with %#08x", ioctlParams.HClass, allocParams.HClass)
			}
			ioctlParams.HClass = allocParams.HClass
		}
	}
	return nil
}

// rmAllocSimple implements NV_ESC_RM_ALLOC for classes whose parameters don't
// contain any pointers or file descriptors requiring translation, and whose
// objects require no special handling and depend only on their parents.
//
// Unlike frontendIoctlSimple and rmControlSimple, rmAllocSimple requires the
// parameter type since the parameter's size is otherwise unknown.
func rmAllocSimple[Params any, PtrParams marshalPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams[Params, PtrParams](fi, ioctlParams, isNVOS64, addSimpleObjDepParentLocked)
}

// addSimpleObjDepParentLocked implements rmAllocInvoke.addObjLocked for
// classes that require no special handling and depend only on their parents.
func addSimpleObjDepParentLocked[Params any](fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *Params) {
	o := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
	fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, o, ioctlParams.HObjectParent)
	if ioctlParams.HClass == nvgpu.NV01_MEMORY_LOCAL_USER && allocParams != nil {
		// The host driver set the size that it allocated.
		switch p := any(allocParams).(type) {
		case *nvgpu.NV_MEMORY_ALLOCATION_PARAMS:
			o.setVideoMemory(p.Size)
		case *nvgpu.NV_MEMORY_ALLOCATION_PARAMS_V545:
			o.setVideoMemory(p.Size)
		}
	}
}

func rmAllocSimpleParams[Params any, PtrParams marshalPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool, objAddLocked func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *Params)) (uintptr, error) {
	return rmAllocCheckedParams[Params, PtrParams](fi, ioctlParams, isNVOS64, nil, objAddLocked)
}

// rmAllocOtherClients implements NV_ESC_RM_ALLOC for classes whose
// parameters can name clients other than the client of the request. check
// returns NV_OK, or the status that refuses the request. This status can
// be different from the status of the host driver. check also makes the
// request run with these clients locked. The new object records them. If
// deps is not nil, it returns the handles that the new object depends on,
// in addition to its parent.
func rmAllocOtherClients[Params any, PtrParams hasOtherClientsPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool, check func(allocParams *Params, others []nvgpu.Handle) uint32, deps func(allocParams *Params) []nvgpu.Handle) (uintptr, error) {
	nvp := fi.fd.dev.nvp
	var others []clientRef
	return rmAllocCheckedParams[Params, PtrParams](fi, ioctlParams, isNVOS64, func(allocParams PtrParams) uint32 {
		clients := otherClientHandles(ioctlParams.HRoot, allocParams.OtherClients())
		if len(clients) == 0 {
			return nvgpu.NV_OK
		}
		// Record the clients that the request to the host driver runs
		// with. A client with the same handle can replace one of them
		// between this check and the request.
		fi.lockedRefs = &others
		return check((*Params)(allocParams), clients)
	}, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *Params) {
		obj := newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams)
		obj.otherClients = others
		var depHs []nvgpu.Handle
		if deps != nil && allocParams != nil {
			depHs = deps(allocParams)
		}
		nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, obj, ioctlParams.HObjectParent, depHs...)
	})
}

// rmAllocProfilerDevice implements NV_ESC_RM_ALLOC for
// MAXWELL_PROFILER_DEVICE. From the version 580, with client handle
// validation (PDB_PROP_SYS_VALIDATE_CLIENT_HANDLE) and for a process that
// is not root, the host driver requires that the client of the request
// and the client that the parameters name are of the same user or
// process. See profilerDevConstruct_IMPL() in
// src/nvidia/src/kernel/gpu/hwpm/profiler_v2/kern_profiler_v2.c.
func rmAllocProfilerDevice(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocOtherClients(fi, ioctlParams, isNVOS64, func(allocParams *nvgpu.NVB2CC_ALLOC_PARAMETERS, others []nvgpu.Handle) uint32 {
		client := fi.fd.dev.nvp.knownClient(ioctlParams.HRoot)
		if client == nil || !fi.checkClientsFor(clientSameUser, client.owner, others...) {
			return nvgpu.NV_ERR_INVALID_CLIENT
		}
		return nvgpu.NV_OK
	}, nil)
}

// rmAllocCheckedParams is rmAllocSimpleParams with a check of the allocation
// parameters. If check is not nil and returns a status other than NV_OK,
// the allocation fails with that status.
func rmAllocCheckedParams[Params any, PtrParams marshalPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool, check func(allocParams PtrParams) uint32, objAddLocked func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *Params)) (uintptr, error) {
	if ioctlParams.PAllocParms == 0 {
		return rmAllocInvoke[Params](fi, ioctlParams, nil, isNVOS64, objAddLocked)
	}

	var allocParamsValue Params
	allocParams := PtrParams(&allocParamsValue)
	// The driver derives the alloc param size from the class and ignores the
	// client-supplied ioctlParams.ParamsSize; see
	// src/nvidia/src/kernel/rmapi/alloc_free.c:serverAllocApiCopyIn() =>
	// rmapiGetClassAllocParamSize(). nvproxy copies in the fixed-size struct for
	// the class, so ParamsSize needs no validation.
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}
	if check != nil {
		if status := check(allocParams); status != nvgpu.NV_OK {
			return 0, rmAllocFailWithStatus(fi, ioctlParams, isNVOS64, status)
		}
	}
	n, err := rmAllocInvoke(fi, ioctlParams, allocParams, isNVOS64, objAddLocked)
	if err != nil {
		return n, err
	}
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocNoParams(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocInvoke[byte](fi, ioctlParams, nil, isNVOS64, addSimpleObjDepParentLocked)
}

// rmAllocEventBuffer handles NV_EVENT_BUFFER allocation.
func rmAllocEventBuffer(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	var allocParams nvgpu.NV_EVENT_BUFFER_ALLOC_PARAMETERS
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}
	if allocParams.HBufferHeader.Val == 0 {
		fi.ctx.Warningf("nvproxy: rejecting NV_EVENT_BUFFER allocation with HBufferHeader == 0 (no translation available)")
		return 0, linuxerr.EINVAL
	}

	// notificationHandle is a frontend FD, which the driver translates for
	// non-kernel clients; 0 leaves the event buffer without a notification
	// handle. See
	// src/nvidia/src/kernel/rmapi/event_buffer.c:eventbufferConstruct_IMPL()
	// => osUserHandleToKernelPtr().
	origNotificationHandle := allocParams.NotificationHandle
	if origNotificationHandle != 0 {
		eventFileGeneric, _ := fi.t.FDTable().Get(int32(origNotificationHandle))
		if eventFileGeneric == nil {
			return 0, linuxerr.EINVAL
		}
		defer eventFileGeneric.DecRef(fi.ctx)
		eventFile, ok := eventFileGeneric.Impl().(*frontendFD)
		if !ok {
			return 0, linuxerr.EINVAL
		}
		allocParams.NotificationHandle = uint64(eventFile.hostFD)
	}

	n, err := rmAllocInvoke(fi, ioctlParams, &allocParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_EVENT_BUFFER_ALLOC_PARAMETERS) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, &miscObject{}, ioctlParams.HObjectParent, allocParams.HBufferHeader, allocParams.HRecordBuffer, allocParams.HVardataBuffer)
	})
	if err != nil {
		return n, err
	}

	allocParams.NotificationHandle = origNotificationHandle
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocRootClient(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	if !ioctlParams.HClass.IsRootClient() {
		panic(fmt.Sprintf("rmAllocRootClient() was invoked with HClass whose IsRootClient()==false: %#x", ioctlParams.HClass))
	}
	// The copies from and to the application run without registerMu
	// locked, because they can take a long time.
	var (
		allocParams     *nvgpu.Handle
		rightsRequested nvgpu.RS_ACCESS_MASK
	)
	if ioctlParams.PAllocParms != 0 {
		allocParams = new(nvgpu.Handle)
		if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
			return 0, err
		}
	}
	if ioctlParams.PRightsRequested != 0 {
		if _, err := rightsRequested.CopyIn(fi.t, addrFromP64(ioctlParams.PRightsRequested)); err != nil {
			return 0, err
		}
	}
	n, status, err := rmAllocRootClientLocked(fi, ioctlParams, allocParams, &rightsRequested)
	if status != nvgpu.NV_OK {
		return 0, rmAllocFailWithStatus(fi, ioctlParams, isNVOS64, status)
	}
	if err != nil {
		return n, err
	}
	if err := rmAllocCopyOut(fi, ioctlParams, isNVOS64, &rightsRequested); err != nil {
		return n, err
	}
	if allocParams != nil {
		if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
			return n, err
		}
	}
	return n, nil
}

// maxHeldClients is the number of clients with a reserved handle that one
// allocation of a client keeps on the host before it fails.
const maxHeldClients = 64

// rmAllocRootClientLocked sends the allocation of a client to the host
// driver and records the client. The results are those of rmAllocInvokeHost.
func rmAllocRootClientLocked(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, allocParams *nvgpu.Handle, rightsRequested *nvgpu.RS_ACCESS_MASK) (uintptr, uint32, error) {
	fi.fd.registerMu.RLock()
	defer fi.fd.registerMu.RUnlock()
	fd := fi.fd
	if ctlFD := fd.memmapFile.ctlFD; ctlFD != nil {
		// The host driver gives a client that is allocated on a registered
		// file to the file that it is registered to.
		fd = ctlFD
		fd.registerMu.RLock()
		defer fd.registerMu.RUnlock()
		if fd.memmapFile.ctlFD != nil {
			// The host driver checks the requests on fd against a third file, so
			// frontendFDMemmapFile.Close could not free the client.
			refusalLog.Warningf("nvproxy: allocation of a client on a file that is registered to a registered file")
			return 0, nvgpu.NV_ERR_NOT_SUPPORTED, nil
		}
	}
	nvp := fi.fd.dev.nvp
	// The application chose the handle if HRoot is not null. The host
	// driver gives this status for the handle of a client that exists.
	chosen := ioctlParams.HRoot.Val != nvgpu.NV01_NULL_OBJECT
	if chosen && nvp.clientReserved(ioctlParams.HRoot) {
		refusalLog.Warningf("nvproxy: the client handle %v is reserved", ioctlParams.HRoot)
		return 0, nvgpu.NV_ERR_INSERT_DUPLICATE_NAME, nil
	}
	origIoctlParams, origRights := *ioctlParams, *rightsRequested
	var origAllocParams nvgpu.Handle
	if allocParams != nil {
		origAllocParams = *allocParams
	}
	// held are the clients that the host driver made with a reserved
	// handle. They stay on the host until the end, so that the host
	// driver gives another handle to each new request. They are not in
	// nvp.clients, so no request can name them.
	held := make(map[nvgpu.Handle]struct{})
	defer func() {
		for clientH := range held {
			if status, err := rmFreeClientOnHost(fi.fd.hostFD, clientH); err != nil || status != nvgpu.NV_OK {
				fi.ctx.Warningf("nvproxy: failed to free the client %v, whose handle is reserved: status=%#x, err=%v", clientH, status, err)
				continue
			}
			nvp.holdReservedClient(clientH)
		}
	}()
	// The host driver gives no handle of a client that exists, so the
	// handles in held are different. If the host driver gives a handle
	// in held again, or maxHeldClients handles are in held, the request
	// fails.
	for {
		reserved := false
		n, status, err := rmAllocInvokeHost(fi, ioctlParams, allocParams, rightsRequested, func(fi *frontendIoctlState, _ *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.Handle) {
			client := newRootClient(fd, ioctlParams, rightsRequested, allocParams)
			client.owner = fi.identity()
			// Requests can read these fields as soon as the client is in
			// nvp.clients. They can lock the client only after objAdd.
			client.initObject(nvp, ioctlParams.HObjectNew, ioctlParams.HClass)
			client.objsMu.Lock()
			defer client.objsMu.Unlock()
			nvp.clientsMu.Lock()
			if nvp.reservedClients[ioctlParams.HObjectNew] != nil {
				// A live device names a freed client with this handle, and
				// the host driver can still look the handle up. See
				// nvproxy.reservedClients.
				nvp.clientsMu.Unlock()
				reserved = true
				return
			}
			nvp.lastClientID++
			client.id = nvp.lastClientID
			if _, ok := nvp.clients[ioctlParams.HObjectNew]; ok {
				noticeLog.Warningf("nvproxy: client handle %v already in use", ioctlParams.HObjectNew)
			}
			nvp.clients[ioctlParams.HObjectNew] = client
			if fd.clients == nil {
				fd.clients = make(map[*rootClient]struct{})
			}
			fd.clients[client] = struct{}{}
			nvp.clientsMu.Unlock()
			nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, client, nvgpu.Handle{Val: nvgpu.NV01_NULL_OBJECT} /* parentH */)
		})
		if !reserved {
			return n, status, err
		}
		clientH := ioctlParams.HObjectNew
		_, again := held[clientH]
		held[clientH] = struct{}{}
		*ioctlParams, *rightsRequested = origIoctlParams, origRights
		if allocParams != nil {
			*allocParams = origAllocParams
		}
		if chosen {
			// The handle was reserved after the check above.
			refusalLog.Warningf("nvproxy: the client handle %v is reserved", clientH)
			return 0, nvgpu.NV_ERR_INSERT_DUPLICATE_NAME, nil
		}
		if again {
			refusalLog.Warningf("nvproxy: the host driver gave the handle %v of a client that exists", clientH)
			return 0, nvgpu.NV_ERR_INSUFFICIENT_RESOURCES, nil
		}
		if len(held) >= maxHeldClients {
			refusalLog.Warningf("nvproxy: the host driver gave %d reserved client handles to one request", len(held))
			return 0, nvgpu.NV_ERR_INSUFFICIENT_RESOURCES, nil
		}
	}
}

func rmAllocEventOSEvent(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	var allocParams nvgpu.NV0005_ALLOC_PARAMETERS
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}
	eventFileGeneric, _ := fi.t.FDTable().Get(int32(allocParams.Data))
	if eventFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer eventFileGeneric.DecRef(fi.ctx)
	eventFile, ok := eventFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}
	origData := allocParams.Data
	allocParams.Data = nvgpu.P64(uint64(eventFile.hostFD))

	if !fi.checkOtherClients(clientOwned, ioctlParams.HRoot, allocParams.OtherClients()...) {
		return 0, rmAllocFailWithStatus(fi, ioctlParams, isNVOS64, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	n, err := rmAllocInvoke(fi, ioctlParams, &allocParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV0005_ALLOC_PARAMETERS) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, &miscObject{}, ioctlParams.HObjectParent)
	})
	if err != nil {
		return n, err
	}

	allocParams.Data = origData
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocMemoryVirtual(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_MEMORY_VIRTUAL_ALLOCATION_PARAMS) {
		// See
		// src/nvidia/src/kernel/mem_mgr/virt_mem_range.c:vmrangeConstruct_IMPL()
		// => refAddDependant().
		var hvaSpace nvgpu.Handle
		if allocParams != nil {
			hvaSpace = allocParams.HVASpace
		}
		if hvaSpace.Val == nvgpu.NV_MEMORY_VIRTUAL_SYSMEM_DYNAMIC_HVASPACE {
			// hvaSpace is not added as a dependency when it is
			// NV_MEMORY_VIRTUAL_SYSMEM_DYNAMIC_HVASPACE or NV01_NULL_OBJECT. Set it
			// to NV01_NULL_OBJECT, which is ignored in nvp.objAdd().
			hvaSpace.Val = nvgpu.NV01_NULL_OBJECT
		}
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent, hvaSpace)
	})
}

func rmAllocSMDebuggerSession(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocOtherClients(fi, ioctlParams, isNVOS64, func(allocParams *nvgpu.NV83DE_ALLOC_PARAMETERS, others []nvgpu.Handle) uint32 {
		// The host driver requires that the object of the other client
		// gives the client of the request the right to debug it. The
		// objsMu of the other client stays locked from the check to the
		// end of the request to the host driver, so the object and its
		// share policies stay those of the check.
		if !fi.checkClients(clientKnown, others...) {
			return nvgpu.NV_ERR_INVALID_CLIENT
		}
		fi.objsWith = allocParams.HAppClient
		fi.objsCheck = func(client, appClient *rootClient) uint32 {
			// The host driver must get the client of this check, not a
			// later client with the same handle.
			for i := range fi.clientsToLock {
				if fi.clientsToLock[i].handle == allocParams.HAppClient {
					fi.clientsToLock[i].id = appClient.id
				}
			}
			if !appClient.sharesRight(allocParams.HClass3DObject, nvgpu.RS_ACCESS_DEBUG, client, client.owner) {
				refusalLog.Warningf("nvproxy: the client %v has no right to debug the object %v:%v", ioctlParams.HRoot, allocParams.HAppClient, allocParams.HClass3DObject)
				return nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
			}
			return nvgpu.NV_OK
		}
		return nvgpu.NV_OK
	}, func(allocParams *nvgpu.NV83DE_ALLOC_PARAMETERS) []nvgpu.Handle {
		// Compare
		// src/nvidia/src/kernel/gpu/gr/kernel_sm_debugger_session.c:ksmdbgssnConstruct_IMPL()
		// => _ShareDebugger() => sessionAddDependency/sessionAddDependant();
		// the driver indirects through a per-KernelGraphicsObject
		// RmDebuggerSession, which we elide for dependency tracking. An
		// object of another client is not tracked as a dependency. A null
		// hAppClient is the client of the request.
		if allocParams.HAppClient.Val != nvgpu.NV01_NULL_OBJECT && allocParams.HAppClient != ioctlParams.HRoot {
			return nil
		}
		return []nvgpu.Handle{allocParams.HClass3DObject}
	})
}

func rmAllocContextDMA(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CONTEXT_DMA_ALLOCATION_PARAMS) {
		// See
		// src/nvidia/src/kernel/gpu/mem_mgr/context_dma.c:ctxdmaConstruct_IMPL()
		// => refAddDependant().
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent, allocParams.HMemory)
	})
}

func rmAllocChannelGroup(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS) {
		// See
		// src/nvidia/src/kernel/gpu/fifo/kernel_channel_group_api.c:kchangrpapiConstruct_IMPL()
		// => refAddDependant().
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent, allocParams.HVASpace)
		// Note: When the channel group's engine type is GR, which is always
		// true unless MIG is enabled, kchangrpapiConstruct_IMPL() constructs a
		// KERNEL_GRAPHICS_CONTEXT whose lifetime is the same as the channel
		// group's (the graphics context is freed when the channel group is).
		// Channels, context shares, and graphics objects depend on this
		// graphics context rather than the channel group. Consequently, if MIG
		// is enabled, these might not depend on the channel group at all.
		// Since nvproxy currently does not support MIG, we represent these
		// dependencies as unconditionally on the channel group instead.
	})
}

// rmAllocChannelGroupV615 is the same as rmAllocChannelGroup, but for
// 615.71.09.
func rmAllocChannelGroupV615(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS_V615) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent, allocParams.HVASpace)
	})
}

// rmAllocChannelGroupV620 is the same as rmAllocChannelGroup, but for
// 620.70.06.
func rmAllocChannelGroupV620(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS_V620) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent, allocParams.HVASpace)
	})
}

func rmAllocChannel(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CHANNEL_ALLOC_PARAMS) {
		// See
		// src/nvidia/src/kernel/gpu/fifo/kernel_channel.c:kchannelConstruct_IMPL()
		// => refAddDependant(). The channel's parent may be a device or
		// channel group; if it is a channel group then the channel depends on
		// it via the parent relationship, and if it is not a channel group
		// then kchannelConstruct_IMPL() constructs one internally and frees it
		// when the channel is destroyed, so either way no separate dependency
		// is required.
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent, allocParams.HVASpace, allocParams.HContextShare)
	})
}

// rmAllocChannelV570 is the same as rmAllocChannel, but for 570.86.15.
func rmAllocChannelV570(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CHANNEL_ALLOC_PARAMS_V570) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent, allocParams.HVASpace, allocParams.HContextShare)
	})
}

// rmAllocChannelV610 is the same as rmAllocChannel, but for 610.43.02.
func rmAllocChannelV610(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CHANNEL_ALLOC_PARAMS_V610) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent, allocParams.HVASpace, allocParams.HContextShare)
	})
}

func rmAllocContextShare(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CTXSHARE_ALLOCATION_PARAMETERS) {
		// See
		// src/nvidia/src/kernel/gpu/fifo/kernel_ctxshare.c:kctxshareapiConstruct_IMPL()
		// => refAddDependant(). The context share's parent is the channel
		// group, so (given that we are representing graphics context
		// dependencies as channel group dependencies) no separate dependency
		// is required.
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent, allocParams.HVASpace)
	})
}

// rmAllocContextShareV620 is the same as rmAllocContextShare, but for
// 620.70.06.
func rmAllocContextShareV620(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	return rmAllocSimpleParams(fi, ioctlParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV_CTXSHARE_ALLOCATION_PARAMETERS_V620) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, newRmAllocObject(fi.fd, ioctlParams, rightsRequested, allocParams), ioctlParams.HObjectParent, allocParams.HVASpace)
	})
}

func rmAllocIMEXSession(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	var allocParams nvgpu.NV00F1_ALLOCATION_PARAMETERS
	// As in rmAllocSimpleParams(), the driver ignores ioctlParams.ParamsSize and
	// derives the param size from the class, so it is not validated here.
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}

	origCapDescriptor := allocParams.CapDescriptor
	capsFileGeneric, _ := fi.t.FDTable().Get(int32(allocParams.CapDescriptor))
	if capsFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer capsFileGeneric.DecRef(fi.ctx)
	capsFile, ok := capsFileGeneric.Impl().(*openOnlyFD)
	if !ok {
		fi.ctx.Warningf("nvproxy: rmAllocIMEXSession got capDescriptor file of incompatible type %T", capsFileGeneric.Impl())
		return 0, linuxerr.EINVAL
	}
	allocParams.CapDescriptor = uint64(capsFile.hostFD)

	origEventFD := allocParams.POsEvent
	eventFileGeneric, _ := fi.t.FDTable().Get(int32(allocParams.POsEvent))
	if eventFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer eventFileGeneric.DecRef(fi.ctx)
	eventFile, ok := eventFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}
	allocParams.POsEvent = nvgpu.P64(uint64(eventFile.hostFD))

	n, err := rmAllocInvoke(fi, ioctlParams, &allocParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV00F1_ALLOCATION_PARAMETERS) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, &miscObject{}, ioctlParams.HObjectParent)
	})
	if err != nil {
		return n, err
	}

	allocParams.CapDescriptor = origCapDescriptor
	allocParams.POsEvent = origEventFD
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocMNCCSession(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	var allocParams nvgpu.NV77CC_ALLOC_PARAMETERS
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}

	origCapDescriptor := allocParams.CapDescriptor
	capsFileGeneric, _ := fi.t.FDTable().Get(int32(allocParams.CapDescriptor))
	if capsFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer capsFileGeneric.DecRef(fi.ctx)
	capsFile, ok := capsFileGeneric.Impl().(*openOnlyFD)
	if !ok {
		fi.ctx.Warningf("nvproxy: rmAllocMNCCSession got capDescriptor file of incompatible type %T", capsFileGeneric.Impl())
		return 0, linuxerr.EINVAL
	}
	allocParams.CapDescriptor = uint64(capsFile.hostFD)

	n, err := rmAllocInvoke(fi, ioctlParams, &allocParams, isNVOS64, func(fi *frontendIoctlState, client *rootClient, ioctlParams *nvgpu.NVOS64_PARAMETERS, rightsRequested nvgpu.RS_ACCESS_MASK, allocParams *nvgpu.NV77CC_ALLOC_PARAMETERS) {
		fi.fd.dev.nvp.objAdd(fi.ctx, client, ioctlParams.HObjectNew, ioctlParams.HClass, &miscObject{}, ioctlParams.HObjectParent)
	})
	if err != nil {
		return n, err
	}

	allocParams.CapDescriptor = origCapDescriptor
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocMulticastFabric[Params any, PtrParams hasPOsEventPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool) (uintptr, error) {
	var allocParamsValue Params
	allocParams := PtrParams(&allocParamsValue)
	// As in rmAllocSimpleParams(), the driver ignores ioctlParams.ParamsSize and
	// derives the param size from the class, so it is not validated here.
	if _, err := allocParams.CopyIn(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return 0, err
	}

	// pOsEvent is optional; only translate it if the sandbox supplied one.
	// See src/nvidia/src/kernel/mem_mgr/mem_multicast_fabric.c:_memMulticastFabricDescriptorEnqueueWait().
	origEventFD := allocParams.GetPOsEvent()
	if origEventFD != 0 {
		eventFileGeneric, _ := fi.t.FDTable().Get(int32(origEventFD))
		if eventFileGeneric == nil {
			return 0, linuxerr.EINVAL
		}
		defer eventFileGeneric.DecRef(fi.ctx)
		eventFile, ok := eventFileGeneric.Impl().(*frontendFD)
		if !ok {
			return 0, linuxerr.EINVAL
		}
		allocParams.SetPOsEvent(nvgpu.P64(uint64(eventFile.hostFD)))
	}

	n, err := rmAllocInvoke(fi, ioctlParams, allocParams, isNVOS64, addSimpleObjDepParentLocked)
	if err != nil {
		return n, err
	}

	allocParams.SetPOsEvent(origEventFD)
	if _, err := allocParams.CopyOut(fi.t, addrFromP64(ioctlParams.PAllocParms)); err != nil {
		return n, err
	}
	return n, nil
}

// idleChannelsReadsLists returns true if the host driver reads the client,
// device and channel lists of an NV_ESC_RM_IDLE_CHANNELS request that has
// the given flags. It only reads the lists if the flags select them.
func idleChannelsReadsLists(flags uint32) bool {
	return (flags>>nvgpu.NVOS30_FLAGS_CHANNEL_SHIFT)&nvgpu.NVOS30_FLAGS_CHANNEL_MASK == nvgpu.NVOS30_FLAGS_CHANNEL_LIST
}

// See src/nvidia/interface/deprecated/rmapi_deprecated_misc.c:RmDeprecatedIdleChannels().
func rmIdleChannels(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.NVOS30_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS30Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	if !fi.checkClients(clientOwned, ioctlParams.Client) {
		return 0, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	if ioctlParams.NumChannels == 0 {
		return rmIdleChannelsInvoke(fi, &ioctlParams, nil, nil, nil)
	}
	if !rmapiParamsSizeCheck(ioctlParams.NumChannels, 4 /* sizeof(NvU32) */) {
		log.Warningf("nvproxy: NV_ESC_RM_IDLE_CHANNELS: NumChannels %d is too large", ioctlParams.NumChannels)
		return 0, linuxerr.EINVAL
	}
	bufferSize := ioctlParams.NumChannels * 4
	clientsBuf := make([]byte, bufferSize)
	if _, err := fi.t.CopyInBytes(addrFromP64(ioctlParams.Clients), clientsBuf); err != nil {
		return 0, err
	}
	devicesBuf := make([]byte, bufferSize)
	if _, err := fi.t.CopyInBytes(addrFromP64(ioctlParams.Devices), devicesBuf); err != nil {
		return 0, err
	}
	channelsBuf := make([]byte, bufferSize)
	if _, err := fi.t.CopyInBytes(addrFromP64(ioctlParams.Channels), channelsBuf); err != nil {
		return 0, err
	}
	// The host driver refuses a list that names a client other than the
	// client of the request. See RmIdleChannels() in
	// src/nvidia/src/kernel/gpu/fifo/kernel_idle_channels.c. It gets no
	// handle of another client.
	if idleChannelsReadsLists(ioctlParams.Flags) && namesOtherClientInBytes(ioctlParams.Client, clientsBuf) {
		refusalLog.Warningf("nvproxy: NV_ESC_RM_IDLE_CHANNELS names a client other than %v", ioctlParams.Client)
		return 0, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS)
	}
	n, err := rmIdleChannelsInvoke(fi, &ioctlParams, &clientsBuf[0], &devicesBuf[0], &channelsBuf[0])
	if err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ioctlParams.Clients), clientsBuf); err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ioctlParams.Devices), devicesBuf); err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ioctlParams.Channels), channelsBuf); err != nil {
		return n, err
	}
	return n, nil
}

func rmVidHeapControl(fi *frontendIoctlState) (uintptr, error) {
	return rmVidHeapControlCommon(fi, false /* allowAllocOSDescriptor */)
}

// rmVidHeapControlWithOSDescriptor is rmVidHeapControl for drivers on which
// NVOS32_FUNCTION_ALLOC_OS_DESCRIPTOR can be passed through.
func rmVidHeapControlWithOSDescriptor(fi *frontendIoctlState) (uintptr, error) {
	return rmVidHeapControlCommon(fi, true /* allowAllocOSDescriptor */)
}

func rmVidHeapControlCommon(fi *frontendIoctlState, allowAllocOSDescriptor bool) (uintptr, error) {
	var ioctlParams nvgpu.NVOS32_PARAMETERS
	if fi.ioctlParamsSize != nvgpu.SizeofNVOS32Parameters {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}

	// Function determines the type of Data.
	if fi.ctx.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: VID_HEAP_CONTROL function %d", ioctlParams.Function)
	}
	// See
	// src/nvidia/interface/deprecated/rmapi_deprecated_vidheapctrl.c:rmVidHeapControlTable
	// for implementation.
	switch ioctlParams.Function {
	case nvgpu.NVOS32_FUNCTION_ALLOC_SIZE:
		return rmVidHeapControlAllocSize(fi, &ioctlParams)
	case nvgpu.NVOS32_FUNCTION_ALLOC_OS_DESCRIPTOR:
		if allowAllocOSDescriptor {
			return rmVidHeapControlAllocOSDescriptor(fi, &ioctlParams)
		}
	}
	fi.ctx.Warningf("nvproxy: %s for VID_HEAP_CONTROL function %d", errUndefinedHandler.Error(), ioctlParams.Function)
	return 0, linuxerr.EINVAL
}

func rmMapMemory(fi *frontendIoctlState) (uintptr, error) {
	var ioctlParams nvgpu.IoctlNVOS33ParametersWithFD
	if fi.ioctlParamsSize != nvgpu.SizeofIoctlNVOS33ParametersWithFD {
		return 0, linuxerr.EINVAL
	}
	if _, err := ioctlParams.CopyIn(fi.t, fi.ioctlParamsAddr); err != nil {
		return 0, err
	}
	mapFileGeneric, _ := fi.t.FDTable().Get(ioctlParams.FD)
	if mapFileGeneric == nil {
		return 0, linuxerr.EINVAL
	}
	defer mapFileGeneric.DecRef(fi.ctx)
	mapFile, ok := mapFileGeneric.Impl().(*frontendFD)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	mapFile.memmapFile.mmapMu.Lock()
	defer mapFile.memmapFile.mmapMu.Unlock()
	if mapFile.memmapFile.mmapLength != 0 {
		fi.ctx.Warningf("nvproxy: attempted to reuse FD %d for NV_ESC_RM_MAP_MEMORY", ioctlParams.FD)
		return 0, linuxerr.EINVAL
	}

	// Up to the version 615.78.08, the host driver makes the mmap context
	// only for the process of the client. See rm_create_mmap_context() in
	// src/nvidia/arch/nvalloc/unix/src/osapi.c. The version 620.85.02 has
	// no such check.
	if fi.fd.dev.nvp.knownClient(ioctlParams.Params.HClient) == nil {
		return 0, frontendFailWithStatus(fi, &ioctlParams, unknownClientStatus(fi.nr))
	}
	if !fi.checkClients(clientSameProcess, ioctlParams.Params.HClient) {
		return 0, frontendFailWithStatus(fi, &ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	origFD := ioctlParams.FD
	ioctlParams.FD = mapFile.hostFD
	n, err := frontendIoctlInvoke(fi, &ioctlParams)
	if err != nil {
		return n, err
	}
	if ioctlParams.Params.Status == nvgpu.NV_OK {
		mapFile.memmapFile.mmapLength = ioctlParams.Params.Length
		// src/nvidia/arch/nvalloc/unix/src/escape.c:RmIoctl() forces
		// NVOS33_FLAGS_CACHING_TYPE_DEFAULT, but resMap implementations may
		// override the "caching type", so in general the memory type depends
		// on the mapped object. Conveniently, when this occurs, the caching
		// type in pParms->flags must be updated for the call to
		// rm_create_mmap_context(), and pParms is subsequently copied back out
		// by kernel-open/nvidia/nv.c:nvidia_ioctl(), so we can get the final
		// caching type from the updated ioctl params.
		mapFile.memmapFile.memType = getMemoryType(fi.ctx, mapFile.dev, (ioctlParams.Params.Flags>>nvgpu.NVOS33_FLAGS_CACHING_TYPE_SHIFT)&nvgpu.NVOS33_FLAGS_CACHING_TYPE_MASK)
	}

	ioctlParams.FD = origFD
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}

	return n, nil
}

// identity returns the identity of the task that issued the ioctl.
func (fi *frontendIoctlState) identity() procIdentity {
	return identityOf(fi.t)
}

// requestFile returns the file that the host driver checks the clients of
// the request against. That is the file that fi.fd is registered to with
// NV_ESC_REGISTER_FD, if there is one. See RmIoctl() in
// src/nvidia/arch/nvalloc/unix/src/escape.c.
//
// Precondition: fi.fd.registerMu must not be locked.
func (fi *frontendIoctlState) requestFile() *frontendFD {
	if fi.clientFile == nil {
		fi.clientFile = fi.fd
		fi.fd.registerMu.RLock()
		if ctlFD := fi.fd.memmapFile.ctlFD; ctlFD != nil {
			fi.clientFile = ctlFD
		}
		fi.fd.registerMu.RUnlock()
	}
	return fi.clientFile
}

// holdsFile returns true if the FD table of the task that issued the ioctl
// holds the file fd. It reads the FD table once for a request, with the
// lock of the FD table held. Do not call it with a client locked.
func (fi *frontendIoctlState) holdsFile(fd *frontendFD) bool {
	if !fi.heldRead {
		fi.heldRead = true
		if fdTable := fi.t.FDTable(); fdTable != nil {
			fdTable.ForEach(fi.ctx, func(_ int32, file *vfs.FileDescription, _ kernel.FDFlags) bool {
				if held, ok := file.Impl().(*frontendFD); ok {
					fi.heldFiles = append(fi.heldFiles, held)
				}
				return true
			})
		}
	}
	return slices.Contains(fi.heldFiles, fd)
}

// ownedCheck returns the clientCheck of the rule clientOwned for client,
// which has the handle clientH. Do not call it with a client locked.
func (fi *frontendIoctlState) ownedCheck(clientH nvgpu.Handle, client *rootClient) clientCheck {
	check := clientCheck{handle: clientH, use: clientOwned, who: fi.identity(), file: fi.requestFile()}
	if fd := client.params.fd; fd != check.file && !client.owner.sameProcess(check.who) && fi.holdsFile(fd) {
		check.held = fd
	}
	return check
}

// requestClient returns the client with the handle clientH if the rule
// clientOwned lets the request use it. If not, it returns nil and the status
// that the host driver gives, with strict client validation, for a client
// that does not exist or that is of another file. Do not call it with a
// client locked.
func (fi *frontendIoctlState) requestClient(clientH nvgpu.Handle) (*rootClient, uint32) {
	client := fi.fd.dev.nvp.knownClient(clientH)
	if client == nil {
		return nil, unknownClientStatus(fi.nr)
	}
	if check := fi.ownedCheck(clientH, client); !check.allows(client) {
		refusalLog.Warningf("nvproxy: the request cannot use the client %v", clientH)
		return nil, nvgpu.NV_ERR_INVALID_CLIENT
	}
	fi.reqClient, fi.reqClientH = client, clientH
	return client, nvgpu.NV_OK
}

// lockRequestClient is requestClient with the objsMu of the client locked.
// The host driver does not free the client while objsMu is locked, so it
// cannot use the handle again for another client. The caller must call the
// returned function when it is done with the client.
func (fi *frontendIoctlState) lockRequestClient(clientH nvgpu.Handle) (*rootClient, func(), uint32) {
	client := fi.reqClient
	if client == nil || fi.reqClientH != clientH {
		var status uint32
		if client, status = fi.requestClient(clientH); client == nil {
			return nil, nil, status
		}
	}
	client.objsMu.Lock()
	if client.released {
		client.objsMu.Unlock()
		return nil, nil, unknownClientStatus(fi.nr)
	}
	return client, client.unlockObjs, nvgpu.NV_OK
}

// lockRequestClientWith is lockRequestClient that also locks the objsMu of
// the client with the handle otherH, which is not clientH. It then calls
// check with both clients. If check does not return NV_OK, the result is
// that status, and no client stays locked. It calls check a first time with
// only the other client locked.
func (fi *frontendIoctlState) lockRequestClientWith(clientH, otherH nvgpu.Handle, check func(client, other *rootClient) uint32) (*rootClient, func(), uint32) {
	client := fi.reqClient
	if client == nil || fi.reqClientH != clientH {
		var status uint32
		if client, status = fi.requestClient(clientH); client == nil {
			return nil, nil, status
		}
	}
	other := fi.fd.dev.nvp.knownClient(otherH)
	if other == nil || other.handle == client.handle {
		return nil, nil, nvgpu.NV_ERR_INVALID_CLIENT
	}
	// Make the check first with only the other client locked. A request
	// that fails the check then does not hold the objsMu of the other
	// client while it waits for another lock. check reads only the handle,
	// the id and the owner of client, which do not change.
	other.objsMu.Lock()
	early := uint32(nvgpu.NV_ERR_INVALID_CLIENT)
	if !other.released {
		early = check(client, other)
	}
	other.unlockObjs()
	if early != nvgpu.NV_OK {
		return nil, nil, early
	}
	// The order is that of nvproxy.getClientsWithLock.
	first, second := client, other
	if first.handle.Val > second.handle.Val {
		first, second = second, first
	}
	first.objsMu.Lock()
	second.objsMu.Lock()
	unlock := func() {
		// Call the releases with neither client locked.
		releases := append(first.orphanReleases, second.orphanReleases...)
		first.orphanReleases, second.orphanReleases = nil, nil
		second.objsMu.Unlock()
		first.objsMu.Unlock()
		for _, release := range releases {
			release()
		}
	}
	var status uint32
	if client.released {
		status = unknownClientStatus(fi.nr)
	} else if other.released {
		status = nvgpu.NV_ERR_INVALID_CLIENT
	} else {
		status = check(client, other)
	}
	if status != nvgpu.NV_OK {
		unlock()
		return nil, nil, status
	}
	return client, unlock, nvgpu.NV_OK
}

// checkClients returns true if the rule use lets the task that issued the
// ioctl name each of the clients with the given handles. The request to the
// host driver then runs with these clients locked, as nvproxy.lockClients
// specifies. Do not call it for the rule clientOwned with a client locked.
func (fi *frontendIoctlState) checkClients(use clientUse, clients ...nvgpu.Handle) bool {
	return fi.checkClientsFor(use, fi.identity(), clients...)
}

// checkClientsFor is checkClients for a rule that compares the clients with
// the identity who.
func (fi *frontendIoctlState) checkClientsFor(use clientUse, who procIdentity, clients ...nvgpu.Handle) bool {
	if fi.clientsToLock == nil {
		fi.clientsToLock = fi.clientsBuf[:0]
	}
	first := len(fi.clientsToLock)
	var file *frontendFD
	if use == clientOwned {
		file = fi.requestFile()
	}
	for _, clientH := range clients {
		fi.clientsToLock = append(fi.clientsToLock, clientCheck{handle: clientH, use: use, who: who, file: file})
	}
	nvp := fi.fd.dev.nvp
	checks := fi.clientsToLock[first:]
	unlock, ok := nvp.lockClients(checks)
	if !ok && use == clientOwned {
		// A file of a client in the FD table of the process also passes.
		// This is not the usual case, so look only now.
		// A handle that names no client fails the request, so stop at
		// the first such handle.
		known := true
		for i := range checks {
			if i > 0 && checks[i].handle == checks[i-1].handle {
				checks[i] = checks[i-1]
				continue
			}
			client := nvp.knownClient(checks[i].handle)
			if client == nil {
				known = false
				break
			}
			checks[i] = fi.ownedCheck(checks[i].handle, client)
		}
		if known {
			unlock, ok = nvp.lockClients(checks)
		}
	}
	if !ok {
		if !fi.quietCheck {
			refusalLog.Warningf("nvproxy: the request cannot name the clients %v", clients[:min(len(clients), 8)])
		}
		fi.clientsToLock = fi.clientsToLock[:first]
		return false
	}
	unlock()
	return true
}

// checkOtherClients is checkClients for the clients that the given handles
// name. A null handle names no client. clientH is the handle of the client
// of the request. It is skipped here, because it has its own check.
func (fi *frontendIoctlState) checkOtherClients(use clientUse, clientH nvgpu.Handle, others ...nvgpu.Handle) bool {
	clients := otherClientHandles(clientH, others)
	return len(clients) == 0 || fi.checkClients(use, clients...)
}

// otherClientHandles returns the handles in others that are not null and
// are not clientH.
func otherClientHandles(clientH nvgpu.Handle, others []nvgpu.Handle) []nvgpu.Handle {
	var clients []nvgpu.Handle
	for _, otherH := range others {
		if otherH.Val != nvgpu.NV01_NULL_OBJECT && otherH != clientH {
			clients = append(clients, otherH)
		}
	}
	return clients
}

// namesOtherClientInBytes returns true if others, a list of handles in the
// byte order of the host, has a handle that is not null and is not clientH.
// Bytes after the last full handle are ignored.
func namesOtherClientInBytes(clientH nvgpu.Handle, others []byte) bool {
	for ; len(others) >= 4; others = others[4:] {
		if h := hostarch.ByteOrder.Uint32(others); h != nvgpu.NV01_NULL_OBJECT && h != clientH.Val {
			return true
		}
	}
	return false
}

// rmControlHasOtherClients handles a control command whose parameters can
// name clients other than the client of the request.
func rmControlHasOtherClients[Params any, PtrParams hasOtherClientsPtr[Params]](fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	var ctrlParamsValue Params
	ctrlParams := PtrParams(&ctrlParamsValue)
	if ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	if !fi.checkOtherClients(clientOwned, ioctlParams.HClient, ctrlParams.OtherClients()...) {
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	n, err := rmControlInvoke(fi, ioctlParams, &ctrlParamsValue)
	if err != nil {
		return n, err
	}
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

func rmAllocFailWithStatus(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS64_PARAMETERS, isNVOS64 bool, status uint32) error {
	if log.IsLogging(log.Debug) {
		fi.ctx.Debugf("nvproxy: NV_ESC_RM_ALLOC internally failed: status=%#x", status)
	}
	ioctlParams.SetStatus(status)
	outIoctlParams := nvgpu.GetRmAllocParamObj(isNVOS64)
	outIoctlParams.FromOS64(*ioctlParams)
	_, err := outIoctlParams.CopyOut(fi.t, fi.ioctlParamsAddr)
	return err
}

func frontendFailWithStatus[Params any, PtrParams hasStatusPtr[Params]](fi *frontendIoctlState, ioctlParams PtrParams, status uint32) error {
	return failWithStatus(fi.ctx, fi.t, fi.ioctlParamsAddr, ioctlParams, status)
}

func failWithStatus[Params any, PtrParams hasStatusPtr[Params]](ctx context.Context, t *kernel.Task, ioctlParamsAddr hostarch.Addr, ioctlParams PtrParams, status uint32) error {
	if log.IsLogging(log.Debug) {
		ctx.Debugf("nvproxy: ioctl internally failed: status=%#x", status)
	}
	ioctlParams.SetStatus(status)
	_, err := ioctlParams.CopyOut(t, ioctlParamsAddr)
	return err
}
