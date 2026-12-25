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

// Package seccompnotifyfd provides file descriptors for the seccomp
// user notification system.
package seccompnotifyfd

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// SeccompNotifyFD represents a seccomp notify file descriptor.
//
// +stateify savable
type SeccompNotifyFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	vfs.NoAsyncEventFD

	// listenerInfo is the SeccompListenerInfo shared between the syscall filter
	// and this file description.
	listenerInfo *kernel.SeccompListenerInfo
}

// New returns a new seccomp notify file descriptor.
func New(ctx context.Context, vfsObj *vfs.VirtualFilesystem, fileFlags uint32, listenerInfo *kernel.SeccompListenerInfo) (*vfs.FileDescription, error) {
	creds := auth.CredentialsFromContext(ctx)
	fd := &SeccompNotifyFD{
		listenerInfo: listenerInfo,
	}

	vd := vfsObj.NewAnonVirtualDentry("seccomp notify")
	defer vd.DecRef(ctx)

	err := fd.vfsfd.Init(fd, fileFlags, creds, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		DenyPRead:         true,
		DenyPWrite:        true,
	})
	if err != nil {
		return nil, err
	}

	return &fd.vfsfd, nil
}

// Ioctl implements vfs.FileDescription.Ioctl.
func (fd *SeccompNotifyFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		panic("Ioctl should be called from a task context")
	}
	request := args[1].Uint()
	argp := args[2].Pointer()

	switch request {
	case linux.SECCOMP_IOCTL_NOTIF_RECV:
		return 0, fd.ioctlRecv(t, argp)
	case linux.SECCOMP_IOCTL_NOTIF_ID_VALID, linux.SECCOMP_IOCTL_NOTIF_ID_VALID_WRONG_DIR:
		return 0, fd.ioctlIDValid(t, argp)
	case linux.SECCOMP_IOCTL_NOTIF_SEND:
		return 0, fd.ioctlSend(t, argp)
	}

	if linux.IOC_TYPE(request) == linux.SECCOMP_IOC_MAGIC && linux.IOC_NR(request) == linux.IOC_NR(linux.SECCOMP_IOCTL_NOTIF_ADDFD) {
		return fd.ioctlAddFD(t, argp, linux.IOC_SIZE(request))
	}

	// Unknown request
	return 0, linuxerr.EINVAL
}

func (fd *SeccompNotifyFD) ioctlRecv(t *kernel.Task, notificationAddr hostarch.Addr) error {
	var notification linux.SeccompNotif
	_, err := notification.CopyIn(t, notificationAddr)
	if err != nil {
		return err
	}

	// "This structure must be zeroed out before the call."
	// - seccomp_unotify(2)
	if notification != (linux.SeccompNotif{}) {
		return linuxerr.EINVAL
	}

	// Receive a StateNew notification
	notification, err = fd.listenerInfo.ReceiveNotification(t)
	if err != nil {
		return err
	}

	// Copy the result back out to userspace
	_, err = notification.CopyOut(t, notificationAddr)
	if err != nil {
		// If the copy-out fails, unwind the notification, i.e. put it back
		// into StateNew so a future call can receive it
		fd.listenerInfo.UnreceiveNotification(kernel.SeccompNotifyCookie(notification.ID))
		return err
	}
	return nil
}

func (fd *SeccompNotifyFD) ioctlIDValid(t *kernel.Task, idAddr hostarch.Addr) error {
	// The argument for this ioctl is a pointer to a uint64 representing
	// the notification cookie
	var id uint64
	_, err := primitive.CopyUint64In(t, idAddr, &id)
	if err != nil {
		return err
	}

	state, err := fd.listenerInfo.GetNotificationState(kernel.SeccompNotifyCookie(id))
	if err != nil {
		// No notification matching id
		return err
	}
	if state != kernel.SeccompNotifyStateReceived {
		// Notification exists but is in the wrong state
		return linuxerr.ENOENT
	}
	return nil
}

func (fd *SeccompNotifyFD) ioctlSend(t *kernel.Task, responseAddr hostarch.Addr) error {
	var response linux.SeccompNotifResp
	_, err := response.CopyIn(t, responseAddr)
	if err != nil {
		return err
	}

	if response.Flags&^linux.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 {
		// Unsupported flag.
		return linuxerr.EINVAL
	}

	if response.Flags&linux.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 && (response.Error != 0 || response.Val != 0) {
		// If SECCOMP_USER_NOTIF_FLAG_CONTINUE is specified, then both error
		// and val must be zeroed out.
		return linuxerr.EINVAL
	}

	return fd.listenerInfo.SendNotification(response)
}

func (fd *SeccompNotifyFD) ioctlAddFD(t *kernel.Task, addFDAddr hostarch.Addr, size uint32) (uintptr, error) {
	var addFD linux.SeccompNotifAddFD

	if size < linux.SECCOMP_NOTIFY_ADDFD_SIZE_VER0 || uintptr(size) >= hostarch.PageSize {
		return 0, linuxerr.EINVAL
	}
	_, err := addFD.CopyIn(t, addFDAddr)
	if err != nil {
		return 0, err
	}

	kSize := uint32(addFD.SizeBytes())
	if size > kSize {
		// Userspace passed a newer version of the struct than we know about;
		// all unknown fields must be zero
		unknown := make([]byte, size-kSize)
		_, err := t.CopyInBytes(addFDAddr+hostarch.Addr(kSize), unknown)
		if err != nil {
			return 0, err
		}
		for _, b := range unknown {
			if b != 0 {
				return 0, linuxerr.E2BIG
			}
		}
	}

	if addFD.NewFDFlags&^linux.O_CLOEXEC != 0 {
		// The only supported fd flag for the ADDFD operation is O_CLOEXEC.
		return 0, linuxerr.EINVAL
	}
	if addFD.Flags&^(linux.SECCOMP_ADDFD_FLAG_SETFD|linux.SECCOMP_ADDFD_FLAG_SEND) != 0 {
		// Unsupported flag
		return 0, linuxerr.EINVAL
	}
	if addFD.Flags&linux.SECCOMP_ADDFD_FLAG_SETFD == 0 && addFD.NewFD != 0 {
		// If NewFD is specified, SECCOMP_ADDFD_FLAG_SETFD must also be specified.
		return 0, linuxerr.EINVAL
	}

	// Fetch the file from the supervisor thread
	file := t.GetFile(int32(addFD.SrcFD))
	if file == nil {
		return 0, linuxerr.EBADF
	}
	defer file.DecRef(t)
	newFD, err := fd.listenerInfo.SendAddFD(t, addFD, file)
	if err != nil {
		return 0, err
	}
	return uintptr(newFD), nil
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *SeccompNotifyFD) Release(ctx context.Context) {
	fd.listenerInfo.ReleaseListener()
}

// Readiness implements waiter.Waitable.Readiness.
func (fd *SeccompNotifyFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	return fd.listenerInfo.Readiness(mask)
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *SeccompNotifyFD) EventRegister(e *waiter.Entry) error {
	fd.listenerInfo.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *SeccompNotifyFD) EventUnregister(e *waiter.Entry) {
	fd.listenerInfo.EventUnregister(e)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *SeccompNotifyFD) Epollable() bool {
	return true
}

// RegisterFileAsyncHandler implements vfs.FileDescriptionImpl.RegisterFileAsyncHandler.
func (fd *SeccompNotifyFD) RegisterFileAsyncHandler(vfsfd *vfs.FileDescription) error {
	return fd.NoAsyncEventFD.RegisterFileAsyncHandler(vfsfd)
}

// UnregisterFileAsyncHandler implements vfs.FileDescriptionImpl.UnregisterFileAsyncHandler.
func (fd *SeccompNotifyFD) UnregisterFileAsyncHandler(vfsfd *vfs.FileDescription) {
	fd.NoAsyncEventFD.UnregisterFileAsyncHandler(vfsfd)
}
