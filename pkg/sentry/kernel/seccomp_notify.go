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

package kernel

import (
	"math/rand"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/waiter"
)

// SeccompNotifyCookie is a unique identifier for a seccomp notification.
type SeccompNotifyCookie uint64

// SeccompNotifyState represents the state of an in-progress system call
// being handled by a seccomp user notification.
type SeccompNotifyState uint8

const (
	// SeccompNotifyStateNew represents a seccomp notification that has not been received
	// by the supervisor process.
	SeccompNotifyStateNew SeccompNotifyState = iota

	// SeccompNotifyStateReceived represents a seccomp notification that has been received
	// by the supervisor process, but not yet responded to.
	SeccompNotifyStateReceived

	// SeccompNotifyStateSent represents a seccomp notification where the supervisor process
	// has received the notification, handled the corresponding system call, and
	// sent a response to the kernel.
	SeccompNotifyStateSent
)

// SeccompAddFD represents an in-flight SECCOMP_IOCTL_NOTIF_ADDFD request.
//
// +stateify savable
type SeccompAddFD struct {
	seccompAddFDEntry

	// flags are the flags associated with this ADDFD request. It is immutable.
	flags uint32

	// file is the file to be installed in the target thread's fd table.
	// It is immutable.
	file *vfs.FileDescription

	// fdFlags are the flags used to create the fd in the target thread.
	// It is immutable.
	fdFlags FDFlags

	// fd is the fd number to use in the target. It is only valid if
	// flags includes SECCOMP_ADDFD_FLAG_SETFD.
	// It is immutable.
	fd int32

	// resultFD is the resulting fd number allocated in the target.
	// This is a *reply* field, set by the target thread after the request
	// has been fulfilled. As such it is only valid once this entry has been
	// removed from SeccompNotification.addFDs.
	//
	// resultFD is protected by SeccompListenerInfo.mu.
	resultFD int32

	// resultErr is the resulting err, or nil upon success. This is a *reply*
	// field, with the same implications as described for resultFD.
	//
	// resultErr is protected by SeccompListenerInfo.mu.
	resultErr error

	// done is used to signal to the supervisor thread that the addfd request
	// has been handled by the target thread.
	done chan struct{} `state:"nosave"`
}

// SeccompNotification stores data associated with a system call a target
// thread has made that is awaiting a user notification response.
//
// +stateify savable
type SeccompNotification struct {
	seccompNotificationEntry

	// id is a cookie identifying each notification uniquely within a
	// seccomp filter. It is immutable.
	id SeccompNotifyCookie

	// task is the target thread. It is immutable.
	task *Task

	// data contains information about the system call. It is immutable.
	data linux.SeccompData

	// addFDs stores any outstanding SECCOMP_IOCTL_NOTIF_ADDFD requests
	// associated with this system call. It is protected by SeccompListenerInfo.mu.
	addFDs seccompAddFDList

	// state stores the state of the system call's progress. It is protected
	// by SeccompListenerInfo.mu.
	state SeccompNotifyState

	// val and errno store the system call result sent from the supervisor
	// thread. They are only valid when state == SeccompNotifyStateSent.
	//
	// These fields are protected by SeccompListenerInfo.mu.
	val   int64
	errno int32

	// flags stores the reply flags sent from the supervisor thread. It is only
	// valid when state == SeccompNotifyStateSent.
	//
	// It is protected by SeccompListenerInfo.mu.
	flags uint32

	// ready is used to signal to the target thread that the notification has
	// been handled by the supervisor thread.
	ready chan struct{} `state:"nosave"`
}

// wakeTarget signals to the target thread to wake up. This operation is non-blocking.
func (n *SeccompNotification) wakeTarget() {
	select {
	case n.ready <- struct{}{}:
	default:
	}
}

// wakeSupervisor signals to the supervisor thread to wake up. This operation is non-blocking.
func (a *SeccompAddFD) wakeSupervisor() {
	select {
	case a.done <- struct{}{}:
	default:
	}
}

// SeccompListener stores data associated with a seccomp filter's user
// notifications.
//
// +stateify savable
type SeccompListener struct {
	// lastID is the last cookie allocated to a notification event.
	//
	// It is protected by SeccompListenerInfo.mu.
	lastID SeccompNotifyCookie

	// notifications stores all currently-outstanding notifications
	// for this filter.
	//
	// It is protected by SeccompListenerInfo.mu.
	notifications seccompNotificationList

	// pendingReceives stores the number of notifications that have been
	// generated but not received by the supervisor thread yet.
	//
	// Notably, pendingReceives is *not* decremented when a notification is
	// lost due to the target thread being interrupted by a signal.
	// As a result pendingReceives is *not* necessarily the same as the length
	// of the `notifications` list. This behavior is required to properly maintain
	// Linux's guarantee that a call to SECCOMP_IOCTL_NOTIF_RECV will *never*
	// block after select/poll/epoll has reported the notify fd as readable.
	//
	// It is protected by SeccompListenerInfo.mu.
	pendingReceives uint64
}

// SeccompListenerInfo wraps the SeccompListener attached to a seccomp filter.
//
// +stateify savable
type SeccompListenerInfo struct {
	// refs stores the number of running tasks that have a seccomp filter
	// referencing this listener.
	//
	// A "running" task is defined as a task whose exit state is TaskExitNone.
	//
	// Notes:
	//  - This *only* tracks target task(s); the listener fd is not included
	//    in this count.
	//  - When refs reaches 0, the listener is guaranteed to be cleared.
	refs atomicbitops.Int64

	// queue is used to communicate syscall events to supervisor thread(s).
	// It is stored here rather than in SeccompListener to avoid needing to
	// take mu while sending notifications.
	queue waiter.Queue

	// mu protects listener and all of its fields.
	mu seccompListenerMutex `state:"nosave"`

	// listener stores the seccomp listener for this filter.
	//
	// Once set, it may ONLY be cleared, never replaced with another filter.
	//
	// +checklocks:mu
	listener *SeccompListener
}

// addRefs adjusts the refcount for a seccomp listener object by a
// (possibly negative) delta.
//
// Note that when the refcount reaches zero, cleanup will be performed,
// which involves taking i.mu and notifying on i.queue. Consequently,
// care must be taken to ensure that these locks cannot deadlock with
// other caller-provided locks.
//
// Preconditions: if delta < 0, neither the signal mutex nor TaskSet.mu may
// be locked.
//
// +checklocksexclude:i.mu
func (i *SeccompListenerInfo) addRefs(delta int64) {
	new := i.refs.Add(delta)
	if new > 0 {
		return
	} else if new < 0 {
		panic("SeccompListenerInfo refcount underflow")
	}

	// refs has reached 0; release the listener
	i.mu.Lock()
	i.releaseLocked()
	i.mu.Unlock()
	i.queue.Notify(waiter.EventHUp | waiter.ReadableEvents)
}

// hasListener returns whether a listener is currently registered for this
// fd.
//
// This method must be used with great care to avoid race conditions.
func (i *SeccompListenerInfo) hasListener() bool {
	if i == nil {
		return false
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.listener != nil
}

// newSeccompNotification returns a notification for the system call of t that
// data describes.
//
// The returned SeccompNotification does not yet have an ID allocated.
func newSeccompNotification(t *Task, data linux.SeccompData) *SeccompNotification {
	return &SeccompNotification{
		task:  t,
		data:  data,
		state: SeccompNotifyStateNew,
		ready: make(chan struct{}, 1),
	}
}

// NewSeccompListener initializes a new SeccompListener.
func NewSeccompListener() *SeccompListenerInfo {
	return &SeccompListenerInfo{
		listener: &SeccompListener{
			lastID: SeccompNotifyCookie(rand.Uint64()),
		},
	}
}

// findNotificationByIDLocked returns the notification with the specified id, or nil
// if no such notification exists.
//
// Ok to call with l == nil.
//
// Precondition: SeccompListenerInfo.mu must be locked.
func (l *SeccompListener) findNotificationByIDLocked(id SeccompNotifyCookie) *SeccompNotification {
	if l == nil {
		return nil
	}
	for n := l.notifications.Front(); n != nil; n = n.Next() {
		if n.id == id {
			return n
		}
	}
	return nil
}

// handleAddFDLocked adds an fd to the target thread's file descriptor table.
//
// If an existing fd was removed from the table to make room for the new fd,
// the previous fd will be returned and MUST be closed once all relevant locks
// are released. (Otherwise, nil is returned).
//
// Preconditions:
//   - SeccompListenerInfo.mu must be locked
//   - addFD must have been removed from notification.addFDs.
func handleAddFDLocked(t *Task, notification *SeccompNotification, addFD *SeccompAddFD) *vfs.FileDescription {
	var old *vfs.FileDescription
	if addFD.flags&linux.SECCOMP_ADDFD_FLAG_SETFD != 0 {
		// SETFD indicates to use the fd number specified in addFD.fd.
		old, addFD.resultErr = t.NewFDAt(addFD.fd, addFD.file, addFD.fdFlags)
		if linuxerr.Equals(linuxerr.EMFILE, addFD.resultErr) {
			// Internally, NewFDAt() uses EMFILE for this case, whereas to userspace
			// this error should appear as EBADF
			addFD.resultErr = linuxerr.EBADF
		}
		addFD.resultFD = addFD.fd
	} else {
		// No SETFD: use the next available fd number
		addFD.resultFD, addFD.resultErr = t.NewFDFrom(0, addFD.file, addFD.fdFlags)
	}

	if addFD.flags&linux.SECCOMP_ADDFD_FLAG_SEND != 0 {
		// SEND is set: atomically perform an ADDFD and SEND operation together.
		//
		// Note that notification.state == SeccompNotifyStateSent, which will have been set by
		// the supervisor thread by this point.
		if addFD.resultErr != nil {
			// If installing the FD failed, revert to SeccompNotifyStateReceived
			notification.state = SeccompNotifyStateReceived
		} else {
			// Otherwise, treat this as a successful syscall outcome
			notification.val = int64(addFD.resultFD)
			notification.errno = 0
			notification.flags = 0
		}
	}

	// Wake up the supervisor thread so it can return the ADDFD result
	// to userspace
	addFD.wakeSupervisor()
	return old
}

// notify sends a notification to the supervisor thread indicating that we are
// awaiting its handling of a system call. Afterwards, notify blocks the current
// task t until either (a) a reply is received or (b) a signal interrupts us.
//
// Notify returns ERESTARTSYS if we were interrupted by the wait, and ENOSYS if
// the listener is not registered. Otherwise, notification's val, errno, and flags
// fields will be filled out with the result of the system call.
//
// notify is intended to be called from the target thread.
//
// Preconditions: The caller must be running on the task goroutine of t.
func (i *SeccompListenerInfo) notify(t *Task, notification *SeccompNotification) error {
	// Push the notification onto the list
	i.mu.Lock()
	l := i.listener
	if l == nil {
		// "If there is no attached supervisor (either because the filter was
		// not installed with the SECCOMP_FILTER_FLAG_NEW_LISTENER flag or
		// because the file descriptor was closed), the filter returns ENOSYS"
		// - seccomp(2)
		i.mu.Unlock()
		return linuxerr.ENOSYS
	}
	l.lastID++
	notification.id = l.lastID
	l.notifications.PushBack(notification)
	l.pendingReceives++
	i.mu.Unlock()

	// Notify the supervisor fd
	i.queue.Notify(waiter.ReadableEvents)

	for {
		err := t.Block(notification.ready)

		i.mu.Lock()

		// First, handle any in-flight addFD requests
		var oldFDs []*vfs.FileDescription
		interrupted := notification.state != SeccompNotifyStateSent && err != nil
		for !notification.addFDs.Empty() {
			addFD := notification.addFDs.Front()
			notification.addFDs.Remove(addFD)

			if interrupted {
				// While it's not documented, Linux fails pending addfd requests with
				// ESRCH if the syscall is interrupted
				addFD.resultErr = linuxerr.ESRCH
				addFD.wakeSupervisor()
				continue
			}

			oldFD := handleAddFDLocked(t, notification, addFD)
			if oldFD != nil {
				oldFDs = append(oldFDs, oldFD)
			}
		}

		// A reply and an interrupt can occur at the same time. In this case,
		// proceed with the reply
		replied := notification.state == SeccompNotifyStateSent
		done := replied || err != nil
		if done {
			l.notifications.Remove(notification)
		}
		i.mu.Unlock()

		// If we have any closed FDs from ADDFD operations, close them here
		// now that we've unlocked i.mu
		for _, oldFD := range oldFDs {
			// While this isn't documented anywhere, this close is silent (i.e.
			// any errors during close are not reported to userspace).
			_ = oldFD.OnClose(t)
			oldFD.DecRef(t)
		}

		if done {
			if !replied {
				return linuxerr.ERESTARTSYS
			}
			return nil
		}

		// The wake wasn't for a reply. Block again.
	}
}

// seccompUserNotify handles a SECCOMP_RET_USER_NOTIF seccomp action for the
// given syscall arguments.
//
// seccompUserNotify sends a notification to the supervisor thread and awaits
// a reply. If the system call should continue as normal, (undefined, false)
// is returned. Otherwise, the syscall must *not* proceed normally, and
// (the next run state of t, true) is returned.
//
// Preconditions: The caller must be running on the task goroutine.
func (t *Task) seccompUserNotify(listenerInfo *SeccompListenerInfo, sysno int32, args arch.SyscallArguments, ip hostarch.Addr) (taskRunState, bool) {
	notification := newSeccompNotification(t, t.newSeccompData(sysno, args, ip))
	if err := listenerInfo.notify(t, notification); err != nil {
		return t.doSyscallError(err), true
	}

	if notification.flags&linux.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 {
		// "SECCOMP_USER_NOTIF_FLAG_CONTINUE: Tell the kernel to execute the
		// target's system call." - seccomp_unotify(2)
		return nil, false
	}

	// If the reply notification.errno is non-zero, an error is returned.
	// Otherwise, notification.val is returned.
	ret := notification.val
	if notification.errno != 0 {
		ret = int64(notification.errno)
	}
	t.Arch().SetReturn(uintptr(ret))
	return (*runSyscallExit)(nil), true
}

// ReceiveNotification blocks until a pending notification is available, then returns
// it in a format appropriate for userspace.
func (i *SeccompListenerInfo) ReceiveNotification(t *Task) (linux.SeccompNotif, error) {
	// Register ourselves to wait for a notification
	entry, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	i.queue.EventRegister(&entry)
	defer i.queue.EventUnregister(&entry)

	for {
		i.mu.Lock()
		l := i.listener
		if l == nil {
			// The listener has been detached
			i.mu.Unlock()
			return linux.SeccompNotif{}, linuxerr.ENOENT
		}
		if l.pendingReceives > 0 {
			l.pendingReceives--
			notification := l.receiveNotificationLocked()
			i.mu.Unlock()
			if notification == nil {
				// No in-flight notification available
				return linux.SeccompNotif{}, linuxerr.ENOENT
			}
			pid := t.PIDNamespace().IDOfTask(notification.task)
			if pid == 0 {
				// If IDOfTask gave us a pid of 0, there are two possibilities: either the target
				// thread is not visible in the supervisor thread's pidns, or the target thread has
				// died.
				//
				// The former case should return normally with Pid: 0, and the latter case should
				// give ENOENT. Let's distinguish between the cases by checking if the notification
				// still exists in the list; if it doesn't, the target thread has likely died.
				i.mu.Lock()
				notificationExists := l.findNotificationByIDLocked(notification.id) != nil
				i.mu.Unlock()
				if !notificationExists {
					// The latter case: the target thread has died.
					//
					// Note that this can technically also happen if e.g. the syscall was interrupted
					// or another supervisor thread raced with us. In such a case, ENOENT is fine.
					return linux.SeccompNotif{}, linuxerr.ENOENT
				}
				// The former case: target thread not visible to the supervisor thread's pidns.
				// Continue with pid == 0.
			}
			// "After the notification has been received... these interfaces indicate
			// that the file descriptor is writable". - seccomp_unotify(2)
			i.queue.Notify(waiter.WritableEvents)
			return linux.SeccompNotif{
				ID:   uint64(notification.id),
				Pid:  int32(pid),
				Data: notification.data,
			}, nil
		}
		i.mu.Unlock()

		// pendingReceives == 0; in this case, block until a notification arrives
		if err := t.Block(ch); err != nil {
			// If we're interrupted while blocking, ERESTARTSYS is appropriate
			return linux.SeccompNotif{}, linuxerr.ERESTARTSYS
		}
	}
}

// Precondition: SeccompListenerInfo.mu must be locked
func (l *SeccompListener) receiveNotificationLocked() *SeccompNotification {
	for n := l.notifications.Front(); n != nil; n = n.Next() {
		if n.state != SeccompNotifyStateNew {
			continue
		}
		n.state = SeccompNotifyStateReceived
		return n
	}
	return nil
}

// UnreceiveNotification unwinds a previous call to ReceiveNotification, to be used e.g.
// as part of error handling.
func (i *SeccompListenerInfo) UnreceiveNotification(id SeccompNotifyCookie) {
	i.mu.Lock()
	notification := i.listener.findNotificationByIDLocked(id)
	if notification == nil || notification.state != SeccompNotifyStateReceived {
		i.mu.Unlock()
		return
	}
	notification.state = SeccompNotifyStateNew
	i.listener.pendingReceives++
	i.mu.Unlock()
	i.queue.Notify(waiter.ReadableEvents)
}

// GetNotificationState returns the state of the in-progress notification with the
// specified id.
//
// If no such notification exists, ENOENT is returned.
func (i *SeccompListenerInfo) GetNotificationState(id SeccompNotifyCookie) (SeccompNotifyState, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	notification := i.listener.findNotificationByIDLocked(id)
	if notification == nil {
		return 0, linuxerr.ENOENT
	}
	return notification.state, nil
}

// SendNotification sends a seccomp notification response to the target thread.
func (i *SeccompListenerInfo) SendNotification(response linux.SeccompNotifResp) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	notification := i.listener.findNotificationByIDLocked(SeccompNotifyCookie(response.ID))
	if notification == nil {
		// If the target thread's syscall has been interrupted, return ENOENT.
		return linuxerr.ENOENT
	}

	if notification.state != SeccompNotifyStateReceived {
		// The notification is in the wrong state (e.g. the supervisor thread
		// hasn't received it or already sent a response).
		return linuxerr.EINPROGRESS
	}

	// Transition the notification into StateSent
	notification.state = SeccompNotifyStateSent
	notification.val = response.Val
	notification.errno = response.Error
	notification.flags = response.Flags
	notification.wakeTarget()
	return nil
}

// queueAddFDLocked adds a SeccompAddFD message to the notification n's queue.
//
// If a non-nil error is returned, addFD was not added to the queue.
//
// Precondition: SeccompListenerInfo.mu must be locked
func (n *SeccompNotification) queueAddFDLocked(addFD *SeccompAddFD) error {
	if n.state != SeccompNotifyStateReceived {
		// ADDFD is only permitted if the notification is in StateReceived
		return linuxerr.EINPROGRESS
	}
	if addFD.flags&linux.SECCOMP_ADDFD_FLAG_SEND != 0 {
		if !n.addFDs.Empty() {
			// SECCOMP_ADDFD_FLAG_SEND is only permitted if there are no
			// other in-flight ADDFD requests
			return linuxerr.EBUSY
		}

		// Atomically send the response alongside the ADDFD request. The target
		// thread will handle setting n's reply values, but we must transition into
		// StateSent here to prevent another SEND command from racing with us.
		n.state = SeccompNotifyStateSent
	}

	// Queue the ADDFD request and wake the target thread
	n.addFDs.PushBack(addFD)
	n.wakeTarget()
	return nil
}

// SendAddFD sends a seccomp addfd notification to the target thread. It then
// blocks the current thread t until the target thread has handled the request.
// It returns the file descriptor number allocated in the target thread.
//
// Preconditions: The caller must be running on the task goroutine of t.
func (i *SeccompListenerInfo) SendAddFD(t *Task, request linux.SeccompNotifAddFD, file *vfs.FileDescription) (int32, error) {
	addFD := &SeccompAddFD{
		flags:   request.Flags,
		file:    file,
		fdFlags: FDFlags{CloseOnExec: request.NewFDFlags&linux.O_CLOEXEC != 0},
		fd:      int32(request.NewFD),
		done:    make(chan struct{}, 1),
	}
	id := SeccompNotifyCookie(request.ID)

	i.mu.Lock()
	// Find the notification
	notification := i.listener.findNotificationByIDLocked(id)
	if notification == nil {
		// If the target thread's syscall has been interrupted, return ENOENT.
		i.mu.Unlock()
		return 0, linuxerr.ENOENT
	}
	// Queue the ADDFD operation on the notification's queue
	err := notification.queueAddFDLocked(addFD)
	i.mu.Unlock()
	if err != nil {
		return 0, err
	}

	// Block until the target thread handles the operation
	blockErr := t.Block(addFD.done)

	i.mu.Lock()
	defer i.mu.Unlock()

	// If our blocking was interrupted by a signal, the target thread may
	// have still handled the ADDFD operation while we had i.mu released.
	// We can determine if this happened by checking whether addFD is still
	// in the notification's addfd queue.
	//
	// (We can determine if it's still in the list in constant time by checking
	// if it either (a) has a previous entry or (b) is the list head).
	addFDStillQueued := addFD.Prev() != nil || notification.addFDs.Front() == addFD

	if blockErr != nil && addFDStillQueued {
		// We were interrupted and the target thread hasn't handled the ADDFD
		// operation. Cancel the request and return ERESTARTSYS.
		notification.addFDs.Remove(addFD)
		if addFD.flags&linux.SECCOMP_ADDFD_FLAG_SEND != 0 {
			// If this was an atomic ADDFD+SEND operation, unwind the SEND too
			notification.state = SeccompNotifyStateReceived
		}
		return 0, linuxerr.ERESTARTSYS
	}

	// (By this point, addFD is guaranteed to be removed from notification.addFDs).

	// Return the result of the ADDFD operation as reported from the target thread.
	return addFD.resultFD, addFD.resultErr
}

// releaseLocked cleans up a seccomp listener after it has been released, including
// replying to in-flight notifications and addfd requests.
//
// +checklocks:i.mu
func (i *SeccompListenerInfo) releaseLocked() {
	if i.listener == nil {
		// Already released
		return
	}
	for n := i.listener.notifications.Front(); n != nil; n = n.Next() {
		// Did we previously reply to this notification?
		replied := n.state == SeccompNotifyStateSent

		// Clean up all the in-flight addfd requests
		for !n.addFDs.Empty() {
			addFD := n.addFDs.Front()
			n.addFDs.Remove(addFD)

			if addFD.flags&linux.SECCOMP_ADDFD_FLAG_SEND != 0 {
				// ADDFD requests with SECCOMP_ADDFD_FLAG_SEND are a special case where
				// n.state will have been set to SeccompNotifyStateSent by the supervisor
				// thread by this point, but if the ADDFD request is still in n.addFDs, the
				// reply has NOT been sent yet.
				//
				// In this case, we'll send the reply ourselves.
				replied = false
			}

			// Wake up the supervisor thread
			addFD.resultErr = linuxerr.ENOENT
			addFD.wakeSupervisor()
		}

		if !replied {
			// Cancel any in-flight requests
			n.state = SeccompNotifyStateSent
			n.errno = -int32(linuxerr.ENOSYS.Errno())
			n.val = 0
			n.flags = 0
			n.wakeTarget()
		}
	}

	// Clear the listener
	i.listener = nil
}

// ReleaseListener releases the listener, aborting any in-flight syscall requests
// with ENOSYS.
func (i *SeccompListenerInfo) ReleaseListener() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.releaseLocked()
}

// Readiness returns events that are ready for the supervisor process.
func (i *SeccompListenerInfo) Readiness(mask waiter.EventMask) waiter.EventMask {
	var ready waiter.EventMask
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.listener == nil {
		// Listener has been released
		return mask & waiter.EventHUp
	}
	for n := i.listener.notifications.Front(); n != nil; n = n.Next() {
		switch n.state {
		case SeccompNotifyStateNew:
			ready |= waiter.ReadableEvents
		case SeccompNotifyStateReceived:
			ready |= waiter.WritableEvents
		}
	}
	return mask & ready
}

// EventRegister registers the event e.
func (i *SeccompListenerInfo) EventRegister(e *waiter.Entry) { i.queue.EventRegister(e) }

// EventUnregister unregisters the event e.
func (i *SeccompListenerInfo) EventUnregister(e *waiter.Entry) { i.queue.EventUnregister(e) }
