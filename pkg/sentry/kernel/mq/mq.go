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

// Package mq provides an implementation for POSIX message queues.
package mq

import (
	"bytes"
	"fmt"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/waiter"
)

// AccessType is the access type passed to mq_open.
type AccessType int

// Possible access types.
const (
	ReadOnly AccessType = iota
	WriteOnly
	ReadWrite
)

// MaxName is the maximum size for a queue name.
const MaxName = 255

const (
	maxPriority = linux.MQ_PRIO_MAX - 1 // Highest possible message priority.

	maxQueuesDefault = linux.DFLT_QUEUESMAX // Default max number of queues.

	maxMsgDefault   = linux.DFLT_MSG    // Default max number of messages per queue.
	maxMsgMin       = linux.MIN_MSGMAX  // Min value for max number of messages per queue.
	maxMsgLimit     = linux.DFLT_MSGMAX // Limit for max number of messages per queue.
	maxMsgHardLimit = linux.HARD_MSGMAX // Hard limit for max number of messages per queue.

	msgSizeDefault   = linux.DFLT_MSGSIZE    // Default max message size.
	msgSizeMin       = linux.MIN_MSGSIZEMAX  // Min value for max message size.
	msgSizeLimit     = linux.DFLT_MSGSIZEMAX // Limit for max message size.
	msgSizeHardLimit = linux.HARD_MSGSIZEMAX // Hard limit for max message size.
)

// A queue that holds up to n messages of up to s bytes is charged
// n*msgOverhead + min(n, linux.MQ_PRIO_MAX)*priorityOverhead + n*s bytes
// against RLIMIT_MSGQUEUE, as getrlimit(2) describes.
const (
	msgOverhead      = 48
	priorityOverhead = 48
)

// Registry is a POSIX message queue registry.
//
// Unlike SysV utilities, Registry is not map-based. It uses a provided
// RegistryImpl backed by a virtual filesystem to implement registry operations.
//
// +stateify savable
type Registry struct {
	// userNS is the user namespace containing this registry. Immutable.
	userNS *auth.UserNamespace

	// mu protects all fields below.
	mu sync.Mutex `state:"nosave"`

	// impl is an implementation of several message queue utilities needed by
	// the registry. impl should be provided by mqfs.
	impl RegistryImpl
}

// RegistryImpl defines utilities needed by a Registry to provide actual
// registry implementation. It works mainly as an abstraction layer used by
// Registry to avoid dealing directly with the filesystem. RegistryImpl should
// be implemented by mqfs and provided to Registry at initialization.
type RegistryImpl interface {
	// Get searches for a queue with the given name. If the queue doesn't
	// exist, Get returns false and no error. Otherwise, Get checks that the
	// caller may open the queue with access, and returns true; if open is
	// true, Get also opens the queue and returns a new FD for it. An error is
	// returned if the check or the open fails.
	Get(ctx context.Context, name string, access AccessType, flags uint32, open bool) (*vfs.FileDescription, bool, error)

	// New creates a new inode and file description using the given queue,
	// inserts the inode into the filesystem tree using the given name, and
	// returns the file description. An error is returned if creation fails, or
	// if the name already exists.
	New(ctx context.Context, name string, q *Queue, access AccessType, perm linux.FileMode, flags uint32) (*vfs.FileDescription, error)

	// Unlink removes the queue with given name from the registry, and returns
	// an error if the name doesn't exist.
	Unlink(ctx context.Context, name string) error

	// Destroy destroys the registry.
	Destroy(context.Context)
}

// NewRegistry returns a new, initialized message queue registry. NewRegistry
// should be called when a new message queue filesystem is created, once per
// IPCNamespace.
func NewRegistry(userNS *auth.UserNamespace, impl RegistryImpl) *Registry {
	return &Registry{
		userNS: userNS,
		impl:   impl,
	}
}

// OpenOpts holds the options passed to FindOrCreate.
type OpenOpts struct {
	Name      string
	Access    AccessType
	Create    bool
	Exclusive bool
	Block     bool

	// Counter counts the bytes charged to the real user ID of the caller. A
	// new queue is charged to it.
	Counter ByteCounter
}

// ByteCounter counts the bytes charged to a user for message queues.
type ByteCounter interface {
	// IncMsgQueueBytes adds n to the count and returns true, unless the count
	// would then be greater than limit. In that case, it returns false and
	// does not change the count.
	IncMsgQueueBytes(n, limit uint64) bool

	// DecMsgQueueBytes subtracts n from the count.
	DecMsgQueueBytes(n uint64)
}

// FindOrCreate creates a new POSIX message queue or opens an existing queue.
// See mq_open(2).
func (r *Registry) FindOrCreate(ctx context.Context, opts OpenOpts, mode linux.FileMode, attr *linux.MqAttr) (*vfs.FileDescription, error) {
	// mq_overview(7) mentions that: "Each message queue is identified by a name
	// of the form '/somename'", but the mq_open(3) man pages mention:
	//   "The mq_open() library function is implemented on top of a system call
	//    of the same name.  The library function performs the check that the
	//    name starts with a slash (/), giving the EINVAL error if it does not.
	//    The kernel system call expects name to contain no preceding slash, so
	//    the C library function passes name without the preceding slash (i.e.,
	//    name+1) to the system call."
	// So we don't need to check it.

	if len(opts.Name) == 0 {
		return nil, linuxerr.ENOENT
	}
	if len(opts.Name) > MaxName {
		return nil, linuxerr.ENAMETOOLONG
	}
	if strings.ContainsRune(opts.Name, '/') {
		return nil, linuxerr.EACCES
	}
	if opts.Name == "." || opts.Name == ".." {
		return nil, linuxerr.EINVAL
	}

	// Construct status flags.
	var flags uint32
	if !opts.Block {
		flags = linux.O_NONBLOCK
	}
	switch opts.Access {
	case ReadOnly:
		flags = flags | linux.O_RDONLY
	case WriteOnly:
		flags = flags | linux.O_WRONLY
	case ReadWrite:
		flags = flags | linux.O_RDWR
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	// With O_CREAT|O_EXCL, an existing queue is not opened, so EEXIST comes
	// after the permission check and before any check that the open makes.
	exclusive := opts.Create && opts.Exclusive
	fd, ok, err := r.impl.Get(ctx, opts.Name, opts.Access, flags, !exclusive /* open */)
	if err != nil {
		return nil, err
	}

	if ok {
		if exclusive {
			// "Both O_CREAT and O_EXCL were specified in oflag, but a queue
			//  with this name already exists."
			return nil, linuxerr.EEXIST
		}
		return fd, nil
	}

	if !opts.Create {
		// "The O_CREAT flag was not specified in oflag, and no queue with this name
		//  exists."
		return nil, linuxerr.ENOENT
	}

	q, err := r.newQueueLocked(auth.CredentialsFromContext(ctx), attr)
	if err != nil {
		return nil, err
	}
	if err := q.charge(opts.Counter, limits.FromContext(ctx).Get(limits.MessageQueueBytes).Cur); err != nil {
		return nil, err
	}
	return r.impl.New(ctx, opts.Name, q, opts.Access, mode.Permissions(), flags)
}

// newQueueLocked creates a new queue using the given attributes. If attr is nil
// return a queue with default values, otherwise use attr to create a new queue,
// and return an error if attributes are invalid.
func (r *Registry) newQueueLocked(creds *auth.Credentials, attr *linux.MqAttr) (*Queue, error) {
	// TODO(gvisor.dev/issue/136): Enforce the limit on the number of queues.
	if attr == nil {
		return &Queue{
			maxMessageCount: int64(maxMsgDefault),
			maxMessageSize:  uint64(msgSizeDefault),
		}, nil
	}

	// "O_CREAT was specified in oflag, and attr was not NULL, but
	//  attr->mq_maxmsg or attr->mq_msqsize was invalid.  Both of these fields
	//  these fields must be greater than zero.  In a process that is
	//  unprivileged (does not have the CAP_SYS_RESOURCE capability),
	//  attr->mq_maxmsg must be less than or equal to the msg_max limit, and
	//  attr->mq_msgsize must be less than or equal to the msgsize_max limit.
	//  In addition, even in a privileged process, attr->mq_maxmsg cannot
	//  exceed the HARD_MAX limit." - man mq_open(3).
	if attr.MqMaxmsg <= 0 || attr.MqMsgsize <= 0 {
		return nil, linuxerr.EINVAL
	}

	if attr.MqMaxmsg > maxMsgHardLimit || attr.MqMsgsize > msgSizeHardLimit || (!creds.HasCapabilityIn(linux.CAP_SYS_RESOURCE, r.userNS) && (attr.MqMaxmsg > maxMsgLimit || attr.MqMsgsize > msgSizeLimit)) {
		return nil, linuxerr.EINVAL
	}

	return &Queue{
		maxMessageCount: attr.MqMaxmsg,
		maxMessageSize:  uint64(attr.MqMsgsize),
	}, nil
}

// Remove removes the queue with the given name from the registry. See
// mq_unlink(2).
func (r *Registry) Remove(ctx context.Context, name string) error {
	if len(name) > MaxName {
		return linuxerr.ENAMETOOLONG
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	return r.impl.Unlink(ctx, name)
}

// Destroy destroys the registry and releases all held references.
func (r *Registry) Destroy(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.impl.Destroy(ctx)
}

// Impl returns RegistryImpl inside r.
func (r *Registry) Impl() RegistryImpl {
	return r.impl
}

// Queue represents a POSIX message queue.
//
// +stateify savable
type Queue struct {
	// mu protects all the fields below.
	mu sync.Mutex `state:"nosave"`

	// queue is the queue of waiters.
	queue waiter.Queue

	// messages is a list of messages currently in the queue.
	messages msgList

	// subscriber represents a task registered to receive async notification
	// from this queue.
	subscriber *Subscriber

	// messageCount is the number of messages currently in the queue.
	messageCount int64

	// maxMessageCount is the maximum number of messages that the queue can
	// hold.
	maxMessageCount int64

	// maxMessageSize is the maximum size of a message held by the queue.
	maxMessageSize uint64

	// byteCount is the number of bytes of data in all messages in the queue.
	byteCount uint64

	// senders are the waiters that wait for space in the queue to send a
	// message, in the order in which they are served. Senders wait only while
	// the queue is full.
	senders waiterList `state:"zerovalue"`

	// receivers are the waiters that wait for a message, in the order in
	// which they are served. Receivers wait only while the queue is empty.
	receivers waiterList `state:"zerovalue"`

	// counter is the counter that the queue is charged to, and chargedBytes
	// is the number of bytes charged.
	counter      ByteCounter
	chargedBytes uint64

	// fds is the number of file descriptions open for the queue, including
	// those opened with open(2).
	fds int64

	// unlinked is true once the queue has no name.
	unlinked bool

	// released is true once the queue has no name and no file description
	// refers to it. No description can refer to it after that.
	released bool
}

// View is a view into a message queue. Views should only be used in file
// descriptions, but not inodes, because we use inodes to retrieve the actual
// queue, and only FDs are responsible for providing user functionality.
type View interface {
	// Send gives msg to the first receiver that waits, if any. Otherwise, it
	// adds msg to the queue. If the queue is full, Send returns
	// linuxerr.ErrWouldBlock. If block is true, Send then also adds a new
	// Waiter with nice value nice to the senders that wait for space, and
	// returns it; the caller must then wait for the Waiter's C and call
	// FinishWait. The caller must check that msg.Text is no longer than the
	// queue's message size, and that msg.Priority is valid.
	Send(msg *Message, block bool, nice int) (*Waiter, error)

	// Receive removes the message with the highest priority from the queue,
	// and returns it. Of the messages with this priority, it removes the
	// oldest one. The message of the first sender that waits, if any, then
	// takes the free space. If the queue is empty, Receive returns
	// linuxerr.ErrWouldBlock. If block is true, Receive then also adds a new
	// Waiter with nice value nice to the receivers that wait for a message,
	// and returns it; the caller must then wait for the Waiter's C and call
	// FinishWait.
	Receive(block bool, nice int) (*Message, *Waiter, error)

	// FinishWait ends the wait of w. If the message of w has been sent or
	// received, FinishWait returns the message and true. Otherwise, it
	// removes w from the waiters and returns false.
	FinishWait(w *Waiter) (*Message, bool)

	// Attr returns the attributes of the queue. MqFlags is 0.
	Attr() linux.MqAttr

	// Flush checks if the calling process has attached a notification request
	// to this queue, if yes, then the request is removed, and another process
	// can attach a request.
	Flush(ctx context.Context)

	waiter.Waitable
}

// ReaderWriter is a view into a queue opened with O_RDWR.
//
// +stateify savable
type ReaderWriter struct {
	*Queue
}

// Reader is a view into a queue opened with O_RDONLY.
//
// +stateify savable
type Reader struct {
	*Queue
}

// Writer is a view into a queue opened with O_WRONLY.
//
// +stateify savable
type Writer struct {
	*Queue
}

// NewView creates a new view into a queue and returns it.
func NewView(q *Queue, access AccessType) (View, error) {
	switch access {
	case ReadWrite:
		return ReaderWriter{Queue: q}, nil
	case WriteOnly:
		return Writer{Queue: q}, nil
	case ReadOnly:
		return Reader{Queue: q}, nil
	default:
		// This case can't happen, due to O_RDONLY flag being 0 and O_WRONLY
		// being 1, so one of them must be true.
		return nil, linuxerr.EINVAL
	}
}

// Message holds a message exchanged through a Queue via mq_timedsend(2) and
// mq_timedreceive(2), and additional info relating to the message.
//
// +stateify savable
type Message struct {
	msgEntry

	// Text is the message's sent content.
	Text []byte

	// Priority is the message's priority.
	Priority uint32
}

// Waiter is a sender or receiver that waits on a queue. Waiters with a lower
// nice value are served first. Waiters with the same nice value are served in
// the order in which they start to wait.
type Waiter struct {
	// waiterEntry links the Waiter into the senders or receivers of a queue.
	waiterEntry

	// C is notified when the message of the Waiter has been sent or received.
	C chan struct{}

	// nice is the nice value of the task that waits. Immutable.
	nice int

	// The fields below are protected by the mutex of the queue that the
	// Waiter waits on.

	// list is the list that the Waiter is in, or nil if it is in none.
	list *waiterList

	// msg is the message that the Waiter sends, or the message that it
	// received.
	msg *Message

	// done is true once msg has been sent or received.
	done bool
}

// waitLocked returns a new Waiter with nice value nice and message msg, and
// adds it to l after the waiters in l that are served before it.
func waitLocked(l *waiterList, nice int, msg *Message) *Waiter {
	w := &Waiter{
		C:    make(chan struct{}, 1),
		nice: nice,
		list: l,
		msg:  msg,
	}
	e := l.Back()
	for e != nil && e.nice > nice {
		e = e.Prev()
	}
	if e == nil {
		l.PushFront(w)
	} else {
		l.InsertAfter(e, w)
	}
	return w
}

// wakeLocked removes w from its list, records that its message has been sent
// or received, and notifies w.C.
func (w *Waiter) wakeLocked() {
	w.list.Remove(w)
	w.list = nil
	w.done = true
	w.C <- struct{}{}
}

// Subscriber represents a task registered for async notification from a Queue.
//
// +stateify savable
type Subscriber struct {
	// TODO: Add fields when mq_notify(2) is implemented.

	// pid is the PID of the registered task.
	pid int32
}

// Generate implements vfs.DynamicBytesSource.Generate. Queue is used as a
// DynamicBytesSource for mqfs's queueInode.
func (q *Queue) Generate(ctx context.Context, buf *bytes.Buffer) error {
	q.mu.Lock()
	defer q.mu.Unlock()

	var (
		pid       int32
		method    int
		sigNumber int
	)
	if q.subscriber != nil {
		pid = q.subscriber.pid
		// TODO: add method and sigNumber when mq_notify(2) is implemented.
	}

	fmt.Fprintf(buf, "QSIZE:%-10d NOTIFY:%-5d SIGNO:%-5d NOTIFY_PID:%-6d\n",
		q.byteCount, method, sigNumber, pid)
	return nil
}

// Flush implements View.Flush.
func (q *Queue) Flush(ctx context.Context) {
	q.mu.Lock()
	defer q.mu.Unlock()

	pid, ok := auth.ThreadGroupIDFromContext(ctx)
	if ok {
		if q.subscriber != nil && pid == q.subscriber.pid {
			q.subscriber = nil
		}
	}
}

// Send implements View.Send.
func (q *Queue) Send(msg *Message, block bool, nice int) (*Waiter, error) {
	q.mu.Lock()
	if r := q.receivers.Front(); r != nil {
		// The queue is empty, so msg goes straight to the receiver.
		r.msg = msg
		r.wakeLocked()
		q.mu.Unlock()
		return nil, nil
	}
	if q.messageCount >= q.maxMessageCount {
		var w *Waiter
		if block {
			w = waitLocked(&q.senders, nice, msg)
		}
		q.mu.Unlock()
		return w, linuxerr.ErrWouldBlock
	}
	q.insertLocked(msg)
	q.mu.Unlock()

	q.queue.Notify(waiter.ReadableEvents)
	return nil, nil
}

// insertLocked adds msg to q.messages. It keeps q.messages sorted by
// decreasing priority, and messages with the same priority in the order they
// were sent.
func (q *Queue) insertLocked(msg *Message) {
	e := q.messages.Back()
	for e != nil && e.Priority < msg.Priority {
		e = e.Prev()
	}
	if e == nil {
		q.messages.PushFront(msg)
	} else {
		q.messages.InsertAfter(e, msg)
	}
	q.messageCount++
	q.byteCount += uint64(len(msg.Text))
}

// Receive implements View.Receive.
func (q *Queue) Receive(block bool, nice int) (*Message, *Waiter, error) {
	q.mu.Lock()
	msg := q.messages.Front()
	if msg == nil {
		var w *Waiter
		if block {
			w = waitLocked(&q.receivers, nice, nil /* msg */)
		}
		q.mu.Unlock()
		return nil, w, linuxerr.ErrWouldBlock
	}
	q.messages.Remove(msg)
	q.messageCount--
	q.byteCount -= uint64(len(msg.Text))
	if s := q.senders.Front(); s != nil {
		// The queue was full, so the message of the sender takes the free
		// space.
		q.insertLocked(s.msg)
		s.wakeLocked()
		q.mu.Unlock()
		return msg, nil, nil
	}
	q.mu.Unlock()

	q.queue.Notify(waiter.WritableEvents)
	return msg, nil, nil
}

// FinishWait implements View.FinishWait.
func (q *Queue) FinishWait(w *Waiter) (*Message, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if w.done {
		return w.msg, true
	}
	w.list.Remove(w)
	w.list = nil
	return nil, false
}

// charge charges the bytes that q may hold to counter. It returns EMFILE if
// the count of counter would then be greater than limit.
func (q *Queue) charge(counter ByteCounter, limit uint64) error {
	n := uint64(q.maxMessageCount)
	bytes := n*msgOverhead + min(n, linux.MQ_PRIO_MAX)*priorityOverhead + n*q.maxMessageSize
	if !counter.IncMsgQueueBytes(bytes, limit) {
		return linuxerr.EMFILE
	}
	q.counter = counter
	q.chargedBytes = bytes
	return nil
}

// FDOpened records that a new file description refers to q. It returns false,
// and records nothing, if q has been released.
func (q *Queue) FDOpened() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.released {
		return false
	}
	q.fds++
	return true
}

// FDReleased records that a file description that referred to q has been
// released.
func (q *Queue) FDReleased() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.fds--
	q.releaseLocked()
}

// Unlinked records that q has no name.
func (q *Queue) Unlinked() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.unlinked = true
	q.releaseLocked()
}

// releaseLocked releases the charge of q and frees its messages once q has no
// name and no file description refers to it.
func (q *Queue) releaseLocked() {
	if !q.unlinked || q.fds > 0 || q.released {
		return
	}
	q.released = true
	q.counter.DecMsgQueueBytes(q.chargedBytes)
	q.counter = nil
	q.messages.Reset()
	q.messageCount = 0
	q.byteCount = 0
}

// Attr implements View.Attr.
func (q *Queue) Attr() linux.MqAttr {
	q.mu.Lock()
	defer q.mu.Unlock()
	return linux.MqAttr{
		MqMaxmsg:  q.maxMessageCount,
		MqMsgsize: int64(q.maxMessageSize),
		MqCurmsgs: q.messageCount,
	}
}

// Readiness implements Waitable.Readiness.
func (q *Queue) Readiness(mask waiter.EventMask) waiter.EventMask {
	q.mu.Lock()
	defer q.mu.Unlock()

	events := waiter.EventMask(0)
	if q.messageCount > 0 {
		events |= waiter.ReadableEvents
	}
	if q.messageCount < q.maxMessageCount {
		events |= waiter.WritableEvents
	}
	return events & mask
}

// EventRegister implements Waitable.EventRegister.
func (q *Queue) EventRegister(e *waiter.Entry) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.queue.EventRegister(e)
	return nil
}

// EventUnregister implements Waitable.EventUnregister.
func (q *Queue) EventUnregister(e *waiter.Entry) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.queue.EventUnregister(e)
}
