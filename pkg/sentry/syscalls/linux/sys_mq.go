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

package linux

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/mqfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/mq"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// MqOpen implements mq_open(2).
func MqOpen(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	nameAddr := args[0].Pointer()
	flag := args[1].Int()
	mode := args[2].ModeT()
	attrAddr := args[3].Pointer()

	name, err := t.CopyInString(nameAddr, mq.MaxName)
	if err != nil {
		return 0, nil, err
	}

	rOnly := flag&linux.O_RDONLY == linux.O_RDONLY
	wOnly := flag&linux.O_WRONLY == linux.O_WRONLY
	readWrite := flag&linux.O_RDWR == linux.O_RDWR

	create := flag&linux.O_CREAT == linux.O_CREAT
	exclusive := flag&linux.O_EXCL == linux.O_EXCL
	block := flag&linux.O_NONBLOCK != linux.O_NONBLOCK

	var attr linux.MqAttr
	var attrPtr *linux.MqAttr
	if attrAddr != 0 {
		if _, err := attr.CopyIn(t, attrAddr); err != nil {
			return 0, nil, err
		}
		attrPtr = &attr
	}

	opts := openOpts(name, rOnly, wOnly, readWrite, create, exclusive, block)
	opts.Counter = t.Kernel().GetUserCounters(t.Credentials().RealKUID)

	r := t.IPCNamespace().PosixQueues()
	queue, err := r.FindOrCreate(t, opts, linux.FileMode(mode), attrPtr)
	if err != nil {
		return 0, nil, err
	}
	defer queue.DecRef(t)

	fd, err := t.NewFDFrom(0, queue, kernel.FDFlags{
		CloseOnExec: flag&linux.O_CLOEXEC != 0,
	})
	if err != nil {
		return 0, nil, err
	}
	return uintptr(fd), nil, nil
}

// MqUnlink implements mq_unlink(2).
func MqUnlink(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	nameAddr := args[0].Pointer()
	name, err := t.CopyInString(nameAddr, mq.MaxName)
	if err != nil {
		return 0, nil, err
	}
	return 0, nil, t.IPCNamespace().PosixQueues().Remove(t, name)
}

// MqTimedsend implements mq_timedsend(2).
func MqTimedsend(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	mqdes := args[0].Int()
	msgAddr := args[1].Pointer()
	msgLen := args[2].SizeT()
	prio := args[3].Uint()
	timeoutAddr := args[4].Pointer()

	deadline, haveDeadline, err := copyInMqTimeout(t, timeoutAddr)
	if err != nil {
		return 0, nil, err
	}
	if prio >= linux.MQ_PRIO_MAX {
		return 0, nil, linuxerr.EINVAL
	}
	file, q, err := getMqView(t, mqdes)
	if err != nil {
		return 0, nil, err
	}
	defer file.DecRef(t)
	if !file.IsWritable() {
		return 0, nil, linuxerr.EBADF
	}
	if uint64(msgLen) > uint64(q.Attr().MqMsgsize) {
		return 0, nil, linuxerr.EMSGSIZE
	}

	msg := &mq.Message{
		Text:     make([]byte, msgLen),
		Priority: prio,
	}
	if _, err := t.CopyInBytes(msgAddr, msg.Text); err != nil {
		return 0, nil, err
	}
	block, nice := mqBlocks(t, file)
	w, err := q.Send(msg, block, nice)
	if w != nil {
		_, err = mqWait(t, q, w, haveDeadline, deadline)
		return 0, nil, err
	}
	if err == nil {
		mqfs.TouchTimes(t, file, mqChangeTimes)
	}
	return 0, nil, err
}

// MqTimedreceive implements mq_timedreceive(2).
func MqTimedreceive(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	mqdes := args[0].Int()
	msgAddr := args[1].Pointer()
	msgLen := args[2].SizeT()
	prioAddr := args[3].Pointer()
	timeoutAddr := args[4].Pointer()

	deadline, haveDeadline, err := copyInMqTimeout(t, timeoutAddr)
	if err != nil {
		return 0, nil, err
	}
	file, q, err := getMqView(t, mqdes)
	if err != nil {
		return 0, nil, err
	}
	defer file.DecRef(t)
	if !file.IsReadable() {
		return 0, nil, linuxerr.EBADF
	}
	if uint64(msgLen) < uint64(q.Attr().MqMsgsize) {
		return 0, nil, linuxerr.EMSGSIZE
	}

	block, nice := mqBlocks(t, file)
	msg, w, err := q.Receive(block, nice)
	if w != nil {
		msg, err = mqWait(t, q, w, haveDeadline, deadline)
	} else if err == nil {
		mqfs.TouchTimes(t, file, mqChangeTimes)
	}
	if err != nil {
		return 0, nil, err
	}
	// The message is no longer in the queue, even if the copies below fail.
	if prioAddr != 0 {
		prio := primitive.Uint32(msg.Priority)
		if _, err := prio.CopyOut(t, prioAddr); err != nil {
			return 0, nil, err
		}
	}
	if _, err := t.CopyOutBytes(msgAddr, msg.Text); err != nil {
		return 0, nil, err
	}
	return uintptr(len(msg.Text)), nil, nil
}

// MqGetsetattr implements mq_getsetattr(2).
func MqGetsetattr(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	mqdes := args[0].Int()
	newAddr := args[1].Pointer()
	oldAddr := args[2].Pointer()

	var newAttr linux.MqAttr
	if newAddr != 0 {
		if _, err := newAttr.CopyIn(t, newAddr); err != nil {
			return 0, nil, err
		}
		if newAttr.MqFlags&^linux.O_NONBLOCK != 0 {
			return 0, nil, linuxerr.EINVAL
		}
	}
	file, q, err := getMqView(t, mqdes)
	if err != nil {
		return 0, nil, err
	}
	defer file.DecRef(t)

	oldAttr := q.Attr()
	nonblocking := file.StatusFlags()&linux.O_NONBLOCK != 0
	if newAddr != 0 {
		nonblocking = file.SetNonblocking(newAttr.MqFlags&linux.O_NONBLOCK != 0)
		mqfs.TouchTimes(t, file, linux.STATX_ATIME|linux.STATX_CTIME)
	}
	if nonblocking {
		oldAttr.MqFlags = linux.O_NONBLOCK
	}
	if oldAddr != 0 {
		if _, err := oldAttr.CopyOut(t, oldAddr); err != nil {
			return 0, nil, err
		}
	}
	return 0, nil, nil
}

// copyInMqTimeout copies in the absolute CLOCK_REALTIME timeout at addr. It
// returns false if addr is 0, which means that there is no timeout.
func copyInMqTimeout(t *kernel.Task, addr hostarch.Addr) (ktime.Time, bool, error) {
	if addr == 0 {
		return ktime.Time{}, false, nil
	}
	ts, err := copyTimespecIn(t, addr)
	if err != nil {
		return ktime.Time{}, false, err
	}
	if !ts.Valid() {
		return ktime.Time{}, false, linuxerr.EINVAL
	}
	return ktime.FromTimespec(ts), true, nil
}

// getMqView returns the file description for mqdes and the message queue view
// of it. The caller must call DecRef on the file description.
func getMqView(t *kernel.Task, mqdes int32) (*vfs.FileDescription, mq.View, error) {
	file := t.GetFile(mqdes)
	if file == nil {
		return nil, nil, linuxerr.EBADF
	}
	q, ok := mqfs.ViewOf(file)
	if !ok {
		file.DecRef(t)
		return nil, nil, linuxerr.EBADF
	}
	return file, q, nil
}

// mqChangeTimes are the timestamps that a send or receive updates. A send or
// receive that waits does not update them, since the call that gives it the
// message or the space does.
const mqChangeTimes = linux.STATX_ATIME | linux.STATX_MTIME | linux.STATX_CTIME

// mqBlocks returns true if a send or receive by t on file waits when it cannot
// finish immediately, which is the case if file does not have O_NONBLOCK. It
// then also returns the nice value of t.
func mqBlocks(t *kernel.Task, file *vfs.FileDescription) (bool, int) {
	if file.StatusFlags()&linux.O_NONBLOCK != 0 {
		return false, 0
	}
	return true, t.Niceness()
}

// mqWait waits until the message of w has been sent or received, and returns
// the message. If haveDeadline is true, it returns ETIMEDOUT when the deadline
// passes. It returns ERESTARTSYS if a signal interrupts the wait.
func mqWait(t *kernel.Task, q mq.View, w *mq.Waiter, haveDeadline bool, deadline ktime.Time) (*mq.Message, error) {
	err := t.BlockWithDeadlineFrom(w.C, t.Kernel().RealtimeClock(), haveDeadline, deadline)
	if msg, done := q.FinishWait(w); done {
		return msg, nil
	}
	// w.C is notified only once the wait is done, so err is not nil here.
	return nil, linuxerr.ConvertIntr(err, linuxerr.ERESTARTSYS)
}

func openOpts(name string, rOnly, wOnly, readWrite, create, exclusive, block bool) mq.OpenOpts {
	var access mq.AccessType
	switch {
	case readWrite:
		access = mq.ReadWrite
	case wOnly:
		access = mq.WriteOnly
	case rOnly:
		access = mq.ReadOnly
	}

	return mq.OpenOpts{
		Name:      name,
		Access:    access,
		Create:    create,
		Exclusive: exclusive,
		Block:     block,
	}
}
