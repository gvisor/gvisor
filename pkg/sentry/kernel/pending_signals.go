// Copyright 2018 The gVisor Authors.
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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/bits"
)

const (
	// stdSignalCap is the maximum number of instances of a given standard
	// signal that may be pending. ("[If] multiple instances of a standard
	// signal are delivered while that signal is currently blocked, then only
	// one instance is queued.") - signal(7)
	//
	// Signals from timers count toward it, but it does not limit them; see
	// pendingSignals.enqueue.
	stdSignalCap = 1

	// rtSignalCap is the maximum number of instances of a given realtime
	// signal that may be pending.
	//
	// Signals from timers count toward it, but it does not limit them; see
	// pendingSignals.enqueue.
	//
	// TODO(igudger): In Linux, the minimum signal queue size is
	// RLIMIT_SIGPENDING, which is by default max_threads/2.
	rtSignalCap = 32
)

// pendingSignals holds a collection of pending signals. The zero value of
// pendingSignals is a valid empty collection.
//
// +stateify savable
type pendingSignals struct {
	// signals contains all pending signals.
	//
	// Note that signals is zero-indexed, but signal 1 is the first valid
	// signal, so signals[0] contains signals with signo 1 etc. This offset is
	// usually handled by using Signal.index().
	//
	// signals is protected by the signal mutex for the containing Task or
	// ThreadGroup.
	signals [linux.SignalMaximum]pendingSignalQueue `state:".([]savedPendingSignal)"`

	// Bit i of pendingSet is set iff there is at least one signal with signo
	// i+1 pending.
	//
	// pendingSet is accessed using atomic memory operations, and is protected
	// by the signal mutex (such that reading pendingSet is safe if either the
	// signal mutex is locked or if atomic memory operations are used, while
	// writing pendingSet requires both).
	pendingSet atomicbitops.Uint64 `state:"manual"`
}

// pendingSignalQueue holds a pendingSignalList for a single signal number.
//
// +stateify savable
type pendingSignalQueue struct {
	pendingSignalList
	length int
}

// +stateify savable
type pendingSignal struct {
	// pendingSignalEntry links into a pendingSignalList.
	pendingSignalEntry
	*linux.SignalInfo

	// If timer is not nil, it is the IntervalTimer which sent this signal.
	timer *IntervalTimer
}

// removeDestroyedTimerSignal removes the signal that a destroyed timer queued
// to q, if any. Only the signal at the back of q can be from a destroyed timer;
// see IntervalTimer.timerDestroyed.
//
// The signal mutex of the Task or ThreadGroup that contains q must be locked,
// except while q is being restored. removeDestroyedTimerSignal has no
// annotation: q does not refer to the Task or ThreadGroup that contains it.
func (q *pendingSignalQueue) removeDestroyedTimerSignal() {
	back := q.pendingSignalList.Back()
	if back == nil || back.timer == nil || !back.timer.destroyed { // +checklocksignore=must be locked when accessing destroyed: q's signal mutex is locked, and back.timer.target has the same signal mutex.
		return
	}
	q.pendingSignalList.Remove(back)
	q.length--
	back.timer.signalRejectedLocked() // +checklocksignore=to call signalRejectedLocked, but not held: q's signal mutex is locked, and back.timer.target has the same signal mutex.
}

// enqueue enqueues the given signal. enqueue returns true on success and false
// on failure (if the given signal's queue is full).
//
// A signal from a timer is always enqueued. A timer has at most one pending
// signal, and a queue holds at most one signal from destroyed timers, at its
// back, so the timers limit the number of timer signals in a queue.
//
// Preconditions: info represents a valid signal.
//
// The signal mutex of the Task or ThreadGroup that contains p must be locked,
// except while p is being restored. enqueue has no annotation: p does not
// refer to the Task or ThreadGroup that contains it.
func (p *pendingSignals) enqueue(info *linux.SignalInfo, timer *IntervalTimer) bool {
	sig := linux.Signal(info.Signo)
	q := &p.signals[sig.Index()]
	if timer == nil {
		if sig.IsStandard() {
			if q.length >= stdSignalCap {
				return false
			}
		} else if q.length >= rtSignalCap {
			return false
		}
	}
	// A destroyed timer's signal only keeps sig pending. The new signal does
	// that instead.
	q.removeDestroyedTimerSignal()
	ps := &pendingSignal{SignalInfo: info, timer: timer}
	q.pendingSignalList.PushBack(ps)
	q.length++
	if timer != nil {
		timer.queued = ps // +checklocksignore=must be locked when accessing queued: p's signal mutex is locked, and timer.target has the same signal mutex.
	}
	p.pendingSet.Store(p.pendingSet.RacyLoad() | uint64(linux.SignalSetOf(sig)))
	return true
}

// dequeue dequeues and returns any pending signal not masked by mask. If no
// unmasked signals are pending, dequeue returns nil.
//
// The signal mutex of the Task or ThreadGroup that contains p must be locked.
// dequeue has no annotation: p does not refer to the Task or ThreadGroup that
// contains it.
func (p *pendingSignals) dequeue(mask linux.SignalSet) *linux.SignalInfo {
	// "Real-time signals are delivered in a guaranteed order. Multiple
	// real-time signals of the same type are delivered in the order they were
	// sent. If different real-time signals are sent to a process, they are
	// delivered starting with the lowest-numbered signal. (I.e., low-numbered
	// signals have highest priority.) By contrast, if multiple standard
	// signals are pending for a process, the order in which they are delivered
	// is unspecified. If both standard and real-time signals are pending for a
	// process, POSIX leaves it unspecified which is delivered first. Linux,
	// like many other implementations, gives priority to standard signals in
	// this case." - signal(7)
	for pending := p.pendingSet.RacyLoad() &^ uint64(mask); pending != 0; pending &= pending - 1 {
		lowestPendingUnblockedBit := bits.TrailingZeros64(pending)
		if info := p.dequeueSpecific(linux.Signal(lowestPendingUnblockedBit + 1)); info != nil {
			return info
		}
	}
	return nil
}

// anyFatalPending returns whether pendingSet (masked as dequeue(mask)
// would) contains any signal fatal by default: SIGKILL, or a
// SignalActionTerm signal still at SIG_DFL (SignalActionCore is
// deliberately excluded -- see below). Unlike dequeue, this scans every
// pending bit, not just the lowest, so a lower-numbered non-fatal signal
// can't hide a higher-numbered fatal one.
func anyFatalPending(pendingSet uint64, mask linux.SignalSet, actions map[linux.Signal]linux.SigAction) bool {
	set := pendingSet &^ uint64(mask)
	for set != 0 {
		sig := linux.Signal(bits.TrailingZeros64(set) + 1)
		if sig == linux.SIGKILL {
			return true
		}
		if act := actions[sig]; act.Handler == linux.SIG_DFL {
			switch computeAction(sig, act) {
			case SignalActionTerm:
				// Excludes core-dump signals (SIGQUIT etc.), which Linux defers
				// until thaw too.
				return true
			}
		}
		set &= set - 1
	}
	return false
}

// dequeueSpecific dequeues and returns the first pending signal with number
// sig. It drops each timer signal that describes an earlier setting of its
// timer. If no such signal is pending, dequeueSpecific returns nil.
//
// The signal mutex of the Task or ThreadGroup that contains p must be locked.
// dequeueSpecific has no annotation: p does not refer to the Task or
// ThreadGroup that contains it.
func (p *pendingSignals) dequeueSpecific(sig linux.Signal) *linux.SignalInfo {
	q := &p.signals[sig.Index()]
	for {
		ps := q.pendingSignalList.Front()
		if ps == nil {
			return nil
		}
		q.pendingSignalList.Remove(ps)
		q.length--
		if q.length == 0 {
			p.pendingSet.Store(p.pendingSet.RacyLoad() &^ uint64(linux.SignalSetOf(sig)))
		}
		if ps.timer == nil || ps.timer.updateDequeuedSignalLocked(ps.SignalInfo) { // +checklocksignore=to call updateDequeuedSignalLocked, but not held: p's signal mutex is locked, and ps.timer.target has the same signal mutex.
			return ps.SignalInfo
		}
	}
}

// removeIfNotLast removes ps, a pending signal with number sig, if another
// signal with number sig is queued after it. It returns true if it removed ps.
//
// The signal mutex of the Task or ThreadGroup that contains p must be locked.
// removeIfNotLast has no annotation: p does not refer to the Task or
// ThreadGroup that contains it.
func (p *pendingSignals) removeIfNotLast(ps *pendingSignal, sig linux.Signal) bool {
	q := &p.signals[sig.Index()]
	if q.pendingSignalList.Back() == ps {
		return false
	}
	q.pendingSignalList.Remove(ps)
	q.length--
	return true
}

// discardDestroyedTimerSignals discards all pending signals that destroyed
// timers queued.
//
// The signal mutex of the Task or ThreadGroup that contains p must be locked.
// discardDestroyedTimerSignals has no annotation: p does not refer to the Task
// or ThreadGroup that contains it.
func (p *pendingSignals) discardDestroyedTimerSignals() {
	for pending := p.pendingSet.RacyLoad(); pending != 0; pending &= pending - 1 {
		i := bits.TrailingZeros64(pending)
		q := &p.signals[i]
		q.removeDestroyedTimerSignal()
		if q.length == 0 {
			p.pendingSet.Store(p.pendingSet.RacyLoad() &^ uint64(linux.SignalSetOf(linux.Signal(i+1))))
		}
	}
}

// discardSpecific causes all pending signals with number sig to be discarded.
//
// The signal mutex of the Task or ThreadGroup that contains p must be locked.
// discardSpecific has no annotation: p does not refer to the Task or
// ThreadGroup that contains it.
func (p *pendingSignals) discardSpecific(sig linux.Signal) {
	q := &p.signals[sig.Index()]
	for ps := q.pendingSignalList.Front(); ps != nil; ps = ps.Next() {
		if ps.timer != nil {
			ps.timer.signalRejectedLocked() // +checklocksignore=to call signalRejectedLocked, but not held: p's signal mutex is locked, and ps.timer.target has the same signal mutex.
		}
	}
	q.pendingSignalList.Reset()
	q.length = 0
	p.pendingSet.Store(p.pendingSet.RacyLoad() &^ uint64(linux.SignalSetOf(sig)))
}
