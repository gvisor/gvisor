// Copyright 2020 The gVisor Authors.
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

// Package timerfd implements timer fds.
package timerfd

import (
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// notArmed is the value of TimerFileDescription.index if the timer fd is not
// armed.
const notArmed = -1

// TimerFileDescription implements vfs.FileDescriptionImpl for timer fds.
//
// +stateify savable
type TimerFileDescription struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	events waiter.Queue

	// timers is immutable.
	timers *Timers

	// clock is the clock that the timer fd was created with. The timer fd runs
	// on clock, except when it is armed with a relative CLOCK_REALTIME time
	// (see SetTime). clock is immutable.
	clock ktime.SampledClock

	// armedOn is the clock that the timer fd runs on.
	//
	// +checklocks:timers.mu
	armedOn *clockTimers

	// setting is the setting after the last expiration that is included in
	// val. If the timer fd is periodic and expires, it is not armed again until
	// it is read, or its setting is read or changed. Until then, setting.Enabled
	// remains true.
	//
	// +checklocks:timers.mu
	setting ktime.Setting

	// val is the number of expirations, up to setting, since the last read or
	// change of the setting. It is not 0 if the timer fd is readable. The timer
	// fd can be due but not yet readable, see Timers.Expire.
	//
	// +checkatomic
	// +checklocks:timers.mu
	val atomicbitops.Uint64

	// next is the time when the timer fd is due, if it is armed. next is
	// protected by timers.mu, but has no annotation: the methods of
	// heap.Interface that use it cannot have a precondition.
	next ktime.Time

	// index is the position in armedOn.armed, or notArmed. index is protected by
	// timers.mu, but has no annotation, for the same reason as next.
	index int
}

var _ vfs.FileDescriptionImpl = (*TimerFileDescription)(nil)

// New returns a new timer fd that expires with timers. clock must be one of the
// clocks of timers.
func New(
	ctx context.Context,
	vfsObj *vfs.VirtualFilesystem,
	timers *Timers,
	clock ktime.SampledClock,
	flags uint32,
) (*vfs.FileDescription, error) {
	vd := vfsObj.NewAnonVirtualDentry("[timerfd]")
	defer vd.DecRef(ctx)
	tfd := &TimerFileDescription{
		timers:  timers,
		clock:   clock,
		armedOn: timers.find(clock),
		index:   notArmed,
	}
	if err := tfd.vfsfd.Init(tfd, flags, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		ReadyWithTime:     true,
		DenyPRead:         true,
		DenyPWrite:        true,
	}); err != nil {
		return nil, err
	}
	return &tfd.vfsfd, nil
}

// Read implements vfs.FileDescriptionImpl.Read.
func (tfd *TimerFileDescription) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	const sizeofUint64 = 8
	if dst.NumBytes() < sizeofUint64 {
		return 0, linuxerr.EINVAL
	}
	val := tfd.takeExpirations()
	if val == 0 {
		return 0, linuxerr.ErrWouldBlock
	}
	var buf [sizeofUint64]byte
	hostarch.ByteOrder.PutUint64(buf[:], val)
	if _, err := dst.CopyOut(ctx, buf[:]); err != nil {
		// Linux does not undo consuming the number of
		// expirations even if writing to userspace fails.
		return 0, err
	}
	return sizeofUint64, nil
}

// takeExpirations returns the number of expirations since the last read or
// change of the setting, and resets it to 0.
//
// +checklocksexclude:tfd.timers.mu
func (tfd *TimerFileDescription) takeExpirations() uint64 {
	tfd.timers.mu.Lock()
	defer tfd.timers.mu.Unlock()
	now := tfd.armedOn.clock.Now()
	setting, exp := tfd.setting.At(now)
	val := tfd.val.Load() + exp
	if val != 0 {
		tfd.val.Store(0)
		tfd.setLocked(setting, now)
	}
	return val
}

// Clock returns the Clock that the timer fd was created with.
func (tfd *TimerFileDescription) Clock() ktime.SampledClock {
	return tfd.clock
}

// GetTime returns the setting of the timer fd and the time at which it was
// observed.
//
// +checklocksexclude:tfd.timers.expireMu
// +checklocksexclude:tfd.timers.mu
func (tfd *TimerFileDescription) GetTime() (ktime.Time, ktime.Setting) {
	// An expiration that is due must happen before the timer fd is armed again,
	// so that the next one is another edge.
	tfd.timers.Expire()
	tfd.timers.mu.Lock()
	defer tfd.timers.mu.Unlock()
	now := tfd.armedOn.clock.Now()
	setting, exp := tfd.setting.At(now)
	// If the timer fd is armed, then expirations in exp became due only now, and
	// expire has to notify its waiters of them.
	if tfd.index == notArmed {
		tfd.val.Add(exp)
		tfd.setLocked(setting, now)
	}
	return now, setting
}

// SetTime atomically changes the setting of the timer fd, and the clock it
// runs on to c, resets the number of expirations to 0, and returns the
// previous setting and the time at which it was observed.
//
// +checklocksexclude:tfd.timers.mu
func (tfd *TimerFileDescription) SetTime(c ktime.SampledClock, s ktime.Setting) (ktime.Time, ktime.Setting) {
	armedOn := tfd.timers.find(c)
	tfd.timers.mu.Lock()
	defer tfd.timers.mu.Unlock()
	oldNow := tfd.armedOn.clock.Now()
	oldSetting, _ := tfd.setting.At(oldNow)
	now := oldNow
	if armedOn != tfd.armedOn {
		tfd.setLocked(ktime.Setting{}, oldNow)
		tfd.armedOn = armedOn
		now = c.Now()
	}
	tfd.val.Store(0)
	tfd.setLocked(s, now)
	return oldNow, oldSetting
}

// setLocked changes the setting, and arms or disarms the timer fd.
//
// +checklocks:tfd.timers.mu
func (tfd *TimerFileDescription) setLocked(s ktime.Setting, now ktime.Time) {
	tfd.setting = s
	if s.Enabled {
		tfd.armedOn.armLocked(tfd, s.Next, now) // +checklocksforce: tfd.armedOn.timers is tfd.timers.
	} else {
		tfd.armedOn.disarmLocked(tfd) // +checklocksforce: tfd.armedOn.timers is tfd.timers.
	}
}

// expireLocked records the expirations up to now, without arming the timer fd
// again.
//
// +checklocks:tfd.timers.mu
func (tfd *TimerFileDescription) expireLocked(now ktime.Time) {
	setting, exp := tfd.setting.At(now)
	tfd.setting = setting
	tfd.val.Add(exp)
}

// Readiness implements waiter.Waitable.Readiness.
func (tfd *TimerFileDescription) Readiness(mask waiter.EventMask) waiter.EventMask {
	var ready waiter.EventMask
	if tfd.val.Load() != 0 {
		ready |= waiter.ReadableEvents
	}
	return ready
}

// EventRegister implements waiter.Waitable.EventRegister.
func (tfd *TimerFileDescription) EventRegister(e *waiter.Entry) error {
	tfd.events.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (tfd *TimerFileDescription) EventUnregister(e *waiter.Entry) {
	tfd.events.EventUnregister(e)
}

// Epollable implements FileDescriptionImpl.Epollable.
func (tfd *TimerFileDescription) Epollable() bool {
	return true
}

// Release implements vfs.FileDescriptionImpl.Release.
//
// +checklocksexclude:tfd.timers.mu
func (tfd *TimerFileDescription) Release(context.Context) {
	tfd.timers.mu.Lock()
	defer tfd.timers.mu.Unlock()
	tfd.setLocked(ktime.Setting{}, ktime.ZeroTime)
}
