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
	"errors"
	"fmt"

	"gvisor.dev/gvisor/pkg/timing"
)

var (
	errPostResumePending       = errors.New("previous post-checkpoint resume is still pending while kernel is paused")
	errPostResumeRunningPaused = errors.New("previous post-checkpoint resume is still running while kernel is paused")
	errPostRestoreCanceled     = errors.New("deferred post-restore canceled")
)

// PostResumeFunc runs post-checkpoint resume or post-restore hooks once all
// external stops end.
type PostResumeFunc func(*timing.Timeline) error

// postResumeState tracks live-kernel post-checkpoint resume and post-restore
// hooks on a TaskSet. All fields are guarded by the owning TaskSet.mu.
//
// (fn, done) encodes four states:
//   - (nil, nil): idle
//   - (fn, ch):   armed after an unpaused save, awaiting RunPostResume
//   - (fn, nil):  deferred while paused (invariant: stopCount > 0)
//   - (nil, ch):  executing
type postResumeState struct {
	fn               PostResumeFunc
	done             chan struct{}
	paused           chan struct{}
	err              error
	notify           chan<- error
	restoreCancelErr error
}

// +checklocks:ts.mu
func (ts *TaskSet) waitPostResumeLocked() {
	for ts.postResume.done != nil {
		done := ts.postResume.done
		ts.mu.Unlock()
		<-done
		ts.mu.Lock()
	}
}

// +checklocks:ts.mu
func (ts *TaskSet) notifyPostResumePausedLocked() {
	if ts.postResume.paused != nil && ts.stopCount > 0 && (ts.postResume.fn != nil || ts.postResume.done != nil) {
		close(ts.postResume.paused)
		ts.postResume.paused = nil
	}
}

// +checklocks:ts.mu
func (ts *TaskSet) watchPostResumePausedLocked() (<-chan struct{}, error) {
	if ts.stopCount > 0 {
		if ts.postResume.done != nil {
			return nil, errPostResumeRunningPaused
		}
		if ts.postResume.fn != nil {
			return nil, errPostResumePending
		}
	}
	if ts.postResume.paused == nil {
		ts.postResume.paused = make(chan struct{})
	}
	return ts.postResume.paused, nil
}

// +checklocks:ts.mu
func (ts *TaskSet) clearPendingPostResumeLocked(cancelErr error) {
	if ts.postResume.fn == nil {
		return
	}
	notify := ts.postResume.notify
	ts.postResume.fn = nil
	ts.postResume.notify = nil
	if ts.postResume.done != nil {
		close(ts.postResume.done)
		ts.postResume.done = nil
	}
	if notify != nil {
		if cancelErr != nil && ts.postResume.err == nil {
			ts.postResume.err = cancelErr
		}
		notify <- cancelErr
	}
}

// +checklocks:ts.mu
func (ts *TaskSet) cancelPostResumeOnKillLocked() {
	if ts.postResume.restoreCancelErr == nil {
		ts.postResume.restoreCancelErr = errPostRestoreCanceled
	}
	ts.clearPendingPostResumeLocked(ts.postResume.restoreCancelErr)
}

// +checklocksexclude:ts.mu
func (ts *TaskSet) cancelDeferredPostRestore(err error) {
	if err == nil {
		err = errPostRestoreCanceled
	}
	ts.mu.Lock()
	if ts.postResume.restoreCancelErr == nil {
		ts.postResume.restoreCancelErr = err
	}
	if ts.postResume.fn != nil && ts.postResume.notify != nil {
		ts.clearPendingPostResumeLocked(ts.postResume.restoreCancelErr)
	}
	ts.mu.Unlock()
}

// +checklocksexclude:ts.mu
func (ts *TaskSet) beforeSave() error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for ts.postResume.done != nil {
		paused, err := ts.watchPostResumePausedLocked()
		if err != nil {
			return err
		}
		done := ts.postResume.done
		ts.mu.Unlock()
		select {
		case <-done:
		case <-paused:
		}
		ts.mu.Lock()
	}
	if ts.postResume.err != nil {
		return fmt.Errorf("previous post-checkpoint resume failed: %w", ts.postResume.err)
	}
	if ts.postResume.fn != nil {
		return errPostResumePending
	}
	return nil
}

// queuePostResume registers fn after waiting for any active post-resume work.
// When arm is true (successful save), fn awaits RunPostResume if running or
// final unpause if stopped. When arm is false (restore or failed-save undo),
// fn is claimed for immediate execution (returning non-nil done) if running or
// deferred for final unpause (with optional 1-buffered notify) if stopped.
//
// +checklocksexclude:ts.mu
func (ts *TaskSet) queuePostResume(fn PostResumeFunc, arm bool, notify chan<- error) (chan struct{}, error) {
	if fn == nil {
		return nil, nil
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.waitPostResumeLocked()
	if notify != nil && ts.postResume.restoreCancelErr != nil {
		cancelErr := ts.postResume.restoreCancelErr
		if ts.postResume.err == nil {
			ts.postResume.err = cancelErr
		}
		return nil, cancelErr
	}
	if ts.postResume.fn != nil {
		return nil, errPostResumePending
	}
	if ts.Root != nil && ts.Root.exiting {
		if notify != nil {
			notify <- nil
		}
		return nil, nil
	}
	if ts.stopCount > 0 {
		ts.postResume.fn = fn
		ts.postResume.notify = notify
		ts.notifyPostResumePausedLocked()
		return nil, nil
	}
	done := make(chan struct{})
	ts.postResume.done = done
	if arm {
		ts.postResume.fn = fn
		return nil, nil
	}
	return done, nil
}

// +checklocksexclude:ts.mu
func (ts *TaskSet) execPostResume(fn PostResumeFunc, done chan struct{}, notify chan<- error, timeline *timing.Timeline) error {
	ts.mu.Lock()
	if notify != nil && ts.postResume.restoreCancelErr != nil {
		cancelErr := ts.postResume.restoreCancelErr
		if ts.postResume.err == nil {
			ts.postResume.err = cancelErr
		}
		ts.postResume.done = nil
		close(done)
		ts.mu.Unlock()
		notify <- cancelErr
		return cancelErr
	}
	if ts.Root != nil && ts.Root.exiting {
		ts.postResume.done = nil
		close(done)
		ts.mu.Unlock()
		if notify != nil {
			notify <- nil
		}
		return nil
	}
	if ts.stopCount > 0 {
		ts.postResume.fn = fn
		ts.postResume.notify = notify
		ts.postResume.done = nil
		close(done)
		ts.notifyPostResumePausedLocked()
		ts.mu.Unlock()
		return nil
	}
	ts.mu.Unlock()

	err := fn(timeline)

	ts.mu.Lock()
	if err == nil && notify != nil && ts.postResume.restoreCancelErr != nil {
		err = ts.postResume.restoreCancelErr
	}
	if err != nil && ts.postResume.err == nil {
		ts.postResume.err = err
	}
	ts.postResume.done = nil
	close(done)
	ts.mu.Unlock()
	if notify != nil {
		notify <- err
	}
	return err
}

// +checklocksexclude:ts.mu
func (ts *TaskSet) runPostResume(timeline *timing.Timeline) error {
	ts.mu.Lock()
	for ts.postResume.fn == nil && ts.postResume.done != nil {
		done := ts.postResume.done
		ts.mu.Unlock()
		<-done
		ts.mu.Lock()
	}
	if ts.postResume.fn == nil {
		err := ts.postResume.err
		ts.mu.Unlock()
		return err
	}
	if ts.stopCount > 0 {
		if ts.postResume.done != nil {
			close(ts.postResume.done)
			ts.postResume.done = nil
		}
		ts.mu.Unlock()
		return nil
	}
	// Deferred (done == nil) implies stopCount > 0, so done is non-nil here.
	fn, done, notify := ts.postResume.fn, ts.postResume.done, ts.postResume.notify
	ts.postResume.fn = nil
	ts.postResume.notify = nil
	ts.mu.Unlock()
	return ts.execPostResume(fn, done, notify, timeline)
}

// UnpauseWithPostResume ends the effect of a previous call to Pause and, if k
// becomes fully unpaused with deferred post-checkpoint work pending, runs that
// work and returns its result. If called without a matching preceding call to
// Pause, it may panic.
//
// +checklocksexclude:k.extMu
// +checklocksexclude:k.tasks.mu
func (k *Kernel) UnpauseWithPostResume() error {
	k.extMu.Lock()
	fn, done, notify := k.tasks.endExternalStop()
	k.extMu.Unlock()
	if fn == nil {
		return nil
	}
	return k.tasks.execPostResume(fn, done, notify, nil /* timeline */)
}

// WatchPostResumePaused returns an error if pending or in-flight
// post-checkpoint resume/restore work is already blocked because k is paused,
// or a channel closed the next time that condition becomes true.
//
// +checklocksexclude:k.tasks.mu
func (k *Kernel) WatchPostResumePaused() (<-chan struct{}, error) {
	if k.tasks == nil {
		return nil, nil
	}
	k.tasks.mu.Lock()
	defer k.tasks.mu.Unlock()
	return k.tasks.watchPostResumePausedLocked()
}

// RunSave serializes checkpoint save operations on k, waiting for any active
// unpaused post-checkpoint resume work to finish and failing if prior work
// failed or is blocked by a pause. When save returns a non-nil postResume:
//   - On nil error, postResume is armed (the caller must call RunPostResume).
//   - On non-nil error, postResume runs immediately or defers to final unpause
//     to undo pre-save hooks.
//
// +checklocksexclude:k.saveMu
// +checklocksexclude:k.tasks.mu
func (k *Kernel) RunSave(save func() (PostResumeFunc, error)) error {
	var (
		postResume PostResumeFunc
		done       chan struct{}
		err        error
	)
	func() {
		k.saveMu.Lock()
		defer k.saveMu.Unlock()
		if err = k.tasks.beforeSave(); err != nil {
			return
		}
		postResume, err = save()
		if postResume == nil {
			return
		}
		done, _ = k.tasks.queuePostResume(postResume, err == nil /* arm */, nil /* notify */)
	}()
	if done == nil {
		return err
	}
	return errors.Join(err, k.tasks.execPostResume(postResume, done, nil /* notify */, nil /* timeline */))
}

// RunPostResume executes the post-checkpoint resume work armed by the preceding
// RunSave if k is not paused, leaves it deferred if k is still paused, or waits
// for a concurrent unpause-driven execution and returns any recorded failure.
//
// +checklocksexclude:k.tasks.mu
func (k *Kernel) RunPostResume(timeline *timing.Timeline) error {
	return k.tasks.runPostResume(timeline)
}

// RunOrDeferPostRestore runs fn immediately if k is not paused, or defers it
// until the final unpause if k is currently paused and waits for its result
// (or kill/teardown cancellation).
//
// +checklocksexclude:k.tasks.mu
func (k *Kernel) RunOrDeferPostRestore(timeline *timing.Timeline, fn PostResumeFunc) error {
	if fn == nil {
		return nil
	}
	resCh := make(chan error, 1)
	done, err := k.tasks.queuePostResume(fn, false /* arm */, resCh)
	if err != nil {
		return err
	}
	if done != nil {
		_ = k.tasks.execPostResume(fn, done, resCh, timeline)
	}
	return <-resCh
}
