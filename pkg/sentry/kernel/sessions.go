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
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// SessionID is the public identifier.
type SessionID ThreadID

// ProcessGroupID is the public identifier.
type ProcessGroupID ThreadID

// Session contains a leader threadgroup and a list of ProcessGroups.
//
// +stateify savable
type Session struct {
	SessionRefs

	// leader is the originator of the Session.
	//
	// Note that this may no longer be running (and may be reaped), so the
	// ID is cached upon initial creation. The leader is still required
	// however, since its PIDNamespace defines the scope of the Session.
	//
	// The leader is immutable.
	leader *ThreadGroup

	// id is the cached identifier in the leader's namespace.
	//
	// The id is immutable.
	id SessionID

	// foreground is the foreground process group.
	//
	// This is protected by TaskSet.mu.
	foreground *ProcessGroup

	// ProcessGroups is a list of process groups in this Session. This is
	// protected by TaskSet.mu.
	processGroups processGroupList

	// sessionEntry is the embed for TaskSet.sessions. This is protected by
	// TaskSet.mu.
	sessionEntry
}

// DecRef drops a reference.
//
// Precondition: callers must hold TaskSet.mu for writing.
func (s *Session) DecRef() {
	s.SessionRefs.DecRef(func() {
		// Remove translations from the leader.
		for ns := s.leader.pidns; ns != nil; ns = ns.parent {
			id := ns.sids[s]
			delete(ns.sids, s)
			delete(ns.sessions, id)
		}

		// Remove from the list of global Sessions.
		s.leader.pidns.owner.sessions.Remove(s)
	})
}

// isExitingLocked reports whether s's PID namespace or any ancestor PID
// namespace is exiting. Every thread group in s belongs to s.leader.pidns or a
// descendant, so when this returns true all members are already exiting or
// inactive.
//
// Preconditions: TaskSet.mu must be locked.
func (s *Session) isExitingLocked() bool {
	for ns := s.leader.pidns; ns != nil; ns = ns.parent {
		if ns.exiting {
			return true
		}
	}
	return false
}

// ProcessGroup contains an originator threadgroup and a parent Session.
//
// +stateify savable
type ProcessGroup struct {
	refs ProcessGroupRefs

	// originator is the originator of the group.
	//
	// See note re: leader in Session. The same applies here.
	//
	// The originator is immutable.
	originator *ThreadGroup

	// id is the cached identifier in the originator's namespace.
	//
	// The id is immutable.
	id ProcessGroupID

	// Session is the parent Session.
	//
	// The session is immutable.
	session *Session

	// ancestors is the number of live thread groups (liveTasks > 0) in this
	// process group whose parent is in a different process group in the same
	// session.
	//
	// The name is derived from the fact that process groups where
	// ancestors is zero are considered "orphans".
	//
	// ancestors is protected by TaskSet.mu.
	ancestors uint32

	// processGroupEntry is the embedded entry for Sessions.groups. This is
	// protected by TaskSet.mu.
	processGroupEntry
}

// Originator returns the originator of the process group.
func (pg *ProcessGroup) Originator() *ThreadGroup {
	return pg.originator
}

// IsOrphan returns true if this process group is an orphan.
func (pg *ProcessGroup) IsOrphan() bool {
	ts := pg.originator.TaskSet()
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	return pg.ancestors == 0
}

func (pg *ProcessGroup) isAncestor(parentPG *ProcessGroup) bool {
	return parentPG != nil && pg != parentPG && pg.session == parentPG.session
}

// incAncestor increments pg's ancestor count if parentPG is a different
// process group in the same session.
//
// Preconditions: TaskSet.mu must be locked for writing.
func (pg *ProcessGroup) incAncestor(parentPG *ProcessGroup) {
	if pg.isAncestor(parentPG) {
		pg.ancestors++
	}
}

// decAncestor decrements pg's ancestor count if parentPG is a different
// process group in the same session, and reports whether this call dropped the
// count to zero.
//
// Preconditions: TaskSet.mu must be locked for writing.
func (pg *ProcessGroup) decAncestor(parentPG *ProcessGroup) bool {
	if !pg.isAncestor(parentPG) {
		return false
	}
	if pg.ancestors == 0 {
		panic("ProcessGroup.ancestors underflow")
	}
	pg.ancestors--
	return pg.ancestors == 0
}

// decRef drops a lifetime reference without changing pg's ancestor count.
//
// Preconditions: TaskSet.mu must be locked for writing.
func (pg *ProcessGroup) decRef() {
	pg.refs.DecRef(func() {
		if pg.ancestors != 0 {
			panic("ProcessGroup destroyed with non-zero ancestors")
		}
		// Remove translations from the originator.
		for ns := pg.originator.pidns; ns != nil; ns = ns.parent {
			id := ns.pgids[pg]
			delete(ns.pgids, pg)
			delete(ns.processGroups, id)
		}

		// Remove the list of process groups.
		pg.session.processGroups.Remove(pg)
		pg.session.DecRef()
	})
}

// parentPG returns the parent process group.
//
// Precondition: callers must hold TaskSet.mu.
func (tg *ThreadGroup) parentPG() *ProcessGroup {
	if tg.leader.parent != nil {
		return tg.leader.parent.tg.processGroup
	}
	return nil
}

// moveToProcessGroupLocked moves tg from its current process group to pg,
// taking ownership of one lifetime reference on pg. It updates ancestor counts
// only for live thread groups and does not deliver orphan signals.
//
// Preconditions: tg.processGroup must be non-nil.
//
// +checklocks:tg.pidns.owner.mu
func (tg *ThreadGroup) moveToProcessGroupLocked(pg *ProcessGroup) {
	oldPG := tg.processGroup
	tg.processGroup = pg
	if tg.liveTasks > 0 {
		parentPG := tg.parentPG()
		pg.incAncestor(parentPG)
		tg.forEachChildThreadGroupLocked(func(childTG *ThreadGroup) {
			if childTG.liveTasks > 0 {
				childTG.processGroup.incAncestor(pg)
				_ = childTG.processGroup.decAncestor(oldPG)
			}
		})
		_ = oldPG.decAncestor(parentPG)
	}
	oldPG.decRef()
}

// +checklocks:tg.signalHandlers.mu
func (tg *ThreadGroup) sendOrphanSignalsLocked() {
	if tg.exiting {
		return
	}
	_ = tg.leader.sendSignalLocked(SignalInfoPriv(linux.SIGHUP), true /* group */)
	_ = tg.leader.sendSignalLocked(SignalInfoPriv(linux.SIGCONT), true /* group */)
}

// signalOrphanIfStoppedLocked sends SIGHUP and SIGCONT to tg if it is active,
// non-exiting, and group-stopped.
//
// Preconditions:
//   - TaskSet.mu must be locked.
//   - No signal mutex may be held.
//
// +checklocksexclude:tg.signalHandlers.mu
func (tg *ThreadGroup) signalOrphanIfStoppedLocked() {
	if tg.activeTasks == 0 {
		return
	}
	tg.signalHandlers.mu.Lock()
	if tg.groupStopComplete && !tg.exiting {
		tg.sendOrphanSignalsLocked()
	}
	tg.signalHandlers.mu.Unlock()
}

// handleOrphan delivers SIGHUP and SIGCONT to each active, non-exiting thread
// group in pg if pg has any active, non-exiting stopped member.
//
// Preconditions:
//   - TaskSet.mu must be locked.
//   - No signal mutex may be held.
//   - pg.ancestors is zero.
func (pg *ProcessGroup) handleOrphan() {
	if pg.session.isExitingLocked() {
		return
	}

	tgids := pg.session.leader.pidns.tgids
	hasStopped := false
	for tg := range tgids {
		// Skip thread groups with no active tasks: SIGKILL does not clear
		// groupStopComplete, and exiting tasks no longer participate in group
		// stops or signal handling.
		if tg.processGroup != pg || tg.activeTasks == 0 {
			continue
		}
		tg.signalHandlers.mu.Lock()
		hasStopped = tg.groupStopComplete && !tg.exiting
		tg.signalHandlers.mu.Unlock()
		if hasStopped {
			break
		}
	}
	if !hasStopped {
		return
	}

	for tg := range tgids {
		if tg.processGroup != pg || tg.activeTasks == 0 {
			continue
		}
		tg.signalHandlers.mu.Lock()
		tg.sendOrphanSignalsLocked()
		tg.signalHandlers.mu.Unlock()
	}
}

// handleOrphans delivers SIGHUP and SIGCONT to active, non-exiting members of
// each process group in orphans that has an active, non-exiting stopped member.
// It mutates orphans in place to record which groups are stopped.
//
// Preconditions:
//   - TaskSet.mu must be locked.
//   - No signal mutex may be held.
//   - s.isExitingLocked() is false.
//   - Every key in orphans belongs to s, has zero ancestors, and maps to false.
func (s *Session) handleOrphans(orphans map[*ProcessGroup]bool) {
	tgids := s.leader.pidns.tgids
	stoppedGroups := 0
	for tg := range tgids {
		stopped, ok := orphans[tg.processGroup]
		if !ok || stopped || tg.activeTasks == 0 {
			continue
		}
		tg.signalHandlers.mu.Lock()
		stopped = tg.groupStopComplete && !tg.exiting
		tg.signalHandlers.mu.Unlock()
		if stopped {
			orphans[tg.processGroup] = true
			stoppedGroups++
			if stoppedGroups == len(orphans) {
				break
			}
		}
	}
	if stoppedGroups == 0 {
		return
	}

	for tg := range tgids {
		if !orphans[tg.processGroup] || tg.activeTasks == 0 {
			continue
		}
		tg.signalHandlers.mu.Lock()
		tg.sendOrphanSignalsLocked()
		tg.signalHandlers.mu.Unlock()
	}
}

// Session returns the process group's session without taking a reference.
func (pg *ProcessGroup) Session() *Session {
	return pg.session
}

// SendSignal sends a signal to all processes inside the process group as the
// sentry itself. It is analogous to kernel/signal.c:kill_pgrp with priv set.
func (pg *ProcessGroup) SendSignal(info *linux.SignalInfo) error {
	return pg.sendSignal(info, nil /* sender */)
}

// SendSignalFrom sends a signal to all processes inside the process group on
// behalf of sender; see Task.SendSignalFrom.
func (pg *ProcessGroup) SendSignalFrom(sender *Task, info *linux.SignalInfo) error {
	return pg.sendSignal(info, sender)
}

// sendSignal sends a signal to all processes inside the process group. If
// sender is nil, the signal is sent by the sentry itself and is forced for all
// of them; see ThreadGroup.signalForcedFrom.
func (pg *ProcessGroup) sendSignal(info *linux.SignalInfo, sender *Task) error {
	tasks := pg.originator.TaskSet()
	tasks.mu.RLock()
	defer tasks.mu.RUnlock()

	var lastErr error
	for tg := range tasks.Root.tgids {
		if tg.processGroup == pg {
			forced := tg.signalForcedFrom(sender)
			tg.signalHandlers.mu.Lock()
			infoCopy := *info
			if err := tg.leader.sendSignalTimerLocked(&infoCopy, true /*group*/, forced, nil); err != nil {
				lastErr = err
			}
			tg.signalHandlers.mu.Unlock()
		}
	}
	return lastErr
}

// CreateSession creates a new Session, with the ThreadGroup as the leader.
//
// EPERM may be returned if either the given ThreadGroup is already a Session
// leader, or a ProcessGroup already exists for the ThreadGroup's ID.
func (tg *ThreadGroup) CreateSession(ctx context.Context) (SessionID, error) {
	tg.pidns.owner.mu.Lock()
	sid, err := tg.createSession()
	var oldTTY *TTY
	if err == nil {
		// Detach the controlling terminal under the signal mutex.
		tg.signalHandlers.mu.Lock()
		oldTTY = tg.tty
		tg.tty = nil
		tg.signalHandlers.mu.Unlock()
	}
	tg.pidns.owner.mu.Unlock()
	if oldTTY != nil {
		oldTTY.DecRef(ctx)
	}
	return sid, err
}

// createSession creates a new session for a threadgroup.
//
// +checklocks:tg.pidns.owner.mu
func (tg *ThreadGroup) createSession() (SessionID, error) {
	// Get the ID for this thread in the current namespace.
	id := tg.pidns.tgids[tg]

	// Check if this ThreadGroup already leads a Session, or
	// if the proposed group is already taken.
	for s := tg.pidns.owner.sessions.Front(); s != nil; s = s.Next() {
		if s.leader.pidns != tg.pidns {
			continue
		}
		if s.leader == tg {
			return -1, linuxerr.EPERM
		}
		if s.id == SessionID(id) {
			return -1, linuxerr.EPERM
		}
		for pg := s.processGroups.Front(); pg != nil; pg = pg.Next() {
			if pg.id == ProcessGroupID(id) {
				return -1, linuxerr.EPERM
			}
		}
	}

	// Create a new Session, with a single reference.
	sid := SessionID(id)
	s := &Session{
		id:     sid,
		leader: tg,
	}
	s.InitRefs()

	// Create a new ProcessGroup, belonging to that Session.
	// This also has a single reference (assigned below).
	//
	// Note that since this is a new session and a new process group, there
	// will be zero ancestors for this process group. (It is an orphan at
	// this point.)
	pg := &ProcessGroup{
		id:         ProcessGroupID(id),
		originator: tg,
		session:    s,
		ancestors:  0,
	}
	pg.refs.InitRefs()

	// Tie them and return the result.
	s.processGroups.PushBack(pg)
	tg.pidns.owner.sessions.PushBack(s)

	// Leave the current group, and assign the new one.
	if tg.processGroup != nil {
		tg.moveToProcessGroupLocked(pg)
	} else {
		// The current process group may be nil only in the case of an
		// unparented thread group (i.e. the init process). This would
		// not normally occur, but we allow it for the convenience of
		// CreateSession working from that point. There will be no child
		// processes.
		tg.processGroup = pg
	}

	// Ensure a translation is added to all namespaces.
	for ns := tg.pidns; ns != nil; ns = ns.parent {
		local := ns.tgids[tg]
		ns.sids[s] = SessionID(local)
		ns.sessions[SessionID(local)] = s
		ns.pgids[pg] = ProcessGroupID(local)
		ns.processGroups[ProcessGroupID(local)] = pg
	}

	// The caller disconnects the controlling terminal (tg.tty), which is
	// protected by the signal mutex.
	return sid, nil
}

// CreateProcessGroup creates a new process group.
//
// An EPERM error will be returned if the ThreadGroup belongs to a different
// Session, is a Session leader or the group already exists.
func (tg *ThreadGroup) CreateProcessGroup() error {
	tg.pidns.owner.mu.Lock()
	defer tg.pidns.owner.mu.Unlock()

	// Get the ID for this thread in the current namespace.
	id := tg.pidns.tgids[tg]

	// Check whether a process still exists or not.
	if id == 0 {
		return linuxerr.ESRCH
	}

	// Per above, check for a Session leader or existing group.
	for s := tg.pidns.owner.sessions.Front(); s != nil; s = s.Next() {
		if s.leader.pidns != tg.pidns {
			continue
		}
		if s.leader == tg {
			return linuxerr.EPERM
		}
		for pg := s.processGroups.Front(); pg != nil; pg = pg.Next() {
			if pg.id == ProcessGroupID(id) {
				return linuxerr.EPERM
			}
		}
	}

	// Create a new ProcessGroup, belonging to the current Session.
	tg.processGroup.session.IncRef()
	pg := ProcessGroup{
		id:         ProcessGroupID(id),
		originator: tg,
		session:    tg.processGroup.session,
	}
	pg.refs.InitRefs()
	pg.session.processGroups.PushBack(&pg)
	tg.moveToProcessGroupLocked(&pg)

	// Ensure this translation is added to all namespaces.
	for ns := tg.pidns; ns != nil; ns = ns.parent {
		local := ns.tgids[tg]
		ns.pgids[&pg] = ProcessGroupID(local)
		ns.processGroups[ProcessGroupID(local)] = &pg
	}

	return nil
}

// JoinProcessGroup joins an existing process group.
//
// This function will return EPERM if the ThreadGroup is a Session leader, the
// Sessions are not the same or the group does not exist.
func (tg *ThreadGroup) JoinProcessGroup(pidns *PIDNamespace, pgid ProcessGroupID) error {
	if pidns.owner != tg.pidns.owner {
		return linuxerr.ESRCH
	}
	tg.pidns.owner.mu.Lock()
	defer tg.pidns.owner.mu.Unlock()

	// Check whether the process still exists or not.
	if _, ok := pidns.tgids[tg]; !ok {
		return linuxerr.ESRCH
	}

	// A Session leader cannot leave its process group.
	if tg.processGroup.session.leader == tg {
		return linuxerr.EPERM
	}

	// Lookup the ProcessGroup.
	pg := pidns.processGroups[pgid]
	if pg == nil {
		return linuxerr.EPERM
	}

	// See if it's in the same session as ours.
	if pg.session != tg.processGroup.session {
		return linuxerr.EPERM
	}
	if pg == tg.processGroup {
		return nil
	}

	// Join the group; adjust children.
	pg.refs.IncRef()
	tg.moveToProcessGroupLocked(pg)

	return nil
}

// Session returns the ThreadGroup's Session.
//
// A reference is not taken on the session.
func (tg *ThreadGroup) Session() *Session {
	tg.pidns.owner.mu.RLock()
	defer tg.pidns.owner.mu.RUnlock()
	return tg.processGroup.session
}

// IDOfSession returns the Session assigned to s in PID namespace ns.
//
// If this group isn't visible in this namespace, zero will be returned. It is
// the callers responsibility to check that before using this function.
func (ns *PIDNamespace) IDOfSession(s *Session) SessionID {
	ns.owner.mu.RLock()
	defer ns.owner.mu.RUnlock()
	return ns.sids[s]
}

// SessionWithID returns the Session with the given ID in the PID namespace ns,
// or nil if that given ID is not defined in this namespace.
//
// A reference is not taken on the session.
func (ns *PIDNamespace) SessionWithID(id SessionID) *Session {
	ns.owner.mu.RLock()
	defer ns.owner.mu.RUnlock()
	return ns.sessions[id]
}

// ProcessGroup returns the ThreadGroup's ProcessGroup.
//
// A reference is not taken on the process group.
func (tg *ThreadGroup) ProcessGroup() *ProcessGroup {
	tg.pidns.owner.mu.RLock()
	defer tg.pidns.owner.mu.RUnlock()
	return tg.processGroup
}

// IDOfProcessGroup returns the process group assigned to pg in PID namespace ns.
//
// The same constraints apply as IDOfSession.
func (ns *PIDNamespace) IDOfProcessGroup(pg *ProcessGroup) ProcessGroupID {
	ns.owner.mu.RLock()
	defer ns.owner.mu.RUnlock()
	return ns.pgids[pg]
}

// ProcessGroupWithID returns the ProcessGroup with the given ID in the PID
// namespace ns, or nil if that given ID is not defined in this namespace.
//
// A reference is not taken on the process group.
func (ns *PIDNamespace) ProcessGroupWithID(id ProcessGroupID) *ProcessGroup {
	ns.owner.mu.RLock()
	defer ns.owner.mu.RUnlock()
	return ns.processGroups[id]
}
