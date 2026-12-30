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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

type ptraceTestSetup struct {
	k                     *Kernel
	initLeader            *Task
	initWorker            *Task
	peer                  *Task
	peer2                 *Task
	childInit             *Task
	vforkChild            *Task
	cloneFilesKid         *Task
	cloneFilesUnsharedSib *Task
	cloneFSKid            *Task
	cloneFSUnsharedSib    *Task
	initMM                *mm.MemoryManager
	cloneFilesMM          *mm.MemoryManager
	cloneFSMM             *mm.MemoryManager
	otherMM               *mm.MemoryManager
}

func newPtraceTestSetup(policy InitPtracePolicy) *ptraceTestSetup {
	return newPtraceTestSetupWithOptions(policy, true /* withResourcePeers */, vfs.VirtualDentry{})
}

func newPtraceTestSetupWithOptions(policy InitPtracePolicy, withResourcePeers bool, rootVD vfs.VirtualDentry) *ptraceTestSetup {
	rootUserNS := auth.NewRootUserNamespace()
	rootCreds := auth.NewRootCredentials(rootUserNS)
	rootPIDNS := NewRootPIDNamespace(rootUserNS)
	ts := newTaskSet(rootPIDNS)

	k := &Kernel{
		initPtrace:        policy,
		tasks:             ts,
		rootUserNamespace: rootUserNS,
		ptraceExceptions:  make(map[*Task]*Task),
	}
	k.YAMAPtraceScope.Store(linux.YAMA_SCOPE_RELATIONAL)

	initMM := &mm.MemoryManager{}
	initMM.SetDumpability(mm.UserDumpable)
	initMM.SetUserNamespace(rootUserNS)
	initMM.MarkInitResourceShared()
	otherMM := &mm.MemoryManager{}
	otherMM.SetDumpability(mm.UserDumpable)
	otherMM.SetUserNamespace(rootUserNS)

	initFDT := k.NewFDTable()
	initFDT.IncRef() // initWorker
	if withResourcePeers {
		initFDT.IncRef() // cloneFilesKid
	}

	newFSC := func() *FSContext {
		if rootVD.Ok() {
			return NewFSContext(rootVD, rootVD, 0022)
		}
		fsc := &FSContext{}
		fsc.InitRefs()
		return fsc
	}
	initFSC := newFSC()
	initFSC.IncRef() // initWorker
	if withResourcePeers {
		initFSC.IncRef() // cloneFSKid
	}

	initTG := &ThreadGroup{
		threadGroupNode: threadGroupNode{pidns: rootPIDNS},
		signalHandlers:  NewSignalHandlers(),
	}
	k.globalInit = initTG
	k.globalInitMM.Store(initMM)

	makeTask := func(tg *ThreadGroup, m *mm.MemoryManager, fdt *FDTable, fsc *FSContext) *Task {
		task := &Task{
			k:            k,
			userDumpable: true,
			image:        TaskImage{MemoryManager: m},
		}
		task.tg = tg
		task.creds.Store(rootCreds)
		task.mu.Lock()
		task.replaceFDTableLocked(fdt)
		task.replaceFSContextLocked(fsc)
		if m != nil && task.sharesGlobalInitResourcesLocked() {
			m.MarkInitResourceShared()
		}
		task.mu.Unlock()
		return task
	}
	makeTG := func(pidns *PIDNamespace, m *mm.MemoryManager, fdt *FDTable, fsc *FSContext) *Task {
		tg := &ThreadGroup{
			threadGroupNode: threadGroupNode{pidns: pidns},
			signalHandlers:  NewSignalHandlers(),
		}
		leader := makeTask(tg, m, fdt, fsc)
		tg.leader = leader
		tg.tasks.PushBack(leader)
		return leader
	}

	initLeader := makeTask(initTG, initMM, initFDT, initFSC)
	initTG.leader = initLeader
	initTG.tasks.PushBack(initLeader)
	initWorker := makeTask(initTG, initMM, initFDT, initFSC)
	initTG.tasks.PushBack(initWorker)

	rootPIDNS.tasks = map[ThreadID]*Task{}
	rootPIDNS.tids = map[*Task]ThreadID{}
	rootPIDNS.tgids = map[*ThreadGroup]ThreadID{}
	nextTID := ThreadID(1)
	register := func(task *Task) {
		rootPIDNS.tasks[nextTID] = task
		rootPIDNS.tids[task] = nextTID
		if task == task.tg.leader {
			rootPIDNS.tgids[task.tg] = nextTID
		}
		nextTID++
	}

	peer := makeTG(rootPIDNS, otherMM, k.NewFDTable(), newFSC())
	peer2 := makeTG(rootPIDNS, otherMM, k.NewFDTable(), newFSC())

	childPIDNS := &PIDNamespace{
		owner:  ts,
		parent: rootPIDNS,
		userns: rootUserNS,
	}
	childInit := makeTG(childPIDNS, otherMM, k.NewFDTable(), newFSC())
	vforkChild := makeTG(rootPIDNS, initMM, k.NewFDTable(), newFSC())
	tasks := []*Task{initLeader, initWorker, peer, peer2, childInit, vforkChild}

	var cloneFilesKid, cloneFilesUnsharedSib, cloneFSKid, cloneFSUnsharedSib *Task
	var cloneFilesMM, cloneFSMM *mm.MemoryManager
	if withResourcePeers {
		cloneFilesMM = &mm.MemoryManager{}
		cloneFilesMM.SetDumpability(mm.UserDumpable)
		cloneFilesMM.SetUserNamespace(rootUserNS)
		cloneFilesKid = makeTG(rootPIDNS, cloneFilesMM, initFDT, newFSC())
		cloneFilesUnsharedSib = makeTask(cloneFilesKid.tg, cloneFilesMM, k.NewFDTable(), newFSC())
		cloneFilesKid.tg.tasks.PushBack(cloneFilesUnsharedSib)

		cloneFSMM = &mm.MemoryManager{}
		cloneFSMM.SetDumpability(mm.UserDumpable)
		cloneFSMM.SetUserNamespace(rootUserNS)
		cloneFSKid = makeTG(rootPIDNS, cloneFSMM, k.NewFDTable(), initFSC)
		cloneFSUnsharedSib = makeTask(cloneFSKid.tg, cloneFSMM, k.NewFDTable(), newFSC())
		cloneFSKid.tg.tasks.PushBack(cloneFSUnsharedSib)

		tasks = append(tasks, cloneFilesKid, cloneFilesUnsharedSib, cloneFSKid, cloneFSUnsharedSib)
	}

	for _, task := range tasks {
		register(task)
	}

	return &ptraceTestSetup{
		k:                     k,
		initLeader:            initLeader,
		initWorker:            initWorker,
		peer:                  peer,
		peer2:                 peer2,
		childInit:             childInit,
		vforkChild:            vforkChild,
		cloneFilesKid:         cloneFilesKid,
		cloneFilesUnsharedSib: cloneFilesUnsharedSib,
		cloneFSKid:            cloneFSKid,
		cloneFSUnsharedSib:    cloneFSUnsharedSib,
		initMM:                initMM,
		cloneFilesMM:          cloneFilesMM,
		cloneFSMM:             cloneFSMM,
		otherMM:               otherMM,
	}
}

func TestInitPtracePolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		policy     InitPtracePolicy
		noGlobal   bool
		ptracerAny bool
		caller     func(*ptraceTestSetup) *Task
		target     func(*ptraceTestSetup) *Task
		attach     bool
		wantAllow  bool
	}{
		{
			name:      "deny attach blocks root peer attach to global init leader",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.initLeader },
			attach:    true,
			wantAllow: false,
		},
		{
			name:      "deny attach blocks root peer attach to global init worker thread",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.initWorker },
			attach:    true,
			wantAllow: false,
		},
		{
			name:       "deny attach blocks same-UID peer even with PR_SET_PTRACER_ANY under YAMA",
			policy:     InitPtraceDenyAttach,
			ptracerAny: true,
			caller:     func(s *ptraceTestSetup) *Task { return s.peer },
			target:     func(s *ptraceTestSetup) *Task { return s.initLeader },
			attach:     true,
			wantAllow:  false,
		},
		{
			name:       "allow policy permits same-UID peer with PR_SET_PTRACER_ANY under YAMA",
			policy:     InitPtraceAllow,
			ptracerAny: true,
			caller:     func(s *ptraceTestSetup) *Task { return s.peer },
			target:     func(s *ptraceTestSetup) *Task { return s.initLeader },
			attach:     true,
			wantAllow:  true,
		},
		{
			name:      "deny attach blocks root peer attach to CLONE_VM child sharing global init MM",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.vforkChild },
			attach:    true,
			wantAllow: false,
		},
		{
			name:      "deny attach blocks root peer attach to CLONE_FILES child sharing global init FDTable",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.cloneFilesKid },
			attach:    true,
			wantAllow: false,
		},
		{
			name:      "deny attach blocks root peer attach to unshared sibling thread in CLONE_FILES thread group",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.cloneFilesUnsharedSib },
			attach:    true,
			wantAllow: false,
		},
		{
			name:      "deny attach blocks root peer attach to CLONE_FS child sharing global init FSContext",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.cloneFSKid },
			attach:    true,
			wantAllow: false,
		},
		{
			name:      "deny attach blocks root peer attach to unshared sibling thread in CLONE_FS thread group",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.cloneFSUnsharedSib },
			attach:    true,
			wantAllow: false,
		},
		{
			name:      "deny attach allows read access to CLONE_FS child",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.cloneFSKid },
			attach:    false,
			wantAllow: true,
		},
		{
			name:      "deny attach allows global init to attach to CLONE_VM child",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.initLeader },
			target:    func(s *ptraceTestSetup) *Task { return s.vforkChild },
			attach:    true,
			wantAllow: true,
		},
		{
			name:      "deny attach allows global init to attach to root pidns peer",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.initLeader },
			target:    func(s *ptraceTestSetup) *Task { return s.peer },
			attach:    true,
			wantAllow: true,
		},
		{
			name:      "deny attach allows root peer attach to non-init root pidns peer",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer2 },
			target:    func(s *ptraceTestSetup) *Task { return s.peer },
			attach:    true,
			wantAllow: true,
		},
		{
			name:      "deny attach allows read access to global init",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.initLeader },
			attach:    false,
			wantAllow: true,
		},
		{
			name:      "deny attach allows same thread group attach",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.initWorker },
			target:    func(s *ptraceTestSetup) *Task { return s.initLeader },
			attach:    true,
			wantAllow: true,
		},
		{
			name:      "deny attach allows root peer attach to child pidns init",
			policy:    InitPtraceDenyAttach,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.childInit },
			attach:    true,
			wantAllow: true,
		},
		{
			name:      "deny attach allows attach when globalInit is nil",
			policy:    InitPtraceDenyAttach,
			noGlobal:  true,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.initLeader },
			attach:    true,
			wantAllow: true,
		},
		{
			name:      "unknown non-allow policy fails closed",
			policy:    InitPtracePolicy(99),
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.initLeader },
			attach:    true,
			wantAllow: false,
		},
		{
			name:      "allow policy permits root peer attach to global init",
			policy:    InitPtraceAllow,
			caller:    func(s *ptraceTestSetup) *Task { return s.peer },
			target:    func(s *ptraceTestSetup) *Task { return s.initLeader },
			attach:    true,
			wantAllow: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newPtraceTestSetup(tc.policy)
			if tc.noGlobal {
				s.k.globalInit = nil
				s.k.globalInitMM.Store(nil)
				s.initLeader.fdTable.initRefs.globalInitRefs.Store(0)
				s.initLeader.FSContext().initRefs.globalInitRefs.Store(0)
			}
			if tc.ptracerAny {
				noCapCreds := auth.NewUserCredentials(0, 0, nil, nil, s.k.rootUserNamespace)
				s.peer.creds.Store(noCapCreds)
				s.initLeader.creds.Store(noCapCreds)
				s.initLeader.SetYAMAException(nil)
			}
			caller := tc.caller(s)
			target := tc.target(s)

			if got := caller.CanTrace(target, tc.attach); got != tc.wantAllow {
				t.Errorf("CanTrace(attach=%t) = %t, want %t", tc.attach, got, tc.wantAllow)
			}

			s.k.tasks.mu.RLock()
			gotLocked := caller.canTraceLocked(target, tc.attach)
			s.k.tasks.mu.RUnlock()
			if gotLocked != tc.wantAllow {
				t.Errorf("canTraceLocked(attach=%t) = %t, want %t", tc.attach, gotLocked, tc.wantAllow)
			}
		})
	}
}

func TestInitPtracePolicyWithoutResourcePeers(t *testing.T) {
	s := newPtraceTestSetupWithOptions(InitPtraceDenyAttach, false /* withResourcePeers */, vfs.VirtualDentry{})
	if got := s.initLeader.fdTable.initRefs.nonInitRefs.Load(); got != 0 {
		t.Fatalf("initFDT.initRefs.nonInitRefs = %d, want 0", got)
	}
	if got := s.initLeader.FSContext().initRefs.nonInitRefs.Load(); got != 0 {
		t.Fatalf("initFSC.initRefs.nonInitRefs = %d, want 0", got)
	}
	s.k.tasks.mu.RLock()
	hasPeers := s.k.globalInitHasResourcePeersLocked()
	s.k.tasks.mu.RUnlock()
	if hasPeers {
		t.Fatalf("globalInitHasResourcePeersLocked() = true, want false")
	}

	if s.peer.CanTrace(s.vforkChild, true) {
		t.Errorf("peer.CanTrace(vforkChild, true) = true, want false")
	}
	s.k.tasks.mu.RLock()
	vforkLocked := s.peer.canTraceLocked(s.vforkChild, true)
	s.k.tasks.mu.RUnlock()
	if vforkLocked {
		t.Errorf("peer.canTraceLocked(vforkChild, true) = true, want false")
	}
	if s.peer.InitPtraceAllowsMM(s.initMM) {
		t.Errorf("peer.InitPtraceAllowsMM(initMM) = true, want false")
	}
	if s.peer.InitPtraceAllowsProcLink(s.vforkChild) {
		t.Errorf("peer.InitPtraceAllowsProcLink(vforkChild) = true, want false")
	}
	if !s.initLeader.CanTrace(s.vforkChild, true) {
		t.Errorf("initLeader.CanTrace(vforkChild, true) = false, want true")
	}
	if !s.peer.CanTrace(s.peer2, true) {
		t.Errorf("peer.CanTrace(peer2, true) = false, want true")
	}
}

func TestInitPtraceAllowsMM(t *testing.T) {
	s := newPtraceTestSetup(InitPtraceDenyAttach)
	if s.peer.InitPtraceAllowsMM(s.initMM) {
		t.Errorf("peer.InitPtraceAllowsMM(initMM) = true, want false")
	}
	if s.peer.InitPtraceAllowsMM(s.cloneFilesMM) {
		t.Errorf("peer.InitPtraceAllowsMM(cloneFilesMM) = true, want false while cloneFilesKid shares init FDTable")
	}
	if s.peer.InitPtraceAllowsMM(s.cloneFSMM) {
		t.Errorf("peer.InitPtraceAllowsMM(cloneFSMM) = true, want false while cloneFSKid shares init FSContext")
	}
	if !s.vforkChild.InitPtraceAllowsMM(s.initMM) {
		t.Errorf("vforkChild.InitPtraceAllowsMM(initMM) = false, want true for its own MM")
	}
	if !s.cloneFilesKid.InitPtraceAllowsMM(s.cloneFilesMM) {
		t.Errorf("cloneFilesKid.InitPtraceAllowsMM(cloneFilesMM) = false, want true for its own MM")
	}
	if !s.cloneFilesUnsharedSib.InitPtraceAllowsMM(s.cloneFilesMM) {
		t.Errorf("cloneFilesUnsharedSib.InitPtraceAllowsMM(cloneFilesMM) = false, want true for its own MM")
	}
	if !s.cloneFSKid.InitPtraceAllowsMM(s.cloneFSMM) {
		t.Errorf("cloneFSKid.InitPtraceAllowsMM(cloneFSMM) = false, want true for its own MM")
	}
	if !s.cloneFSUnsharedSib.InitPtraceAllowsMM(s.cloneFSMM) {
		t.Errorf("cloneFSUnsharedSib.InitPtraceAllowsMM(cloneFSMM) = false, want true for its own MM")
	}
	if !s.peer.InitPtraceAllowsMM(s.otherMM) {
		t.Errorf("peer.InitPtraceAllowsMM(otherMM) = false, want true")
	}
	if !s.peer.InitPtraceAllowsMM(nil) {
		t.Errorf("peer.InitPtraceAllowsMM(nil) = false, want true")
	}
	if !s.initLeader.InitPtraceAllowsMM(s.initMM) {
		t.Errorf("initLeader.InitPtraceAllowsMM(initMM) = false, want true")
	}
	if !s.initLeader.InitPtraceAllowsMM(s.cloneFilesMM) {
		t.Errorf("initLeader.InitPtraceAllowsMM(cloneFilesMM) = false, want true")
	}
	if !s.initLeader.InitPtraceAllowsMM(s.cloneFSMM) {
		t.Errorf("initLeader.InitPtraceAllowsMM(cloneFSMM) = false, want true")
	}

	// Verify the check stays bound to the MM referenced by the handle: if the
	// CLONE_FILES task execs into a new MM while an unrelated task retains the
	// old MM, the old MM becomes accessible and the new MM is protected.
	execMM := &mm.MemoryManager{}
	execMM.SetDumpability(mm.UserDumpable)
	execMM.SetUserNamespace(s.k.rootUserNamespace)
	execMM.MarkInitResourceShared()
	s.cloneFilesKid.image.MemoryManager = execMM
	s.cloneFilesUnsharedSib.image.MemoryManager = execMM
	s.peer2.image.MemoryManager = s.cloneFilesMM
	if !s.peer.InitPtraceAllowsMM(s.cloneFilesMM) {
		t.Errorf("peer.InitPtraceAllowsMM(old cloneFilesMM) after exec = false, want true")
	}
	if s.peer.InitPtraceAllowsMM(execMM) {
		t.Errorf("peer.InitPtraceAllowsMM(execMM) = true, want false while cloneFilesKid shares init FDTable")
	}

	// Once cloneFilesKid unshares away from init's FDTable, execMM is no longer
	// protected.
	s.cloneFilesKid.UnshareFdTable(MaxFdLimit)
	if !s.peer.InitPtraceAllowsMM(execMM) {
		t.Errorf("peer.InitPtraceAllowsMM(execMM) after cloneFilesKid unshared FDTable = false, want true")
	}

	t.Run("UnrelatedMMSkipsTaskScan", func(t *testing.T) {
		s2 := newPtraceTestSetup(InitPtraceDenyAttach)
		if s2.otherMM.InitResourceShared() {
			t.Fatalf("unrelated otherMM unexpectedly marked InitResourceShared")
		}
		// Insert a nil sentinel into Root.tids: iterating Root.tids would
		// dereference nil, so passing proves unrelated MMs and peers return in
		// O(1) without walking tasks even while cloneFilesKid shares initFDT.
		s2.k.tasks.Root.tids[nil] = 9999
		// Use cloneFilesKid (whose own MM is cloneFilesMM != otherMM) so
		// InitPtraceAllowsMM does not short-circuit at ownMM == m.
		if !s2.cloneFilesKid.InitPtraceAllowsMM(s2.otherMM) {
			t.Errorf("cloneFilesKid.InitPtraceAllowsMM(otherMM) = false, want true")
		}
		if !s2.peer.CanTrace(s2.peer2, true) {
			t.Errorf("peer.CanTrace(peer2, true) = false, want true")
		}
	})

	s.k.SetInitPtracePolicy(InitPtraceAllow)
	if !s.peer.InitPtraceAllowsMM(s.initMM) {
		t.Errorf("peer.InitPtraceAllowsMM(initMM) under allow = false, want true")
	}
}

func TestInitPtraceAllowsProcLink(t *testing.T) {
	s := newPtraceTestSetup(InitPtraceDenyAttach)
	for _, tc := range []struct {
		name      string
		caller    *Task
		target    *Task
		wantAllow bool
	}{
		{
			name:      "peer to global init leader denied",
			caller:    s.peer,
			target:    s.initLeader,
			wantAllow: false,
		},
		{
			name:      "peer to global init worker denied",
			caller:    s.peer,
			target:    s.initWorker,
			wantAllow: false,
		},
		{
			name:      "peer to CLONE_VM child denied",
			caller:    s.peer,
			target:    s.vforkChild,
			wantAllow: false,
		},
		{
			name:      "peer to CLONE_FILES child denied",
			caller:    s.peer,
			target:    s.cloneFilesKid,
			wantAllow: false,
		},
		{
			name:      "peer to unshared sibling in CLONE_FILES TG denied",
			caller:    s.peer,
			target:    s.cloneFilesUnsharedSib,
			wantAllow: false,
		},
		{
			name:      "peer to CLONE_FS child denied",
			caller:    s.peer,
			target:    s.cloneFSKid,
			wantAllow: false,
		},
		{
			name:      "peer to unshared sibling in CLONE_FS TG denied",
			caller:    s.peer,
			target:    s.cloneFSUnsharedSib,
			wantAllow: false,
		},
		{
			name:      "same thread group allowed",
			caller:    s.initWorker,
			target:    s.initLeader,
			wantAllow: true,
		},
		{
			name:      "CLONE_FILES child self allowed",
			caller:    s.cloneFilesKid,
			target:    s.cloneFilesKid,
			wantAllow: true,
		},
		{
			name:      "global init to peer allowed",
			caller:    s.initLeader,
			target:    s.peer,
			wantAllow: true,
		},
		{
			name:      "peer to peer allowed",
			caller:    s.peer,
			target:    s.peer2,
			wantAllow: true,
		},
		{
			name:      "peer to child pidns init allowed",
			caller:    s.peer,
			target:    s.childInit,
			wantAllow: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.caller.InitPtraceAllowsProcLink(tc.target); got != tc.wantAllow {
				t.Errorf("InitPtraceAllowsProcLink() = %t, want %t", got, tc.wantAllow)
			}
		})
	}

	s.k.SetInitPtracePolicy(InitPtraceAllow)
	if !s.peer.InitPtraceAllowsProcLink(s.initLeader) {
		t.Errorf("peer.InitPtraceAllowsProcLink(initLeader) under allow = false, want true")
	}
}

func TestInitPtraceTraceme(t *testing.T) {
	t.Run("NonInitParentDeniedOnSharedMM", func(t *testing.T) {
		s := newPtraceTestSetup(InitPtraceDenyAttach)
		s.peer.ptraceTracees = map[*Task]struct{}{}
		s.vforkChild.parent = s.peer
		if err := s.vforkChild.ptraceTraceme(); err != linuxerr.EPERM {
			t.Errorf("vforkChild.ptraceTraceme() = %v, want EPERM", err)
		}
		if s.vforkChild.Tracer() != nil {
			t.Errorf("vforkChild unexpectedly gained a tracer")
		}
	})

	t.Run("NonInitParentDeniedOnSharedFDTable", func(t *testing.T) {
		s := newPtraceTestSetup(InitPtraceDenyAttach)
		s.peer.ptraceTracees = map[*Task]struct{}{}
		s.cloneFilesKid.parent = s.peer
		if err := s.cloneFilesKid.ptraceTraceme(); err != linuxerr.EPERM {
			t.Errorf("cloneFilesKid.ptraceTraceme() = %v, want EPERM", err)
		}
		if s.cloneFilesKid.Tracer() != nil {
			t.Errorf("cloneFilesKid unexpectedly gained a tracer")
		}
	})

	t.Run("NonInitParentDeniedOnUnsharedSiblingInSharedFDTableTG", func(t *testing.T) {
		s := newPtraceTestSetup(InitPtraceDenyAttach)
		s.peer.ptraceTracees = map[*Task]struct{}{}
		s.cloneFilesUnsharedSib.parent = s.peer
		if err := s.cloneFilesUnsharedSib.ptraceTraceme(); err != linuxerr.EPERM {
			t.Errorf("cloneFilesUnsharedSib.ptraceTraceme() = %v, want EPERM", err)
		}
		if s.cloneFilesUnsharedSib.Tracer() != nil {
			t.Errorf("cloneFilesUnsharedSib unexpectedly gained a tracer")
		}
	})

	t.Run("NonInitParentDeniedOnSharedFSContext", func(t *testing.T) {
		s := newPtraceTestSetup(InitPtraceDenyAttach)
		s.peer.ptraceTracees = map[*Task]struct{}{}
		s.cloneFSKid.parent = s.peer
		if err := s.cloneFSKid.ptraceTraceme(); err != linuxerr.EPERM {
			t.Errorf("cloneFSKid.ptraceTraceme() = %v, want EPERM", err)
		}
		if s.cloneFSKid.Tracer() != nil {
			t.Errorf("cloneFSKid unexpectedly gained a tracer")
		}
	})

	t.Run("GlobalInitParentAllowedOnSharedMM", func(t *testing.T) {
		s := newPtraceTestSetup(InitPtraceDenyAttach)
		s.initLeader.ptraceTracees = map[*Task]struct{}{}
		s.vforkChild.parent = s.initLeader
		if err := s.vforkChild.ptraceTraceme(); err != nil {
			t.Errorf("vforkChild.ptraceTraceme() = %v, want nil", err)
		}
		if s.vforkChild.Tracer() != s.initLeader {
			t.Errorf("vforkChild.Tracer() = %p, want %p", s.vforkChild.Tracer(), s.initLeader)
		}
	})

	t.Run("UnrelatedPeerParentAllowed", func(t *testing.T) {
		s := newPtraceTestSetup(InitPtraceDenyAttach)
		s.peer.ptraceTracees = map[*Task]struct{}{}
		s.peer2.parent = s.peer
		if err := s.peer2.ptraceTraceme(); err != nil {
			t.Errorf("peer2.ptraceTraceme() = %v, want nil", err)
		}
		if s.peer2.Tracer() != s.peer {
			t.Errorf("peer2.Tracer() = %p, want %p", s.peer2.Tracer(), s.peer)
		}
	})
}

type testCgroup2FS struct {
	vfs.FilesystemImpl
	Cgroup2FS
}

func (testCgroup2FS) EverMounted() bool { return false }

func TestGlobalInitFDTableUnshareLifecycle(t *testing.T) {
	s := newPtraceTestSetup(InitPtraceDenyAttach)
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(contexttest.Context(t)); err != nil {
		t.Fatalf("vfsObj.Init failed: %v", err)
	}
	var v2fs vfs.Filesystem
	v2fs.Init(&vfsObj, nil, testCgroup2FS{})
	s.k.cgroupRegistry = &CgroupRegistry{v2fs: &v2fs}
	origInitFDT := s.initLeader.fdTable

	if s.peer.CanTrace(s.cloneFilesKid, true) {
		t.Fatalf("peer unexpectedly allowed to trace CLONE_FILES child while globalInit shares FDTable")
	}
	if s.peer.CanTrace(s.cloneFilesUnsharedSib, true) {
		t.Fatalf("peer unexpectedly allowed to trace unshared sibling in CLONE_FILES TG while sibling shares globalInit FDTable")
	}
	// Even if the targeted sibling has already released its MM (exiting), the
	// live sibling in the same TG keeps the TG protected.
	s.cloneFilesUnsharedSib.image.MemoryManager = nil
	if s.peer.CanTrace(s.cloneFilesUnsharedSib, true) {
		t.Errorf("peer allowed to trace nil-MM sibling while sibling still shares globalInit FDTable")
	}
	s.cloneFilesUnsharedSib.image.MemoryManager = s.cloneFilesMM
	// A separate thread group sharing cloneFilesMM via CLONE_VM is also
	// protected while cloneFilesKid shares globalInit's FDTable.
	s.peer2.image.MemoryManager = s.cloneFilesMM
	if s.peer.CanTrace(s.peer2, true) {
		t.Errorf("peer allowed to trace separate-TG peer sharing MM with CLONE_FILES task")
	}

	s.initLeader.UnshareFdTable(MaxFdLimit)
	if s.initLeader.fdTable == origInitFDT {
		t.Fatalf("initLeader.UnshareFdTable did not replace FDTable")
	}
	if got := s.initLeader.fdTable.initRefs.globalInitRefs.Load(); got != 1 {
		t.Errorf("new initLeader FDTable globalInitRefs = %d, want 1", got)
	}
	if got := origInitFDT.initRefs.globalInitRefs.Load(); got != 1 {
		t.Errorf("origInitFDT globalInitRefs after leader unshare = %d, want 1", got)
	}
	if s.peer.CanTrace(s.cloneFilesKid, true) {
		t.Errorf("peer allowed to trace CLONE_FILES child while initWorker still shares origInitFDT")
	}

	if err := s.initWorker.Unshare(linux.CLONE_FILES); err != nil {
		t.Fatalf("initWorker.Unshare(CLONE_FILES) failed: %v", err)
	}
	if got := s.initWorker.fdTable.initRefs.globalInitRefs.Load(); got != 1 {
		t.Errorf("new initWorker FDTable globalInitRefs = %d, want 1", got)
	}
	if got := origInitFDT.initRefs.globalInitRefs.Load(); got != 0 {
		t.Errorf("origInitFDT globalInitRefs after all init tasks unshared = %d, want 0", got)
	}
	if !s.peer.CanTrace(s.cloneFilesKid, true) {
		t.Errorf("peer denied tracing former CLONE_FILES child after globalInit unshared origInitFDT")
	}
	if !s.peer.CanTrace(s.cloneFilesUnsharedSib, true) {
		t.Errorf("peer denied tracing unshared sibling after globalInit unshared origInitFDT")
	}
	if !s.peer.CanTrace(s.peer2, true) {
		t.Errorf("peer denied tracing separate-TG MM peer after globalInit unshared origInitFDT")
	}
	if !s.peer.InitPtraceAllowsMM(s.cloneFilesMM) {
		t.Errorf("peer.InitPtraceAllowsMM(cloneFilesMM) = false after globalInit unshared origInitFDT, want true")
	}

	t.Run("NonInitUnshareClearsProtection", func(t *testing.T) {
		s2 := newPtraceTestSetup(InitPtraceDenyAttach)
		initFDT := s2.initLeader.fdTable
		if got := initFDT.initRefs.nonInitRefs.Load(); got != 1 {
			t.Fatalf("initFDT.nonInitRefs = %d, want 1", got)
		}
		if s2.peer.CanTrace(s2.cloneFilesUnsharedSib, true) {
			t.Fatalf("peer allowed to trace unshared sibling before cloneFilesKid unshares")
		}
		s2.cloneFilesKid.UnshareFdTable(MaxFdLimit)
		if got := initFDT.initRefs.nonInitRefs.Load(); got != 0 {
			t.Errorf("initFDT.nonInitRefs after cloneFilesKid unshare = %d, want 0", got)
		}
		if !s2.peer.CanTrace(s2.cloneFilesKid, true) {
			t.Errorf("peer denied tracing cloneFilesKid after it unshared initFDT")
		}
		if !s2.peer.CanTrace(s2.cloneFilesUnsharedSib, true) {
			t.Errorf("peer denied tracing cloneFilesUnsharedSib after cloneFilesKid unshared initFDT")
		}
		if !s2.peer.InitPtraceAllowsMM(s2.cloneFilesMM) {
			t.Errorf("peer.InitPtraceAllowsMM(cloneFilesMM) = false after cloneFilesKid unshared initFDT, want true")
		}
	})
}

func TestGlobalInitFSContextUnshareLifecycle(t *testing.T) {
	ctx := contexttest.Context(t)
	newSetup := func(t *testing.T) *ptraceTestSetup {
		t.Helper()
		var vfsObj vfs.VirtualFilesystem
		if err := vfsObj.Init(ctx); err != nil {
			t.Fatalf("vfsObj.Init failed: %v", err)
		}
		vd := vfsObj.NewAnonVirtualDentry("testFS")
		t.Cleanup(func() { vd.DecRef(ctx) })
		s := newPtraceTestSetupWithOptions(InitPtraceDenyAttach, true /* withResourcePeers */, vd)
		var v2fs vfs.Filesystem
		v2fs.Init(&vfsObj, nil, testCgroup2FS{})
		s.k.cgroupRegistry = &CgroupRegistry{v2fs: &v2fs}
		return s
	}

	s := newSetup(t)
	origInitFSC := s.initLeader.FSContext()
	if s.peer.CanTrace(s.cloneFSKid, true) {
		t.Fatalf("peer unexpectedly allowed to trace CLONE_FS child while globalInit shares FSContext")
	}
	if s.peer.CanTrace(s.cloneFSUnsharedSib, true) {
		t.Fatalf("peer unexpectedly allowed to trace unshared sibling in CLONE_FS TG")
	}
	if err := s.initLeader.Unshare(linux.CLONE_FS); err != nil {
		t.Fatalf("initLeader.Unshare(CLONE_FS) failed: %v", err)
	}
	if got := s.initLeader.FSContext().initRefs.globalInitRefs.Load(); got != 1 {
		t.Errorf("new initLeader FSContext globalInitRefs = %d, want 1", got)
	}
	if got := origInitFSC.initRefs.globalInitRefs.Load(); got != 1 {
		t.Errorf("origInitFSC globalInitRefs after leader unshare = %d, want 1", got)
	}
	if s.peer.CanTrace(s.cloneFSKid, true) {
		t.Errorf("peer allowed to trace CLONE_FS child while initWorker still shares origInitFSC")
	}
	if err := s.initWorker.Unshare(linux.CLONE_FS); err != nil {
		t.Fatalf("initWorker.Unshare(CLONE_FS) failed: %v", err)
	}
	if got := origInitFSC.initRefs.globalInitRefs.Load(); got != 0 {
		t.Errorf("origInitFSC globalInitRefs after all init tasks unshared = %d, want 0", got)
	}
	if !s.peer.CanTrace(s.cloneFSKid, true) {
		t.Errorf("peer denied tracing former CLONE_FS child after globalInit unshared origInitFSC")
	}
	if !s.peer.CanTrace(s.cloneFSUnsharedSib, true) {
		t.Errorf("peer denied tracing unshared sibling after globalInit unshared origInitFSC")
	}
	if !s.peer.InitPtraceAllowsMM(s.cloneFSMM) {
		t.Errorf("peer.InitPtraceAllowsMM(cloneFSMM) = false after globalInit unshared origInitFSC, want true")
	}

	t.Run("NonInitUnshareClearsProtection", func(t *testing.T) {
		s2 := newSetup(t)
		initFSC := s2.initLeader.FSContext()
		if got := initFSC.initRefs.nonInitRefs.Load(); got != 1 {
			t.Fatalf("initFSC.nonInitRefs = %d, want 1", got)
		}
		if err := s2.cloneFSKid.Unshare(linux.CLONE_FS); err != nil {
			t.Fatalf("cloneFSKid.Unshare(CLONE_FS) failed: %v", err)
		}
		if got := initFSC.initRefs.nonInitRefs.Load(); got != 0 {
			t.Errorf("initFSC.nonInitRefs after cloneFSKid unshare = %d, want 0", got)
		}
		if !s2.peer.CanTrace(s2.cloneFSKid, true) {
			t.Errorf("peer denied tracing cloneFSKid after it unshared initFSC")
		}
		if !s2.peer.CanTrace(s2.cloneFSUnsharedSib, true) {
			t.Errorf("peer denied tracing cloneFSUnsharedSib after cloneFSKid unshared initFSC")
		}
		if !s2.peer.InitPtraceAllowsMM(s2.cloneFSMM) {
			t.Errorf("peer.InitPtraceAllowsMM(cloneFSMM) = false after cloneFSKid unshared initFSC, want true")
		}
	})

	t.Run("ExitedTaskFSContextIgnoredWhenFDTableCleared", func(t *testing.T) {
		s2 := newSetup(t)
		initFSC := s2.initLeader.FSContext()
		if fsc, ok := s2.peer.CanTraceAndGetFSContext(s2.cloneFSKid); ok || fsc != nil {
			t.Fatalf("live peer.CanTraceAndGetFSContext(cloneFSKid) = (%p, %t), want (nil, false)", fsc, ok)
		}
		if fsc, ok := s2.peer.CanTraceAndGetFSContext(s2.initLeader); ok || fsc != nil {
			t.Fatalf("peer.CanTraceAndGetFSContext(initLeader) = (%p, %t), want (nil, false)", fsc, ok)
		}
		if fsc, ok := s2.initWorker.CanTraceAndGetFSContext(s2.initLeader); !ok || fsc != initFSC {
			t.Fatalf("initWorker.CanTraceAndGetFSContext(initLeader) = (%p, %t), want (%p, true)", fsc, ok, initFSC)
		}
		if fsc, ok := s2.peer.CanTraceAndGetFSContext(s2.peer2); !ok || fsc != s2.peer2.FSContext() {
			t.Fatalf("peer.CanTraceAndGetFSContext(peer2) = (%p, %t), want (%p, true)", fsc, ok, s2.peer2.FSContext())
		}

		// Simulate runExitMain: fsContext stays non-nil, while initRefs and
		// fdTable are released together under t.mu in TaskExitInitiated.
		s2.k.tasks.mu.Lock()
		s2.cloneFSKid.exitState.Store(uint32(TaskExitInitiated))
		s2.k.tasks.mu.Unlock()
		s2.cloneFSKid.mu.Lock()
		s2.cloneFSKid.FSContext().initRefs.add(false, -1)
		s2.cloneFSKid.replaceFDTableLocked(nil)
		s2.cloneFSKid.mu.Unlock()
		cwd := initFSC.WorkingDirectory()
		if !cwd.Ok() {
			t.Fatalf("initFSC.WorkingDirectory() unexpectedly empty while globalInit is live")
		}
		cwd.DecRef(ctx)
		if fsc, ok := s2.peer.CanTraceAndGetFSContext(s2.cloneFSKid); !ok || fsc != nil {
			t.Errorf("exiting peer.CanTraceAndGetFSContext(cloneFSKid) = (%p, %t), want (nil, true)", fsc, ok)
		}
		if fsc := s2.cloneFSKid.LiveFSContext(); fsc != nil {
			t.Errorf("exiting cloneFSKid.LiveFSContext() = %p, want nil", fsc)
		}
		if !s2.peer.CanTrace(s2.cloneFSUnsharedSib, true) {
			t.Errorf("peer denied tracing cloneFSUnsharedSib after cloneFSKid released resources")
		}
		if fsc, ok := s2.peer.CanTraceAndGetFSContext(s2.cloneFSUnsharedSib); !ok || fsc != s2.cloneFSUnsharedSib.FSContext() {
			t.Errorf("peer.CanTraceAndGetFSContext(cloneFSUnsharedSib) = (%p, %t), want (%p, true)", fsc, ok, s2.cloneFSUnsharedSib.FSContext())
		}
		if !s2.peer.InitPtraceAllowsMM(s2.cloneFSMM) {
			t.Errorf("peer.InitPtraceAllowsMM(cloneFSMM) = false after cloneFSKid released resources, want true")
		}
	})
}

func TestSetInitPtracePolicy(t *testing.T) {
	s := newPtraceTestSetup(InitPtraceAllow)
	s.peer.ptraceTracees = map[*Task]struct{}{
		s.initLeader:            {},
		s.vforkChild:            {},
		s.cloneFilesKid:         {},
		s.cloneFilesUnsharedSib: {},
		s.cloneFSKid:            {},
		s.cloneFSUnsharedSib:    {},
		s.peer2:                 {},
	}
	s.initLeader.ptraceTracees = map[*Task]struct{}{
		s.peer: {},
	}
	s.peer.ptraceTracer.Store(s.initLeader)
	s.initLeader.ptraceTracer.Store(s.peer)
	s.initLeader.ptraceOpts.ExitKill = true
	s.initLeader.ptraceCode = int32(linux.SIGSTOP)
	s.initLeader.ptraceSeized = true
	s.initLeader.trapStopPending = true
	s.initLeader.trapNotifyPending = true
	s.initLeader.stop = &ptraceStop{}
	s.initLeader.stopCount.Store(1)
	s.vforkChild.ptraceTracer.Store(s.peer)
	s.vforkChild.ptraceCode = int32(linux.SIGTRAP)
	s.cloneFilesKid.ptraceTracer.Store(s.peer)
	s.cloneFilesUnsharedSib.ptraceTracer.Store(s.peer)
	s.cloneFSKid.ptraceTracer.Store(s.peer)
	s.cloneFSUnsharedSib.ptraceTracer.Store(s.peer)
	s.peer2.ptraceTracer.Store(s.peer)

	s.k.SetInitPtracePolicy(InitPtraceDenyAttach)
	if s.k.initPtrace != InitPtraceDenyAttach {
		t.Fatalf("k.initPtrace = %v, want %v", s.k.initPtrace, InitPtraceDenyAttach)
	}
	for _, detached := range []*Task{s.initLeader, s.vforkChild, s.cloneFilesKid, s.cloneFilesUnsharedSib, s.cloneFSKid, s.cloneFSUnsharedSib} {
		if detached.Tracer() != nil {
			t.Errorf("pre-existing peer tracer on %p was not detached", detached)
		}
		if _, ok := s.peer.ptraceTracees[detached]; ok {
			t.Errorf("task %p remained in peer.ptraceTracees after detach", detached)
		}
		if detached.ptraceCode != 0 {
			t.Errorf("task %p ptraceCode = %d after detach, want 0", detached, detached.ptraceCode)
		}
	}
	if s.initLeader.ptraceOpts.ExitKill {
		t.Errorf("initLeader.ptraceOpts.ExitKill was not cleared on detach")
	}
	if s.initLeader.stop != nil || s.initLeader.stopCount.Load() != 0 {
		t.Errorf("initLeader ptraceStop was not ended on detach: stop=%v stopCount=%d", s.initLeader.stop, s.initLeader.stopCount.Load())
	}
	if s.initLeader.ptraceSeized || s.initLeader.trapStopPending || s.initLeader.trapNotifyPending {
		t.Errorf("initLeader seize/trap flags not cleared on detach: seized=%t trapStop=%t trapNotify=%t",
			s.initLeader.ptraceSeized, s.initLeader.trapStopPending, s.initLeader.trapNotifyPending)
	}
	if s.peer.Tracer() != s.initLeader {
		t.Errorf("globalInit tracer on peer was unexpectedly detached")
	}
	if s.peer2.Tracer() != s.peer {
		t.Errorf("unrelated peer2 tracer was unexpectedly detached")
	}

	t.Run("InvalidPolicyPanics", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Errorf("expected panic for invalid policy, got none")
			}
		}()
		s.k.SetInitPtracePolicy(InitPtracePolicy(-1))
	})

	t.Run("AfterStartPanics", func(t *testing.T) {
		s.k.extMu.Lock()
		s.k.started = true
		s.k.extMu.Unlock()
		defer func() {
			if r := recover(); r == nil {
				t.Errorf("expected panic when called after Start, got none")
			}
		}()
		s.k.SetInitPtracePolicy(InitPtraceAllow)
	})
}
