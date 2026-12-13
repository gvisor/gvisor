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

package cgroup2fs

import (
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
)

func pressureBytes(s pgalloc.CgroupMemoryStats) uint64 {
	return s.Anonymous + s.Tmpfs + s.Ramdiskfs + s.UnevictablePageCache
}

type reclaimRequest struct {
	target uint64
	owners []*memory
	tasks  []*kernel.Task
}

// +checklocksread:m.c.fs.treeMu
func (m *memory) planReclaim(ctx context.Context, charged map[uint32]pgalloc.CgroupMemoryStats) reclaimRequest {
	var req reclaimRequest
	var used uint64
	account := func(c *cgroup) bool {
		if owner, ok := c.ctrls[kernel.Cgroup2Memory].(*memory); ok { // +checklocksforce: c.fs is m.c.fs.
			s := charged[owner.id]
			used += pressureBytes(s)
			if s.Anonymous != 0 {
				req.owners = append(req.owners, owner)
			}
		}
		return true
	}
	account(m.c)
	m.c.walkSubtreeLocked(account)
	high, hard := uint64(m.highBytes.Load()), uint64(m.maxBytes.Load())
	if used > hard && (!m.overMax || used > m.lastPressure) {
		m.recordMemoryEvent(ctx, memoryHitMax)
	}
	m.overMax = used > hard
	if used <= high {
		m.highOwed = false
		m.highRetries = 0
	} else if used > m.lastPressure {
		m.highOwed = true
	}
	m.lastPressure = used
	fs := m.c.fs
	swappiness := fs.kernel.Swappiness.Load()
	if used <= min(high, hard) || len(req.owners) == 0 || swappiness == 0 {
		return reclaimRequest{}
	}
	// Host reclaim manages file cache. Scale the anonymous share of each
	// 256-page scan from no swapping to a full pass, rounding up so that
	// every positive value permits progress.
	pages := (256*uint64(swappiness) + 199) / 200
	req.target = min(used-min(high, hard), pages*uint64(hostarch.PageSize))
	fs.tasksMu.RLock()
	collectTasks := func(c *cgroup) bool {
		for t := range c.tasks { // +checklocksforce: c.fs is fs.
			req.tasks = append(req.tasks, t)
		}
		return true
	}
	root := m.c
	for root.parent != nil {
		root = root.parent
	}
	collectTasks(root)
	root.walkSubtreeLocked(collectTasks) // +checklocksforce: root.fs is fs.
	fs.tasksMu.RUnlock()
	return req
}

// Do not hold hierarchy or task locks across MM operations: dropping the last
// user reference may release arbitrary mapped files.
func (r *reclaimRequest) reclaim(ctx context.Context, charged map[uint32]pgalloc.CgroupMemoryStats, progress map[uint32]bool) {
	seen := make(map[*mm.MemoryManager]bool)
	for _, task := range r.tasks {
		var mgr *mm.MemoryManager
		task.WithMuLocked(func(t *kernel.Task) {
			mgr = t.MemoryManager()
		})
		if mgr == nil || seen[mgr] || !mgr.IncUsers() {
			continue
		}
		seen[mgr] = true
		for _, owner := range r.owners {
			s := charged[owner.id]
			if s.Anonymous == 0 {
				continue
			}
			n, err := mgr.SwapOut(owner.id, min(r.target, s.Anonymous))
			switch err {
			case linuxerr.EDQUOT, linuxerr.ENOSPC:
				owner.recordSwapFailure(ctx, err)
			case linuxerr.EBUSY:
				if _, ok := progress[owner.id]; !ok {
					progress[owner.id] = false
				}
			case nil, linuxerr.EAGAIN, linuxerr.E2BIG:
			default:
				log.Debugf("cgroup2: swapping anonymous pages: %v", err)
			}
			if n != 0 {
				progress[owner.id] = true
				s.Anonymous -= n
				charged[owner.id] = s
				r.target -= n
			}
			if r.target == 0 {
				break
			}
		}
		mgr.DecUsers(ctx)
		if r.target == 0 {
			return
		}
	}
}
