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
	"context"
	"time"
)

// saveClosestCtrls is called by stateify.
func (c *cgroup) saveClosestCtrls() *ctrlSet {
	return c.closestCtrls.Load()
}

// loadClosestCtrls is called by stateify.
func (c *cgroup) loadClosestCtrls(ctx context.Context, set *ctrlSet) {
	c.closestCtrls.Store(set)
}

// +stateify savable
type savedIOService struct {
	read, write time.Duration
	pass, floor uint64
}

func (ic *ioController) saveService() map[uint32]savedIOService {
	ic.scheduler.mu.Lock()
	defer ic.scheduler.mu.Unlock()
	if len(ic.service) == 0 {
		return nil
	}
	now := time.Now()
	saved := make(map[uint32]savedIOService, len(ic.service))
	for minor, s := range ic.service {
		saved[minor] = savedIOService{
			read:  max(0, s.nextRead.Sub(now)),
			write: max(0, s.nextWrite.Sub(now)),
			pass:  s.pass,
			floor: s.floor,
		}
	}
	return saved
}

func (ic *ioController) loadService(_ context.Context, saved map[uint32]savedIOService) {
	if len(saved) == 0 {
		return
	}
	now := time.Now()
	ic.service = make(map[uint32]ioService, len(saved))
	for minor, s := range saved {
		ic.service[minor] = ioService{
			nextRead:  now.Add(s.read),
			nextWrite: now.Add(s.write),
			pass:      s.pass,
			floor:     s.floor,
		}
	}
}
