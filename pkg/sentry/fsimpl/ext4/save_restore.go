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

package ext4

import (
	goContext "context"
	"time"

	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
)

// savedTime preserves full time.Time precision (including zero values and ext4
// timestamps past year 2262) without UnixNano int64 overflow.
//
// +stateify savable
type savedTime struct {
	sec  int64
	nsec int32
	zero bool
}

func toSavedTime(t time.Time) savedTime {
	if t.IsZero() {
		return savedTime{zero: true}
	}
	return savedTime{
		sec:  t.Unix(),
		nsec: int32(t.Nanosecond()),
	}
}

func fromSavedTime(s savedTime) time.Time {
	if s.zero {
		return time.Time{}
	}
	return time.Unix(s.sec, int64(s.nsec))
}

// afterLoad is called by stateify.
func (fs *filesystem) afterLoad(ctx goContext.Context) {
	fs.mf = pgalloc.MemoryFileFromContext(ctx)
	fs.teardownCond.L = &fs.mu
	fs.mu.Lock()
	fs.dying = make(map[uint32]struct{})
	if fs.root != nil {
		fs.rebuildLRULocked(fs.root)
	}
	fs.mu.Unlock()
}

// +checklocks:fs.mu
func (fs *filesystem) rebuildLRULocked(d *dentry) {
	for _, child := range d.childMap {
		if child == nil || child == fs.root || child.inLRU {
			continue
		}
		fs.lruPushFrontLocked(child)
		fs.rebuildLRULocked(child)
	}
}

func (i *inode) saveAtime() savedTime {
	i.mu.Lock()
	defer i.mu.Unlock()
	return toSavedTime(i.atime)
}

func (i *inode) loadAtime(_ goContext.Context, s savedTime) {
	i.mu.Lock()
	i.atime = fromSavedTime(s)
	i.mu.Unlock()
}

func (i *inode) saveMtime() savedTime {
	i.mu.Lock()
	defer i.mu.Unlock()
	return toSavedTime(i.mtime)
}

func (i *inode) loadMtime(_ goContext.Context, s savedTime) {
	i.mu.Lock()
	i.mtime = fromSavedTime(s)
	i.mu.Unlock()
}

func (i *inode) saveCtime() savedTime {
	i.mu.Lock()
	defer i.mu.Unlock()
	return toSavedTime(i.ctime)
}

func (i *inode) loadCtime(_ goContext.Context, s savedTime) {
	i.mu.Lock()
	i.ctime = fromSavedTime(s)
	i.mu.Unlock()
}

// saveParent is called by stateify.
func (d *dentry) saveParent() *dentry {
	return d.parent.Load()
}

// loadParent is called by stateify.
func (d *dentry) loadParent(_ goContext.Context, parent *dentry) {
	d.parent.Store(parent)
}

// afterLoad is called by stateify.
func (d *dentry) afterLoad(goContext.Context) {
	if d.refs.Load() > 0 {
		refs.Register(d)
	}
}
