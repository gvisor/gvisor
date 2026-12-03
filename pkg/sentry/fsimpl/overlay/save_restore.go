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

package overlay

import (
	goContext "context"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

var (
	_ vfs.FilesystemImplSaveRestoreExtension = (*filesystem)(nil)
	_ vfs.FilesystemImplStackDepth           = (*filesystem)(nil)
)

// StackDepth implements vfs.FilesystemImplStackDepth.StackDepth.
func (fs *filesystem) StackDepth() int {
	return fs.stackDepth
}

// PrepareSave implements vfs.FilesystemImplSaveRestoreExtension.PrepareSave.
func (fs *filesystem) PrepareSave(ctx context.Context, _ vfs.PrepareSaveOptions) error {
	fs.drainDentryCache(ctx)
	return nil
}

// BeforeResume implements vfs.FilesystemImplSaveRestoreExtension.BeforeResume.
func (fs *filesystem) BeforeResume(context.Context) {}

// CompleteRestore implements
// vfs.FilesystemImplSaveRestoreExtension.CompleteRestore.
func (fs *filesystem) CompleteRestore(context.Context, vfs.CompleteRestoreOptions) error {
	return nil
}

func (d *dentry) afterLoad(goContext.Context) {
	if d.refs.Load() != -1 {
		refs.Register(d)
	}
}

// saveParent is called by stateify.
func (d *dentry) saveParent() *dentry {
	return d.parent.Load()
}

// loadParent is called by stateify.
func (d *dentry) loadParent(_ goContext.Context, parent *dentry) {
	d.parent.Store(parent)
}

// saveAccessACL is called by stateify.
func (d *dentry) saveAccessACL() *vfs.PosixACL {
	return d.accessACL.Load()
}

// loadAccessACL is called by stateify.
func (d *dentry) loadAccessACL(_ goContext.Context, accessACL *vfs.PosixACL) {
	d.accessACL.Store(accessACL)
}

// saveDefaultACL is called by stateify.
func (d *dentry) saveDefaultACL() *vfs.PosixACL {
	return d.defaultACL.Load()
}

// loadDefaultACL is called by stateify.
func (d *dentry) loadDefaultACL(_ goContext.Context, defaultACL *vfs.PosixACL) {
	d.defaultACL.Store(defaultACL)
}
