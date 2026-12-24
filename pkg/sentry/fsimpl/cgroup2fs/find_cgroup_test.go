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

package cgroup2fs_test

import (
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/fsimpl/cgroup2fs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
)

func TestFindCgroupReleasesDentry(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	defer k.Release()
	ctx := k.SupervisorContext()
	mnt := cgroup2fs.NewInternalMount(k)
	defer mnt.DecRef(ctx)

	// LeakMessage includes the reference count.
	root := mnt.Root().Impl().(*kernfs.Dentry)
	before := root.LeakMessage()
	if _, err := k.Cgroup2FS().FindCgroup(ctx, "/"); err != nil {
		t.Fatalf("FindCgroup(/) failed: %v", err)
	}
	if after := root.LeakMessage(); after != before {
		t.Errorf("root dentry after FindCgroup: %s, want %s", after, before)
	}
}
