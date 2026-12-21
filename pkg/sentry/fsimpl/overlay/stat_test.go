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

package overlay

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func TestOverlayStatDentry(t *testing.T) {
	ctx, creds, vfsObj := newTestVFS(t)

	lowerRoot := newStubDentry(1, linux.S_IFDIR|0755)
	lowerFile := newStubDentry(55, linux.S_IFREG|0644)
	lowerRoot.children = map[string]*stubLayerDentry{"f": lowerFile}
	lowerFS, lowerVD := newStubMount(t, vfsObj, ctx, 2, fullStatMask|linux.STATX_SIZE, false, lowerRoot)

	_, ovlRoot := mountTestOverlay(t, vfsObj, ctx, creds, vfs.VirtualDentry{}, lowerVD, lowerVD)
	lowerFS.statAtCalls = 0
	lowerFS.statDentryCalls = 0

	opts := vfs.StatOptions{Mask: linux.STATX_BASIC_STATS | linux.STATX_MNT_ID}

	// Empty-path StatAt on the overlay root uses StatDentry on both overlay and
	// the layer, and sets STATX_ATTR_MOUNT_ROOT and STATX_MNT_ID for overlay.
	rootStat, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{Root: ovlRoot, Start: ovlRoot}, &opts)
	if err != nil {
		t.Fatalf("StatAt(root): %v", err)
	}
	if rootStat.Attributes&linux.STATX_ATTR_MOUNT_ROOT == 0 || rootStat.AttributesMask&linux.STATX_ATTR_MOUNT_ROOT == 0 {
		t.Errorf("StatAt(root) mount-root attrs = (%#x, mask=%#x), want STATX_ATTR_MOUNT_ROOT set", rootStat.Attributes, rootStat.AttributesMask)
	}
	if rootStat.MntID != ovlRoot.Mount().ID {
		t.Errorf("StatAt(root) MntID = %d, want %d", rootStat.MntID, ovlRoot.Mount().ID)
	}

	// Path-based StatAt on a child calls StatDentry on the layer directly,
	// without re-entering layer.StatAt, and does not set STATX_ATTR_MOUNT_ROOT.
	fileStat, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlRoot,
		Start: ovlRoot,
		Path:  fspath.Parse("f"),
	}, &opts)
	if err != nil {
		t.Fatalf("StatAt(f): %v", err)
	}
	if fileStat.Attributes&linux.STATX_ATTR_MOUNT_ROOT != 0 || fileStat.AttributesMask&linux.STATX_ATTR_MOUNT_ROOT == 0 {
		t.Errorf("StatAt(f) mount-root attrs = (%#x, mask=%#x), want bit clear with mask set", fileStat.Attributes, fileStat.AttributesMask)
	}
	if fileStat.MntID != ovlRoot.Mount().ID {
		t.Errorf("StatAt(f) MntID = %d, want %d", fileStat.MntID, ovlRoot.Mount().ID)
	}
	if lowerFS.statAtCalls != 0 || lowerFS.statDentryCalls < 2 {
		t.Errorf("layer calls: StatAt=%d StatDentry=%d, want 0 and >=2", lowerFS.statAtCalls, lowerFS.statDentryCalls)
	}
}
