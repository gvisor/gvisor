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

package vfs

import (
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

// stackTestLandlockDomain returns a domain with one layer for each element of
// layers, which is the set of filesystem rights that the layer handles. The
// layers have no rules.
func stackTestLandlockDomain(t *testing.T, layers ...uint64) *LandlockDomain {
	t.Helper()
	vfsObj := &VirtualFilesystem{}
	var dom *LandlockDomain
	for _, handled := range layers {
		child, err := StackLandlockDomain(dom, vfsObj.NewLandlockRuleset(handled))
		if err != nil {
			t.Fatalf("StackLandlockDomain: %v", err)
		}
		dom.DecRef(context.Background())
		dom = child
	}
	return dom
}

func TestLandlockFSDomainOf(t *testing.T) {
	const fs = linux.LANDLOCK_ACCESS_FS_READ_FILE
	for _, test := range []struct {
		layers []uint64
		wantFS bool
	}{
		{layers: []uint64{0}, wantFS: false},
		{layers: []uint64{0, 0}, wantFS: false},
		{layers: []uint64{fs}, wantFS: true},
		{layers: []uint64{0, fs}, wantFS: true},
		{layers: []uint64{fs, 0}, wantFS: true},
	} {
		t.Run(fmt.Sprint(test.layers), func(t *testing.T) {
			dom := stackTestLandlockDomain(t, test.layers...)
			defer dom.DecRef(context.Background())
			creds := &auth.Credentials{LandlockDomain: dom}
			if got := LandlockDomainOf(creds); got != dom {
				t.Errorf("LandlockDomainOf = %p, want %p", got, dom)
			}
			if got := LandlockFSDomainOf(creds) != nil; got != test.wantFS {
				t.Errorf("LandlockFSDomainOf != nil is %t, want %t", got, test.wantFS)
			}
			if got := dom.CheckMountChange() != nil; got != test.wantFS {
				t.Errorf("CheckMountChange() != nil is %t, want %t", got, test.wantFS)
			}
			if got := dom.NumLayers(); got != len(test.layers) {
				t.Errorf("NumLayers() = %d, want %d", got, len(test.layers))
			}
		})
	}
}

// A layer that handles no filesystem right does not deny reparenting (Linux
// erratum 5), while a layer that handles one but not REFER does.
func TestLandlockReparentLayersWithoutFSRights(t *testing.T) {
	const (
		fs    = linux.LANDLOCK_ACCESS_FS_READ_FILE
		refer = linux.LANDLOCK_ACCESS_FS_REFER
	)
	for _, test := range []struct {
		layers []uint64
		want   bool
	}{
		{layers: []uint64{refer}, want: true},
		{layers: []uint64{refer, 0}, want: true},
		{layers: []uint64{0, refer}, want: true},
		{layers: []uint64{fs, 0}, want: false},
		{layers: []uint64{0, fs}, want: false},
		{layers: []uint64{refer, fs}, want: false},
	} {
		t.Run(fmt.Sprint(test.layers), func(t *testing.T) {
			dom := stackTestLandlockDomain(t, test.layers...)
			defer dom.DecRef(context.Background())
			if got := dom.everyLayerHandlesRefer; got != test.want {
				t.Fatalf("everyLayerHandlesRefer = %t, want %t", got, test.want)
			}
			if !test.want {
				return
			}
			// Grant REFER on both parents in the layers that handle it, as a
			// rule on a common ancestor would.
			c := &landlockReparentCheck{dom: dom}
			for i, h := range dom.handledAccessFS {
				c.old.all[i] = h
				c.new.all[i] = h
			}
			if err := c.check(); err != nil {
				t.Errorf("check() = %v, want nil", err)
			}
		})
	}
}
