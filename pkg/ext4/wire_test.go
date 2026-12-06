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

import "testing"

func TestMarshalWireSizes(t *testing.T) {
	checks := []struct {
		name string
		got  int
		want int
	}{
		{"rawSuperBlock", (*rawSuperBlock)(nil).SizeBytes(), SuperBlockSize},
		{"rawGroupDesc32", (*rawGroupDesc32)(nil).SizeBytes(), MinDescSize},
		{"rawGroupDesc64Ext", (*rawGroupDesc64Ext)(nil).SizeBytes(), DescSize64 - MinDescSize},
		{"rawInodeBase", (*rawInodeBase)(nil).SizeBytes(), MinInodeSize},
		{"rawInodeExtra", (*rawInodeExtra)(nil).SizeBytes(), 24},
		{"rawDirEntryHeader", (*rawDirEntryHeader)(nil).SizeBytes(), 8},
		{"rawDirEntryTail", (*rawDirEntryTail)(nil).SizeBytes(), DirEntryTailSize},
		{"rawExtentHeader", (*rawExtentHeader)(nil).SizeBytes(), ExtentHeaderSize},
		{"rawExtentLeaf", (*rawExtentLeaf)(nil).SizeBytes(), ExtentEntrySize},
		{"rawExtentIdx", (*rawExtentIdx)(nil).SizeBytes(), ExtentEntrySize},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Errorf("%s.SizeBytes() = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}
