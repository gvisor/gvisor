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

package nvconf

import (
	"regexp"
)

// NVCapMIGMonitor is the path of the nvcap that CapMIGMonitor enables. Its
// holder sees the memory use and events of a whole GPU in MIG mode, not only
// those of the MIG instances that it subscribes to.
const NVCapMIGMonitor = "mig/monitor"

// migNVCapRegex matches the paths of the nvcaps that grant access
// to a MIG GPU instance (gpu<N>/mig/gi<N>/access) or to a compute instance
// of one (gpu<N>/mig/gi<N>/ci<N>/access).
var migNVCapRegex = regexp.MustCompile(`^gpu\d+/mig/gi\d+(/ci\d+)?/access$`)

// IsMIGNVCapPath returns true if path is the path of an nvcap that grants
// access to a MIG GPU instance or compute instance.
func IsMIGNVCapPath(path string) bool {
	return migNVCapRegex.MatchString(path)
}

// IsMIGNVCap returns true if the nvcap grants access to a MIG GPU instance
// or compute instance.
func (c NVCap) IsMIGNVCap() bool {
	return IsMIGNVCapPath(c.Path)
}

// MIGNVCaps returns the nvcaps in nvcaps that grant access to a MIG
// GPU instance or compute instance.
func MIGNVCaps(nvcaps []NVCap) []NVCap {
	var migNVCaps []NVCap
	for _, c := range nvcaps {
		if c.IsMIGNVCap() {
			migNVCaps = append(migNVCaps, c)
		}
	}
	return migNVCaps
}
