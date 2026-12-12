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
	"fmt"
	"regexp"
	"strconv"
	"strings"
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

// selectMIGNVCaps returns the nvcaps in nvcaps that are in
// selectedDevices, the output of `nvidia-container-cli list`. The output has
// both the file and the device of an nvcap that it selects.
func selectMIGNVCaps(nvcaps []NVCap, selectedDevices []byte) ([]NVCap, error) {
	selectedPaths := make(map[string]struct{})
	selectedMinors := make(map[uint32]struct{})
	for _, line := range strings.Split(string(selectedDevices), "\n") {
		if path, ok := strings.CutPrefix(line, hostProcDriverNvidia+"/"+nvcapsDirName+"/"); ok {
			selectedPaths[path] = struct{}{}
			continue
		}
		minorText, ok := strings.CutPrefix(line, "/dev/"+nvcapDevicePrefix)
		if !ok {
			continue
		}
		minor, err := strconv.ParseUint(minorText, 10, 32)
		if err != nil || strconv.FormatUint(minor, 10) != minorText {
			return nil, fmt.Errorf("invalid nvcap device %q", line)
		}
		selectedMinors[uint32(minor)] = struct{}{}
	}

	filtered := make([]NVCap, 0, len(nvcaps))
	for _, c := range nvcaps {
		_, pathSelected := selectedPaths[c.Path]
		_, minorSelected := selectedMinors[c.Minor]
		if pathSelected != minorSelected {
			return nil, fmt.Errorf("nvidia-container-cli lists only one of the file and the device of the nvcap %q (minor %d)", c.Path, c.Minor)
		}
		if pathSelected {
			filtered = append(filtered, c)
		}
	}
	if len(filtered) == 0 {
		return nil, fmt.Errorf("selected NVIDIA devices expose no MIG instance nvcaps")
	}
	return filtered, nil
}
