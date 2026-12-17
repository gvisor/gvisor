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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
)

// The paths of the nvcaps that CapFabricIMEXManagement enables.
const (
	NVCapFabricIMEXManagement = "fabric-imex-mgmt"
	NVCapMNCCManagement       = "mncc-mgmt"
)

// NVCap is a capability of the NVIDIA driver, which the driver calls an
// nvcap. The driver advertises each one in a file under
// /proc/driver/nvidia/capabilities, and grants it to whoever passes it an
// open file descriptor of the nvcap's device,
// /dev/nvidia-caps/nvidia-cap<Minor>. It is not a driver capability
// (DriverCaps), which is a set of driver features that a container may use.
//
// +stateify savable
type NVCap struct {
	// Path is the path of the nvcap's file, relative to
	// /proc/driver/nvidia/capabilities, e.g. "fabric-imex-mgmt" or
	// "gpu0/mig/gi1/access".
	Path string `json:"path"`

	// Minor and Mode are the DeviceFileMinor and DeviceFileMode in that
	// file.
	Minor uint32 `json:"minor"`
	Mode  uint32 `json:"mode"`
}

// DevicePath returns the path of the nvcap's device, relative to /dev.
func (c NVCap) DevicePath() string {
	return NVCapDevicePath(c.Minor)
}

// NVCapDevicePath returns the path of the nvcap device with the given minor
// number, relative to /dev.
func NVCapDevicePath(minor uint32) string {
	return fmt.Sprintf("nvidia-caps/nvidia-cap%d", minor)
}

// FindNVCap returns the nvcap in nvcaps that has the given path. It returns
// false if there is none.
func FindNVCap(nvcaps []NVCap, path string) (NVCap, bool) {
	for _, c := range nvcaps {
		if c.Path == path {
			return c, true
		}
	}
	return NVCap{}, false
}

var (
	nvcapMinorRegex = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`(?m)^DeviceFileMinor:\s*(\d+)\s*$`)
	})
	nvcapModeRegex = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`(?m)^DeviceFileMode:\s*(\d+)\s*$`)
	})
)

// readNVCaps returns the nvcaps that the NVIDIA driver advertises under dir,
// which is /proc/driver/nvidia/capabilities on a host. There are none if dir
// does not exist.
func readNVCaps(dir string) ([]NVCap, error) {
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var nvcaps []NVCap
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			// The directory went away since its parent was read.
			return nil
		}
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		contents, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			// The nvcap went away since the directory was read.
			return nil
		}
		if err != nil {
			return err
		}
		minorMatch := nvcapMinorRegex().FindSubmatch(contents)
		if minorMatch == nil {
			// Not an nvcap.
			return nil
		}
		modeMatch := nvcapModeRegex().FindSubmatch(contents)
		if modeMatch == nil {
			return fmt.Errorf("%s has no DeviceFileMode", path)
		}
		minor, err := strconv.ParseUint(string(minorMatch[1]), 10, 32)
		if err != nil {
			return fmt.Errorf("invalid DeviceFileMinor in %s: %w", path, err)
		}
		mode, err := strconv.ParseUint(string(modeMatch[1]), 10, 32)
		if err != nil {
			return fmt.Errorf("invalid DeviceFileMode in %s: %w", path, err)
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		nvcaps = append(nvcaps, NVCap{Path: rel, Minor: uint32(minor), Mode: uint32(mode)})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading the nvcaps in %s: %w", dir, err)
	}
	return nvcaps, nil
}
