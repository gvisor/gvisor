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

package nvproxy

import (
	"fmt"
	"math"

	"gvisor.dev/gvisor/pkg/devutil"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// RegisterNVCaps registers the devices of the host driver's nvcaps in vfsObj,
// as the nvcaps that the container named containerName has. Devices are
// registered for every container of the sandbox, but a container can only
// open the device of an nvcap that it has. The nvcaps replace those that the
// container had before. An nvcap keeps the device minor
// number that it was first registered with: RegisterNVCaps returns an error
// for another one, which the host can give to the nvcap after a restore.
// Register must have been called on vfsObj.
func RegisterNVCaps(vfsObj *vfs.VirtualFilesystem, containerName string, nvcaps []nvconf.NVCap) error {
	nvp := nvproxyFromVFS(vfsObj)
	if nvp == nil {
		return fmt.Errorf("nvproxy is not registered")
	}
	nvp.nvcapsMu.Lock()
	defer nvp.nvcapsMu.Unlock()
	paths := make(map[uint32]string)
	minors := make(map[string]uint32)
	for minor, registered := range nvp.nvcaps {
		paths[minor] = registered.Path
		minors[registered.Path] = minor
	}
	for _, c := range nvcaps {
		if path, ok := paths[c.Minor]; ok && path != c.Path {
			return fmt.Errorf("the nvcaps %q and %q have the same device minor number %d", path, c.Path, c.Minor)
		}
		if minor, ok := minors[c.Path]; ok && minor != c.Minor {
			return fmt.Errorf("the nvcap %q has the device minor numbers %d and %d", c.Path, minor, c.Minor)
		}
		paths[c.Minor] = c.Path
		minors[c.Path] = c.Minor
	}
	for _, c := range nvcaps {
		if _, ok := nvp.nvcaps[c.Minor]; ok {
			continue
		}
		if err := vfsObj.RegisterDevice(vfs.CharDevice, nvp.devInfo.CapsDevMajor, c.Minor, &openOnlyDevice{
			nvp:       nvp,
			relpath:   c.DevicePath(),
			nvcapPath: c.Path,
		}, &vfs.RegisterDeviceOptions{
			GroupName: "nvidia-caps",
		}); err != nil {
			return fmt.Errorf("registering the device of the nvcap %q: %w", c.Path, err)
		}
		nvp.nvcaps[c.Minor] = c
	}
	has := make(map[string]struct{}, len(nvcaps))
	for _, c := range nvcaps {
		has[c.Path] = struct{}{}
	}
	nvp.containerNVCapsMu.Lock()
	defer nvp.containerNVCapsMu.Unlock()
	nvp.containerNVCaps[containerName] = has
	return nil
}

// UnregisterContainerNVCaps forgets the nvcaps that the container named
// containerName has. Their devices stay registered.
func UnregisterContainerNVCaps(vfsObj *vfs.VirtualFilesystem, containerName string) {
	nvp := nvproxyFromVFS(vfsObj)
	if nvp == nil {
		return
	}
	nvp.containerNVCapsMu.Lock()
	defer nvp.containerNVCapsMu.Unlock()
	delete(nvp.containerNVCaps, containerName)
}

// restoreContainerNVCaps removes from each container every nvcap of the
// checkpoint that current does not give to it with the same device path.
func (nvp *nvproxy) restoreContainerNVCaps(current ContainerNVCaps) {
	nvp.nvcapsMu.RLock()
	defer nvp.nvcapsMu.RUnlock()
	nvp.containerNVCapsMu.Lock()
	defer nvp.containerNVCapsMu.Unlock()
	devicePaths := make(map[string]string)
	for _, registered := range nvp.nvcaps {
		devicePaths[registered.Path] = registered.DevicePath()
	}
	for containerName, has := range nvp.containerNVCaps {
		for path := range has {
			if devicePath, ok := devicePaths[path]; !ok || !current.has(containerName, path, devicePath) {
				log.Infof("nvproxy: container %q does not have the nvcap %q of the checkpoint", containerName, path)
				delete(has, path)
			}
		}
	}
}

// containerHasNVCap returns true if the container named containerName has the
// nvcap with the given path. The devices in the container's device gofer do
// not decide that: the NVIDIA runtime hook may mount more of them than were
// registered for the container. Without device gofers, files do not have the
// name of the container that opened them, and there is one container.
func (nvp *nvproxy) containerHasNVCap(containerName, path string) bool {
	nvp.containerNVCapsMu.RLock()
	defer nvp.containerNVCapsMu.RUnlock()
	if !nvp.useDevGofer {
		for _, has := range nvp.containerNVCaps {
			if _, ok := has[path]; ok {
				return true
			}
		}
		return false
	}
	_, ok := nvp.containerNVCaps[containerName][path]
	return ok
}

// nvcapFile returns the open file of an nvcap device that the application's
// file descriptor capDescriptor refers to, in the form that allocation
// parameters have it. The host driver takes the host's file descriptor of the
// device, the returned file's hostFD, in its place. isAllowed must accept the
// nvcap by its path, and the container of the request must have the nvcap
// and must have opened both the frontend device of the request and the nvcap
// device: a file that another container opened and passed to it does not
// grant the nvcap. The returned function releases the file.
func nvcapFile(fi *frontendIoctlState, capDescriptor uint64, isAllowed func(nvcapPath string) bool) (*openOnlyFD, func(), error) {
	if capDescriptor > math.MaxInt32 {
		return nil, nil, linuxerr.EINVAL
	}
	file, _ := fi.t.FDTable().Get(int32(capDescriptor))
	if file == nil {
		return nil, nil, linuxerr.EINVAL
	}
	nvp := fi.fd.dev.nvp
	// Without device gofers, files do not have the name of the container
	// that opened them, and there is one container.
	var requester string
	if nvp.useDevGofer {
		devClient := devutil.GoferClientFromContext(fi.ctx)
		if devClient == nil {
			fi.ctx.Warningf("nvproxy: file descriptor %d: devutil.CtxDevGoferClient is not set", capDescriptor)
			file.DecRef(fi.ctx)
			return nil, nil, linuxerr.EINVAL
		}
		requester = devClient.ContainerName()
	}
	capsFile, err := nvp.checkNVCapFile(requester, fi.fd.containerName, file.Impl(), isAllowed)
	if err != nil {
		fi.ctx.Warningf("nvproxy: file descriptor %d: %v", capDescriptor, err)
		file.DecRef(fi.ctx)
		return nil, nil, linuxerr.EINVAL
	}
	return capsFile, func() { file.DecRef(fi.ctx) }, nil
}

// checkNVCapFile returns file if it is the open file of the device of an
// nvcap that isAllowed accepts by its path, and the container named
// requester has the nvcap and opened both file and the frontend device of the
// request, which the container named frontendContainerName opened. A
// frontend device that another container opened and passed on with the nvcap
// device does not grant the nvcap.
func (nvp *nvproxy) checkNVCapFile(requester, frontendContainerName string, file vfs.FileDescriptionImpl, isAllowed func(nvcapPath string) bool) (*openOnlyFD, error) {
	capsFile, ok := file.(*openOnlyFD)
	if !ok || capsFile.dev.nvp != nvp || capsFile.dev.nvcapPath == "" {
		return nil, fmt.Errorf("%T is not the file of an nvcap device", file)
	}
	path := capsFile.dev.nvcapPath
	if !isAllowed(path) {
		return nil, fmt.Errorf("the nvcap %q is not the one that the request needs", path)
	}
	if frontendContainerName != requester {
		return nil, fmt.Errorf("container %q opened the frontend device of the request, not container %q", frontendContainerName, requester)
	}
	if capsFile.containerName != requester {
		return nil, fmt.Errorf("container %q opened the device of the nvcap %q, not container %q", capsFile.containerName, path, requester)
	}
	if !nvp.containerHasNVCap(requester, path) {
		return nil, fmt.Errorf("container %q does not have the nvcap %q", requester, path)
	}
	return capsFile, nil
}

// nvcapPathIs returns a function that reports whether the path of an nvcap
// is path.
func nvcapPathIs(path string) func(nvcapPath string) bool {
	return func(nvcapPath string) bool { return nvcapPath == path }
}
