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
	"slices"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
)

const (
	// Each element of NV0000_CTRL_GPU_GET_ACTIVE_DEVICE_IDS_PARAMS.devices is
	// {gpuId, gpuInstanceId, computeInstanceId} (3 * sizeof(NvU32)).
	nv0000CtrlGPUActiveElemBytes = 12

	// NV0000_CTRL_GPU_GET_UUID_INFO_PARAMS layout:
	// gpuUuid[NV0000_GPU_MAX_GID_LENGTH], flags, gpuId, deviceInstance,
	// subdeviceInstance.
	nv0000CtrlGPUUUIDInfoGPUIDOffset = nvgpu.NV0000_GPU_MAX_GID_LENGTH + 4
	nv0000CtrlGPUUUIDInfoSize        = nvgpu.NV0000_GPU_MAX_GID_LENGTH + 16
)

func (nvp *nvproxy) isRegularMinorAllowed(minor uint32) bool {
	return nvp.allowedRegularMinors == nil || nvp.allowedRegularMinors[minor]
}

func (nvp *nvproxy) remapAllowedRegularMinors(dr *DeviceRemapping) {
	if nvp.allowedRegularMinors == nil {
		return
	}
	remapped := make(map[uint32]bool, len(nvp.allowedRegularMinors))
	for oldMinor := range nvp.allowedRegularMinors {
		oldDev, ok := dr.OldDeviceByMinor[oldMinor]
		if !ok {
			panic(fmt.Sprintf("nvproxy: remapping does not contain saved allowed minor %d: %+v", oldMinor, dr))
		}
		newDev, ok := dr.NewDeviceByOld[oldDev]
		if !ok || newDev == nil {
			panic(fmt.Sprintf("nvproxy: remapping has no target device for saved allowed minor %d: %+v", oldMinor, dr))
		}
		if newDev.Minor > nvgpu.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX || remapped[newDev.Minor] {
			panic(fmt.Sprintf("nvproxy: invalid or duplicate remapped regular minor %d: %+v", newDev.Minor, dr))
		}
		remapped[newDev.Minor] = true
	}
	nvp.allowedRegularMinors = remapped
	nvp.gpuFilterMu.Lock()
	nvp.allowedGPUIDs = nil
	nvp.allowedGPUUUIDs = nil
	nvp.gpuFilterMu.Unlock()
}

func (nvp *nvproxy) matchesAllowedRegularMinors(expected []uint32) bool {
	if len(expected) == 0 {
		return nvp.allowedRegularMinors == nil
	}
	seen := make(map[uint32]bool, len(expected))
	for _, minor := range expected {
		if !nvp.allowedRegularMinors[minor] {
			return false
		}
		seen[minor] = true
	}
	return len(seen) == len(nvp.allowedRegularMinors)
}

func filterCardInfos(hostInfos []nvgpu.IoctlCardInfo, allowedMinors map[uint32]bool) ([]nvgpu.IoctlCardInfo, []uint32) {
	var filtered []nvgpu.IoctlCardInfo
	allowedIDs := make([]uint32, 0, len(allowedMinors))
	for _, ci := range hostInfos {
		if ci.Valid == 0 || !allowedMinors[ci.MinorNumber] {
			continue
		}
		filtered = append(filtered, ci)
		if !slices.Contains(allowedIDs, ci.GPUID) {
			allowedIDs = append(allowedIDs, ci.GPUID)
		}
	}
	return filtered, allowedIDs
}

func (nvp *nvproxy) cacheAllowedGPUIDs(ids []uint32) []uint32 {
	nvp.gpuFilterMu.Lock()
	if nvp.allowedGPUIDs == nil {
		nvp.allowedGPUIDs = ids
	}
	cached := nvp.allowedGPUIDs
	nvp.gpuFilterMu.Unlock()
	return cached
}

func (nvp *nvproxy) withCtlFD(ctx context.Context, existingFD *frontendFD, fn func(ctlHostFD int32) error) error {
	if existingFD != nil && existingFD.dev.isCtlDevice() {
		return fn(existingFD.hostFD)
	}
	openedFD, _, err := openHostDevFile(ctx, "nvidiactl", nvp.useDevGofer, unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer unix.Close(int(openedFD))
	return fn(openedFD)
}

func (nvp *nvproxy) openPinnedGPUFD(ctx context.Context, gpuID uint32) (int32, error) {
	pinFD, _, err := openHostDevFile(ctx, "nvidiactl", nvp.useDevGofer, unix.O_RDONLY)
	if err != nil {
		return -1, err
	}
	if err := attachHostGPUToFD(pinFD, gpuID); err != nil {
		unix.Close(int(pinFD))
		return -1, err
	}
	return pinFD, nil
}

func (nvp *nvproxy) ensureAllowedGPUIDs(ctx context.Context, existingFD *frontendFD) ([]uint32, error) {
	nvp.gpuFilterMu.Lock()
	cached := nvp.allowedGPUIDs
	nvp.gpuFilterMu.Unlock()
	if cached != nil {
		return cached, nil
	}
	var hostInfos []nvgpu.IoctlCardInfo
	if err := nvp.withCtlFD(ctx, existingFD, func(ctlHostFD int32) error {
		var err error
		hostInfos, err = queryHostCardInfos(ctlHostFD, nvgpu.NV_MAX_DEVICES)
		return err
	}); err != nil {
		return nil, err
	}
	_, allowedIDs := filterCardInfos(hostInfos, nvp.allowedRegularMinors)
	return nvp.cacheAllowedGPUIDs(allowedIDs), nil
}

// probeAllowedGPUUUID resolves target against uncachedGPUIDs, returning all
// newly resolved gpuID->UUID entries and whether target matched any of them.
//
// It checks already-initialized GPUs first and only attaches cold GPUs
// (NV_ERR_OBJECT_NOT_FOUND) lazily until target matches. Per-GPU lookup or
// attach failures are isolated so an unhealthy sibling GPU cannot block
// matching a healthy assigned GPU, while any unresolved UUID fails closed.
func probeAllowedGPUUUID(
	target nvgpu.NvUUID,
	uncachedGPUIDs []uint32,
	queryUUID func(gpuID uint32) (nvgpu.NvUUID, uint32, error),
	withPinFD func(gpuID uint32, fn func() error) error,
) (map[uint32]nvgpu.NvUUID, bool) {
	var resolved map[uint32]nvgpu.NvUUID
	record := func(gpuID uint32, uuid nvgpu.NvUUID) bool {
		if resolved == nil {
			resolved = make(map[uint32]nvgpu.NvUUID)
		}
		resolved[gpuID] = uuid
		return uuid == target
	}

	var cold []uint32
	for _, gpuID := range uncachedGPUIDs {
		uuid, status, err := queryUUID(gpuID)
		if err != nil {
			continue
		}
		switch status {
		case nvgpu.NV_OK:
			if record(gpuID, uuid) {
				return resolved, true
			}
		case nvgpu.NV_ERR_OBJECT_NOT_FOUND:
			cold = append(cold, gpuID)
		}
	}

	// With persistence mode off, RM has no cached UUID until a GPU is attached
	// at least once; temporarily attach cold allowed GPUs one at a time and
	// stop as soon as target matches.
	for _, gpuID := range cold {
		var (
			uuid   nvgpu.NvUUID
			status uint32
		)
		if err := withPinFD(gpuID, func() error {
			var retryErr error
			uuid, status, retryErr = queryUUID(gpuID)
			return retryErr
		}); err != nil || status != nvgpu.NV_OK {
			continue
		}
		if record(gpuID, uuid) {
			return resolved, true
		}
	}
	return resolved, false
}

// lookupCachedAllowedGPUUUID checks target against nvp.allowedGPUUUIDs and, if
// not yet matched, returns any allowedIDs whose UUIDs are still uncached.
func (nvp *nvproxy) lookupCachedAllowedGPUUUID(target nvgpu.NvUUID, allowedIDs []uint32) (matched bool, uncached []uint32) {
	nvp.gpuFilterMu.Lock()
	defer nvp.gpuFilterMu.Unlock()
	for _, uuid := range nvp.allowedGPUUUIDs {
		if uuid == target {
			return true, nil
		}
	}
	for _, gpuID := range allowedIDs {
		if _, ok := nvp.allowedGPUUUIDs[gpuID]; !ok {
			uncached = append(uncached, gpuID)
		}
	}
	return false, uncached
}

func (nvp *nvproxy) isAllowedGPUUUID(ctx context.Context, target nvgpu.NvUUID) (bool, error) {
	allowedIDs, err := nvp.ensureAllowedGPUIDs(ctx, nil)
	if err != nil || len(allowedIDs) == 0 {
		return false, err
	}
	matched, uncached := nvp.lookupCachedAllowedGPUUUID(target, allowedIDs)
	if matched || len(uncached) == 0 {
		return matched, nil
	}

	withPinFD := func(gpuID uint32, fn func() error) error {
		pinFD, err := nvp.openPinnedGPUFD(ctx, gpuID)
		if err != nil {
			return err
		}
		defer unix.Close(int(pinFD))
		return fn()
	}
	var resolved map[uint32]nvgpu.NvUUID
	if err := nvp.withCtlFD(ctx, nil, func(ctlHostFD int32) error {
		return withTempRMClient(ctlHostFD, func(hClient nvgpu.Handle) error {
			resolved, matched = probeAllowedGPUUUID(target, uncached, func(gpuID uint32) (nvgpu.NvUUID, uint32, error) {
				return querySingleHostGPUUUID(ctlHostFD, hClient, gpuID)
			}, withPinFD)
			return nil
		})
	}); err != nil {
		return false, err
	}
	if len(resolved) > 0 {
		nvp.gpuFilterMu.Lock()
		if nvp.allowedGPUUUIDs == nil {
			nvp.allowedGPUUUIDs = make(map[uint32]nvgpu.NvUUID, len(resolved))
		}
		for gpuID, uuid := range resolved {
			nvp.allowedGPUUUIDs[gpuID] = uuid
			if uuid == target {
				matched = true
			}
		}
		nvp.gpuFilterMu.Unlock()
	}
	return matched, nil
}

// pinAllowedDeviceInstance verifies that deviceID is currently assigned to an
// allowed GPU and keeps that GPU attached on a temporary nvidiactl FD until
// the returned cleanup function runs, preventing deviceInstance reassignment
// across NV01_DEVICE_0 allocation when persistence mode is disabled.
func (nvp *nvproxy) pinAllowedDeviceInstance(fi *frontendIoctlState, hClient nvgpu.Handle, deviceID uint32) (func(), uint32, error) {
	if !fi.fd.dev.isCtlDevice() || deviceID >= nvgpu.NV_MAX_DEVICES {
		return nil, nvgpu.NV_ERR_INVALID_ARGUMENT, nil
	}
	if !nvp.hasClient(hClient) {
		return nil, nvgpu.NV_ERR_INVALID_CLIENT, nil
	}
	allowedIDs, err := nvp.ensureAllowedGPUIDs(fi.ctx, fi.fd)
	if err != nil {
		return nil, 0, err
	}
	unlock, ok := nvp.useClients(hClient)
	if !ok {
		return nil, nvgpu.NV_ERR_INVALID_CLIENT, nil
	}
	var matchedGPUID uint32
	found := false
	for _, gpuID := range allowedIDs {
		inst, ok, err := queryHostGPUDeviceInstance(fi.fd.hostFD, hClient, gpuID)
		if err != nil {
			unlock()
			return nil, 0, err
		}
		if ok && inst == deviceID {
			matchedGPUID = gpuID
			found = true
			break
		}
	}
	unlock()
	if !found {
		return nil, nvgpu.NV_ERR_INVALID_ARGUMENT, nil
	}
	pinFD, err := nvp.openPinnedGPUFD(fi.ctx, matchedGPUID)
	if err != nil {
		if linuxerr.Equals(linuxerr.EINVAL, err) {
			return nil, nvgpu.NV_ERR_INVALID_ARGUMENT, nil
		}
		return nil, 0, err
	}
	unlock, ok = nvp.useClients(hClient)
	if !ok {
		unix.Close(int(pinFD))
		return nil, nvgpu.NV_ERR_INVALID_CLIENT, nil
	}
	inst, ok, err := queryHostGPUDeviceInstance(fi.fd.hostFD, hClient, matchedGPUID)
	unlock()
	if err != nil || !ok || inst != deviceID {
		unix.Close(int(pinFD))
		if err != nil {
			return nil, 0, err
		}
		return nil, nvgpu.NV_ERR_INVALID_ARGUMENT, nil
	}
	return func() { unix.Close(int(pinFD)) }, nvgpu.NV_OK, nil
}

func validateP2PCapsRequest(fi *frontendIoctlState, gpuIDs []uint32, gpuCount uint32) (bool, error) {
	nvp := fi.fd.dev.nvp
	if nvp.allowedRegularMinors == nil {
		return true, nil
	}
	allowedIDs, err := nvp.ensureAllowedGPUIDs(fi.ctx, fi.fd)
	if err != nil {
		return false, err
	}
	if gpuCount == 0 || int(gpuCount) > len(gpuIDs) {
		return false, nil
	}
	for _, id := range gpuIDs[:gpuCount] {
		if !slices.Contains(allowedIDs, id) {
			return false, nil
		}
	}
	return true, nil
}

// memacctEmptyNotSupportedVersion is the first driver version where
// cliresCtrlCmdOsUnixMemacctGetLimits_IMPL() returns NV_ERR_NOT_SUPPORTED (instead
// of NV_OK) when no per-GPU memory limits are present for the queried cgroup.
var memacctEmptyNotSupportedVersion = nvconf.NewDriverVersion(615, 71, 9)

func filterMemacctLimits(params *nvgpu.NV0000_CTRL_OS_UNIX_MEMACCT_GET_LIMITS_PARAMS, allowedIDs []uint32, version nvconf.DriverVersion) uint32 {
	limit := min(int(params.Count), len(params.Limits))
	outIdx := 0
	for i := range limit {
		if !slices.Contains(allowedIDs, params.Limits[i].GpuID) {
			continue
		}
		params.Limits[outIdx] = params.Limits[i]
		outIdx++
	}
	clear(params.Limits[outIdx:])
	params.Count = uint32(outIdx)
	if outIdx == 0 && version.IsGreaterThan(memacctEmptyNotSupportedVersion) {
		return nvgpu.NV_ERR_NOT_SUPPORTED
	}
	return nvgpu.NV_OK
}

func allGPUIDBytesAllowed(buf []byte, count uint32, allowedIDs []uint32) bool {
	for i := range count {
		if !slices.Contains(allowedIDs, hostarch.ByteOrder.Uint32(buf[i*4:(i+1)*4])) {
			return false
		}
	}
	return true
}

func frontendCardInfo(fi *frontendIoctlState) (uintptr, error) {
	nvp := fi.fd.dev.nvp
	if nvp.allowedRegularMinors == nil {
		return frontendIoctlBytes(fi)
	}
	elemSize := (*nvgpu.IoctlCardInfo)(nil).SizeBytes()
	if !fi.fd.dev.isCtlDevice() || fi.ioctlParamsSize == 0 || int(fi.ioctlParamsSize)%elemSize != 0 {
		return 0, linuxerr.EINVAL
	}
	guestCount := int(fi.ioctlParamsSize) / elemSize
	hostInfos, err := queryHostCardInfos(fi.fd.hostFD, max(guestCount, nvgpu.NV_MAX_DEVICES))
	if err != nil {
		return 0, err
	}
	filtered, allowedIDs := filterCardInfos(hostInfos, nvp.allowedRegularMinors)
	nvp.cacheAllowedGPUIDs(allowedIDs)
	if len(filtered) > guestCount {
		return 0, linuxerr.EINVAL
	}
	outBuf := make([]byte, fi.ioctlParamsSize)
	for i := range filtered {
		filtered[i].MarshalBytes(outBuf[i*elemSize : (i+1)*elemSize])
	}
	if _, err := fi.t.CopyOutBytes(fi.ioctlParamsAddr, outBuf); err != nil {
		return 0, err
	}
	return 0, nil
}

func frontendAttachGPUsToFD(fi *frontendIoctlState) (uintptr, error) {
	nvp := fi.fd.dev.nvp
	if nvp.allowedRegularMinors == nil {
		return frontendIoctlBytes(fi)
	}
	if !fi.fd.dev.isCtlDevice() || fi.ioctlParamsSize == 0 || fi.ioctlParamsSize%4 != 0 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, fi.ioctlParamsSize)
	if _, err := fi.t.CopyInBytes(fi.ioctlParamsAddr, buf); err != nil {
		return 0, err
	}
	allowedIDs, err := nvp.ensureAllowedGPUIDs(fi.ctx, fi.fd)
	if err != nil {
		return 0, err
	}
	for off := 0; off < len(buf); off += 4 {
		if id := hostarch.ByteOrder.Uint32(buf[off : off+4]); id != 0 && !slices.Contains(allowedIDs, id) {
			return 0, linuxerr.EINVAL
		}
	}
	n, err := frontendIoctlInvokeNoStatus(fi, &buf[0])
	if err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(fi.ioctlParamsAddr, buf); err != nil {
		return n, err
	}
	return n, nil
}

func filterGPUIDArrayBytes(buf []byte, count int, allowedIDs []uint32) {
	outIdx := 0
	for i := range count {
		id := hostarch.ByteOrder.Uint32(buf[i*4 : (i+1)*4])
		if id == nvgpu.NV0000_CTRL_GPU_INVALID_ID {
			break
		}
		if id == 0 || !slices.Contains(allowedIDs, id) {
			continue
		}
		hostarch.ByteOrder.PutUint32(buf[outIdx*4:(outIdx+1)*4], id)
		outIdx++
	}
	for i := outIdx; i < count; i++ {
		hostarch.ByteOrder.PutUint32(buf[i*4:(i+1)*4], nvgpu.NV0000_CTRL_GPU_INVALID_ID)
	}
}

// filterProbedGPUIDsBytes filters NV0000_CTRL_GPU_GET_PROBED_IDS_PARAMS in
// both its 256-byte (gpuIds[32], excludedGpuIds[32]) and R580+ 384-byte
// (gpuIds[32], excludedGpuIds[32], gpuFlags[32]) layouts.
func filterProbedGPUIDsBytes(buf []byte, allowedIDs []uint32) {
	const count = nvgpu.NV0000_CTRL_GPU_MAX_PROBED_GPUS
	const arrayBytes = count * 4
	hasFlags := len(buf) == 3*arrayBytes
	outIdx := 0
	for i := range count {
		id := hostarch.ByteOrder.Uint32(buf[i*4 : (i+1)*4])
		if id == nvgpu.NV0000_CTRL_GPU_INVALID_ID {
			break
		}
		if id == 0 || !slices.Contains(allowedIDs, id) {
			continue
		}
		hostarch.ByteOrder.PutUint32(buf[outIdx*4:(outIdx+1)*4], id)
		if hasFlags {
			flagVal := hostarch.ByteOrder.Uint32(buf[2*arrayBytes+i*4 : 2*arrayBytes+(i+1)*4])
			hostarch.ByteOrder.PutUint32(buf[2*arrayBytes+outIdx*4:2*arrayBytes+(outIdx+1)*4], flagVal)
		}
		outIdx++
	}
	for i := outIdx; i < count; i++ {
		hostarch.ByteOrder.PutUint32(buf[i*4:(i+1)*4], nvgpu.NV0000_CTRL_GPU_INVALID_ID)
	}
	filterGPUIDArrayBytes(buf[arrayBytes:2*arrayBytes], count, allowedIDs)
	if hasFlags {
		clear(buf[2*arrayBytes+outIdx*4 : 3*arrayBytes])
	}
}

func filterActiveDeviceIDsBytes(buf []byte, allowedIDs []uint32) {
	count := min(int(hostarch.ByteOrder.Uint32(buf[0:4])), nvgpu.NV0000_CTRL_GPU_MAX_ACTIVE_DEVICES)
	outIdx := 0
	for i := range count {
		srcOff := 4 + i*nv0000CtrlGPUActiveElemBytes
		if !slices.Contains(allowedIDs, hostarch.ByteOrder.Uint32(buf[srcOff:srcOff+4])) {
			continue
		}
		dstOff := 4 + outIdx*nv0000CtrlGPUActiveElemBytes
		copy(buf[dstOff:dstOff+nv0000CtrlGPUActiveElemBytes], buf[srcOff:srcOff+nv0000CtrlGPUActiveElemBytes])
		outIdx++
	}
	hostarch.ByteOrder.PutUint32(buf[0:4], uint32(outIdx))
	clear(buf[4+outIdx*nv0000CtrlGPUActiveElemBytes:])
}

func rewriteAttachGPUIDs(ids []uint32, allowedIDs []uint32) ([nvgpu.NV0000_CTRL_GPU_MAX_PROBED_GPUS]uint32, uint32, bool) {
	var out [nvgpu.NV0000_CTRL_GPU_MAX_PROBED_GPUS]uint32
	for i := range out {
		out[i] = nvgpu.NV0000_CTRL_GPU_INVALID_ID
	}
	if len(ids) > 0 && ids[0] == nvgpu.NV0000_CTRL_GPU_ATTACH_ALL_PROBED_IDS {
		copy(out[:], allowedIDs)
		return out, 0, true
	}
	outIdx := 0
	for _, id := range ids {
		if id == nvgpu.NV0000_CTRL_GPU_INVALID_ID {
			break
		}
		if !slices.Contains(allowedIDs, id) {
			return out, id, false
		}
		if outIdx < len(out) && !slices.Contains(out[:outIdx], id) {
			out[outIdx] = id
			outIdx++
		}
	}
	return out, 0, true
}

func ctrlGPUFiltered(
	fi *frontendIoctlState,
	ioctlParams *nvgpu.NVOS54_PARAMETERS,
	validSize func(uint32) bool,
	pre func(buf []byte, allowedIDs []uint32) bool,
	post func(buf []byte, allowedIDs []uint32),
) (uintptr, error) {
	nvp := fi.fd.dev.nvp
	if nvp.allowedRegularMinors == nil {
		return rmControlSimple(fi, ioctlParams)
	}
	if ioctlParams.Params == 0 || ioctlParams.ParamsSize > nvgpu.RMAPI_PARAM_COPY_MAX_PARAMS_SIZE || !validSize(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, ioctlParams.ParamsSize)
	if _, err := fi.t.CopyInBytes(addrFromP64(ioctlParams.Params), buf); err != nil {
		return 0, err
	}
	allowedIDs, err := nvp.ensureAllowedGPUIDs(fi.ctx, fi.fd)
	if err != nil {
		return 0, err
	}
	if pre != nil && !pre(buf, allowedIDs) {
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
	}
	n, err := rmControlInvoke(fi, ioctlParams, &buf[0])
	if err != nil {
		return n, err
	}
	if post != nil && ioctlParams.Status == nvgpu.NV_OK {
		post(buf, allowedIDs)
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ioctlParams.Params), buf); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlGPUGetProbedIDs(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	const arrayBytes = nvgpu.NV0000_CTRL_GPU_MAX_PROBED_GPUS * 4
	return ctrlGPUFiltered(fi, ioctlParams, func(sz uint32) bool {
		return sz == 2*arrayBytes || sz == 3*arrayBytes
	}, nil, filterProbedGPUIDsBytes)
}

func ctrlGPUGetAttachedIDs(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	const size = nvgpu.NV0000_CTRL_GPU_MAX_ATTACHED_GPUS * 4
	return ctrlGPUFiltered(fi, ioctlParams, func(sz uint32) bool { return sz == size }, nil, func(buf []byte, allowedIDs []uint32) {
		filterGPUIDArrayBytes(buf, nvgpu.NV0000_CTRL_GPU_MAX_ATTACHED_GPUS, allowedIDs)
	})
}

func ctrlGPUGetDeviceIDs(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	nvp := fi.fd.dev.nvp
	if nvp.allowedRegularMinors == nil {
		return rmControlSimple(fi, ioctlParams)
	}
	if ioctlParams.Params == 0 || ioctlParams.ParamsSize != 4 {
		return 0, linuxerr.EINVAL
	}
	var buf [4]byte
	if _, err := fi.t.CopyInBytes(addrFromP64(ioctlParams.Params), buf[:]); err != nil {
		return 0, err
	}
	if !fi.fd.dev.isCtlDevice() {
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT)
	}
	allowedIDs, err := nvp.ensureAllowedGPUIDs(fi.ctx, fi.fd)
	if err != nil {
		return 0, err
	}
	var mask uint32
	if len(allowedIDs) > 0 {
		unlock, ok := nvp.useClients(ioctlParams.HClient)
		if !ok {
			return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
		}
		mask, err = queryHostDeviceInstanceMask(fi.fd.hostFD, ioctlParams.HClient, allowedIDs)
		unlock()
		if err != nil {
			return 0, err
		}
	}
	n, err := rmControlInvoke(fi, ioctlParams, &buf[0])
	if err != nil {
		return n, err
	}
	if ioctlParams.Status == nvgpu.NV_OK {
		hostarch.ByteOrder.PutUint32(buf[:], hostarch.ByteOrder.Uint32(buf[:])&mask)
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ioctlParams.Params), buf[:]); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlGPUGetActiveDeviceIDs(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	const size = 4 + nvgpu.NV0000_CTRL_GPU_MAX_ACTIVE_DEVICES*nv0000CtrlGPUActiveElemBytes
	return ctrlGPUFiltered(fi, ioctlParams, func(sz uint32) bool { return sz == size }, nil, filterActiveDeviceIDsBytes)
}

func ctrlGPUAttachIDs(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	nvp := fi.fd.dev.nvp
	if nvp.allowedRegularMinors == nil {
		return rmControlSimple(fi, ioctlParams)
	}
	var ctrlParams nvgpu.NV0000_CTRL_GPU_ATTACH_IDS_PARAMS
	if ioctlParams.Params == 0 || ctrlParams.SizeBytes() != int(ioctlParams.ParamsSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := ctrlParams.CopyIn(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return 0, err
	}
	allowedIDs, err := nvp.ensureAllowedGPUIDs(fi.ctx, fi.fd)
	if err != nil {
		return 0, err
	}
	rewritten, badID, ok := rewriteAttachGPUIDs(ctrlParams.GPUIDs[:], allowedIDs)
	if !ok {
		if err := frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_ARGUMENT); err != nil {
			return 0, err
		}
		ctrlParams.FailedID = badID
		_, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params))
		return 0, err
	}
	hostParams := nvgpu.NV0000_CTRL_GPU_ATTACH_IDS_PARAMS{GPUIDs: rewritten, FailedID: ctrlParams.FailedID}
	n, err := rmControlInvoke(fi, ioctlParams, &hostParams)
	if err != nil {
		return n, err
	}
	ctrlParams.FailedID = hostParams.FailedID
	if _, err := ctrlParams.CopyOut(fi.t, addrFromP64(ioctlParams.Params)); err != nil {
		return n, err
	}
	return n, nil
}

func validateDetachGPUIDBytes(buf []byte, allowedIDs []uint32) bool {
	// On Linux OpenRM, gpuIds[0] == DETACH_ALL_ATTACHED_IDS is a no-op returning
	// NV_OK without detaching any GPU; explicit IDs must belong to allowedIDs.
	if hostarch.ByteOrder.Uint32(buf[:4]) == nvgpu.NV0000_CTRL_GPU_DETACH_ALL_ATTACHED_IDS {
		return true
	}
	for i := range nvgpu.NV0000_CTRL_GPU_MAX_ATTACHED_GPUS {
		id := hostarch.ByteOrder.Uint32(buf[i*4 : (i+1)*4])
		if id == nvgpu.NV0000_CTRL_GPU_INVALID_ID {
			return true
		}
		if !slices.Contains(allowedIDs, id) {
			return false
		}
	}
	return true
}

func ctrlGPUDetachIDs(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	const size = nvgpu.NV0000_CTRL_GPU_MAX_ATTACHED_GPUS * 4
	return ctrlGPUFiltered(fi, ioctlParams, func(sz uint32) bool { return sz == size }, validateDetachGPUIDBytes, nil)
}

func ctrlGPUWaitAttachID(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	return ctrlGPUFiltered(fi, ioctlParams, func(sz uint32) bool { return sz == 4 }, func(buf []byte, allowedIDs []uint32) bool {
		// On Linux OpenRM, WAIT_ATTACH_ID with ATTACH_ALL_PROBED_IDS is a pure
		// NV_OK no-op; specific GPU IDs must belong to allowedIDs.
		id := hostarch.ByteOrder.Uint32(buf[:4])
		return id == nvgpu.NV0000_CTRL_GPU_ATTACH_ALL_PROBED_IDS || slices.Contains(allowedIDs, id)
	}, nil)
}

func ctrlGPUValidateIDAtOffset0(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	return ctrlGPUFiltered(fi, ioctlParams, func(sz uint32) bool { return sz >= 4 }, func(buf []byte, allowedIDs []uint32) bool {
		return slices.Contains(allowedIDs, hostarch.ByteOrder.Uint32(buf[:4]))
	}, nil)
}

// finalizeGPUUUIDInfo returns the post-filter status for
// NV0000_CTRL_CMD_GPU_GET_UUID_INFO, restoring origBuf and returning
// NV_ERR_OBJECT_NOT_FOUND if a successful host lookup resolved to a disallowed
// GPU so neither the host NV_OK status nor hidden GPU metadata is copied out.
func finalizeGPUUUIDInfo(status uint32, buf, origBuf []byte, allowedIDs []uint32) uint32 {
	if status != nvgpu.NV_OK {
		return status
	}
	gpuID := hostarch.ByteOrder.Uint32(buf[nv0000CtrlGPUUUIDInfoGPUIDOffset : nv0000CtrlGPUUUIDInfoGPUIDOffset+4])
	if !slices.Contains(allowedIDs, gpuID) {
		copy(buf, origBuf)
		return nvgpu.NV_ERR_OBJECT_NOT_FOUND
	}
	return nvgpu.NV_OK
}

func ctrlGPUGetUUIDInfo(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	nvp := fi.fd.dev.nvp
	if nvp.allowedRegularMinors == nil {
		return rmControlSimple(fi, ioctlParams)
	}
	if ioctlParams.Params == 0 || ioctlParams.ParamsSize != nv0000CtrlGPUUUIDInfoSize {
		return 0, linuxerr.EINVAL
	}
	var buf [nv0000CtrlGPUUUIDInfoSize]byte
	if _, err := fi.t.CopyInBytes(addrFromP64(ioctlParams.Params), buf[:]); err != nil {
		return 0, err
	}
	allowedIDs, err := nvp.ensureAllowedGPUIDs(fi.ctx, fi.fd)
	if err != nil {
		return 0, err
	}
	origBuf := buf
	n, ok, err := rmControlInvokeNoCopyOut(fi, ioctlParams, &buf[0])
	if !ok {
		return n, err
	}
	ioctlParams.Status = finalizeGPUUUIDInfo(ioctlParams.Status, buf[:], origBuf[:], allowedIDs)
	if _, err := ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr); err != nil {
		return n, err
	}
	if _, err := fi.t.CopyOutBytes(addrFromP64(ioctlParams.Params), buf[:]); err != nil {
		return n, err
	}
	return n, nil
}

func ctrlDenyWhenFiltered(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	if fi.fd.dev.nvp.allowedRegularMinors == nil {
		return rmControlSimple(fi, ioctlParams)
	}
	return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_NOT_SUPPORTED)
}

func ctrlSystemGetP2PCapsV2(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	const maxGPUs = nvgpu.NV0000_CTRL_SYSTEM_MAX_ATTACHED_GPUS
	const minBytes = maxGPUs*4 + 4
	return ctrlGPUFiltered(fi, ioctlParams, func(sz uint32) bool { return sz >= minBytes }, func(buf []byte, allowedIDs []uint32) bool {
		count := hostarch.ByteOrder.Uint32(buf[maxGPUs*4 : minBytes])
		return count > 0 && count <= maxGPUs && allGPUIDBytesAllowed(buf, count, allowedIDs)
	}, nil)
}

func ctrlSystemGetP2PCapsMatrix(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	const maxGrp = nvgpu.NV0000_CTRL_SYSTEM_MAX_P2P_GROUP_GPUS
	const minBytes = 8 + 2*maxGrp*4
	return ctrlGPUFiltered(fi, ioctlParams, func(sz uint32) bool { return sz >= minBytes }, func(buf []byte, allowedIDs []uint32) bool {
		grpA := hostarch.ByteOrder.Uint32(buf[0:4])
		grpB := hostarch.ByteOrder.Uint32(buf[4:8])
		return grpA > 0 && grpA <= maxGrp && grpB <= maxGrp &&
			allGPUIDBytesAllowed(buf[8:], grpA, allowedIDs) &&
			allGPUIDBytesAllowed(buf[8+maxGrp*4:], grpB, allowedIDs)
	}, nil)
}
