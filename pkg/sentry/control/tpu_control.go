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

package control

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/log"
	tpu_pb "gvisor.dev/gvisor/pkg/sentry/control/tpu_control_proto_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/devices/tpuproxy/vfio"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/sys"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	tpuTasksStateKey            = "tpu-tasks"
	tpuDeviceIdentitiesStateKey = "tpu-device-identities"
	tpuDeviceOwnerKeysStateKey  = "tpu-device-owner-keys"
	tpuThreadNamePrefix         = "libtpu"
	libtpuResponseTimeout       = 3 * time.Minute
)

// SetRestoredTPUOwnerKeys records the per-guest-group container owner-set keys
// established during restore so post-restore identity remapping preserves each
// container's device gofer access boundaries.
func SetRestoredTPUOwnerKeys(k *kernel.Kernel, ownerKeyByGuest map[uint32]string) {
	if len(ownerKeyByGuest) == 0 {
		return
	}
	k.AddStateToCheckpoint(tpuDeviceOwnerKeysStateKey, maps.Clone(ownerKeyByGuest))
}

type tpuTaskInfo struct {
	task       *kernel.Task
	reqWriteFd int32
	rspReadFd  int32
}

func preSaveTPU(k *kernel.Kernel) error {
	tpuTasks := findTPUTasks(k)
	if len(tpuTasks) == 0 {
		return nil
	}
	return preSaveTPUTasks(k, tpuTasks, controlTPUTasks)
}

type controlTPUTasksFn func(k *kernel.Kernel, action tpu_pb.ControlAction, tpuTasks []*tpuTaskInfo) ([]*tpu_pb.ControlResponse, error)

func preSaveTPUTasks(k *kernel.Kernel, tpuTasks []*tpuTaskInfo, send controlTPUTasksFn) error {
	resps, err := send(k, tpu_pb.ControlAction_ACTION_CHECKPOINT, tpuTasks)
	if err != nil {
		return fmt.Errorf("TPU checkpoint failed: %w", err)
	}

	savedGuestByID, err := collectTPUDeviceIdentities(resps)
	if err != nil {
		return fmt.Errorf("collecting TPU device identities failed: %w", err)
	}

	var tasks []*kernel.Task
	for _, info := range tpuTasks {
		tasks = append(tasks, info.task)
	}
	k.AddStateToCheckpoint(tpuTasksStateKey, tasks)
	if len(savedGuestByID) > 0 {
		k.AddStateToCheckpoint(tpuDeviceIdentitiesStateKey, savedGuestByID)
	}
	return nil
}

func postRestoreTPU(k *kernel.Kernel) error {
	savedIDsVal := k.PopCheckpointState(tpuDeviceIdentitiesStateKey)
	ownerKeysVal := k.PopCheckpointState(tpuDeviceOwnerKeysStateKey)
	tpuTasks := popTPUTasks(k)
	if len(tpuTasks) == 0 {
		return nil
	}
	ownerKeyByGuest, _ := ownerKeysVal.(map[uint32]string)
	if savedGuestByID, ok := savedIDsVal.(map[string]uint32); ok && len(savedGuestByID) > 0 {
		if err := reattachTPUDevices(k, tpuTasks, savedGuestByID, ownerKeyByGuest); err != nil {
			return fmt.Errorf("TPU reattach failed: %w", err)
		}
	}
	if _, err := controlTPUTasks(k, tpu_pb.ControlAction_ACTION_RESTORE, tpuTasks); err != nil {
		return fmt.Errorf("TPU restore failed: %w", err)
	}
	return nil
}

func postResumeTPU(k *kernel.Kernel) error {
	_ = k.PopCheckpointState(tpuDeviceIdentitiesStateKey)
	_ = k.PopCheckpointState(tpuDeviceOwnerKeysStateKey)
	tpuTasks := popTPUTasks(k)
	if len(tpuTasks) == 0 {
		return nil
	}
	if _, err := controlTPUTasks(k, tpu_pb.ControlAction_ACTION_RESTORE, tpuTasks); err != nil {
		return fmt.Errorf("TPU restore failed: %w", err)
	}
	return nil
}

func popTPUTasks(k *kernel.Kernel) []*tpuTaskInfo {
	tpuTasksVal := k.PopCheckpointState(tpuTasksStateKey)
	if tpuTasksVal == nil {
		return findTPUTasks(k)
	}
	var tpuTasks []*tpuTaskInfo
	for _, t := range tpuTasksVal.([]*kernel.Task) {
		hexFd, ok := strings.CutPrefix(t.Name(), tpuThreadNamePrefix)
		if !ok {
			t.Warningf("TPU task: %q doesn't have a TPU prefix", t.Name())
			continue
		}
		info, err := extractTPUTaskInfo(t, hexFd)
		if err != nil {
			log.Warningf("Failed to extract TPU task info for task %d: %v", t.ThreadID(), err)
			continue
		}
		tpuTasks = append(tpuTasks, info)
	}
	return tpuTasks
}

func allTasksResponded(resps []*tpu_pb.ControlResponse, expected int) bool {
	if len(resps) != expected {
		return false
	}
	for _, resp := range resps {
		if resp == nil {
			return false
		}
	}
	return true
}

func isUnsupportedActionError(resps []*tpu_pb.ControlResponse) bool {
	if len(resps) == 0 {
		return false
	}
	hasUnsupported := false
	for _, resp := range resps {
		if resp == nil {
			return false
		}
		if resp.GetSuccess() {
			continue
		}
		msg := resp.GetErrorMessage()
		if msg != "Unknown action" && msg != "Reattach not supported" {
			return false
		}
		hasUnsupported = true
	}
	return hasUnsupported
}

func applyTPURemappingPaused(k *kernel.Kernel, previousHostByGuest map[uint32]uint32, remapping *vfio.TPUDeviceRemapping) error {
	k.Pause()
	defer k.Unpause()

	if err := vfio.UpdateHostGroups(k.VFS(), remapping.NewGroupByOldGroup); err != nil {
		return fmt.Errorf("updating VFIO host groups: %w", err)
	}
	if err := sys.RemapTPUProxyPaths(k.SupervisorContext(), k.VFS(), remapping); err != nil {
		if rollbackErr := vfio.UpdateHostGroups(k.VFS(), previousHostByGuest); rollbackErr != nil {
			return fmt.Errorf("remapping TPU sysfs paths: %w (rolling back VFIO host groups also failed: %w)", err, rollbackErr)
		}
		return fmt.Errorf("remapping TPU sysfs paths: %w", err)
	}
	return nil
}

func reattachTPUDevices(k *kernel.Kernel, tpuTasks []*tpuTaskInfo, savedGuestByID map[string]uint32, ownerKeyByGuest map[uint32]string) error {
	return reattachTPUDevicesWithSender(k, tpuTasks, savedGuestByID, ownerKeyByGuest, controlTPUTasks)
}

func reattachTPUDevicesWithSender(k *kernel.Kernel, tpuTasks []*tpuTaskInfo, savedGuestByID map[string]uint32, ownerKeyByGuest map[uint32]string, send controlTPUTasksFn) error {
	resps, err := send(k, tpu_pb.ControlAction_ACTION_REATTACH, tpuTasks)
	if err == nil {
		return nil
	}
	// If any task failed to return a complete response (e.g. timeout or pipe
	// I/O error), abort immediately rather than sending ACTION_DETACH; a late
	// ACTION_REATTACH reply on that pipe would desync the protocol and be
	// mistaken for a detach acknowledgement.
	if !allTasksResponded(resps, len(tpuTasks)) {
		return err
	}
	if isUnsupportedActionError(resps) {
		log.Warningf("TPU runtime does not support ACTION_REATTACH, falling back to ACTION_RESTORE: %v", err)
		return nil
	}

	observedGuestByID, obsErr := collectTPUDeviceIdentities(resps)
	if obsErr != nil {
		return fmt.Errorf("%w; collecting observed device identities: %w", err, obsErr)
	}
	if len(observedGuestByID) == 0 {
		return err
	}

	hostByGuest := vfio.HostGroupByGuestGroup(k.VFS())
	remapping, changed, remapErr := computeTPUIdentityRemapping(savedGuestByID, observedGuestByID, hostByGuest, ownerKeyByGuest)
	if remapErr != nil {
		return fmt.Errorf("%w; computing identity remapping: %w", err, remapErr)
	}
	if !changed {
		return err
	}

	if _, detachErr := send(k, tpu_pb.ControlAction_ACTION_DETACH, tpuTasks); detachErr != nil {
		return fmt.Errorf("detaching TPU devices before remapping: %w", detachErr)
	}
	if applyErr := applyTPURemappingPaused(k, hostByGuest, remapping); applyErr != nil {
		return applyErr
	}
	log.Infof("Remapped %d TPU VFIO groups by opaque device identity: %v; retrying ACTION_REATTACH", len(remapping.NewGroupByOldGroup), remapping.NewGroupByOldGroup)

	if _, retryErr := send(k, tpu_pb.ControlAction_ACTION_REATTACH, tpuTasks); retryErr != nil {
		return fmt.Errorf("retry after identity remapping: %w", retryErr)
	}
	return nil
}

// collectTPUDeviceIdentities validates and merges VFIO device path -> opaque ID
// mappings from all responses, returning opaqueID -> guestGroup.
func collectTPUDeviceIdentities(resps []*tpu_pb.ControlResponse) (map[string]uint32, error) {
	guestByID := make(map[string]uint32)
	idByGuest := make(map[uint32]string)
	for _, resp := range resps {
		if resp == nil {
			continue
		}
		for devPath, opaqueID := range resp.GetVfioDevPathToOpaqueId() {
			if opaqueID == "" {
				return nil, fmt.Errorf("empty opaque_id for VFIO device path %q", devPath)
			}
			guestGroup, ok := parseVFIOGroupPath(devPath)
			if !ok {
				return nil, fmt.Errorf("invalid VFIO device path %q for opaque_id %q", devPath, opaqueID)
			}
			if existing, exists := guestByID[opaqueID]; exists && existing != guestGroup {
				return nil, fmt.Errorf("duplicate opaque_id %q mapped to both guest groups %d and %d", opaqueID, existing, guestGroup)
			}
			if existingID, exists := idByGuest[guestGroup]; exists && existingID != opaqueID {
				return nil, fmt.Errorf("guest VFIO group %d mapped to multiple opaque_ids (%q and %q)", guestGroup, existingID, opaqueID)
			}
			guestByID[opaqueID] = guestGroup
			idByGuest[guestGroup] = opaqueID
		}
	}
	return guestByID, nil
}

func computeTPUIdentityRemapping(savedGuestByID, observedGuestByID map[string]uint32, hostByGuest map[uint32]uint32, ownerKeyByGuest map[uint32]string) (*vfio.TPUDeviceRemapping, bool, error) {
	newGroupByGuest := maps.Clone(hostByGuest)
	if newGroupByGuest == nil {
		newGroupByGuest = make(map[uint32]uint32, len(savedGuestByID))
	}
	changed := false
	for _, opaqueID := range slices.Sorted(maps.Keys(savedGuestByID)) {
		savedGuest := savedGuestByID[opaqueID]
		curHost, ok := hostByGuest[savedGuest]
		if !ok {
			return nil, false, fmt.Errorf("saved guest VFIO group %d for opaque_id %q is not registered", savedGuest, opaqueID)
		}
		observedGuest, ok := observedGuestByID[opaqueID]
		if !ok {
			return nil, false, fmt.Errorf("saved TPU opaque_id %q (guest group %d) not found on target host", opaqueID, savedGuest)
		}
		hostGroup, ok := hostByGuest[observedGuest]
		if !ok {
			return nil, false, fmt.Errorf("observed guest VFIO group %d for opaque_id %q is not registered", observedGuest, opaqueID)
		}
		if len(ownerKeyByGuest) > 0 {
			savedOwner, ok := ownerKeyByGuest[savedGuest]
			if !ok {
				return nil, false, fmt.Errorf("saved guest VFIO group %d for opaque_id %q has no recorded container owner set", savedGuest, opaqueID)
			}
			observedOwner, ok := ownerKeyByGuest[observedGuest]
			if !ok {
				return nil, false, fmt.Errorf("observed guest VFIO group %d for opaque_id %q has no recorded container owner set", observedGuest, opaqueID)
			}
			if savedOwner != observedOwner {
				return nil, false, fmt.Errorf("cannot remap guest VFIO group %d (containers %v) to observed guest group %d (containers %v): container owner sets differ", savedGuest, strings.Split(savedOwner, "\x00"), observedGuest, strings.Split(observedOwner, "\x00"))
			}
		}
		newGroupByGuest[savedGuest] = hostGroup
		if curHost != hostGroup {
			changed = true
		}
	}

	oldGroupByNew := make(map[uint32]uint32, len(newGroupByGuest))
	for _, guestGroup := range slices.Sorted(maps.Keys(newGroupByGuest)) {
		hostGroup := newGroupByGuest[guestGroup]
		if existingGuest, exists := oldGroupByNew[hostGroup]; exists && existingGuest != guestGroup {
			return nil, false, fmt.Errorf("host group %d mapped to multiple guest groups (%d and %d)", hostGroup, existingGuest, guestGroup)
		}
		oldGroupByNew[hostGroup] = guestGroup
	}
	return &vfio.TPUDeviceRemapping{
		NewGroupByOldGroup: newGroupByGuest,
		OldGroupByNewGroup: oldGroupByNew,
	}, changed, nil
}

func parseVFIOGroupPath(devPath string) (uint32, bool) {
	groupStr, ok := strings.CutPrefix(devPath, "/dev/vfio/")
	if !ok || groupStr == "" {
		return 0, false
	}
	groupNum, err := strconv.ParseUint(groupStr, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(groupNum), true
}

// Callers must not hold any thread-group leader's Task.mu in k.
// checklocks cannot name the leader mutexes selected by ForEachThreadGroup.
func findTPUTasks(k *kernel.Kernel) []*tpuTaskInfo {
	var infos []*tpuTaskInfo
	sctx := k.SupervisorContext()
	k.TaskSet().ForEachThreadGroup(func(tg *kernel.ThreadGroup, tgLeader *kernel.Task) {
		hasTPU := false
		tgLeader.WithMuLocked(func(t *kernel.Task) {
			t.FDTable().ForEach(sctx, func(_ int32, file *vfs.FileDescription, _ kernel.FDFlags) bool {
				if isTPUDevice(file) {
					hasTPU = true
					return false
				}
				return true
			})
		})

		if !hasTPU {
			return
		}

		tg.ForEachTaskLocked(func(t *kernel.Task) bool {
			hexFd, ok := strings.CutPrefix(t.Name(), tpuThreadNamePrefix)
			if !ok {
				return true
			}
			tpuInfo, err := extractTPUTaskInfo(t, hexFd)
			if err != nil {
				t.Warningf("Failed to extract TPU task info for thread %q: %v", tpuThreadNamePrefix+hexFd, err)
				return true
			}
			infos = append(infos, tpuInfo)
			return true
		})
	})
	return infos
}

func controlTPUTasks(k *kernel.Kernel, action tpu_pb.ControlAction, tpuTasks []*tpuTaskInfo) ([]*tpu_pb.ControlResponse, error) {
	sctx := k.SupervisorContext()
	if len(tpuTasks) == 0 {
		return nil, nil
	}

	log.Infof("Found %d TPU tasks, sending action %v", len(tpuTasks), action)

	var wg sync.WaitGroup
	resps := make([]*tpu_pb.ControlResponse, len(tpuTasks))
	var errs []error
	var errsMu sync.Mutex

	for i, info := range tpuTasks {
		t := info.task
		fdTable := t.FDTable()
		if fdTable == nil {
			return nil, fmt.Errorf("task %d has no FD table", t.ThreadID())
		}

		reqFile, _ := fdTable.Get(info.reqWriteFd)
		if reqFile == nil {
			return nil, fmt.Errorf("failed to get reqWriteFd %d for task %d", info.reqWriteFd, t.ThreadID())
		}

		rspFile, _ := fdTable.Get(info.rspReadFd)
		if rspFile == nil {
			reqFile.DecRef(sctx)
			return nil, fmt.Errorf("failed to get rspReadFd %d for task %d", info.rspReadFd, t.ThreadID())
		}

		wg.Add(1)
		go func(idx int, info *tpuTaskInfo, reqFile, rspFile *vfs.FileDescription) {
			defer wg.Done()
			defer reqFile.DecRef(sctx)
			defer rspFile.DecRef(sctx)

			resp, err := controlTPUTask(sctx, info, action, reqFile, rspFile)
			resps[idx] = resp
			if err != nil {
				errsMu.Lock()
				errs = append(errs, err)
				errsMu.Unlock()
			}
		}(i, info, reqFile, rspFile)
	}

	wg.Wait()

	if len(errs) > 0 {
		return resps, errors.Join(errs...)
	}
	return resps, nil
}

func controlTPUTask(sctx context.Context, info *tpuTaskInfo, action tpu_pb.ControlAction, reqFile, rspFile *vfs.FileDescription) (*tpu_pb.ControlResponse, error) {
	t := info.task

	req := tpu_pb.ControlRequest_builder{
		Action:      action.Enum(),
		TimeoutSecs: proto.Int32(int32(libtpuResponseTimeout.Seconds())),
	}.Build()

	log.Debugf("Writing request %v to FD %d of task %d", req, info.reqWriteFd, t.ThreadID())
	if err := writeDelimitedProto(sctx, reqFile, req); err != nil {
		return nil, fmt.Errorf("failed to write request to reqWriteFd %d for task %d: %w", info.reqWriteFd, t.ThreadID(), err)
	}

	log.Debugf("Waiting for response on FD %d of task %d", info.rspReadFd, t.ThreadID())
	resp := &tpu_pb.ControlResponse{}
	if err := readDelimitedProto(sctx, rspFile, resp, libtpuResponseTimeout); err != nil {
		return nil, fmt.Errorf("failed to read response from rspReadFd %d for task %d: %w", info.rspReadFd, t.ThreadID(), err)
	}

	log.Infof("TPU task %d responded: %v", t.ThreadID(), resp)
	if !resp.GetSuccess() {
		return resp, fmt.Errorf("TPU task %d failed: %s", t.ThreadID(), resp.GetErrorMessage())
	}
	return resp, nil
}

func writeDelimitedProto(sctx context.Context, file *vfs.FileDescription, msg proto.Message) error {
	bytes, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	size := uint32(len(bytes))
	buf := make([]byte, 4+size)
	binary.BigEndian.PutUint32(buf[:4], size)
	copy(buf[4:], bytes)

	n, err := file.Write(sctx, usermem.BytesIOSequence(buf), vfs.WriteOptions{})
	if err != nil {
		return err
	}
	if n != int64(len(buf)) {
		return fmt.Errorf("partial write: wrote %d bytes, expected %d", n, len(buf))
	}
	return nil
}

func readExactly(sctx context.Context, file *vfs.FileDescription, buf []byte, timeout time.Duration) error {
	var (
		readNotifyCh  chan struct{}
		readWaitEntry waiter.Entry
	)
	defer func() {
		if readNotifyCh != nil {
			file.EventUnregister(&readWaitEntry)
		}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	readBytes := 0
	for readBytes < len(buf) {
		rn, err := file.Read(sctx, usermem.BytesIOSequence(buf[readBytes:]), vfs.ReadOptions{})
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			if readNotifyCh == nil {
				readWaitEntry, readNotifyCh = waiter.NewChannelEntry(waiter.ReadableEvents | waiter.EventHUp | waiter.EventErr)
				file.EventRegister(&readWaitEntry)
			}
			select {
			case <-readNotifyCh:
				continue
			case <-timer.C:
				return fmt.Errorf("timeout waiting for read (timeout %v)", timeout)
			}
		}
		if err != nil {
			return err
		}
		if rn == 0 {
			return io.EOF
		}
		readBytes += int(rn)
	}
	return nil
}

func readDelimitedProto(sctx context.Context, file *vfs.FileDescription, msg proto.Message, timeout time.Duration) error {
	sizeBuf := make([]byte, 4)
	if err := readExactly(sctx, file, sizeBuf, timeout); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(sizeBuf)
	if size > 1024*1024 { // Sanity check: 1MB limit
		return fmt.Errorf("proto size too large: %d", size)
	}
	protoBuf := make([]byte, size)
	if err := readExactly(sctx, file, protoBuf, timeout); err != nil {
		return err
	}
	return proto.Unmarshal(protoBuf, msg)
}

func isTPUDevice(file *vfs.FileDescription) bool {
	impl := file.Impl()
	if impl == nil {
		return false
	}
	return vfio.IsVFIOFD(impl)
}

// extractTPUTaskInfo parses hex-encoded request and response FDs from a libtpu thread suffix.
func extractTPUTaskInfo(t *kernel.Task, hexFd string) (*tpuTaskInfo, error) {
	if len(hexFd) != 8 {
		return nil, fmt.Errorf("invalid TPU thread name suffix %q", hexFd)
	}
	reqWriteFd, err := strconv.ParseInt(hexFd[:4], 16, 32)
	if err != nil {
		return nil, fmt.Errorf("failed to parse reqWriteFd %s: %v", hexFd[:4], err)
	}
	rspReadFd, err := strconv.ParseInt(hexFd[4:], 16, 32)
	if err != nil {
		return nil, fmt.Errorf("failed to parse rspReadFd %s: %v", hexFd[4:], err)
	}
	return &tpuTaskInfo{
		task:       t,
		reqWriteFd: int32(reqWriteFd),
		rspReadFd:  int32(rspReadFd),
	}, nil
}
