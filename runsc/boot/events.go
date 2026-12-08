// Copyright 2018 The gVisor Authors.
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

package boot

import (
	"fmt"
	"strconv"

	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
)

func (cm *containerManager) readControlFile(file controlapi.CgroupControlFile) (string, error) {
	var out controlapi.CgroupsResults
	args := controlapi.CgroupsReadArgs{
		Args: []controlapi.CgroupsReadArg{
			{
				File: file,
			},
		},
	}
	cgroups := control.Cgroups{Kernel: cm.l.k}
	if err := cgroups.ReadControlFiles(&args, &out); err != nil {
		return "", err
	}
	if len(out.Results) != 1 {
		return "", fmt.Errorf("expected 1 result, got %d, raw: %+v", len(out.Results), out)
	}
	return out.Results[0].Unpack()
}

func (cm *containerManager) getUsageFromCgroups(file controlapi.CgroupControlFile) (uint64, error) {
	val, err := cm.readControlFile(file)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(val, 10, 64)
}

// Event preserves the string request used by legacy runsc stats clients.
func (cm *containerManager) Event(cid *string, out *sentryapi.EventOut) error {
	return cm.event(&sentryapi.EventArgs{CID: *cid}, out, false)
}

// PrepareEvent must complete before reading host CPU. A concurrent lifecycle
// change invalidates this token even when it affects a different container.
func (cm *containerManager) PrepareEvent(cid *string, out *sentryapi.CPUObservation) error {
	cm.l.eventMu.RLock()
	defer cm.l.eventMu.RUnlock()
	cm.l.mu.Lock()
	defer cm.l.mu.Unlock()
	if err := cm.checkCPUContainerLocked(*cid, nil); err != nil {
		return err
	}
	out.EpochID, out.Generation, out.IssuedAt, out.OwnerID = cm.l.k.ContainerCPUObservation(*cid)
	return nil
}

// EventV2 accepts caller host CPU without changing the legacy stats protocol.
func (cm *containerManager) EventV2(args *sentryapi.EventArgs, out *sentryapi.EventOut) error {
	return cm.event(args, out, true)
}

func (cm *containerManager) event(args *sentryapi.EventArgs, out *sentryapi.EventOut, account bool) error {
	cm.l.eventMu.RLock()
	defer cm.l.eventMu.RUnlock()
	cm.l.mu.Lock()
	err := cm.checkCPUContainerLocked(args.CID, nil)
	if err == nil && args.HostConfigured {
		epoch, _, _, ownerID := cm.l.k.ContainerCPUObservation(args.CID)
		if epoch != args.Observation.EpochID || ownerID != args.Observation.OwnerID {
			err = fmt.Errorf("container %q was replaced during Event", args.CID)
		}
	}
	process := cm.l.processes[execID{cid: args.CID}]
	cm.l.mu.Unlock()
	if err != nil {
		return err
	}
	cid := &args.CID
	*out = sentryapi.EventOut{
		Event: sentryapi.Event{
			ID:   *cid,
			Type: "stats",
		},
	}

	// Sample CPU before slow stats assembly can age the host observation.
	// The shared allocation can advance even if a later non-CPU read fails.
	if err := cm.cpuStats(args, out, process, account); err != nil {
		return err
	}

	if out.CPUObservationStale && args.RetryIfStale {
		cm.l.mu.Lock()
		defer cm.l.mu.Unlock()
		return cm.checkCPUContainerLocked(args.CID, process)
	}

	// PIDs and check that container exists before going further.
	pids, err := cm.l.pidsCount(*cid)
	if err != nil {
		return err
	}
	out.Event.Data.Pids.Current = uint64(pids)

	networkStats, err := cm.l.networkStats()
	if err != nil {
		return err
	}
	out.Event.Data.NetworkInterfaces = networkStats

	numContainers := cm.l.containerCount()
	if numContainers == 0 {
		return fmt.Errorf("no container was found")
	}

	// Memory usage.
	memFile := controlapi.CgroupControlFile{
		Controller: "memory",
		Path:       "/" + *cid,
		Name:       "memory.usage_in_bytes",
	}
	if cm.l.k.Cgroup2FS().EverMounted() {
		memFile.Name = "memory.current"
	}
	// Cgroup reads update filesystem refs that checkpoint serializes.
	cm.l.saveMu.Lock()
	memUsage, err := cm.getUsageFromCgroups(memFile)
	cm.l.saveMu.Unlock()
	if err != nil {
		// Cgroups is not installed or there was an error to get usage
		// from the cgroups. Fall back to the old method of getting the
		// usage from the sentry.
		log.Warningf("could not get container memory usage from cgroups, error:  %v", err)

		mem := cm.l.k.MemoryFile()
		_ = mem.UpdateUsage(nil) // best effort to update.
		_, totalUsage := usage.MemoryAccounting.Copy()
		if numContainers == 1 {
			memUsage = totalUsage
		} else {
			// In the multi-container case, reports 0 for the root (pause)
			// container, since it's small and idle. Then equally split the
			// usage to the other containers. At least the sum of all
			// containers will correctly account for the memory used by the
			// sandbox.
			if *cid == cm.l.sandboxID {
				memUsage = 0
			} else {
				memUsage = totalUsage / uint64(numContainers-1)
			}
		}
	}
	out.Event.Data.Memory.Usage.Usage = memUsage

	cm.l.mu.Lock()
	defer cm.l.mu.Unlock()
	return cm.checkCPUContainerLocked(args.CID, process)
}

// +checklocks:cm.l.mu
func (cm *containerManager) checkCPUContainerLocked(cid string, expected *execProcess) error {
	if cm.l.state == restoringUnstarted || cm.l.state == restoreFailed {
		return fmt.Errorf("cannot get container CPU stats in sandbox state %s", cm.l.state)
	}
	process, err := cm.l.findProcessLocked(execID{cid: cid})
	if err != nil {
		return err
	}
	if expected != nil && process != expected {
		return fmt.Errorf("container %q was replaced during Event", cid)
	}
	return nil
}

func (cm *containerManager) cpuStats(args *sentryapi.EventArgs, out *sentryapi.EventOut, expected *execProcess, account bool) error {
	// Keep the guest snapshot and host allocation in the same container
	// lifecycle window. Destroy retires CPU accounting under l.mu.
	for {
		cm.l.saveMu.Lock()
		if cm.l.mu.TryLock() {
			break
		}
		cm.l.saveMu.Unlock()
		// Leave saveMu available for lifecycle and checkpoint operations.
		if err := cm.waitCPUContainer(args.CID, expected); err != nil {
			return err
		}
	}
	defer cm.l.saveMu.Unlock()
	err := cm.checkCPUContainerLocked(args.CID, expected) // +checklocksforce: mu.TryLock succeeded above.
	defer cm.l.mu.Unlock()
	if err != nil {
		return err
	}
	out.ContainerUsage = cm.cpuOwnersLocked()
	if account {
		if args.HostConfigured {
			out.Event.Data.CPU.Usage.Total, out.CPUObservationStale = cm.l.k.AccountContainerCPUObserved(args.CID, out.ContainerUsage, args.HostCPU, args.HostValid, args.Observation.EpochID, args.Observation.Generation, args.Observation.IssuedAt)
		} else {
			out.Event.Data.CPU.Usage.Total = cm.l.k.AccountContainerCPU(args.CID, out.ContainerUsage, 0, false, false)
		}
	} else {
		// Legacy clients scale this snapshot themselves. A read must not
		// consume guest weights or change the shared host observation epoch.
		cm.l.k.FillContainerCPUUsage(out.ContainerUsage)
	}
	return nil
}

// Requires l.mu across guest snapshot and allocation to exclude retirement.
// +checklocks:cm.l.mu
func (cm *containerManager) cpuOwnersLocked() map[string]uint64 {
	// The registry includes Created and restored reaped-init registrations;
	// tracked exec sessions do not add owners to scan.
	return cm.l.k.ContainerCPUUsageKeys()
}

// waitCPUContainer retries the registration check without holding saveMu.
// +checklocksexclude:cm.l.mu
func (cm *containerManager) waitCPUContainer(cid string, expected *execProcess) error {
	cm.l.mu.Lock()
	defer cm.l.mu.Unlock()
	return cm.checkCPUContainerLocked(cid, expected)
}
