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
	"errors"
	"slices"
	"strconv"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/timing"
)

// nvCROp describes a GPU checkpoint/restore CLI operation and its flags.
type nvCROp struct {
	args []string
	desc string
}

// argv returns the CLI argument vector for running op on pid.
func (op nvCROp) argv(pid kernel.ThreadID) []string {
	argv := make([]string, 0, 3+len(op.args))
	argv = append(argv, "cuda-checkpoint")
	argv = append(argv, op.args...)
	argv = append(argv, "--pid", strconv.FormatInt(int64(pid), 10))
	return argv
}

var (
	nvCRGetState = nvCROp{
		args: []string{"--get-state"},
		desc: "get-state",
	}
	nvCRToggle = nvCROp{
		args: []string{"--toggle"},
		desc: "toggle",
	}
	nvCRLock = nvCROp{
		args: []string{"--action", "lock"},
		desc: "lock",
	}
	nvCRCheckpoint = nvCROp{
		args: []string{"--action", "checkpoint"},
		desc: "checkpoint",
	}
	nvCRRestore = nvCROp{
		args: []string{"--action", "restore"},
		desc: "restore",
	}
	nvCRUnlock = nvCROp{
		args: []string{"--action", "unlock"},
		desc: "unlock",
	}
)

// nvCROpFunc runs op on procs and returns successes; injected for testing.
type nvCROpFunc func(procs []*kernel.ThreadGroup, op nvCROp, continueOnError bool) ([]*kernel.ThreadGroup, error)

// checkpointCudaProcs checkpoints all given CUDA processes.
func checkpointCudaProcs(sctx context.Context, k *kernel.Kernel, cudaCheckpointPath string, cudaProcs []*kernel.ThreadGroup, sequential bool) error {
	return checkpointProcsWithOp(
		cudaProcs,
		k.NvidiaDriverVersion.Major(),
		func(procs []*kernel.ThreadGroup, op nvCROp, continueOnError bool) ([]*kernel.ThreadGroup, error) {
			return runCudaCheckpointOp(sctx, k, cudaCheckpointPath, procs, nil /* timeline */, sequential, op, continueOnError)
		})
}

// checkpointProcsWithOp runs checkpoint phases.
func checkpointProcsWithOp(procs []*kernel.ThreadGroup, driverMajor int, runOp nvCROpFunc) error {
	if len(procs) == 0 {
		return nil
	}
	// Fall back to --toggle on older drivers.
	if driverMajor < 555 {
		toggled, err := runOp(procs, nvCRToggle, false /* continueOnError */)
		if err != nil {
			return undoNvCROp(toggled, nvCRToggle, err, runOp)
		}
		return nil
	}
	locked, err := runOp(procs, nvCRLock, false /* continueOnError */)
	if err != nil {
		return undoNvCROp(locked, nvCRUnlock, err, runOp)
	}
	if len(locked) == 0 {
		return nil
	}
	checkpointed, err := runOp(locked, nvCRCheckpoint, false /* continueOnError */)
	if err != nil {
		return rollbackCheckpoint(locked, checkpointed, err, runOp)
	}
	return nil
}

// undoNvCROp runs undoOp on all procs and joins any errors with origErr.
func undoNvCROp(procs []*kernel.ThreadGroup, undoOp nvCROp, origErr error, runOp nvCROpFunc) error {
	if len(procs) == 0 {
		return origErr
	}
	if _, undoErr := runOp(procs, undoOp, true /* continueOnError */); undoErr != nil {
		log.Warningf("Failed to %s CUDA processes during rollback: %v", undoOp.desc, undoErr)
		return errors.Join(origErr, undoErr)
	}
	return origErr
}

// rollbackCheckpoint restores checkpointed procs and unlocks locked ones.
func rollbackCheckpoint(locked, checkpointed []*kernel.ThreadGroup, origErr error, runOp nvCROpFunc) error {
	// Nothing was checkpointed; unlock all locked processes.
	if len(checkpointed) == 0 {
		return undoNvCROp(locked, nvCRUnlock, origErr, runOp)
	}
	// Checkpointed processes must be restored before they can be unlocked.
	restored, restoreErr := runOp(checkpointed, nvCRRestore, true /* continueOnError */)
	if restoreErr != nil {
		log.Warningf("Failed to restore CUDA processes after checkpoint failure: %v", restoreErr)
		origErr = errors.Join(origErr, restoreErr)
	}
	if len(restored) == len(checkpointed) {
		return undoNvCROp(locked, nvCRUnlock, origErr, runOp)
	}
	// Skip processes that stayed checkpointed or exited during restore.
	toUnlock := make([]*kernel.ThreadGroup, 0, len(locked))
	for _, p := range locked {
		if !slices.Contains(checkpointed, p) || slices.Contains(restored, p) {
			toUnlock = append(toUnlock, p)
		}
	}
	return undoNvCROp(toUnlock, nvCRUnlock, origErr, runOp)
}

// restoreCudaProcs restores all given checkpointed CUDA processes.
func restoreCudaProcs(sctx context.Context, k *kernel.Kernel, cudaCheckpointPath string, cudaProcs []*kernel.ThreadGroup, timeline *timing.Timeline, sequential bool) error {
	return restoreProcsWithOp(cudaProcs, k.NvidiaDriverVersion.Major(), func(procs []*kernel.ThreadGroup, op nvCROp, continueOnError bool) ([]*kernel.ThreadGroup, error) {
		return runCudaCheckpointOp(sctx, k, cudaCheckpointPath, procs, timeline, sequential, op, continueOnError)
	})
}

// restoreProcsWithOp runs restore phases.
// runOp only exists for unit tests.
func restoreProcsWithOp(procs []*kernel.ThreadGroup, driverMajor int, runOp nvCROpFunc) error {
	if len(procs) == 0 {
		return nil
	}
	if driverMajor < 555 {
		_, err := runOp(procs, nvCRToggle, false /* continueOnError */)
		return err
	}
	restored, err := runOp(procs, nvCRRestore, false /* continueOnError */)
	if err != nil || len(restored) == 0 {
		return err
	}
	_, err = runOp(restored, nvCRUnlock, true /* continueOnError */)
	return err
}
