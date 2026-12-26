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

package control

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/fdcollector"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/pipefs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/state/stateipc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sentry/watchdog"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/timing"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
)

// SaveRestoreExecMode is the mode for the save/restore binary.
type SaveRestoreExecMode string

const (
	// SaveRestoreExecSave is the save mode for the save/restore exec.
	SaveRestoreExecSave SaveRestoreExecMode = "save"
	// SaveRestoreExecRestore is the restore mode for the save/restore exec.
	SaveRestoreExecRestore SaveRestoreExecMode = "restore"
	// SaveRestoreExecResume is the resume mode for the save/restore binary.
	SaveRestoreExecResume SaveRestoreExecMode = "resume"

	saveRestoreExecEnvVar = "GVISOR_SAVE_RESTORE_AUTO_EXEC_MODE"
)

type preSavePhase int

const (
	preSaveInFlight preSavePhase = iota
	preSaveDeferred
	preSaveRollingBack
)

var (
	// preSaveMu guards Kernel.SaveRestoreExecConfig swaps and preSaveByKernel.
	preSaveMu sync.Mutex

	// preSaveByKernel tracks active and deferred checkpoint pre-save rollbacks
	// per kernel so failed checkpoints undo preparation at most once and
	// concurrent retries cannot run while rollback is pending or in progress.
	//
	// +checklocks:preSaveMu
	preSaveByKernel = make(map[*kernel.Kernel]*preSaveState)
)

// ErrInvalidFiles is returned when the file payload of an RPC does not hold
// exactly one file.
var ErrInvalidFiles = errors.New("exactly one file must be provided")

// ConvertToStateSaveOpts converts a control.SaveOpts to a state.SaveOpts.
// state.SaveOpts.Close() must be called when the state.SaveOpts is no longer
// needed.
func ConvertToStateSaveOpts(o *controlapi.SaveOpts) (*state.SaveOpts, error) {
	saveOpts := &state.SaveOpts{
		Key:                            o.Key,
		Metadata:                       o.Metadata,
		AppMFExcludeCommittedZeroPages: o.AppMFExcludeCommittedZeroPages,
		Resume:                         o.Resume,
		CudaCheckpointPath:             o.CudaCheckpointPath,
		CudaCheckpointSequential:       o.CudaCheckpointSequential,
		ValidateMetadata:               o.ValidateMetadata,
		GraphEngine:                    o.GraphEngine,
	}
	if err := setSaveOpts(o, saveOpts); err != nil {
		saveOpts.Close()
		return nil, err
	}
	return saveOpts, nil
}

func setSaveOpts(o *controlapi.SaveOpts, saveOpts *state.SaveOpts) error {
	// TODO(b/541219576): Support checkpoint gofer with split checkpoint.
	if len(o.SplitFSCheckpointPaths) > 0 && o.UseCheckpointGofer {
		return fmt.Errorf("split filesystem checkpoint is not supported with checkpoint gofer")
	}
	if o.UseCheckpointGofer {
		return setSaveOptsForCheckpointGofer(o, saveOpts)
	}
	return setSaveOptsForLocalCheckpointFiles(o, saveOpts)
}

func setSaveOptsForLocalCheckpointFiles(o *controlapi.SaveOpts, saveOpts *state.SaveOpts) error {
	wantFiles := 1
	if o.HavePagesFile {
		wantFiles += 2
	}
	fsFilesStart := wantFiles
	// Each filesystem checkpoint bundle comprises 4 files:
	// manifest, multi-tar archive, pages metadata, and pages file.
	wantFiles += 4 * len(o.SplitFSCheckpointPaths)
	if gotFiles := len(o.Files); gotFiles != wantFiles {
		return fmt.Errorf("got %d files, wanted %d", gotFiles, wantFiles)
	}

	// Save to the first provided stream.
	stateFile, err := o.ReleaseFD(0)
	if err != nil {
		return err
	}
	// Setting saveOpts.Destination/PagesMetadata/PagesFile transfers ownership
	// of the created object to saveOpts, even if we return a non-nil error.
	saveOpts.Destination = stateFile
	if o.HavePagesFile {
		pagesMetadataFile, err := o.ReleaseFD(1)
		if err != nil {
			return err
		}
		// //pkg/state/wire writes one byte at a time; buffer writes to
		// pagesMetadataFile to avoid making one syscall per write. For the
		// state file, this buffering is handled by statefile.NewWriter() =>
		// compressio.Writer or compressio.NewSimpleWriter().
		saveOpts.PagesMetadata = stateio.NewBufioWriteCloser(pagesMetadataFile)

		pagesFileFD, err := unix.Dup(int(o.Files[2].Fd()))
		if err != nil {
			return err
		}
		saveOpts.PagesFile = stateio.NewPagesFileFDWriterDefault(int32(pagesFileFD))
	}

	if len(o.SplitFSCheckpointPaths) > 0 {
		saveOpts.FSSaveOpts = &kernel.FSSaveOpts{
			RunscVersion: o.RunscVersion,
			Bundles:      make([]kernel.FSSaveBundle, len(o.SplitFSCheckpointPaths)),
		}
		for i := range o.SplitFSCheckpointPaths {
			offset := fsFilesStart + 4*i
			bundle := &saveOpts.FSSaveOpts.Bundles[i]
			bundle.Paths = o.SplitFSCheckpointPaths[i].Paths
			manifestFile, err := o.ReleaseFD(offset)
			if err != nil {
				return err
			}
			bundle.ManifestFile = stateio.NewBufioWriteCloser(manifestFile)
			multiTarFile, err := o.ReleaseFD(offset + 1)
			if err != nil {
				return err
			}
			bundle.MultiTarFile = stateio.NewBufioWriteCloser(multiTarFile)
			pagesMetadataFile, err := o.ReleaseFD(offset + 2)
			if err != nil {
				return err
			}
			bundle.PagesMetadataFile = stateio.NewBufioWriteCloser(pagesMetadataFile)
			pagesFileFD, err := unix.Dup(int(o.Files[offset+3].Fd()))
			if err != nil {
				return err
			}
			bundle.PagesFile = stateio.NewPagesFileFDWriterDefault(int32(pagesFileFD))
		}
	}
	return nil
}

func setSaveOptsForCheckpointGofer(o *controlapi.SaveOpts, saveOpts *state.SaveOpts) error {
	if gotFiles := len(o.Files); gotFiles != 1 {
		return fmt.Errorf("got %d files, wanted 1", gotFiles)
	}
	clientFD, err := unix.Dup(int(o.Files[0].Fd()))
	if err != nil {
		return fmt.Errorf("failed to dup checkpoint gofer client FD: %w", err)
	}
	clientSock, err := unet.NewSocket(clientFD)
	if err != nil {
		unix.Close(clientFD)
		return fmt.Errorf("failed to create unet.Socket for checkpoint gofer client FD: %w", err)
	}
	afc, err := stateipc.NewAsyncFileClient(urpc.NewClient(clientSock))
	if err != nil {
		return fmt.Errorf("failed to create stateipc client: %w", err)
	}
	defer afc.DecRef()

	stateFileAsync, err := afc.OpenWrite(checkpointfiles.StateFileName)
	if err != nil {
		return fmt.Errorf("failed to open state file: %w", err)
	}
	// Setting saveOpts.Destination/PagesMetadata/PagesFile transfers ownership
	// of the created object to saveOpts, even if we return a non-nil error.
	saveOpts.Destination, err = stateio.NewBufWriter(stateFileAsync /* transfers ownership */, 8<<20 /* size = 8 MiB */)
	if err != nil {
		return fmt.Errorf("failed to buffer state file: %w", err)
	}
	if o.HavePagesFile {
		pagesMetadataAsync, err := afc.OpenWrite(checkpointfiles.PagesMetadataFileName)
		if err != nil {
			return fmt.Errorf("failed to open pages metadata file: %w", err)
		}
		saveOpts.PagesMetadata, err = stateio.NewBufWriter(pagesMetadataAsync /* transfers ownership */, 8<<20 /* size = 8 MiB */)
		if err != nil {
			return fmt.Errorf("failed to buffer pages metadata file: %w", err)
		}
		saveOpts.PagesFile, err = afc.OpenWrite(checkpointfiles.PagesFileName)
		if err != nil {
			return fmt.Errorf("failed to open pages file: %w", err)
		}
	}
	return nil
}

// Save saves the running system with the given options. If saveOpts.Resume is
// true, the caller must call PostResume afterwards.
func Save(k *kernel.Kernel, w *watchdog.Watchdog, saveOpts *state.SaveOpts, execOpts *controlapi.SaveRestoreExecOpts) error {
	ps, err := preSave(k, saveOpts, execOpts)
	if err != nil {
		return err
	}
	if err := saveOpts.Save(k.SupervisorContext(), k, w); err != nil {
		if undoErr := ps.undo(); undoErr != nil {
			return errors.Join(err, fmt.Errorf("undoing pre-save preparation: %w", undoErr))
		}
		return err
	}
	ps.complete()
	return nil
}

type preSaveState struct {
	k              *kernel.Kernel
	tpuDone        bool
	execConfigured bool
	execConfig     *kernel.SaveRestoreExecConfig
	prevExecConfig *kernel.SaveRestoreExecConfig
	execDone       bool
	cudaDone       bool

	// The fields below are guarded by preSaveMu.
	phase      preSavePhase
	done       chan struct{}
	rolledBack bool
}

func (ps *preSaveState) hasGuestRollback() bool {
	return ps.cudaDone || ps.execDone || ps.tpuDone
}

func (ps *preSaveState) complete() {
	preSaveMu.Lock()
	if preSaveByKernel[ps.k] == ps {
		delete(preSaveByKernel, ps.k)
	}
	close(ps.done)
	preSaveMu.Unlock()
}

func clearDeferredPreSaveRollback(k *kernel.Kernel) {
	preSaveMu.Lock()
	if ps := preSaveByKernel[k]; ps != nil && ps.phase == preSaveDeferred {
		delete(preSaveByKernel, k)
	}
	preSaveMu.Unlock()
}

func runPreSaveRollback(k *kernel.Kernel, timeline *timing.Timeline, undoCuda bool, execCfg *kernel.SaveRestoreExecConfig, undoTPU bool) error {
	var errs []error
	if undoCuda {
		if err := postResumeCuda(k, timeline); err != nil {
			errs = append(errs, err)
		}
	}
	if execCfg != nil {
		if err := saveRestoreExecWithConfig(k, execCfg, SaveRestoreExecResume); err != nil {
			errs = append(errs, fmt.Errorf("failed to wait for save/restore binary: %w", err))
		}
	}
	if undoTPU {
		if err := postResumeTPU(k); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// undo reverses any preSave steps that succeeded, in reverse order. When an
// external pause prevents running guest rollback hooks immediately, the pending
// rollback is deferred so the final PostResume executes it once.
func (ps *preSaveState) undo() error {
	if ps == nil {
		return nil
	}
	if ps.k.TaskSet().IsExiting() {
		ps.complete()
		return nil
	}

	preSaveMu.Lock()
	if ps.execConfigured && !ps.execDone {
		ps.k.SaveRestoreExecConfig = ps.prevExecConfig
		ps.execConfigured = false
	}
	if !ps.hasGuestRollback() {
		if preSaveByKernel[ps.k] == ps {
			delete(preSaveByKernel, ps.k)
		}
		close(ps.done)
		preSaveMu.Unlock()
		return nil
	}
	if ps.k.IsPaused() {
		ps.phase = preSaveDeferred
		close(ps.done)
		preSaveMu.Unlock()
		return nil
	}
	ps.phase = preSaveRollingBack
	var execCfg *kernel.SaveRestoreExecConfig
	if ps.execDone {
		execCfg = ps.execConfig
		ps.k.SaveRestoreExecConfig = ps.prevExecConfig
	}
	undoCuda, undoTPU := ps.cudaDone, ps.tpuDone
	preSaveMu.Unlock()

	err := runPreSaveRollback(ps.k, nil /* timeline */, undoCuda, execCfg, undoTPU)

	preSaveMu.Lock()
	ps.rolledBack = true
	if preSaveByKernel[ps.k] == ps {
		delete(preSaveByKernel, ps.k)
	}
	close(ps.done)
	preSaveMu.Unlock()
	return err
}

// preSave is called before saving the kernel. If a step fails after earlier
// steps succeeded, preSave rolls back the completed steps before returning.
func preSave(k *kernel.Kernel, o *state.SaveOpts, execOpts *controlapi.SaveRestoreExecOpts) (*preSaveState, error) {
	preSaveMu.Lock()
	if existing := preSaveByKernel[k]; existing != nil {
		phase := existing.phase
		preSaveMu.Unlock()
		switch phase {
		case preSaveDeferred:
			return nil, fmt.Errorf("cannot checkpoint sandbox while rollback from a previous failed checkpoint is pending")
		case preSaveRollingBack:
			return nil, fmt.Errorf("cannot checkpoint sandbox while rollback from a previous failed checkpoint is in progress")
		default:
			return nil, fmt.Errorf("cannot checkpoint sandbox while another checkpoint is in progress")
		}
	}
	ps := &preSaveState{
		k:     k,
		phase: preSaveInFlight,
		done:  make(chan struct{}),
	}
	preSaveByKernel[k] = ps
	preSaveMu.Unlock()

	tpuDone, err := preSaveTPU(k)
	if err != nil {
		ps.complete()
		return nil, err
	}
	ps.tpuDone = tpuDone

	if execOpts != nil && execOpts.Argv != "" {
		preSaveMu.Lock()
		ps.prevExecConfig = k.SaveRestoreExecConfig
		preSaveMu.Unlock()
		argv := strings.Split(execOpts.Argv, " ")
		if err := ConfigureSaveRestoreExec(k, argv, execOpts.Timeout, execOpts.ContainerID); err != nil {
			err = fmt.Errorf("failed to configure save/restore binary: %w", err)
			if undoErr := ps.undo(); undoErr != nil {
				return nil, errors.Join(err, fmt.Errorf("undoing pre-save preparation: %w", undoErr))
			}
			return nil, err
		}
		preSaveMu.Lock()
		ps.execConfigured = true
		ps.execConfig = k.SaveRestoreExecConfig
		preSaveMu.Unlock()
		if err := SaveRestoreExec(k, SaveRestoreExecSave); err != nil {
			err = fmt.Errorf("failed to exec save/restore binary: %w", err)
			if undoErr := ps.undo(); undoErr != nil {
				return nil, errors.Join(err, fmt.Errorf("undoing pre-save preparation: %w", undoErr))
			}
			return nil, err
		}
		ps.execDone = true
	}

	cudaDone, err := preSaveCuda(k, o)
	if err != nil {
		if undoErr := ps.undo(); undoErr != nil {
			return nil, errors.Join(err, fmt.Errorf("undoing pre-save preparation: %w", undoErr))
		}
		return nil, err
	}
	ps.cudaDone = cudaDone
	return ps, nil
}

func snapshotPreSave(k *kernel.Kernel) *preSaveState {
	preSaveMu.Lock()
	defer preSaveMu.Unlock()
	return preSaveByKernel[k]
}

func postResumeAfterUnpause(k *kernel.Kernel, timeline *timing.Timeline, active *preSaveState) error {
	if k.IsPaused() {
		return nil
	}
	if k.TaskSet().IsExiting() {
		clearDeferredPreSaveRollback(k)
		return nil
	}
	if active != nil {
		preSaveMu.Lock()
		rolledBack := active.rolledBack
		preSaveMu.Unlock()
		if rolledBack {
			return nil
		}
	}
	return PostResume(k, timeline)
}

// Resume unpauses the kernel and runs PostResume. It associates the caller with
// any active checkpoint before unpausing so that if a failed checkpoint's
// rollback completes between Unpause and PostResume, Resume does not run a
// second resume hook.
func Resume(k *kernel.Kernel, timeline *timing.Timeline) error {
	active := snapshotPreSave(k)
	k.Unpause()
	return postResumeAfterUnpause(k, timeline, active)
}

// PostResume is called after resuming the kernel.
//
// Precondition: The kernel should be running.
func PostResume(k *kernel.Kernel, timeline *timing.Timeline) error {
	for {
		if k.IsPaused() {
			// The kernel is still paused (double-pause can happen with Docker which
			// calls pause first and then checkpoint command). The final resume command
			// will invoke save/restore binary if necessary.
			return nil
		}
		if k.TaskSet().IsExiting() {
			// This can occur when kernel is saved with control.SaveOpts.Resume=false.
			// We can not invoke the save/restore binary on such a kernel.
			clearDeferredPreSaveRollback(k)
			return nil
		}

		preSaveMu.Lock()
		ps := preSaveByKernel[k]
		if ps == nil {
			preSaveMu.Unlock()
			break
		}
		if ps.phase != preSaveDeferred {
			// Wait for an in-flight checkpoint or rollback to finish or transition to
			// deferred before deciding whether PostResume needs to act.
			done := ps.done
			preSaveMu.Unlock()
			<-done
			preSaveMu.Lock()
			rolledBack := ps.rolledBack
			preSaveMu.Unlock()
			if rolledBack {
				return nil
			}
			continue
		}
		ps.phase = preSaveRollingBack
		ps.done = make(chan struct{})
		var execCfg *kernel.SaveRestoreExecConfig
		if ps.execDone {
			execCfg = ps.execConfig
			k.SaveRestoreExecConfig = ps.prevExecConfig
		}
		undoCuda, undoTPU := ps.cudaDone, ps.tpuDone
		preSaveMu.Unlock()

		err := runPreSaveRollback(k, timeline, undoCuda, execCfg, undoTPU)

		preSaveMu.Lock()
		ps.rolledBack = true
		if preSaveByKernel[k] == ps {
			delete(preSaveByKernel, k)
		}
		close(ps.done)
		preSaveMu.Unlock()
		return err
	}

	// Undo preSave in reverse order.
	if err := postResumeCuda(k, timeline); err != nil {
		return err
	}

	if err := SaveRestoreExec(k, SaveRestoreExecResume); err != nil {
		return fmt.Errorf("failed to wait for save/restore binary: %w", err)
	}

	return postResumeTPU(k)
}

// PostRestore is called after restoring the kernel.
//
// Precondition: The kernel should be running.
func PostRestore(k *kernel.Kernel, timeline *timing.Timeline) error {
	if k.IsPaused() {
		// The kernel is still paused (double-pause can happen with Docker which
		// calls pause first and then checkpoint command). The final resume command
		// will invoke cuda-checkpoint if necessary.
		return nil
	}
	if k.TaskSet().IsExiting() {
		// This can occur when kernel is saved with control.SaveOpts.Resume=false.
		// We can not invoke cuda-checkpoint on such a kernel.
		return nil
	}
	// Undo preSave in reverse order.
	if err := postRestoreCuda(k, timeline); err != nil {
		return err
	}

	if err := SaveRestoreExec(k, SaveRestoreExecRestore); err != nil {
		return fmt.Errorf("failed to wait for save/restore binary: %w", err)
	}

	return postRestoreTPU(k)
}

// SaveRestoreExec creates a new process that executes the save/restore
// binary specified by k.SaveRestoreExecConfig and waits for it to finish.
//
// Precondition: The kernel should be running; k.SetSaveRestoreExecConfig should
// be setup with an argv, otherwise this function is a no-op.
func SaveRestoreExec(k *kernel.Kernel, mode SaveRestoreExecMode) error {
	preSaveMu.Lock()
	cfg := k.SaveRestoreExecConfig
	preSaveMu.Unlock()
	return saveRestoreExecWithConfig(k, cfg, mode)
}

func saveRestoreExecWithConfig(k *kernel.Kernel, cfg *kernel.SaveRestoreExecConfig, mode SaveRestoreExecMode) error {
	if cfg == nil {
		return nil
	}

	leader := cfg.LeaderTask
	argv := cfg.Argv
	timeout := cfg.Timeout
	sctx := k.SupervisorContext()
	contID := leader.ContainerID()
	mntns := leader.MountNamespace()
	if mntns == nil || !mntns.TryIncRef() {
		log.Warningf("PID %d in container %q has exited, skipping save/restore exec for it", leader.ThreadGroup().ID(), contID)
		return nil
	}
	root := mntns.Root(sctx)
	cu := cleanup.Make(func() {
		root.DecRef(sctx)
	})
	defer cu.Clean()
	ctx := vfs.WithRoot(sctx, root)
	cu.Add(func() {
		mntns.DecRef(ctx)
	})

	fdTable := k.NewFDTable()
	cu.Add(func() {
		fdTable.DecRef(sctx)
	})
	var execOut *fdcollector.Agent
	rfd, wfd, err := pipefs.NewConnectedPipeFDs(ctx, k.PipeMount(), 0 /* flags */)
	if err != nil {
		log.Warningf("Failed to create stdout/stderr pipe for %s: %v", argv[0], err)
	} else {
		if _, err := fdTable.NewFDAt(ctx, 1, wfd, kernel.FDFlags{}); err != nil {
			log.Warningf("Failed to make pipe stdout for %s: %v", argv[0], err)
		}
		if _, err := fdTable.NewFDAt(ctx, 2, wfd, kernel.FDFlags{}); err != nil {
			log.Warningf("Failed to make pipe stderr for %s: %v", argv[0], err)
		}
		wfd.DecRef(ctx)
		execOut = fdcollector.NewAgent(ctx, rfd, argv[0]) // transfers ownership of rfd
		cu.Add(execOut.Stop)
	}
	envv := k.SpecEnviron(contID)

	proc := Proc{
		Kernel: k,
	}
	execArgs := ExecArgs{
		ExecArgs: controlapi.ExecArgs{
			Filename:    argv[0],
			Argv:        argv,
			Envv:        append(envv, fmt.Sprintf("%s=%s", saveRestoreExecEnvVar, mode)),
			ContainerID: contID,
		},
		MountNamespace: mntns,
		PIDNamespace:   leader.PIDNamespace(),
		Limits:         limits.NewLimitSet(),
		FDTable:        fdTable,
	}
	tg, _, _, err := ExecAsync(&proc, &execArgs)
	if err != nil {
		return fmt.Errorf("failed to exec save/restore binary: %w", err)
	}

	waitC := make(chan struct{})
	go func() {
		tg.WaitExited()
		waitC <- struct{}{}
	}()
	select {
	case <-waitC:
		if tg.ExitStatus() != 0 {
			return fmt.Errorf("%v exited with non-zero status %d", argv[0], tg.ExitStatus())
		}
	case <-time.After(timeout):
		tg.SendForcedSignal(&linux.SignalInfo{Signo: int32(linux.SIGKILL)})
		return fmt.Errorf("%s timed out after %v", argv[0], timeout)
	}
	log.Debugf("save/restore binary %s output: %s", argv[0], execOut.String())
	return nil
}

// ConfigureSaveRestoreExec sets the configuration for the save/restore binary.
// If containerID is empty, the global init process will be used for the
// save/restore binary's leader task.
//
// A previously stored configuration is replaced: a sandbox may be
// checkpointed repeatedly, and the configuration also survives in the kernel
// state across a restore. The leader task is always resolved anew, since a
// task stored by an earlier call may have exited.
func ConfigureSaveRestoreExec(k *kernel.Kernel, argv []string, timeout time.Duration, containerID string) error {
	leader, err := findContainerInitProcess(k, containerID)
	if err != nil {
		return err
	}
	preSaveMu.Lock()
	k.SaveRestoreExecConfig = &kernel.SaveRestoreExecConfig{
		Argv:       argv,
		Timeout:    timeout,
		LeaderTask: leader,
	}
	preSaveMu.Unlock()
	return nil
}

// findContainerInitProcess finds the init process (root of execution) associated with
// the given containerID. If containerID is empty, the global init process is returned.
func findContainerInitProcess(k *kernel.Kernel, containerID string) (*kernel.Task, error) {
	if containerID == "" {
		init := k.GlobalInit()
		if init == nil {
			return nil, fmt.Errorf("sandbox has no global init process")
		}
		return init.Leader(), nil
	}
	for _, tg := range k.RootPIDNamespace().ThreadGroups() {
		if leader := tg.Leader(); tg.IsContainerInit() && leader.ContainerID() == containerID {
			return leader, nil
		}
	}
	return nil, fmt.Errorf("failed to find process associated with container %s", containerID)
}
