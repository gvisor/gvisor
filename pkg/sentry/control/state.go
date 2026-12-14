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

// Save saves the running system with the given options. The first result
// reports whether preparation must be resumed, even if saving fails.
// withTPUPreparation excludes control API pause transitions during its argument.
// It may be nil only when no TPU tasks exist.
func Save(k *kernel.Kernel, w *watchdog.Watchdog, saveOpts *state.SaveOpts, execOpts *controlapi.SaveRestoreExecOpts, withTPUPreparation func(func() error) error) (resumeRequired bool, err error) {
	return saveWithCudaPreparation(k, w, saveOpts, execOpts, withTPUPreparation, preSaveCuda)
}

func saveWithCudaPreparation(k *kernel.Kernel, w *watchdog.Watchdog, saveOpts *state.SaveOpts, execOpts *controlapi.SaveRestoreExecOpts, withTPUPreparation func(func() error) error, prepareCuda func(*kernel.Kernel, *state.SaveOpts) (bool, error)) (resumeRequired bool, err error) {
	// The configuration records a save hook that has completed. Each
	// checkpoint resolves its own hook.
	k.SaveRestoreExecConfig = nil
	if err := preSave(k, execOpts, withTPUPreparation); err != nil {
		return k.HasCheckpointState(tpuTasksStateKey), err
	}
	if safeToResume, err := prepareCuda(k, saveOpts); err != nil {
		return safeToResume && hasCheckpointPreparation(k), err
	}
	resumeRequired = saveOpts.Resume && hasCheckpointPreparation(k)
	return resumeRequired, saveOpts.Save(k.SupervisorContext(), k, w)
}

func preSave(k *kernel.Kernel, execOpts *controlapi.SaveRestoreExecOpts, withTPUPreparation func(func() error) error) error {
	config, err := saveRestoreExecConfig(k, execOpts)
	if err != nil {
		return fmt.Errorf("failed to configure save/restore binary: %w", err)
	}
	if err := preSaveTPU(k, withTPUPreparation); err != nil {
		return err
	}
	if err := SaveRestoreExec(k, config, SaveRestoreExecSave); err != nil {
		return fmt.Errorf("failed to exec save/restore binary: %w", err)
	}
	k.SaveRestoreExecConfig = config
	return nil
}

func hasCheckpointPreparation(k *kernel.Kernel) bool {
	return k.SaveRestoreExecConfig != nil ||
		k.HasCheckpointState(cudaCheckpointPathKey) ||
		k.HasCheckpointState(tpuTasksStateKey)
}

// PostResume undoes recorded checkpoint preparation and kills the sandbox if
// cleanup fails. It must run once per checkpoint and serialize with control API
// pause transitions.
func PostResume(k *kernel.Kernel) (err error) {
	if k.TaskSet().IsExiting() {
		// This can occur when kernel is saved with control.SaveOpts.Resume=false.
		// We can not invoke the save/restore binary on such a kernel.
		return nil
	}
	defer func() {
		if err != nil {
			err = fmt.Errorf("failed to undo checkpoint preparation: %w", err)
			log.Warningf("Killing the sandbox: %v", err)
			k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
		}
	}()
	if err := postResumeCuda(k, nil); err != nil {
		// Application code cannot safely run after CUDA resume fails.
		return err
	}
	if err := SaveRestoreExec(k, k.SaveRestoreExecConfig, SaveRestoreExecResume); err != nil {
		return fmt.Errorf("failed to wait for save/restore binary: %w", err)
	}
	if k.HasCheckpointState(tpuTasksStateKey) {
		return postResumeTPU(k)
	}
	return nil
}

// PostRestore finishes restoring the kernel. Tasks must be unpaused so that
// CUDA and application helpers can run.
func PostRestore(k *kernel.Kernel, timeline *timing.Timeline) error {
	if k.TaskSet().IsExiting() {
		// This can occur when kernel is saved with control.SaveOpts.Resume=false.
		// We can not invoke cuda-checkpoint on such a kernel.
		return nil
	}
	// Undo preSave in reverse order.
	if err := postRestoreCuda(k, timeline); err != nil {
		return err
	}

	if err := SaveRestoreExec(k, k.SaveRestoreExecConfig, SaveRestoreExecRestore); err != nil {
		return fmt.Errorf("failed to wait for save/restore binary: %w", err)
	}

	return postRestoreTPU(k)
}

// SaveRestoreExec creates a new process that executes the save/restore
// binary specified by config and waits for it to finish.
//
// The hook needs guest tasks to run before its timeout. If no hook is
// configured, this function returns without starting a process.
func SaveRestoreExec(k *kernel.Kernel, config *kernel.SaveRestoreExecConfig, mode SaveRestoreExecMode) error {
	if config == nil {
		return nil
	}

	leader := config.LeaderTask
	argv := config.Argv
	timeout := config.Timeout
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
		close(waitC)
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

// saveRestoreExecConfig resolves the hook and its leader for this checkpoint.
func saveRestoreExecConfig(k *kernel.Kernel, opts *controlapi.SaveRestoreExecOpts) (*kernel.SaveRestoreExecConfig, error) {
	if opts.Argv == "" {
		return nil, nil
	}
	leader, err := findContainerInitProcess(k, opts.ContainerID)
	if err != nil {
		return nil, err
	}
	return &kernel.SaveRestoreExecConfig{
		Argv:       strings.Split(opts.Argv, " "),
		Timeout:    opts.Timeout,
		LeaderTask: leader,
	}, nil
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
