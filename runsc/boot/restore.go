// Copyright 2023 The gVisor Authors.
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
	"errors"
	"fmt"
	"math/bits"
	"os"
	"slices"
	"strconv"
	"strings"
	time2 "time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/devutil"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/host"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/proc"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/socket/hostinet"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/time"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sentry/watchdog"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/timing"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot/pprof"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
	"gvisor.dev/gvisor/runsc/starttime"
	"gvisor.dev/gvisor/runsc/version"
)

const (
	// VersionKey is the key used to save runsc version in the save metadata and compare
	// it across checkpoint restore.
	VersionKey = "runsc_version"
	// ContainerCountKey is the key used to save number of containers in the save metadata.
	ContainerCountKey = "container_count"
	// ContainerSpecsKey is the key used to add and pop the container specs to the
	// metadata during save/restore.
	ContainerSpecsKey = "container_specs"

	// TSC snapshot metadata keys. These are written by the save side in
	// pkg/sentry/state and consumed by computeTSCOffset.
	//
	// The cycle is in the guest TSC domain, i.e. it is the TSC value the
	// application observed at save time, including any guest TSC offset
	// applied by the platform. This keeps the application TSC continuous
	// across repeated save/restore cycles.
	metadataTSCSnapshotCycleKey        = "gvisor_tsc_snapshot_cycle"
	metadataTSCSnapshotFrequencyKey    = "gvisor_tsc_snapshot_frequency"
	metadataTSCSnapshotRealtimeNsecKey = "gvisor_tsc_snapshot_realtime_nsec"

	// annotationCheckpointResume indicates whether the sandbox should continue running after the
	// checkpoint. Optional, defaults to false.
	annotationCheckpointResume = sentryapi.AnnotationCheckpointPrefix + "resume"

	// annotationCheckpointExcludeCommittedZeroPages indicates whether the checkpoint should exclude
	// committed zero pages. Optional, defaults to false.
	annotationCheckpointExcludeCommittedZeroPages = sentryapi.AnnotationCheckpointPrefix + "exclude-committed-zero-pages"

	// annotationCheckpointCudaCheckpointPath is the path to the cuda-checkpoint binary. It's required
	// if the workload has CUDA processes.
	annotationCheckpointCudaCheckpointPath = sentryapi.AnnotationCheckpointPrefix + "cuda-checkpoint-path"

	// annotationCheckpointCudaCheckpointSequential indicates whether cuda-checkpoint should be run
	// sequentially. Optional, defaults to false.
	annotationCheckpointCudaCheckpointSequential = sentryapi.AnnotationCheckpointPrefix + "cuda-checkpoint-sequential"

	// annotationCheckpointEnable indicates whether files under /proc/gvisor should be present in
	// the container to allow the workload to trigger a checkpoint.
	annotationCheckpointEnable = sentryapi.AnnotationCheckpointPrefix + "enable"

	// annotationSaveRestoreExecArgv is the argv to use for the save/restore exec
	// binary.
	annotationSaveRestoreExecArgv = sentryapi.AnnotationCheckpointPrefix + "save-restore-exec-argv"

	// annotationSaveRestoreExecTimeout is the timeout to use for the save/restore
	// exec binary.
	annotationSaveRestoreExecTimeout = sentryapi.AnnotationCheckpointPrefix + "save-restore-exec-timeout"

	networkKey = "network"

	// noRootContainerKey marks a checkpoint of a sandbox with no root container.
	noRootContainerKey = "no_root_container"

	// hostFSKey is the metadata key for the access to the host filesystem
	// that the seccomp filters of the checkpointed sandbox allow.
	hostFSKey = "host_fs"
)

// SaveAsync starts a goroutine to save the kernel. Implements kernel.Saver.
func (l *Loader) SaveAsync() (err error) {
	unlock, err := l.admitCheckpoint(true /* guest */)
	if err != nil {
		return err
	}
	lease := cleanup.Make(unlock)
	defer lease.Clean()
	l.mu.Lock()
	defer l.mu.Unlock()

	cu := cleanup.Make(func() {
		// Save failed, unblock the callers as the workload will resume.
		l.k.OnCheckpointAttempt(err)
	})
	defer cu.Clean()

	// Save either not configured or already done.
	if len(l.saveFDs) == 0 {
		return linuxerr.ENXIO
	}

	generation := l.containerGeneration
	o, err := saveOptsFromSpec(l.root.spec, l.saveFDs, l.saveCheckpointGofer)
	if err != nil {
		return err
	}
	// Admission serializes preparation and cleanup. Consume the one-shot
	// descriptors only when the worker is ready to initialize snapshot output.
	unlock = lease.Release()
	go func() {
		_ = l.saveWithAdmission(o, unlock, true /* guest */, generation)
	}()
	// The admitted worker publishes completion after the attempt and any
	// required post work.
	cu.Release()

	return nil
}

// saveOptsFromSpec returns the saveOpts based on annotations from the spec. `fds` are
// no longer needed and can be closed after this is called.
func saveOptsFromSpec(spec *specs.Spec, fds []*fd.FD, useCheckpointGofer bool) (*controlapi.SaveOpts, error) {
	// Convert the FDs to files which is required by the saveOpts.
	files := make([]*os.File, len(fds))
	cu := cleanup.Make(func() {
		for _, file := range files {
			if file != nil {
				file.Close()
			}
		}
	})
	defer cu.Clean()
	for i, fd := range fds {
		var err error
		files[i], err = fd.File()
		if err != nil {
			return nil, err
		}
	}

	comp, err := sentryapi.GetAnnotationCheckpointCompression(spec)
	if err != nil {
		return nil, err
	}

	saveOpts := &controlapi.SaveOpts{
		AppMFExcludeCommittedZeroPages: specutils.AnnotationToBool(spec, annotationCheckpointExcludeCommittedZeroPages),
		FilePayload: urpc.FilePayload{
			Files: files,
		},
		Metadata:                 comp.ToMetadata(),
		HavePagesFile:            len(files) > 1,
		Resume:                   specutils.AnnotationToBool(spec, annotationCheckpointResume),
		CudaCheckpointSequential: specutils.AnnotationToBool(spec, annotationCheckpointCudaCheckpointSequential),
	}
	if cudaPath, ok := spec.Annotations[annotationCheckpointCudaCheckpointPath]; ok {
		saveOpts.CudaCheckpointPath = cudaPath
	}
	if useCheckpointGofer {
		saveOpts.UseCheckpointGofer = true
		if comp == statefile.CompressionLevelNone {
			saveOpts.HavePagesFile = true
		}
	}

	if spec.Annotations[annotationSaveRestoreExecArgv] != "" {
		saveRestoreExecTimeout := controlapi.DefaultSaveRestoreExecTimeout
		if spec.Annotations[annotationSaveRestoreExecTimeout] != "" {
			saveRestoreExecTimeout, err = time2.ParseDuration(spec.Annotations[annotationSaveRestoreExecTimeout])
			if err != nil {
				return nil, fmt.Errorf("failed to parse save-restore-exec-timeout: %w", err)
			}
		}
		saveOpts.ExecOpts = controlapi.SaveRestoreExecOpts{
			Argv:    spec.Annotations[annotationSaveRestoreExecArgv],
			Timeout: saveRestoreExecTimeout,
		}
	}
	cu.Release()
	return saveOpts, nil
}

func newProcInternalData(conf *config.Config, spec *specs.Spec, containerName string) *proc.InternalData {
	data := &proc.InternalData{
		GVisorMarkerFile:    conf.GVisorMarkerFile,
		OverrideProcs:       procFiles(conf),
		SaveTriggerEnabled:  specutils.AnnotationToBool(spec, annotationCheckpointEnable),
		FSCheckpointEnabled: specutils.AnnotationToBool(spec, annotationFSCheckpointEnable),
		ContainerName:       containerName,
	}
	if spec.Process != nil {
		data.ContainerUID = auth.KUID(spec.Process.User.UID)
		data.ContainerGID = auth.KGID(spec.Process.User.GID)
	}
	return data
}

// restorer manages a restore session for a sandbox. It stores information about
// all containers and triggers the full sandbox restore after the last
// container is restored.
type restorer struct {
	mu sync.Mutex

	// totalContainers is the number of containers expected to be restored in
	// the sandbox. Sandbox restore can only happen, after all containers have
	// been restored.
	totalContainers int

	// containers is the list of containers restored so far.
	containers []*containerInfo

	// stateFile is a reader for the statefile.
	stateFile statefile.Reader

	// metadata is the metadata contained in the statefile.
	metadata map[string]string

	// timer is the timer for the restore process.
	// The `restorer` owns the timer and will end it when restore is complete.
	timer *timing.Timer

	// If background is true, pagesFile may continue to be read after
	// restorer.restore() returns.
	background bool

	// mainMF is the main MemoryFile of the sandbox.
	// It is created as soon as possible, and may be restored to as soon as
	// the first container is restored, which is earlier than when the sandbox's
	// kernel object is created.
	mainMF *pgalloc.MemoryFile

	// asyncMFLoader is used to load the MemoryFile pages. It handles the
	// asynchronous loading of the memory pages.
	asyncMFLoader *kernel.AsyncMFLoader

	// deviceFile is the required to start the platform.
	deviceFile *fd.FD

	// cm is the container manager that is used to restore the sandbox.
	cm *containerManager

	// checkpointedSpecs contains the map of container specs used during
	// checkpoint.
	checkpointedSpecs map[string]*specs.Spec

	// extractRootFsMode is true if we only want to extract the upper layer of
	// a rootfs overlay.
	extractRootFsMode bool

	// rootFsOutputTar is the file to write the rootfs upper layer tar archive to.
	rootFsOutputTar *os.File
}

// restoreSubcontainer restores a subcontainer.
// It returns whether this started the kernel.
func (r *restorer) restoreSubcontainer(spec *specs.Spec, conf *config.Config, l *Loader, cid string, stdioFDs, goferFDs, goferFilestoreFDs []*fd.FD, devGoferFD *fd.FD, goferMountConfs []specutils.GoferMountConf) (bool, error) {
	containerName := r.registerContainer(l, spec, cid)
	info := &containerInfo{
		cid:               cid,
		containerName:     containerName,
		conf:              conf,
		spec:              spec,
		stdioFDs:          stdioFDs,
		goferFDs:          goferFDs,
		devGoferFD:        devGoferFD,
		goferFilestoreFDs: goferFilestoreFDs,
		goferMountConfs:   goferMountConfs,
	}
	return r.restoreContainerInfo(l, info)
}

// registerContainer registers container cid. A container without a name gets
// the lowest unnamed container name in the checkpoint that is not yet taken.
//
// +checklocksexclude:l.mu
func (r *restorer) registerContainer(l *Loader, spec *specs.Spec, cid string) string {
	l.mu.Lock()
	defer l.mu.Unlock()

	if specutils.ContainerName(spec) != "" {
		return l.registerContainerLocked(spec, cid)
	}
	var free []int
	for name := range r.checkpointedSpecs {
		if n, ok := unnamedContainerNumber(name); ok {
			if _, taken := l.containerIDs[name]; !taken {
				free = append(free, n)
			}
		}
	}
	if len(free) == 0 {
		return l.registerContainerLocked(spec, cid)
	}
	containerName := unnamedContainerPrefix + strconv.Itoa(slices.Min(free))
	l.registerContainerNameLocked(spec, cid, containerName)
	return containerName
}

// restoreContainerInfo restores a container.
// It returns whether this started the kernel.
func (r *restorer) restoreContainerInfo(l *Loader, info *containerInfo) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, container := range r.containers {
		if container.containerName == info.containerName {
			return false, fmt.Errorf("container %q already restored", info.containerName)
		}
		if container.cid == info.cid {
			return false, fmt.Errorf("container CID %q already belongs to container %q", info.cid, container.containerName)
		}
	}

	r.containers = append(r.containers, info)

	if log.IsLogging(log.Debug) {
		for i, fd := range info.stdioFDs {
			log.Debugf("Restore app FD: %d host FD: %d", i, fd.FD())
		}
	}
	log.Infof("Restored container %d of %d", len(r.containers), r.totalContainers)
	r.timer.Reached(fmt.Sprintf("restore cont %d/%d", len(r.containers), r.totalContainers))

	// Non-container-specific restore work:

	if len(r.containers) == r.totalContainers {
		// Trigger the restore if this is the last container.
		if err := r.restore(l); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

type restoreMounts struct {
	fdmap             map[checkpoint.ResourceID]int
	mfmap             map[checkpoint.ResourceID]*pgalloc.MemoryFile
	sharedMfs         map[string]bool
	fsCheckpointedMfs map[checkpoint.ResourceID]struct{}
}

func (r *restoreMounts) String() string {
	return fmt.Sprintf("fdmap: %#v, mfmap: %v, fsCheckpointedMfs: %v", r.fdmap, r.mfmap, r.fsCheckpointedMfs)
}

func (r *restorer) restore(l *Loader) error {
	log.Infof("Starting to restore %d containers", len(r.containers))

	// Validate the container specs to ensure they did not meaningfully change
	// between checkpoint and restore.
	if err := specutils.RestoreValidateSpec(r.checkpointedSpecs, l.GetContainerSpecs(), l.root.conf); err != nil {
		return fmt.Errorf("failed to handle restore spec validation: %w", err)
	}
	if l.root.conf.Network != config.NetworkSandbox && l.root.conf.Network != config.NetworkNone && l.root.conf.Network != config.NetworkHost {
		return fmt.Errorf("checkpoint not supported when using %s networking", l.root.conf.Network)
	}
	// Checkpoints without the network key predate hostinet support.
	savedNetwork, ok := r.metadata[networkKey]
	if !ok {
		savedNetwork = config.NetworkSandbox.String()
	}
	savedHost := savedNetwork == config.NetworkHost.String()
	if restoreHost := l.root.conf.Network == config.NetworkHost; savedHost != restoreHost {
		return fmt.Errorf("checkpoint created with %s networking cannot be restored with %s networking", savedNetwork, l.root.conf.Network)
	}
	hostFS, err := l.restoreHostFSAccess(r.containers, r.metadata)
	if err != nil {
		return err
	}
	r.timer.Reached("specs validated")

	tscOffset, willJumpBackwards := r.computeTSCOffset()
	p, err := createPlatform(l.root.conf, l.root.applicationCores, r.deviceFile, l.sandboxID, r.timer, &l.pinRing, tscOffset)
	if err != nil {
		return fmt.Errorf("creating platform: %v", err)
	}
	if _, ok := p.(platform.TSCAdjustablePlatform); !ok && willJumpBackwards {
		log.Warningf("Platform %q does not support TSC offsetting; host TSC is behind snapshot base cycle, timestamps will go backwards", l.root.conf.Platform)
	}

	// Calibrating the clocks takes two samples. Take the first sample now,
	// so that the second sample, which the kernel takes when it starts to
	// use the clocks once loaded, completes the calibration. This lets the
	// application read the time through the VDSO, without system calls, as
	// soon as it resumes, rather than up to ApproxUpdateInterval later.
	//
	// The platform is created first, as it can change the TSC domain.
	clocks := time.NewCalibratedClocks(shouldEnableClockMonotonicRaw(l.root.spec, l.root.conf))
	clocks.Update(false)

	// Start the old watchdog before replacing it with a new one below.
	l.watchdog.Start()

	l.eventMu.Lock()
	eventsCu := cleanup.Make(l.eventMu.Unlock)
	defer eventsCu.Clean()

	// Monitors attached to the replaced kernel must not identify restored tasks.
	l.mu.Lock()
	for _, proc := range l.processes {
		proc.goferMonitorID = 0
	}
	l.mu.Unlock()

	// Release the kernel and replace it with a new one that will be restored into.
	var oldNvidiaDriverVersion nvconf.DriverVersion
	if l.k != nil {
		oldNvidiaDriverVersion = l.k.NvidiaDriverVersion
		l.k.Release()
	}
	l.k = &kernel.Kernel{
		Platform: p,
	}
	l.pauseMu.Lock()
	l.operatorPauses = nil
	l.notifyPauseChangedLocked()
	l.pauseMu.Unlock()
	l.k.SetMemoryFile(r.mainMF)

	if l.root.conf.ProfileEnable {
		// pprof.Initialize opens /proc/self/maps, so has to be called before
		// installing seccomp filters.
		pprof.Initialize()
	}

	if l.root.conf.Network == config.NetworkHost {
		ports := hostinet.ReadPortRange()
		l.hostinetPortRange = &ports
		devFile, err := os.Open("/proc/net/dev")
		if err != nil {
			log.Warningf("Failed to open /proc/net/dev during restore: %v", err)
		} else {
			l.hostinetNetDevFile = devFile
		}
		snmpFile, err := os.Open("/proc/net/snmp")
		if err != nil {
			log.Warningf("Failed to open /proc/net/snmp during restore: %v", err)
		} else {
			l.hostinetNetSNMPFile = snmpFile
		}
		defer func() {
			l.hostinetPortRange = nil
			if l.hostinetNetDevFile != nil {
				l.hostinetNetDevFile.Close()
				l.hostinetNetDevFile = nil
			}
			if l.hostinetNetSNMPFile != nil {
				l.hostinetNetSNMPFile.Close()
				l.hostinetNetSNMPFile = nil
			}
		}()
	}

	if err := l.pinRing.Finalize(); err != nil {
		log.Warningf("PERF: Cannot pin files to the pin ring: %v. This slows down gVisor sandbox teardown.", err)
	}

	// Seccomp filters have to be applied before vfs restore and before parsing
	// the state file. Hold l.mu across filter installation and recording
	// l.hostFS, matching Loader.run.
	l.mu.Lock()
	cu := cleanup.Make(func() {
		l.mu.Unlock()
	})
	defer cu.Clean()
	if err := l.installSeccompFilters(hostFS); err != nil {
		return err
	}
	l.hostFS = hostFS

	restoreMnts := restoreMounts{
		fdmap:             make(map[checkpoint.ResourceID]int),
		mfmap:             make(map[checkpoint.ResourceID]*pgalloc.MemoryFile),
		sharedMfs:         make(map[string]bool),
		fsCheckpointedMfs: make(map[checkpoint.ResourceID]struct{}),
	}
	cleanMnts := cleanup.Make(func() {
		cleanedMFs := make(map[*pgalloc.MemoryFile]struct{})
		for _, mf := range restoreMnts.mfmap {
			if _, ok := cleanedMFs[mf]; !ok {
				cleanedMFs[mf] = struct{}{}
				if !mf.IsAsyncLoading() {
					mf.Destroy()
				}
			}
		}
		borrowedFDs := make(map[int]struct{})
		for _, cont := range r.containers {
			for _, customFD := range cont.passFDs {
				borrowedFDs[customFD.host.FD()] = struct{}{}
			}
		}
		closedFDs := make(map[int]struct{})
		for _, rawFD := range restoreMnts.fdmap {
			if _, borrowed := borrowedFDs[rawFD]; !borrowed {
				if _, closed := closedFDs[rawFD]; !closed {
					closedFDs[rawFD] = struct{}{}
					_ = unix.Close(rawFD)
				}
			}
		}
	})
	defer cleanMnts.Clean()

	for _, cont := range r.containers {
		// The sandbox has no filesystem or stdios to restore.
		if l.noRootContainer.enabled && cont.cid == l.root.cid {
			continue
		}
		// TODO(b/298078576): Need to process hints here probably
		mntr := l.newContainerMounter(cont)
		if err = mntr.configureRestore(&restoreMnts); err != nil {
			return fmt.Errorf("configuring filesystem restore: %v", err)
		}

		for i, fd := range cont.stdioFDs {
			key := host.MakeResourceID(cont.containerName, i)
			restoreMnts.fdmap[key] = fd.Release()
		}
		for _, customFD := range cont.passFDs {
			key := host.MakeResourceID(cont.containerName, customFD.guest)
			restoreMnts.fdmap[key] = customFD.host.FD()
		}
	}

	log.Debugf("Restore using mounts: %v", &restoreMnts)
	ctx := l.k.SupervisorContext()
	ctxValues := map[any]any{
		vfs.CtxRestoreFilesystemFDMap:     restoreMnts.fdmap,
		pgalloc.CtxMemoryFileMap:          restoreMnts.mfmap,
		devutil.CtxDevGoferClientProvider: l.k,
	}
	ctx = context.WithValues(ctx, ctxValues)
	if l.fsRestore != nil {
		ctx = kernel.WithFSRestore(ctx, restoreMnts.fsCheckpointedMfs)
	}

	if r.asyncMFLoader != nil {
		// Now that private memory files are known, kick off their loading in the
		// background goroutine.
		r.asyncMFLoader.KickoffPrivate(ctx, restoreMnts.mfmap)
	}
	cleanMnts.Release()

	ctx, err = r.prepareNvproxyRestoreContextLocked(ctx, l)
	if err != nil {
		return err
	}
	ctx, err = r.prepareTPURestoreContextLocked(ctx, l)
	if err != nil {
		return err
	}

	// Load the state.
	r.timer.Reached("loading kernel")
	if r.extractRootFsMode {
		if err := l.k.ExtractRootfsUpperLayer(ctx, r.stateFile, r.asyncMFLoader, nil, clocks, r.rootFsOutputTar); err != nil {
			return fmt.Errorf("failed to extract rootfs upper layer: %w", err)
		}
		r.timer.Reached("rootfs upper layer extracted")
		return nil
	}
	if err := l.k.LoadFrom(ctx, r.stateFile, r.asyncMFLoader, nil, l, clocks, &vfs.CompleteRestoreOptions{}, r.timer.Fork("kernel load")); err != nil {
		return fmt.Errorf("failed to load kernel: %w", err)
	}
	// Stop the restore if a hash does not cover all of the statefile data.
	if err := r.stateFile.Verify(); err != nil {
		return fmt.Errorf("statefile integrity check failed: %w", err)
	}
	r.timer.Reached("kernel loaded")
	if oldNvidiaDriverVersion.Major() > 0 && !l.k.NvidiaDriverVersion.Equals(oldNvidiaDriverVersion) {
		return fmt.Errorf("nvidia driver version changed during restore: was %v, now %v", oldNvidiaDriverVersion, l.k.NvidiaDriverVersion)
	}

	if r.asyncMFLoader != nil {
		if r.background {
			if err := r.asyncMFLoader.WaitMetadata(); err != nil {
				return err
			}
			r.timer.Reached("MF metadata loaded")
			// The kernel is restored; load the remaining pages at full speed.
			r.asyncMFLoader.Unthrottle()
		} else {
			if err := r.asyncMFLoader.Wait(); err != nil {
				return err
			}
			r.timer.Reached("MFs loaded")
		}
	}

	// Since we have a new kernel we also must make a new watchdog.
	dogOpts := watchdog.DefaultOpts
	if err := dogOpts.TaskTimeoutAction.Set(l.root.conf.WatchdogAction); err != nil {
		return fmt.Errorf("setting watchdog action: %w", err)
	}
	dogOpts.StartupTimeout = 3 * time2.Minute // Give extra time for all containers to restore.
	dog := watchdog.New(l.k, dogOpts)

	// Change the loader fields to reflect the changes made when restoring.
	l.watchdog.Stop()
	l.watchdog = dog
	l.root.procArgs = kernel.CreateProcessArgs{}
	l.sandboxID = l.root.cid

	if err := l.k.ValidateContainerMapping(l.containerIDs); err != nil {
		return err
	}

	// Update all tasks in the system with:
	// 1. their respective new container IDs.
	// 2. the new hostname and domainname.
	visitedUTS := make(map[*kernel.UTSNamespace]struct{})
	for _, task := range l.k.TaskSet().Root.Tasks() {
		oldCid := task.ContainerID()
		name := l.k.ContainerName(oldCid)
		newCid, ok := l.containerIDs[name]
		if !ok {
			return fmt.Errorf("unable to remap task with CID %q (name: %q). Available names: %v", task.ContainerID(), name, l.containerIDs)
		}
		task.RestoreContainerID(newCid)

		if utsns := task.UTSNamespace(); utsns != nil {
			if _, ok := visitedUTS[utsns]; !ok {
				visitedUTS[utsns] = struct{}{}
				utsns.RestoreSpecValues(l.root.spec.Hostname, l.root.spec.Domainname)
			}
		}
	}

	// Rebuild `processes` map with containers' root process from the restored kernel.
	specsByCID := make(map[string]*specs.Spec, len(l.containerIDs))
	for name, cid := range l.containerIDs {
		specsByCID[cid] = l.containerSpecs[name]
	}
	for _, tg := range l.k.RootPIDNamespace().ThreadGroups() {
		// Find all container init processes. A process with no parent is not
		// enough: in a sandbox with no root container, orphans have none.
		if tg.IsContainerInit() {
			cid := tg.Leader().ContainerID()
			proc := l.processes[execID{cid: cid}]
			if proc == nil {
				return fmt.Errorf("unable to find container root process with CID %q, processes: %v", cid, l.processes)
			}
			proc.tg = tg
			l.restoreNamespacePathsLocked(proc, specsByCID[cid], cid == l.root.cid)
		}
	}

	// Kill all processes that have been exec'd since they cannot be properly
	// restored -- the caller is no longer connected.
	log.Debugf("Killing any exec session that existed previously")
	for _, tg := range l.k.RootPIDNamespace().ThreadGroups() {
		if tg.Leader().Origin == kernel.OriginExec {
			log.Infof("Killing exec'd process, PID: %d", tg.ID())
			if err := l.k.SendExternalSignalThreadGroup(tg, &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
				log.Warningf("Failed to kill exec process after restore: %v", err)
			}
		}
	}

	if err := l.k.RestoreContainerMapping(l.containerIDs); err != nil {
		return err
	}
	for cid, spec := range specsByCID {
		if spec != nil && spec.Process != nil {
			l.k.SetContainerEnv(cid, spec.Process.Env)
		}
	}
	l.k.SetSaver(l)
	l.createNvproxyDeviceFilesAfterRestore(ctx)

	// Refresh the control server with the newly created kernel.
	l.ctrl.refreshHandlers()

	// Reserve post-restore before workloads can request another checkpoint.
	// Callbacks may read Event while this read lease pins the restored kernel.
	l.checkpointMu.Lock()
	phase := l.newCheckpointPost()
	l.eventMu.DowngradeLock()
	eventsCu.Release()
	postGuards := cleanup.Make(func() { l.checkpointMu.Unlock(); l.eventMu.RUnlock() })
	defer postGuards.Clean()
	cu.Clean()

	l.lifecycleCPUs.releaseForRestore()
	r.timer.Reached("Starting sandbox")
	if err := r.cm.onStart(); err != nil {
		l.finishCheckpointPost(phase, err)
		return fmt.Errorf("restorer.readyToStart callback failed: %w", err)
	}

	r.stateFile.Close()

	// Transfer ownership of the `timer` to a new goroutine.
	// This is because `timer.Log` blocks until all timed tasks are finished,
	// but some restore tasks may still run in the background, and we don't
	// want to block this function until they finish.
	postRestoreTimeline := r.timer.Fork("postRestore")
	go r.postRestore(l.k, postRestoreTimeline, r.timer, phase, postGuards.Release())
	r.timer = nil

	return nil
}

// restoreNamespacePathsLocked lets containers started after restore join the
// namespaces of the restored container proc by path.
//
// +checklocks:l.mu
func (l *Loader) restoreNamespacePathsLocked(proc *execProcess, spec *specs.Spec, isRoot bool) {
	if ns, ok := specutils.GetNS(specs.PIDNamespace, spec); ok && !isRoot && proc.pidns == nil {
		proc.pidnsPath = ns.Path
		proc.pidns = proc.tg.PIDNamespace()
		proc.pidns.IncRef()
	}
	if ns, ok := specutils.GetNS(specs.CgroupNamespace, spec); ok {
		proc.cgroupnsPath = ns.Path
	}
}

func (r *restorer) postRestore(k *kernel.Kernel, timeline *timing.Timeline, timer *timing.Timer, phase *checkpointPost, unlock func()) (resultErr error) {
	defer timer.Log()
	defer timeline.End()
	timeline.Reached("scheduled")
	l := r.cm.l
	workDone := make(chan struct{})
	defer func() {
		select {
		case <-workDone:
			l.finishCheckpointPost(phase, resultErr)
			unlock()
		default:
			go func() { <-workDone; l.finishCheckpointPost(phase, resultErr); unlock() }()
		}
	}()

	fail := func(err error) {
		resultErr = err
		close(phase.cancel)
		r.cm.onRestoreFailed(err)
		log.Warningf("Killing the sandbox after restore failed: %v", err)
		k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
		r.cm.l.stopIfKilled()
	}
	// PostRestore may wait for an application hook. Observe page loading
	// independently so its failures are reported immediately.
	// Both workers must be able to finish sending after a failure returns.
	postRestoreResult := make(chan error, 1)
	pageLoadResult := make(chan error, 1)
	work := timeline.Fork("work")
	go func() {
		defer close(workDone)
		defer work.End()
		workPlan := control.PreparePostWork(k)
		finish, ok := l.beginCheckpointPost(phase, workPlan.NeedsRunning())
		if !ok {
			postRestoreResult <- fmt.Errorf("post-restore canceled")
			return
		}
		defer finish()
		postRestoreResult <- control.PostRestoreWithWork(k, work, workPlan)
	}()
	if r.asyncMFLoader == nil {
		pageLoadResult <- nil
	} else {
		go func() {
			pageLoadResult <- r.asyncMFLoader.Wait()
		}()
	}

	var postRestoreErr error
	select {
	case postRestoreErr = <-postRestoreResult:
	case err := <-pageLoadResult:
		if err != nil {
			fail(fmt.Errorf("async MemoryFile loading failed: %w", err))
			return resultErr
		}
		pageLoadResult = nil
		postRestoreErr = <-postRestoreResult
	}
	if postRestoreErr != nil {
		fail(fmt.Errorf("post restore work failed: %w", postRestoreErr))
		return resultErr
	}
	timeline.Reached("post restore done")
	// The saved count predates checkpoint completion. Increment it only
	// after post-restore work succeeds.
	k.IncCheckpointGenOnRestore()

	if pageLoadResult != nil {
		if err := <-pageLoadResult; err != nil {
			fail(fmt.Errorf("async MemoryFile loading failed: %w", err))
			return resultErr
		}
	}

	var s sentryapi.Savings
	if err := r.calculateCPUSavings(&s); err != nil {
		log.Warningf("Failed to calculate CPU savings: %v", err)
	}
	if err := r.calculateWallTimeSavings(&s); err != nil {
		log.Warningf("Failed to calculate walltime savings: %v", err)
	}

	r.cm.onRestoreDone(s)
	timeline.Reached("kernel notified")
	log.Infof("Restore successful")
	return nil
}

// Calculate the CPU time saved for restore.
func (r *restorer) calculateCPUSavings(s *sentryapi.Savings) error {
	t, err := state.CPUTime()
	if err != nil {
		return fmt.Errorf("failed to get CPU time usage for restore, err: %w", err)
	}
	savedTimeStr, ok := r.metadata[state.GvisorCPUUsageKey]
	if !ok {
		return fmt.Errorf("failed to retrieve CPU time usage from the metadata")
	}
	savedTime, err := time2.ParseDuration(savedTimeStr)
	if err != nil {
		return fmt.Errorf("cpu time usage in metadata %v is invalid, err: %w", savedTimeStr, err)
	}

	s.CPUTimeSaved = savedTime - t
	log.Infof("CPU time saved with restore: %v ms, restore CPU time: %v ms", s.CPUTimeSaved.Milliseconds(), t.Milliseconds())
	return nil
}

// Calculate the walltime saved for restore.
func (r *restorer) calculateWallTimeSavings(s *sentryapi.Savings) error {
	savedWtStr, ok := r.metadata[state.GvisorWallTimeKey]
	if !ok {
		return fmt.Errorf("failed to retrieve walltime from the metadata")
	}
	savedWt, err := time2.ParseDuration(savedWtStr)
	if err != nil {
		return fmt.Errorf("walltime in metadata %v is invalid, err: %w", savedWtStr, err)
	}

	wt := time2.Since(starttime.Get())
	s.WallTimeSaved = savedWt - wt
	log.Infof("Walltime saved with restore: %v ms, restore walltime: %v ms", s.WallTimeSaved.Milliseconds(), wt.Milliseconds())
	return nil
}

// computeTSCOffset returns the guest TSC offset to apply on restore, and whether
// timestamps will go backwards if the offset is not applied (i.e. host TSC is
// behind the snapshot base cycle).
//
// If the snapshot captured TSC timekeeping parameters and host timekeeping
// parameters are available, the offset is computed based on elapsed real
// time and host TSC cycle delta.
func (r *restorer) computeTSCOffset() (uint64, bool) {
	cycleStr, ok := r.metadata[metadataTSCSnapshotCycleKey]
	if !ok {
		return 0, false
	}
	freqStr, ok := r.metadata[metadataTSCSnapshotFrequencyKey]
	if !ok {
		return 0, false
	}
	realtimeStr, ok := r.metadata[metadataTSCSnapshotRealtimeNsecKey]
	if !ok {
		return 0, false
	}

	baseCycle, err := strconv.ParseUint(cycleStr, 10, 64)
	if err != nil {
		log.Warningf("Failed to parse snapshot TSC cycle %q: %v", cycleStr, err)
		return 0, false
	}
	baseFreq, err := strconv.ParseUint(freqStr, 10, 64)
	if err != nil {
		log.Warningf("Failed to parse snapshot TSC frequency %q: %v", freqStr, err)
		return 0, false
	}
	baseRealtime, err := strconv.ParseUint(realtimeStr, 10, 64)
	if err != nil {
		log.Warningf("Failed to parse snapshot TSC realtime %q: %v", realtimeStr, err)
		return 0, false
	}

	curCycle, curRealtime, ok := hostTSCRealtime()
	if !ok {
		return 0, false
	}

	offset, ok := tscOffsetFromSnapshot(baseCycle, baseFreq, baseRealtime, curCycle, curRealtime)
	if !ok {
		return 0, false
	}
	log.Infof("Computed snapshot TSC offset: %d", offset)
	return offset, curCycle < baseCycle
}

// tscOffsetFromSnapshot returns the guest TSC offset that places the guest TSC
// at baseCycle plus the cycles elapsed at baseFreq since baseRealtime, given
// that the host TSC reads curCycle at curRealtime. It returns false if the
// elapsed cycle count does not fit in 64 bits.
func tscOffsetFromSnapshot(baseCycle, baseFreq, baseRealtime, curCycle, curRealtime uint64) (uint64, bool) {
	const nsPerSec = 1_000_000_000
	deltaNs := int64(curRealtime) - int64(baseRealtime)
	if deltaNs < 0 {
		log.Warningf("Realtime clock (%d ns) is behind the snapshot realtime (%d ns), assuming no time passed", curRealtime, baseRealtime)
		deltaNs = 0
	}
	// deltaNs * baseFreq overflows 64 bits after only a few seconds, so
	// compute it with a 128-bit intermediate.
	hi, lo := bits.Mul64(uint64(deltaNs), baseFreq)
	if hi >= nsPerSec {
		log.Warningf("Elapsed TSC cycles overflow: %d ns at %d Hz", deltaNs, baseFreq)
		return 0, false
	}
	deltaCycles, _ := bits.Div64(hi, lo, nsPerSec)
	oldMachineCycles := baseCycle + deltaCycles
	return oldMachineCycles - curCycle, true
}

func (l *Loader) save(o *controlapi.SaveOpts) error {
	unlock, err := l.admitCheckpoint(false /* guest */)
	if err != nil {
		o.FilePayload.Close()
		return err
	}
	return l.saveWithAdmission(o, unlock, false /* guest */, l.currentContainerGeneration())
}

func (l *Loader) saveWithAdmission(o *controlapi.SaveOpts, unlock func(), guest bool, generation uint64) (err error) {
	defer o.FilePayload.Close()
	handedOff := false
	defer func() {
		if !handedOff {
			// Close duplicated request descriptors before publishing completion.
			o.FilePayload.Close()
			l.k.OnCheckpointAttempt(err)
			if len(o.SplitFSCheckpointPaths) > 0 {
				l.k.SignalAllFSSaveWaiters(err)
			}
			unlock()
		}
	}()
	saveOpts, openOutputs, err := control.PrepareStateSaveOpts(o)
	if err != nil {
		return sentryapi.RejectCheckpointBeforeWrite(err)
	}
	closeOutputs := func(started bool) {
		if !started {
			if closeErr := saveOpts.AbortBeforeWrite(); closeErr != nil {
				log.Warningf("Aborting rejected checkpoint outputs: %v", closeErr)
			}
		} else {
			saveOpts.Close()
		}
		o.FilePayload.Close()
	}
	var beforeWrite func()
	if guest {
		beforeWrite = func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			for _, descriptor := range l.saveFDs {
				_ = descriptor.Close()
			}
			l.saveFDs = nil
		}
	}
	handedOff = true
	return l.saveWithOptsAdmitted(saveOpts, &o.ExecOpts, unlock, checkpointOutputSetup{generation: generation, beforeOpen: beforeWrite, open: openOutputs, close: closeOutputs})
}

// admitCheckpoint never waits on a kernel lease from a guest task that a
// concurrent restore may be trying to quiesce. Busy rejection consumes no FDs
// and publishes no completion for the accepted attempt.
func (l *Loader) admitCheckpoint(guest bool) (func(), error) {
	if guest {
		if !l.eventMu.TryRLock() {
			return nil, linuxerr.EBUSY
		}
	} else {
		l.eventMu.RLock()
	}
	if !l.checkpointMu.TryLock() {
		l.eventMu.RUnlock()
		if guest {
			return nil, linuxerr.EBUSY
		}
		return nil, sentryapi.ErrCheckpointBusy
	}
	return func() { l.checkpointMu.Unlock(); l.eventMu.RUnlock() }, nil
}

// saveWithOpts saves the kernel with the given options.
func (l *Loader) saveWithOpts(saveOpts *state.SaveOpts, execOpts *controlapi.SaveRestoreExecOpts) error {
	unlock, err := l.admitCheckpoint(false /* guest */)
	if err != nil {
		return err
	}
	return l.saveWithOptsAdmitted(saveOpts, execOpts, unlock, checkpointOutputSetup{generation: l.currentContainerGeneration()})
}

// +checklocksexclude:l.mu
func (l *Loader) currentContainerGeneration() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.containerGeneration
}

type checkpointOutputSetup struct {
	generation uint64
	beforeOpen func()
	open       func() error
	close      func(bool)
}

func (l *Loader) saveWithOptsAdmitted(saveOpts *state.SaveOpts, execOpts *controlapi.SaveRestoreExecOpts, unlock func(), outputs checkpointOutputSetup) (err error) {
	guards := cleanup.Make(unlock)
	defer guards.Clean()

	prepared := false
	var phase *checkpointPost
	hasFSSave := saveOpts.FSSaveOpts != nil
	defer func() {
		if hasFSSave {
			l.k.SignalAllFSSaveWaiters(err)
		}
		if prepared && (saveOpts.Resume || err != nil) {
			// Transfer the attempt before another save can change its hooks.
			unlock := guards.Release()
			resultErr := err
			go func() {
				defer unlock()
				l.postResumeLocked(phase, resultErr) // +checklocksforce: attempt transferred above.
			}()
		} else {
			l.k.OnCheckpointAttempt(err)
			if phase != nil {
				// Checkpoint completion retains preparation errors; consuming
				// an operator stop still succeeded.
				l.finishCheckpointPost(phase, nil)
			}
		}
	}()
	started := false
	// Registered after completion handling, so outputs are closed before a
	// waiter is notified or the admission lease is released/transferred.
	defer func() {
		if outputs.close != nil {
			outputs.close(started)
		}
	}()
	defer func() {
		if err != nil && !started {
			err = sentryapi.RejectCheckpointBeforeWrite(err)
		}
	}()

	l.mu.Lock()
	if l.containerGeneration != outputs.generation {
		l.mu.Unlock()
		return sentryapi.ErrCheckpointMembershipChanged
	}
	type participant struct {
		cid     string
		process *execProcess
		tg      *kernel.ThreadGroup
	}
	participants := make(map[string]participant, len(l.containerSpecs))
	for name := range l.containerSpecs {
		cid := l.containerIDs[name]
		process := l.processes[execID{cid: cid}]
		previous := participant{cid: cid, process: process}
		if process != nil {
			previous.tg = process.tg
		}
		participants[name] = previous
	}
	l.mu.Unlock()
	membershipChanged := func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.containerGeneration != outputs.generation || len(l.containerSpecs) != len(participants) {
			return true
		}
		for name := range l.containerSpecs {
			cid := l.containerIDs[name]
			process := l.processes[execID{cid: cid}]
			if previous, ok := participants[name]; !ok || previous.cid != cid || previous.process != process || (process != nil && previous.tg != process.tg) {
				return true
			}
		}
		return false
	}
	hostFS, err := l.hostFSAccessForSave()
	if err != nil {
		return err
	}

	// Publish before helpers can suspend an operator stop. A concurrent
	// Resume must observe this already accepted attempt.
	phase = l.newCheckpointPost()
	// Helpers may wait or be canceled by destroy. They do not hold the
	// snapshot/lifecycle mutex; participants are revalidated before serialization.
	prepErr := l.prepareSave(saveOpts, execOpts)
	// PreSave unwinds its own successful phases on error.
	prepared = prepErr == nil
	l.saveMu.Lock()
	defer l.saveMu.Unlock()
	if membershipChanged() {
		if prepErr == nil {
			return sentryapi.ErrCheckpointMembershipChanged
		}
		return errors.Join(sentryapi.ErrCheckpointMembershipChanged, prepErr)
	}
	if prepErr != nil {
		return prepErr
	}
	containerSpecs := l.GetContainerSpecs()
	if saveOpts.Metadata == nil {
		saveOpts.Metadata = make(map[string]string)
	}
	saveOpts.Metadata[ContainerCountKey] = strconv.Itoa(len(containerSpecs))

	// Save runsc version.
	saveOpts.Metadata[VersionKey] = version.Version()

	saveOpts.Metadata[networkKey] = l.root.conf.Network.String()
	if l.noRootContainer.enabled {
		saveOpts.Metadata[noRootContainerKey] = "true"
	}
	saveOpts.Metadata[hostFSKey] = hostFS.String()

	// Save the sandbox's CPU features.
	saveOpts.Metadata[sentryapi.CPUFeaturesKey] = strings.Join(l.k.FeatureSet().FeatureNames(), ",")

	// Save container specs.
	specsStr, err := specutils.ConvertSpecsToString(containerSpecs)
	if err != nil {
		return err
	}
	saveOpts.Metadata[ContainerSpecsKey] = specsStr

	// Save start time of the runsc process.
	saveOpts.StartTime = starttime.Get()

	if err := l.setNvproxyDeviceRemapMetadata(saveOpts); err != nil {
		return err
	}
	if err := l.setTPUDeviceRemapMetadata(saveOpts); err != nil {
		return err
	}

	if err := statefile.ValidateMetadataKeys(saveOpts.Metadata); err != nil {
		return err
	}
	// Accepted one-shot I/O starts after cohort validation. Remote output
	// setup may block; retain admission but allow stats and teardown to progress.
	if outputs.beforeOpen != nil {
		outputs.beforeOpen()
	}
	if outputs.open != nil {
		openErr := l.openCheckpointOutputs(outputs.open)
		if membershipChanged() {
			return errors.Join(sentryapi.ErrCheckpointMembershipChanged, openErr)
		}
		if openErr != nil {
			return openErr
		}
	}
	started = true
	defer l.stopIfKilled()
	return saveOpts.Save(l.k.SupervisorContext(), l.k, l.watchdog)
}

// openCheckpointOutputs releases the lifecycle guard during remote setup.
// Admission remains held, and the cohort must be revalidated before writing.
//
// +checklocks:l.saveMu
func (l *Loader) openCheckpointOutputs(open func() error) error {
	l.saveMu.Unlock()
	defer l.saveMu.Lock()
	return open()
}

// operatorPause owns one explicit RPC stop, even while preparation temporarily
// suspends it. A concurrent Resume consumes that lease instead of another stop.
type operatorPause struct {
	active, suspended bool
}

type checkpointPost struct {
	done, cancel chan struct{}
	// err is published by closing done.
	err error
}

// +checklocks:l.pauseMu
func (l *Loader) pauseChangedLocked() chan struct{} {
	if l.pauseChanged == nil {
		l.pauseChanged = make(chan struct{})
	}
	return l.pauseChanged
}

// +checklocks:l.pauseMu
func (l *Loader) notifyPauseChangedLocked() {
	if l.pauseChanged != nil {
		close(l.pauseChanged)
	}
	l.pauseChanged = make(chan struct{})
}

func (l *Loader) newCheckpointPost() *checkpointPost {
	l.pauseMu.Lock()
	defer l.pauseMu.Unlock()
	phase := &checkpointPost{done: make(chan struct{}), cancel: make(chan struct{})}
	l.pendingPost = phase
	return phase
}

func (l *Loader) finishCheckpointPost(phase *checkpointPost, err error) {
	l.pauseMu.Lock()
	defer l.pauseMu.Unlock()
	phase.err = err
	if l.pendingPost == phase {
		l.pendingPost = nil
	}
	close(phase.done)
}

func (l *Loader) beginCheckpointPost(phase *checkpointPost, needsRunning bool) (func(), bool) {
	if !needsRunning {
		return func() {}, true
	}
	l.pauseMu.Lock()
	defer l.pauseMu.Unlock()
	for len(l.operatorPauses) != 0 {
		changed := l.pauseChangedLocked()
		l.pauseMu.Unlock()
		select {
		case <-changed:
		case <-phase.cancel:
			l.pauseMu.Lock()
			return nil, false
		}
		l.pauseMu.Lock()
	}
	select {
	case <-phase.cancel:
		return nil, false
	default:
		l.checkpointHelpersActive = true
		return l.finishCheckpointHelpers, true
	}
}

func (l *Loader) finishCheckpointHelpers() {
	l.pauseMu.Lock()
	l.checkpointHelpersActive = false
	l.pauseMu.Unlock()
}

func (l *Loader) prepareSave(saveOpts *state.SaveOpts, execOpts *controlapi.SaveRestoreExecOpts) error {
	return control.PreSave(l.k, saveOpts, execOpts, l.unpauseForCheckpointHelpers)
}

func (l *Loader) unpauseForCheckpointHelpers() (func(), error) {
	l.pauseMu.Lock()
	defer l.pauseMu.Unlock()
	if len(l.operatorPauses) > 1 {
		return nil, fmt.Errorf("kernel is double paused before checkpoint")
	}
	l.checkpointHelpersActive = true
	var stop *operatorPause
	if len(l.operatorPauses) != 0 {
		stop = l.operatorPauses[0]
		stop.suspended = true
		l.k.Unpause()
	}
	return func() {
		l.pauseMu.Lock()
		defer l.pauseMu.Unlock()
		if stop != nil && stop.active {
			l.k.Pause()
			stop.suspended = false
		}
		l.checkpointHelpersActive = false
	}, nil
}

// +checklocks:l.eventMu
// +checklocks:l.checkpointMu
func (l *Loader) postResumeLocked(phase *checkpointPost, resultErr error) {
	var postErr error
	work := control.PreparePostWork(l.k)
	if finish, ok := l.beginCheckpointPost(phase, work.NeedsRunning()); ok {
		postErr = control.PostResumeWithWork(l.k, nil, work)
		finish()
		if postErr != nil {
			log.Warningf("Killing the sandbox after post resume work failed: %v", postErr)
			l.k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
			l.stopIfKilled()
			if resultErr == nil {
				resultErr = postErr
			} else {
				resultErr = fmt.Errorf("%v; post resume: %w", resultErr, postErr)
			}
		}
	}
	l.k.OnCheckpointAttempt(resultErr)
	// The checkpoint caller already received any snapshot error. Resume
	// reports only post work, after it has consumed the operator stop.
	l.finishCheckpointPost(phase, postErr)
}

func procFiles(conf *config.Config) []string {
	if conf.OverrideProcs == "" {
		return nil
	}
	return strings.Split(conf.OverrideProcs, ",")
}
