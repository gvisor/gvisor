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

// This file holds the save/restore (checkpoint/restore) tests that involve more
// than one container.

package container

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/sentry/fscheckpoint"
	fspb "gvisor.dev/gvisor/pkg/sentry/fscheckpoint/fscheckpoint_proto_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/sandbox"
	"gvisor.dev/gvisor/runsc/specutils"
)

func restoreContainers(conf *config.Config, specs []*specs.Spec, ids []string, imagePath string) ([]*Container, func(), error) {
	if len(conf.RootDir) == 0 {
		panic("conf.RootDir not set. Call testutil.SetupRootDir() to set.")
	}

	cu := cleanup.Cleanup{}
	defer cu.Clean()

	var containers []*Container
	for i, spec := range specs {
		bundleDir, cleanup, err := testutil.SetupBundleDir(spec)
		if err != nil {
			return nil, nil, fmt.Errorf("error setting up container: %v", err)
		}
		cu.Add(cleanup)

		args := Args{
			ID:                ids[i],
			Spec:              spec,
			BundleDir:         bundleDir,
			CheckpointDirPath: imagePath,
		}
		cont, err := New(conf, args)
		if err != nil {
			return nil, nil, fmt.Errorf("error creating container: %v", err)
		}
		cu.Add(func() { cont.Destroy() })
		containers = append(containers, cont)

		if err := cont.Restore(conf, imagePath, sandbox.DirectIOOff, false /* background */, nil /* networkArgs */); err != nil {
			return nil, nil, fmt.Errorf("error restoring container: %v", err)
		}

		time.Sleep(100 * time.Millisecond)
	}

	restoreWaiter := make(chan error, 1)
	go func() {
		restoreWaiter <- containers[0].WaitRestore()
	}()

	// WaitRestore() should return after restore is complete.
	select {
	case waitErr := <-restoreWaiter:
		if waitErr != nil {
			return nil, nil, waitErr
		}
	case <-time.After(10 * time.Second):
		return nil, nil, fmt.Errorf("error waiting for restore to complete")
	}

	return containers, cu.Release(), nil
}

// TestCheckpointRestore tests that checkpoint/restore works
// with multi-containers.
func TestMultiContainerCheckpointRestore(t *testing.T) {
	// Skip overlay because test requires writing to host file.
	for name, conf := range configs(t, true /* noOverlay */) {
		t.Run(name, func(t *testing.T) {
			compressionLevels := []statefile.CompressionLevel{
				statefile.CompressionLevelNone,
				statefile.CompressionLevelFlateBestSpeed,
			}
			for _, compression := range compressionLevels {
				t.Run(string(compression), func(t *testing.T) {
					testMultiContainerCheckpointRestore(t, conf, compression)
				})
			}
		})
	}
}

func testMultiContainerCheckpointRestore(t *testing.T, conf *config.Config, compression statefile.CompressionLevel) {
	rootDir, cleanup, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatalf("error creating root dir: %v", err)
	}
	defer cleanup()
	conf.RootDir = rootDir

	dir, err := os.MkdirTemp(testutil.TmpDir(), "checkpoint-test")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatalf("error chmoding file: %q, %v", dir, err)
	}

	outputPath := filepath.Join(dir, "output")
	outputFile, err := createWriteableOutputFile(outputPath)
	if err != nil {
		t.Fatalf("error creating output file: %v", err)
	}
	defer outputFile.Close()

	// Create 3 containers. First requires a restore call, second requires a restoreSubcontainer
	// that needs to wait, third issues a restoreSubcontainer call that actually restores the
	// entire sandbox.
	script := fmt.Sprintf("for ((i=0; ;i++)); do echo $i >> %q; sleep 1; done", outputPath)
	testSpecs, ids := createSpecs(
		sleepCmd,
		[]string{"bash", "-c", script},
		sleepCmd,
	)

	conts, cleanup, err := startContainers(conf, testSpecs, ids)
	if err != nil {
		t.Fatalf("error starting containers: %v", err)
	}
	defer cleanup()

	// Wait until application has ran.
	if err := waitForFileNotEmpty(outputFile); err != nil {
		t.Fatalf("Failed to wait for output file: %v", err)
	}

	// Checkpoint root container; save state into new file.
	if err := conts[0].Checkpoint(conf, dir, sandbox.CheckpointOpts{Compression: compression}); err != nil {
		t.Fatalf("error checkpointing container to empty file: %v", err)
	}

	// Checkpoint returns after saving. Keep the initial sandbox alive to check
	// that it does not conflict with the restored containers.

	lastNum, err := readOutputNum(outputPath, -1)
	if err != nil {
		t.Fatalf("error with outputFile: %v", err)
	}

	// Restore into new containers with different IDs.
	newIds := make([]string, 0, len(ids))
	for range ids {
		newIds = append(newIds, testutil.RandomContainerID())
	}
	for _, specs := range testSpecs[1:] {
		specs.Annotations[specutils.ContainerdSandboxIDAnnotation] = newIds[0]
	}

	for range 2 {
		// Delete and recreate file before restoring.
		if err := os.Remove(outputPath); err != nil {
			t.Fatalf("error removing file")
		}
		outputFile2, err := createWriteableOutputFile(outputPath)
		if err != nil {
			t.Fatalf("error creating output file: %v", err)
		}
		defer outputFile2.Close()

		conts2, cleanup2, err := restoreContainers(conf, testSpecs, newIds, dir)
		if err != nil {
			t.Fatalf("error restoring containers: %v", err)
		}
		defer cleanup2()

		// Wait until application has ran.
		if err := waitForFileNotEmpty(outputFile2); err != nil {
			t.Fatalf("Failed to wait for output file: %v", err)
		}

		firstNum, err := readOutputNum(outputPath, 0)
		if err != nil {
			t.Fatalf("error with outputFile: %v", err)
		}

		// Check that lastNum is one less than firstNum and that the container
		// picks up from where it left off.
		if lastNum+1 != firstNum {
			t.Errorf("error numbers not in order, previous: %d, next: %d", lastNum, firstNum)
		}

		for _, cont := range conts2 {
			state := cont.State()
			if state.Status != Running {
				t.Fatalf("container %v is not running: %v", cont.ID, state.Status)
			}
		}

		// Future restores will reuse newIds. It requires the other containers
		// using those IDs to cease to exist because they share the same identity.
		cleanup2()
	}
}

// TestFSCheckpointCommand tests filesystem checkpoint and restore functionality
// triggered from outside the sandbox (equivalent to 'runsc fscheckpoint' CLI command).
//
// It verifies that:
// - The directory specified by 'path' is checkpointed and its changes are restored.
// - The directory specified by 'lostPath' is not checkpointed and its changes are NOT preserved.
// - When 'all' is true, all tmpfs filesystems are checkpointed and restored.
func TestFSCheckpointCommand(t *testing.T) {
	for _, tc := range []struct {
		name           string
		savePath       string
		lostPath       string
		all            bool
		multipaths     bool
		direct         bool
		modifyManifest func(t *testing.T, imagePath string)
	}{
		{name: "root", savePath: "/", lostPath: "/homedir"},
		{name: "all", savePath: "/", lostPath: "/homedir", all: true},
		{name: "all_direct", savePath: "/", lostPath: "/homedir", all: true, direct: true},
		{name: "homedir", savePath: "/homedir", lostPath: "/lost-dir"},
		{name: "multipath", multipaths: true},
		{
			name:     "phony_runsc_version",
			savePath: "/",
			lostPath: "/homedir",
			modifyManifest: func(t *testing.T, imagePath string) {
				manifestPath := filepath.Join(imagePath, checkpointfiles.FSCheckpointManifestFileName)
				data, err := os.ReadFile(manifestPath)
				if err != nil {
					t.Fatalf("Failed to read manifest: %v", err)
				}
				var pb fspb.Manifest
				if err := proto.Unmarshal(data, &pb); err != nil {
					t.Fatalf("Failed to unmarshal manifest: %v", err)
				}
				// Ascertain that a different runsc version doesn't mean we fail
				pb.RunscVersion = "prehistoric"
				newData, err := proto.Marshal(&pb)
				if err != nil {
					t.Fatalf("Failed to marshal manifest: %v", err)
				}
				if err := os.WriteFile(manifestPath, newData, 0644); err != nil {
					t.Fatalf("Failed to write manifest: %v", err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)

			rootDir, cleanupRoot, err := testutil.SetupRootDir()
			if err != nil {
				t.Fatalf("Error creating root dir: %v", err)
			}
			defer cleanupRoot()
			conf.RootDir = rootDir

			// Configure overlay.
			conf.Overlay2.Set("root:self")

			// Containers are matched between save and restore by their names. If no
			// name is specified, runsc auto-assigns container names based on ordering,
			// but if a container dies and is externally restarted, runsc doesn't know
			// that the old and new containers are related and will assign the new
			// container a new name. So for restoring to work after container restart,
			// we need to assign a name explicitly.
			const (
				rootName = "root-container"
				subName  = "sub-container"
				initName = "init-container"
			)

			// Each container must use a distinct writable temporary directory as its
			// filesystem root, to hold the filestore file used by disk-backed overlay.
			appSrc, err := testutil.FindFile("test/cmd/test_app/test_app")
			if err != nil {
				t.Fatal("Error finding test_app:", err)
			}
			setupSpecRoots := func(containerSpecs []*specs.Spec, ids []string) (func(), error) {
				var cleanupSpecRoots cleanup.Cleanup
				defer cleanupSpecRoots.Clean()
				for i, spec := range containerSpecs {
					contRootPath, err := os.MkdirTemp(testutil.TmpDir(), fmt.Sprintf("%s-root", ids[i]))
					if err != nil {
						return nil, fmt.Errorf("error creating root directory for container %d: %v", i, err)
					}
					cleanupSpecRoots.Add(func() { os.RemoveAll(contRootPath) })
					spec.Root.Path = contRootPath
					spec.Root.Readonly = false
					// Copy test_app to "/app" inside the container.
					appDst := filepath.Join(contRootPath, "app")
					if err := copyFile(appSrc, appDst); err != nil {
						return nil, fmt.Errorf("error copying app binary from %q to %q: %v", appSrc, appDst, err)
					}
				}
				return cleanupSpecRoots.Release(), nil
			}

			// Start two containers which sleep.
			testAppSleepArgv := []string{"/app", "reaper"}
			saveSpecs, ids := createSpecs(testAppSleepArgv, testAppSleepArgv)

			// Container names are used to match between save and restore.
			saveSpecs[0].Annotations[specutils.ContainerdContainerNameAnnotation] = rootName
			saveSpecs[1].Annotations[specutils.ContainerdContainerNameAnnotation] = subName

			// Helper to add mount hints.
			addMountHint := func(spec *specs.Spec, name, source string, share string) {
				// Adding a "bind" mount type annotation with share=container will cause
				// the bind mount to be overlaid with medium=self.
				spec.Annotations["dev.gvisor.spec.mount."+name+".source"] = source
				spec.Annotations["dev.gvisor.spec.mount."+name+".share"] = share
				spec.Annotations["dev.gvisor.spec.mount."+name+".type"] = "bind"
			}

			// Add bind mounts and hints.
			var savedirSources []string
			var lostdirSources []string
			for i, spec := range saveSpecs {
				savePath := tc.savePath
				lostPath := tc.lostPath
				share := "container"
				if tc.multipaths {
					savePath = fmt.Sprintf("/data%d", i+1)
					lostPath = fmt.Sprintf("/lost-dir%d", i+1)
					share = "pod"
				}
				if savePath != "/" {
					saveSource, err := os.MkdirTemp(testutil.TmpDir(), fmt.Sprintf("savedir-%d", i))
					if err != nil {
						t.Fatalf("Error creating savedir source: %v", err)
					}
					defer os.RemoveAll(saveSource)
					savedirSources = append(savedirSources, saveSource)

					spec.Mounts = append(spec.Mounts, specs.Mount{
						Source:      saveSource,
						Destination: savePath,
						Type:        "bind",
					})
					// Enable overlay for savePath mount.
					addMountHint(saveSpecs[0], fmt.Sprintf("savedir-%d", i), saveSource, share)
				}

				lostdirSource, err := os.MkdirTemp(testutil.TmpDir(), fmt.Sprintf("lostdir-%d", i))
				if err != nil {
					t.Fatalf("Error creating lostdir source: %v", err)
				}
				defer os.RemoveAll(lostdirSource)
				lostdirSources = append(lostdirSources, lostdirSource)

				spec.Mounts = append(spec.Mounts, specs.Mount{
					Source:      lostdirSource,
					Destination: lostPath,
					Type:        "bind",
				})
				// Enable overlay for lostPath mount.
				addMountHint(saveSpecs[0], fmt.Sprintf("lostdir-%d", i), lostdirSource, share)
			}

			cleanupRootsOld, err := setupSpecRoots(saveSpecs, ids)
			if err != nil {
				t.Fatalf("Error setting up container roots: %v", err)
			}
			defer cleanupRootsOld()

			conts, cleanupContsOld, err := startContainers(conf, saveSpecs, ids)
			if err != nil {
				t.Fatalf("Error starting containers: %v", err)
			}
			defer cleanupContsOld()

			// Populate container filesystems.
			savePathFsTreeArgs := make([][]string, len(conts))
			lostPathFsTreeArgs := make([][]string, len(conts))
			for i := range conts {
				savePath := tc.savePath
				lostPath := tc.lostPath
				if tc.multipaths {
					savePath = fmt.Sprintf("/data%d", i+1)
					lostPath = fmt.Sprintf("/lost-dir%d", i+1)
				}
				// Populate the path to be checkpointed.
				args := []string{"--depth=10", "--file-per-level=10", "--file-size=65537", "--create-symlink", "--add-empty-files", "--target-dir=" + savePath, fmt.Sprintf("--seed=%d", rand.Uint64())}
				savePathFsTreeArgs[i] = args
				if ws, err := execute(conf, conts[i], "/app", append([]string{"fsTreeCreate"}, args...)...); err != nil || ws != 0 {
					t.Fatalf("Error populating checkpoint filesystem for container %d, ws: %v, err: %v", i, ws, err)
				}

				// Populate the path to be lost with a single file.
				args = []string{"--depth=1", "--file-per-level=1", "--file-size=0", "--target-dir=" + lostPath, fmt.Sprintf("--seed=%d", rand.Uint64())}
				lostPathFsTreeArgs[i] = args
				if ws, err := execute(conf, conts[i], "/app", append([]string{"fsTreeCreate"}, args...)...); err != nil || ws != 0 {
					t.Fatalf("Error creating lost file for container %d: ws: %v, err: %v", i, ws, err)
				}
			}

			// Save a filesystem checkpoint and kill the sandbox.
			imagePath, err := os.MkdirTemp(testutil.TmpDir(), "fscheckpoint-image")
			if err != nil {
				t.Fatalf("Error creating temp dir: %v", err)
			}
			defer os.RemoveAll(imagePath)
			if tc.direct {
				skipUnlessDirectIO(t, imagePath)
			}

			fsSavePathArg := tc.savePath
			if tc.all {
				fsSavePathArg = fscheckpoint.AllTmpfsPath
			}
			var paths []string
			if tc.multipaths {
				paths = []string{
					rootName + ":/data1",
					subName + ":/data2",
				}
			} else {
				paths = []string{fsSavePathArg}
			}
			if err := conts[0].FSSave(conf, imagePath, sandbox.FSSaveOpts{
				Direct:          tc.direct,
				ExitAfterSaving: true,
				Paths:           paths,
			}); err != nil {
				t.Fatalf("Error saving filesystem checkpoint: %v", err)
			}
			// ExitAfterSaving stops the whole sandbox. Only the root container can
			// report its exit status after the control server has shut down.
			ws, err := conts[0].Wait()
			if err != nil {
				t.Fatalf("Error waiting for checkpointed sandbox: %v", err)
			}
			if got, want := ws, unix.WaitStatus(0); got != want {
				t.Fatalf("Wait() = %v, want %v", got, want)
			}

			if tc.modifyManifest != nil {
				tc.modifyManifest(t, imagePath)
			}

			// Start three containers which sleep, two of which restore from the
			// filesystem checkpoint.
			restoreSpecs, restoreIDs := createSpecs(testAppSleepArgv, testAppSleepArgv, testAppSleepArgv)
			restoreSpecs[0].Annotations[specutils.ContainerdContainerNameAnnotation] = rootName
			restoreSpecs[1].Annotations[specutils.ContainerdContainerNameAnnotation] = subName
			restoreSpecs[2].Annotations[specutils.ContainerdContainerNameAnnotation] = initName

			// Create one more source for the 3rd container (initName)
			lostdirSource2, err := os.MkdirTemp(testutil.TmpDir(), "lostdir-2")
			if err != nil {
				t.Fatalf("Error creating lostdir source: %v", err)
			}
			defer os.RemoveAll(lostdirSource2)
			lostdirSources = append(lostdirSources, lostdirSource2)
			if tc.savePath != "/" {
				saveSource2, err := os.MkdirTemp(testutil.TmpDir(), "savedir-2")
				if err != nil {
					t.Fatalf("Error creating savedir source: %v", err)
				}
				defer os.RemoveAll(saveSource2)
				savedirSources = append(savedirSources, saveSource2)
			}

			for i, spec := range restoreSpecs {
				savePath := tc.savePath
				lostPath := tc.lostPath
				share := "container"
				if tc.multipaths {
					savePath = fmt.Sprintf("/data%d", i+1)
					lostPath = fmt.Sprintf("/lost-dir%d", i+1)
					share = "pod"
				}
				if savePath != "/" {
					spec.Mounts = append(spec.Mounts, specs.Mount{
						Source:      savedirSources[i],
						Destination: savePath,
						Type:        "bind",
					})
					// Enable overlay for savePath mount.
					addMountHint(restoreSpecs[0], fmt.Sprintf("savedir-%d", i), savedirSources[i], share)
				}

				spec.Mounts = append(spec.Mounts, specs.Mount{
					Source:      lostdirSources[i],
					Destination: lostPath,
					Type:        "bind",
				})
				// Enable overlay for lostPath mount.
				addMountHint(restoreSpecs[0], fmt.Sprintf("lostdir-%d", i), lostdirSources[i], share)
			}

			cleanupRootsNew, err := setupSpecRoots(restoreSpecs, restoreIDs)
			if err != nil {
				t.Fatalf("Error setting up container roots: %v", err)
			}
			defer cleanupRootsNew()
			restoreConts, cleanupContsNew, err := startContainersWithArgs(conf, restoreSpecs, restoreIDs, func(i int, contArgs *Args) {
				if i == 0 {
					contArgs.FSRestoreImagePaths = []string{imagePath}
				}
			})
			if err != nil {
				t.Fatalf("Error starting containers: %v", err)
			}
			defer cleanupContsNew()

			// Verify container filesystems restored from checkpoint.
			for i := range restoreConts[:2] {
				lostPath := tc.lostPath
				if tc.multipaths {
					lostPath = fmt.Sprintf("/lost-dir%d", i+1)
				}
				// Checkpointed path must be verified successfully.
				if ws, err := execute(conf, restoreConts[i], "/app", append([]string{"fsTreeVerify"}, savePathFsTreeArgs[i]...)...); err != nil || ws != 0 {
					t.Fatalf("Error verifying checkpointed filesystem for container %d, ws: %v, err: %v", i, ws, err)
				}

				if tc.all {
					// If all tmpfs mounts are checkpointed then the lost path should
					// also be restored.
					if ws, err := execute(conf, restoreConts[i], "/app", append([]string{"fsTreeVerify"}, lostPathFsTreeArgs[i]...)...); err != nil || ws != 0 {
						t.Fatalf("Error verifying lost path is also restored for container %d when using --path=all-tmpfs, ws: %v, err: %v", i, ws, err)
					}
				} else {
					// Verify that the lost path is cleared.
					out, status, err := executeCombinedOutputWithStatus(conf, restoreConts[i], nil, "/app", "assertIsEmpty", lostPath)
					if err != nil || status != 0 {
						t.Fatalf("Lost path %q was not cleared for container %d, status: %v, err: %v, output: %s", lostPath, i, status, err, string(out))
					}
				}
			}
			for i, cont := range restoreConts[:2] {
				if err := cont.WaitFSRestore(); err != nil {
					t.Errorf("Error waiting for FS restore for container %d: %v", i, err)
				}
			}

			// Restart the second container and verify that its filesystem is restored
			// again.
			restoreConts[1].Destroy()
			restartID := testutil.RandomContainerID()
			contsRestart, cleanupContsRestart, err := startContainers(conf, restoreSpecs[1:2], []string{restartID})
			if err != nil {
				t.Fatalf("Error starting container: %v", err)
			}
			defer cleanupContsRestart()
			if ws, err := execute(conf, contsRestart[0], "/app", append([]string{"fsTreeVerify"}, savePathFsTreeArgs[1]...)...); err != nil || ws != 0 {
				t.Fatalf("Error verifying filesystem for restarted container, ws: %v, err: %v", ws, err)
			}
			if tc.all {
				if ws, err := execute(conf, contsRestart[0], "/app", append([]string{"fsTreeVerify"}, lostPathFsTreeArgs[1]...)...); err != nil || ws != 0 {
					t.Fatalf("Error verifying lost path is also restored for restarted container when using --path=all-tmpfs, ws: %v, err: %v", ws, err)
				}
			} else {
				lostPath := tc.lostPath
				if tc.multipaths {
					lostPath = "/lost-dir2"
				}
				out, status, err := executeCombinedOutputWithStatus(conf, contsRestart[0], nil, "/app", "assertIsEmpty", lostPath)
				if err != nil || status != 0 {
					t.Fatalf("Lost path %q was not cleared for restarted container, status: %v, err: %v, output: %s", lostPath, status, err, string(out))
				}
			}
			if err := contsRestart[0].WaitFSRestore(); err != nil {
				t.Errorf("Error waiting for FS restore: %v", err)
			}
		})
	}
}

// TestCheckpointRestoreAnnotation adds checkpoint annotations to the spec and makes the workload
// trigger a checkpoint. The workload resumes after checkpoint is triggered. Also checks that the
// procfs checkpoint file blocks reads until checkpoint/restore completes.
func TestCheckpointRestoreAnnotation(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run(fmt.Sprintf("direct=%t", direct), func(t *testing.T) {
			testCheckpointRestoreAnnotation(t, direct)
		})
	}
}

func testCheckpointRestoreAnnotation(t *testing.T, direct bool) {
	conf := testutil.TestConfig(t)

	rootDir, cleanup, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatalf("error creating root dir: %v", err)
	}
	defer cleanup()
	conf.RootDir = rootDir

	// Directory used for  workload->test communication.
	outDir, err := os.MkdirTemp(testutil.TmpDir(), "container")
	if err != nil {
		t.Fatal("os.MkdirTemp failed:", err)
	}
	defer os.RemoveAll(outDir)
	out := path.Join(outDir, "output")

	// Trigger a checkpoint and read the file to wait for the checkpoint to complete.
	cmd := fmt.Sprintf(`exec 3<>/proc/gvisor/checkpoint; echo 1 >&3; cat <&3 >> %q; sleep inf`, out)
	checkpointCmd := []string{"/bin/bash", "-c", cmd}

	testSpecs, ids := createSpecs(sleepCmd, checkpointCmd)

	dir, err := os.MkdirTemp(testutil.TmpDir(), "checkpoint-test")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	defer os.RemoveAll(dir)
	if direct {
		skipUnlessDirectIO(t, dir)
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatalf("error chmoding file: %q, %v", dir, err)
	}

	// Setup the first container to enable checkpointing from inside the sandbox,
	// but don't expose procfs files.
	testSpecs[0].Annotations["dev.gvisor.internal.checkpoint.path"] = dir
	testSpecs[0].Annotations["dev.gvisor.internal.checkpoint.resume"] = "true"
	// Use compression=none to force the creation of multiple files.
	testSpecs[0].Annotations["dev.gvisor.internal.checkpoint.compression"] = "none"
	if direct {
		testSpecs[0].Annotations["dev.gvisor.internal.checkpoint.direct"] = "true"
	}

	// Expose procfs files in the second container.
	testSpecs[1].Annotations["dev.gvisor.internal.checkpoint.enable"] = "true"

	testSpecs[0].Mounts = append(testSpecs[0].Mounts, specs.Mount{
		Source:      outDir,
		Destination: outDir,
		Type:        "bind",
	})

	conts, cleanup, err := startContainers(conf, testSpecs, ids)
	if err != nil {
		t.Fatalf("error starting containers: %v", err)
	}
	defer cleanup()

	// The proc fd was opened before the trigger, so its read waits for that
	// checkpoint even if it has already completed. A new WaitCheckpoint RPC
	// would instead wait for the next generation.
	if err := waitForContent(out, "resume\n"); err != nil {
		t.Fatal(err)
	}

	// Check that procfs files are exposed in the first container as well.
	// * checkpoint file should exist and be readable
	if ws, err := execute(conf, conts[0], "/usr/bin/test", "-r", "/proc/gvisor/checkpoint"); err != nil {
		t.Fatal(err)
	} else if ws != 0 {
		t.Fatalf("/proc/gvisor/checkpoint does not exist or is not readable in the first container: %v", ws)
	}
	// * checkpoint file should not be writable
	if ws, err := execute(conf, conts[0], "/usr/bin/test", "!", "-w", "/proc/gvisor/checkpoint"); err != nil {
		t.Fatal(err)
	} else if ws != 0 {
		t.Fatalf("/proc/gvisor/checkpoint is writable in the first container: %v", ws)
	}
	// * spec_environ file should exist and be readable
	if ws, err := execute(conf, conts[0], "/usr/bin/test", "-r", "/proc/gvisor/spec_environ"); err != nil {
		t.Fatal(err)
	} else if ws != 0 {
		t.Fatalf("/proc/gvisor/spec_environ does not exist or is not readable in the first container: %v", ws)
	}

	// Restore into a new container with same IDs (e.g. clone). It requires the
	// original container to cease to exist because they share the same ID.
	cleanup()
	conts = nil

	dir2, err := os.MkdirTemp(testutil.TmpDir(), "checkpoint-test")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	defer os.RemoveAll(dir2)

	// Append a new env var in the second container. If the same env var is
	// defined multiple times, the last one is used.
	const newEnvVar = "GVISOR_RESTORE_TEST_ENV_VAR=newvar"
	testSpecs[1].Process.Env = append(testSpecs[1].Process.Env, newEnvVar)

	// Remove the checkpoint annotation from the first container.
	for name := range testSpecs[0].Annotations {
		if strings.HasPrefix(name, "dev.gvisor.internal.checkpoint") {
			delete(testSpecs[0].Annotations, name)
		}
	}

	conts, cleanup, err = restoreContainers(conf, testSpecs, ids, dir)
	if err != nil {
		t.Fatalf("error creating containers: %v", err)
	}
	defer cleanup()

	// Wait until the checkpoint read unblocks and writes to `out`.
	if err := waitForContent(out, "resume\nrestore\n"); err != nil {
		t.Fatal(err)
	}

	// Check that the new env var is present in /proc/gvisor/spec_environ.
	if out, err := executeCombinedOutput(conf, conts[1], nil, "/usr/bin/strings", "/proc/gvisor/spec_environ"); err != nil {
		t.Fatalf("out=%q, err=%v", string(out), err)
	} else if !strings.Contains(string(out), newEnvVar) {
		t.Fatalf("env var %q not found in /proc/gvisor/spec_environ: %q", newEnvVar, string(out))
	}
}

func TestFSCheckpointAnnotation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		path       string
		lostPath   string
		multipaths bool
		direct     bool
	}{
		{name: "root", path: "/", lostPath: "/homedir"},
		{name: "root_direct", path: "/", lostPath: "/homedir", direct: true},
		{name: "homedir", path: "/homedir", lostPath: "/lost-dir"},
		{name: "multipaths", path: "/homedir", lostPath: "/lost-dir", multipaths: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)

			rootDir, cleanupRoot, err := testutil.SetupRootDir()
			if err != nil {
				t.Fatalf("Error creating root dir: %v", err)
			}
			defer cleanupRoot()
			conf.RootDir = rootDir

			// Configure overlay.
			conf.Overlay2.Set("root:self")

			// Each container must use a distinct writable temporary directory as its
			// filesystem root, to hold the filestore file used by disk-backed overlay.
			appSrc, err := testutil.FindFile("test/cmd/test_app/test_app")
			if err != nil {
				t.Fatal("Error finding test_app:", err)
			}
			setupSpecRoots := func(containerSpecs []*specs.Spec, ids []string) (func(), error) {
				var cleanupSpecRoots cleanup.Cleanup
				defer cleanupSpecRoots.Clean()
				for i, spec := range containerSpecs {
					contRootPath, err := os.MkdirTemp(testutil.TmpDir(), fmt.Sprintf("%s-root", ids[i]))
					if err != nil {
						return nil, fmt.Errorf("error creating root directory for container %d: %v", i, err)
					}
					cleanupSpecRoots.Add(func() { os.RemoveAll(contRootPath) })
					spec.Root.Path = contRootPath
					spec.Root.Readonly = false
					// Copy test_app to "/app" inside the container.
					appDst := filepath.Join(contRootPath, "app")
					if err := copyFile(appSrc, appDst); err != nil {
						return nil, fmt.Errorf("error copying app binary from %q to %q: %v", appSrc, appDst, err)
					}
				}
				return cleanupSpecRoots.Release(), nil
			}

			// Create a directory for the filesystem checkpoint.
			imagePath, err := os.MkdirTemp(testutil.TmpDir(), "fscheckpoint-image")
			if err != nil {
				t.Fatalf("Error creating temp dir: %v", err)
			}
			defer os.RemoveAll(imagePath)
			if tc.direct {
				skipUnlessDirectIO(t, imagePath)
			}

			// Start containers which sleep.
			testAppSleepArgv := []string{"/app", "reaper"}
			saveSpecs, ids := createSpecs(testAppSleepArgv, testAppSleepArgv)

			// Helper to add mount hints.
			addMountHint := func(spec *specs.Spec, name, source string) {
				spec.Annotations["dev.gvisor.spec.mount."+name+".source"] = source
				if tc.multipaths {
					spec.Annotations["dev.gvisor.spec.mount."+name+".share"] = "pod"
				} else {
					spec.Annotations["dev.gvisor.spec.mount."+name+".share"] = "container"
				}
				spec.Annotations["dev.gvisor.spec.mount."+name+".type"] = "bind"
			}

			const (
				rootName = "root-container"
				subName  = "sub-container"
			)
			if tc.multipaths {
				saveSpecs[0].Annotations[specutils.ContainerdContainerNameAnnotation] = rootName
				saveSpecs[1].Annotations[specutils.ContainerdContainerNameAnnotation] = subName
			}

			// Add bind mount to /homedir for both containers, using different host directories to avoid filestore conflict.
			var homedirSources []string
			var lostdirSources []string
			for i, spec := range saveSpecs {
				homedirSource, err := os.MkdirTemp(testutil.TmpDir(), fmt.Sprintf("homedir-source-%d", i))
				if err != nil {
					t.Fatalf("Error creating homedir source: %v", err)
				}
				defer os.RemoveAll(homedirSource)
				homedirSources = append(homedirSources, homedirSource)

				spec.Mounts = append(spec.Mounts, specs.Mount{
					Source:      homedirSource,
					Destination: "/homedir",
					Type:        "bind",
				})
				addMountHint(saveSpecs[0], fmt.Sprintf("homedir-%d", i), homedirSource)

				if tc.name == "homedir" || tc.multipaths {
					lostdirSource, err := os.MkdirTemp(testutil.TmpDir(), fmt.Sprintf("lostdir-source-%d", i))
					if err != nil {
						t.Fatalf("Error creating lostdir source: %v", err)
					}
					defer os.RemoveAll(lostdirSource)
					lostdirSources = append(lostdirSources, lostdirSource)

					spec.Mounts = append(spec.Mounts, specs.Mount{
						Source:      lostdirSource,
						Destination: "/lost-dir",
						Type:        "bind",
					})
					addMountHint(saveSpecs[0], fmt.Sprintf("lostdir-%d", i), lostdirSource)
				}

				if i > 0 {
					// Remove conflicting mounts from sub-containers.
					var cleanMounts []specs.Mount
					for _, m := range spec.Mounts {
						if m.Destination != testutil.TmpDir() {
							cleanMounts = append(cleanMounts, m)
						}
					}
					spec.Mounts = cleanMounts
				}
			}

			cleanupRootsOld, err := setupSpecRoots(saveSpecs, ids)
			if err != nil {
				t.Fatalf("Error setting up container roots: %v", err)
			}
			defer cleanupRootsOld()

			// The root container must specify the filesystem checkpoint path and
			// options, but files in /proc/gvisor are enabled on a per-container basis.
			saveSpecs[0].Annotations["dev.gvisor.internal.fscheckpoint.path"] = imagePath
			saveSpecs[0].Annotations["dev.gvisor.internal.fscheckpoint.resume"] = "true"
			if tc.direct {
				saveSpecs[0].Annotations["dev.gvisor.internal.fscheckpoint.direct"] = "true"
			}
			if tc.multipaths {
				saveSpecs[0].Annotations["dev.gvisor.internal.fscheckpoint.paths"] = fmt.Sprintf("%s:%s,%s:%s", rootName, tc.path, subName, tc.path)
			} else if tc.path != "/" {
				saveSpecs[0].Annotations["dev.gvisor.internal.fscheckpoint.paths"] = tc.path
			}
			saveSpecs[1].Annotations["dev.gvisor.internal.fscheckpoint.enable"] = "true"
			conts, cleanupContsOld, err := startContainers(conf, saveSpecs, ids)
			if err != nil {
				t.Fatalf("Error starting containers: %v", err)
			}
			defer cleanupContsOld()

			// Populate container filesystems.
			fsTreeCommonArgs := []string{"--depth=10", "--file-per-level=10", "--file-size=65537", "--create-symlink", "--add-empty-files"}
			checkpointFsTreeArgs := make([][]string, len(conts))
			for i := range conts {
				// Populate the path to be checkpointed.
				args := append(fsTreeCommonArgs, "--target-dir="+tc.path, fmt.Sprintf("seed=%d", rand.Uint64()))
				checkpointFsTreeArgs[i] = args
				if ws, err := execute(conf, conts[i], "/app", append([]string{"fsTreeCreate"}, args...)...); err != nil || ws != 0 {
					t.Fatalf("Error populating checkpoint filesystem for container %d, ws: %v, err: %v", i, ws, err)
				}

				// Populate the path to be lost with a single file.
				if ws, err := execute(conf, conts[i], "/app", "fsTreeCreate", "--depth=1", "--file-per-level=1", "--file-size=0", "--target-dir="+tc.lostPath); err != nil || ws != 0 {
					t.Fatalf("Error creating lost file for container %d: ws: %v, err: %v", i, ws, err)
				}
			}

			// Saving a filesystem checkpoint from the first container should fail,
			// since the /proc/gvisor files are not enabled for that container.
			if ws, err := execute(conf, conts[0], "/app", "fsCheckpoint"); err != nil {
				t.Fatalf("Error invoking fsCheckpoint in container 0: %v", err)
			} else if !ws.Exited() || ws.ExitStatus() == 0 {
				t.Fatalf("fsCheckpoint in container 0 returned unexpected wait status %v", ws)
			}

			// Saving a filesystem checkpoint from the second container should succeed.
			if ws, err := execute(conf, conts[1], "/app", "fsCheckpoint"); err != nil || ws != 0 {
				t.Fatalf("Error saving filesystem checkpoint from container 1, ws: %v, err: %v", ws, err)
			}

			// The annotation resumes execution after saving, so stop and reap the
			// sandbox before restoring it.
			if err := conts[0].Destroy(); err != nil {
				t.Fatalf("Error destroying checkpointed sandbox: %v", err)
			}

			// Start containers which sleep, restoring from the filesystem checkpoint.
			restoreSpecs, ids := createSpecs(testAppSleepArgv, testAppSleepArgv)
			if tc.multipaths {
				restoreSpecs[0].Annotations[specutils.ContainerdContainerNameAnnotation] = rootName
				restoreSpecs[1].Annotations[specutils.ContainerdContainerNameAnnotation] = subName
			}
			for i, spec := range restoreSpecs {
				spec.Mounts = append(spec.Mounts, specs.Mount{
					Source:      homedirSources[i],
					Destination: "/homedir",
					Type:        "bind",
				})
				addMountHint(restoreSpecs[0], fmt.Sprintf("homedir-%d", i), homedirSources[i])

				if tc.name == "homedir" || tc.multipaths {
					spec.Mounts = append(spec.Mounts, specs.Mount{
						Source:      lostdirSources[i],
						Destination: "/lost-dir",
						Type:        "bind",
					})
					addMountHint(restoreSpecs[0], fmt.Sprintf("lostdir-%d", i), lostdirSources[i])
				}

				if i > 0 {
					// Remove conflicting mounts from sub-containers.
					var cleanMounts []specs.Mount
					for _, m := range spec.Mounts {
						if m.Destination != testutil.TmpDir() {
							cleanMounts = append(cleanMounts, m)
						}
					}
					spec.Mounts = cleanMounts
				}
			}

			cleanupRootsNew, err := setupSpecRoots(restoreSpecs, ids)
			if err != nil {
				t.Fatalf("Error setting up container roots: %v", err)
			}
			defer cleanupRootsNew()
			conts, cleanupContsNew, err := startContainersWithArgs(conf, restoreSpecs, ids, func(i int, contArgs *Args) {
				if i == 0 {
					contArgs.FSRestoreImagePaths = []string{imagePath}
				}
			})
			if err != nil {
				t.Fatalf("Error starting containers: %v", err)
			}
			defer cleanupContsNew()

			// Verify container filesystems restored from checkpoint.
			for i := range conts {
				// Checkpointed path must be verified successfully.
				if ws, err := execute(conf, conts[i], "/app", append([]string{"fsTreeVerify"}, checkpointFsTreeArgs[i]...)...); err != nil || ws != 0 {
					t.Fatalf("Error verifying checkpointed filesystem for container %d, ws: %v, err: %v", i, ws, err)
				}

				// Verify that the lost path is cleared.
				out, status, err := executeCombinedOutputWithStatus(conf, conts[i], nil, "/app", "assertIsEmpty", tc.lostPath)
				if err != nil || status != 0 {
					t.Fatalf("Lost path %q was not cleared for container %d, status: %v, err: %v, output: %s", tc.lostPath, i, status, err, string(out))
				}
			}
		})
	}
}

func waitForContent(path, want string) error {
	readFileFn := func() error {

		if got, err := os.ReadFile(path); err != nil {
			return fmt.Errorf("Reading from test output file %q failed: %v", path, err)
		} else if !strings.Contains(string(got), want) {
			return fmt.Errorf("Output file doesn't match, want: %q, got: %q", want, string(got))
		}
		return nil
	}
	return testutil.Poll(readFileFn, 10*time.Second)
}

func TestFSCheckpointSharedVolume(t *testing.T) {
	conf := testutil.TestConfig(t)

	rootDir, cleanupRoot, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatalf("Error creating root dir: %v", err)
	}
	defer cleanupRoot()
	conf.RootDir = rootDir

	// Configure overlay.
	conf.Overlay2.Set("root:self")

	const (
		rootName = "root-container"
		subName  = "sub-container"
	)

	appSrc, err := testutil.FindFile("test/cmd/test_app/test_app")
	if err != nil {
		t.Fatal("Error finding test_app:", err)
	}
	setupSpecRoots := func(containerSpecs []*specs.Spec, ids []string) (func(), error) {
		var cleanupSpecRoots cleanup.Cleanup
		defer cleanupSpecRoots.Clean()
		for i, spec := range containerSpecs {
			contRootPath, err := os.MkdirTemp(testutil.TmpDir(), fmt.Sprintf("%s-root", ids[i]))
			if err != nil {
				return nil, fmt.Errorf("error creating root directory for container %d: %v", i, err)
			}
			cleanupSpecRoots.Add(func() { os.RemoveAll(contRootPath) })
			spec.Root.Path = contRootPath
			spec.Root.Readonly = false
			appDst := filepath.Join(contRootPath, "app")
			if err := copyFile(appSrc, appDst); err != nil {
				return nil, fmt.Errorf("error copying app binary from %q to %q: %v", appSrc, appDst, err)
			}
		}
		return cleanupSpecRoots.Release(), nil
	}

	sharedSource, err := os.MkdirTemp(testutil.TmpDir(), "shared-source")
	if err != nil {
		t.Fatalf("Error creating shared source: %v", err)
	}
	defer os.RemoveAll(sharedSource)

	testAppSleepArgv := []string{"/app", "reaper"}
	saveSpecs, ids := createSpecs(testAppSleepArgv, testAppSleepArgv)

	saveSpecs[0].Annotations[specutils.ContainerdContainerNameAnnotation] = rootName
	saveSpecs[1].Annotations[specutils.ContainerdContainerNameAnnotation] = subName

	// Add mount hint for shared volume.
	saveSpecs[0].Annotations["dev.gvisor.spec.mount.shared-vol.source"] = sharedSource
	saveSpecs[0].Annotations["dev.gvisor.spec.mount.shared-vol.share"] = "pod"
	saveSpecs[0].Annotations["dev.gvisor.spec.mount.shared-vol.type"] = "tmpfs"

	// Both containers mount the same source to /shared.
	saveSpecs[0].Mounts = append(saveSpecs[0].Mounts, specs.Mount{
		Source:      sharedSource,
		Destination: "/shared",
		Type:        "bind",
	})
	saveSpecs[1].Mounts = append(saveSpecs[1].Mounts, specs.Mount{
		Source:      sharedSource,
		Destination: "/shared",
		Type:        "bind",
	})

	imagePath, err := os.MkdirTemp(testutil.TmpDir(), "fscheckpoint-image")
	if err != nil {
		t.Fatalf("Error creating temp dir: %v", err)
	}
	defer os.RemoveAll(imagePath)

	cleanupRootsOld, err := setupSpecRoots(saveSpecs, ids)
	if err != nil {
		t.Fatalf("Error setting up container roots: %v", err)
	}
	defer cleanupRootsOld()

	conts, cleanupContsOld, err := startContainers(conf, saveSpecs, ids)
	if err != nil {
		t.Fatalf("Error starting containers: %v", err)
	}
	defer cleanupContsOld()

	// Write file from root-container.
	if ws, err := execute(conf, conts[0], "/app", "fsTreeCreate", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared", "--seed=123"); err != nil || ws != 0 {
		t.Fatalf("Error writing to shared volume from root container, ws: %v, err: %v", ws, err)
	}

	// Verify file is visible in sub-container.
	if ws, err := execute(conf, conts[1], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared", "--seed=123"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume from sub-container before checkpoint, ws: %v, err: %v", ws, err)
	}

	// Checkpoint specifying BOTH paths.
	// Since share=pod is used, the filesystem is created by the first container (root-container).
	// Specifying both ensures it matches container0's mount and gets saved.
	if err := conts[0].FSSave(conf, imagePath, sandbox.FSSaveOpts{
		ExitAfterSaving: true,
		Paths: []string{
			rootName + ":/shared",
			subName + ":/shared",
		},
	}); err != nil {
		t.Fatalf("Error saving filesystem checkpoint: %v", err)
	}

	// ExitAfterSaving stops the whole sandbox. Only the root container can
	// report its exit status after the control server has shut down.
	ws, err := conts[0].Wait()
	if err != nil {
		t.Fatalf("Error waiting for checkpointed sandbox: %v", err)
	}
	if got, want := ws, unix.WaitStatus(0); got != want {
		t.Fatalf("Wait() = %v, want %v", got, want)
	}

	restoreSpecs, restoreIDs := createSpecs(testAppSleepArgv, testAppSleepArgv)
	restoreSpecs[0].Annotations[specutils.ContainerdContainerNameAnnotation] = rootName
	restoreSpecs[1].Annotations[specutils.ContainerdContainerNameAnnotation] = subName

	restoreSpecs[0].Annotations["dev.gvisor.spec.mount.shared-vol.source"] = sharedSource
	restoreSpecs[0].Annotations["dev.gvisor.spec.mount.shared-vol.share"] = "pod"
	restoreSpecs[0].Annotations["dev.gvisor.spec.mount.shared-vol.type"] = "tmpfs"

	restoreSpecs[0].Mounts = append(restoreSpecs[0].Mounts, specs.Mount{
		Source:      sharedSource,
		Destination: "/shared",
		Type:        "bind",
	})
	restoreSpecs[1].Mounts = append(restoreSpecs[1].Mounts, specs.Mount{
		Source:      sharedSource,
		Destination: "/shared",
		Type:        "bind",
	})

	cleanupRootsNew, err := setupSpecRoots(restoreSpecs, restoreIDs)
	if err != nil {
		t.Fatalf("Error setting up container roots: %v", err)
	}
	defer cleanupRootsNew()

	restoreConts, cleanupContsNew, err := startContainersWithArgs(conf, restoreSpecs, restoreIDs, func(i int, contArgs *Args) {
		if i == 0 {
			contArgs.FSRestoreImagePaths = []string{imagePath}
		}
	})
	if err != nil {
		t.Fatalf("Error starting containers: %v", err)
	}
	defer cleanupContsNew()

	// Verify data is restored in both containers.
	if ws, err := execute(conf, restoreConts[0], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared", "--seed=123"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume from root container after restore, ws: %v, err: %v", ws, err)
	}
	if ws, err := execute(conf, restoreConts[1], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared", "--seed=123"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume from sub-container after restore, ws: %v, err: %v", ws, err)
	}
}

// TestMultiContainerSharedVolumeCheckpointRestore tests that checkpoint/restore works
// with multi-containers sharing an overlay filestore volume.
func TestMultiContainerSharedVolumeCheckpointRestore(t *testing.T) {
	compression := statefile.CompressionLevelNone

	conf := testutil.TestConfig(t)
	// Enable host-backed overlay.
	tempDir, err := os.MkdirTemp(testutil.TmpDir(), "overlay-filestore")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	defer os.RemoveAll(tempDir)
	if err := conf.Overlay2.Set("all:dir=" + tempDir); err != nil {
		t.Fatalf("error setting overlay2: %v", err)
	}

	rootDir, cleanupRoot, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatalf("error creating root dir: %v", err)
	}
	defer cleanupRoot()
	conf.RootDir = rootDir

	dir, err := os.MkdirTemp(testutil.TmpDir(), "checkpoint-test-shared")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatalf("error chmoding file: %q, %v", dir, err)
	}

	sharedDir, err := os.MkdirTemp(testutil.TmpDir(), "shared-vol")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	defer os.RemoveAll(sharedDir)
	if err := os.Chmod(sharedDir, 0777); err != nil {
		t.Fatalf("error chmoding file: %q, %v", sharedDir, err)
	}

	singleSharedDir, err := os.MkdirTemp(testutil.TmpDir(), "single-shared-vol")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	defer os.RemoveAll(singleSharedDir)
	if err := os.Chmod(singleSharedDir, 0777); err != nil {
		t.Fatalf("error chmoding file: %q, %v", singleSharedDir, err)
	}

	appSrc, err := testutil.FindFile("test/cmd/test_app/test_app")
	if err != nil {
		t.Fatal("Error finding test_app:", err)
	}

	setupSpecRoots := func(containerSpecs []*specs.Spec, ids []string) (func(), error) {
		var cleanupSpecRoots cleanup.Cleanup
		defer cleanupSpecRoots.Clean()
		for i, spec := range containerSpecs {
			contRootPath, err := os.MkdirTemp(testutil.TmpDir(), fmt.Sprintf("%s-root", ids[i]))
			if err != nil {
				return nil, fmt.Errorf("error creating root directory for container %d: %v", i, err)
			}
			cleanupSpecRoots.Add(func() { os.RemoveAll(contRootPath) })
			spec.Root.Path = contRootPath
			spec.Root.Readonly = false
			appDst := filepath.Join(contRootPath, "app")
			if err := copyFile(appSrc, appDst); err != nil {
				return nil, fmt.Errorf("error copying app binary from %q to %q: %v", appSrc, appDst, err)
			}
		}
		return cleanupSpecRoots.Release(), nil
	}

	testAppSleepArgv := []string{"/app", "reaper"}
	testSpecs, ids := createSpecs(
		testAppSleepArgv,
		testAppSleepArgv,
		testAppSleepArgv,
	)

	testSpecs[0].Annotations["dev.gvisor.spec.mount.shared-vol.share"] = "pod"
	testSpecs[0].Annotations["dev.gvisor.spec.mount.shared-vol.type"] = "tmpfs"
	testSpecs[0].Annotations["dev.gvisor.spec.mount.shared-vol.source"] = sharedDir

	sharedMount := specs.Mount{
		Destination: "/shared",
		Source:      sharedDir,
		Type:        "bind",
	}
	testSpecs[0].Mounts = append(testSpecs[0].Mounts, sharedMount)
	testSpecs[1].Mounts = append(testSpecs[1].Mounts, sharedMount)
	testSpecs[2].Mounts = append(testSpecs[2].Mounts, sharedMount)

	testSpecs[0].Annotations["dev.gvisor.spec.mount.single-shared-vol.share"] = "pod"
	testSpecs[0].Annotations["dev.gvisor.spec.mount.single-shared-vol.type"] = "tmpfs"
	testSpecs[0].Annotations["dev.gvisor.spec.mount.single-shared-vol.source"] = singleSharedDir

	singleSharedMount := specs.Mount{
		Destination: "/single_shared",
		Source:      singleSharedDir,
		Type:        "bind",
	}
	testSpecs[0].Mounts = append(testSpecs[0].Mounts, singleSharedMount)

	cleanupRoots, err := setupSpecRoots(testSpecs, ids)
	if err != nil {
		t.Fatalf("error setting up container roots: %v", err)
	}
	defer cleanupRoots()

	conts, cleanupConts, err := startContainers(conf, testSpecs, ids)
	if err != nil {
		t.Fatalf("error starting containers: %v", err)
	}
	defer cleanupConts()

	// Write file from root-container.
	if ws, err := execute(conf, conts[0], "/app", "fsTreeCreate", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared", "--seed=123"); err != nil || ws != 0 {
		t.Fatalf("Error writing to shared volume from root container, ws: %v, err: %v", ws, err)
	}

	// Write file to single-shared volume from root-container.
	if ws, err := execute(conf, conts[0], "/app", "fsTreeCreate", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/single_shared", "--seed=789"); err != nil || ws != 0 {
		t.Fatalf("Error writing to single shared volume from root container, ws: %v, err: %v", ws, err)
	}

	// Verify file is visible in sub-container.
	if ws, err := execute(conf, conts[1], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared", "--seed=123"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume from sub-container before checkpoint, ws: %v, err: %v", ws, err)
	}
	if ws, err := execute(conf, conts[2], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared", "--seed=123"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume from sub-container 2 before checkpoint, ws: %v, err: %v", ws, err)
	}

	// Write file from sub-container.
	if ws, err := execute(conf, conts[1], "/app", "fsTreeCreate", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared/sub", "--seed=456"); err != nil || ws != 0 {
		t.Fatalf("Error writing to shared volume from sub container, ws: %v, err: %v", ws, err)
	}

	// Verify file is visible in root-container.
	if ws, err := execute(conf, conts[0], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared/sub", "--seed=456"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume from root container before checkpoint, ws: %v, err: %v", ws, err)
	}
	if ws, err := execute(conf, conts[2], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared/sub", "--seed=456"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume from sub-container 2 before checkpoint, ws: %v, err: %v", ws, err)
	}

	if err := conts[0].Checkpoint(conf, dir, sandbox.CheckpointOpts{Compression: compression}); err != nil {
		t.Fatalf("error checkpointing container: %v", err)
	}

	newIds := make([]string, 0, len(ids))
	for range ids {
		newIds = append(newIds, testutil.RandomContainerID())
	}
	for _, spec := range testSpecs[1:] {
		spec.Annotations[specutils.ContainerdSandboxIDAnnotation] = newIds[0]
	}

	cleanupRootsNew, err := setupSpecRoots(testSpecs, newIds)
	if err != nil {
		t.Fatalf("error setting up container roots: %v", err)
	}
	defer cleanupRootsNew()

	newConts, newCleanup, err := restoreContainers(conf, testSpecs, newIds, dir)
	if err != nil {
		t.Fatalf("error restoring containers: %v", err)
	}
	defer newCleanup()

	// Verify data is restored in all containers.
	if ws, err := execute(conf, newConts[0], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared", "--seed=123"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume from root container after restore, ws: %v, err: %v", ws, err)
	}
	if ws, err := execute(conf, newConts[1], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared", "--seed=123"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume from sub-container after restore, ws: %v, err: %v", ws, err)
	}
	if ws, err := execute(conf, newConts[2], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared", "--seed=123"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume from sub-container 2 after restore, ws: %v, err: %v", ws, err)
	}
	if ws, err := execute(conf, newConts[0], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/single_shared", "--seed=789"); err != nil || ws != 0 {
		t.Fatalf("Error verifying single shared volume from root container after restore, ws: %v, err: %v", ws, err)
	}

	// Verify data from sub-container write.
	if ws, err := execute(conf, newConts[0], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared/sub", "--seed=456"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume sub-dir from root container after restore, ws: %v, err: %v", ws, err)
	}
	if ws, err := execute(conf, newConts[1], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared/sub", "--seed=456"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume sub-dir from sub-container after restore, ws: %v, err: %v", ws, err)
	}
	if ws, err := execute(conf, newConts[2], "/app", "fsTreeVerify", "--depth=1", "--file-per-level=1", "--file-size=10", "--target-dir=/shared/sub", "--seed=456"); err != nil || ws != 0 {
		t.Fatalf("Error verifying shared volume sub-dir from sub-container 2 after restore, ws: %v, err: %v", ws, err)
	}

	for _, c := range newConts {
		c.SignalContainer(unix.SIGKILL, false)
		c.Wait()
	}
}

// TestMultiContainerChainedCheckpointRestore tests that a multi-container
// sandbox that was restored from a split filesystem checkpoint can be
// checkpointed again, by chaining split checkpoint/restore 3 times.
//
// The sandbox runs two sub-containers, each storing its incrementing counter in
// a container-private tmpfs mount (saved via SplitFSCheckpointPaths) and
// writing the current value to an output file on the host once per second.
// Every iteration:
//  1. Checkpoints the sandbox with SplitFSCheckpointPaths targeting both
//     sub-containers' tmpfs mounts, verifies that the split filesystem image
//     files were created, and records the last counter each container wrote.
//  2. Destroys the containers, so that the restored ones don't conflict with
//     them, and recreates the host output files.
//  3. Restores the sandbox into containers with new IDs and checks that both
//     applications resumed counting from the counter preserved in the split
//     filesystem checkpoint, and that all containers are running.
func TestMultiContainerChainedCheckpointRestore(t *testing.T) {
	if !testutil.IsCheckpointSupported() {
		t.Skip("Checkpoint not supported")
	}

	// Skip overlay on default mounts because the test communicates progress
	// via output files on the host; each sub-container's counter file lives on
	// a dedicated tmpfs mount backed by a filestore via mount hints.
	for name, conf := range configs(t, true /* noOverlay */) {
		t.Run(name, func(t *testing.T) {
			testMultiContainerChainedCheckpointRestore(t, conf)
		})
	}
}

func testMultiContainerChainedCheckpointRestore(t *testing.T, conf *config.Config) {
	rootDir, cleanup, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatalf("error creating root dir: %v", err)
	}
	defer cleanup()
	conf.RootDir = rootDir

	testDir := makeTempDir(t, "chained-checkpoint-test")
	outputPath1 := filepath.Join(testDir, "output1")
	outputFile1 := resetOutputFile(t, outputPath1)
	outputPath2 := filepath.Join(testDir, "output2")
	outputFile2 := resetOutputFile(t, outputPath2)

	const (
		container1Name = "sub-container-1"
		container2Name = "sub-container-2"
		tmpfsMount1    = "/tmpfs1"
		tmpfsMount2    = "/tmpfs2"
	)

	counterFile1 := filepath.Join(tmpfsMount1, "counter")
	counterFile2 := filepath.Join(tmpfsMount2, "counter")
	script1 := fmt.Sprintf("echo 0 > %q; while true; do i=$(cat %q); echo $i >> %q; echo $((i+1)) > %q; sleep 1; done", counterFile1, counterFile1, outputPath1, counterFile1)
	script2 := fmt.Sprintf("echo 100 > %q; while true; do j=$(cat %q); echo $j >> %q; echo $((j+1)) > %q; sleep 1; done", counterFile2, counterFile2, outputPath2, counterFile2)
	testSpecs, ids := createSpecs(
		sleepCmd,
		[]string{"bash", "-c", script1},
		[]string{"bash", "-c", script2},
	)
	testSpecs[1].Annotations[specutils.ContainerdContainerNameAnnotation] = container1Name
	testSpecs[2].Annotations[specutils.ContainerdContainerNameAnnotation] = container2Name

	tmpfsSource1 := makeTempDir(t, "tmpfs-source-1")
	tmpfsSource2 := makeTempDir(t, "tmpfs-source-2")
	addTmpfsMountToContainer(testSpecs[0], testSpecs[1], "tmpfs1", tmpfsSource1, tmpfsMount1)
	addTmpfsMountToContainer(testSpecs[0], testSpecs[2], "tmpfs2", tmpfsSource2, tmpfsMount2)

	conts, cleanupConts, err := startContainers(conf, testSpecs, ids)
	if err != nil {
		t.Fatalf("error starting containers: %v", err)
	}
	// cleanupConts is replaced on every iteration below, so it must be called
	// through a closure to destroy the containers of the last iteration.
	defer func() { cleanupConts() }()

	// Wait until both applications have run and written initial output.
	if err := waitForFileNotEmpty(outputFile1); err != nil {
		t.Fatalf("Failed to wait for output file 1: %v", err)
	}
	if err := waitForFileNotEmpty(outputFile2); err != nil {
		t.Fatalf("Failed to wait for output file 2: %v", err)
	}

	hostCounter1 := filepath.Join(tmpfsSource1, "counter")
	hostCounter2 := filepath.Join(tmpfsSource2, "counter")
	checkHostFilesAbsent(t, hostCounter1, hostCounter2)

	iterCases := []struct {
		specPrefix string
		wantPrefix string
	}{
		{specPrefix: "", wantPrefix: checkpointfiles.FSCheckpointDir},
		{specPrefix: "custom/=", wantPrefix: "custom/"},
		{specPrefix: "custom=", wantPrefix: "custom"},
	}
	for iter, tc := range iterCases {
		checkpointDir := filepath.Join(testDir, fmt.Sprintf("checkpoint-%d", iter))
		if err := os.MkdirAll(checkpointDir, 0777); err != nil {
			t.Fatalf("iter %d: os.MkdirAll failed: %v", iter, err)
		}

		// Checkpoint root container with SplitFSCheckpointPaths targeting both
		// sub-containers' tmpfs mounts.
		checkpointOpts := sandbox.CheckpointOpts{
			Compression: statefile.CompressionLevelDefault,
			SplitFSCheckpointPaths: []string{
				tc.specPrefix + container1Name + ":" + tmpfsMount1,
				tc.specPrefix + container2Name + ":" + tmpfsMount2,
			},
		}
		if err := conts[0].Checkpoint(conf, checkpointDir, checkpointOpts); err != nil {
			t.Fatalf("iter %d: error checkpointing container: %v", iter, err)
		}

		checkFSCheckpointFiles(t, checkpointDir, tc.wantPrefix)

		lastNum1, err := readOutputNum(outputPath1, -1)
		if err != nil {
			t.Fatalf("iter %d: error reading outputFile1: %v", iter, err)
		}
		lastNum2, err := readOutputNum(outputPath2, -1)
		if err != nil {
			t.Fatalf("iter %d: error reading outputFile2: %v", iter, err)
		}

		// Destroy the current containers before restoring so there is no
		// identity or resource conflict with the restored ones.
		cleanupConts()
		cleanupConts = func() {}
		conts = nil

		// Delete and recreate output files before restoring.
		outputFile1 = resetOutputFile(t, outputPath1)
		outputFile2 = resetOutputFile(t, outputPath2)

		// Restore into new containers with fresh IDs.
		newIDs := make([]string, 0, len(ids))
		for range ids {
			newIDs = append(newIDs, testutil.RandomContainerID())
		}
		for _, spec := range testSpecs[1:] {
			spec.Annotations[specutils.ContainerdSandboxIDAnnotation] = newIDs[0]
		}

		restoredConts, restoredCleanup, err := restoreContainers(conf, testSpecs, newIDs, checkpointDir)
		if err != nil {
			t.Fatalf("iter %d: error restoring containers: %v", iter, err)
		}
		conts, cleanupConts = restoredConts, restoredCleanup

		// Wait until both applications have run after restore.
		if err := waitForFileNotEmpty(outputFile1); err != nil {
			t.Fatalf("iter %d: failed to wait for outputFile1 after restore: %v", iter, err)
		}
		if err := waitForFileNotEmpty(outputFile2); err != nil {
			t.Fatalf("iter %d: failed to wait for outputFile2 after restore: %v", iter, err)
		}
		checkHostFilesAbsent(t, hostCounter1, hostCounter2)

		firstNum1, err := readOutputNum(outputPath1, 0)
		if err != nil {
			t.Fatalf("iter %d: error reading outputFile1 first num: %v", iter, err)
		}
		firstNum2, err := readOutputNum(outputPath2, 0)
		if err != nil {
			t.Fatalf("iter %d: error reading outputFile2 first num: %v", iter, err)
		}

		if lastNum1+1 != firstNum1 {
			t.Errorf("iter %d: container 1 numbers not in order, previous: %d, next: %d", iter, lastNum1, firstNum1)
		}
		if lastNum2+1 != firstNum2 {
			t.Errorf("iter %d: container 2 numbers not in order, previous: %d, next: %d", iter, lastNum2, firstNum2)
		}

		for _, cont := range conts {
			state := cont.State()
			if state.Status != Running {
				t.Fatalf("iter %d: container %v is not running: %v", iter, cont.ID, state.Status)
			}
		}
	}
}

// resetOutputFile removes path, if it exists, and creates an empty file that
// the sandboxed application can write to. The file is closed when the test
// finishes.
func resetOutputFile(t *testing.T, path string) *os.File {
	t.Helper()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatalf("error removing %q: %v", path, err)
	}
	f, err := createWriteableOutputFile(path)
	if err != nil {
		t.Fatalf("error creating output file %q: %v", path, err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// TestMultiContainerCheckpointRestoreJoinPIDNamespace checks that a container
// started after restore joins a restored container's PID namespace by path.
func TestMultiContainerCheckpointRestoreJoinPIDNamespace(t *testing.T) {
	conf := testutil.TestConfig(t)
	setupTestRootDir(t, conf)

	dir, err := os.MkdirTemp(testutil.TmpDir(), "checkpoint-test")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatalf("error chmoding file: %q, %v", dir, err)
	}

	// The second container runs in a PID namespace of its own, named by path.
	const pidnsPath = "/tmp/shared-pidns"
	podSpecs, ids := createSpecs(sleepCmd, []string{"/bin/sleep", "1000"})
	podSpecs[1].Linux = &specs.Linux{
		Namespaces: []specs.LinuxNamespace{{Type: specs.PIDNamespace, Path: pidnsPath}},
	}
	conts, cleanup, err := startContainers(conf, podSpecs, ids)
	if err != nil {
		t.Fatalf("error starting containers: %v", err)
	}
	defer cleanup()
	if err := conts[0].Checkpoint(conf, dir, sandbox.CheckpointOpts{}); err != nil {
		t.Fatalf("error checkpointing: %v", err)
	}

	newIDs := []string{testutil.RandomContainerID(), testutil.RandomContainerID()}
	podSpecs[1].Annotations[specutils.ContainerdSandboxIDAnnotation] = newIDs[0]
	_, cleanupRestored, err := restoreContainers(conf, podSpecs, newIDs, dir)
	if err != nil {
		t.Fatalf("error restoring containers: %v", err)
	}
	defer cleanupRestored()

	// A new container naming the same path joins the restored namespace, where
	// the restored container's process is PID 1.
	joinSpec := testutil.NewSpecWithArgs("/bin/sleep", "2000")
	joinSpec.Annotations[specutils.ContainerdContainerTypeAnnotation] = specutils.ContainerdContainerTypeContainer
	joinSpec.Annotations[specutils.ContainerdSandboxIDAnnotation] = newIDs[0]
	joinSpec.Linux = &specs.Linux{
		Namespaces: []specs.LinuxNamespace{{Type: specs.PIDNamespace, Path: pidnsPath}},
	}
	joined, cleanupJoined, err := startContainers(conf, []*specs.Spec{joinSpec}, []string{testutil.RandomContainerID()})
	if err != nil {
		t.Fatalf("error starting container: %v", err)
	}
	defer cleanupJoined()
	out, err := executeCombinedOutput(conf, joined[0], nil, "/bin/cat", "/proc/1/cmdline")
	if err != nil {
		t.Fatalf("error reading /proc/1/cmdline: %v", err)
	}
	if got, want := strings.ReplaceAll(string(out), "\x00", " "), "/bin/sleep 1000 "; got != want {
		t.Errorf("PID 1 in the joined namespace runs %q, want %q", got, want)
	}
}

// TestMultiContainerCheckpointRestoreJoinCgroupNamespace checks that a
// container started after restore joins a restored container's cgroup
// namespace by path.
func TestMultiContainerCheckpointRestoreJoinCgroupNamespace(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.InSandboxCgroup = config.InSandboxCgroupV2
	setupTestRootDir(t, conf)

	dir, err := os.MkdirTemp(testutil.TmpDir(), "checkpoint-test")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatalf("error chmoding file: %q, %v", dir, err)
	}

	// The second container runs in a cgroup namespace of its own, named by
	// path.
	const cgroupnsPath = "/tmp/shared-cgroupns"
	mnt := specs.Mount{Destination: "/sys/fs/cgroup", Type: "cgroup"}
	withCgroupNamespace := func(spec *specs.Spec) {
		spec.Mounts = append(spec.Mounts, mnt)
		spec.Linux = &specs.Linux{
			Namespaces: []specs.LinuxNamespace{{Type: specs.CgroupNamespace, Path: cgroupnsPath}},
		}
		createSharedMount(mnt, "test-mount", spec)
	}
	podSpecs, ids := createSpecs(sleepCmd, sleepCmd)
	createSharedMount(mnt, "test-mount", podSpecs[0])
	withCgroupNamespace(podSpecs[1])
	conts, cleanup, err := startContainers(conf, podSpecs, ids)
	if err != nil {
		t.Fatalf("error starting containers: %v", err)
	}
	defer cleanup()
	if err := conts[0].Checkpoint(conf, dir, sandbox.CheckpointOpts{}); err != nil {
		t.Fatalf("error checkpointing: %v", err)
	}

	newIDs := []string{testutil.RandomContainerID(), testutil.RandomContainerID()}
	podSpecs[1].Annotations[specutils.ContainerdSandboxIDAnnotation] = newIDs[0]
	restored, cleanupRestored, err := restoreContainers(conf, podSpecs, newIDs, dir)
	if err != nil {
		t.Fatalf("error restoring containers: %v", err)
	}
	defer cleanupRestored()

	joinSpec := testutil.NewSpecWithArgs(sleepCmd...)
	joinSpec.Annotations[specutils.ContainerdContainerTypeAnnotation] = specutils.ContainerdContainerTypeContainer
	joinSpec.Annotations[specutils.ContainerdSandboxIDAnnotation] = newIDs[0]
	withCgroupNamespace(joinSpec)
	joined, cleanupJoined, err := startContainers(conf, []*specs.Spec{joinSpec}, []string{testutil.RandomContainerID()})
	if err != nil {
		t.Fatalf("error starting container: %v", err)
	}
	defer cleanupJoined()

	cgroupNamespace := func(c *Container) string {
		t.Helper()
		out, err := executeCombinedOutput(conf, c, nil, "/bin/readlink", "/proc/self/ns/cgroup")
		if err != nil {
			t.Fatalf("error reading the cgroup namespace of %q: %v", c.ID, err)
		}
		return strings.TrimSpace(string(out))
	}
	if got, want := cgroupNamespace(joined[0]), cgroupNamespace(restored[1]); got != want {
		t.Errorf("new container is in cgroup namespace %q, want the restored container's %q", got, want)
	}
}

// TestMultiContainerCheckpointRestoreStartSubcontainer checks that `runsc start`
// on a sub-container of a restoring sandbox restores that sub-container.
func TestMultiContainerCheckpointRestoreStartSubcontainer(t *testing.T) {
	for name, conf := range configs(t, true /* noOverlay */) {
		t.Run(name+"/start", func(t *testing.T) {
			testMultiContainerCheckpointRestoreStartSubcontainer(t, conf, false /* explicitRestore */)
		})
		t.Run(name+"/restore", func(t *testing.T) {
			testMultiContainerCheckpointRestoreStartSubcontainer(t, conf, true /* explicitRestore */)
		})
	}
}

func testMultiContainerCheckpointRestoreStartSubcontainer(t *testing.T, conf *config.Config, explicitRestore bool) {
	setupTestRootDir(t, conf)

	dir, err := os.MkdirTemp(testutil.TmpDir(), "checkpoint-test")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatalf("error chmoding file: %q, %v", dir, err)
	}

	podSpecs, ids := createSpecs(sleepCmd, sleepCmd)
	conts, cleanup, err := startContainers(conf, podSpecs, ids)
	if err != nil {
		t.Fatalf("error starting containers: %v", err)
	}
	defer cleanup()
	if err := conts[0].Checkpoint(conf, dir, sandbox.CheckpointOpts{}); err != nil {
		t.Fatalf("error checkpointing: %v", err)
	}

	newIDs := []string{testutil.RandomContainerID(), testutil.RandomContainerID()}
	podSpecs[1].Annotations[specutils.ContainerdSandboxIDAnnotation] = newIDs[0]
	cgroupPath := "/" + newIDs[0]
	subtreeControlErr := unix.Access("/sys/fs/cgroup/cgroup.subtree_control", unix.W_OK)
	if subtreeControlErr == nil {
		// Give the restored sandbox a CPU limit below its lifecycle CPU limit.
		podSpecs[0].Linux = &specs.Linux{
			CgroupsPath: cgroupPath,
			Resources: &specs.LinuxResources{
				CPU: &specs.LinuxCPU{Quota: new(int64(25000)), Period: new(uint64(100000))},
			},
		}
	}
	restored := make([]*Container, 0, len(podSpecs))
	for i, spec := range podSpecs {
		bundle, cleanupBundle, err := testutil.SetupBundleDir(spec)
		if err != nil {
			t.Fatalf("error setting up bundle: %v", err)
		}
		defer cleanupBundle()
		c, err := New(conf, Args{ID: newIDs[i], Spec: spec, BundleDir: bundle, CheckpointDirPath: dir})
		if err != nil {
			t.Fatalf("error creating container %q: %v", newIDs[i], err)
		}
		defer c.Destroy()
		restored = append(restored, c)
	}
	if subtreeControlErr == nil {
		// The subcontainer was created with a copy of the original limit.
		res := &specs.LinuxResources{CPU: &specs.LinuxCPU{Quota: new(int64(50000)), Period: new(uint64(100000))}}
		if err := restored[0].Update(conf, res); err != nil {
			t.Fatalf("error updating the root container's CPU limit: %v", err)
		}
	}
	if err := restored[0].Restore(conf, dir, sandbox.DirectIOOff, false /* background */, nil /* networkArgs */); err != nil {
		t.Fatalf("error restoring the root container: %v", err)
	}
	if explicitRestore {
		err = restored[1].Restore(conf, dir, sandbox.DirectIOOff, false /* background */, nil /* networkArgs */)
	} else {
		err = restored[1].Start(conf)
	}
	if err != nil {
		t.Fatalf("error starting the sub-container in a restoring sandbox: %v", err)
	}
	if err := restored[0].WaitRestore(); err != nil {
		t.Fatalf("error waiting for restore: %v", err)
	}
	if _, err := executeCombinedOutput(conf, restored[1], nil, "/bin/true"); err != nil {
		t.Errorf("error executing in the restored sub-container: %v", err)
	}
	if subtreeControlErr != nil {
		t.Logf("Skipping cpu.max check: cgroup.subtree_control is unavailable: %v", subtreeControlErr)
		return
	}
	cpuMax, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", cgroupPath, "cpu.max"))
	if err != nil {
		t.Fatalf("error reading the sandbox CPU limit: %v", err)
	}
	if got, want := strings.TrimSpace(string(cpuMax)), "50000 100000"; got != want {
		t.Errorf("sandbox cpu.max is %q after the last container was restored, want %q", got, want)
	}
}

// restoreNoRootContainer restores imagePath into a new sandbox sbID with no root
// container, then restores subSpecs in checkpoint order.
func restoreNoRootContainer(t *testing.T, conf *config.Config, imagePath, sbID string, subSpecs []*specs.Spec) (*Container, []*Container) {
	t.Helper()
	return restoreSandbox(t, conf, imagePath, noRootContainerSandboxSpec(), sbID, true /* noRootContainer */, false /* background */, subSpecs)
}

// restoreSandbox restores imagePath into a new sandbox sbID created from
// sbSpec, then restores subSpecs in checkpoint order.
func restoreSandbox(t *testing.T, conf *config.Config, imagePath string, sbSpec *specs.Spec, sbID string, noRootContainer, background bool, subSpecs []*specs.Spec) (*Container, []*Container) {
	t.Helper()

	restoreOne := func(spec *specs.Spec, id string, noRootContainer bool) *Container {
		t.Helper()
		bundle, cleanupBundle, err := testutil.SetupBundleDir(spec)
		if err != nil {
			t.Fatalf("error setting up bundle: %v", err)
		}
		t.Cleanup(cleanupBundle)
		c, err := New(conf, Args{ID: id, Spec: spec, BundleDir: bundle, CheckpointDirPath: imagePath, NoRootContainer: noRootContainer})
		if err != nil {
			t.Fatalf("error creating container %q: %v", id, err)
		}
		t.Cleanup(func() { c.Destroy() })
		if err := c.Restore(conf, imagePath, sandbox.DirectIOOff, background, nil /* networkArgs */); err != nil {
			t.Fatalf("error restoring container %q: %v", id, err)
		}
		return c
	}
	sb := restoreOne(sbSpec, sbID, noRootContainer)
	var subs []*Container
	for _, spec := range subSpecs {
		subs = append(subs, restoreOne(spec, testutil.RandomContainerID(), false /* noRootContainer */))
	}
	if err := sb.WaitRestore(); err != nil {
		t.Fatalf("error waiting for restore: %v", err)
	}
	return sb, subs
}

// checkpointNoRootContainer checkpoints sandbox sb into imagePath and waits for
// it to exit.
func checkpointNoRootContainer(t *testing.T, conf *config.Config, sb *Container, imagePath string, opts sandbox.CheckpointOpts) {
	t.Helper()

	if err := sb.Checkpoint(conf, imagePath, opts); err != nil {
		t.Fatalf("error checkpointing sandbox: %v", err)
	}
	// The sandbox exits without waiting for `runsc delete`.
	if sandboxRunning(t, sb) {
		t.Fatalf("sandbox %q still running after checkpoint", sb.ID)
	}
}

func runContainerCLI(t *testing.T, conf *config.Config, args ...string) ([]byte, error) {
	t.Helper()
	return runContainerCLIWithStdin(t, conf, nil, args...)
}

func runContainerCLIWithStdin(t *testing.T, conf *config.Config, stdin *os.File, args ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, specutils.ExePath, append(conf.ToFlags(), args...)...)
	output, err := os.CreateTemp(t.TempDir(), "runsc-output")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	if stdin != nil {
		cmd.Stdin = stdin
	}
	cmd.Stdout, cmd.Stderr = output, output
	err = cmd.Run()
	data, readErr := os.ReadFile(output.Name())
	if readErr != nil {
		t.Fatal(readErr)
	}
	return data, err
}

func runRestoreCLI(t *testing.T, conf *config.Config, args ...string) {
	t.Helper()
	if output, err := runContainerCLI(t, conf, append([]string{"restore"}, args...)...); err != nil {
		t.Fatalf("runsc restore %v: %v\n%s", args, err, output)
	}
}

func startDeferredNoRootContainerSandbox(t *testing.T, conf *config.Config, sbID string, useCLI bool) *Container {
	t.Helper()
	spec := noRootContainerSandboxSpec()
	bundle, cleanupBundle, err := testutil.SetupBundleDir(spec)
	if err != nil {
		t.Fatalf("error setting up sandbox bundle: %v", err)
	}
	t.Cleanup(cleanupBundle)
	var sb *Container
	if useCLI {
		runRestoreCLI(t, conf, "--bundle", bundle, "--no-root-container", sbID)
		sb, err = Load(conf.RootDir, FullID{SandboxID: sbID, ContainerID: sbID}, LoadOpts{Exact: true})
	} else {
		sb, err = New(conf, Args{ID: sbID, Spec: spec, BundleDir: bundle, NoRootContainer: true})
	}
	if err != nil {
		t.Fatalf("error creating sandbox: %v", err)
	}
	t.Cleanup(func() {
		if err := sb.Destroy(); err != nil {
			t.Errorf("error destroying sandbox: %v", err)
		}
	})
	if !useCLI {
		if err := sb.Restore(conf, "", sandbox.DirectIOOff, false /* background */, nil /* networkArgs */); err != nil {
			t.Fatalf("error deferring checkpoint restore: %v", err)
		}
	}
	if !sb.Sandbox.DeferCheckpoint {
		t.Fatal("restore without an image path did not prepare a deferred sandbox")
	}
	return sb
}

func newDeferredRestoreSubcontainer(t *testing.T, conf *config.Config, sbID, imagePath string, args ...string) *Container {
	t.Helper()
	spec := noRootContainerSubSpec(sbID, args...)
	bundle, cleanupBundle, err := testutil.SetupBundleDir(spec)
	if err != nil {
		t.Fatalf("error setting up container bundle: %v", err)
	}
	t.Cleanup(cleanupBundle)
	c, err := New(conf, Args{ID: testutil.RandomContainerID(), Spec: spec, BundleDir: bundle, CheckpointDirPath: imagePath})
	if err != nil {
		t.Fatalf("error creating container: %v", err)
	}
	t.Cleanup(func() { c.Destroy() })
	return c
}

func waitForRestore(t *testing.T, c *Container) error {
	t.Helper()
	wait := make(chan error, 1)
	go func() { wait <- c.WaitRestore() }()
	return restoreWaitResult(t, c, wait)
}

func restoreWaitResult(t *testing.T, c *Container, wait <-chan error) error {
	t.Helper()
	select {
	case err := <-wait:
		return err
	case <-time.After(10 * time.Second):
		return fmt.Errorf("waiting for restore of %q timed out", c.ID)
	}
}

func createNoRootContainerCheckpoint(t *testing.T, conf *config.Config) string {
	t.Helper()
	dir := checkpointDir(t)
	sbID := testutil.RandomContainerID()
	sb := startNoRootContainerSandbox(t, conf, sbID)
	startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */)
	startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */)
	checkpointNoRootContainer(t, conf, sb, dir, sandbox.CheckpointOpts{Compression: statefile.CompressionLevelNone})
	return dir
}

func withoutRootState(t *testing.T, root *Container, fn func()) {
	t.Helper()
	rootState := root.Saver.statePath()
	unavailable := rootState + ".unavailable"
	if err := os.Rename(rootState, unavailable); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Rename(unavailable, rootState); err != nil {
			t.Error(err)
		}
	}()
	fn()
}

func TestNoRootChildStartAfterFailedPoststartHook(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			setupTestRootDir(t, conf)
			rootSpec := noRootContainerSandboxSpec()
			rootSpec.Hooks = &specs.Hooks{Poststart: []specs.Hook{{Path: "/bin/false"}}}
			root, err := New(conf, Args{ID: testutil.RandomContainerID(), Spec: rootSpec, BundleDir: newBundleDir(t, rootSpec), NoRootContainer: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { root.Destroy() })
			if err := root.Start(conf); err == nil || !strings.Contains(err.Error(), "/bin/false") {
				t.Fatalf("root.Start() = %v, want poststart hook failure", err)
			}
			savedRoot, err := Load(conf.RootDir, FullID{SandboxID: root.ID, ContainerID: root.ID}, LoadOpts{Exact: true, SkipCheck: true, ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			if savedRoot.Status != Created {
				t.Fatalf("saved root status = %v, want Created", savedRoot.Status)
			}
			spec := noRootContainerSubSpec(root.ID, "/bin/sleep", "1000")
			child, err := New(conf, Args{ID: testutil.RandomContainerID(), Spec: spec, BundleDir: newBundleDir(t, spec)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { child.Destroy() })
			if err := child.Start(conf); err != nil {
				t.Fatalf("child.Start() after root poststart hook failure: %v", err)
			}
		})
	}
}

func TestDeferredRestoreRetryWithSelfFilestore(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			setupTestRootDir(t, conf)
			if err := conf.Overlay2.Set("root:self"); err != nil {
				t.Fatal(err)
			}
			originalID := testutil.RandomContainerID()
			original := startNoRootContainerSandbox(t, conf, originalID)
			spec := testAppNoRootContainerSubSpec(t, originalID)
			originalChild, err := New(conf, Args{ID: testutil.RandomContainerID(), Spec: spec, BundleDir: newBundleDir(t, spec)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { originalChild.Destroy() })
			pipe, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer pipe.Close()
			writer.Close()
			withoutRootState(t, original, func() {
				// Match restore's regular-file outputs and pipe stdin.
				if output, err := runContainerCLIWithStdin(t, conf, pipe, "start", originalChild.ID); err != nil {
					t.Fatalf("ordinary no-root start with unavailable root metadata: %v\n%s", err, output)
				}
			})
			imagePath := checkpointDir(t)
			checkpointNoRootContainer(t, conf, original, imagePath, sandbox.CheckpointOpts{Compression: statefile.CompressionLevelNone})

			sbID := testutil.RandomContainerID()
			rootSpec := noRootContainerSandboxSpec()
			restored, err := New(conf, Args{ID: sbID, Spec: rootSpec, BundleDir: newBundleDir(t, rootSpec), NoRootContainer: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { restored.Destroy() })
			spec.Annotations[specutils.ContainerdSandboxIDAnnotation] = sbID
			child, err := New(conf, Args{ID: testutil.RandomContainerID(), Spec: spec, BundleDir: newBundleDir(t, spec)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { child.Destroy() })

			filestore := sentryapi.SelfFilestorePath(spec.Root.Path, sbID)
			checkRejectedWithStdin := func(want string, stdin *os.File, args ...string) {
				t.Helper()
				output, cliErr := runContainerCLIWithStdin(t, conf, stdin, args...)
				if _, err := os.Stat(filestore); !os.IsNotExist(err) {
					t.Fatalf("Stat(%q) after runsc %v = %v, want not exist", filestore, args, err)
				}
				if cliErr == nil || !strings.Contains(string(output), want) {
					t.Fatalf("runsc %v: %v, want %q in output\n%s", args, cliErr, want, output)
				}
			}
			checkRejected := func(want string, args ...string) {
				t.Helper()
				checkRejectedWithStdin(want, nil, args...)
			}
			withoutRootState(t, restored, func() {
				checkRejected("sandbox is not ready", "start", child.ID)
				checkRejected("sandbox is not ready", "restore", "--detach", "--image-path", imagePath, child.ID)
			})
			// Prepare after creating the child so its on-disk sandbox
			// metadata predates the deferred restore.
			// Complete preparation in the Sentry first, while leaving the
			// original pre-restore root metadata visible to child commands.
			if err := restored.Sandbox.Restore(conf, restored.Spec, restored.ID, "", sandbox.DirectIOOff, false, nil); err != nil {
				t.Fatal(err)
			}
			checkRejected("retry after starting the root container or preparing its restore", "start", child.ID)
			checkRejected("retry after starting the root container or preparing its restore", "restore", "--detach", "--image-path", imagePath, child.ID)
			if err := restored.modify(func() error {
				restored.changeStatus(Running)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			checkRejected("--image-path", "start", child.ID)
			checkRejected("the child is pre-created and the deferred checkpoint is bound", "restore", "--detach", child.ID)
			checkRejected("opening deferred checkpoint", "restore", "--detach", "--image-path", filepath.Join(t.TempDir(), "missing"), child.ID)
			// The child snapshot predates root preparation. If the root
			// state cannot be read, the Sentry still knows the mode.
			withoutRootState(t, restored, func() {
				checkRejected("--image-path", "start", child.ID)
				checkRejected("opening deferred checkpoint", "restore", "--detach", "--image-path", filepath.Join(t.TempDir(), "missing"), child.ID)
			})
			splitDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(splitDir, checkpointfiles.FSCheckpointManifestFileName), nil, 0600); err != nil {
				t.Fatal(err)
			}
			checkRejected("cannot restore split filesystem checkpoint in deferred mode", "restore", "--detach", "--image-path", splitDir, child.ID)
			for _, name := range []string{checkpointfiles.StateFileName, checkpointfiles.PagesFileName, checkpointfiles.PagesMetadataFileName} {
				filePath := filepath.Join(imagePath, name)
				savedPath := filePath + ".saved"
				if err := os.Rename(filePath, savedPath); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filePath, 0700); err != nil {
					t.Fatal(err)
				}
				restoreArgs := []string{"restore", "--detach", "--direct-io=off", "--image-path", imagePath, child.ID}
				checkRejected("not a regular checkpoint file", restoreArgs...)
				if err := os.Remove(filePath); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(filePath, 0600); err != nil {
					t.Fatal(err)
				}
				checkRejected("not a regular checkpoint file", restoreArgs...)
				if err := os.Remove(filePath); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(savedPath, filePath); err != nil {
					t.Fatal(err)
				}
			}
			gcsOpts := filepath.Join(imagePath, "gcs_opts.json")
			if err := unix.Mkfifo(gcsOpts, 0600); err != nil {
				t.Fatal(err)
			}
			checkRejected("not a regular checkpoint file", "restore", "--detach", "--image-path", imagePath, child.ID)
			if err := os.Remove(gcsOpts); err != nil {
				t.Fatal(err)
			}
			// Bind through a directory FD to keep the socket address short.
			// The valid local checkpoint must not mask a failed GCS config open.
			imageDir, err := os.Open(imagePath)
			if err != nil {
				t.Fatal(err)
			}
			defer imageDir.Close()
			sock, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(sock)
			if err := unix.Bind(sock, &unix.SockaddrUnix{Name: fmt.Sprintf("/proc/self/fd/%d/gcs_opts.json", imageDir.Fd())}); err != nil {
				t.Fatal(err)
			}
			checkRejected("gcs_opts.json: "+unix.ENXIO.Error(), "restore", "--detach", "--image-path", imagePath, child.ID)
			if status, err := restored.Sandbox.RestoreStatus(); err != nil || status == nil || status.CheckpointBound {
				t.Fatalf("RestoreStatus() after invalid GCS config = (%v, %v), want unbound", status, err)
			}
			if err := os.Remove(gcsOpts); err != nil {
				t.Fatal(err)
			}
			dirInput, err := os.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer dirInput.Close()
			checkRejectedWithStdin("cannot pass directory", dirInput, "restore", "--detach", "--image-path", imagePath, child.ID)
			if output, err := runContainerCLIWithStdin(t, conf, pipe, "restore", "--detach", "--image-path", imagePath, child.ID); err != nil {
				t.Fatalf("restore with a pipe on stdin: %v\n%s", err, output)
			}
			if err := waitForRestore(t, restored); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filestore); err != nil {
				t.Fatalf("Stat(%q) after restore: %v", filestore, err)
			}
			if output, err := runContainerCLI(t, conf, "delete", "--force", child.ID); err != nil {
				t.Fatalf("runsc delete: %v\n%s", err, output)
			}
			if _, err := os.Stat(filestore); !os.IsNotExist(err) {
				t.Fatalf("Stat(%q) after deleting the restored child = %v, want not exist", filestore, err)
			}
		})
	}
}

func TestDeferredRestoreGoferFailureKeepsUnownedFilestores(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			setupTestRootDir(t, conf)
			imagePath := createNoRootContainerCheckpoint(t, conf)
			sbID := testutil.RandomContainerID()
			sb := startDeferredNoRootContainerSandbox(t, conf, sbID, false /* useCLI */)
			first := newDeferredRestoreSubcontainer(t, conf, sbID, imagePath, sleepCmd...)
			if err := first.Restore(conf, imagePath, sandbox.DirectIOOff, false, nil); err != nil {
				t.Fatal(err)
			}

			if err := conf.Overlay2.Set("all:self"); err != nil {
				t.Fatal(err)
			}
			mountDir, blockedDir := t.TempDir(), t.TempDir()
			filestore := sentryapi.SelfFilestorePath(mountDir, sbID)
			blockingFile := sentryapi.SelfFilestorePath(blockedDir, sbID)
			if err := os.WriteFile(blockingFile, []byte("existing"), 0600); err != nil {
				t.Fatal(err)
			}
			spec := noRootContainerSubSpec(sbID, sleepCmd...)
			spec.Root.Readonly = true
			spec.Mounts = []specs.Mount{
				{Type: "bind", Source: mountDir, Destination: "/mnt"},
				{Type: "bind", Source: blockedDir, Destination: "/blocked"},
			}
			child, err := New(conf, Args{ID: testutil.RandomContainerID(), Spec: spec, BundleDir: newBundleDir(t, spec)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { child.Destroy() })
			startErr := child.Start(conf)
			waitErr := waitForRestore(t, sb)
			if startErr == nil || waitErr == nil || startErr.Error() != waitErr.Error() || !strings.Contains(waitErr.Error(), "already has a filestore") {
				t.Fatalf("Start() = %v, WaitRestore() = %v, want the same Gofer setup failure", startErr, waitErr)
			}
			checkDeferredRestoreStopped(t, sb, waitErr, first, child)
			if err := child.Destroy(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filestore); err != nil {
				t.Errorf("unaccepted filestore after Destroy(): %v", err)
			}
			if got, err := os.ReadFile(blockingFile); err != nil || string(got) != "existing" {
				t.Errorf("existing filestore after Destroy() = %q, %v", got, err)
			}
		})
	}
}

func TestDeferredRestoreReportsSetupFailureBeforeRPC(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			setupTestRootDir(t, conf)
			conf.AllowRootfsTarAnnotation = true
			imagePath := createNoRootContainerCheckpoint(t, conf)
			id := testutil.RandomContainerID()
			sb := startDeferredNoRootContainerSandbox(t, conf, id, false /* useCLI */)
			first := newDeferredRestoreSubcontainer(t, conf, id, imagePath, sleepCmd...)
			if err := first.Restore(conf, imagePath, sandbox.DirectIOOff, false, nil); err != nil {
				t.Fatal(err)
			}

			spec := noRootContainerSubSpec(id, sleepCmd...)
			spec.Root.Readonly = false
			spec.Annotations[specutils.ContainerdContainerNameAnnotation] = "last"
			spec.Annotations[specutils.AnnotationRootfsUpperTar+".last"] = filepath.Join(t.TempDir(), "missing.tar")
			last, err := New(conf, Args{ID: testutil.RandomContainerID(), Spec: spec, BundleDir: newBundleDir(t, spec)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { last.Destroy() })
			// Start opens the upper tar after creating the child Gofer but
			// before sending StartSubcontainer.
			startErr := last.Start(conf)
			if last.GoferPid.Load() == 0 {
				t.Fatal("Start failed before creating the child Gofer")
			}
			waitErr := waitForRestore(t, sb)
			if startErr == nil || waitErr == nil || startErr.Error() != waitErr.Error() ||
				!strings.Contains(waitErr.Error(), "opening rootfs upper tar file") {
				t.Fatalf("Start() = %v, WaitRestore() = %v, want the same local setup error", startErr, waitErr)
			}
			checkDeferredRestoreStopped(t, sb, waitErr, first, last)
			if output, err := runContainerCLI(t, conf, "wait", "--restore", id); err == nil || !strings.Contains(string(output), waitErr.Error()) {
				t.Fatalf("runsc wait --restore = %v, want %q in output\n%s", err, waitErr, output)
			}
		})
	}
}

func newCPUUpdateTestCgroup(t *testing.T) cgroup.CgroupJSON {
	t.Helper()
	var dir string
	if parent := os.Getenv("GVISOR_TEST_CGROUP_PARENT"); parent != "" {
		var err error
		dir, err = os.MkdirTemp(parent, "gvisor-restore-cpu-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Remove(dir); err != nil {
				t.Error(err)
			}
		})
		t.Logf("using delegated cgroup %s", dir)
	} else {
		dir = t.TempDir()
		for name, value := range map[string]string{"cpu.max": "max 100000", "cpu.max.burst": "0", "memory.max": "max"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	var cg cgroup.CgroupJSON
	data := fmt.Sprintf(`{"cgroupv2":{"mountpoint":%q,"path":"/","controllers":["cpu","cpuset","io","memory","pids"],"own":[%q]}}`, dir, dir)
	if err := json.Unmarshal([]byte(data), &cg); err != nil {
		t.Fatal(err)
	}
	return cg
}

func TestUpdateCPULimitAndBurst(t *testing.T) {
	if os.Getenv("GVISOR_TEST_CGROUP_PARENT") == "" {
		t.Skip("requires a writable cgroup v2 parent")
	}
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			setupTestRootDir(t, conf)
			containerSpecs, ids := createSpecs(sleepCmd)
			containers, cleanup, err := startContainers(conf, containerSpecs, ids)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(cleanup)
			root := containers[0]
			cg := newCPUUpdateTestCgroup(t)
			oldCG, oldLimits := root.Sandbox.CgroupJSON, root.Sandbox.CPULimits
			t.Cleanup(func() { root.Sandbox.CgroupJSON, root.Sandbox.CPULimits = oldCG, oldLimits })

			ociQuota := int64(100000)
			for _, tc := range []struct {
				name         string
				initialQuota string
				quota        string
				burst        string
				cpu          *specs.LinuxCPU
			}{
				{
					name:         "burst_exceeds_quota",
					initialQuota: "100000 100000",
					quota:        "25000 100000",
					burst:        "10000",
				},
				{
					name:         "quota_plus_burst_exceeds_maximum",
					initialQuota: "max 100000",
					quota:        fmt.Sprintf("%d 100000", linux.CFSMaxQuota-10000),
					burst:        "5000",
					cpu:          &specs.LinuxCPU{Quota: &ociQuota},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					initial := &specs.LinuxResources{Unified: map[string]string{"cpu.max": tc.initialQuota, "cpu.max.burst": "50000"}}
					if err := cg.Cgroup.Update(initial); err != nil {
						t.Fatal(err)
					}
					if err := root.modify(func() error {
						root.Sandbox.CgroupJSON = cg
						root.Spec.Linux.Resources = initial
						return nil
					}); err != nil {
						t.Fatal(err)
					}
					update := &specs.LinuxResources{
						CPU:     tc.cpu,
						Unified: map[string]string{"cpu.max": tc.quota, "cpu.max.burst": tc.burst},
					}
					if err := root.Update(conf, update); err != nil {
						t.Fatalf("updating cpu.max and cpu.max.burst: %v", err)
					}
					for name, want := range update.Unified {
						got, err := os.ReadFile(filepath.Join(cg.Cgroup.MakePath(""), name))
						if err != nil || strings.TrimSpace(string(got)) != want {
							t.Errorf("%s = %q, %v, want %q", name, got, err, want)
						}
					}
				})
			}
		})
	}
}

func TestDeferredRestoreUpdateCPULimit(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			setupTestRootDir(t, conf)
			if err := conf.SandboxLifecycleCPUPolicy.Set("max(4x,1000m)"); err != nil {
				t.Fatal(err)
			}
			image := createNoRootContainerCheckpoint(t, conf)
			fullUpdate := &specs.LinuxResources{
				CPU:    &specs.LinuxCPU{Quota: new(int64(50000)), Period: new(uint64(100000))},
				Memory: &specs.LinuxMemory{Limit: new(int64(1 << 30))},
			}
			for _, tc := range []struct {
				name        string
				skipHandoff bool
				noOldQuota  bool
				saveMaxOnly bool
				lowerBurst  bool
				cliUpdates  bool
			}{
				{name: "retry after restore"},
				{name: "lost handoff", skipHandoff: true},
				{name: "rollback without saved quota", noOldQuota: true},
				{name: "rollback with saved quota only", noOldQuota: true, saveMaxOnly: true},
				{name: "lower quota and burst after restore", lowerBurst: true},
				{name: "consecutive CLI updates", cliUpdates: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					id := testutil.RandomContainerID()
					root := startDeferredNoRootContainerSandbox(t, conf, id, false /* useCLI */)
					first := newDeferredRestoreSubcontainer(t, conf, id, image, sleepCmd...)
					last := newDeferredRestoreSubcontainer(t, conf, id, image, sleepCmd...)

					// Only the root's resource writes use this test cgroup.
					// The Sentry, both child RPCs, and the root Saver are real.
					cg := newCPUUpdateTestCgroup(t)
					dir := cg.Cgroup.MakePath("")
					oldCG, oldLimits := root.Sandbox.CgroupJSON, root.Sandbox.CPULimits
					t.Cleanup(func() { root.Sandbox.CgroupJSON, root.Sandbox.CPULimits = oldCG, oldLimits })

					initial := &specs.LinuxResources{CPU: &specs.LinuxCPU{Quota: new(int64(25000)), Period: new(uint64(100000))}}
					limits := newCPULimits(conf, initial, false)
					initialCgroup := &specs.LinuxResources{CPU: &limits.Lifecycle}
					pendingQuota, burst := "100000 100000", "0"
					if tc.noOldQuota {
						initial, limits = &specs.LinuxResources{}, nil
						pendingQuota, burst = "max 20000", "50000"
						initialCgroup = &specs.LinuxResources{Unified: map[string]string{"cpu.max": pendingQuota, "cpu.max.burst": burst}}
						if tc.saveMaxOnly {
							// Model saved state with a one-field cpu.max.
							initial.Unified = map[string]string{"cpu.max": "max"}
						}
					}
					if err := cg.Cgroup.Update(initialCgroup); err != nil {
						t.Fatal(err)
					}
					if err := root.modify(func() error {
						root.Sandbox.CgroupJSON = cg
						root.Sandbox.CPULimits = limits
						root.Spec.Linux.Resources = initial
						return nil
					}); err != nil {
						t.Fatal(err)
					}

					checkFile := func(name, want string) {
						t.Helper()
						got, err := os.ReadFile(filepath.Join(dir, name))
						if err != nil || strings.TrimSpace(string(got)) != want {
							t.Fatalf("%s = %q, %v, want %q", name, got, err, want)
						}
					}
					rejectUpdate := func(res *specs.LinuxResources, wantErr string) {
						t.Helper()
						before, err := os.ReadFile(root.Saver.statePath())
						if err != nil {
							t.Fatal(err)
						}
						err = root.Update(conf, res)
						if err == nil || !strings.Contains(err.Error(), wantErr) {
							t.Fatalf("Update() = %v, want %q", err, wantErr)
						}
						after, err := os.ReadFile(root.Saver.statePath())
						if err != nil || string(after) != string(before) {
							t.Fatalf("rejected Update changed saved state, read error: %v", err)
						}
					}
					update := func(res, want *specs.LinuxResources) {
						t.Helper()
						if err := root.Update(conf, res); err != nil {
							t.Fatal(err)
						}
						saved, err := Load(conf.RootDir, root.Saver.ID, LoadOpts{Exact: true, SkipCheck: true, ReadOnly: true})
						if err != nil {
							t.Fatal(err)
						}
						got, err := json.Marshal(saved.Spec.Linux.Resources)
						if err != nil {
							t.Fatal(err)
						}
						wantJSON, err := json.Marshal(want)
						if err != nil || string(got) != string(wantJSON) {
							t.Fatalf("saved resources = %s, want %s (marshal error: %v)", got, wantJSON, err)
						}
					}
					checkPending := func() {
						t.Helper()
						rejectUpdate(fullUpdate, "retry after restore completes")
						checkFile("cpu.max", pendingQuota)
						checkFile("memory.max", "max")
					}
					checkPending()
					if err := first.Restore(conf, image, sandbox.DirectIOOff, false, nil); err != nil {
						t.Fatal(err)
					}
					checkPending()

					if tc.skipHandoff {
						// Let Sentry start the kernel, but lose KernelStarted
						// before the host can apply the app limit.
						prepare := func(*specs.Spec, *os.File, *sentryapi.RestoreStatus) error { return nil }
						start := func(spec *specs.Spec, conf *config.Config, cid string, stdios, goferFiles, goferFilestores []*os.File, devIOFile *os.File, goferConfs []specutils.GoferMountConf) (bool, error) {
							started, err := last.Sandbox.StartSubcontainer(spec, conf, cid, stdios, goferFiles, goferFilestores, devIOFile, goferConfs)
							if err == nil && !started {
								t.Error("final child did not start the kernel")
							}
							return false, err
						}
						if err := last.startImpl(conf, "start", last.Sandbox.StartRoot, prepare, start); err != nil {
							t.Fatal(err)
						}
					} else if err := last.Start(conf); err != nil {
						t.Fatal(err)
					}
					switch {
					case tc.cliUpdates:
						checkFile("cpu.max", "25000 100000")
						const cpuMax = "50000 75000"
						resourcesPath := filepath.Join(t.TempDir(), "resources.json")
						if err := os.WriteFile(resourcesPath, fmt.Appendf(nil, `{"unified":{"cpu.max":%q}}`, cpuMax), 0600); err != nil {
							t.Fatal(err)
						}
						if output, err := runContainerCLI(t, conf, "update", "--resources", resourcesPath, id); err != nil {
							t.Fatalf("updating Unified cpu.max: %v\n%s", err, output)
						}
						checkFile("cpu.max", cpuMax)
						if output, err := runContainerCLI(t, conf, "update", "--memory", "1073741824", id); err != nil {
							t.Fatalf("updating memory: %v\n%s", err, output)
						}
						checkFile("memory.max", "1073741824")
						checkFile("cpu.max", cpuMax)
					case tc.lowerBurst:
						updateQuotaAndBurst := func(quota int64, burst string) {
							t.Helper()
							cpuMax := fmt.Sprintf("%d 100000", quota)
							update(&specs.LinuxResources{
								Unified: map[string]string{"cpu.max": cpuMax, "cpu.max.burst": burst},
							}, &specs.LinuxResources{
								CPU:     &specs.LinuxCPU{Quota: &quota, Period: new(uint64(100000))},
								Unified: map[string]string{"cpu.max.burst": burst},
							})
							checkFile("cpu.max", cpuMax)
							checkFile("cpu.max.burst", burst)
						}
						updateQuotaAndBurst(100000, "50000")
						rejectUpdate(&specs.LinuxResources{Unified: map[string]string{
							"cpu.max": "25000 100000", "cpu.max.burst": "10000", "cpu/invalid": "1",
						}}, "no slashes")
						checkFile("cpu.max", "100000 100000")
						checkFile("cpu.max.burst", "50000")
						updateQuotaAndBurst(25000, "10000")
					case tc.noOldQuota:
						checkFile("cpu.max", pendingQuota)
						rejectUpdate(&specs.LinuxResources{Unified: map[string]string{
							"cpu.max": "25000 100000", "cpu.max.burst": "10000", "cpu/invalid": "1",
						}}, "no slashes")
						checkFile("cpu.max", pendingQuota)
						checkFile("cpu.max.burst", burst)
					case tc.skipHandoff:
						checkFile("cpu.max", pendingQuota)
						update(&specs.LinuxResources{Memory: fullUpdate.Memory}, &specs.LinuxResources{CPU: initial.CPU, Memory: fullUpdate.Memory})
						checkFile("cpu.max", "25000 100000")
						checkFile("memory.max", "1073741824")
					default:
						checkFile("cpu.max", "25000 100000")
						update(fullUpdate, fullUpdate)
						checkFile("cpu.max", "50000 100000")
						checkFile("memory.max", "1073741824")
					}
				})
			}
		})
	}
}

func TestDeferredRestoreUpdateWhileCheckpointOpenBlocked(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			setupTestRootDir(t, conf)
			root := startDeferredNoRootContainerSandbox(t, conf, testutil.RandomContainerID(), false)
			donor, peer, err := unet.SocketPair(false)
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			donorFD, err := donor.Release()
			if err != nil {
				t.Fatal(err)
			}
			payload := os.NewFile(uintptr(donorFD), "checkpoint-gofer")
			defer payload.Close()
			socketFD, err := unix.Open(root.Sandbox.GetControlSocketPath(), unix.O_PATH|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(socketFD)
			socket, err := unet.Connect(fmt.Sprintf("/proc/self/fd/%d", socketFD), false)
			if err != nil {
				t.Fatal(err)
			}
			conn := urpc.NewClient(socket)
			defer func() {
				_ = socket.Shutdown()
				_ = conn.Close()
			}()
			bindDone := make(chan error, 1)
			go func() {
				opts := &sentryapi.RestoreOpts{UseCheckpointGofer: true, CheckpointDir: &sentryapi.CheckpointDirectory{Ino: 1}}
				opts.Files = []*os.File{payload}
				bindDone <- conn.Call(sentryapi.ContMgrBindDeferredCheckpoint, opts, nil)
			}()
			opened := make(chan error, 1)
			go func() {
				// Observe the checkpoint Gofer's first OpenRead request and
				// leave the peer open without responding until after Destroy.
				var b [1]byte
				_, err := peer.Read(b[:])
				opened <- err
			}()
			if err := restoreWaitResult(t, root, opened); err != nil {
				t.Fatalf("waiting for checkpoint OpenRead: %v", err)
			}
			updater, err := Load(conf.RootDir, root.Saver.ID, LoadOpts{Exact: true, SkipCheck: true})
			if err != nil {
				t.Fatal(err)
			}
			// The test exercises the Saver, so use a cgroup with no owned
			// controllers and avoid touching the host's resource limits.
			if err := json.Unmarshal([]byte(`{"cgroupv1":{}}`), &updater.Sandbox.CgroupJSON); err != nil {
				t.Fatal(err)
			}
			updateDone := make(chan error, 1)
			go func() {
				defer updater.Saver.close()
				updateDone <- updater.Update(conf, &specs.LinuxResources{Memory: &specs.LinuxMemory{Limit: new(int64(1 << 30))}})
			}()
			if err := restoreWaitResult(t, root, updateDone); err == nil || !strings.Contains(err.Error(), "retry after restore completes") {
				t.Fatalf("Update while checkpoint OpenRead is blocked = %v, want a pending restore error", err)
			}
			select {
			case err := <-bindDone:
				t.Fatalf("donor finished before Destroy: %v", err)
			default:
			}
			destroyDone := make(chan error, 1)
			go func() { destroyDone <- root.Destroy() }()
			if err := restoreWaitResult(t, root, destroyDone); err != nil {
				t.Fatalf("Destroy while checkpoint OpenRead is blocked: %v", err)
			}
			select {
			case err := <-bindDone:
				if err == nil {
					t.Fatal("checkpoint binding succeeded without an OpenRead reply")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Destroy did not release the donor RPC")
			}
		})
	}
}

func TestRestoreCLIImagePath(t *testing.T) {
	conf := testutil.TestConfig(t)
	setupTestRootDir(t, conf)
	output, _ := runContainerCLI(t, conf, "restore", "--help")
	if text := string(output); strings.Contains(text, "defer-checkpoint") || !strings.Contains(text, "Omit with --no-root-container") {
		t.Fatalf("unexpected runsc restore help:\n%s", text)
	}
	bundle, cleanupBundle, err := testutil.SetupBundleDir(noRootContainerSandboxSpec())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanupBundle)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{name: "missing image path", want: "--image-path is required when restore creates a container"},
		{name: "split filesystem", args: []string{"--no-root-container", "--bundle", bundle, "--fs-restore-image-path", t.TempDir()}, want: "fs-restore-image-path cannot be used when deferring checkpoint binding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := testutil.RandomContainerID()
			output, err := runContainerCLI(t, conf, append(append([]string{"restore"}, tc.args...), id)...)
			if err == nil || !strings.Contains(string(output), tc.want) {
				t.Fatalf("runsc restore = %v, want %q in output\n%s", err, tc.want, output)
			}
		})
	}
}

func TestCheckpointRestoreNoRootContainerDeferredCheckpoint(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			setupTestRootDir(t, conf)
			dir := checkpointDir(t)
			outputPath := filepath.Join(dir, "output")
			outputFile, err := createWriteableOutputFile(outputPath)
			if err != nil {
				t.Fatalf("error creating output file: %v", err)
			}
			defer outputFile.Close()

			script := fmt.Sprintf("for ((i=0; ;i++)); do echo $i >> %q; sleep 1; done", outputPath)
			sbID := testutil.RandomContainerID()
			sb := startNoRootContainerSandbox(t, conf, sbID)
			startNoRootContainerSubWithArgs(t, conf, sbID, nil /* pidnsPath */, "bash", "-c", script)
			sleeper := startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */)
			sleeperPID := onlyPID(t, sleeper)
			if err := waitForFileNotEmpty(outputFile); err != nil {
				t.Fatalf("failed to wait for output file: %v", err)
			}
			checkpointNoRootContainer(t, conf, sb, dir, sandbox.CheckpointOpts{Compression: statefile.CompressionLevelNone})
			lastNum, err := readOutputNum(outputPath, -1)
			if err != nil {
				t.Fatalf("error reading output file: %v", err)
			}

			for _, tc := range []struct {
				name       string
				useCLI     bool
				background bool
				omitPath   bool
			}{
				{name: "foreground", useCLI: true},
				{name: "background", background: true},
				{name: "without_image_path", useCLI: true, background: true, omitPath: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					checkpointDir := copyCheckpointFiles(t, dir, "deferred-bound-checkpoint", sentryCheckpointFiles)
					linkedDir := filepath.Join(checkpointDir, "linked-dir")
					if err := os.Mkdir(linkedDir, 0755); err != nil {
						t.Fatal(err)
					}
					link := filepath.Join(t.TempDir(), "link")
					if err := os.Symlink(linkedDir, link); err != nil {
						t.Fatal(err)
					}
					if err := os.Remove(outputPath); err != nil {
						t.Fatalf("error removing output file: %v", err)
					}
					outputFile, err := createWriteableOutputFile(outputPath)
					if err != nil {
						t.Fatalf("error creating output file: %v", err)
					}
					defer outputFile.Close()

					newSbID := testutil.RandomContainerID()
					restoredSB := startDeferredNoRootContainerSandbox(t, conf, newSbID, tc.useCLI)
					// Create both child containers before either binds the checkpoint.
					restoredCounter := newDeferredRestoreSubcontainer(t, conf, newSbID, checkpointDir, "bash", "-c", script)
					restoredSleeper := newDeferredRestoreSubcontainer(t, conf, newSbID, checkpointDir, sleepCmd...)
					if err := restoredCounter.Start(conf); err == nil || !strings.Contains(err.Error(), "--image-path") {
						t.Fatalf("Start() before checkpoint binding = %v, want an error requesting --image-path", err)
					}
					if tc.useCLI {
						runRestoreCLI(t, conf, "--detach", fmt.Sprintf("--background=%t", tc.background), "--image-path", link+"/..", restoredCounter.ID)
					} else if err := restoredCounter.Restore(conf, checkpointDir, sandbox.DirectIOOff, tc.background, nil /* networkArgs */); err != nil {
						t.Fatalf("error restoring counter container: %v", err)
					}
					// The final child must use the bound readers after the original
					// checkpoint paths have disappeared.
					for _, file := range sentryCheckpointFiles {
						if err := os.Remove(filepath.Join(checkpointDir, file)); err != nil {
							t.Fatal(err)
						}
					}
					if tc.useCLI {
						args := []string{"--detach", fmt.Sprintf("--background=%t", tc.background)}
						if tc.omitPath {
							for _, bundle := range []string{restoredSleeper.BundleDir, t.TempDir()} {
								id := testutil.RandomContainerID()
								output, err := runContainerCLI(t, conf, "restore", "--detach", "--bundle", bundle, id)
								state := StateFile{RootDir: conf.RootDir, ID: FullID{SandboxID: newSbID, ContainerID: id}}
								if _, err := state.Stat(); !os.IsNotExist(err) {
									t.Fatalf("container metadata after pathless restore with --bundle = %v, want not exist", err)
								}
								if err == nil || !strings.Contains(string(output), "pre-create the child with runsc create and bind the deferred checkpoint first") {
									t.Fatalf("pathless restore with --bundle %q = %v, want pre-create and bind instructions\n%s", bundle, err, output)
								}
							}
						} else {
							args = append(args, "--image-path", checkpointDir+"/.")
						}
						runRestoreCLI(t, conf, append(args, restoredSleeper.ID)...)
						for _, child := range []*Container{restoredCounter, restoredSleeper} {
							if err := child.Saver.lock(); err != nil {
								t.Fatal(err)
							}
							err := child.reloadLocked()
							child.Saver.UnlockOrDie()
							if err != nil {
								t.Fatal(err)
							}
						}
					} else {
						if err := restoredSleeper.Restore(conf, link+"/..", sandbox.DirectIOOff, tc.background, nil /* networkArgs */); err != nil {
							t.Fatalf("error restoring sleeper container: %v", err)
						}
					}
					if err := waitForRestore(t, restoredSB); err != nil {
						t.Fatalf("error waiting for restore: %v", err)
					}
					if err := waitForFileNotEmpty(outputFile); err != nil {
						t.Fatalf("failed to wait for restored counter output: %v", err)
					}
					firstNum, err := readOutputNum(outputPath, 0)
					if err != nil {
						t.Fatalf("error reading restored output: %v", err)
					}
					if firstNum != lastNum+1 {
						t.Errorf("counter resumed at %d, want %d", firstNum, lastNum+1)
					}
					if got := onlyPID(t, restoredSleeper); got != sleeperPID {
						t.Errorf("sleeper has PID %d after restore, want %d", got, sleeperPID)
					}
				})
			}
		})
	}
}

// TestCheckpointRestoreNoRootContainerDeferredCheckpointDirectoryMismatch
// checks that all child restores in a deferred sandbox use the same checkpoint
// directory.
func TestCheckpointRestoreNoRootContainerDeferredCheckpointDirectoryMismatch(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			setupTestRootDir(t, conf)
			dirA := createNoRootContainerCheckpoint(t, conf)
			dirB := t.TempDir()

			restore := func(c *Container, dir string) error {
				return c.Restore(conf, dir, sandbox.DirectIOOff, false /* background */, nil /* networkArgs */)
			}
			sbID := testutil.RandomContainerID()
			sb := startDeferredNoRootContainerSandbox(t, conf, sbID, false /* useCLI */)
			first := newDeferredRestoreSubcontainer(t, conf, sbID, dirA, sleepCmd...)
			var checkpoint sentryapi.RestoreOpts
			if err := sb.Sandbox.PrepareSubcontainerRestore(conf, first.Spec, dirA, sandbox.DirectIOOff, nil, &checkpoint); err != nil {
				t.Fatal(err)
			}
			if !checkpoint.ReuseCheckpoint || len(checkpoint.Files) != 0 || first.GoferPid.Load() != 0 {
				t.Fatal("checkpoint preparation must bind readers before starting a Gofer")
			}
			status, err := sb.Sandbox.RestoreStatus()
			if err != nil || status == nil || !status.CheckpointBound {
				t.Fatalf("RestoreStatus() after checkpoint preparation = (%v, %v), want bound", status, err)
			}
			wrongConf := *conf
			if err := wrongConf.Overlay2.Set("root:self"); err != nil {
				t.Fatal(err)
			}
			wrongSpec := noRootContainerSubSpec(sbID, sleepCmd...)
			wrongSpec.Root = &specs.Root{Path: t.TempDir()}
			wrong, err := New(&wrongConf, Args{ID: testutil.RandomContainerID(), Spec: wrongSpec, BundleDir: newBundleDir(t, wrongSpec)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { wrong.Destroy() })
			filestore := sentryapi.SelfFilestorePath(wrongSpec.Root.Path, sbID)
			last := newDeferredRestoreSubcontainer(t, conf, sbID, dirA, sleepCmd...)
			wrongErr := wrong.Restore(&wrongConf, dirB, sandbox.DirectIOOff, false, nil)
			if _, err := os.Stat(filestore); !os.IsNotExist(err) {
				t.Errorf("Stat(%q) after rejecting the checkpoint directory = %v, want not exist", filestore, err)
			}
			if wrongErr == nil || !strings.Contains(wrongErr.Error(), "checkpoint directory differs") {
				t.Fatalf("mismatched Restore() = %v, want directory mismatch", wrongErr)
			}
			if err := restore(first, dirA); err != nil {
				t.Fatalf("first Restore() with the bound directory: %v", err)
			}
			if err := restore(last, dirA); err != nil {
				t.Fatalf("Restore() with the bound directory after mismatch: %v", err)
			}
			if err := waitForRestore(t, sb); err != nil {
				t.Fatalf("WaitRestore() after correcting the directory: %v", err)
			}
		})
	}
}

// TestCheckpointRestoreNoRootContainerDeferredCheckpointCorruptState checks
// that a readable but corrupt state file fails restore and wakes WaitRestore.
func TestCheckpointRestoreNoRootContainerDeferredCheckpointCorruptState(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			setupTestRootDir(t, conf)
			dir := createNoRootContainerCheckpoint(t, conf)
			if _, err := os.Stat(filepath.Join(dir, checkpointfiles.PagesMetadataFileName)); err != nil {
				t.Fatalf("checkpoint must include pages metadata to exercise async loader cleanup: %v", err)
			}
			if err := os.WriteFile(filepath.Join(dir, checkpointfiles.StateFileName), []byte("corrupt"), 0644); err != nil {
				t.Fatalf("error corrupting checkpoint state file: %v", err)
			}

			sbID := testutil.RandomContainerID()
			conf.DebugLog = filepath.Join(t.TempDir(), "runsc.%COMMAND%.log")
			conf.ProfileEnable = true
			sb := startDeferredNoRootContainerSandbox(t, conf, sbID, false /* useCLI */)
			child := newDeferredRestoreSubcontainer(t, conf, sbID, dir, sleepCmd...)
			wait := make(chan error, 1)
			go func() { wait <- sb.WaitRestore() }()
			bootLog := strings.ReplaceAll(conf.DebugLog, "%COMMAND%", "boot")
			if err := testutil.Poll(func() error {
				select {
				case err := <-wait:
					t.Fatalf("WaitRestore() returned before checkpoint binding: %v", err)
				default:
				}
				data, err := os.ReadFile(bootLog)
				if err != nil {
					return err
				}
				// The Sentry prints this with the loader mutex held, immediately
				// before waiting on the restore condition variable.
				if !strings.Contains(string(data), "Waiting for the sandbox to restore") {
					return fmt.Errorf("Sentry has not reached the restore wait")
				}
				return nil
			}, 10*time.Second); err != nil {
				t.Fatalf("waiting for WaitRestore() to block: %v", err)
			}
			err := child.Restore(conf, dir, sandbox.DirectIOOff, false /* background */, nil /* networkArgs */)
			const want = "initializing deferred checkpoint"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("Restore() = %v, want error containing %q", err, want)
			}
			waitErr := restoreWaitResult(t, sb, wait)
			if err == nil || waitErr == nil || !strings.Contains(err.Error(), waitErr.Error()) {
				t.Fatalf("Restore() = %v, blocked WaitRestore() = %v, want the same initialization error", err, waitErr)
			}
			checkDeferredRestoreStopped(t, sb, waitErr, child)
			// Check with independent CLI processes after the Sentry is gone.
			for _, args := range [][]string{
				{"wait", "--restore", sb.ID},
				{"restore", "--detach", "--image-path", dir, child.ID},
				{"start", child.ID},
			} {
				output, err := runContainerCLI(t, conf, args...)
				if err == nil || !strings.Contains(string(output), waitErr.Error()) {
					t.Errorf("runsc %v = %v, want %v in output\n%s", args, err, waitErr, output)
				}
			}
		})
	}
}

// TestCheckpointRestoreNoRootContainerDeferredCheckpointMountFailure fails
// mount configuration after the kernel has taken ownership of the MemoryFile.
func TestCheckpointRestoreNoRootContainerDeferredCheckpointMountFailure(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			setupTestRootDir(t, conf)
			dir := createNoRootContainerCheckpoint(t, conf)
			conf.ProfileEnable = true
			id := testutil.RandomContainerID()
			sb := startDeferredNoRootContainerSandbox(t, conf, id, false /* useCLI */)
			first := newDeferredRestoreSubcontainer(t, conf, id, dir, sleepCmd...)
			last := newDeferredRestoreSubcontainer(t, conf, id, dir, sleepCmd...)
			if err := first.Restore(conf, dir, sandbox.DirectIOOff, true, nil); err != nil {
				t.Fatal(err)
			}
			// The spec uses rootfs and a bind mount. The third FD
			// deterministically fails checkDispenser before KickoffPrivate.
			dummy, err := os.CreateTemp(t.TempDir(), "unused-gofer")
			if err != nil {
				t.Fatal(err)
			}
			defer dummy.Close()
			checkpoint := sentryapi.RestoreOpts{Background: true}
			defer func() {
				for _, file := range checkpoint.Files {
					_ = file.Close()
				}
			}()
			if err := sb.Sandbox.PrepareSubcontainerRestore(conf, last.Spec, dir, sandbox.DirectIOOff, nil, &checkpoint); err != nil {
				t.Fatal(err)
			}
			_, err = sb.Sandbox.RestoreSubcontainer(last.Spec, conf, last.ID,
				[]*os.File{os.Stdin, os.Stdout, os.Stderr}, []*os.File{dummy, dummy, dummy},
				nil, nil, []specutils.GoferMountConf{
					{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
					{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
				},
				&checkpoint)
			waitErr := waitForRestore(t, sb)
			if err == nil || waitErr == nil || !strings.Contains(waitErr.Error(), "not all gofer FDs were consumed") ||
				!strings.Contains(err.Error(), waitErr.Error()) {
				t.Fatalf("RestoreSubcontainer() = %v, WaitRestore() = %v, want the same mount configuration error", err, waitErr)
			}
			checkDeferredRestoreStopped(t, sb, waitErr, first, last)
		})
	}
}

func TestCheckpointRestoreNoRootContainerDeferredCheckpointKernelFailure(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			for _, tc := range []struct {
				name, want string
				remap      bool
			}{
				{name: "remap", want: "can't remap 1 saved devices to 0 restored devices", remap: true},
				{name: "load", want: "failed to load kernel"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					testConf := *conf
					conf := &testConf
					setupTestRootDir(t, conf)
					dir := createNoRootContainerCheckpoint(t, conf)
					// Keep the checkpoint header valid so binding succeeds. A
					// saved GPU fails remapping on the target, or the empty body
					// fails LoadFrom.
					statePath := filepath.Join(dir, checkpointfiles.StateFileName)
					state, err := os.Open(statePath)
					if err != nil {
						t.Fatal(err)
					}
					reader, metadata, err := statefile.NewReader(state, nil)
					if err != nil {
						state.Close()
						t.Fatal(err)
					}
					reader.Close()
					delete(metadata, "_timestamp")
					if tc.remap {
						metadata["nvproxy-device-remap-ids"] = "[{}]"
					}
					state, err = os.Create(statePath)
					if err != nil {
						t.Fatal(err)
					}
					writer, err := statefile.NewWriter(state, nil, metadata)
					if err != nil {
						state.Close()
						t.Fatal(err)
					}
					if err := writer.Close(); err != nil {
						t.Fatal(err)
					}

					conf.DebugLog = filepath.Join(t.TempDir(), "runsc.%COMMAND%.log")
					conf.ProfileEnable = true
					id := testutil.RandomContainerID()
					sb := startDeferredNoRootContainerSandbox(t, conf, id, false /* useCLI */)
					first := newDeferredRestoreSubcontainer(t, conf, id, dir, sleepCmd...)
					last := newDeferredRestoreSubcontainer(t, conf, id, dir, sleepCmd...)
					if err := first.Restore(conf, dir, sandbox.DirectIOOff, true, nil); err != nil {
						t.Fatal(err)
					}
					result := make(chan error, 1)
					go func() { result <- last.Start(conf) }()
					var startErr error
					select {
					case startErr = <-result:
					case <-time.After(10 * time.Second):
						t.Fatal("kernel restore failure did not return")
					}
					waitErr := waitForRestore(t, sb)
					if startErr == nil || waitErr == nil || !strings.Contains(waitErr.Error(), tc.want) ||
						!strings.Contains(startErr.Error(), waitErr.Error()) {
						t.Fatalf("Start() = %v, WaitRestore() = %v, want the same kernel restore error", startErr, waitErr)
					}
					bootLog, err := os.ReadFile(strings.ReplaceAll(conf.DebugLog, "%COMMAND%", "boot"))
					if err != nil {
						t.Fatal(err)
					}
					if !strings.Contains(string(bootLog), "Loading metadata for main MemoryFile") {
						t.Fatal("restore did not exercise the async MemoryFile loader")
					}
					if tc.remap && strings.Contains(string(bootLog), " private MemoryFiles") {
						t.Fatal("private MemoryFile loading started before remap failed")
					}
					checkDeferredRestoreStopped(t, sb, waitErr, first, last)
				})
			}
		})
	}
}

func checkDeferredRestoreStopped(t *testing.T, sb *Container, want error, children ...*Container) {
	t.Helper()
	if want == nil {
		t.Fatal("WaitRestore() succeeded after a terminal failure")
	}
	if err := testutil.Poll(func() error {
		running, err := sb.IsSandboxRunning()
		if err != nil {
			return err
		}
		if running {
			return fmt.Errorf("failed restore sandbox still running")
		}
		for _, child := range children {
			pid := child.GoferPid.Load()
			running, err := specutils.IsProcessRunning(pid, child.GoferPidIdentity)
			if err != nil {
				return err
			}
			if running {
				return fmt.Errorf("failed restore gofer %d still running", pid)
			}
		}
		return nil
	}, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	// Process exit reclaims the sandbox's FDs and all of its goroutines.
	if ws, err := sb.Sandbox.Wait(sb.ID); err != nil || !ws.Exited() || ws.ExitStatus() != 1 {
		t.Fatalf("sandbox Wait() = (%v, %v), want exit status 1", ws, err)
	}
	if err := sb.WaitRestore(); err == nil || err.Error() != want.Error() {
		t.Fatalf("WaitRestore() after sandbox exit = %v, want %v", err, want)
	}
}

func TestCheckpointRestoreNoRootContainer(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			testCheckpointRestoreNoRootContainer(t, conf)
		})
	}
}

func testCheckpointRestoreNoRootContainer(t *testing.T, conf *config.Config) {
	setupTestRootDir(t, conf)

	dir := checkpointDir(t)
	outputPath := filepath.Join(dir, "output")
	outputFile, err := createWriteableOutputFile(outputPath)
	if err != nil {
		t.Fatalf("error creating output file: %v", err)
	}
	defer outputFile.Close()

	script := fmt.Sprintf("for ((i=0; ;i++)); do echo $i >> %q; sleep 1; done", outputPath)
	subArgs := [][]string{{"bash", "-c", script}, sleepCmd}

	sbID := testutil.RandomContainerID()
	sb := startNoRootContainerSandbox(t, conf, sbID)
	var subs []*Container
	for _, args := range subArgs {
		subs = append(subs, startNoRootContainerSubWithArgs(t, conf, sbID, nil /* pidnsPath */, args...))
	}
	if err := waitForFileNotEmpty(outputFile); err != nil {
		t.Fatalf("Failed to wait for output file: %v", err)
	}
	sleeperPID := onlyPID(t, subs[1])

	checkpointNoRootContainer(t, conf, sb, dir, sandbox.CheckpointOpts{})
	lastNum, err := readOutputNum(outputPath, -1)
	if err != nil {
		t.Fatalf("error with outputFile: %v", err)
	}

	if err := os.Remove(outputPath); err != nil {
		t.Fatalf("error removing file: %v", err)
	}
	outputFile2, err := createWriteableOutputFile(outputPath)
	if err != nil {
		t.Fatalf("error creating output file: %v", err)
	}
	defer outputFile2.Close()

	// The image does not restore into a sandbox with a root container.
	t.Run("mismatch", func(t *testing.T) {
		spec, ids := createSpecs(sleepCmd)
		bundle, cleanupBundle, err := testutil.SetupBundleDir(spec[0])
		if err != nil {
			t.Fatalf("error setting up bundle: %v", err)
		}
		defer cleanupBundle()
		c, err := New(conf, Args{ID: ids[0], Spec: spec[0], BundleDir: bundle, CheckpointDirPath: dir})
		if err != nil {
			t.Fatalf("error creating container: %v", err)
		}
		defer c.Destroy()
		const want = "no-root-container=true cannot be restored with no-root-container=false"
		if err := c.Restore(conf, dir, sandbox.DirectIOOff, false /* background */, nil /* networkArgs */); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Restore() = %v, want error containing %q", err, want)
		}
	})

	t.Run("cli_with_image_path", func(t *testing.T) {
		id := testutil.RandomContainerID()
		runRestoreCLI(t, conf, "--no-root-container", "--detach", "--bundle", sb.BundleDir, "--image-path", dir, id)
		restored, err := Load(conf.RootDir, FullID{SandboxID: id, ContainerID: id}, LoadOpts{Exact: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { restored.Destroy() })
		if !restored.Sandbox.Restored || restored.Sandbox.DeferCheckpoint {
			t.Fatal("restore with an image path did not initialize the checkpoint")
		}
	})

	newSbID := testutil.RandomContainerID()
	var subSpecs []*specs.Spec
	for _, args := range subArgs {
		subSpecs = append(subSpecs, noRootContainerSubSpec(newSbID, args...))
	}
	sb2, subs2 := restoreNoRootContainer(t, conf, dir, newSbID, subSpecs)

	// The counter picks up where it left off.
	if err := waitForFileNotEmpty(outputFile2); err != nil {
		t.Fatalf("Failed to wait for output file: %v", err)
	}
	firstNum, err := readOutputNum(outputPath, 0)
	if err != nil {
		t.Fatalf("error with outputFile: %v", err)
	}
	if lastNum+1 != firstNum {
		t.Errorf("error numbers not in order, previous: %d, next: %d", lastNum, firstNum)
	}
	for _, c := range append([]*Container{sb2}, subs2...) {
		if got := c.State().Status; got != Running {
			t.Errorf("container %q is %v after restore, want %v", c.ID, got, Running)
		}
	}

	// Restored tasks keep their PIDs.
	if got := onlyPID(t, subs2[1]); got != sleeperPID {
		t.Errorf("sleeper has PID %d after restore, want %d", got, sleeperPID)
	}

	// The restored sandbox still outlives its containers and takes new ones.
	for _, sub := range subs2 {
		if err := sub.Destroy(); err != nil {
			t.Fatalf("error destroying container %q: %v", sub.ID, err)
		}
	}
	if !sandboxRunning(t, sb2) {
		t.Fatalf("restored sandbox stopped running after its last container was destroyed")
	}
	startNoRootContainerSub(t, conf, newSbID, nil /* pidnsPath */)
}

// TestCheckpointRestoreAfterChurn checks that containers restore after others
// were destroyed, with and without names and with and without a root
// container.
func TestCheckpointRestoreAfterChurn(t *testing.T) {
	for _, noRootContainer := range []bool{false, true} {
		t.Run(fmt.Sprintf("noRootContainer=%t", noRootContainer), func(t *testing.T) {
			conf := testutil.TestConfig(t)
			setupTestRootDir(t, conf)

			sbSpec := noRootContainerSandboxSpec()
			if !noRootContainer {
				sbSpec = testutil.NewSpecWithArgs(sleepCmd...)
				sbSpec.Annotations[specutils.ContainerdContainerTypeAnnotation] = specutils.ContainerdContainerTypeSandbox
			}
			startSandbox := func(sbID string) *Container {
				t.Helper()
				if noRootContainer {
					return startNoRootContainerSandboxWithSpec(t, conf, sbID, sbSpec)
				}
				conts, cleanup, err := startContainers(conf, []*specs.Spec{sbSpec}, []string{sbID})
				if err != nil {
					t.Fatalf("error starting sandbox: %v", err)
				}
				t.Cleanup(cleanup)
				return conts[0]
			}
			// roundTrip checkpoints sb and restores subs into a new sandbox, checking
			// that they keep their PIDs.
			roundTrip := func(sb *Container, subs []*Container) (*Container, []*Container) {
				t.Helper()
				var pids []int
				for _, sub := range subs {
					pids = append(pids, onlyPID(t, sub))
				}
				dir, err := os.MkdirTemp(testutil.TmpDir(), "checkpoint-test")
				if err != nil {
					t.Fatalf("os.MkdirTemp() failed: %v", err)
				}
				t.Cleanup(func() { os.RemoveAll(dir) })
				if err := sb.Checkpoint(conf, dir, sandbox.CheckpointOpts{}); err != nil {
					t.Fatalf("error checkpointing sandbox: %v", err)
				}
				newSbID := testutil.RandomContainerID()
				var subSpecs []*specs.Spec
				for _, sub := range subs {
					spec := noRootContainerSubSpec(newSbID, sleepCmd...)
					if name, ok := sub.Spec.Annotations[specutils.ContainerdContainerNameAnnotation]; ok {
						spec.Annotations[specutils.ContainerdContainerNameAnnotation] = name
					}
					subSpecs = append(subSpecs, spec)
				}
				sb2, subs2 := restoreSandbox(t, conf, dir, sbSpec, newSbID, noRootContainer, false /* background */, subSpecs)
				for i, sub := range subs2 {
					if got := onlyPID(t, sub); got != pids[i] {
						t.Errorf("container %d has PID %d after restore, want %d", i, got, pids[i])
					}
				}
				return sb2, subs2
			}

			sbID := testutil.RandomContainerID()
			sb := startSandbox(sbID)
			namedSpec := noRootContainerSubSpec(sbID, sleepCmd...)
			namedSpec.Annotations[specutils.ContainerdContainerNameAnnotation] = "named"
			named := startNoRootContainerSubWithSpec(t, conf, namedSpec)
			// A restart registers the new container before the old one is
			// destroyed, under the same name.
			restartSpec := func() *specs.Spec {
				spec := noRootContainerSubSpec(sbID, sleepCmd...)
				spec.Annotations[specutils.ContainerdContainerNameAnnotation] = "restarted"
				return spec
			}
			oldRestarted := startNoRootContainerSubWithSpec(t, conf, restartSpec())
			restarted := startNoRootContainerSubWithSpec(t, conf, restartSpec())
			if err := oldRestarted.Destroy(); err != nil {
				t.Fatalf("error destroying container: %v", err)
			}
			a := startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */)
			b := startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */)
			if err := a.Destroy(); err != nil {
				t.Fatalf("error destroying container: %v", err)
			}
			c := startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */)
			sb, subs := roundTrip(sb, []*Container{named, restarted, b, c})

			// Names given after a restore do not collide with restored ones.
			d := startNoRootContainerSub(t, conf, sb.ID, nil /* pidnsPath */)
			if err := subs[2].Destroy(); err != nil {
				t.Fatalf("error destroying container: %v", err)
			}
			roundTrip(sb, []*Container{subs[0], subs[1], subs[3], d})
		})
	}
}

// TestCheckpointRestoreRootContainerIntoNoRootContainer checks that an image of
// a sandbox with a root container does not restore into one booted with no
// root container.
func TestCheckpointRestoreRootContainerIntoNoRootContainer(t *testing.T) {
	conf := testutil.TestConfig(t)
	setupTestRootDir(t, conf)

	dir := checkpointDir(t)

	spec, ids := createSpecs(sleepCmd)
	conts, cleanup, err := startContainers(conf, spec, ids)
	if err != nil {
		t.Fatalf("error starting container: %v", err)
	}
	defer cleanup()
	if err := conts[0].Checkpoint(conf, dir, sandbox.CheckpointOpts{}); err != nil {
		t.Fatalf("error checkpointing container: %v", err)
	}

	sbSpec := noRootContainerSandboxSpec()
	bundle, cleanupBundle, err := testutil.SetupBundleDir(sbSpec)
	if err != nil {
		t.Fatalf("error setting up bundle: %v", err)
	}
	defer cleanupBundle()
	sb, err := New(conf, Args{ID: testutil.RandomContainerID(), Spec: sbSpec, BundleDir: bundle, CheckpointDirPath: dir, NoRootContainer: true})
	if err != nil {
		t.Fatalf("error creating sandbox: %v", err)
	}
	defer sb.Destroy()
	const want = "no-root-container=false cannot be restored with no-root-container=true"
	if err := sb.Restore(conf, dir, sandbox.DirectIOOff, false /* background */, nil /* networkArgs */); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Restore() = %v, want error containing %q", err, want)
	}
}

// TestCheckpointRestoreNoRootContainerFailedRestore checks that waiting on a
// sandbox with no root container reports a failed restore as a root container
// does.
func TestCheckpointRestoreNoRootContainerFailedRestore(t *testing.T) {
	conf := testutil.TestConfig(t)
	setupTestRootDir(t, conf)
	conf.RestoreSpecValidation = config.RestoreSpecValidationEnforce

	dir := checkpointDir(t)

	sbID := testutil.RandomContainerID()
	sb := startNoRootContainerSandbox(t, conf, sbID)
	startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */)
	checkpointNoRootContainer(t, conf, sb, dir, sandbox.CheckpointOpts{})

	restore := func(spec *specs.Spec, id string, noRootContainer bool) (*Container, error) {
		t.Helper()
		bundle, cleanupBundle, err := testutil.SetupBundleDir(spec)
		if err != nil {
			t.Fatalf("error setting up bundle: %v", err)
		}
		t.Cleanup(cleanupBundle)
		c, err := New(conf, Args{ID: id, Spec: spec, BundleDir: bundle, CheckpointDirPath: dir, NoRootContainer: noRootContainer})
		if err != nil {
			t.Fatalf("error creating container %q: %v", id, err)
		}
		t.Cleanup(func() { c.Destroy() })
		return c, c.Restore(conf, dir, sandbox.DirectIOOff, false /* background */, nil /* networkArgs */)
	}
	newSbID := testutil.RandomContainerID()
	sb2, err := restore(noRootContainerSandboxSpec(), newSbID, true /* noRootContainer */)
	if err != nil {
		t.Fatalf("error restoring sandbox: %v", err)
	}
	// A changed spec fails restore validation.
	spec := noRootContainerSubSpec(newSbID, sleepCmd...)
	spec.Process.Cwd = "/tmp"
	if _, err := restore(spec, testutil.RandomContainerID(), false /* noRootContainer */); err == nil {
		t.Fatalf("restoring a container with a changed spec succeeded, want error")
	}

	waiter, err := Load(conf.RootDir, FullID{ContainerID: newSbID}, LoadOpts{})
	if err != nil {
		t.Fatalf("error loading sandbox: %v", err)
	}
	waitC := make(chan error, 1)
	var ws unix.WaitStatus
	go func() {
		var err error
		ws, err = waiter.Wait()
		waitC <- err
	}()
	// Let the wait reach the sandbox before it goes away.
	time.Sleep(2 * time.Second)
	if err := sb2.Destroy(); err != nil {
		t.Fatalf("error destroying sandbox: %v", err)
	}
	select {
	case err := <-waitC:
		if err != nil {
			t.Fatalf("error waiting on sandbox: %v", err)
		}
		// Status of a failed restore, as for a root container.
		if ws != 1 {
			t.Errorf("sandbox wait status = %#x after a failed restore, want 0x1", uint32(ws))
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("waiting on the sandbox blocked after it was destroyed")
	}
}

// TestCheckpointResumeNoRootContainer checks that a sandbox with no root
// container keeps running after a resuming checkpoint, and that the image
// restores.
func TestCheckpointResumeNoRootContainer(t *testing.T) {
	conf := testutil.TestConfig(t)
	setupTestRootDir(t, conf)

	dir := checkpointDir(t)

	sbID := testutil.RandomContainerID()
	sb := startNoRootContainerSandbox(t, conf, sbID)
	sub := startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */)
	pid := onlyPID(t, sub)

	if err := sb.Checkpoint(conf, dir, sandbox.CheckpointOpts{Resume: true}); err != nil {
		t.Fatalf("error checkpointing sandbox: %v", err)
	}

	// The sandbox and its container carry on.
	if !sandboxRunning(t, sb) {
		t.Fatalf("sandbox stopped running after a checkpoint that resumes")
	}
	for _, c := range []*Container{sb, sub} {
		if got := c.State().Status; got != Running {
			t.Errorf("container %q is %v after checkpoint, want %v", c.ID, got, Running)
		}
	}
	if got := onlyPID(t, sub); got != pid {
		t.Errorf("container has PID %d after checkpoint, want %d", got, pid)
	}
	if ws, err := execute(conf, sub, "/bin/true"); err != nil || ws.ExitStatus() != 0 {
		t.Errorf("exec after checkpoint: status %v, err %v", ws, err)
	}
	// It still takes containers.
	startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */)
	if !sandboxRunning(t, sb) {
		t.Fatalf("sandbox stopped running after a container was added")
	}

	// The image restores with the container it had at checkpoint.
	newSbID := testutil.RandomContainerID()
	_, subs := restoreNoRootContainer(t, conf, dir, newSbID, []*specs.Spec{noRootContainerSubSpec(newSbID, sleepCmd...)})
	if got := onlyPID(t, subs[0]); got != pid {
		t.Errorf("restored container has PID %d, want %d", got, pid)
	}
}

// TestCheckpointRestoreNoRootContainerImageFormats checks that a sandbox with no
// root container restores from compressed and uncompressed images, including
// with background loading.
func TestCheckpointRestoreNoRootContainerImageFormats(t *testing.T) {
	for _, tc := range []struct {
		name        string
		compression statefile.CompressionLevel
		background  bool
	}{
		{name: "uncompressed", compression: statefile.CompressionLevelNone},
		{name: "compressed", compression: statefile.CompressionLevelFlateBestSpeed},
		// Background loading needs an uncompressed image.
		{name: "background", compression: statefile.CompressionLevelNone, background: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			setupTestRootDir(t, conf)
			dir := checkpointDir(t)

			sbID := testutil.RandomContainerID()
			sb := startNoRootContainerSandbox(t, conf, sbID)
			pid := onlyPID(t, startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */))
			checkpointNoRootContainer(t, conf, sb, dir, sandbox.CheckpointOpts{Compression: tc.compression})

			newSbID := testutil.RandomContainerID()
			_, subs := restoreSandbox(t, conf, dir, noRootContainerSandboxSpec(), newSbID, true /* noRootContainer */, tc.background, []*specs.Spec{noRootContainerSubSpec(newSbID, sleepCmd...)})
			if got := onlyPID(t, subs[0]); got != pid {
				t.Errorf("container has PID %d after restore, want %d", got, pid)
			}
			if ws, err := execute(conf, subs[0], "/bin/true"); err != nil || ws.ExitStatus() != 0 {
				t.Errorf("exec after restore: status %v, err %v", ws, err)
			}
		})
	}
}

// TestCheckpointRestoreNoRootContainerFork checks that one image of a sandbox
// with no root container restores into two sandboxes running side by side.
func TestCheckpointRestoreNoRootContainerFork(t *testing.T) {
	conf := testutil.TestConfig(t)
	setupTestRootDir(t, conf)
	dir := checkpointDir(t)

	sbID := testutil.RandomContainerID()
	sb := startNoRootContainerSandbox(t, conf, sbID)
	pid := onlyPID(t, startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */))
	checkpointNoRootContainer(t, conf, sb, dir, sandbox.CheckpointOpts{})

	var copies []*Container
	for range 2 {
		newSbID := testutil.RandomContainerID()
		_, subs := restoreNoRootContainer(t, conf, dir, newSbID, []*specs.Spec{noRootContainerSubSpec(newSbID, sleepCmd...)})
		copies = append(copies, subs[0])
	}
	for i, c := range copies {
		if got := c.State().Status; got != Running {
			t.Errorf("copy %d is %v, want %v", i, got, Running)
		}
		if got := onlyPID(t, c); got != pid {
			t.Errorf("copy %d has PID %d, want %d", i, got, pid)
		}
	}
}

// TestCheckpointRestoreNoRootContainerOrphans checks that restore finds a
// container's init process when the container also has orphans. In a sandbox
// with no root container, orphans have no parent, like the init process.
func TestCheckpointRestoreNoRootContainerOrphans(t *testing.T) {
	conf := testutil.TestConfig(t)
	setupTestRootDir(t, conf)
	dir := checkpointDir(t)

	// The init process is PID 2, because it starts first and TID 1 is
	// reserved. It leaves orphans that look the same in a process list.
	const orphans = 20
	orphanerCmd := []string{"/bin/sh", "-c", fmt.Sprintf("for i in $(seq %d); do (/bin/sleep 1000 &); done; exec /bin/sleep 1000", orphans)}
	const initPID = 2
	sbID := testutil.RandomContainerID()
	sb := startNoRootContainerSandbox(t, conf, sbID)
	orphaner := startNoRootContainerSubWithArgs(t, conf, sbID, nil /* pidnsPath */, orphanerCmd...)
	if err := testutil.Poll(func() error {
		pl, err := orphaner.Processes()
		if err != nil {
			return err
		}
		if len(pl) != orphans+1 {
			return fmt.Errorf("got %d processes, want %d: %s", len(pl), orphans+1, procListToString(pl))
		}
		return nil
	}, 10*time.Second); err != nil {
		t.Fatalf("orphans did not start: %v", err)
	}
	startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */)
	checkpointNoRootContainer(t, conf, sb, dir, sandbox.CheckpointOpts{})

	newSbID := testutil.RandomContainerID()
	_, subs := restoreNoRootContainer(t, conf, dir, newSbID, []*specs.Spec{
		noRootContainerSubSpec(newSbID, orphanerCmd...),
		noRootContainerSubSpec(newSbID, sleepCmd...),
	})
	restored, bystander := subs[0], subs[1]

	// A signal to the container must reach its init process, not an orphan.
	if err := restored.SignalContainer(unix.SIGKILL, false /* all */); err != nil {
		t.Fatalf("error signaling container: %v", err)
	}
	if _, err := restored.Wait(); err != nil {
		t.Fatalf("error waiting for container: %v", err)
	}
	pl, err := execPS(conf, bystander)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pl {
		if p.PID == initPID {
			t.Errorf("init process PID %d still runs after SIGKILL to its container: %s", initPID, procListToString(pl))
		}
	}
}

// TestCheckpointRestoreNoRootContainerPIDNamespace checks that containers in a
// sandbox with no root container keep their PID namespaces across restore.
func TestCheckpointRestoreNoRootContainerPIDNamespace(t *testing.T) {
	conf := testutil.TestConfig(t)
	setupTestRootDir(t, conf)
	dir := checkpointDir(t)

	// One container has a PID namespace of its own, the other shares the
	// sandbox's.
	ownPIDNS := ""
	sbID := testutil.RandomContainerID()
	sb := startNoRootContainerSandbox(t, conf, sbID)
	own := startNoRootContainerSub(t, conf, sbID, &ownPIDNS)
	shared := startNoRootContainerSub(t, conf, sbID, nil /* pidnsPath */)
	ownPID, sharedPID := onlyPID(t, own), onlyPID(t, shared)
	checkpointNoRootContainer(t, conf, sb, dir, sandbox.CheckpointOpts{})

	newSbID := testutil.RandomContainerID()
	ownSpec := noRootContainerSubSpec(newSbID, sleepCmd...)
	ownSpec.Linux = &specs.Linux{Namespaces: []specs.LinuxNamespace{{Type: specs.PIDNamespace, Path: ownPIDNS}}}
	_, subs := restoreNoRootContainer(t, conf, dir, newSbID, []*specs.Spec{ownSpec, noRootContainerSubSpec(newSbID, sleepCmd...)})
	if got := onlyPID(t, subs[0]); got != ownPID {
		t.Errorf("container with its own PID namespace has PID %d after restore, want %d", got, ownPID)
	}
	if got := onlyPID(t, subs[1]); got != sharedPID {
		t.Errorf("container sharing the sandbox PID namespace has PID %d after restore, want %d", got, sharedPID)
	}
	// In its own namespace, the container's process is still PID 1.
	if out, err := executeCombinedOutput(conf, subs[0], nil, "/bin/cat", "/proc/1/comm"); err != nil || string(out) != "sleep\n" {
		t.Errorf("cat /proc/1/comm in own PID namespace = %q, %v; want %q", out, err, "sleep\n")
	}
}

// TestCheckpointRestoreNoRootContainerSplitFS checks that a sandbox with no
// root container restores container filesystems from a split filesystem
// checkpoint.
func TestCheckpointRestoreNoRootContainerSplitFS(t *testing.T) {
	for platform, conf := range configs(t, true /* noOverlay */) {
		t.Run(platform, func(t *testing.T) {
			testCheckpointRestoreNoRootContainerSplitFS(t, conf)
		})
	}
}

func testCheckpointRestoreNoRootContainerSplitFS(t *testing.T, conf *config.Config) {
	setupTestRootDir(t, conf)
	conf.Overlay2.Set("root:self")

	dir := checkpointDir(t)

	sbID := testutil.RandomContainerID()
	sb := startNoRootContainerSandbox(t, conf, sbID)
	sub := startNoRootContainerSubWithSpec(t, conf, testAppNoRootContainerSubSpec(t, sbID))

	treeArgs := []string{"--depth=3", "--file-per-level=3", "--file-size=65537", "--target-dir=/tree", fmt.Sprintf("--seed=%d", rand.Uint64())}
	if ws, err := execute(conf, sub, "/app", append([]string{"fsTreeCreate"}, treeArgs...)...); err != nil || ws != 0 {
		t.Fatalf("error populating rootfs, ws: %v, err: %v", ws, err)
	}

	checkpointNoRootContainer(t, conf, sb, dir, sandbox.CheckpointOpts{
		SplitFSCheckpointPaths: []string{fscheckpoint.AllTmpfsPath},
	})
	checkFSCheckpointFiles(t, dir, checkpointfiles.FSCheckpointDir)

	// The new root holds only /app, so the tree comes from the filesystem
	// checkpoint in the image directory.
	newSbID := testutil.RandomContainerID()
	_, subs := restoreNoRootContainer(t, conf, dir, newSbID, []*specs.Spec{testAppNoRootContainerSubSpec(t, newSbID)})
	if ws, err := execute(conf, subs[0], "/app", append([]string{"fsTreeVerify"}, treeArgs...)...); err != nil || ws != 0 {
		t.Errorf("error verifying restored rootfs, ws: %v, err: %v", ws, err)
	}
	if err := subs[0].WaitFSRestore(); err != nil {
		t.Errorf("error waiting for filesystem restore: %v", err)
	}
}

// TestFSCheckpointNoRootContainer checks that a sandbox with no root container
// exits after a filesystem checkpoint that exits after saving.
func TestFSCheckpointNoRootContainer(t *testing.T) {
	conf := testutil.TestConfig(t)
	setupTestRootDir(t, conf)
	conf.Overlay2.Set("root:self")

	dir, err := os.MkdirTemp(testutil.TmpDir(), "fscheckpoint-test")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	defer os.RemoveAll(dir)

	sbID := testutil.RandomContainerID()
	sb := startNoRootContainerSandbox(t, conf, sbID)
	startNoRootContainerSubWithSpec(t, conf, testAppNoRootContainerSubSpec(t, sbID))

	if err := sb.FSSave(conf, dir, sandbox.FSSaveOpts{
		ExitAfterSaving: true,
		Paths:           []string{fscheckpoint.AllTmpfsPath},
	}); err != nil {
		t.Fatalf("error saving filesystem checkpoint: %v", err)
	}
	if err := testutil.Poll(func() error {
		if sandboxRunning(t, sb) {
			return fmt.Errorf("sandbox %q still running", sbID)
		}
		return nil
	}, 10*time.Second); err != nil {
		t.Fatalf("sandbox did not exit after filesystem checkpoint: %v", err)
	}
}

// testAppNoRootContainerSubSpec returns the spec of a container named "sub" in
// sandbox sbID, running test_app from a writable root of its own that can hold
// an overlay filestore.
func testAppNoRootContainerSubSpec(t *testing.T, sbID string) *specs.Spec {
	t.Helper()
	appSrc, err := testutil.FindFile("test/cmd/test_app/test_app")
	if err != nil {
		t.Fatal("Error finding test_app:", err)
	}
	spec := noRootContainerSubSpec(sbID, "/app", "reaper")
	spec.Annotations[specutils.ContainerdContainerNameAnnotation] = "sub"
	root, err := os.MkdirTemp(testutil.TmpDir(), "root")
	if err != nil {
		t.Fatalf("error creating container root: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if err := copyFile(appSrc, filepath.Join(root, "app")); err != nil {
		t.Fatalf("error copying test_app: %v", err)
	}
	spec.Root.Path = root
	spec.Root.Readonly = false
	return spec
}

// checkpointDir returns a new directory for a checkpoint image.
func checkpointDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(testutil.TmpDir(), "checkpoint-test")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatalf("error chmoding file: %q, %v", dir, err)
	}
	return dir
}

// onlyPID returns the in-sandbox PID of c's only process.
func onlyPID(t *testing.T, c *Container) int {
	t.Helper()
	pl, err := c.Processes()
	if err != nil {
		t.Fatalf("error getting processes of %q: %v", c.ID, err)
	}
	if len(pl) != 1 {
		t.Fatalf("got %d processes in %q, want 1: %v", len(pl), c.ID, pl)
	}
	return int(pl[0].PID)
}
