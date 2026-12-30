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

// Package ext4interop provides privileged Linux-kernel oracle and runsc
// end-to-end crash-extraction tests for gVisor's ext4 + JBD2 stack.
package ext4interop

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/ext4/ext4test"
)

var dmSeq atomic.Uint64

// LinuxBackend executes ext4test suites directly against the host Linux
// kernel's ext4 + JBD2 implementation using losetup, mount, and (for dirty
// JBD2 journal capture) device-mapper `dm-error`.
type LinuxBackend struct{}

// Name implements ext4test.Backend.Name.
func (*LinuxBackend) Name() string {
	return "linux-kernel-ext4"
}

// Caps implements ext4test.Backend.Caps.
func (*LinuxBackend) Caps() ext4test.Capability {
	return ext4test.CapFormat |
		ext4test.CapRead |
		ext4test.CapJBD2Replay |
		ext4test.CapJBD2Commit |
		ext4test.CapWriteInode |
		ext4test.CapAlloc |
		ext4test.CapExtentWrite |
		ext4test.CapTruncateOrphan |
		ext4test.CapDirLinear |
		ext4test.CapNamespace |
		ext4test.CapXattr |
		ext4test.CapHTreeRead |
		ext4test.CapHTreeWrite |
		ext4test.CapVFSRead |
		ext4test.CapVFSWrite |
		ext4test.CapPunchHole
}

// Format implements ext4test.Backend.Format using host mkfs.ext4.
func (*LinuxBackend) Format(t *testing.T, imgPath string, sizeBytes uint64) error {
	ext4test.MkfsExt4(t, imgPath, sizeBytes)
	return nil
}

type mountGuard struct {
	t               *testing.T
	losetupPath     string
	dmsetupPath     string
	mountPath       string
	umountPath      string
	loopDev         string
	dmName          string
	mntDir          string
	mounted         bool
	dmNeedsResume   bool
	dmErrorSwitched bool
}

func (g *mountGuard) cleanup() {
	// Unmount can block on I/O indefinitely while the device is suspended.
	if g.dmNeedsResume {
		if err := g.resumeDM(); err != nil {
			if g.t != nil {
				g.t.Errorf("%v; leaving %s mounted on %s (loop device %s)", err, g.dmName, g.mntDir, g.loopDev)
			}
			return
		}
	}
	if g.mounted && g.mntDir != "" {
		unmounted := false
		var lastErr error
		var lastOut []byte
		maxAttempts := 40
		if g.dmErrorSwitched {
			maxAttempts = 10
		}
		for i := 0; i < maxAttempts; i++ {
			out, err := exec.Command(g.umountPath, g.mntDir).CombinedOutput()
			if err == nil {
				unmounted = true
				break
			}
			lastErr = err
			lastOut = out
			time.Sleep(50 * time.Millisecond)
		}
		if !unmounted {
			if !g.dmErrorSwitched && g.t != nil {
				g.t.Errorf("umount %s failed after retries: %v\n%s", g.mntDir, lastErr, string(lastOut))
			}
			_ = exec.Command(g.umountPath, "-f", g.mntDir).Run()
			_ = exec.Command(g.umountPath, "-l", g.mntDir).Run()
		}
		g.mounted = false
	}
	if g.dmName != "" {
		if g.mntDir != "" {
			_ = os.Remove(g.mntDir)
			_ = os.Remove(filepath.Dir(g.mntDir))
		}
		removed := false
		for i := 0; i < 20; i++ {
			if err := exec.Command(g.dmsetupPath, "remove", g.dmName).Run(); err == nil {
				removed = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !removed {
			_ = exec.Command(g.dmsetupPath, "remove", "--force", g.dmName).Run()
		}
		g.dmName = ""
	}
	if g.loopDev != "" {
		for i := 0; i < 20; i++ {
			if err := exec.Command(g.losetupPath, "-d", g.loopDev).Run(); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		g.loopDev = ""
	}
}

func (g *mountGuard) mountClean(t *testing.T, imgPath string, readOnly bool) (string, error) {
	t.Helper()
	out, err := exec.Command(g.losetupPath, "-f", "--show", imgPath).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("losetup %s: %w\n%s", imgPath, err, string(out))
	}
	g.loopDev = strings.TrimSpace(string(out))

	g.mntDir = filepath.Join(t.TempDir(), "mnt")
	if err := os.MkdirAll(g.mntDir, 0o755); err != nil {
		return "", err
	}

	args := []string{"-t", "ext4"}
	if readOnly {
		args = append(args, "-o", "ro,noload")
	}
	args = append(args, g.loopDev, g.mntDir)
	if out, err := exec.Command(g.mountPath, args...).CombinedOutput(); err != nil {
		return "", fmt.Errorf("mount %v: %w\n%s", args, err, string(out))
	}
	g.mounted = true
	return g.mntDir, nil
}

func (g *mountGuard) mountWithDM(t *testing.T, imgPath string) (string, int64, error) {
	t.Helper()
	info, err := os.Stat(imgPath)
	if err != nil {
		return "", 0, err
	}
	sectors := info.Size() / 512
	if sectors <= 0 {
		return "", 0, fmt.Errorf("image %s size %d too small", imgPath, info.Size())
	}

	out, err := exec.Command(g.losetupPath, "-f", "--show", imgPath).CombinedOutput()
	if err != nil {
		return "", 0, fmt.Errorf("losetup %s: %w\n%s", imgPath, err, string(out))
	}
	g.loopDev = strings.TrimSpace(string(out))

	dmName := fmt.Sprintf("gvisor_ext4_%d_%d", os.Getpid(), dmSeq.Add(1))
	linearTable := fmt.Sprintf("0 %d linear %s 0", sectors, g.loopDev)
	if out, err := exec.Command(g.dmsetupPath, "create", dmName, "--table", linearTable).CombinedOutput(); err != nil {
		return "", 0, fmt.Errorf("dmsetup create %s: %w\n%s", dmName, err, string(out))
	}
	g.dmName = dmName

	// t.TempDir would recursively traverse the mount if resume failed.
	dir, err := os.MkdirTemp("", "gvisor_ext4_*")
	if err != nil {
		return "", 0, err
	}
	g.mntDir = filepath.Join(dir, "mnt")
	if err := os.Mkdir(g.mntDir, 0o755); err != nil {
		return "", 0, err
	}
	dmDev := "/dev/mapper/" + g.dmName
	// Huge commit interval keeps committed fsync transactions in the JBD2
	// journal without eager background checkpointing.
	if out, err := exec.Command(g.mountPath, "-t", "ext4", "-o", "commit=3600,data=ordered", dmDev, g.mntDir).CombinedOutput(); err != nil {
		return "", 0, fmt.Errorf("mount %s: %w\n%s", dmDev, err, string(out))
	}
	g.mounted = true
	return g.mntDir, sectors, nil
}

// switchToErrorTarget replaces the linear dm target with `error` so subsequent
// unmount cannot checkpoint dirty JBD2 transactions back to home blocks.
// --nolockfs is critical: without it, dmsetup suspend calls freeze_bdev() ->
// ext4_freeze() -> jbd2_journal_flush(), emptying the journal before suspend.
func (g *mountGuard) switchToErrorTarget(sectors int64) error {
	errTable := fmt.Sprintf("0 %d error", sectors)
	if out, err := exec.Command(g.dmsetupPath, "load", g.dmName, "--table", errTable).CombinedOutput(); err != nil {
		return fmt.Errorf("dmsetup load error %s: %w\n%s", g.dmName, err, string(out))
	}
	// Even a failed suspend command may have suspended the device.
	g.dmNeedsResume = true
	if out, err := exec.Command(g.dmsetupPath, "suspend", "--nolockfs", g.dmName).CombinedOutput(); err != nil {
		return fmt.Errorf("dmsetup suspend --nolockfs %s: %w\n%s", g.dmName, err, string(out))
	}
	return g.resumeDM()
}

func (g *mountGuard) resumeDM() error {
	if out, err := exec.Command(g.dmsetupPath, "resume", "--nolockfs", g.dmName).CombinedOutput(); err != nil {
		return fmt.Errorf("dmsetup resume --nolockfs %s: %w\n%s", g.dmName, err, string(out))
	}
	g.dmNeedsResume = false
	g.dmErrorSwitched = true
	return nil
}

func newMountGuard(t *testing.T, needDM bool) *mountGuard {
	t.Helper()
	g := &mountGuard{
		t:           t,
		losetupPath: ext4test.RequireTool(t, "losetup"),
		mountPath:   ext4test.RequireTool(t, "mount"),
		umountPath:  ext4test.RequireTool(t, "umount"),
	}
	if needDM {
		g.dmsetupPath = ext4test.RequireTool(t, "dmsetup")
	}
	return g
}

// ExecOps implements ext4test.Backend.ExecOps.
func (*LinuxBackend) ExecOps(t *testing.T, imgPath string, opts ext4test.MountOptions, ops []ext4test.Op) (ext4test.ExecResult, error) {
	t.Helper()
	g := newMountGuard(t, opts.CaptureDirtyJournal)
	defer g.cleanup()

	if opts.CaptureDirtyJournal {
		mntDir, sectors, err := g.mountWithDM(t, imgPath)
		if err != nil {
			return ext4test.ExecResult{}, err
		}
		res, execErr := ext4test.ExecOpsOnDir(mntDir, ops)
		if execErr != nil {
			return res, execErr
		}
		if err := g.switchToErrorTarget(sectors); err != nil {
			return res, err
		}
		return res, nil
	}

	mntDir, err := g.mountClean(t, imgPath, opts.ReadOnly)
	if err != nil {
		return ext4test.ExecResult{}, err
	}
	return ext4test.ExecOpsOnDir(mntDir, ops)
}

// ExecDAG implements ext4test.DAGBackend.ExecDAG.
func (*LinuxBackend) ExecDAG(t *testing.T, imgPath string, opts ext4test.MountOptions, dag ext4test.OpDAG) (ext4test.DAGResult, error) {
	t.Helper()
	g := newMountGuard(t, opts.CaptureDirtyJournal)
	defer g.cleanup()

	if opts.CaptureDirtyJournal {
		mntDir, sectors, err := g.mountWithDM(t, imgPath)
		if err != nil {
			return ext4test.DAGResult{}, err
		}
		res, execErr := ext4test.ExecDAGOnDir(mntDir, dag)
		if execErr != nil {
			return res, execErr
		}
		if err := g.switchToErrorTarget(sectors); err != nil {
			return res, err
		}
		return res, nil
	}

	mntDir, err := g.mountClean(t, imgPath, opts.ReadOnly)
	if err != nil {
		return ext4test.DAGResult{}, err
	}
	return ext4test.ExecDAGOnDir(mntDir, dag)
}

// Snapshot implements ext4test.Backend.Snapshot.
// When opts.ReadOnly is false, mounting RW triggers Linux kernel JBD2 recovery
// before taking the logical TreeSnapshot.
func (*LinuxBackend) Snapshot(t *testing.T, imgPath string, opts ext4test.MountOptions) (*ext4test.TreeSnapshot, error) {
	t.Helper()
	g := newMountGuard(t, false)
	defer g.cleanup()

	mntDir, err := g.mountClean(t, imgPath, opts.ReadOnly)
	if err != nil {
		return nil, err
	}
	return ext4test.SnapshotDir(mntDir)
}
