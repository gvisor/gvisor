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

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	controlserver "gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestGetGCSURIFromImagePath(t *testing.T) {
	tmpDir := t.TempDir()

	testCases := []struct {
		name      string
		content   string
		writeOpts bool
		want      string
	}{
		{
			name:      "missing file",
			writeOpts: false,
			want:      "",
		},
		{
			name:      "invalid json",
			content:   "not valid json",
			writeOpts: true,
			want:      "",
		},
		{
			name:      "empty bucket",
			content:   `{"bucket": ""}`,
			writeOpts: true,
			want:      "",
		},
		{
			name:      "bucket only",
			content:   `{"bucket": "my-test-bucket"}`,
			writeOpts: true,
			want:      "gs://my-test-bucket",
		},
		{
			name:      "bucket with object prefix",
			content:   `{"bucket": "my-test-bucket", "object_prefix": "snapshots/test/"}`,
			writeOpts: true,
			want:      "gs://my-test-bucket/snapshots/test/",
		},
		{
			name:      "bucket with leading slash in object prefix",
			content:   `{"bucket": "my-test-bucket", "object_prefix": "/snapshots/test/"}`,
			writeOpts: true,
			want:      "gs://my-test-bucket/snapshots/test/",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			subDir := filepath.Join(tmpDir, tc.name)
			if err := os.MkdirAll(subDir, 0755); err != nil {
				t.Fatalf("failed to create directory: %v", err)
			}
			if tc.writeOpts {
				optsPath := filepath.Join(subDir, checkpointGCSOptsFileName)
				if err := os.WriteFile(optsPath, []byte(tc.content), 0644); err != nil {
					t.Fatalf("failed to write %s: %v", optsPath, err)
				}
			}
			got := getGCSURIFromImagePath(subDir)
			if got != tc.want {
				t.Errorf("getGCSURIFromImagePath(%q) = %q, want %q", subDir, got, tc.want)
			}
		})
	}
}

type fakeCgroup struct {
	cgroup.Cgroup
	numCPU        int
	numCPUErr     error
	cpuQuota      int64
	cpuQuotaErr   error
	cpuPeriod     int64
	cpuPeriodErr  error
	quotaReads    int
	periodReads   int
	updates       []specs.LinuxCPU
	cpuUsage      uint64
	cpuUsageErr   error
	cpuUsageReads int
}

func (f *fakeCgroup) CPUUsage() (uint64, error) {
	f.cpuUsageReads++
	return f.cpuUsage, f.cpuUsageErr
}

func (f *fakeCgroup) Update(res *specs.LinuxResources) error {
	f.updates = append(f.updates, *res.CPU)
	return nil
}

func (f *fakeCgroup) NumCPU() (int, error) {
	return f.numCPU, f.numCPUErr
}

func (f *fakeCgroup) CPUQuota() (int64, error) {
	f.quotaReads++
	return f.cpuQuota, f.cpuQuotaErr
}

func (f *fakeCgroup) CPUPeriod() (int64, error) {
	f.periodReads++
	return f.cpuPeriod, f.cpuPeriodErr
}

func TestCalculateCPUNum(t *testing.T) {
	for _, tc := range []struct {
		name            string
		numCPU          int
		numCPUErr       error
		cpuQuota        int64
		cpuPeriod       int64
		limits          *CPULimits
		cpuNumFromQuota bool
		want            int
	}{
		{
			name:      "cgroup NumCPU error fallback to runtime.NumCPU",
			numCPUErr: errors.New("cgroup cpuset read error"),
			want:      runtime.NumCPU(),
		},
		{
			name:   "cgroup NumCPU success",
			numCPU: 8,
			want:   8,
		},
		{
			name:            "cgroup NumCPU error fallback with quota limit",
			numCPUErr:       errors.New("cgroup cpuset read error"),
			cpuQuota:        400000,
			cpuPeriod:       100000,
			cpuNumFromQuota: true,
			want:            min(runtime.NumCPU(), 4),
		},
		{
			name:            "cgroup NumCPU error fallback with low quota minCPUs floor",
			numCPUErr:       errors.New("cgroup cpuset read error"),
			cpuQuota:        100000,
			cpuPeriod:       100000,
			cpuNumFromQuota: true,
			want:            min(runtime.NumCPU(), 2),
		},
		{
			name:            "cgroup NumCPU success with quota limit",
			numCPU:          16,
			cpuQuota:        400000,
			cpuPeriod:       100000,
			cpuNumFromQuota: true,
			want:            4,
		},
		{
			name:            "cgroup has lifecycle limit, application limit from limits",
			numCPU:          16,
			cpuQuota:        -1,
			cpuPeriod:       100000,
			limits:          &CPULimits{App: specs.LinuxCPU{Quota: new(int64(300000)), Period: new(uint64(100000))}},
			cpuNumFromQuota: true,
			want:            3,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cg := &fakeCgroup{
				numCPU:    tc.numCPU,
				numCPUErr: tc.numCPUErr,
				cpuQuota:  tc.cpuQuota,
				cpuPeriod: tc.cpuPeriod,
			}
			gotNum, gotQuota, gotPeriod, err := calculateCPUNum(cg, cgroupCPUNum(cg), tc.limits, tc.cpuNumFromQuota)
			if err != nil {
				t.Fatalf("calculateCPUNum failed: %v", err)
			}
			if gotNum != tc.want {
				t.Errorf("calculateCPUNum() got cpuNum = %d, want %d", gotNum, tc.want)
			}
			wantQuota, wantPeriod := tc.cpuQuota, tc.cpuPeriod
			if tc.limits != nil {
				wantQuota, wantPeriod = *tc.limits.App.Quota, int64(*tc.limits.App.Period)
			}
			if gotQuota != wantQuota {
				t.Errorf("calculateCPUNum() got cpuQuota = %d, want %d", gotQuota, wantQuota)
			}
			if gotPeriod != wantPeriod {
				t.Errorf("calculateCPUNum() got cpuPeriod = %d, want %d", gotPeriod, wantPeriod)
			}

			gotExported, err := CalculateCPUNum(cg, tc.limits, tc.cpuNumFromQuota)
			if err != nil {
				t.Fatalf("CalculateCPUNum failed: %v", err)
			}
			if gotExported != tc.want {
				t.Errorf("CalculateCPUNum() = %d, want %d", gotExported, tc.want)
			}
		})
	}

	t.Run("CPUQuota error preserves cpuset bound", func(t *testing.T) {
		quotaErr := &fakeCgroup{numCPU: 4, cpuQuotaErr: errors.New("cpu.max read error")}
		if _, _, _, err := calculateCPUNum(quotaErr, 4, nil, true); err == nil {
			t.Errorf("calculateCPUNum(quotaErr) succeeded, want error")
		}
		got, err := CalculateCPUNum(quotaErr, nil, true)
		if err == nil {
			t.Fatalf("CalculateCPUNum(quotaErr) succeeded, want error")
		}
		if got != 4 {
			t.Errorf("CalculateCPUNum(quotaErr) = %d, want cpuset fallback 4", got)
		}
	})

	t.Run("CPUPeriod error when quota is positive", func(t *testing.T) {
		periodErr := &fakeCgroup{
			numCPU:       6,
			cpuQuota:     250000,
			cpuPeriodErr: errors.New("cpu.cfs_period_us read error"),
		}
		if _, _, _, err := calculateCPUNum(periodErr, 6, nil, true); err == nil {
			t.Errorf("calculateCPUNum(periodErr) succeeded, want error")
		}
		got, err := CalculateCPUNum(periodErr, nil, true)
		if err == nil {
			t.Fatalf("CalculateCPUNum(periodErr) succeeded, want error")
		}
		if got != 6 {
			t.Errorf("CalculateCPUNum(periodErr) = %d, want cpuset fallback 6", got)
		}
	})

	t.Run("nil cgroup and partial limits", func(t *testing.T) {
		got, err := CalculateCPUNum(nil, nil, true)
		if err != nil {
			t.Fatalf("CalculateCPUNum(nil, nil, true) failed: %v", err)
		}
		if got != runtime.NumCPU() {
			t.Errorf("CalculateCPUNum(nil, nil, true) = %d, want %d", got, runtime.NumCPU())
		}

		// Period omitted in limits defaults to DefaultCPUPeriod (100000us).
		limits := &CPULimits{App: specs.LinuxCPU{Quota: new(int64(250000))}}
		got, err = CalculateCPUNum(nil, limits, true)
		if err != nil {
			t.Fatalf("CalculateCPUNum(nil, limits, true) failed: %v", err)
		}
		if want := min(runtime.NumCPU(), 3); got != want {
			t.Errorf("CalculateCPUNum(nil, limits, true) = %d, want %d", got, want)
		}
	})

	t.Run("CalculateCPUNum skips quota and period reads when cpuNumFromQuota is false", func(t *testing.T) {
		cg := &fakeCgroup{numCPU: 6, cpuQuota: 200000, cpuPeriod: 100000}
		got, err := CalculateCPUNum(cg, nil, false)
		if err != nil {
			t.Fatalf("CalculateCPUNum(..., false) failed: %v", err)
		}
		if got != 6 {
			t.Errorf("CalculateCPUNum(..., false) = %d, want 6", got)
		}
		if cg.quotaReads != 0 || cg.periodReads != 0 {
			t.Errorf("CalculateCPUNum(..., false) read quota %d times and period %d times, want 0", cg.quotaReads, cg.periodReads)
		}
	})
}

func TestLifecycleCPUNum(t *testing.T) {
	for _, tc := range []struct {
		name     string
		quota    int64
		cgCPUNum int
		want     int
	}{
		{name: "uncapped", quota: -1, cgCPUNum: 16, want: 16},
		{name: "rounds up", quota: 450000, cgCPUNum: 16, want: 5},
		{name: "fractional CPU", quota: 25000, cgCPUNum: 16, want: 1},
		{name: "above cgroup CPUs", quota: 800000, cgCPUNum: 4, want: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &CPULimits{Lifecycle: specs.LinuxCPU{Quota: new(tc.quota), Period: new(uint64(100000))}}
			if got := l.lifecycleCPUNum(tc.cgCPUNum); got != tc.want {
				t.Errorf("lifecycleCPUNum(%d) = %d, want %d", tc.cgCPUNum, got, tc.want)
			}
		})
	}
}

func TestNewCPULimits(t *testing.T) {
	quotaRes := &specs.LinuxResources{CPU: &specs.LinuxCPU{Quota: new(int64(25000))}}
	for _, tc := range []struct {
		name          string
		creation      string
		lifecycle     string
		res           *specs.LinuxResources
		wantNil       bool
		wantApp       int64
		wantPeriod    uint64
		wantCreation  int64
		wantLifecycle int64
	}{
		{
			name:          "default case",
			creation:      "uncapped",
			lifecycle:     "max(4x,1000m)",
			res:           quotaRes,
			wantApp:       25000,
			wantPeriod:    100000,
			wantCreation:  -1,
			wantLifecycle: 100000,
		},
		{
			name:          "creation keeps the OCI spec limit",
			creation:      "1x",
			lifecycle:     "uncapped",
			res:           quotaRes,
			wantApp:       25000,
			wantPeriod:    100000,
			wantCreation:  25000,
			wantLifecycle: -1,
		},
		{
			name:      "both keep the OCI spec limit",
			creation:  "1x",
			lifecycle: "250m",
			res:       quotaRes,
			wantNil:   true,
		},
		{
			name:      "unified cpu.max overrides it",
			creation:  "uncapped",
			lifecycle: "uncapped",
			res: &specs.LinuxResources{
				CPU:     &specs.LinuxCPU{Quota: new(int64(25000))},
				Unified: map[string]string{"cpu.max": "50000 200000"},
			},
			wantApp:       50000,
			wantPeriod:    200000,
			wantCreation:  -1,
			wantLifecycle: -1,
		},
		{
			name:      "unified cpu.max uses 'max'",
			creation:  "uncapped",
			lifecycle: "uncapped",
			res:       &specs.LinuxResources{Unified: map[string]string{"cpu.max": "max 100000"}},
			wantNil:   true,
		},
		{
			name:      "no quota specified",
			creation:  "uncapped",
			lifecycle: "uncapped",
			res:       &specs.LinuxResources{CPU: &specs.LinuxCPU{Shares: new(uint64(1024))}},
			wantNil:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var creation, lifecycle config.SandboxCPUPolicy
			if err := creation.Set(tc.creation); err != nil {
				t.Fatalf("creation.Set(%q) failed: %v", tc.creation, err)
			}
			if err := lifecycle.Set(tc.lifecycle); err != nil {
				t.Fatalf("lifecycle.Set(%q) failed: %v", tc.lifecycle, err)
			}
			l := NewCPULimits(creation, lifecycle, tc.res)
			if tc.wantNil {
				if l != nil {
					t.Fatalf("NewCPULimits() = %+v, want nil", l)
				}
				return
			}
			if l == nil {
				t.Fatalf("NewCPULimits() = nil")
			}
			for _, got := range []struct {
				name  string
				cpu   specs.LinuxCPU
				quota int64
			}{
				{"App", l.App, tc.wantApp},
				{"Creation", l.Creation, tc.wantCreation},
				{"Lifecycle", l.Lifecycle, tc.wantLifecycle},
			} {
				if *got.cpu.Quota != got.quota || *got.cpu.Period != tc.wantPeriod {
					t.Errorf("%s = %d/%d, want %d/%d", got.name, *got.cpu.Quota, *got.cpu.Period, got.quota, tc.wantPeriod)
				}
			}
		})
	}
}

func TestMarkCreated(t *testing.T) {
	limits := &CPULimits{
		App:       specs.LinuxCPU{Quota: new(int64(25000)), Period: new(uint64(100000))},
		Creation:  specs.LinuxCPU{Quota: new(int64(-1)), Period: new(uint64(100000))},
		Lifecycle: specs.LinuxCPU{Quota: new(int64(100000)), Period: new(uint64(100000))},
	}
	for _, tc := range []struct {
		name        string
		creating    bool
		wantUpdates int
	}{
		{name: "application CPU limit already applied", creating: false, wantUpdates: 0},
		{name: "creation CPU limit kept for the first container", creating: true, wantUpdates: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cg := &fakeCgroup{}
			s := &Sandbox{CgroupJSON: cgroup.CgroupJSON{Cgroup: cg}, CPULimits: limits, Creating: tc.creating}
			// Only the first container to start marks the sandbox as having been created.
			for range 2 {
				if err := s.MarkCreated(); err != nil {
					t.Fatalf("MarkCreated() failed: %v", err)
				}
			}
			if s.Creating {
				t.Errorf("Creating still set after MarkCreated()")
			}
			if len(cg.updates) != tc.wantUpdates {
				t.Fatalf("MarkCreated() applied %d CPU limits, want %d", len(cg.updates), tc.wantUpdates)
			}
			for _, got := range cg.updates {
				if *got.Quota != *limits.App.Quota || *got.Period != *limits.App.Period {
					t.Errorf("MarkCreated() applied CPU limit %d/%d, want %d/%d", *got.Quota, *got.Period, *limits.App.Quota, *limits.App.Period)
				}
			}
		})
	}
}

func TestCreationResourcesStripsUnifiedCPUMax(t *testing.T) {
	var uncapped config.SandboxCPUPolicy
	if err := uncapped.Set("uncapped"); err != nil {
		t.Fatalf("Set(uncapped) failed: %v", err)
	}
	res := &specs.LinuxResources{
		Unified: map[string]string{"cpu.max": "50000 100000", "memory.high": "1G"},
	}
	creationRes := NewCPULimits(uncapped, uncapped, res).CreationResources(res)
	if _, ok := creationRes.Unified["cpu.max"]; ok {
		t.Errorf("CreationResources() kept unified cpu.max, which would override the creation limit")
	}
	if got := creationRes.Unified["memory.high"]; got != "1G" {
		t.Errorf("CreationResources() unified memory.high = %q, want %q", got, "1G")
	}
	if _, ok := res.Unified["cpu.max"]; !ok {
		t.Errorf("CreationResources() modified the OCI spec")
	}
	if got := *creationRes.CPU.Quota; got != -1 {
		t.Errorf("CreationResources() CPU quota = %d, want -1", got)
	}
}

func TestRootfsUpperTarFlags(t *testing.T) {
	tmpDir := t.TempDir()
	targetPath := filepath.Join(tmpDir, "target.tar")
	if err := os.WriteFile(targetPath, []byte("tar-data"), 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", targetPath, err)
	}
	symlinkPath := filepath.Join(tmpDir, "symlink.tar")
	if err := os.Symlink(targetPath, symlinkPath); err != nil {
		t.Fatalf("os.Symlink(%q, %q) failed: %v", targetPath, symlinkPath, err)
	}

	if f, err := os.OpenFile(symlinkPath, rootfsUpperTarFlags(symlinkPath), 0644); err == nil {
		f.Close()
		t.Fatalf("os.OpenFile(%q, rootfsUpperTarFlags) error = nil, want %v", symlinkPath, unix.ELOOP)
	} else if !errors.Is(err, unix.ELOOP) {
		t.Errorf("os.OpenFile(%q, rootfsUpperTarFlags) error = %v, want %v", symlinkPath, err, unix.ELOOP)
	}

	f, err := os.OpenFile(targetPath, rootfsUpperTarFlags(targetPath), 0644)
	if err != nil {
		t.Fatalf("os.OpenFile(%q, rootfsUpperTarFlags) error = %v, want nil", targetPath, err)
	}
	defer f.Close()

	procFDPath := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	dupFile, err := os.OpenFile(procFDPath, rootfsUpperTarFlags(procFDPath), 0644)
	if err != nil {
		t.Fatalf("os.OpenFile(%q, rootfsUpperTarFlags) error = %v, want nil", procFDPath, err)
	}
	dupFile.Close()

	for _, tc := range []struct {
		path string
		want bool
	}{
		{path: "/proc/self/fd/3", want: true},
		{path: "/proc/thread-self/fd/4", want: true},
		{path: "/dev/fd/5", want: true},
		{path: "/proc/self/fd/", want: false},
		{path: "/proc/self/fd/../etc/passwd", want: false},
		{path: "/proc/self/fd/2147483648", want: false},
		{path: "/tmp/upper.tar", want: false},
	} {
		if got := specutils.IsProcFDPath(tc.path); got != tc.want {
			t.Errorf("specutils.IsProcFDPath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestOpenReadOnlyTree(t *testing.T) {
	dir := t.TempDir()
	const name = "file"
	if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0666); err != nil {
		t.Fatalf("os.WriteFile failed: %v", err)
	}
	treeFD, err := openReadOnlyTree(dir)
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS) {
		t.Skipf("openReadOnlyTree needs CAP_SYS_ADMIN and Linux 5.12: %v", err)
	}
	if err != nil {
		t.Fatalf("openReadOnlyTree failed: %v", err)
	}
	defer unix.Close(treeFD)
	f, err := openCheckpointFile(treeFD, dir, name, unix.O_RDONLY)
	if err != nil {
		t.Fatalf("open through the read-only tree failed: %v", err)
	}
	defer f.Close()
	fd := int(f.Fd())

	// A symlink leading out of the directory is not followed.
	if err := os.Symlink(filepath.Join("..", filepath.Base(dir), name), filepath.Join(dir, "escape")); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}
	if ef, err := openCheckpointFile(treeFD, dir, "escape", unix.O_RDONLY); err == nil {
		ef.Close()
		t.Errorf("open through a symlink leaving the directory succeeded, want EXDEV")
	} else if !errors.Is(err, unix.EXDEV) {
		t.Errorf("open through a symlink leaving the directory failed with %v, want EXDEV", err)
	}

	// The file can not be reopened for writing through any path.
	for _, flags := range []int{unix.O_WRONLY, unix.O_RDWR} {
		wfd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", fd), flags|unix.O_CLOEXEC, 0)
		if err == nil {
			unix.Close(wfd)
			t.Errorf("reopening with flags %#x succeeded, want EROFS", flags)
		} else if !errors.Is(err, unix.EROFS) {
			t.Errorf("reopening with flags %#x failed with %v, want EROFS", flags, err)
		}
	}
	// The directory itself is unaffected.
	if err := os.WriteFile(filepath.Join(dir, name), []byte("y"), 0666); err != nil {
		t.Errorf("writing through the original path failed: %v", err)
	}
}

func TestOpenFSRestoreFilesForLocalCheckpointErrors(t *testing.T) {
	dir := t.TempDir()
	files, err := createFSCheckpointLocalFiles(dir, "rootfs", false)
	if err != nil {
		t.Fatalf("createFSCheckpointLocalFiles(%q, \"rootfs\") failed: %v", dir, err)
	}
	for _, f := range files {
		_ = f.Close()
	}

	for _, tc := range []struct {
		name    string
		paths   []string
		wantErr string
	}{
		{name: "duplicate explicit prefix path", paths: []string{filepath.Join(dir, "rootfs"), filepath.Join(dir, "rootfs")}, wantErr: "duplicate filesystem checkpoint bundle"},
		{name: "duplicate mixing directory and explicit prefix", paths: []string{dir, filepath.Join(dir, "rootfs")}, wantErr: "duplicate filesystem checkpoint bundle"},
		{name: "non-existent directory with trailing slash", paths: []string{filepath.Join(dir, "missing") + "/"}, wantErr: "does not exist"},
		{name: "empty directory", paths: []string{t.TempDir(), dir}, wantErr: "opening manifest file"},
		{name: "only empty strings", paths: []string{"", ""}, wantErr: "empty --fs-restore-image-path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := openFSRestoreFilesForLocalCheckpoint(tc.paths, false); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("openFSRestoreFilesForLocalCheckpoint(%q) error = %v, want substring %q", tc.paths, err, tc.wantErr)
			}
		})
	}
}

func TestDiscoverFSCheckpointPrefixesFollowsSymlink(t *testing.T) {
	dir := t.TempDir()
	files, err := createFSCheckpointLocalFiles(dir, "fs", false)
	if err != nil {
		t.Fatalf("createFSCheckpointLocalFiles(%q, \"fs\") failed: %v", dir, err)
	}
	for _, f := range files {
		_ = f.Close()
	}
	link := filepath.Join(t.TempDir(), "latest")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatalf("os.Symlink(%q, %q) failed: %v", dir, link, err)
	}

	got, err := discoverFSCheckpointPrefixes(link)
	if err != nil {
		t.Fatalf("discoverFSCheckpointPrefixes(%q) failed: %v", link, err)
	}
	if want := []string{"fs"}; !slices.Equal(got, want) {
		t.Errorf("discoverFSCheckpointPrefixes(%q) = %q, want %q", link, got, want)
	}
}

func TestIsGCSRestorePath(t *testing.T) {
	gcsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(gcsDir, checkpointGCSOptsFileName), []byte("{}"), 0644); err != nil {
		t.Fatalf("os.WriteFile failed: %v", err)
	}
	localDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(localDir, "bundles"), 0755); err != nil {
		t.Fatalf("os.Mkdir failed: %v", err)
	}

	for _, tc := range []struct {
		name         string
		path         string
		wantGCS      bool
		wantPrefixed bool
	}{
		{name: "gcs directory", path: gcsDir, wantGCS: true},
		{name: "gcs prefix", path: filepath.Join(gcsDir, "fs"), wantGCS: true, wantPrefixed: true},
		{name: "gcs nested prefix", path: filepath.Join(gcsDir, "bundles", "fs"), wantGCS: true, wantPrefixed: true},
		{name: "gcs nested directory prefix", path: filepath.Join(gcsDir, "a", "b") + "/", wantGCS: true, wantPrefixed: true},
		{name: "local directory", path: localDir},
		{name: "local nested prefix", path: filepath.Join(localDir, "bundles", "fs"), wantPrefixed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotGCS, gotPrefixed := isGCSRestorePath(tc.path)
			if gotGCS != tc.wantGCS || gotPrefixed != tc.wantPrefixed {
				t.Errorf("isGCSRestorePath(%q) = (%t, %t), want (%t, %t)", tc.path, gotGCS, gotPrefixed, tc.wantGCS, tc.wantPrefixed)
			}
		})
	}
}

func TestSentryGODEBUG(t *testing.T) {
	for _, tc := range []struct {
		name string
		conf config.Config
		want []string
	}{
		{
			name: "default",
			conf: config.Config{Platform: "systrap"},
			want: []string{"containermaxprocs=0", "memprofilerate=0"},
		},
		{
			name: "profile",
			conf: config.Config{Platform: "systrap", ProfileEnable: true},
			want: []string{"containermaxprocs=0"},
		},
		{
			name: "all heap allocations",
			conf: config.Config{Platform: "systrap", ProfileEnable: true, ProfileHeapRate: 1},
			want: []string{"containermaxprocs=0", "memprofilerate=1"},
		},
		{
			name: "kvm",
			conf: config.Config{Platform: "kvm"},
			want: []string{"containermaxprocs=0", "asyncpreemptoff=1", "memprofilerate=0"},
		},
		{
			name: "plugin network with profile",
			conf: config.Config{Platform: "systrap", Network: config.NetworkPlugin, ProfileEnable: true},
			want: []string{"containermaxprocs=0", "cgocheck=0"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sentryGODEBUG(&tc.conf); !slices.Equal(got, tc.want) {
				t.Errorf("sentryGODEBUG() = %q, want %q", got, tc.want)
			}
		})
	}
}

func (cm *containerManager) Mount(args *sentryapi.MountArgs, _ *struct{}) error {
	defer args.Close()
	cm.mountFiles <- len(args.Files)
	return nil
}

// TestMountDirectory checks that runsc sends a regular file to the sandbox
// control server, and refuses to send a directory.
func TestMountDirectory(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	server, err := controlserver.Create(socketPath)
	if err != nil {
		t.Fatalf("controlserver.Create(%q) failed: %v", socketPath, err)
	}
	t.Cleanup(func() { server.Stop(0) })
	mountFiles := make(chan int, 2)
	server.Register(&containerManager{mountFiles: mountFiles})
	server.StartServing()
	s := &Sandbox{ControlSocketPath: socketPath}

	image := filepath.Join(t.TempDir(), "image")
	if err := os.WriteFile(image, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", image, err)
	}
	if err := s.Mount("cid", "erofs", image, "/mnt"); err != nil {
		t.Fatalf("Mount(%q) failed: %v", image, err)
	}
	select {
	case n := <-mountFiles:
		if n != 1 {
			t.Errorf("control server got %d files for Mount(%q), want 1", n, image)
		}
	default:
		t.Errorf("control server got no Mount call for %q", image)
	}

	dir := t.TempDir()
	err = s.Mount("cid", "erofs", dir, "/mnt")
	if want := "not a regular file"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Mount(%q) = %v, want an error containing %q", dir, err, want)
	}
	// Mount refuses the directory before the control client does, so send
	// one to the control client directly.
	dirFile, err := os.Open(dir)
	if err != nil {
		t.Fatalf("os.Open(%q) failed: %v", dir, err)
	}
	defer dirFile.Close()
	args := sentryapi.MountArgs{ContainerID: "cid", Source: dir, Destination: "/mnt", FsType: "erofs", FilePayload: urpc.FilePayload{Files: []*os.File{dirFile}}}
	err = s.call(sentryapi.ContMgrMount, &args, nil)
	if want := "cannot pass directory"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("control call with directory %q = %v, want an error containing %q", dir, err, want)
	}
	select {
	case n := <-mountFiles:
		t.Errorf("control server got a Mount call with %d files for directory %q, want none", n, dir)
	default:
	}
}

func TestEventUsesConfiguredHostCPU(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured bool
		usage      uint64
		err        error
	}{
		{name: "hostless"},
		{name: "configured group", configured: true, usage: 123000},
		{name: "valid zero", configured: true},
		{name: "unreadable group", configured: true, err: errors.New("unreadable CPU")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cg := &fakeCgroup{cpuUsage: tc.usage, cpuUsageErr: tc.err}
			s := &Sandbox{}
			if tc.configured {
				s.CgroupJSON.Cgroup = cg
			}
			// No live PID exists: the configured accounting scope is authoritative.
			args := s.eventArgs("owner")
			if args.CID != "owner" || args.HostConfigured != tc.configured || args.HostValid != (tc.configured && tc.err == nil) || args.HostCPU != tc.usage {
				t.Fatalf("Event host input=%+v, configured=%t usage=%d err=%v", args, tc.configured, tc.usage, tc.err)
			}
			wantReads := 0
			if tc.configured {
				wantReads = 1
			}
			if cg.cpuUsageReads != wantReads {
				t.Fatalf("CPU reads=%d, want %d", cg.cpuUsageReads, wantReads)
			}
		})
	}
}

func (cm *containerManager) Event(cid *string, out *sentryapi.EventOut) error {
	if cm.legacyEvent == nil {
		return fmt.Errorf("unexpected legacy Event")
	}
	cm.legacyCalls <- *cid
	*out = *cm.legacyEvent
	return nil
}

func TestEventFallsBackToLegacySentry(t *testing.T) {
	for _, configured := range []bool{false, true} {
		t.Run(fmt.Sprintf("configured=%t", configured), func(t *testing.T) {
			socketPath := filepath.Join(t.TempDir(), "control.sock")
			server, err := controlserver.Create(socketPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { server.Stop(0) })
			calls := make(chan string, 2)
			reply := &sentryapi.EventOut{Event: sentryapi.Event{ID: "owner", Type: "stats"}, ContainerUsage: map[string]uint64{"owner": 7, "peer": 3}}
			reply.Event.Data.Memory.Usage.Usage = 64
			reply.Event.Data.Pids.Current = 2
			// This receiver has no EventV2 method, as in a Sentry predating the PR.
			server.Register(&containerManager{legacyEvent: reply, legacyCalls: calls})
			server.StartServing()
			s := &Sandbox{ControlSocketPath: socketPath}
			cg := &fakeCgroup{cpuUsage: 100}
			if configured {
				s.CgroupJSON.Cgroup = cg
			}
			out, err := s.Event("owner")
			if err != nil {
				t.Fatal(err)
			}
			select {
			case cid := <-calls:
				if cid != "owner" {
					t.Fatalf("legacy CID=%q, want owner", cid)
				}
			default:
				t.Fatal("legacy string Event was not called")
			}
			if len(calls) != 0 {
				t.Fatal("legacy Event was retried")
			}
			if out.Event.Type != "stats" || out.Event.ID != "owner" || out.Event.Data.Pids.Current != 2 || out.Event.Data.Memory.Usage.Usage != 64 || out.Event.Data.CPU.Usage.Total != 7 {
				t.Fatalf("legacy stats reply was not preserved: %+v", out)
			}

			if cg.cpuUsageReads != 0 {
				t.Fatalf("old Sentry fallback read V2 host group %d times", cg.cpuUsageReads)
			}

		})
	}
}

func TestEventV2UnavailableRequiresRemoteMethodAbsence(t *testing.T) {
	unknown := urpc.ErrUnknownMethod.Error()
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"remote method absent", urpc.RemoteError{Message: unknown}, true},
		{"wrapped remote absence", fmt.Errorf("RPC: %w", urpc.RemoteError{Message: unknown}), true},
		{"local same text", errors.New(unknown), false},
		{"remote application failure", urpc.RemoteError{Message: "container was replaced"}, false},
		{"transport failure", errors.New("connection reset"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := controlMethodUnavailable(tc.err); got != tc.want {
				t.Fatalf("fallback=%t, want %t for %v", got, tc.want, tc.err)
			}
		})
	}
}

func TestLegacyEventCPUUsage(t *testing.T) {
	for _, tc := range []struct {
		name  string
		usage map[string]uint64
		host  uint64
		valid bool
		want  uint64
	}{
		{"empty", nil, 100, true, 0},
		{"host lookup failure", map[string]uint64{"owner": 7, "peer": 3}, 100, false, 7},
		{"zero host", map[string]uint64{"owner": 7, "peer": 3}, 0, true, 7},
		{"proportional host", map[string]uint64{"owner": 7, "peer": 3}, 100, true, 70},
		{"equal split without guest ticks", map[string]uint64{"owner": 0, "peer": 0}, 101, true, 50},
		{"missing owner", map[string]uint64{"peer": 3}, 100, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := legacyEventCPUUsage("owner", tc.usage, tc.host, tc.valid); got != tc.want {
				t.Fatalf("legacy CPU=%d, want %d", got, tc.want)
			}
		})
	}
}

func TestEventHostObservationRetriesBounded(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		staleReplies         int
		wantCalls, wantReads int
	}{
		{"accepted", 0, 1, 1},
		{"one lifecycle change", 1, 2, 2},
		{"continuous churn", 2, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cg := &fakeCgroup{cpuUsage: 100}
			s := &Sandbox{}
			s.CgroupJSON.Cgroup = cg
			prepared, events := 0, 0
			call := func(method string, arg, reply any) error {
				switch method {
				case sentryapi.ContMgrPrepareEvent:
					if cg.cpuUsageReads != prepared || events != prepared {
						t.Fatalf("preflight did not precede host read: reads=%d prepared=%d events=%d", cg.cpuUsageReads, prepared, events)
					}
					prepared++
					out := reply.(*sentryapi.CPUObservation)
					*out = sentryapi.CPUObservation{EpochID: "kernel", Generation: uint64(prepared), OwnerID: 7, IssuedAt: int64(prepared) * 1000}
				case sentryapi.ContMgrEventV2:
					args := arg.(*sentryapi.EventArgs)
					if !args.HostValid || !args.HostConfigured || args.HostCPU != 100 || args.Observation.EpochID != "kernel" || args.Observation.Generation != uint64(prepared) || args.Observation.IssuedAt != int64(prepared)*1000 || args.Observation.OwnerID != 7 || cg.cpuUsageReads != prepared {
						t.Fatalf("observation not paired with read: %+v reads=%d prepared=%d", args, cg.cpuUsageReads, prepared)
					}
					if args.RetryIfStale != (events == 0) {
						t.Fatalf("attempt %d retry policy=%t", events, args.RetryIfStale)
					}
					events++
					out := reply.(*sentryapi.EventOut)
					out.Event.Data.CPU.Usage.Total = uint64(events)
					out.CPUObservationStale = events <= tc.staleReplies
				default:
					t.Fatalf("unexpected method %s", method)
				}
				return nil
			}
			out, err := s.eventWithCall("owner", call)
			if err != nil || events != tc.wantCalls || prepared != tc.wantCalls || cg.cpuUsageReads != tc.wantReads || out.Event.Data.CPU.Usage.Total != uint64(tc.wantCalls) {
				t.Fatalf("result=%+v err=%v events=%d prepared=%d reads=%d", out, err, events, prepared, cg.cpuUsageReads)
			}
		})
	}
}

func TestEventPreflightFailureDoesNotReadHost(t *testing.T) {
	cg := &fakeCgroup{cpuUsage: 100}
	s := &Sandbox{}
	s.CgroupJSON.Cgroup = cg
	calls := 0
	_, err := s.eventWithCall("owner", func(method string, arg, out any) error {
		calls++
		if method != sentryapi.ContMgrPrepareEvent {
			t.Fatalf("unexpected fallback/retry on application failure: %s", method)
		}
		return urpc.RemoteError{Message: "container was removed"}
	})
	if err == nil || calls != 1 || cg.cpuUsageReads != 0 {
		t.Fatalf("error=%v calls=%d reads=%d", err, calls, cg.cpuUsageReads)
	}
}

func TestHostlessEventDoesNotPreflight(t *testing.T) {
	s := &Sandbox{}
	calls := 0
	_, err := s.eventWithCall("owner", func(method string, arg, reply any) error {
		calls++
		if method != sentryapi.ContMgrEventV2 || arg.(*sentryapi.EventArgs).HostConfigured {
			t.Fatalf("hostless extra RPC: %s %+v", method, arg)
		}
		return nil
	})
	if err != nil || calls != 1 {
		t.Fatalf("hostless error=%v calls=%d", err, calls)
	}
}

func TestEventWithoutOptionalV1CPUAccounting(t *testing.T) {
	s := &Sandbox{}
	if err := json.Unmarshal([]byte(`{"cgroupv1":{"name":"cpu-disabled","cpu_accounting_unavailable":true}}`), &s.CgroupJSON); err != nil {
		t.Fatal(err)
	}
	calls := 0
	_, err := s.eventWithCall("owner", func(method string, arg, reply any) error {
		calls++
		if method != sentryapi.ContMgrEventV2 {
			t.Fatalf("unexpected CPU preflight without controller: %s", method)
		}
		args := arg.(*sentryapi.EventArgs)
		if args.HostConfigured || args.HostValid || args.HostCPU != 0 {
			t.Fatalf("missing optional CPU controller configured as a failed source: %+v", args)
		}
		return nil
	})
	if err != nil || calls != 1 {
		t.Fatalf("optional-controller stats: err=%v calls=%d", err, calls)
	}
}

func TestEventRetryRejectsReplacedTarget(t *testing.T) {
	s := &Sandbox{}
	s.CgroupJSON.Cgroup = &fakeCgroup{cpuUsage: 100}
	prepared, events := 0, 0
	_, err := s.eventWithCall("owner", func(method string, arg, reply any) error {
		if method == sentryapi.ContMgrPrepareEvent {
			prepared++
			*reply.(*sentryapi.CPUObservation) = sentryapi.CPUObservation{EpochID: "kernel", OwnerID: uint64(prepared), IssuedAt: 123}
		} else if method == sentryapi.ContMgrEventV2 {
			events++
			reply.(*sentryapi.EventOut).CPUObservationStale = true
		} else {
			t.Fatalf("unexpected method %s", method)
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "replaced during Event") || prepared != 2 || events != 1 {
		t.Fatalf("replacement followed by retry: err=%v prepared=%d events=%d", err, prepared, events)
	}
}

func TestDestroySubcontainerRetainsRetryablePause(t *testing.T) {
	s := &Sandbox{}
	calls := 0
	err := s.destroySubcontainerWithCall("child", func(method string, arg, result any) error {
		calls++
		if method != sentryapi.ContMgrDestroySubcontainerV2 || *arg.(*string) != "child" {
			t.Fatalf("unexpected call %s %v", method, arg)
		}
		result.(*sentryapi.DestroySubcontainerResult).ResumeRequired = true
		return nil
	})
	if !errors.Is(err, ErrDestroyNeedsResume) || calls != 1 {
		t.Fatalf("result=%v calls=%d", err, calls)
	}
}

func TestDestroySubcontainerOlderSentryFallback(t *testing.T) {
	s := &Sandbox{}
	calls := 0
	err := s.destroySubcontainerWithCall("child", func(method string, arg, result any) error {
		calls++
		if calls == 1 {
			if method != sentryapi.ContMgrDestroySubcontainerV2 {
				t.Fatalf("first method=%s", method)
			}
			return urpc.RemoteError{Message: urpc.ErrUnknownMethod.Error()}
		}
		if calls != 2 || method != sentryapi.ContMgrDestroySubcontainer {
			t.Fatalf("unexpected fallback %s", method)
		}
		return nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("result=%v calls=%d", err, calls)
	}
}

func TestCheckpointRetryRequiresExactRemoteError(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"remote admission", urpc.RemoteError{Message: sentryapi.ErrCheckpointBusy.Error()}, sentryapi.ErrCheckpointBusy},
		{"wrapped remote admission", fmt.Errorf("RPC: %w", urpc.RemoteError{Message: sentryapi.ErrCheckpointBusy.Error()}), sentryapi.ErrCheckpointBusy},
		{"remote membership", urpc.RemoteError{Message: sentryapi.ErrCheckpointMembershipChanged.Error()}, sentryapi.ErrCheckpointMembershipChanged},
		{"wrapped remote membership", fmt.Errorf("RPC: %w", urpc.RemoteError{Message: sentryapi.ErrCheckpointMembershipChanged.Error()}), sentryapi.ErrCheckpointMembershipChanged},
		{"local same text", errors.New(sentryapi.ErrCheckpointBusy.Error()), nil},
		{"local sentinel", sentryapi.ErrCheckpointMembershipChanged, nil},
		{"prefixed remote membership", urpc.RemoteError{Message: "snapshot failed: " + sentryapi.ErrCheckpointMembershipChanged.Error()}, nil},
		{"remote snapshot error", urpc.RemoteError{Message: "statefile.NewWriter: write failed"}, nil},
		{"no error", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := checkpointRetryError(tc.err); got != tc.want {
				t.Fatalf("classification=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestCheckpointBeforeWriteErrorRoundTrip(t *testing.T) {
	for _, oversized := range []bool{false, true} {
		for _, membership := range []bool{false, true} {
			t.Run(fmt.Sprintf("oversized=%t/membership=%t", oversized, membership), func(t *testing.T) {
				reason := "helper failed with exit status 23"
				if oversized {
					reason = "diagnostic-prefix:" + strings.Repeat("\x00\"<", 20<<10) + ":diagnostic-suffix"
				}
				cause := errors.New(reason)
				if membership {
					cause = errors.Join(sentryapi.ErrCheckpointMembershipChanged, cause)
				}
				local := sentryapi.RejectCheckpointBeforeWrite(cause)
				if !errors.Is(local, cause) || !errors.Is(local, sentryapi.ErrCheckpointRejectedBeforeWrite) {
					t.Fatalf("local cause not preserved: %v", local)
				}
				wire := local.Error()
				if len(wire) > 16<<10 {
					t.Fatalf("wire error=%d bytes, exceeds urpc returned-error limit", len(wire))
				}
				got := checkpointRetryError(fmt.Errorf("RPC: %w", urpc.RemoteError{Message: wire}))
				if !errors.Is(got, sentryapi.ErrCheckpointRejectedBeforeWrite) || errors.Is(got, sentryapi.ErrCheckpointMembershipChanged) != membership {
					t.Fatalf("decoded cause=%v membership=%t", got, membership)
				}
				if oversized {
					for _, end := range []string{"diagnostic-prefix:", ":diagnostic-suffix", "[truncated]"} {
						if !strings.Contains(got.Error(), end) {
							t.Fatalf("decoded diagnostic lost %q", end)
						}
					}
				} else if !strings.Contains(got.Error(), reason) {
					t.Fatalf("decoded cause lost helper diagnostic: %v", got)
				}
				if got := checkpointRetryError(local); got != nil {
					t.Fatalf("local envelope treated as remote rejection: %v", got)
				}
				if got := checkpointRetryError(urpc.RemoteError{Message: "statefile.NewWriter failed: " + wire}); got != nil {
					t.Fatalf("write-phase error containing envelope treated as rejection: %v", got)
				}
			})
		}
	}
}

func TestCheckpointBeforeWriteMalformedEnvelope(t *testing.T) {
	prefix := sentryapi.ErrCheckpointRejectedBeforeWrite.Error() + ": "
	for _, body := range []string{"", "{", "null", `{}`, `{"reason":null}`, `{"reason":"cause"}trailing`, `{"reason":"cause","membership_changed":3}`} {
		if got := checkpointRetryError(urpc.RemoteError{Message: prefix + body}); got != nil {
			t.Errorf("malformed envelope %q accepted: %v", body, got)
		}
	}
}

func TestRejectedCheckpointOutputsCanBeRetried(t *testing.T) {
	for _, rejection := range []error{sentryapi.ErrCheckpointBusy, sentryapi.ErrCheckpointMembershipChanged, sentryapi.RejectCheckpointBeforeWrite(errors.New("helper failed"))} {
		t.Run(rejection.Error(), func(t *testing.T) {
			image := t.TempDir()
			specs := []checkpointOutputSpec{{name: "state"}, {name: "pages"}}
			outputs, err := createCheckpointOutputs(image, specs)
			if err != nil {
				t.Fatal(err)
			}
			defer outputs.close()
			for _, out := range outputs {
				defer out.file.Close()
			}
			remote := fmt.Errorf("RPC: %w", urpc.RemoteError{Message: rejection.Error()})
			want := rejection
			if errors.Is(rejection, sentryapi.ErrCheckpointRejectedBeforeWrite) {
				want = sentryapi.ErrCheckpointRejectedBeforeWrite
			}
			if err := cleanupRejectedCheckpoint(remote, outputs); !errors.Is(err, want) {
				t.Fatalf("rejection cleanup=%v", err)
			}
			retry, err := createCheckpointOutputs(image, specs)
			if err != nil {
				t.Fatalf("retry with the same output paths: %v", err)
			}
			defer retry.close()
			for _, out := range retry {
				defer out.file.Close()
			}
		})
	}
}

func TestCheckpointSnapshotFailurePreservesOutput(t *testing.T) {
	image := t.TempDir()
	outputs, err := createCheckpointOutputs(image, []checkpointOutputSpec{{name: "state"}})
	if err != nil {
		t.Fatal(err)
	}
	defer outputs.close()
	defer outputs[0].file.Close()
	if _, err := outputs[0].file.WriteString("partial snapshot"); err != nil {
		t.Fatal(err)
	}
	failure := urpc.RemoteError{Message: "statefile.NewWriter: write failed"}
	if err := cleanupRejectedCheckpoint(failure, outputs); !errors.Is(err, failure) {
		t.Fatalf("snapshot failure=%v", err)
	}
	if data, err := os.ReadFile(filepath.Join(image, "state")); err != nil || string(data) != "partial snapshot" {
		t.Fatalf("partial output=%q err=%v", data, err)
	}
}

func TestCheckpointLeasePrecedesHostSideEffects(t *testing.T) {
	root := t.TempDir()
	s := &Sandbox{ID: "checkpoint-test"}
	s.SetRootDir(root)
	first, err := s.AcquireCheckpointLease(root, true)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := s.AcquireCheckpointLease(root, true)
	if err != nil {
		t.Fatalf("parallel startup lease: %v", err)
	}
	defer second.Close()
	copy := &Sandbox{ID: s.ID}
	copy.SetRootDir(root)
	image := filepath.Join(root, "not-created")
	conf := &config.Config{RootDir: root}
	if err := boundedCheckpointCall(t, func() error { return copy.Checkpoint(conf, "child", image, CheckpointOpts{Resume: true}) }); !errors.Is(err, sentryapi.ErrCheckpointBusy) {
		t.Fatalf("checkpoint during startup=%v", err)
	}
	if _, err := os.Stat(image); !os.IsNotExist(err) {
		t.Fatalf("busy checkpoint touched image directory: %v", err)
	}
	if err := boundedCheckpointCall(t, func() error { return copy.FSSave(conf, "child", image, FSSaveOpts{}) }); !errors.Is(err, sentryapi.ErrCheckpointBusy) {
		t.Fatalf("fscheckpoint during startup=%v", err)
	}
	first.Close()
	second.Close()
	exclusive, err := copy.AcquireCheckpointLease(root, false)
	if err != nil {
		t.Fatal(err)
	}
	defer exclusive.Close()
	if err := boundedCheckpointCall(t, func() error {
		file, err := s.AcquireCheckpointLease(root, false)
		if file != nil {
			file.Close()
		}
		return err
	}); !errors.Is(err, sentryapi.ErrCheckpointBusy) {
		t.Fatalf("overlapping checkpoint lease=%v", err)
	}
	started := make(chan error, 1)
	go func() {
		file, err := s.AcquireCheckpointLease(root, true)
		if file != nil {
			file.Close()
		}
		started <- err
	}()
	select {
	case err := <-started:
		t.Fatalf("startup entered active checkpoint: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	exclusive.Close()
	select {
	case err := <-started:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("startup did not enter after checkpoint released lease")
	}
}

func TestBusyCheckpointCleanupPinsInodeAndParent(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(fmt.Sprintf("replace=%t", replace), func(t *testing.T) {
			root := t.TempDir()
			parent := filepath.Join(root, "image")
			if err := os.Mkdir(parent, 0700); err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(parent, "state")
			outputs, err := createCheckpointOutputs(parent, []checkpointOutputSpec{{name: "state"}})
			if err != nil {
				t.Fatal(err)
			}
			defer outputs.close()
			defer outputs[0].file.Close()
			if replace {
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(name, []byte("replacement"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := outputs.removeUnused(); err == nil {
					t.Fatal("replacement not reported")
				}
				if got, err := os.ReadFile(name); err != nil || string(got) != "replacement" {
					t.Fatalf("replacement=%q err=%v", got, err)
				}
			} else {
				moved := filepath.Join(root, "moved")
				if err := os.Rename(parent, moved); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(parent, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(name, []byte("new parent"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := outputs.removeUnused(); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(filepath.Join(moved, "state")); !os.IsNotExist(err) {
					t.Fatalf("owned file retained in pinned parent: %v", err)
				}
				if got, err := os.ReadFile(name); err != nil || string(got) != "new parent" {
					t.Fatalf("new parent file=%q err=%v", got, err)
				}
			}
		})
	}
}

func boundedCheckpointCall(t *testing.T, call func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("nonblocking checkpoint operation blocked")
		return nil
	}
}

func TestCheckpointOutputPreparationAndRollback(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blocked"), []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if outputs, err := createCheckpointOutputs(dir, []checkpointOutputSpec{{name: "state"}, {name: "blocked/pages"}}); err == nil {
		outputs.close()
		for _, out := range outputs {
			out.file.Close()
		}
		t.Fatal("invalid parent accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); !os.IsNotExist(err) {
		t.Fatalf("parent preparation left an output: %v", err)
	}
	if outputs, err := createCheckpointOutputs(dir, []checkpointOutputSpec{{name: "state"}, {name: "blocked"}}); err == nil {
		outputs.close()
		for _, out := range outputs {
			out.file.Close()
		}
		t.Fatal("occupied output accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); !os.IsNotExist(err) {
		t.Fatalf("failed creation left its earlier output: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "blocked")); err != nil || string(got) != "existing" {
		t.Fatalf("existing output=%q err=%v", got, err)
	}
	outputs, err := createCheckpointOutputs(dir, []checkpointOutputSpec{{name: "a"}, {name: "b"}, {name: "c"}})
	if err != nil {
		t.Fatal(err)
	}
	defer outputs.close()
	for _, out := range outputs {
		defer out.file.Close()
		if out.dir != outputs[0].dir {
			t.Fatal("same parent reserved repeatedly")
		}
	}
}

func TestCheckpointLeaseProtocolAndLegacyFallback(t *testing.T) {
	output, err := os.CreateTemp(t.TempDir(), "state")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	lease, err := os.CreateTemp(t.TempDir(), "lease")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%t", legacy), func(t *testing.T) {
			opts := &controlapi.SaveOpts{FilePayload: urpc.FilePayload{Files: []*os.File{output}}}
			calls := 0
			err := (&Sandbox{}).checkpointWithHostLease(opts, lease, func(method string, args, result any) error {
				calls++
				files := args.(*controlapi.SaveOpts).Files
				if calls == 1 {
					if method != sentryapi.ContMgrCheckpointV2 || len(files) != 2 || files[0] != output || files[1] != lease {
						return fmt.Errorf("invalid lease request %s", method)
					}
					if legacy {
						return urpc.RemoteError{Message: urpc.ErrUnknownMethod.Error()}
					}
					return nil
				}
				if !legacy || calls != 2 || method != sentryapi.ContMgrCheckpoint || len(files) != 1 || files[0] != output {
					return fmt.Errorf("invalid legacy fallback %s", method)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			want := 1
			if legacy {
				want = 2
			}
			if calls != want || len(opts.Files) != 1 {
				t.Fatalf("calls=%d payload=%d", calls, len(opts.Files))
			}
		})
	}
}

func TestCheckpointOutputsWithRestrictiveUmask(t *testing.T) {
	if os.Getenv("GVISOR_CHECKPOINT_UMASK_CHILD") == "1" {
		previous := unix.Umask(0277)
		defer unix.Umask(previous)
		outputs, err := createCheckpointOutputs(os.Getenv("GVISOR_CHECKPOINT_UMASK_IMAGE"), []checkpointOutputSpec{{name: "state"}})
		if err != nil {
			t.Fatal(err)
		}
		defer outputs.close()
		defer outputs[0].file.Close()
		if err := outputs.removeUnused(); err != nil {
			t.Fatal(err)
		}
		return
	}
	// Isolate the process-wide umask from other tests and their goroutines.
	image := t.TempDir()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestCheckpointOutputsWithRestrictiveUmask$")
	cmd.Env = append(os.Environ(), "GVISOR_CHECKPOINT_UMASK_CHILD=1", "GVISOR_CHECKPOINT_UMASK_IMAGE="+image)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("restricted-umask child: %v\n%s", err, output)
	}
	if entries, err := os.ReadDir(image); err != nil || len(entries) != 0 {
		t.Fatalf("private setup/cleanup retained entries: %v err=%v", entries, err)
	}
}

func TestCheckpointLeaseRemoteFailureDoesNotRetry(t *testing.T) {
	output, err := os.CreateTemp(t.TempDir(), "state")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	lease, err := os.CreateTemp(t.TempDir(), "lease")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	opts := &controlapi.SaveOpts{FilePayload: urpc.FilePayload{Files: []*os.File{output}}}
	calls := 0
	remote := urpc.RemoteError{Message: "snapshot serialization failed"}
	err = (&Sandbox{}).checkpointWithHostLease(opts, lease, func(method string, args, result any) error {
		calls++
		if method != sentryapi.ContMgrCheckpointV2 {
			return fmt.Errorf("repeated accepted snapshot through %s", method)
		}
		return remote
	})
	if !errors.Is(err, remote) || calls != 1 {
		t.Fatalf("remote failure=%v calls=%d", err, calls)
	}
}

func TestBusyCheckpointCleanupPreservesPrivateEntries(t *testing.T) {
	image := t.TempDir()
	outputs, err := createCheckpointOutputs(image, []checkpointOutputSpec{{name: "state"}})
	if err != nil {
		t.Fatal(err)
	}
	defer outputs.close()
	defer outputs[0].file.Close()
	// The outer scratch may already contain an unrelated same-basename file.
	unrelated := filepath.Join(image, outputs[0].dir.privateName, "state")
	if err := os.WriteFile(unrelated, []byte("unrelated data"), 0600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(unrelated)
	if err := outputs.removeUnused(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(image, "state")); !os.IsNotExist(err) {
		t.Fatalf("unused public output retained: %v", err)
	}
	if got, err := os.ReadFile(unrelated); err != nil || string(got) != "unrelated data" {
		t.Fatalf("unrelated private entry=%q err=%v", got, err)
	}
	if entries, err := os.ReadDir(filepath.Dir(unrelated)); err != nil || len(entries) != 1 || entries[0].Name() != "state" {
		t.Fatalf("cleanup retained slot or lost private data: %v err=%v", entries, err)
	}
}

func TestCheckpointOutputRollbackAfterInodeFailure(t *testing.T) {
	for _, failure := range []error{unix.ENOSPC, unix.EDQUOT} {
		t.Run(failure.Error(), func(t *testing.T) {
			image := t.TempDir()
			calls := 0
			ready := false
			_, err := createCheckpointOutputsWithOpener(image, []checkpointOutputSpec{{name: "first"}, {name: "second"}}, func(dirfd int, name string, flags int, mode uint32) (int, error) {
				calls++
				if calls == 1 {
					entries, err := os.ReadDir(image)
					if err != nil {
						return -1, err
					}
					for _, entry := range entries {
						if !strings.HasPrefix(entry.Name(), ".checkpoint-busy-") {
							continue
						}
						slots, err := os.ReadDir(filepath.Join(image, entry.Name()))
						if err != nil {
							return -1, err
						}
						ready = len(slots) == 2
						for _, slot := range slots {
							if !slot.IsDir() {
								ready = false
							}
						}
					}
					if !ready {
						return -1, fmt.Errorf("cleanup inode reservations missing before output creation")
					}
					return unix.Openat(dirfd, name, flags, mode)
				}
				return -1, failure
			})
			if !errors.Is(err, failure) || calls != 2 || !ready {
				t.Fatalf("inode failure=%v calls=%d reserved=%t", err, calls, ready)
			}
			if entries, err := os.ReadDir(image); err != nil || len(entries) != 0 {
				t.Fatalf("failed inode allocation retained outputs/slots: %v err=%v", entries, err)
			}
		})
	}
}
