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

package sandboxsetup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/runsc/cmd/util"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

// ProcFDBindMount is the path where /proc/self/fd is bind-mounted inside the
// gofer's mount tree. Redhat distros don't allow bind-mounts in /proc/self
// directories due to SELinux rules.
const ProcFDBindMount = "/proc/fs"

// vfioPathDir is the directory containing VFIO device nodes.
const vfioPathDir = "/dev/vfio"

// StagedMountsDir is the directory, in the root of the gofer after
// pivot_root(2), that holds the staged mounts.
//
// A mount of a directory is staged if its destination does not exist. The
// gofer does not create the destination, because the host can own the container
// root. It mounts the source at stagedMountPath instead, and the Sentry creates
// the mount point. The gofer still creates missing destinations of files, and
// those that are not valid UTF-8.
//
// Staged mounts are directly in the root directory and have short names,
// because host socket paths have a short length limit.
const StagedMountsDir = "/"

// placedMountsFile is the name of the file, in the directory of the staged
// mounts, that holds the placedMounts. It exists only if a mount is staged.
const placedMountsFile = "mounts"

// stagedMountPath returns the path of mount point i of the staged mounts, in
// stageDir. Its name is i in base 36, with uppercase letters, because the other
// names in the root of the gofer are in lowercase.
func stagedMountPath(stageDir string, i int) string {
	return filepath.Join(stageDir, strings.ToUpper(strconv.FormatInt(int64(i), 36)))
}

// placedMount is a mount that the gofer placed at Path. Dst is its destination
// in the container root. They differ if the mount is staged or is in a staged
// mount.
type placedMount struct {
	Dst, Path string
}

// placedMounts holds mounts in the order in which the gofer mounted them.
type placedMounts []placedMount

// locate returns the actual path of p, a path in the container root. They
// differ if p is in a staged mount. The last mount that covers p applies,
// because it hides the mounts before it, as if all of them were at their
// destinations.
func (ms placedMounts) locate(p string) string {
	for _, m := range slices.Backward(ms) {
		if rel, ok := strings.CutPrefix(p, m.Dst); ok && (rel == "" || rel[0] == '/') {
			return m.Path + rel
		}
	}
	return p
}

// save writes ms to placedMountsFile in stageDir. The paths in the file are
// relative to stageDir, because pivot_root(2) changes the path of stageDir. A
// NUL byte separates them: a path can hold all other bytes.
func (ms placedMounts) save(stageDir string) error {
	var paths []string
	for _, m := range ms {
		for _, p := range []string{m.Dst, m.Path} {
			rel, err := filepath.Rel(stageDir, p)
			if err != nil {
				return err
			}
			paths = append(paths, rel)
		}
	}
	return os.WriteFile(filepath.Join(stageDir, placedMountsFile), []byte(strings.Join(paths, "\x00")), 0400)
}

// loadPlacedMounts reads what placedMounts.save wrote to stageDir. It returns
// nil if no mount is staged. want is the number of mounts that the gofer made.
func loadPlacedMounts(stageDir string, want int) (placedMounts, error) {
	b, err := os.ReadFile(filepath.Join(stageDir, placedMountsFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	paths := strings.Split(string(b), "\x00")
	if len(paths) != 2*want {
		return nil, fmt.Errorf("%q holds %d paths, want 2 for each of %d mounts", placedMountsFile, len(paths), want)
	}
	ms := make(placedMounts, want)
	for i := range ms {
		ms[i].Dst = filepath.Join(stageDir, paths[2*i])
		ms[i].Path = filepath.Join(stageDir, paths[2*i+1])
	}
	return ms, nil
}

// MountOpener is used in two cases:
//
// (1) when the gofer process cannot access a mount source directly (e.g.
// due to permission restrictions in a user namespace). In this case, the
// returned file is just the opened mount source.
//
// (2) when the mount is id-mapped, which the gofer process cannot configure
// on its own. In this case, the returned file is an open_tree() detached mount
// point which has had the requested id mapping configured using mount_setattr().
//
// The caller is responsible for closing the returned file.
//
// If nil, the current process opens mount sources itself.
type MountOpener func(m *specs.Mount, flags uint32) (*os.File, error)

// NewSocket creates a unet.Socket from a file descriptor.
// It fatally exits if the socket cannot be created.
func NewSocket(ioFD int) *unet.Socket {
	socket, err := unet.NewSocket(ioFD)
	if err != nil {
		util.Fatalf("creating server on FD %d: %v", ioFD, err)
	}
	return socket
}

// WriteMounts serializes the given mounts as JSON and writes them to the
// given file descriptor.
func WriteMounts(mountsFD int, mounts []specutils.ResolvedMount) error {
	bytes, err := json.Marshal(mounts)
	if err != nil {
		return err
	}

	f := os.NewFile(uintptr(mountsFD), "mounts file")
	defer f.Close()

	for written := 0; written < len(bytes); {
		w, err := f.Write(bytes[written:])
		if err != nil {
			return err
		}
		written += w
	}
	return nil
}

// SetupRootFS prepares the filesystem the gofer will serve to the sandbox.
// There are some gVisor-specific quirks:
//   - The gofer runs with minimal capabilities (see runsc/cmd/gofer.go).
//     However, gofer startup requires more capabilities (for example,
//     pivot_root(2) requires CAP_SYS_ADMIN).
//   - As a result, the gofer sets up the container rootfs, does pivot_root(2),
//     and then re-executes itself while dropping extra capabilities.
//   - To re-execute itself, it requires access to `/proc/self/exe` after
//     pivot_root(2).
//
// For this reason, we can't just pivot_root(2) into the container rootfs path
// (i.e. spec.Root.Path), as it would mean bind-mounting host /proc inside
// spec.Root.Path, which might be a read-only filesystem.
//
// Furthermore, createContainer hooks from the OCI spec need to run before the
// pivot_root(2) and expect the container rootfs to be prepared at
// spec.Root.Path with all the bind-mounts in place.
//
// To satisfy all of these requirements, this is the approach we take:
//  1. Create a staging tmpfs at /proc/fs and bind-mount host /proc at
//     /proc/fs/proc.
//  2. Bind the lisafs root at /proc/fs/root, or at spec.Root.Path if the
//     NVIDIA toolkit or createContainer hooks need it there. Wait for runsc
//     to configure the toolkit if requested and finish opening filestores.
//  3. With createContainer hooks, install the OCI mounts at spec.Root.Path,
//     run the hooks, then copy the tree to /proc/fs/root. Otherwise, copy any
//     GPU-prepared root to /proc/fs/root before installing the OCI mounts there,
//     except that directory mounts whose destination does not exist go to
//     /proc/fs/<index> (see StagedMountsDir).
//  4. We remount the tmpfs at /proc/fs as read-only, then pivot_root(2) into
//     it. Now host procfs is accessible via /proc/ and container rootfs is
//     accessible via /root.
//  5. We re-exec the gofer binary and drop extra capabilities.
//  6. We unmount the /proc bind mount.
//  7. We change the working directory to /root. The gofer serves the
//     container root at /root and staged mounts at /<index>.
//
// This function does steps 1-4.
//
// mountConfs is in the order that [specutils.MountConfs] takes it.
func SetupRootFS(spec *specs.Spec, conf *config.Config, mountConfs []specutils.GoferMountConf, devIoFD int, mountOpener MountOpener, syncChroot func(gpuHook bool) error, containerID string, bundleDir string) error {
	rootfsConf := mountConfs[0]
	hasCreateContainerHooks := spec.Hooks != nil && len(spec.Hooks.CreateContainer) > 0
	runCreateHooks := rootfsConf.ShouldUseLisafs() && hasCreateContainerHooks
	gpuHook := rootfsConf.ShouldUseLisafs() && specutils.GPUFunctionalityRequestedViaHook(spec, conf)
	needsSpecRoot := runCreateHooks || gpuHook
	if needsSpecRoot {
		root, err := filepath.EvalSymlinks(spec.Root.Path)
		if err != nil {
			return fmt.Errorf("resolving rootfs for hooks: %w", err)
		}
		// Hook preparation requires a self-bind mount, which cannot safely
		// overmount the process root. Check aliases before changing any mounts.
		if root == "/" {
			return fmt.Errorf("hooks are not supported with rootfs %q resolving to /", spec.Root.Path)
		}
	}

	// Convert all shared mounts into slaves to be sure that nothing will be
	// propagated outside of our namespace.
	procPath := "/proc"
	if err := specutils.SafeMount("", "/", "", unix.MS_SLAVE|unix.MS_REC, "", procPath); err != nil {
		util.Fatalf("error converting mounts: %v", err)
	}

	goferRootFs := spec.Root.Path

	if !conf.TestOnlyAllowRunAsCurrentUserWithoutChroot {
		// runsc can't be re-executed without /proc, so we create a tmpfs mount,
		// mount ./proc and ./root there, then move this mount to the root. After
		// setCapsAndCallSelf, runsc serves the container root at /root.
		//
		// We need a directory to construct a new root and we know that
		// runsc can't start without /proc, so we can use it for this.
		flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
		if err := specutils.SafeMount("runsc-root", "/proc/fs", "tmpfs", flags, "", procPath); err != nil {
			util.Fatalf("error mounting tmpfs: %v", err)
		}
		if err := unix.Mount("", "/proc/fs", "", unix.MS_UNBINDABLE, ""); err != nil {
			util.Fatalf("error setting MS_UNBINDABLE")
		}
		// Prepare tree structure for pivot_root(2).
		if err := os.Mkdir("/proc/fs/proc", 0755); err != nil {
			util.Fatalf("error creating /proc/fs/proc: %v", err)
		}
		if err := os.Mkdir("/proc/fs/root", 0755); err != nil {
			util.Fatalf("error creating /proc/fs/root: %v", err)
		}
		if err := os.Mkdir("/proc/fs/etc", 0755); err != nil {
			util.Fatalf("error creating /proc/fs/etc: %v", err)
		}
		// This cannot use SafeMount because there's no available procfs. But we
		// know that /proc/fs is an empty tmpfs mount, so this is safe.
		if err := unix.Mount("/proc", "/proc/fs/proc", "", flags|unix.MS_RDONLY|unix.MS_BIND|unix.MS_REC, ""); err != nil {
			util.Fatalf("error mounting /proc/fs/proc: %v", err)
		}
		// self/fd is bind-mounted, so that the FD returned by
		// OpenProcSelfFD() does not allow escapes with walking ".." .
		if err := unix.Mount("/proc/fs/proc/self/fd", "/proc/fs/"+ProcFDBindMount,
			"", unix.MS_RDONLY|unix.MS_BIND|flags, ""); err != nil {
			util.Fatalf("error mounting proc/self/fd: %v", err)
		}
		if err := CopyFile("/proc/fs/etc/localtime", "/etc/localtime"); err != nil {
			log.Warningf("Failed to copy /etc/localtime: %v. UTC timezone will be used.", err)
		}
		goferRootFs = "/proc/fs/root"
		procPath = "/proc/fs/proc"
	} else if rootfsConf.ShouldUseLisafs() && !gpuHook && syncChroot != nil {
		// Without staging, the root is bound over itself. Let runsc open
		// writable filestores on the original mount so the new bind can
		// later be remounted read-only.
		if err := syncChroot(false); err != nil {
			return err
		}
		syncChroot = nil
	}

	// Prefer the named staging path. If spec.Root.Path is "/", a self-bind
	// would cover the process root. Absolute lookups would still start at
	// the original root mount beneath it.
	root := goferRootFs
	if needsSpecRoot {
		root = spec.Root.Path
	}
	if rootfsConf.ShouldUseLisafs() {
		// The host-controlled rootfs path may contain symlinks.
		if err := unix.Mount(spec.Root.Path, root, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("binding rootfs %q at %q: %w", spec.Root.Path, root, err)
		}
		if err := setGoferTreeAttrs(unix.AT_FDCWD, root, conf.CharacterDevicePolicy, false); err != nil {
			return fmt.Errorf("setting rootfs mount attributes: %w", err)
		}
	}
	if syncChroot != nil {
		if err := syncChroot(gpuHook); err != nil {
			return err
		}
	}

	setupOCIMounts := func(root, stageDir string) error {
		if rootfsConf.ShouldUseLisafs() {
			flags := uint32(unix.MS_SLAVE | unix.MS_REC)
			if spec.Linux != nil && spec.Linux.RootfsPropagation != "" {
				flags = specutils.PropOptionsToFlags([]string{spec.Linux.RootfsPropagation})
			}
			if err := unix.Mount("", root, "", uintptr(flags), ""); err != nil {
				return fmt.Errorf("setting rootfs propagation on %q: %w", root, err)
			}
		}
		if err := SetupMounts(conf, spec.Mounts, root, stageDir, procPath, mountConfs, mountOpener); err != nil {
			return fmt.Errorf("setting up mounts: %w", err)
		}
		if devIoFD >= 0 {
			return SetupDev(spec, conf, root, procPath)
		}
		return nil
	}
	if runCreateHooks {
		// Hooks expect each mount at its destination in spec.Root.Path.
		if err := setupOCIMounts(root, ""); err != nil {
			return err
		}
		state := specs.State{
			Version: specs.Version,
			ID:      containerID,
			Status:  specs.StateCreating,
			// The sandbox pid is not easily available at this point. We'll set
			// it to -1 for now. A future improvement could plumb this value
			// through to the gofer if it becomes necessary.
			Pid:         -1,
			Bundle:      bundleDir,
			Annotations: spec.Annotations,
		}
		if err := specutils.ExecuteHooks(spec.Hooks.CreateContainer, state); err != nil {
			return fmt.Errorf("executing createContainer hooks: %w", err)
		}
	}
	if needsSpecRoot {
		if err := specutils.SafeMount(root, goferRootFs, "", unix.MS_BIND|unix.MS_REC, "", procPath); err != nil {
			return fmt.Errorf("binding prepared rootfs to gofer root: %w", err)
		}
	}
	if !runCreateHooks {
		// A recursive bind omits unbindable children. Install OCI mounts on
		// the final root whenever hooks do not need to see those mounts.
		stageDir := ""
		if !conf.TestOnlyAllowRunAsCurrentUserWithoutChroot {
			stageDir = "/proc/fs"
		}
		if err := setupOCIMounts(goferRootFs, stageDir); err != nil {
			return err
		}
	}

	if rootfsConf.ShouldUseLisafs() {
		// Check if root needs to be remounted as readonly.
		if spec.Root.Readonly || rootfsConf.ShouldUseOverlayfs() {
			// If root is a mount point but not read-only, we can change mount options
			// to make it read-only for extra safety.
			// unix.MS_NOSUID and unix.MS_NODEV are included here not only
			// for safety reasons but also because they can be locked and
			// any attempts to unset them will fail.  See
			// mount_namespaces(7) for more details.
			log.Infof("Remounting root as readonly: %q", goferRootFs)
			flags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV)
			if err := specutils.SafeMount(goferRootFs, goferRootFs, "bind", flags, "", procPath); err != nil {
				return fmt.Errorf("remounting root as read-only with source: %q, target: %q, flags: %#x, err: %v", goferRootFs, goferRootFs, flags, err)
			}
		}
	} else if hasCreateContainerHooks {
		log.Warningf("CreateContainer hooks are not executed since container rootfs is not on lisafs")
	}

	if !conf.TestOnlyAllowRunAsCurrentUserWithoutChroot {
		if err := unix.Mount("", "/proc/fs", "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
			util.Fatalf("cannot remount /proc/fs as read-only: %v", err)
		}
		if err := PivotRoot("/proc/fs"); err != nil {
			util.Fatalf("failed to change the root file system: %v", err)
		}
		if err := os.Chdir("/"); err != nil {
			util.Fatalf("failed to change working directory")
		}
	}
	return nil
}

// lockedMountFlags returns the `MS_*` flags to keep from an existing mount with
// statfs `ST_*` flags `statfsFlags`, when the `MS_*` flags in `flags` are
// applied to it with `MS_BIND|MS_REMOUNT` or `mount_setattr`.
func lockedMountFlags(flags uint32, statfsFlags int64) uint32 {
	var lockedFlags uint32
	for _, f := range []struct {
		st int64
		ms uint32
	}{
		// MS_NOSUID are always set.
		{unix.ST_RDONLY, unix.MS_RDONLY},
		{unix.ST_NOEXEC, unix.MS_NOEXEC},
		{unix.ST_NODEV, unix.MS_NODEV},
		{unix.ST_NODIRATIME, unix.MS_NODIRATIME},
	} {
		if statfsFlags&f.st == f.st {
			lockedFlags |= f.ms
		}
	}
	if flags&(unix.MS_NOATIME|unix.MS_RELATIME|unix.MS_STRICTATIME) == 0 {
		switch {
		case statfsFlags&unix.ST_NOATIME == unix.ST_NOATIME:
			lockedFlags |= unix.MS_NOATIME
		case statfsFlags&unix.ST_RELATIME == unix.ST_RELATIME:
			lockedFlags |= unix.MS_RELATIME
		default:
			lockedFlags |= unix.MS_STRICTATIME
		}
	}
	return lockedFlags
}

func msFlagsToMountAttr(flags uint32) (attrSet uint64, attrClr uint64) {
	if flags&unix.MS_RDONLY != 0 {
		attrSet |= unix.MOUNT_ATTR_RDONLY
	}
	if flags&unix.MS_NOSUID != 0 {
		attrSet |= unix.MOUNT_ATTR_NOSUID
	}
	if flags&unix.MS_NODEV != 0 {
		attrSet |= unix.MOUNT_ATTR_NODEV
	}
	if flags&unix.MS_NOEXEC != 0 {
		attrSet |= unix.MOUNT_ATTR_NOEXEC
	}
	if flags&unix.MS_NODIRATIME != 0 {
		attrSet |= unix.MOUNT_ATTR_NODIRATIME
	}

	if flags&unix.MS_NOATIME != 0 {
		attrSet |= unix.MOUNT_ATTR_NOATIME
		attrClr |= unix.MOUNT_ATTR__ATIME
	} else if flags&unix.MS_RELATIME != 0 {
		attrSet |= unix.MOUNT_ATTR_RELATIME
		attrClr |= unix.MOUNT_ATTR__ATIME
	} else if flags&unix.MS_STRICTATIME != 0 {
		attrSet |= unix.MOUNT_ATTR_STRICTATIME
		attrClr |= unix.MOUNT_ATTR__ATIME
	}

	return attrSet, attrClr
}

// setGoferTreeAttrs applies host restrictions to the inherited mount tree
// before later OCI mounts and device proxy mounts are attached beneath it.
func setGoferTreeAttrs(dirFD int, target string, policy config.CharacterDevicePolicy, recursiveReadOnly bool) error {
	attr := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_NOSUID}
	if !policy.AllowsPassthrough() {
		attr.Attr_set |= unix.MOUNT_ATTR_NODEV
	}
	if recursiveReadOnly {
		attr.Attr_set |= unix.MOUNT_ATTR_RDONLY
	}
	err := unix.MountSetattr(dirFD, target, unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, &attr)
	if err == unix.ENOSYS && !recursiveReadOnly {
		// Keep the existing mount policy on kernels without mount_setattr.
		return nil
	}
	return err
}

// safeMoveMount attaches the detached mount srcFD at dst, but fails if dst
// contains a symlink. procPath is the path to procfs. If it is "", procfs is
// assumed to be mounted at /proc.
func safeMoveMount(srcFD int, dst, procPath string) error {
	fd, _, err := specutils.OpenMountTarget(dst, procPath)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	if err := unix.MoveMount(srcFD, "", fd, "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH); err != nil {
		return fmt.Errorf("MoveMount(%d, %q) failed: %w", srcFD, dst, err)
	}
	return nil
}

// SetupMounts bind-mounts all mounts specified in the spec in their correct
// location inside root. It resolves relative paths and symlinks, and creates
// directories as needed.
//
// If stageDir is not empty, SetupMounts stages the directory mounts whose
// destination does not exist (see StagedMountsDir). If the destination of a
// later mount exists in a staged mount, the later mount goes there. Thus the
// host applies its flags, and it hides what it covers, also for a process that
// reaches it through the staged mount. If a mount is staged, SetupMounts saves
// the paths of all the mounts in stageDir for ResolveMounts.
//
// mountConfs is in the order that [specutils.MountConfs] takes it.
// mountOpener is called when the gofer process cannot directly access a mount
// source. It may be nil if all mounts are directly accessible.
func SetupMounts(
	conf *config.Config,
	mounts []specs.Mount,
	root, stageDir, procPath string,
	mountConfs []specutils.GoferMountConf,
	mountOpener MountOpener,
) (err error) {
	// The loop below declares its own err, so its deferred calls use joinErr to
	// add their errors to the result.
	joinErr := func(f func() error) {
		err = errors.Join(err, f())
	}
	confs, err := specutils.MountConfs(mounts, mountConfs)
	if err != nil {
		return err
	}
	var placed placedMounts
	staged := 0 // The number of staged mounts.
	for i, m := range mounts {
		mountConf := confs[i]
		if mountConf == nil || !mountConf.ShouldUseLisafs() {
			continue
		}

		// All mounts are at their destinations until one is staged.
		var located placedMounts
		if staged != 0 {
			located = placed
		}
		dst, dstFI, err := resolveSymlinks(root, m.Destination, located)
		if err != nil {
			return fmt.Errorf("resolving symlinks to %q: %v", m.Destination, err)
		}
		rootDst := dst
		dst = located.locate(dst)

		flags := specutils.OptionsToFlags(m.Options) | unix.MS_BIND
		if mountConf.ShouldUseOverlayfs() {
			// Force mount read-only if writes are not going to be sent to it.
			flags |= unix.MS_RDONLY
		}

		isIDMapped := specutils.IsIDMappedMount(m)
		log.Infof("Mounting src: %q, dst: %q, flags: %#x, idMapped: %t", m.Source, dst, flags, isIDMapped)
		src := m.Source
		var srcFile *os.File
		if isIDMapped || unix.Access(src, unix.R_OK) != nil {
			switch {
			case mountOpener != nil:
				// The current process cannot open the source, or it
				// is id-mapped, so need to open it through `mountOpener`.
				srcFile, err = mountOpener(&m, flags)
			case isIDMapped:
				return fmt.Errorf("cannot set up id-mapped mount source %q: no mount opener provided", src)
			default:
				// Open the source directly.
				srcFile, err = os.OpenFile(src, unix.O_PATH|unix.O_CLOEXEC, 0)
			}
			if err != nil {
				return fmt.Errorf("opening %s: %w", m.Source, err)
			}
			src = fmt.Sprintf("%s/self/fd/%d", procPath, srcFile.Fd())
		}

		// The location of the mount point and its type must agree, so look up
		// the type of the source only once. mount(2) rejects a source whose
		// type differs from that of the mount point.
		var srcFI os.FileInfo
		if srcFile != nil {
			srcFI, err = srcFile.Stat()
		} else {
			srcFI, err = os.Stat(src)
		}
		if err != nil {
			if srcFile != nil {
				err = errors.Join(err, srcFile.Close())
			}
			return fmt.Errorf("mounting %+v: looking up the source: %w", m, err)
		}
		srcIsDir := srcFI.IsDir()

		// A file mount point needs a file in its parent directory, which the
		// Sentry cannot create in a read-only root. The Sentry gets the
		// destinations in JSON, which can only hold valid UTF-8, so it cannot
		// create other mount points.
		if stageDir != "" && dstFI == nil && rootDst != root && utf8.ValidString(rootDst) && srcIsDir {
			dst = stagedMountPath(stageDir, staged)
			staged++
			log.Infof("Destination %q does not exist, staging the mount at %q", m.Destination, dst)
		}

		err = specutils.CreateMountPoint(dst, srcIsDir)
		if err == nil {
			if isIDMapped {
				err = safeMoveMount(int(srcFile.Fd()), dst, procPath)
			} else {
				err = specutils.SafeMount(src, dst, m.Type, uintptr(flags), "", procPath)
			}
		}
		if srcFile != nil {
			err = errors.Join(err, srcFile.Close())
		}
		if err != nil {
			return fmt.Errorf("mounting %+v: %w", m, err)
		}
		if stageDir != "" {
			placed = append(placed, placedMount{Dst: rootDst, Path: dst})
		}

		dstFD, path, err := specutils.OpenMountTarget(dst, procPath)
		if err != nil {
			return err
		}
		defer unix.Close(dstFD)
		recursiveReadOnly := slices.Contains(m.Options, "rro")
		if !isIDMapped && (recursiveReadOnly || flags&unix.MS_REC != 0) {
			if err := setGoferTreeAttrs(dstFD, "", conf.CharacterDevicePolicy, recursiveReadOnly); err != nil {
				return fmt.Errorf("setting mount attributes on %q: %w", dst, err)
			}
		}
		applyFlags := func(flags uint32) error {
			// The gofer process doesn't execute anything natively.
			flags |= unix.MS_NOSUID
			if !conf.CharacterDevicePolicy.AllowsPassthrough() {
				flags |= unix.MS_NODEV
			}

			statfs := unix.Statfs_t{}
			if err := unix.Fstatfs(dstFD, &statfs); err != nil {
				return fmt.Errorf("stat dst %q: %w", dst, err)
			}
			lockedFlags := lockedMountFlags(flags, statfs.Flags)

			if isIDMapped {
				attrSet, attrClr := msFlagsToMountAttr(flags | lockedFlags)
				setattrFlags := uint(unix.AT_EMPTY_PATH)
				if flags&unix.MS_REC != 0 || recursiveReadOnly {
					setattrFlags |= unix.AT_RECURSIVE
				}
				attr := &unix.MountAttr{
					Attr_set: attrSet,
					Attr_clr: attrClr,
				}
				if err := unix.MountSetattr(dstFD, "", setattrFlags, attr); err != nil {
					return fmt.Errorf("mount_setattr dst: %q, flags: %#x: %w", dst, flags, err)
				}
			} else {
				// The previous SafeMount creates a new bind-mount, but
				// it doesn't change mount flags. A separate MS_BIND|MS_REMOUNT
				// has to be done to apply the mount options.
				if err := unix.Mount("", path, "", uintptr(flags|lockedFlags|unix.MS_REMOUNT), ""); err != nil {
					return fmt.Errorf("mount dst: %q, flags: %#x: %w", dst, flags, err)
				}
			}
			return nil
		}
		if recursiveReadOnly {
			// Apply rro to the imported tree before attaching later OCI mounts.
			if err := applyFlags(flags | unix.MS_RDONLY); err != nil {
				return err
			}
		} else {
			// Defer plain ro so later mounts can create their destinations.
			defer joinErr(func() error { return applyFlags(flags) })
		}

		// Set propagation options that cannot be set together with other options.
		if flags := specutils.PropOptionsToFlags(m.Options); flags != 0 {
			if err := unix.Mount("", path, "", uintptr(flags), ""); err != nil {
				return fmt.Errorf("mount dst: %q, flags: %#x, err: %v", dst, flags, err)
			}
		}
	}
	if staged != 0 {
		if err := placed.save(stageDir); err != nil {
			return fmt.Errorf("saving the paths of the mounts: %w", err)
		}
	}
	return nil
}

// ShouldExposeNvidiaDevice returns true if path refers to an Nvidia device
// which should be exposed to the container.
//
// Precondition: nvproxy is enabled.
func ShouldExposeNvidiaDevice(path string) bool {
	if !strings.HasPrefix(path, "/dev/nvidia") {
		return false
	}
	if path == "/dev/nvidiactl" || path == "/dev/nvidia-uvm" || path == "/dev/nvidia-uvm-tools" {
		return true
	}
	nvidiaDevPathReg := regexp.MustCompile(`^/dev/nvidia(\d+)$`)
	return nvidiaDevPathReg.MatchString(path)
}

// ShouldExposeVFIODevice returns true if path refers to a VFIO device
// which should be exposed to the container.
func ShouldExposeVFIODevice(path string) bool {
	return strings.HasPrefix(path, vfioPathDir)
}

// ShouldExposeTpuDevice returns true if path refers to a TPU device which
// should be exposed to the container.
//
// Precondition: tpuproxy is enabled.
func ShouldExposeTpuDevice(path string) bool {
	if ShouldExposeVFIODevice(path) {
		return true
	}
	// Only accelerator devices need the more expensive hardware check.
	if !strings.HasPrefix(path, "/dev/accel") {
		return false
	}
	valid, _ := util.IsTPUDeviceValid(path)
	return valid
}

// ShouldExposeRDMADevice returns true if path refers to an RDMA uverbs device.
//
// Precondition: rdmaproxy is enabled.
func ShouldExposeRDMADevice(path string) bool {
	return strings.HasPrefix(path, "/dev/infiniband/uverbs")
}

// ShouldExposeDevice returns true if an enabled device proxy uses the device
// at path. These devices are mounted in the gofer's /dev directory.
// A path that is not clean is never exposed.
func ShouldExposeDevice(path string, nvproxy, tpuproxy, rdmaproxy bool) bool {
	if filepath.Clean(path) != path {
		log.Warningf("Not exposing device %q: its path is not clean", path)
		return false
	}
	return (nvproxy && ShouldExposeNvidiaDevice(path)) ||
		(tpuproxy && ShouldExposeTpuDevice(path)) ||
		(rdmaproxy && ShouldExposeRDMADevice(path))
}

// SetupDev mounts devices from the OCI spec into the gofer's /dev directory.
func SetupDev(spec *specs.Spec, conf *config.Config, root, procPath string) error {
	if err := os.MkdirAll(filepath.Join(root, "dev"), 0777); err != nil {
		return fmt.Errorf("creating dev directory: %v", err)
	}
	// Mount any devices specified in the spec.
	if spec.Linux == nil {
		return nil
	}
	nvproxyEnabled := specutils.NVProxyEnabled(spec, conf)
	tpuproxyEnabled := specutils.TPUProxyEnabled(spec, conf)
	rdmaproxyEnabled := specutils.RDMAEnabled(spec, conf)
	for _, dev := range spec.Linux.Devices {
		if !ShouldExposeDevice(dev.Path, nvproxyEnabled, tpuproxyEnabled, rdmaproxyEnabled) {
			continue
		}
		// The rootfs may contain symlinks at dev.Path; resolve them within
		// root so the mount point is never created outside the rootfs.
		dst, err := ResolveSymlinks(root, dev.Path)
		if err != nil {
			return fmt.Errorf("resolving symlinks to %q: %v", dev.Path, err)
		}
		log.Infof("Mounting device %q as bind mount at %q", dev.Path, dst)
		if err := specutils.SafeSetupAndMount(dev.Path, dst, "bind", unix.MS_BIND, procPath); err != nil {
			return fmt.Errorf("mounting %q: %v", dev.Path, err)
		}
	}
	return nil
}

// ResolveMounts resolves relative paths and symlinks in mount point
// destinations. It also adjusts mount options based on the underlying
// filesystem type, and reports whether the target of each mount that the
// gofer serves is not a directory.
//
// Note: mount points must already be in place for resolution to work.
// Otherwise, it may follow symlinks to locations that would be overwritten
// with another mount point and return the wrong location. In short, make sure
// SetupMounts() has been called before, with the same staging directory.
// stageDir names that directory as the gofer sees it now, which can differ
// from the path that SetupMounts got before pivot_root(2).
func ResolveMounts(
	conf *config.Config,
	mounts []specs.Mount,
	root, stageDir string,
	mountConfs []specutils.GoferMountConf,
) ([]specutils.ResolvedMount, error) {
	confs, err := specutils.MountConfs(mounts, mountConfs)
	if err != nil {
		return nil, err
	}
	resolved := make([]specutils.ResolvedMount, 0, len(mounts))
	var placed placedMounts
	if stageDir != "" {
		lisafsMounts := 0
		for _, mc := range confs {
			if mc != nil && mc.ShouldUseLisafs() {
				lisafsMounts++
			}
		}
		if placed, err = loadPlacedMounts(stageDir, lisafsMounts); err != nil {
			return nil, fmt.Errorf("loading the paths of the mounts: %w", err)
		}
	}
	served := 0
	for i, m := range mounts {
		if mc := confs[i]; mc == nil || !mc.ShouldUseLisafs() {
			resolved = append(resolved, specutils.ResolvedMount{Spec: m})
			continue
		}
		destination := m.Destination
		if placed != nil {
			// A later mount can hide a symlink that led to dst.
			destination = strings.TrimPrefix(placed[served].Dst, root)
			served++
		}
		dst, fi, err := resolveSymlinks(root, destination, placed)
		if err != nil {
			return nil, fmt.Errorf("resolving symlinks to %q: %v", m.Destination, err)
		}
		relDst, err := filepath.Rel(root, dst)
		if err != nil {
			panic(fmt.Sprintf("%q could not be made relative to %q: %v", dst, root, err))
		}

		target := placed.locate(dst)
		var stagedPath string
		if target != dst {
			stagedPath = target
		}

		opts, err := AdjustMountOptions(conf, target, m.Options)
		if err != nil {
			return nil, err
		}

		cpy := m
		cpy.Destination = filepath.Join("/", relDst)
		cpy.Options = opts
		resolved = append(resolved, specutils.ResolvedMount{
			Spec:       cpy,
			NonDir:     fi != nil && !fi.IsDir(),
			StagedPath: stagedPath,
		})
	}
	return resolved, nil
}
