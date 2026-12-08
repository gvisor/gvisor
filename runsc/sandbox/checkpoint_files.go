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
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/fscheckpoint"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
)

// AcquireCheckpointLease protects host checkpoint files and CPU-limit changes
// from startup and restore. Shared startup leases preserve parallel starts.
// Checkpoints take a nonblocking exclusive lease before any host side effects.
// The caller must acquire the lease before taking container metadata locks and
// close the returned file after its final CPU-limit update.
func (s *Sandbox) AcquireCheckpointLease(rootDir string, shared bool) (*os.File, error) {
	if rootDir == "" {
		rootDir = s.rootDir
	}
	if rootDir == "" || s.ID == "" || filepath.Base(s.ID) != s.ID || s.ID == "." || s.ID == ".." {
		return nil, fmt.Errorf("invalid checkpoint lease location")
	}
	path := filepath.Join(rootDir, fmt.Sprintf("%s_sandbox:%s.checkpoint-lock", s.ID, s.ID))
	n, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, fmt.Errorf("opening checkpoint lease: %w", err)
	}
	file := os.NewFile(uintptr(n), path)
	var stat unix.Stat_t
	if err := unix.Fstat(n, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG {
		file.Close()
		return nil, fmt.Errorf("invalid checkpoint lease file: %v", err)
	}
	operation := unix.LOCK_EX | unix.LOCK_NB
	if shared {
		operation = unix.LOCK_SH
	}
	if err := unix.Flock(n, operation); err != nil {
		file.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, sentryapi.ErrCheckpointBusy
		}
		return nil, fmt.Errorf("acquiring checkpoint lease: %w", err)
	}
	return file, nil
}

// checkpointOutput keeps the original descriptor and the directory used to
// create it. The descriptor prevents inode reuse during cleanup.
type checkpointOutput struct {
	file *os.File
	dir  *checkpointOutputDirectory
	stat unix.Stat_t
	slot string
}

type checkpointOutputDirectory struct {
	parent, private *os.File
	privateName     string
	privateStat     unix.Stat_t
	slots           []string
}

// close never removes directory contents. Check the directory identity before
// attempting to remove its empty private name.
func (dir *checkpointOutputDirectory) close() {
	for _, slot := range dir.slots {
		_ = unix.Unlinkat(int(dir.private.Fd()), slot, unix.AT_REMOVEDIR)
	}
	var current unix.Stat_t
	if err := unix.Fstatat(int(dir.parent.Fd()), dir.privateName, &current, unix.AT_SYMLINK_NOFOLLOW); err == nil && current.Dev == dir.privateStat.Dev && current.Ino == dir.privateStat.Ino {
		_ = unix.Unlinkat(int(dir.parent.Fd()), dir.privateName, unix.AT_REMOVEDIR)
	}
	dir.private.Close()
	dir.parent.Close()
}

func newCheckpointOutputDirectory(parent *os.File) (*checkpointOutputDirectory, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	name := fmt.Sprintf(".checkpoint-busy-%x", random[:])
	parentFD := int(parent.Fd())
	if err := unix.Mkdirat(parentFD, name, 0700); err != nil {
		return nil, err
	}
	var expected unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &expected, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	if expected.Mode&unix.S_IFMT != unix.S_IFDIR || expected.Uid != uint32(os.Geteuid()) || expected.Mode&0077 != 0 {
		return nil, fmt.Errorf("unsafe checkpoint cleanup directory")
	}
	cleanupPrivate := true
	defer func() {
		if cleanupPrivate {
			var current unix.Stat_t
			if err := unix.Fstatat(parentFD, name, &current, unix.AT_SYMLINK_NOFOLLOW); err == nil && current.Dev == expected.Dev && current.Ino == expected.Ino {
				_ = unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
			}
		}
	}()
	n, err := unix.Openat(parentFD, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	private := os.NewFile(uintptr(n), name)
	keepPrivate := false
	defer func() {
		if !keepPrivate {
			private.Close()
		}
	}()
	var stat unix.Stat_t
	if err := unix.Fstat(n, &stat); err != nil {
		return nil, err
	}
	if stat.Dev != expected.Dev || stat.Ino != expected.Ino || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0077 != 0 {
		return nil, fmt.Errorf("unsafe checkpoint cleanup directory")
	}
	// Set the mode on the pinned inode. An inherited umask can remove owner
	// permissions; changing the process-wide umask would race other file opens.
	if stat.Mode&0777 != 0700 {
		if err := unix.Fchmodat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", n), 0700, 0); err != nil {
			return nil, err
		}
		if err := unix.Fstat(n, &stat); err != nil {
			return nil, err
		}
		if stat.Mode&0777 != 0700 {
			return nil, fmt.Errorf("checkpoint cleanup directory mode is not private")
		}
	}
	cleanupPrivate = false
	keepPrivate = true
	return &checkpointOutputDirectory{parent: parent, private: private, privateName: name, privateStat: stat}, nil
}

type checkpointOutputSpec struct {
	name   string
	direct bool
}
type checkpointOutputs []checkpointOutput

func (outputs checkpointOutputs) files() []*os.File {
	files := make([]*os.File, 0, len(outputs))
	for _, out := range outputs {
		files = append(files, out.file)
	}
	return files
}

func (outputs checkpointOutputs) close() {
	seen := make(map[*checkpointOutputDirectory]bool)
	for _, out := range outputs {
		if !seen[out.dir] {
			out.dir.close()
			seen[out.dir] = true
		}
	}
}

// createCheckpointOutputs reserves all parent and cleanup descriptors before
// creating any public output file. Cleanup needs no additional descriptors,
// including when an output open fails with EMFILE.
func createCheckpointOutputs(imagePath string, specs []checkpointOutputSpec) (checkpointOutputs, error) {
	return createCheckpointOutputsWithOpener(imagePath, specs, unix.Openat)
}

func createCheckpointOutputsWithOpener(imagePath string, specs []checkpointOutputSpec, openOutput func(int, string, int, uint32) (int, error)) (checkpointOutputs, error) {
	if err := os.MkdirAll(imagePath, 0755); err != nil {
		return nil, err
	}
	root, err := unix.Open(imagePath, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	rootFile := os.NewFile(uintptr(root), imagePath)
	rootOwnedByOutput := false
	defer func() {
		if !rootOwnedByOutput {
			rootFile.Close()
		}
	}()
	dirs := make(map[string]*checkpointOutputDirectory)
	var outputs checkpointOutputs
	failed := true
	defer func() {
		if failed {
			for _, out := range outputs {
				out.file.Close()
			}
			for _, dir := range dirs {
				dir.close()
			}
		}
	}()
	// Pin each logical parent once. Openat2 keeps prefix symlinks beneath the
	// image root while allowing in-tree links and separate nested mounts.
	for _, spec := range specs {
		name := filepath.Clean(spec.name)
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			return nil, fmt.Errorf("invalid checkpoint output %q", spec.name)
		}
		parent := filepath.Dir(name)
		if _, ok := dirs[parent]; ok {
			continue
		}
		parentFile := rootFile
		if parent != "." {
			n, err := unix.Openat2(root, parent, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH})
			if errors.Is(err, unix.ENOENT) {
				parts := strings.Split(parent, "/")
				for i, part := range parts {
					ancestor := "."
					if i != 0 {
						ancestor = filepath.Join(parts[:i]...)
					}
					ancestorFD, err := unix.Openat2(root, ancestor, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH})
					if err != nil {
						return nil, err
					}
					err = unix.Mkdirat(ancestorFD, part, 0755)
					unix.Close(ancestorFD)
					if err != nil && !errors.Is(err, unix.EEXIST) {
						return nil, err
					}
				}
				n, err = unix.Openat2(root, parent, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH})
			}
			if err != nil {
				return nil, err
			}
			parentFile = os.NewFile(uintptr(n), filepath.Join(imagePath, parent))
		}
		dir, err := newCheckpointOutputDirectory(parentFile)
		if err != nil {
			parentFile.Close()
			return nil, err
		}
		dirs[parent] = dir
		if parent == "." {
			rootOwnedByOutput = true
		}
	}
	// Reserve filesystem inodes too: rollback must not allocate a slot
	// after a public output consumes the final available inode or quota.
	slots := make([]string, len(specs))
	for i, spec := range specs {
		dir := dirs[filepath.Dir(filepath.Clean(spec.name))]
		slot, err := reserveCheckpointOutputSlot(dir)
		if err != nil {
			return nil, err
		}
		slots[i] = slot
	}
	for i, spec := range specs {
		dir := dirs[filepath.Dir(filepath.Clean(spec.name))]
		flags := unix.O_CREAT | unix.O_EXCL | unix.O_RDWR | unix.O_CLOEXEC
		if spec.direct {
			flags |= unix.O_DIRECT
		}
		n, err := openOutput(int(dir.parent.Fd()), filepath.Base(spec.name), flags, 0644)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("creating checkpoint output %q: %w", filepath.Join(imagePath, spec.name), err), outputs.removeUnused())
		}
		file := os.NewFile(uintptr(n), filepath.Join(imagePath, spec.name))
		out := checkpointOutput{file: file, dir: dir, slot: slots[i]}
		if err := unix.Fstat(n, &out.stat); err != nil {
			file.Close()
			return nil, errors.Join(fmt.Errorf("identifying checkpoint output %q (retained for inspection): %w", file.Name(), err), outputs.removeUnused())
		}
		outputs = append(outputs, out)
	}
	failed = false
	return outputs, nil
}

func checkpointFSOutputSpecs(bundles []fscheckpoint.Bundle, direct bool) []checkpointOutputSpec {
	var specs []checkpointOutputSpec
	for _, bundle := range bundles {
		for _, name := range []string{checkpointfiles.FSCheckpointManifestFileName, checkpointfiles.FSCheckpointMultiTarFileName, checkpointfiles.PagesMetadataFileName, checkpointfiles.PagesFileName} {
			specs = append(specs, checkpointOutputSpec{name: checkpointfiles.PrefixFileName(bundle.Prefix, name), direct: direct && name == checkpointfiles.PagesFileName})
		}
	}
	return specs
}

// reserveCheckpointOutputSlot claims an empty destination before any public
// output is created, without retaining an additional descriptor.
func reserveCheckpointOutputSlot(dir *checkpointOutputDirectory) (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	slot := fmt.Sprintf(".unused-%x", random[:])
	private := int(dir.private.Fd())
	if err := unix.Mkdirat(private, slot, 0700); err != nil {
		return "", err
	}
	dir.slots = append(dir.slots, slot)
	var stat unix.Stat_t
	if err := unix.Fstatat(private, slot, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", err
	}
	if stat.Mode&0777 != 0700 {
		if err := unix.Fchmodat(private, slot, 0700, 0); err != nil {
			return "", err
		}
	}
	return slot, nil
}

func (outputs checkpointOutputs) removeUnused() error {
	var errs []error
	for _, out := range outputs {
		if err := out.removeUnused(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (out checkpointOutput) removeUnused() error {
	parent := int(out.dir.parent.Fd())
	private := int(out.dir.private.Fd())
	name := filepath.Base(out.file.Name())
	var current unix.Stat_t
	if err := unix.Fstatat(parent, name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if current.Dev != out.stat.Dev || current.Ino != out.stat.Ino {
		return fmt.Errorf("checkpoint output %q was replaced; preserving it", out.file.Name())
	}
	slot := out.slot
	defer unix.Unlinkat(private, slot, unix.AT_REMOVEDIR)
	entry := slot + "/output"
	retainedPath := func() string {
		location, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", private))
		if err != nil {
			location = filepath.Join(out.dir.parent.Name(), out.dir.privateName)
		}
		return filepath.Join(location, entry)
	}
	// Plain rename works on filesystems without RENAME_NOREPLACE. The new
	// slot supplies an empty destination protected by the private parent.
	if err := unix.Renameat(parent, name, private, entry); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("isolating unused checkpoint output %q: %w", out.file.Name(), err)
	}
	if err := unix.Fstatat(private, entry, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("checking isolated checkpoint output retained at %q: %w", retainedPath(), err)
	}
	if current.Dev == out.stat.Dev && current.Ino == out.stat.Ino {
		if err := unix.Unlinkat(private, entry, 0); err != nil {
			return fmt.Errorf("removing unused checkpoint output retained at %q: %w", retainedPath(), err)
		}
		return nil
	}
	// A last-instant replacement belongs to someone else. Restore it without
	// overwriting another concurrent writer, or retain it for recovery.
	if err := unix.Renameat2(private, entry, parent, name, unix.RENAME_NOREPLACE); err != nil {
		return fmt.Errorf("checkpoint output %q changed; preserved replacement at %q: %w", out.file.Name(), retainedPath(), err)
	}
	return fmt.Errorf("checkpoint output %q changed; preserved replacement", out.file.Name())
}
