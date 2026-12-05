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

package boot

import (
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/runsc/specutils"
)

// fileCopyChunk is the size of the I/O buffer for copying file data.
const fileCopyChunk = 64 << 10

// applyContainerFileOps applies the file operations of the container's spec
// in the mount namespace whose root is root. procArgs.FDTable holds the
// descriptors that --pass-fd gives, which the file operations read.
//
// It applies no operations in the pause container of a pod, which a pod
// annotation also reaches, and none in a filesystem restore, because the
// restored filesystem already holds their result. In a filesystem restore,
// it still closes the descriptors of the file operations that the caller
// passes again, and ignores the others, as it does not read them.
func applyContainerFileOps(info *containerInfo, mntr *containerMounter, procArgs *kernel.CreateProcessArgs, root vfs.VirtualDentry) error {
	ops, err := specutils.FileOps(info.spec, info.conf)
	if err != nil {
		return err
	}
	if len(ops) == 0 || specutils.SpecContainerType(info.spec) == specutils.ContainerTypeSandbox {
		return nil
	}
	creds, err := fileOpCredentials(procArgs)
	if err != nil {
		return err
	}
	opArgs := *procArgs
	opArgs.Credentials = creds
	ctx := opArgs.NewContext(mntr.l.k)
	passed := make([]int32, 0, len(info.passFDs))
	for _, m := range info.passFDs {
		if m.guest >= 0 && m.guest <= math.MaxInt32 {
			passed = append(passed, int32(m.guest))
		}
	}
	if mntr.l.fsRestore != nil {
		log.Infof("Skipping the file operations of container %q in a filesystem restore", info.cid)
		for _, op := range ops {
			if op.File == nil || !slices.Contains(passed, op.File.FD) {
				continue
			}
			if fd := procArgs.FDTable.Remove(ctx, op.File.FD); fd != nil {
				fd.DecRef(ctx)
			}
		}
		return nil
	}
	log.Warningf("SECURITY: applying %d file operations of container %q outside of its seccomp filter", len(ops), info.cid)
	if err := applyFileOps(ctx, creds, mntr.l.k.VFS(), root, procArgs.FDTable, passed, ops); err != nil {
		return err
	}
	procArgs.StartupTimeline.Reached("file operations applied")
	return nil
}

// fileOpCredentials returns credentials with the container init process's user
// and groups and with effective capabilities limited to those both configured
// as effective and retained across execve(2). The container's seccomp filter
// does not apply.
func fileOpCredentials(procArgs *kernel.CreateProcessArgs) (*auth.Credentials, error) {
	execCreds, _, err := auth.ComputeCredsForExec(procArgs.Credentials,
		auth.FilePrivileges{SetUserID: auth.NoID, SetGroupID: auth.NoID}, "", /* filename */
		procArgs.NoNewPrivs, false /* stopPrivGain */, false /* allowSUID */)
	if err != nil {
		return nil, fmt.Errorf("computing credentials for file operations: %w", err)
	}
	creds := procArgs.Credentials.Fork()
	creds.EffectiveCaps &= execCreds.EffectiveCaps
	return creds, nil
}

// applyFileOps applies ops in order, with creds. Call it once all mounts are
// in place and read-only mounts are read-only again. The data of each file
// comes from a descriptor in fdTable, which must be one of the passed guest
// descriptors.
func applyFileOps(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, root vfs.VirtualDentry, fdTable *kernel.FDTable, passed []int32, ops []specutils.FileOp) error {
	var copyBuf []byte
	for i, op := range ops {
		var (
			name, p string
			err     error
		)
		switch {
		case op.Dir != nil:
			name, p = "dir", op.Dir.Path
			err = createDir(ctx, creds, vfsObj, root, op.Dir)
		case op.Symlink != nil:
			name, p = "symlink", op.Symlink.Path
			err = createSymlink(ctx, creds, vfsObj, root, op.Symlink)
		case op.Chmod != nil:
			name, p = "chmod", op.Chmod.Path
			err = changeMode(ctx, creds, vfsObj, root, op.Chmod)
		case op.File != nil:
			name, p = "file", op.File.Path
			if copyBuf == nil {
				copyBuf = make([]byte, fileCopyChunk)
			}
			err = createFile(ctx, creds, vfsObj, root, fdTable, passed, op.File, copyBuf)
		default:
			err = errors.New("no operation")
		}
		if err != nil {
			return fmt.Errorf("annotation %s: entry %d (%s %q): %w", specutils.AnnotationFileOps, i, name, p, err)
		}
	}
	return nil
}

// fileOpPath returns the PathOperation for absolute path p in root. It does
// not follow a symlink at p, or a magic link anywhere in p.
func fileOpPath(root vfs.VirtualDentry, p string) *vfs.PathOperation {
	return &vfs.PathOperation{
		Root:         root,
		Start:        root,
		Path:         fspath.Parse(p),
		ResolveFlags: linux.RESOLVE_NO_MAGICLINKS,
	}
}

// createDir creates d.Path and its missing parent directories with mode
// *d.Mode and creds. A directory that is already there, or a symlink to one,
// is left as it is. Any other type of file there is an error.
func createDir(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, root vfs.VirtualDentry, d *specutils.Dir) error {
	// d.Path is clean and absolute. Check or create each prefix of it in
	// turn, from "/" to d.Path.
	for end := 0; end < len(d.Path); {
		if next := strings.IndexByte(d.Path[end+1:], '/'); next >= 0 {
			end += next + 1
		} else {
			end = len(d.Path)
		}
		dir := d.Path[:end]
		pop := fileOpPath(root, dir)
		pop.FollowFinalSymlink = true
		stat, err := vfsObj.StatAt(ctx, creds, pop, &vfs.StatOptions{Mask: linux.STATX_TYPE})
		switch {
		case err == nil:
			if stat.Mask&linux.STATX_TYPE == 0 || stat.Mode&linux.S_IFMT != linux.S_IFDIR {
				return fmt.Errorf("%q is not a directory", dir)
			}
		case linuxerr.Equals(linuxerr.ENOENT, err):
			pop.FollowFinalSymlink = false
			if err := vfsObj.MkdirAt(ctx, creds, pop, &vfs.MkdirOptions{Mode: linux.FileMode(*d.Mode)}); err != nil {
				return fmt.Errorf("creating %q: %w", dir, err)
			}
		default:
			return fmt.Errorf("%q: %w", dir, err)
		}
	}
	return nil
}

// createSymlink creates link with creds. A link that already exists with the
// same target is left as it is, even in a read-only filesystem. Any other
// file at the link's path is an error.
func createSymlink(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, root vfs.VirtualDentry, link *specutils.Symlink) error {
	pop := fileOpPath(root, link.Path)
	err := vfsObj.SymlinkAt(ctx, creds, pop, link.Target)
	if err == nil {
		return nil
	}
	// The path may already hold the same link, which is not an error.
	target, readErr := vfsObj.ReadlinkAt(ctx, creds, pop)
	switch {
	case readErr == nil && target == link.Target:
		return nil
	case readErr == nil:
		return fmt.Errorf("a symlink to %q is already there", target)
	case linuxerr.Equals(linuxerr.EINVAL, readErr):
		return errors.New("a file that is not a symlink is already there")
	default:
		return err
	}
}

// changeMode sets the mode of the file at c.Path to *c.Mode with creds, as
// fchmodat2(2) with AT_SYMLINK_NOFOLLOW does: a symlink at c.Path is not
// followed, and it is an error. It is also an error if the file does
// not have the new mode afterwards.
func changeMode(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, root vfs.VirtualDentry, c *specutils.Chmod) error {
	// FollowFinalSymlink is false, so none of the calls follows a symlink
	// at c.Path, even if the file changes between them.
	pop := fileOpPath(root, c.Path)
	stat, err := vfsObj.StatAt(ctx, creds, pop, &vfs.StatOptions{Mask: linux.STATX_TYPE})
	if err != nil {
		return err
	}
	if stat.Mask&linux.STATX_TYPE == 0 {
		return errors.New("the file type is unknown")
	}
	if stat.Mode&linux.S_IFMT == linux.S_IFLNK {
		return errors.New("it is a symlink, which has no mode")
	}
	if err := vfsObj.SetStatAt(ctx, creds, pop, &vfs.SetStatOptions{
		Stat: linux.Statx{
			Mask: linux.STATX_MODE,
			Mode: uint16(*c.Mode & 07777),
		},
	}); err != nil {
		return err
	}
	// In InteropModeShared, the gofer can report success when the host does
	// not change the mode, so read the type and mode again.
	stat, err = vfsObj.StatAt(ctx, creds, pop, &vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID})
	if err != nil {
		return err
	}
	return verifyMode(creds, stat, *c.Mode)
}

// verifyMode checks that stat is not a symlink and has the mode want, allowing
// S_ISGID to be absent only when chmod(2) with creds clears it.
func verifyMode(creds *auth.Credentials, stat linux.Statx, want uint32) error {
	if stat.Mask&linux.STATX_TYPE == 0 {
		return errors.New("the file type is unknown")
	}
	if stat.Mode&linux.S_IFMT == linux.S_IFLNK {
		return errors.New("it is a symlink, which has no mode")
	}
	if stat.Mask&linux.STATX_MODE == 0 {
		return errors.New("the file mode is unknown")
	}
	expected := want & 07777
	if stat.Mask&(linux.STATX_UID|linux.STATX_GID) == linux.STATX_UID|linux.STATX_GID &&
		vfs.ShouldClearSGID(creds, linux.FileMode(expected), auth.KUID(stat.UID), auth.KGID(stat.GID)) {
		expected &^= linux.S_ISGID
	}
	if got := uint32(stat.Mode) & 07777; got != expected {
		return fmt.Errorf("the mode is %#o, not %#o", got, expected)
	}
	return nil
}

// createFile creates f.Path with creds, or truncates the regular file that is
// there, and copies into it the data of descriptor f.FD, up to the size that
// the descriptor's file has at the start. It removes the descriptor from
// fdTable before any other step. Any other type of file at f.Path is an
// error: a symlink is not followed, and a named pipe or a device is not
// opened, so that the open cannot block or have side effects.
func createFile(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, root vfs.VirtualDentry, fdTable *kernel.FDTable, passed []int32, f *specutils.File, buf []byte) error {
	if !slices.Contains(passed, f.FD) {
		return fmt.Errorf("fd %d is not one that --pass-fd gives the container", f.FD)
	}
	src := fdTable.Remove(ctx, f.FD)
	if src == nil {
		return fmt.Errorf("fd %d: %w", f.FD, linuxerr.EBADF)
	}
	defer src.DecRef(ctx)
	// Check the source and read the first chunk before any change to the
	// filesystem. An O_PATH host descriptor passes Stat and IsReadable, so
	// PRead catches it before an existing file is truncated.
	if !src.IsReadable() {
		return fmt.Errorf("fd %d is not open for reading: %w", f.FD, linuxerr.EBADF)
	}
	stat, err := src.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_SIZE})
	if err != nil {
		return fmt.Errorf("fd %d: %w", f.FD, err)
	}
	if stat.Mask&linux.STATX_TYPE == 0 || stat.Mode&linux.FileTypeMask != linux.ModeRegular {
		return fmt.Errorf("fd %d does not refer to a regular file", f.FD)
	}
	if stat.Mask&linux.STATX_SIZE == 0 || stat.Size > math.MaxInt64 {
		return fmt.Errorf("fd %d: the file size is unknown", f.FD)
	}
	size := int64(stat.Size)
	firstN, err := src.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
	if err != nil && err != io.EOF {
		return fmt.Errorf("reading fd %d: %w", f.FD, err)
	}
	firstN = min(firstN, size)

	pop := fileOpPath(root, f.Path)
	// Do not set S_ISUID or S_ISGID until after the data has been copied, so
	// no partial or empty setid file is exposed and writes do not incur an
	// extra chmod.
	createMode := *f.Mode &^ (linux.S_ISUID | linux.S_ISGID)
	dst, created, err := openOrCreateRegularFile(ctx, creds, vfsObj, pop, createMode)
	if err != nil {
		return err
	}
	defer dst.DecRef(ctx)

	if err := copyFileData(ctx, src, dst, buf, firstN, size); err != nil {
		return fmt.Errorf("copying the data of fd %d: %w", f.FD, err)
	}
	if created && *f.Mode&(linux.S_ISUID|linux.S_ISGID) != 0 {
		if err := dst.SetStat(ctx, vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask: linux.STATX_MODE,
				Mode: uint16(*f.Mode & 07777),
			},
		}); err != nil {
			return err
		}
		stat, err := dst.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID})
		if err != nil {
			return err
		}
		if err := verifyMode(creds, stat, *f.Mode); err != nil {
			return err
		}
	}
	return nil
}

// openOrCreateRegularFile creates a new regular file at pop with mode, or opens
// and truncates an existing regular file there. The returned bool is true when
// this call created the file.
func openOrCreateRegularFile(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, pop *vfs.PathOperation, mode uint32) (*vfs.FileDescription, bool, error) {
	dst, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{
		Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_EXCL | linux.O_NOFOLLOW | linux.O_NONBLOCK,
		Mode:  linux.FileMode(mode),
	})
	if err == nil {
		return dst, true, nil
	}
	if !linuxerr.Equals(linuxerr.EEXIST, err) {
		return nil, false, err
	}

	// Do not open a file that is not a regular file, because opening a
	// device can have side effects. The check after the open covers a file
	// that changes in between.
	stat, err := vfsObj.StatAt(ctx, creds, pop, &vfs.StatOptions{Mask: linux.STATX_TYPE})
	if err != nil {
		return nil, false, err
	}
	if err := checkRegularFile(stat); err != nil {
		return nil, false, err
	}
	dst, err = vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{
		Flags: linux.O_WRONLY | linux.O_NOFOLLOW | linux.O_NONBLOCK,
	})
	if err != nil {
		return nil, false, err
	}
	if err := truncateRegularFile(ctx, dst); err != nil {
		dst.DecRef(ctx)
		return nil, false, err
	}
	return dst, false, nil
}

// truncateRegularFile checks that dst is a regular file, truncates it to size
// 0, and clears its set-user-ID bit, and its set-group-ID bit if it has group
// execute permission. It reads the size and mode again afterwards, because in
// InteropModeShared the gofer can report success when the host does not
// truncate the file or clear the bits.
func truncateRegularFile(ctx context.Context, dst *vfs.FileDescription) error {
	stat, err := dst.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_TYPE})
	if err != nil {
		return err
	}
	if err := checkRegularFile(stat); err != nil {
		return err
	}
	if err := dst.SetStat(ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE}, ClearPrivs: true}); err != nil {
		return err
	}
	stat, err = dst.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_SIZE | linux.STATX_MODE})
	if err != nil {
		return err
	}
	if stat.Mask&linux.STATX_SIZE == 0 || stat.Size != 0 {
		return fmt.Errorf("truncating the existing file: the size is %d, not 0", stat.Size)
	}
	if stat.Mask&linux.STATX_MODE == 0 || vfs.ClearSUIDAndSGID(uint32(stat.Mode)) != uint32(stat.Mode) {
		return fmt.Errorf("truncating the existing file: set-user-ID or set-group-ID bits remain set (%#o)", uint32(stat.Mode)&07777)
	}
	return nil
}

// copyFileData writes buf[:n], the data of src at offset 0, to dst, and then
// copies the data of src from offset n up to offset size. It stops early if
// src is shorter than size.
func copyFileData(ctx context.Context, src, dst *vfs.FileDescription, buf []byte, n, size int64) error {
	for off := int64(0); ; {
		for data := buf[:n]; len(data) > 0; {
			w, err := dst.Write(ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{})
			if err != nil {
				return err
			}
			if w <= 0 {
				return io.ErrShortWrite
			}
			data = data[w:]
		}
		off += n
		if off >= size {
			return nil
		}
		var err error
		n, err = src.PRead(ctx, usermem.BytesIOSequence(buf[:min(int64(len(buf)), size-off)]), off, vfs.ReadOptions{})
		if err != nil && err != io.EOF {
			return err
		}
		if n == 0 {
			return nil
		}
	}
}

// checkRegularFile returns nil if stat is that of a regular file, and an error
// that names the type of the file otherwise.
func checkRegularFile(stat linux.Statx) error {
	if stat.Mask&linux.STATX_TYPE == 0 {
		return errors.New("the type of the file that is already there is unknown")
	}
	switch stat.Mode & linux.FileTypeMask {
	case linux.ModeRegular:
		return nil
	case linux.ModeDirectory:
		return linuxerr.EISDIR
	case linux.ModeSymlink:
		return errors.New("a symlink is already there, which is not followed")
	default:
		return errors.New("a file that is not a regular file is already there")
	}
}
