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

// Package bwrap implements a bubblewrap-compatible command line for running
// commands in a gVisor sandbox.
package bwrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/subcommands"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/runsc/cmd/util"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
	"gvisor.dev/gvisor/sandboxexec/sandbox"
)

// generateUID generates a random ID for the runsc container.
func generateUID() string {
	return fmt.Sprintf("runsc-bwrap-%06d", rand.Int31n(1000000))
}

// CapOpType represents the type of capability operation.
type CapOpType string

const (
	// CapOpDrop represents a capability drop operation.
	CapOpDrop CapOpType = "drop"
	// CapOpAdd represents a capability add operation.
	CapOpAdd CapOpType = "add"
)

// CapOp represents a capability operation.
type CapOp struct {
	Type CapOpType
	Cap  string
}

// defaultDirPerms is the mode bubblewrap gives a --dir without --perms.
const defaultDirPerms = 0755

// HostDir is a --dir that a bind mount backs, so it is created on the host
// rather than mounted as a tmpfs.
type HostDir struct {
	// Dest is the sandbox path, as given on the command line.
	Dest string
	// Path is the host path behind Dest.
	Path string
	// ReadOnly reports whether the bind mount behind Dest is read-only.
	ReadOnly bool
	// Perms is the mode of the directory, from --perms or defaultDirPerms.
	Perms uint32
}

// bwrapConfig represents the configuration for the bwrap sandbox.
type bwrapConfig struct {
	Mounts      []sandbox.Mount
	HostDirs    []HostDir
	CapOps      []*CapOp
	UnshareNet  bool
	Args        []string
	Chdir       string
	runscConfig *config.Config
	Env         []string
	UnsetEnv    []string
	UID         int
	GID         int
	UnshareUser bool
	Hostname    string
	Argv0       string
	AsPID1      bool
	hasArgv0    bool
	nextPerms   *uint32

	// args is the bwrap command line.
	args []string
	// bindSrc maps a bind mount index in Mounts to the spellings of its SRC
	// that name Mounts[i].Source.
	bindSrc map[int]bindSpelling
	// makeDir, if set, applies a --dir that a bind mount backs on the host
	// when the parser reads that flag. It is nil for the first parse, which
	// makes no host changes.
	makeDir func(HostDir) error

	// PrintVersion reports whether to print the version instead of running a
	// command.
	PrintVersion bool
}

// bindSpelling holds spellings of a bind mount's SRC that are clean,
// absolute, and name the mount's source. mapCWD matches a host directory
// against every bind's given spelling, in command-line order, before any
// physical spelling.
type bindSpelling struct {
	// given is filepath.Abs(SRC). For a relative SRC whose filepath.Abs
	// does not name the source, it is SRC made absolute against getcwd(2)
	// instead. It is empty if neither names the source.
	given string
	// physical, for a relative SRC, is SRC made absolute against getcwd(2)
	// when that names the source and differs from given. It is empty
	// otherwise.
	physical string
}

// String returns a string representation of the bwrapConfig.
func (c *bwrapConfig) String() string {
	j, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		panic(fmt.Sprintf("failed to marshal bwrapConfig to JSON: %v", err))
	}
	return string(j)
}

// defaultMounts are the filesystems bwrap provides in every sandbox.
func defaultMounts() []sandbox.Mount {
	return []sandbox.Mount{
		{Destination: "/proc", Type: sandbox.MountTypeProc},
		{Destination: "/sys", Type: sandbox.MountTypeSysfs},
		{Destination: "/dev", Type: sandbox.MountTypeDevtmpfs},
		{Destination: "/dev/pts", Type: sandbox.MountTypeDevpts},
		{Destination: "/sys/fs/cgroup", Type: sandbox.MountTypeCgroup},
		{Destination: "/tmp", Type: sandbox.MountTypeTmpfs},
	}
}

// newMount creates a mount of a type that has no host source, such as tmpfs
// or proc. newBindMount creates bind mounts.
func (c *bwrapConfig) newMount(dst string, mountType sandbox.MountType) (sandbox.Mount, error) {
	if dst == "" {
		return sandbox.Mount{}, fmt.Errorf("bwrap: destination path is empty")
	}
	return sandbox.Mount{Type: mountType, Destination: filepath.Clean(dst)}, nil
}

// newBindMount creates a bind mount for the sandbox bindings. source is the
// host path from bindSource. hostRoot reports whether SRC, as given on the
// command line, is the host root. Only then does the mount include the
// submounts of source, with rbind, rprivate, nosuid and nodev.
func (c *bwrapConfig) newBindMount(source, dst string, readOnly, hostRoot bool) (sandbox.Mount, error) {
	if dst == "" {
		return sandbox.Mount{}, fmt.Errorf("bwrap: destination path is empty")
	}
	m := sandbox.Mount{
		Type:        sandbox.MountTypeBind,
		Source:      source,
		Destination: filepath.Clean(dst),
		ReadOnly:    readOnly,
	}
	if hostRoot {
		m.Recursive, m.Private, m.NoSuid, m.NoDev = true, true, true, true
	}
	return m, nil
}

// bindSource looks up the bind mount source src and returns its host path,
// which has no symlinks, "." or "..". The kernel does the lookup from the
// working directory, so symlinks, ".." and search permissions apply as for
// any other path. RESOLVE_NO_MAGICLINKS makes the lookup fail with ELOOP at
// a procfs link to a kernel object, such as /proc/PID/root. The kernel
// follows such a link to the object, which can be in a different mount
// namespace, and no host path names that object. The error wraps the error
// of the lookup, so only a missing src gives ENOENT.
//
// The result shows the host filesystem at the time of the call. The mount
// looks up the result path again, so a later change, such as a rename of a
// directory in the result, can change the directory at the result path.
func bindSource(src string) (string, error) {
	// Reject an empty SRC before openat2 (which returns ENOENT), so -try
	// flags fail instead of silently skipping an unset variable.
	if src == "" {
		return "", fmt.Errorf("bwrap: source path is empty")
	}
	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_MAGICLINKS,
	}
	var (
		fd  int
		err error
	)
	for {
		fd, err = unix.Openat2(unix.AT_FDCWD, src, how)
		if err != unix.EINTR {
			break
		}
	}
	if err == unix.ELOOP {
		return "", fmt.Errorf("bwrap: Can't find source path %v: %w (a symlink loop, or a procfs link to a kernel object, such as /proc/PID/root)", src, err)
	}
	if err != nil {
		return "", fmt.Errorf("bwrap: Can't find source path %v: %w", src, err)
	}
	defer unix.Close(fd)
	path, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return "", fmt.Errorf("bwrap: Can't get the host path of source path %v: %v", src, err)
	}
	// The path from the kernel does not always name the file. Examples are a
	// deleted file, for which the path ends in " (deleted)", and a file in a
	// mount that is not below the root of this process. An O_PATH lookup
	// does not start an automount at the last component, so the check does
	// not start one either.
	var fdStat, pathStat unix.Stat_t
	if err := unix.Fstat(fd, &fdStat); err != nil {
		return "", fmt.Errorf("bwrap: Can't stat source path %v: %v", src, err)
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("bwrap: Can't get the host path of source path %v: %q is not an absolute path", src, path)
	}
	if err := unix.Fstatat(unix.AT_FDCWD, path, &pathStat, unix.AT_NO_AUTOMOUNT|unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", fmt.Errorf("bwrap: Can't get the host path of source path %v: %q does not name the source: %v", src, path, err)
	}
	if pathStat.Dev != fdStat.Dev || pathStat.Ino != fdStat.Ino {
		return "", fmt.Errorf("bwrap: Can't get the host path of source path %v: %q does not name the source", src, path)
	}
	return path, nil
}

// getRootMount returns the root mount if it exists.
func (c *bwrapConfig) getRootMount() (sandbox.Mount, bool) {
	for _, m := range c.Mounts {
		if m.Destination == "/" {
			return m, true
		}
	}
	return sandbox.Mount{}, false
}

// subDirPath returns the absolute path of a child path
// if it is a subpath of the parent path.
func (c *bwrapConfig) subDirPath(parent, child string) (string, bool) {
	// Empty paths are not valid.
	if parent == "" || child == "" {
		return "", false
	}
	splitFunc := func(c rune) bool {
		return c == filepath.Separator
	}
	absParent, err := filepath.Abs(parent)
	if err != nil {
		return "", false
	}
	parentParts := strings.FieldsFunc(absParent, splitFunc)

	absChild, err := filepath.Abs(child)
	if err != nil {
		return "", false
	}
	childParts := strings.FieldsFunc(absChild, splitFunc)

	if len(childParts) < len(parentParts) {
		return "", false
	}
	for i := 0; i < len(parentParts); i++ {
		if parentParts[i] != childParts[i] {
			return "", false
		}
	}
	return filepath.Join(parent, filepath.Join(childParts[len(parentParts):]...)), true
}

// absFromPhysicalCWD returns path as a clean absolute path, resolving a
// relative path against getcwd(2) rather than $PWD.
func absFromPhysicalCWD(path string) (string, error) {
	if filepath.IsAbs(path) {
		return filepath.Clean(path), nil
	}
	cwd, err := unix.Getwd()
	if err != nil {
		return "", err
	}
	return filepath.Join(cwd, path), nil
}

// mapCWD maps c.Chdir, or the working directory when c.Chdir is empty, to
// the corresponding sandbox directory through the bind mounts, or "/" if no
// bind covers it.
//
// The host directory can have more than one spelling: as given (a relative
// path from $PWD when $PWD names the working directory), and with symlinks
// and ".." resolved. mapCWD tries the given spellings of the directory
// against every bind's given spelling of SRC, in command-line order, then
// against the physical spellings of relative SRCs, then the resolved
// directory against the resolved sources. A ".." in c.Chdir is resolved on
// the host through its last "..", and the cleaned spelling is used only
// when it names the same directory. Last, mapChdirWalking follows symlinks
// in c.Chdir one at a time.
func (c *bwrapConfig) mapCWD() (string, error) {
	var (
		chdir  string
		stopAt = "/"
	)
	if prefix, suffix, hasDD := splitLastDotDot(c.Chdir); hasDD {
		// Resolve through the last ".." with openat2(2) so symlinks and
		// missing components before ".." follow kernel lookup rules relative
		// to the physical working directory, leaving the remaining suffix for
		// mount matching and sandbox lookup.
		resolvedPrefix, err := bindSource(prefix)
		if err != nil {
			return "/", nil
		}
		stopAt = resolvedPrefix
		chdir = joinParts(resolvedPrefix, suffix)
		// The prefix cleaned as text, the way SRC is, still spells it when no
		// ".." in it follows a symlink.
		var lexPrefix string
		if filepath.IsAbs(prefix) {
			lexPrefix = filepath.Clean(prefix)
		} else if wd := pwdPath(""); wd != "" {
			lexPrefix = filepath.Join(wd, prefix)
		}
		if lexPrefix != "" && lexPrefix != resolvedPrefix {
			if resolved, err := bindSource(lexPrefix); err == nil && resolved == resolvedPrefix {
				if cwd, ok := c.mapToSuppliedBind(joinParts(lexPrefix, suffix), chdir); ok {
					return cwd, nil
				}
			}
		}
	} else if filepath.IsAbs(c.Chdir) {
		chdir = filepath.Clean(c.Chdir)
	} else {
		// c.Chdir is empty or relative without "..". Match it below the
		// working directory as $PWD spells it, then as getcwd(2) spells
		// it, which has no symlinks.
		var physical string
		hostCWD, cwdErr := unix.Getwd()
		if cwdErr == nil {
			physical = filepath.Join(hostCWD, c.Chdir)
		}
		if cwd, ok := c.mapToSuppliedBind(pwdPath(c.Chdir), physical); ok {
			return cwd, nil
		}
		if cwdErr != nil {
			return "", fmt.Errorf("failed to get current working directory: %v", cwdErr)
		}
		stopAt = hostCWD
		chdir = physical
	}
	if cwd, ok := c.mapToBind(chdir); ok {
		return cwd, nil
	}
	if cwd, ok := c.mapChdirWalking(chdir, stopAt); ok {
		return cwd, nil
	}
	return "/", nil
}

// pwdPath returns rel, a relative path without "..", below the working
// directory as os.Getwd spells it, cleaned. That is $PWD when $PWD names the
// working directory, so a shell that enters a directory through a symlink
// keeps the bind of that spelling. A $PWD with a ".." component is not used,
// since cleaning ".." lexically can name a different directory. pwdPath
// returns "" if os.Getwd fails, for example because the working directory is
// not searchable, so that the caller uses getcwd(2) alone.
func pwdPath(rel string) string {
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	for _, part := range strings.Split(wd, "/") {
		if part == ".." {
			return ""
		}
	}
	return filepath.Join(wd, rel)
}

// joinParts joins dir and the path components in parts.
func joinParts(dir string, parts []string) string {
	return filepath.Join(append([]string{dir}, parts...)...)
}

// splitLastDotDot splits path after its last ".." component into the prefix
// ending at that ".." and the remaining path components, which contain no "..".
func splitLastDotDot(path string) (prefix string, suffix []string, ok bool) {
	parts := strings.Split(path, "/")
	last := -1
	for i, part := range parts {
		if part == ".." {
			last = i
		}
	}
	if last == -1 {
		return "", nil, false
	}
	return strings.Join(parts[:last+1], "/"), parts[last+1:], true
}

// mapChdirWalking walks components of chdir below the symlink-free prefix
// stopAt with bindSource. Whenever a component resolves through a symlink, it
// tries mapping the resolved prefix joined with the remaining suffix before
// descending further, so symlinks below the matched bind stay for sandbox
// lookup. Both chdir and stopAt must be clean, absolute, ".."-free paths with
// chdir at or below stopAt.
func (c *bwrapConfig) mapChdirWalking(chdir, stopAt string) (string, bool) {
	if chdir == stopAt {
		return "", false
	}
	rel := strings.TrimPrefix(chdir, stopAt)
	rel = strings.TrimPrefix(rel, "/")
	parts := strings.Split(rel, "/")
	cur := stopAt
	for i, part := range parts {
		next := filepath.Join(cur, part)
		resolved, err := bindSource(next)
		if err != nil {
			return "", false
		}
		if resolved != next {
			if cwd, ok := c.mapToBind(joinParts(resolved, parts[i+1:])); ok {
				return cwd, true
			}
		}
		cur = resolved
	}
	return "", false
}

// mapToBind maps a clean, absolute, ".."-free host path to the same relative
// path below a bind mount's destination. It tries the supplied spellings of
// SRC first, as mapToSuppliedBind does, then the resolved bind sources in
// command-line order.
func (c *bwrapConfig) mapToBind(path string) (string, bool) {
	if cwd, ok := c.mapToSuppliedBind(path); ok {
		return cwd, true
	}
	for _, m := range c.Mounts {
		if m.Source == "" {
			continue
		}
		if sub, ok := c.subDirPath(m.Source, path); ok {
			return filepath.Join(m.Destination, strings.TrimPrefix(sub, m.Source)), true
		}
	}
	return "", false
}

// mapToSuppliedBind maps the first of paths, which are clean and absolute,
// that a supplied spelling of SRC contains to the same relative path below
// that bind's destination. It tries each bind's given spelling, in
// command-line order, for each path in turn, and only then the physical
// spellings, the same way. Empty paths are skipped.
func (c *bwrapConfig) mapToSuppliedBind(paths ...string) (string, bool) {
	for _, spellingOf := range []func(bindSpelling) string{
		func(s bindSpelling) string { return s.given },
		func(s bindSpelling) string { return s.physical },
	} {
		for _, path := range paths {
			if path == "" {
				continue
			}
			for i, m := range c.Mounts {
				src := spellingOf(c.bindSrc[i])
				if m.Source == "" || src == "" {
					continue
				}
				if sub, ok := c.subDirPath(src, path); ok {
					return filepath.Join(m.Destination, strings.TrimPrefix(sub, src)), true
				}
			}
		}
	}
	return "", false
}

// hostPath maps a sandbox path to the host path behind it. Mounts stack in
// command-line order, so the most recent mount that covers path decides: a
// bind mount yields its source plus the rest of path, while any other mount
// type, or no mount at all, means the path exists only inside the sandbox.
func (c *bwrapConfig) hostPath(path string) (bind sandbox.Mount, host string, ok bool) {
	path = filepath.Clean(path)
	for i := len(c.Mounts) - 1; i >= 0; i-- {
		m := c.Mounts[i]
		rel, err := filepath.Rel(m.Destination, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			continue
		}
		if m.Type != sandbox.MountTypeBind {
			return sandbox.Mount{}, "", false
		}
		return m, filepath.Join(m.Source, rel), true
	}
	return sandbox.Mount{}, "", false
}

// hasMountAtOrBelow reports whether the sandbox already has a directory at
// path because of the mounts declared so far: path is the root, a mount
// point, or a parent of one.
func (c *bwrapConfig) hasMountAtOrBelow(path string) bool {
	path = filepath.Clean(path)
	if path == "/" {
		return true
	}
	for _, m := range c.Mounts {
		rel, err := filepath.Rel(path, m.Destination)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			return true
		}
	}
	return false
}

// userNamespace returns the namespace and the user options implied by
// --unshare-user, --uid and --gid.
func (c *bwrapConfig) userNamespace(sudoUID, sudoGID uint32) []sandbox.Option {
	hostUID := os.Getuid()
	targetUID := hostUID
	if c.UID != -1 {
		targetUID = c.UID
	}
	hostGID := os.Getgid()
	targetGID := hostGID
	if c.GID != -1 {
		targetGID = c.GID
	}

	uidMappings := []specs.LinuxIDMapping{
		{ContainerID: uint32(targetUID), HostID: sudoUID, Size: 1},
	}
	gidMappings := []specs.LinuxIDMapping{
		{ContainerID: uint32(targetGID), HostID: sudoGID, Size: 1},
	}

	// When runsc is executed by root (hostUID == 0), gVisor's Gofer initialization requires Container 0:0
	// to be mapped to Host 0:0 so the Gofer process can successfully call setuid(0)/setgid(0).
	// TODO(gvisor.dev/issue/13747): Have the sandbox bindings add the 0:0 mapping for root sandboxes with a user namespace.
	if hostUID == 0 {
		if targetUID != 0 {
			uidMappings = append(uidMappings, specs.LinuxIDMapping{ContainerID: 0, HostID: 0, Size: 1})
		}
		if targetGID != 0 {
			gidMappings = append(gidMappings, specs.LinuxIDMapping{ContainerID: 0, HostID: 0, Size: 1})
		}
	}

	return []sandbox.Option{
		sandbox.WithUser(uint32(targetUID), uint32(targetGID)),
		sandbox.WithIDMappings(uidMappings, gidMappings),
	}
}

// prepareSandbox validates the sandbox options before it makes host changes.
func (c *bwrapConfig) prepareSandbox() ([]sandbox.Option, error) {
	if c.UID != -1 && !c.UnshareUser {
		return nil, fmt.Errorf("bwrap: Specifying --uid requires --unshare-user")
	}
	if c.GID != -1 && !c.UnshareUser {
		return nil, fmt.Errorf("bwrap: Specifying --gid requires --unshare-user")
	}

	var namespaces []specs.LinuxNamespace
	var userOpts []sandbox.Option
	// Leave ownership unchanged without a user namespace. Otherwise the mapped
	// user must own new host directories so it can enter them even with mode 0700.
	dirUID, dirGID := -1, -1
	if c.UnshareUser {
		sudoUID, err := getEnvID("SUDO_UID", uint32(os.Getuid()))
		if err != nil {
			return nil, err
		}
		sudoGID, err := getEnvID("SUDO_GID", uint32(os.Getgid()))
		if err != nil {
			return nil, err
		}
		namespaces = append(namespaces, specs.LinuxNamespace{Type: specs.UserNamespace})
		userOpts = c.userNamespace(sudoUID, sudoGID)
		dirUID, dirGID = int(sudoUID), int(sudoGID)
	}

	caps := specutils.AllCapabilities()
	for _, capOp := range c.CapOps {
		normCap, err := normalizeCap(capOp.Cap)
		if err != nil {
			return nil, err
		}
		switch capOp.Type {
		case CapOpAdd:
			addCapability(caps, normCap)
		case CapOpDrop:
			dropCapability(caps, normCap)
		}
	}

	// Check the working directory before the host changes. setupHost can
	// change the mounts, so mapCWD runs again when it does.
	cwd, err := c.mapCWD()
	if err != nil {
		return nil, fmt.Errorf("failed to map current working directory: %v", err)
	}
	if len(c.HostDirs) > 0 {
		if err := c.setupHost(dirUID, dirGID); err != nil {
			return nil, err
		}
		cwd, err = c.mapCWD()
		if err != nil {
			return nil, fmt.Errorf("failed to map current working directory: %v", err)
		}
	}

	network := sandbox.NetworkModeHost
	if c.UnshareNet {
		network = sandbox.NetworkModeNone
	}

	opts := []sandbox.Option{
		sandbox.WithID(generateUID()),
		sandbox.WithWorkingDir(cwd),
		// A bubblewrap sandbox holds only what the command line asks for.
		sandbox.WithoutLinuxSystemMounts(),
		sandbox.WithoutHostBinaryMounts(),
		sandbox.WithoutBaseEnv(),
		sandbox.WithEnv(c.Env...),
		// TODO: b/508701483 - Fix support for network args.
		sandbox.WithNetwork(network),
	}
	opts = append(opts,
		sandbox.WithStateDir(c.runscConfig.RootDir),
	)
	if c.runscConfig.Debug {
		opts = append(opts, sandbox.WithDebug(c.runscConfig.DebugLog))
	}
	if c.Hostname != "" {
		opts = append(opts, sandbox.WithHostname(c.Hostname))
	}

	var mounts []sandbox.Mount
	if rootMount, ok := c.getRootMount(); ok {
		opts = append(opts, sandbox.WithRootfs(rootMount.Source, rootMount.ReadOnly))
	} else {
		mounts = append(mounts, sandbox.Mount{Destination: "/", Type: sandbox.MountTypeTmpfs})
	}
	mounts = append(mounts, defaultMounts()...)
	mounts = append(mounts, c.Mounts...)
	opts = append(opts, sandbox.WithMount(mounts...))
	opts = append(opts, userOpts...)
	opts = append(opts, sandbox.WithNamespaces(namespaces...))
	opts = append(opts, sandbox.WithCapabilities(caps))
	return opts, nil
}

// setupHost makes the host changes that the command line asks for. The
// first parse makes no host changes, so that a command line that fails the
// first parse, or that has --version, leaves the host as it is. The changes
// occur in command-line order: setupHost parses the command line again, and
// creates the host directories of each --dir when it reads that flag. Thus
// a -try bind looks up SRC after each earlier --dir has run, and the flags
// after it use the result. If this parse fails, the directories that it
// created stay on the host. uid:gid owns the new directories. c must come
// from parseBwrapArgs.
func (c *bwrapConfig) setupHost(uid, gid int) error {
	// Without host directories, the command line makes no host changes, and
	// the first parse gives the result.
	if len(c.HostDirs) == 0 {
		return nil
	}
	h, err := parseArgs(c.args, func(d HostDir) error { return d.make(uid, gid) })
	if err != nil {
		return err
	}
	h.runscConfig, h.makeDir = c.runscConfig, nil
	*c = *h
	return nil
}

// make applies the --dir d on the host: an existing directory is left as it
// is, a missing one is created along with its parents, and a missing one
// under a read-only bind fails with EROFS. The directories outlive the
// sandbox. Every directory that make creates is handed to uid:gid.
func (d HostDir) make(uid, gid int) error {
	if info, err := os.Stat(d.Path); err == nil {
		if !info.IsDir() {
			return unix.ENOTDIR
		}
		return nil
	}
	if d.ReadOnly {
		return unix.EROFS
	}
	// Collect the missing parents, nearest first, then create them from the
	// top down.
	var parents []string
	for p := filepath.Dir(d.Path); p != "/"; p = filepath.Dir(p) {
		if _, err := os.Stat(p); err == nil {
			break
		}
		parents = append(parents, p)
	}
	for i := len(parents) - 1; i >= 0; i-- {
		if err := mkdir(parents[i], d.parentPerms(), uid, gid); err != nil {
			return err
		}
	}
	return mkdir(d.Path, d.Perms, uid, gid)
}

// parentPerms returns the mode bubblewrap gives the parents it creates for d:
// 0755, minus the group and other bits that d itself does not grant.
func (d HostDir) parentPerms() uint32 {
	perms := uint32(0755)
	if d.Perms&0070 == 0 {
		perms &^= 0050
	}
	if d.Perms&0007 == 0 {
		perms &^= 0005
	}
	return perms
}

// mkdir creates path with mode perms and hands it to uid:gid. bubblewrap
// clears its umask while it sets up the sandbox, so the umask runsc inherits
// must not narrow perms: a chmod after mkdir(2) restores any bits it masked,
// keeping a setgid bit inherited from the parent as mkdir(2) would. A path
// that appeared in the meantime is left as it is.
func mkdir(path string, perms uint32, uid, gid int) error {
	if err := unix.Mkdir(path, perms); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return nil
		}
		return err
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return err
	}
	return unix.Chmod(path, perms|st.Mode&unix.S_ISGID)
}

// do runs the command in a gVisor sandbox and records its exit status.
func do(ctx context.Context, c *bwrapConfig, waitStatus *unix.WaitStatus) subcommands.ExitStatus {
	opts, err := c.prepareSandbox()
	if err != nil {
		return util.Errorf("%v", err)
	}
	// Configure the sandbox to invoke the current runsc executable.
	if err := os.Setenv(sandbox.RunscPathEnvVar, specutils.ExePath); err != nil {
		return util.Errorf("bwrap: %v", err)
	}

	sb, err := sandbox.New(ctx, opts...)
	if err != nil {
		return util.Errorf("bwrap: %v", err)
	}
	defer func() {
		if err := sb.Close(ctx); err != nil {
			log.Warningf("bwrap: failed to clean up sandbox: %v", err)
		}
	}()

	execOpts := []sandbox.ExecOption{
		sandbox.WithExecStdio(os.Stdin, os.Stdout, os.Stderr),
		sandbox.WithExecSignalRelay(),
	}
	if c.AsPID1 {
		execOpts = append(execOpts, sandbox.WithExecNewPIDNamespace())
	}
	argv := c.Args
	if c.hasArgv0 {
		// bwrap names the program with COMMAND and lets --argv0 replace argv[0],
		// so pass the program path separately from the argv it runs with.
		execOpts = append(execOpts, sandbox.WithExecPath(argv[0]))
		argv = append([]string{c.Argv0}, argv[1:]...)
	}

	res, err := sb.Exec(ctx, argv, execOpts...)
	if err != nil {
		return util.Errorf("bwrap: %v", err)
	}
	*waitStatus = unix.WaitStatus(res.ExitCode << 8)
	return subcommands.ExitSuccess
}

// getEnvID returns fallback when the variable is unset. Invalid IDs
// must not silently select a different host user or group.
func getEnvID(key string, fallback uint32) (uint32, error) {
	s, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s=%q: %w", key, s, err)
	}
	// Linux reserves the all-ones ID; it cannot identify a host user or group.
	if v < 0 || v >= math.MaxUint32 {
		return 0, fmt.Errorf("%s=%q: %w", key, s, strconv.ErrRange)
	}
	return uint32(v), nil
}

func (c *bwrapConfig) resolveEnv() {
	var env []string
	for _, e := range c.Env {
		if strings.Contains(e, "=") {
			env = append(env, e)
		}
	}
	for _, e := range c.UnsetEnv {
		for i, v := range env {
			if strings.HasPrefix(v, e+"=") {
				env = append(env[:i], env[i+1:]...)
				break
			}
		}
	}
	c.Env = env
}

// normalizeCap normalizes a capability name to uppercase and prepends "CAP_"
// if necessary. "ALL" is treated as a special CLI keyword and returned as-is.
func normalizeCap(capName string) (string, error) {
	normCap := strings.ToUpper(strings.TrimSpace(capName))
	if normCap != "ALL" {
		if !strings.HasPrefix(normCap, "CAP_") {
			normCap = "CAP_" + normCap
		}
		if !isKnownCapability(normCap) {
			return "", fmt.Errorf("bwrap: unknown cap: %s", capName)
		}
	}
	return normCap, nil
}

// isKnownCapability checks if capName is a valid Linux capability known to gVisor.
func isKnownCapability(capName string) bool {
	for _, c := range specutils.AllCapabilities().Bounding {
		if c == capName {
			return true
		}
	}
	return false
}

// addCapability adds a single capability to all 5 capability sets.
// This is used by bwrap to support re-adding capabilities after --cap-drop ALL.
// If capName is "ALL" (a CLI keyword for --cap-add ALL), every capability is
// restored, which is a no-op unless a previous --cap-drop removed some.
func addCapability(caps *specs.LinuxCapabilities, capName string) {
	if capName == "ALL" {
		*caps = *specutils.AllCapabilities()
		return
	}

	addUnique := func(set []string) []string {
		for _, c := range set {
			if c == capName {
				return set
			}
		}
		return append(set, capName)
	}
	caps.Bounding = addUnique(caps.Bounding)
	caps.Effective = addUnique(caps.Effective)
	caps.Inheritable = addUnique(caps.Inheritable)
	caps.Permitted = addUnique(caps.Permitted)
	caps.Ambient = addUnique(caps.Ambient)
}

// dropCapability removes a capability from all 5 capability sets.
//
// If capName is "ALL" (a CLI keyword for --cap-drop ALL), all capability
// sets are cleared. This logic is kept in bwrap rather than specutils because
// "ALL" is not a valid Linux capability name, and bwrap uniquely supports
// dropping all capabilities and subsequently re-adding specific ones via --cap-add.
func dropCapability(caps *specs.LinuxCapabilities, capName string) {
	if capName == "ALL" {
		caps.Bounding = nil
		caps.Effective = nil
		caps.Inheritable = nil
		caps.Permitted = nil
		caps.Ambient = nil
		return
	}
	specutils.DropCapability(caps, capName)
}

// takePerms returns the pending --perms value if one was given, otherwise nil,
// and clears the pending value either way. A nil result leaves the mount at the
// filesystem's own default mode, which is 01777 for tmpfs.
func (c *bwrapConfig) takePerms() *uint32 {
	perms := c.nextPerms
	c.nextPerms = nil
	return perms
}
