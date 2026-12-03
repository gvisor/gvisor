// Copyright 2020 The gVisor Authors.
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

package overlay

import (
	goContext "context"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

var _ vfs.FilesystemImplRestoreDependenciesExtension = (*filesystem)(nil)

// CompleteRestoreDependencies implements
// vfs.FilesystemImplRestoreDependenciesExtension.CompleteRestoreDependencies.
func (fs *filesystem) CompleteRestoreDependencies(ctx context.Context, opts vfs.CompleteRestoreOptions) error {
	fs.restoreDirInos.Do(func() {
		layers := append([]vfs.VirtualDentry{fs.opts.UpperRoot}, fs.opts.LowerRoots...)
		for _, layer := range layers {
			if !layer.Ok() {
				continue
			}
			if ext, ok := layer.Mount().Filesystem().Impl().(vfs.FilesystemImplRestoreDependenciesExtension); ok {
				if err := ext.CompleteRestoreDependencies(ctx, opts); err != nil {
					fs.restoreIdentityErr = err
					return
				}
			}
		}
		fs.restoreIdentityErr = fs.rebuildRestoredDirInos(ctx)
	})
	return fs.restoreIdentityErr
}

func (d *dentry) afterLoad(goContext.Context) {
	if d.refs.Load() != -1 {
		refs.Register(d)
		d.fs.dirInoCacheMu.Lock()
		d.fs.restoredDentries = append(d.fs.restoredDentries, d)
		d.fs.dirInoCacheMu.Unlock()
	}
	// Directory listings were built from layer inode numbers, or from a
	// cache that is not restored. The next readdir builds them again.
	d.dirents = nil
}

// rebuildRestoredDirInos rekeys copy-up origins and derives the identities of
// surviving dentries from their current layers.
func (fs *filesystem) rebuildRestoredDirInos(ctx context.Context) error {
	fs.dirInoCacheMu.Lock()
	pending := fs.restoredDentries
	origins := fs.dirInoCache
	// Keep layer references valid while rebuilding identities. Tasks have not
	// resumed, so no dentry can change layers during this pass.
	type pinnedLayer struct {
		d  *dentry
		vd vfs.VirtualDentry
	}
	pins := make([]pinnedLayer, 0, len(pending))
	for _, d := range pending {
		if d.refs.Load() < 0 {
			continue
		}
		vd, ok := d.layerIdentityVD()
		if !ok {
			continue
		}
		vd.IncRef()
		pins = append(pins, pinnedLayer{d: d, vd: vd})
	}
	fs.dirInoCacheMu.Unlock()
	defer func() {
		for _, pin := range pins {
			pin.vd.DecRef(ctx)
		}
	}()
	pinnedOrigins := make(map[*overlayOrigin]vfs.VirtualDentry, min(len(pins), len(origins)))
	for _, pin := range pins {
		pin.d.fs.dirInoCacheMu.RLock()
		origin := pin.d.origin
		pin.d.fs.dirInoCacheMu.RUnlock()
		if origin != nil {
			pinnedOrigins[origin] = pin.vd
		}
	}

	// Rebuild keys from restored upper objects and derive their identities
	// from lower origins.
	rebuilt := make(map[layerDevNoAndIno]*overlayOrigin, len(origins))
	identities := make(map[overlayIdentity]struct{}, len(origins))
	var discarded []*overlayOrigin
	fs.dirInoCacheMu.Lock()
	for _, origin := range origins {
		origin.liveDentries = 0
	}
	fs.dirInoCacheMu.Unlock()
	for _, origin := range origins {
		var stat linux.Statx
		var err error
		found := false
		if origin.upperPaths == nil {
			stat, err = fs.vfsfs.VirtualFilesystem().StatAt(ctx, fs.creds, &vfs.PathOperation{
				Root: origin.upper, Start: origin.upper,
			}, restoreStatOptions(origin.upper, linux.STATX_INO))
			found = err == nil
		} else {
			for name := range origin.upperPaths {
				stat, err = fs.vfsfs.VirtualFilesystem().StatAt(ctx, fs.creds, &vfs.PathOperation{
					Root: origin.upper, Start: origin.upper, Path: fspath.Parse(name),
					ResolveFlags: linux.RESOLVE_NO_SYMLINKS,
				}, restoreStatOptions(origin.upper, linux.STATX_INO|linux.STATX_TYPE))
				if unavailableOriginPath(err) {
					delete(origin.upperPaths, name)
					err = nil
					continue
				}
				if err != nil {
					return err
				}
				if stat.Mask&linux.STATX_TYPE == 0 || stat.Mode&linux.S_IFMT != origin.lowerType {
					delete(origin.upperPaths, name)
					continue
				}
				found = true
				break
			}
			if !found {
				// Open, unlinked aliases retain the actual upper object.
				if vd, ok := pinnedOrigins[origin]; ok {
					stat, err = fs.vfsfs.VirtualFilesystem().StatAt(ctx, fs.creds, &vfs.PathOperation{
						Root: vd, Start: vd,
					}, restoreStatOptions(vd, linux.STATX_INO))
					found = err == nil
				}
			}
		}
		if err != nil {
			return err
		}
		if !found {
			discarded = append(discarded, origin)
			continue
		}
		if stat.Mask&linux.STATX_INO == 0 {
			return linuxerr.EREMOTE
		}
		key := layerDevNoAndIno{layerDevNumber{stat.DevMajor, stat.DevMinor}, stat.Ino}
		if _, ok := rebuilt[key]; ok {
			return linuxerr.EREMOTE
		}
		lowerMask := uint32(linux.STATX_INO | linux.STATX_NLINK)
		if origin.lowerPath != "" {
			lowerMask |= linux.STATX_TYPE
		}
		lowerStat, err := fs.vfsfs.VirtualFilesystem().StatAt(ctx, fs.creds, &vfs.PathOperation{
			Root:         origin.lower,
			Start:        origin.lower,
			Path:         fspath.Parse(origin.lowerPath),
			ResolveFlags: linux.RESOLVE_NO_SYMLINKS,
		}, restoreStatOptions(origin.lower, lowerMask))
		if origin.lowerPath != "" && unavailableOriginPath(err) {
			discarded = append(discarded, origin)
			continue
		}
		if err != nil {
			return err
		}
		if lowerStat.Mask&lowerMask != lowerMask {
			return linuxerr.EREMOTE
		}
		if lowerStat.Nlink != 1 || (origin.lowerPath != "" && lowerStat.Mode&linux.S_IFMT != origin.lowerType) {
			// Other lower names can now expose the origin. The independent
			// upper file must use its own identity instead of that origin.
			discarded = append(discarded, origin)
			continue
		}
		if origin.lowerVirtualIno != 0 {
			lowerStat.Ino = origin.lowerVirtualIno
		}
		origin.identity = fs.encodeIdentity(layerDevNoAndIno{
			layerDevNumber{lowerStat.DevMajor, lowerStat.DevMinor}, lowerStat.Ino,
		})
		if _, ok := identities[origin.identity]; ok {
			return linuxerr.EREMOTE
		}
		identities[origin.identity] = struct{}{}
		rebuilt[key] = origin
	}
	fs.dirInoCacheMu.Lock()
	fs.dirInoCache = rebuilt
	fs.upperOriginPaths = make(map[string]*overlayOrigin)
	fs.upperOriginPathRoot = originPathIndexNode{}
	for _, origin := range rebuilt {
		for name := range origin.upperPaths {
			fs.addUpperOriginPathLocked(name, origin)
		}
	}
	fs.restoredDentries = nil
	fs.dirInoCacheMu.Unlock()
	for _, origin := range discarded {
		origin.upper.DecRef(ctx)
		origin.lower.DecRef(ctx)
	}

	for _, pin := range pins {
		pin.d.fs.dirInoCacheMu.Lock()
		pin.d.origin = nil
		pin.d.fs.dirInoCacheMu.Unlock()
		key, ok := pin.d.statLayerIdentity(ctx, pin.vd)
		if !ok {
			return linuxerr.EREMOTE
		}
		pin.d.assignOverlayIdentity(ctx, key)
	}
	return nil
}

// dropUnlinkedOrigin releases copy-up metadata after the last link and overlay
// reference disappear. The layer references are still held by d.
func (d *dentry) dropUnlinkedOrigin(ctx context.Context) {
	d.fs.dirInoCacheMu.RLock()
	origin := d.origin
	d.fs.dirInoCacheMu.RUnlock()
	if origin == nil {
		return
	}
	d.fs.dirInoCacheMu.Lock()
	d.origin = nil
	origin.liveDentries--
	haveAliases := origin.liveDentries != 0
	d.fs.dirInoCacheMu.Unlock()
	if haveAliases {
		return
	}
	if !d.vfsd.IsDead() || !d.upperVD.Ok() || d.isDir() {
		return
	}
	stat, err := d.fs.vfsfs.VirtualFilesystem().StatAt(ctx, d.fs.creds, &vfs.PathOperation{
		Root:  d.upperVD,
		Start: d.upperVD,
	}, &vfs.StatOptions{Mask: linux.STATX_INO | linux.STATX_NLINK})
	if err != nil || stat.Mask&(linux.STATX_INO|linux.STATX_NLINK) != linux.STATX_INO|linux.STATX_NLINK || stat.Nlink != 0 {
		return
	}
	key := layerDevNoAndIno{layerDevNumber{stat.DevMajor, stat.DevMinor}, stat.Ino}
	d.fs.dirInoCacheMu.Lock()
	ok := d.fs.dirInoCache[key] == origin && origin.liveDentries == 0
	if ok {
		delete(d.fs.dirInoCache, key)
		for name := range origin.upperPaths {
			if d.fs.upperOriginPaths[name] == origin {
				d.fs.removeUpperOriginPathLocked(name)
			}
		}
	}
	d.fs.dirInoCacheMu.Unlock()
	if ok {
		origin.upper.DecRef(ctx)
		origin.lower.DecRef(ctx)
	}
}

// layerIdentityVD returns the layer dentry that identifies d.
// Directories other than the root use the bottom layer. The root and every
// other file use the top layer.
func (d *dentry) layerIdentityVD() (vfs.VirtualDentry, bool) {
	var vd vfs.VirtualDentry
	switch {
	case d.isDir() && d.parent.Load() != nil:
		d.iterLayers(func(layerVD vfs.VirtualDentry, _ bool) bool {
			vd = layerVD
			return true
		})
	case d.upperVD.Ok():
		vd = d.upperVD
	case len(d.lowerVDs) > 0:
		vd = d.lowerVDs[0]
	default:
		return vfs.VirtualDentry{}, false
	}
	return vd, vd.Ok()
}

func (d *dentry) statLayerIdentity(ctx context.Context, vd vfs.VirtualDentry) (layerDevNoAndIno, bool) {
	stat, err := d.fs.vfsfs.VirtualFilesystem().StatAt(ctx, d.fs.creds, &vfs.PathOperation{
		Root:  vd,
		Start: vd,
	}, restoreStatOptions(vd, linux.STATX_INO))
	if err != nil {
		log.Warningf("overlay: failed to read layer identity for %q: %v", d.name, err)
		return layerDevNoAndIno{}, false
	}
	if stat.Mask&linux.STATX_INO == 0 {
		return layerDevNoAndIno{}, false
	}
	return layerDevNoAndIno{
		layerDevNumber: layerDevNumber{stat.DevMajor, stat.DevMinor},
		ino:            stat.Ino,
	}, true
}

// restoreStatOptions avoids guest-served metadata requests while tasks are
// stopped. Gofer attributes must be refreshed against the restored host tree.
func restoreStatOptions(vd vfs.VirtualDentry, mask uint32) *vfs.StatOptions {
	opts := &vfs.StatOptions{Mask: mask}
	if _, ok := vd.Mount().Filesystem().Impl().(interface {
		OverlayOriginPathOptions() (bool, bool)
	}); !ok {
		opts.Sync = linux.AT_STATX_DONT_SYNC
	}
	return opts
}

func unavailableOriginPath(err error) bool {
	return linuxerr.Equals(linuxerr.ENOENT, err) || linuxerr.Equals(linuxerr.ENOTDIR, err) || linuxerr.Equals(linuxerr.ELOOP, err)
}

func (fd *directoryFD) afterLoad(goContext.Context) {
	fd.dirents = nil
}

// saveParent is called by stateify.
func (d *dentry) saveParent() *dentry {
	return d.parent.Load()
}

// loadParent is called by stateify.
func (d *dentry) loadParent(_ goContext.Context, parent *dentry) {
	d.parent.Store(parent)
}

// saveAccessACL is called by stateify.
func (d *dentry) saveAccessACL() *vfs.PosixACL {
	return d.accessACL.Load()
}

// loadAccessACL is called by stateify.
func (d *dentry) loadAccessACL(_ goContext.Context, accessACL *vfs.PosixACL) {
	d.accessACL.Store(accessACL)
}

// saveDefaultACL is called by stateify.
func (d *dentry) saveDefaultACL() *vfs.PosixACL {
	return d.defaultACL.Load()
}

// loadDefaultACL is called by stateify.
func (d *dentry) loadDefaultACL(_ goContext.Context, defaultACL *vfs.PosixACL) {
	d.defaultACL.Store(defaultACL)
}

// upperOriginPath returns the pathname of a child on a Gofer upper layer.
func (fs *filesystem) upperOriginPath(ctx context.Context, parent vfs.VirtualDentry, name string) (string, error) {
	if _, ok := parent.Mount().Filesystem().Impl().(interface {
		OverlayOriginPathOptions() (bool, bool)
	}); !ok {
		return "", nil
	}
	fs.dirInoCacheMu.RLock()
	empty := len(fs.upperOriginPaths) == 0
	fs.dirInoCacheMu.RUnlock()
	if empty {
		return "", nil
	}
	root := vfs.MakeVirtualDentry(parent.Mount(), parent.Mount().Root())
	base, err := fs.vfsfs.VirtualFilesystem().PathnameReachable(ctx, root, parent)
	if err != nil {
		return "", err
	}
	if base == "" {
		return "", linuxerr.EREMOTE
	}
	return strings.TrimSuffix(base, "/") + "/" + name, nil
}

// linkOriginPath records another name for an existing copy-up origin.
func (d *dentry) linkOriginPath(name string) {
	if name == "" {
		return
	}
	d.fs.dirInoCacheMu.Lock()
	defer d.fs.dirInoCacheMu.Unlock()
	if origin := d.origin; origin != nil && origin.upperPaths != nil {
		origin.upperPaths[name] = struct{}{}
		d.fs.addUpperOriginPathLocked(name, origin)
	}
}

func (fs *filesystem) unlinkOriginPath(name string) {
	if name == "" {
		return
	}
	fs.dirInoCacheMu.Lock()
	if origin := fs.upperOriginPaths[name]; origin != nil {
		delete(origin.upperPaths, name)
		fs.removeUpperOriginPathLocked(name)
	}
	fs.dirInoCacheMu.Unlock()
}

// originPathIndexNode indexes an alias by its path components. path is set
// only for a named origin; directory nodes may have children without a path.
type originPathIndexNode struct {
	children map[string]*originPathIndexNode
	path     string
}

// addUpperOriginPathLocked indexes an origin name.
// +checklocks:fs.dirInoCacheMu
func (fs *filesystem) addUpperOriginPathLocked(name string, origin *overlayOrigin) {
	if fs.upperOriginPaths == nil {
		fs.upperOriginPaths = make(map[string]*overlayOrigin)
	}
	fs.upperOriginPaths[name] = origin
	node := &fs.upperOriginPathRoot
	for _, component := range strings.Split(strings.TrimPrefix(name, "/"), "/") {
		if node.children == nil {
			node.children = make(map[string]*originPathIndexNode)
		}
		child := node.children[component]
		if child == nil {
			child = &originPathIndexNode{}
			node.children[component] = child
		}
		node = child
	}
	node.path = name
}

// removeUpperOriginPathLocked removes a name from the path indexes.
// +checklocks:fs.dirInoCacheMu
func (fs *filesystem) removeUpperOriginPathLocked(name string) {
	delete(fs.upperOriginPaths, name)
	removeOriginPathIndexNode(&fs.upperOriginPathRoot, strings.Split(strings.TrimPrefix(name, "/"), "/"))
}

// removeOriginPathIndexNode reports whether node has no indexed aliases.
func removeOriginPathIndexNode(node *originPathIndexNode, components []string) bool {
	if len(components) == 0 {
		node.path = ""
	} else if child := node.children[components[0]]; child != nil {
		if removeOriginPathIndexNode(child, components[1:]) {
			delete(node.children, components[0])
		}
	}
	return node.path == "" && len(node.children) == 0
}

// originPathSubtreeLocked visits names beneath path, including path itself.
// +checklocks:fs.dirInoCacheMu
func (fs *filesystem) originPathSubtreeLocked(path string, visit func(string, *overlayOrigin)) {
	node := fs.originPathNodeLocked(path)
	if node == nil {
		return
	}
	var walk func(*originPathIndexNode, map[string]*overlayOrigin)
	walk = func(node *originPathIndexNode, origins map[string]*overlayOrigin) {
		if node.path != "" {
			visit(node.path, origins[node.path])
		}
		for _, child := range node.children {
			walk(child, origins)
		}
	}
	walk(node, fs.upperOriginPaths)
}

// originPathNodeLocked finds a path without allocating path components.
// +checklocks:fs.dirInoCacheMu
func (fs *filesystem) originPathNodeLocked(path string) *originPathIndexNode {
	node := &fs.upperOriginPathRoot
	path = strings.TrimPrefix(path, "/")
	for {
		component, rest, more := strings.Cut(path, "/")
		node = node.children[component]
		if node == nil || !more {
			return node
		}
		path = rest
	}
}

// renameOriginPaths follows both file names and directory descendants. Both
// sides of an exchange are updated from their original paths.
func (fs *filesystem) renameOriginPaths(oldName, newName string, directory, exchange bool) {
	if oldName == "" || newName == "" {
		return
	}
	fs.dirInoCacheMu.Lock()
	defer fs.dirInoCacheMu.Unlock()
	if len(fs.upperOriginPaths) == 0 {
		return
	}
	if origin := fs.upperOriginPaths[oldName]; !directory && origin != nil && origin == fs.upperOriginPaths[newName] {
		return
	}
	if directory && fs.originPathNodeLocked(oldName) == nil && fs.originPathNodeLocked(newName) == nil {
		return
	}
	moved := make(map[string]*overlayOrigin)
	move := func(name string, origin *overlayOrigin) {
		var dest string
		switch {
		case name == oldName || (directory && strings.HasPrefix(name, oldName+"/")):
			dest = newName + strings.TrimPrefix(name, oldName)
		case name == newName || (directory && strings.HasPrefix(name, newName+"/")):
			if exchange {
				dest = oldName + strings.TrimPrefix(name, newName)
			}
		default:
			return
		}
		delete(origin.upperPaths, name)
		fs.removeUpperOriginPathLocked(name)
		if dest != "" {
			moved[dest] = origin
		}
	}
	if directory {
		// Snapshot both sides before changing the prefix index.
		fs.originPathSubtreeLocked(oldName, func(name string, origin *overlayOrigin) { moved[name] = origin })
		fs.originPathSubtreeLocked(newName, func(name string, origin *overlayOrigin) { moved[name] = origin })
		candidates := moved
		moved = make(map[string]*overlayOrigin, len(candidates))
		for name, origin := range candidates {
			move(name, origin)
		}
	} else {
		oldOrigin, newOrigin := fs.upperOriginPaths[oldName], fs.upperOriginPaths[newName]
		if oldOrigin != nil {
			move(oldName, oldOrigin)
		}
		if newOrigin != nil {
			move(newName, newOrigin)
		}
	}
	for name, origin := range moved {
		origin.upperPaths[name] = struct{}{}
		fs.addUpperOriginPathLocked(name, origin)
	}
}
