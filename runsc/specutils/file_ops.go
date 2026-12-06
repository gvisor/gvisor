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

package specutils

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/runsc/config"
)

// AnnotationFileOps lists changes to make to the container's filesystem once
// all of its mounts and its working directory are in place, before its init
// process starts. The value is a JSON array of FileOp objects, which runsc
// applies in order, with the user of the container's init process and the
// effective capabilities that are both configured and kept after execve(2).
// The flag --file-ops-annotation=enabled must be set. See FileOps.
//
// The operations are not atomic: if one fails, the container does not start,
// and the earlier ones stay applied. A filesystem restore skips the
// operations, because the restored filesystem already holds their result, so
// their targets must be in the checkpoint or already on the host. A rootfs
// upper tar (AnnotationRootfsUpperTar) only fills the upper layer before the
// operations apply.
//
// Usage:
//
//	"dev.gvisor.file-ops": "[{\"dir\": {\"path\": \"/var\", \"mode\": 493}}, {\"symlink\": {\"target\": \"/run\", \"path\": \"/var/run\"}}]"
const AnnotationFileOps = "dev.gvisor.file-ops"

// FileOp is one entry of the AnnotationFileOps annotation. Exactly one field
// is set. Its JSON key names the operation. FileOps decodes the annotation
// more strictly than json.Unmarshal does.
type FileOp struct {
	// Dir creates a directory and its missing parents.
	Dir *Dir `json:"dir,omitempty"`

	// Symlink creates a symbolic link.
	Symlink *Symlink `json:"symlink,omitempty"`

	// Chmod changes the mode of a file.
	Chmod *Chmod `json:"chmod,omitempty"`

	// File creates a regular file from the data of a passed descriptor.
	File *File `json:"file,omitempty"`
}

// Dir is a FileOp that creates the directory at Path and its missing parent
// directories, all with Mode. A directory that is already there, or a
// symlink to one, keeps its mode. Any other type of file there is an error.
type Dir struct {
	// Path is the absolute path of the directory in the container. It must
	// not have a ".." component.
	Path string `json:"path"`

	// Mode holds the permission bits and the sticky bit of the new
	// directories, at most 01777. It is required. Without owner write and
	// search permission, a user without CAP_DAC_OVERRIDE cannot create a
	// directory below a new one. The JSON value is a decimal number, as for
	// modes in the OCI runtime spec: 0755 is 493.
	Mode *uint32 `json:"mode"`
}

// Symlink is a FileOp that creates a symbolic link. The directory that holds
// it must exist. A symlink that is already there with the same Target is not
// an error.
type Symlink struct {
	// Target is the content of the symlink. It is stored as it is, so a
	// relative Target is relative to the directory that holds Path.
	Target string `json:"target"`

	// Path is the absolute path of the symlink in the container. It must not
	// be "/" or have a ".." component.
	Path string `json:"path"`
}

// Chmod is a FileOp that changes the mode of the file at Path, as
// fchmodat2(2) with AT_SYMLINK_NOFOLLOW does: a symlink at Path is not
// followed, and the operation fails.
type Chmod struct {
	// Path is the absolute path of the file in the container. It must not
	// have a ".." component.
	Path string `json:"path"`

	// Mode holds the new permission bits, set-user-ID, set-group-ID and
	// sticky bits, at most 07777. It is required. The JSON value is a
	// decimal number: 0700 is 448.
	Mode *uint32 `json:"mode"`
}

// File is a FileOp that creates a regular file at Path, or truncates the
// regular file that is there, and copies into it the data of a descriptor
// that --pass-fd gives the container. The directory that holds Path must
// exist. Any other type of file at Path is an error, and a symlink there is
// not followed.
type File struct {
	// FD is the guest descriptor that holds the data. It must be 3 or more,
	// because 0 to 2 are the standard streams, and no other entry can use
	// it. It must refer to a regular file. runsc reads the file from offset
	// 0, up to the size that it has when the operation starts, and then
	// closes the descriptor in the container's init process. The container
	// does not start until the copy is done.
	FD int32 `json:"fd"`

	// Path is the absolute path of the file in the container. It must not
	// be "/" or have a ".." component.
	Path string `json:"path"`

	// Mode holds the permission bits, set-user-ID, set-group-ID and sticky
	// bits of a new file, at most 07777. It is required. An existing file
	// keeps its mode, but truncation clears its set-user-ID bit, and its
	// set-group-ID bit if it has group execute permission. The JSON value
	// is a decimal number: 0644 is 420.
	Mode *uint32 `json:"mode"`
}

// Largest values of the FileOp modes.
const (
	maxFileOpDirMode = 01777
	maxFileOpMode    = 07777
)

// FileOps returns the operations that the AnnotationFileOps annotation lists,
// in order, with each path made clean. It returns an error if the annotation
// is set but conf does not enable it, or if the value is not a JSON array of
// valid FileOp objects. Object keys must have the exact case of the field
// names, and an object must not repeat a key. Each entry must set exactly one
// operation. Paths must be absolute, shorter than PATH_MAX, and have no NUL
// byte and no ".." component.
func FileOps(spec *specs.Spec, conf *config.Config) ([]FileOp, error) {
	if spec == nil {
		return nil, nil
	}
	val, ok := spec.Annotations[AnnotationFileOps]
	if !ok {
		return nil, nil
	}
	if conf == nil || conf.FileOpsAnnotation != config.FileOpsAnnotationEnabled {
		return nil, fmt.Errorf("annotation %s is disabled, use --file-ops-annotation=enabled to enable it", AnnotationFileOps)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal([]byte(val), &entries); err != nil {
		return nil, fmt.Errorf("annotation %s: %w", AnnotationFileOps, err)
	}
	if entries == nil {
		return nil, fmt.Errorf("annotation %s: the value is not a JSON array", AnnotationFileOps)
	}
	ops := make([]FileOp, len(entries))
	fds := make(map[int32]struct{})
	for i, entry := range entries {
		op, err := decodeFileOp(entry)
		if err == nil {
			err = op.validate(fds)
		}
		if err != nil {
			return nil, fmt.Errorf("annotation %s: entry %d: %w", AnnotationFileOps, i, err)
		}
		ops[i] = op
	}
	return ops, nil
}

// validateFileOps checks the AnnotationFileOps annotation of spec. A file
// operation needs a standalone root container to pass its descriptor to.
func validateFileOps(spec *specs.Spec, conf *config.Config, noRootContainer bool) error {
	ops, err := FileOps(spec, conf)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(ops, func(op FileOp) bool { return op.File != nil }) {
		return nil
	}
	if noRootContainer {
		return fmt.Errorf("annotation %s has a file operation, but there is no root container to pass its descriptor to", AnnotationFileOps)
	}
	if SpecContainerType(spec) != ContainerTypeUnspecified {
		return fmt.Errorf("annotation %s has a file operation, which is only supported for a standalone root container", AnnotationFileOps)
	}
	return nil
}

// decodeFileOp decodes one entry of AnnotationFileOps.
func decodeFileOp(entry json.RawMessage) (FileOp, error) {
	var dir, symlink, chmod, file json.RawMessage
	keys, err := decodeObject(entry, map[string]any{
		"dir":     &dir,
		"symlink": &symlink,
		"chmod":   &chmod,
		"file":    &file,
	})
	if err != nil {
		return FileOp{}, err
	}
	switch len(keys) {
	case 0:
		return FileOp{}, errors.New("no operation")
	case 1:
	default:
		return FileOp{}, errors.New("more than one operation")
	}
	var op FileOp
	switch keys[0] {
	case "dir":
		op.Dir = &Dir{}
		_, err = decodeObject(dir, map[string]any{"path": &op.Dir.Path, "mode": &op.Dir.Mode})
	case "symlink":
		op.Symlink = &Symlink{}
		_, err = decodeObject(symlink, map[string]any{"target": &op.Symlink.Target, "path": &op.Symlink.Path})
	case "chmod":
		op.Chmod = &Chmod{}
		_, err = decodeObject(chmod, map[string]any{"path": &op.Chmod.Path, "mode": &op.Chmod.Mode})
	case "file":
		op.File = &File{}
		_, err = decodeObject(file, map[string]any{"fd": &op.File.FD, "path": &op.File.Path, "mode": &op.File.Mode})
	}
	if err != nil {
		return FileOp{}, fmt.Errorf("%s: %w", keys[0], err)
	}
	return op, nil
}

// decodeObject decodes data, which must hold one JSON object. Each key must
// be a key of fields, with the same case, and must not repeat. decodeObject
// decodes the value of each key into the pointer that fields maps it to, and
// returns the keys in order.
func decodeObject(data json.RawMessage, fields map[string]any) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil {
		return nil, err
	} else if tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key := tok.(string)
		dst, ok := fields[key]
		switch {
		case !ok:
			return nil, fmt.Errorf("unknown field %q", key)
		case slices.Contains(keys, key):
			return nil, fmt.Errorf("repeated field %q", key)
		}
		keys = append(keys, key)
		if err := dec.Decode(dst); err != nil {
			return nil, fmt.Errorf("field %q: %w", key, err)
		}
	}
	return keys, nil
}

// validate checks op and makes its path clean. fds holds the descriptors of
// the earlier file operations, and validate adds the descriptor of op to it.
func (op *FileOp) validate(fds map[int32]struct{}) error {
	switch {
	case op.Dir != nil:
		if err := checkFileOpMode(op.Dir.Mode, maxFileOpDirMode); err != nil {
			return err
		}
		return cleanFileOpPath(&op.Dir.Path, true /* rootOK */)
	case op.Symlink != nil:
		link := op.Symlink
		switch {
		case link.Target == "":
			return errors.New("empty target")
		case len(link.Target) >= linux.PATH_MAX:
			return errors.New("target is too long")
		case strings.ContainsRune(link.Target, 0):
			return errors.New("target contains a NUL byte")
		}
		return cleanFileOpPath(&link.Path, false /* rootOK */)
	case op.Chmod != nil:
		if err := checkFileOpMode(op.Chmod.Mode, maxFileOpMode); err != nil {
			return err
		}
		return cleanFileOpPath(&op.Chmod.Path, true /* rootOK */)
	case op.File != nil:
		f := op.File
		if _, dup := fds[f.FD]; dup {
			return fmt.Errorf("fd %d is used by an earlier entry", f.FD)
		}
		if f.FD < 3 {
			return fmt.Errorf("fd %d is not 3 or more, as fds 0 to 2 are the standard streams", f.FD)
		}
		if err := checkFileOpMode(f.Mode, maxFileOpMode); err != nil {
			return err
		}
		if err := cleanFileOpPath(&f.Path, false /* rootOK */); err != nil {
			return err
		}
		fds[f.FD] = struct{}{}
		return nil
	default:
		return errors.New("no operation")
	}
}

// checkFileOpMode checks that mode is set and at most maxMode.
func checkFileOpMode(mode *uint32, maxMode uint32) error {
	if mode == nil {
		return errors.New("no mode")
	}
	if *mode > maxMode {
		return fmt.Errorf("mode %#o is above %#o", *mode, maxMode)
	}
	return nil
}

// cleanFileOpPath checks the path of a FileOp and makes it clean. The path
// can be "/" only if rootOK is true.
func cleanFileOpPath(p *string, rootOK bool) error {
	switch {
	case len(*p) >= linux.PATH_MAX:
		return errors.New("path is too long")
	case strings.ContainsRune(*p, 0):
		return errors.New("path contains a NUL byte")
	case !path.IsAbs(*p):
		return fmt.Errorf("path %q is not absolute", *p)
	case slices.Contains(strings.Split(*p, "/"), ".."):
		return fmt.Errorf("path %q has a \"..\" component", *p)
	}
	*p = path.Clean(*p)
	if *p == "/" && !rootOK {
		return errors.New("path is the root directory")
	}
	return nil
}
