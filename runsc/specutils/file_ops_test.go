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
	"reflect"
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/runsc/config"
)

var fileOpsEnabled = &config.Config{FileOpsAnnotation: config.FileOpsAnnotationEnabled}

func TestFileOps(t *testing.T) {
	mode := func(m uint32) *uint32 { return &m }
	link := func(target, path string) string {
		return `{"symlink": {"target": "` + target + `", "path": "` + path + `"}}`
	}
	for _, tc := range []struct {
		name    string
		val     string
		want    []FileOp
		wantErr string
	}{
		{
			name: "all operations in order",
			val:  `[{"dir": {"path": "/a//b/", "mode": 493}}, ` + link("../x", "/a/b/l") + `, {"file": {"fd": 3, "path": "/a/./f", "mode": 4095}}, {"chmod": {"path": "/", "mode": 0}}]`,
			want: []FileOp{
				{Dir: &Dir{Path: "/a/b", Mode: mode(0755)}},
				{Symlink: &Symlink{Target: "../x", Path: "/a/b/l"}},
				{File: &File{FD: 3, Path: "/a/f", Mode: mode(07777)}},
				{Chmod: &Chmod{Path: "/", Mode: mode(0)}},
			},
		},
		{
			name: "dir at root",
			val:  `[{"dir": {"path": "/", "mode": 1023}}]`,
			want: []FileOp{{Dir: &Dir{Path: "/", Mode: mode(01777)}}},
		},
		{
			name: "empty array",
			val:  `[]`,
			want: []FileOp{},
		},
		{
			name:    "not JSON",
			val:     `/run:/var/run`,
			wantErr: "invalid character",
		},
		{
			name:    "null",
			val:     `null`,
			wantErr: "not a JSON array",
		},
		{
			name:    "trailing data",
			val:     `[] []`,
			wantErr: "invalid character",
		},
		{
			name:    "null entry",
			val:     `[null]`,
			wantErr: "entry 0: not a JSON object",
		},
		{
			name:    "no operation",
			val:     `[{}]`,
			wantErr: "entry 0: no operation",
		},
		{
			name:    "two operations",
			val:     `[{"symlink": {"target": "x", "path": "/l"}, "chmod": null}]`,
			wantErr: "more than one operation",
		},
		{
			name:    "unknown operation",
			val:     `[{"chown": {"path": "/a"}}]`,
			wantErr: `unknown field "chown"`,
		},
		{
			name:    "uppercase operation",
			val:     `[{"SYMLINK": {"target": "x", "path": "/l"}}]`,
			wantErr: `unknown field "SYMLINK"`,
		},
		{
			name:    "repeated operation",
			val:     `[{"chmod": {"path": "/a", "mode": 1}, "chmod": {"path": "/b", "mode": 1}}]`,
			wantErr: `repeated field "chmod"`,
		},
		{
			name:    "null operation value",
			val:     `[{"symlink": null}]`,
			wantErr: "symlink: not a JSON object",
		},
		{
			name:    "unwrapped symlink fields",
			val:     `[{"target": "/run", "path": "/var/run"}]`,
			wantErr: `unknown field "target"`,
		},
		{
			name:    "unknown symlink field",
			val:     `[{"symlink": {"target": "/run", "path": "/var/run", "mode": 1}}]`,
			wantErr: `symlink: unknown field "mode"`,
		},
		{
			name:    "uppercase symlink field",
			val:     `[{"symlink": {"TARGET": "/run", "path": "/var/run"}}]`,
			wantErr: `symlink: unknown field "TARGET"`,
		},
		{
			name:    "repeated symlink field",
			val:     `[{"symlink": {"target": "/run", "path": "/var/run", "path": "/x"}}]`,
			wantErr: `symlink: repeated field "path"`,
		},
		{
			name:    "uppercase file field",
			val:     `[{"file": {"FD": 3, "path": "/a", "mode": 1}}]`,
			wantErr: `file: unknown field "FD"`,
		},
		{
			name:    "wrong field type",
			val:     `[{"chmod": {"path": "/a", "mode": "0700"}}]`,
			wantErr: `chmod: field "mode"`,
		},
		{
			name:    "empty target",
			val:     `[{"symlink": {"path": "/var/run"}}]`,
			wantErr: "empty target",
		},
		{
			name:    "NUL in target",
			val:     `[` + link(`/r\u0000un`, "/var/run") + `]`,
			wantErr: "target contains a NUL byte",
		},
		{
			name: "longest target",
			val:  `[` + link(strings.Repeat("x", 4095), "/l") + `]`,
			want: []FileOp{{Symlink: &Symlink{Target: strings.Repeat("x", 4095), Path: "/l"}}},
		},
		{
			name:    "target too long",
			val:     `[` + link(strings.Repeat("x", 4096), "/var/run") + `]`,
			wantErr: "target is too long",
		},
		{
			name:    "symlink at root",
			val:     `[` + link("x", "//") + `]`,
			wantErr: "path is the root directory",
		},
		{
			name:    "file at root",
			val:     `[{"file": {"fd": 3, "path": "/.", "mode": 1}}]`,
			wantErr: "path is the root directory",
		},
		{
			name:    "relative path",
			val:     `[{"chmod": {"path": "var/run", "mode": 448}}]`,
			wantErr: "is not absolute",
		},
		{
			name:    "empty path",
			val:     `[{"dir": {"mode": 1}}]`,
			wantErr: "is not absolute",
		},
		{
			name:    "dot-dot path",
			val:     `[` + link("x", "/l") + `, {"chmod": {"path": "/a/..", "mode": 1}}]`,
			wantErr: `entry 1: path "/a/.." has a ".." component`,
		},
		{
			name:    "NUL in path",
			val:     `[{"file": {"fd": 3, "path": "/a\u0000b", "mode": 1}}]`,
			wantErr: "path contains a NUL byte",
		},
		{
			name: "longest path",
			val:  `[{"file": {"fd": 3, "path": "/` + strings.Repeat("x", 4094) + `", "mode": 1}}]`,
			want: []FileOp{{File: &File{FD: 3, Path: "/" + strings.Repeat("x", 4094), Mode: mode(1)}}},
		},
		{
			name:    "path too long",
			val:     `[` + link("x", strings.Repeat("/", 4096)) + `]`,
			wantErr: "path is too long",
		},
		{
			name:    "no mode",
			val:     `[{"chmod": {"path": "/a"}}]`,
			wantErr: "no mode",
		},
		{
			name:    "null mode",
			val:     `[{"file": {"fd": 3, "path": "/a", "mode": null}}]`,
			wantErr: "no mode",
		},
		{
			name:    "mode too large",
			val:     `[{"file": {"fd": 3, "path": "/a", "mode": 4096}}]`,
			wantErr: "mode 010000 is above 07777",
		},
		{
			name:    "dir mode with set-group-ID",
			val:     `[{"dir": {"path": "/a", "mode": 1024}}]`,
			wantErr: "mode 02000 is above 01777",
		},
		{
			name:    "negative mode",
			val:     `[{"chmod": {"path": "/a", "mode": -1}}]`,
			wantErr: "cannot unmarshal",
		},
		{
			name:    "file without fd",
			val:     `[{"file": {"path": "/a", "mode": 1}}]`,
			wantErr: "fd 0 is not 3 or more",
		},
		{
			name:    "negative fd",
			val:     `[{"file": {"fd": -1, "path": "/a", "mode": 1}}]`,
			wantErr: "fd -1 is not 3 or more",
		},
		{
			name:    "fd overflows int32",
			val:     `[{"file": {"fd": 4294967299, "path": "/a", "mode": 1}}]`,
			wantErr: "cannot unmarshal",
		},
		{
			name:    "repeated fd",
			val:     `[{"file": {"fd": 3, "path": "/a", "mode": 1}}, ` + link("x", "/l") + `, {"file": {"fd": 3, "path": "/b", "mode": 1}}]`,
			wantErr: "entry 2: fd 3 is used by an earlier entry",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &specs.Spec{Annotations: map[string]string{AnnotationFileOps: tc.val}}
			got, err := FileOps(spec, fileOpsEnabled)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("FileOps() error = %v, want error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("FileOps() failed: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("FileOps() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestFileOpsOptIn(t *testing.T) {
	const val = `[{"chmod": {"path": "/a", "mode": 1}}]`
	disabled := &config.Config{FileOpsAnnotation: config.FileOpsAnnotationDisabled}
	for _, tc := range []struct {
		name    string
		spec    *specs.Spec
		conf    *config.Config
		wantLen int
		wantErr bool
	}{
		{name: "nil spec", conf: disabled},
		{name: "unset", spec: &specs.Spec{}, conf: disabled},
		{name: "disabled", spec: &specs.Spec{Annotations: map[string]string{AnnotationFileOps: val}}, conf: disabled, wantErr: true},
		{name: "disabled empty array", spec: &specs.Spec{Annotations: map[string]string{AnnotationFileOps: `[]`}}, conf: disabled, wantErr: true},
		{name: "nil conf", spec: &specs.Spec{Annotations: map[string]string{AnnotationFileOps: val}}, wantErr: true},
		{name: "enabled", spec: &specs.Spec{Annotations: map[string]string{AnnotationFileOps: val}}, conf: fileOpsEnabled, wantLen: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FileOps(tc.spec, tc.conf)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "--file-ops-annotation=enabled") {
					t.Fatalf("FileOps() error = %v, want error naming --file-ops-annotation=enabled", err)
				}
				return
			}
			if err != nil || len(got) != tc.wantLen {
				t.Fatalf("FileOps() = %+v, %v, want %d operations", got, err, tc.wantLen)
			}
		})
	}
}

func TestValidateSpecFileOps(t *testing.T) {
	const (
		file  = `[{"file": {"fd": 3, "path": "/x", "mode": 1}}]`
		other = `[{"dir": {"path": "/a", "mode": 1}}, {"symlink": {"target": "x", "path": "/a/l"}}, {"chmod": {"path": "/a", "mode": 1}}]`
	)
	rootSpec := func(annotations map[string]string) specs.Spec {
		return specs.Spec{
			Root:        &specs.Root{Path: "/"},
			Process:     &specs.Process{Args: []string{"/bin/true"}},
			Annotations: annotations,
		}
	}
	for _, tc := range []struct {
		name            string
		spec            specs.Spec
		conf            *config.Config
		noRootContainer bool
		wantErr         string
	}{
		{
			name:    "disabled",
			spec:    rootSpec(map[string]string{AnnotationFileOps: other}),
			conf:    &config.Config{},
			wantErr: "use --file-ops-annotation=enabled",
		},
		{
			name: "standalone root container",
			spec: rootSpec(map[string]string{AnnotationFileOps: file}),
			conf: fileOpsEnabled,
		},
		{
			name:    "invalid value",
			spec:    rootSpec(map[string]string{AnnotationFileOps: `[{"chmod": {"path": "var/run", "mode": 448}}]`}),
			conf:    fileOpsEnabled,
			wantErr: "is not absolute",
		},
		{
			name:            "no root container rejects files",
			spec:            specs.Spec{Annotations: map[string]string{AnnotationFileOps: file}},
			conf:            fileOpsEnabled,
			noRootContainer: true,
			wantErr:         "there is no root container",
		},
		{
			name:            "no root container accepts other operations",
			spec:            specs.Spec{Annotations: map[string]string{AnnotationFileOps: other}},
			conf:            fileOpsEnabled,
			noRootContainer: true,
		},
		{
			name: "CRI sandbox rejects files",
			spec: rootSpec(map[string]string{
				ContainerdContainerTypeAnnotation: ContainerdContainerTypeSandbox,
				AnnotationFileOps:                 file,
			}),
			conf:    fileOpsEnabled,
			wantErr: "only supported for a standalone root container",
		},
		{
			name: "CRI subcontainer rejects files",
			spec: rootSpec(map[string]string{
				ContainerdContainerTypeAnnotation: ContainerdContainerTypeContainer,
				ContainerdSandboxIDAnnotation:     "sb-1",
				AnnotationFileOps:                 file,
			}),
			conf:    fileOpsEnabled,
			wantErr: "only supported for a standalone root container",
		},
		{
			name: "CRI subcontainer accepts other operations",
			spec: rootSpec(map[string]string{
				ContainerdContainerTypeAnnotation: ContainerdContainerTypeContainer,
				ContainerdSandboxIDAnnotation:     "sb-1",
				AnnotationFileOps:                 other,
			}),
			conf: fileOpsEnabled,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSpec(&tc.spec, tc.conf, tc.noRootContainer)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateSpec() failed: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidateSpec() error = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestFileOpsFeatures(t *testing.T) {
	feat := Features()
	if _, ok := feat.Annotations[AnnotationFileOps]; !ok {
		t.Errorf("Features().Annotations missing %q", AnnotationFileOps)
	}
	if !slices.Contains(feat.PotentiallyUnsafeConfigAnnotations, AnnotationFileOps) {
		t.Errorf("Features().PotentiallyUnsafeConfigAnnotations missing %q", AnnotationFileOps)
	}
}
