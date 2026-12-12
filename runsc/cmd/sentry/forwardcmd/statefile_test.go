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

package forwardcmd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/subcommands"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/state/wire"
	"gvisor.dev/gvisor/pkg/test/capabilitytest"
	"gvisor.dev/gvisor/runsc/flag"
)

func TestCheckStickyDirOwnership(t *testing.T) {
	stickyWorld := &unix.Stat_t{Mode: unix.S_IFDIR | unix.S_ISVTX | 0777, Uid: 0}
	stickyNotWorld := &unix.Stat_t{Mode: unix.S_IFDIR | unix.S_ISVTX | 0775, Uid: 0}
	nonStickyWorld := &unix.Stat_t{Mode: unix.S_IFDIR | 0777, Uid: 0}

	if err := checkStickyDirOwnership(stickyWorld, 1000, 0); !errors.Is(err, unix.EACCES) {
		t.Errorf("root following uid=1000 entry in root-owned 1777 dir: got %v, want EACCES", err)
	}
	if err := checkStickyDirOwnership(stickyWorld, 1000, 2000); !errors.Is(err, unix.EACCES) {
		t.Errorf("uid=2000 following uid=1000 entry in root-owned 1777 dir: got %v, want EACCES", err)
	}
	if err := checkStickyDirOwnership(stickyWorld, 1000, 1000); err != nil {
		t.Errorf("owner following own entry in 1777 dir: got %v, want nil", err)
	}
	if err := checkStickyDirOwnership(stickyWorld, 0, 1000); err != nil {
		t.Errorf("following dir-owner entry in 1777 dir: got %v, want nil", err)
	}
	if err := checkStickyDirOwnership(stickyNotWorld, 1000, 0); err != nil {
		t.Errorf("following entry in non-world-writable sticky dir: got %v, want nil", err)
	}
	if err := checkStickyDirOwnership(nonStickyWorld, 1000, 0); err != nil {
		t.Errorf("following entry in non-sticky dir: got %v, want nil", err)
	}
}

func TestSplitParentAndBase(t *testing.T) {
	for _, tc := range []struct {
		in            string
		wantParent    string
		wantBase      string
		wantHasParent bool
		wantTrailing  bool
	}{
		{in: "file.txt", wantParent: "", wantBase: "file.txt", wantHasParent: false, wantTrailing: false},
		{in: "/file.txt", wantParent: "/", wantBase: "file.txt", wantHasParent: true, wantTrailing: false},
		{in: "link/../checkpoint", wantParent: "link/..", wantBase: "checkpoint", wantHasParent: true, wantTrailing: false},
		{in: "../checkpoint", wantParent: "..", wantBase: "checkpoint", wantHasParent: true, wantTrailing: false},
		{in: "dir/", wantParent: "", wantBase: "", wantHasParent: false, wantTrailing: true},
		{in: "/", wantParent: "", wantBase: "", wantHasParent: false, wantTrailing: true},
	} {
		parent, base, hasParent, trailing := splitParentAndBase(tc.in)
		if parent != tc.wantParent || base != tc.wantBase || hasParent != tc.wantHasParent || trailing != tc.wantTrailing {
			t.Errorf("splitParentAndBase(%q) = (%q, %q, %v, %v), want (%q, %q, %v, %v)",
				tc.in, parent, base, hasParent, trailing,
				tc.wantParent, tc.wantBase, tc.wantHasParent, tc.wantTrailing)
		}
	}
}

func TestWriteOutputFileSymlinkDotDotTraversal(t *testing.T) {
	root := t.TempDir()
	workDir := filepath.Join(root, "work")
	otherChild := filepath.Join(root, "other", "child")
	if err := os.MkdirAll(workDir, 0755); err != nil {
		t.Fatalf("MkdirAll(workDir): %v", err)
	}
	if err := os.MkdirAll(otherChild, 0755); err != nil {
		t.Fatalf("MkdirAll(otherChild): %v", err)
	}
	// work/link -> ../other/child, so work/link/../checkpoint resolves in the
	// kernel to root/other/checkpoint, NOT work/checkpoint.
	if err := os.Symlink(filepath.Join("..", "other", "child"), filepath.Join(workDir, "link")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	inputPath := filepath.Join(workDir, "checkpoint")
	wantInput := []byte("original-input-checkpoint")
	if err := os.WriteFile(inputPath, wantInput, 0644); err != nil {
		t.Fatalf("WriteFile(input): %v", err)
	}
	inFile, err := os.Open(inputPath)
	if err != nil {
		t.Fatalf("Open(input): %v", err)
	}
	defer inFile.Close()
	var inStat unix.Stat_t
	if err := unix.Fstat(int(inFile.Fd()), &inStat); err != nil {
		t.Fatalf("Fstat(input): %v", err)
	}

	outExpr := filepath.Join(workDir, "link") + "/../checkpoint"
	if err := writeOutputFile(outExpr, &inStat, func(f *os.File) error {
		_, werr := f.WriteString("decoded-output\n")
		return werr
	}); err != nil {
		t.Fatalf("writeOutputFile(%q) failed: %v", outExpr, err)
	}

	gotInput, err := os.ReadFile(inputPath)
	if err != nil {
		t.Fatalf("ReadFile(input): %v", err)
	}
	if string(gotInput) != string(wantInput) {
		t.Errorf("input file %s was clobbered: got %q, want %q", inputPath, gotInput, wantInput)
	}

	resolvedOut := filepath.Join(root, "other", "checkpoint")
	gotOut, err := os.ReadFile(resolvedOut)
	if err != nil {
		t.Fatalf("ReadFile(resolvedOut): %v", err)
	}
	if string(gotOut) != "decoded-output\n" {
		t.Errorf("resolved output %s = %q, want %q", resolvedOut, gotOut, "decoded-output\n")
	}
}

func TestStatefileOutputPermissions(t *testing.T) {
	capabilitytest.DropEffective(t, unix.CAP_DAC_OVERRIDE)
	capabilitytest.DropEffective(t, unix.CAP_DAC_READ_SEARCH)

	root := t.TempDir()
	imgPath := filepath.Join(root, "meta.img")
	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatalf("Create(imgPath): %v", err)
	}
	w, err := statefile.NewWriter(f, nil, map[string]string{"k": "v"})
	if err != nil {
		f.Close()
		t.Fatalf("NewWriter: %v", err)
	}
	if _, err := w.Write([]byte("unused")); err != nil {
		w.Close()
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	runStatefile := func(args ...string) subcommands.ExitStatus {
		var cmd Statefile
		fs := flag.NewFlagSet("statefile", flag.ContinueOnError)
		cmd.SetFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatalf("fs.Parse(%v): %v", args, err)
		}
		return cmd.Execute(t.Context(), fs)
	}

	readonlyPath := filepath.Join(root, "readonly.txt")
	const wantReadonly = "immutable-to-owner"
	if err := os.WriteFile(readonlyPath, []byte(wantReadonly), 0444); err != nil {
		t.Fatalf("WriteFile(%s): %v", readonlyPath, err)
	}
	if status := runStatefile("-get=k", "-output="+readonlyPath, imgPath); status != subcommands.ExitFailure {
		t.Errorf("Statefile.Execute with 0444 output = %v, want ExitFailure", status)
	}
	if got, err := os.ReadFile(readonlyPath); err != nil {
		t.Fatalf("ReadFile(%s): %v", readonlyPath, err)
	} else if string(got) != wantReadonly {
		t.Errorf("ReadFile(%s) = %q, want %q", readonlyPath, got, wantReadonly)
	}

	wxDir := filepath.Join(root, "wx_only")
	if err := os.Mkdir(wxDir, 0700); err != nil {
		t.Fatalf("Mkdir(wxDir): %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(wxDir, 0700) })
	if err := os.Chmod(wxDir, 0300); err != nil {
		t.Fatalf("Chmod(wxDir, 0300): %v", err)
	}

	if _, err := os.ReadDir(wxDir); !errors.Is(err, unix.EACCES) {
		t.Fatalf("ReadDir(%s): got %v, want EACCES", wxDir, err)
	}

	wxOut := filepath.Join(wxDir, "out.txt")
	if status := runStatefile("-get=k", "-output="+wxOut, imgPath); status != subcommands.ExitSuccess {
		t.Errorf("Statefile.Execute in 0300 dir = %v, want ExitSuccess", status)
	} else if got, err := os.ReadFile(wxOut); err != nil {
		t.Fatalf("ReadFile(%s): %v", wxOut, err)
	} else if string(got) != "v\n" {
		t.Errorf("ReadFile(%s) = %q, want %q", wxOut, got, "v\n")
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(wxDir); err != nil {
		t.Fatalf("Chdir(wxDir): %v", err)
	}
	defer func() { _ = os.Chdir(origWD) }()
	if status := runStatefile("-get=k", "-output=cwd_out.txt", imgPath); status != subcommands.ExitSuccess {
		t.Errorf("Statefile.Execute in 0300 cwd = %v, want ExitSuccess", status)
	} else if got, err := os.ReadFile(filepath.Join(wxDir, "cwd_out.txt")); err != nil {
		t.Fatalf("ReadFile(cwd_out.txt): %v", err)
	} else if string(got) != "v\n" {
		t.Errorf("ReadFile(cwd_out.txt) = %q, want %q", got, "v\n")
	}
	if err := os.Chdir(origWD); err != nil {
		t.Fatalf("Chdir(origWD): %v", err)
	}

	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatalf("Mkdir(realDir): %v", err)
	}
	xDir := filepath.Join(root, "x_only")
	if err := os.Mkdir(xDir, 0700); err != nil {
		t.Fatalf("Mkdir(xDir): %v", err)
	}
	linkPath := filepath.Join(xDir, "outlink")
	targetPath := filepath.Join(realDir, "linked.txt")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(xDir, 0700) })
	if err := os.Chmod(xDir, 0100); err != nil {
		t.Fatalf("Chmod(xDir, 0100): %v", err)
	}

	if status := runStatefile("-get=k", "-output="+linkPath, imgPath); status != subcommands.ExitSuccess {
		t.Errorf("Statefile.Execute through 0100 dir symlink = %v, want ExitSuccess", status)
	} else if got, err := os.ReadFile(targetPath); err != nil {
		t.Fatalf("ReadFile(%s): %v", targetPath, err)
	} else if string(got) != "v\n" {
		t.Errorf("ReadFile(%s) = %q, want %q", targetPath, got, "v\n")
	}
}

func writeCheckpointMainMemoryFile(t *testing.T, dst io.Writer) {
	t.Helper()
	metadata := []byte{8, 1}
	var size [8]byte
	binary.LittleEndian.PutUint64(size[:], uint64(len(metadata)))
	if _, err := dst.Write(size[:]); err != nil {
		t.Fatalf("Write main memory-file metadata length: %v", err)
	}
	if _, err := dst.Write(metadata); err != nil {
		t.Fatalf("Write main memory-file metadata: %v", err)
	}
}

func writeCheckpointPrivateOwners(t *testing.T, dst io.Writer) {
	t.Helper()
	mw := wire.Writer{Writer: dst}
	if err := state.WriteHeader(&mw, 1, true); err != nil {
		t.Fatalf("Write private owners header: %v", err)
	}
	wire.Save(&mw, &wire.Type{Name: "pkg/sentry/kernel.privateMemoryFileMetadata", Fields: []string{"owners"}})
	owners := wire.Struct{TypeID: 1}
	owners.Alloc(1)
	*owners.Field(0) = wire.Nil{}
	wire.Save(&mw, wire.Uint(1))
	wire.Save(&mw, &owners)
}

func TestStatefileCheckpointWithoutCPUFeatures(t *testing.T) {
	const key = "checkpoint-integrity-test"
	metadata := statefile.CompressionLevelFlateBestSpeed.ToMetadata()
	metadata["container_count"] = "1"
	metadata["container_specs"] = "{}"
	metadata["runsc_version"] = "test"

	var image bytes.Buffer
	w, err := statefile.NewWriter(&image, []byte(key), metadata)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	ww := wire.Writer{Writer: w}
	for _, value := range []wire.String{"cpu-feature-state", "kernel-state"} {
		if err := state.WriteHeader(&ww, 1, true); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		wire.Save(&ww, wire.Uint(1))
		wire.Save(&ww, &value)
	}
	var memory bytes.Buffer
	writeCheckpointMainMemoryFile(t, &memory)
	writeCheckpointPrivateOwners(t, &memory)
	if _, err := w.Write(memory.Bytes()); err != nil {
		t.Fatalf("Write memory-file section: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	dir := t.TempDir()
	imgPath := filepath.Join(dir, "checkpoint.img")
	if err := os.WriteFile(imgPath, image.Bytes(), 0600); err != nil {
		t.Fatalf("WriteFile(checkpoint): %v", err)
	}
	data := image.Bytes()
	data[len(data)-1] ^= 1
	badPath := filepath.Join(dir, "bad-integrity.img")
	if err := os.WriteFile(badPath, data, 0600); err != nil {
		t.Fatalf("WriteFile(bad-integrity): %v", err)
	}

	wantSummary := fmt.Sprintf("(%d bytes memory-file data)", memory.Len())
	for _, mode := range []string{"text", "html"} {
		t.Run(mode, func(t *testing.T) {
			run := func(img, out string) subcommands.ExitStatus {
				t.Helper()
				cmd := Statefile{ValidateMemoryFileTail: kernel.ValidateInlineMemoryFiles}
				fs := flag.NewFlagSet("statefile", flag.ContinueOnError)
				cmd.SetFlags(fs)
				args := []string{"-key=" + key, "-output=" + out}
				if mode == "html" {
					args = append(args, "-html")
				}
				if err := fs.Parse(append(args, img)); err != nil {
					t.Fatalf("Parse: %v", err)
				}
				return cmd.Execute(t.Context(), fs)
			}

			out := filepath.Join(dir, mode)
			if status := run(imgPath, out); status != subcommands.ExitSuccess {
				t.Fatalf("statefile exit = %v, want success", status)
			}
			dump, err := os.ReadFile(out)
			if err != nil {
				t.Fatalf("ReadFile(dump): %v", err)
			}
			if !strings.Contains(string(dump), wantSummary) {
				t.Errorf("statefile output missing %q:\n%s", wantSummary, dump)
			}

			badOut := filepath.Join(dir, "bad-"+mode)
			if status := run(badPath, badOut); status != subcommands.ExitFailure {
				t.Errorf("statefile exit with corrupted integrity tag = %v, want failure", status)
			}
			if _, err := os.Stat(badOut); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("statefile with corrupted integrity tag published output: stat error %v", err)
			}
		})
	}
}

func TestStatefileCheckpointRequiresGraphRoots(t *testing.T) {
	for _, tc := range []struct {
		name string
		ids  []wire.Uint
	}{
		{"empty-graphs", nil},
		{"missing-root-id", []wire.Uint{2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stream bytes.Buffer
			w := wire.Writer{Writer: &stream}
			for range 2 {
				if err := state.WriteHeader(&w, uint64(len(tc.ids)), true); err != nil {
					t.Fatal(err)
				}
				for _, id := range tc.ids {
					wire.Save(&w, id)
					wire.Save(&w, wire.Nil{})
				}
			}
			writeCheckpointMainMemoryFile(t, &stream)
			writeCheckpointPrivateOwners(t, &stream)
			cmd := Statefile{ValidateMemoryFileTail: kernel.ValidateInlineMemoryFiles}
			if err := cmd.printCheckpoint(t.Context(), io.Discard, &stream); err == nil {
				t.Fatal("accepted checkpoint graphs without roots")
			}
		})
	}
}

func TestStatefileCheckpointFraming(t *testing.T) {
	truncatedObject := func(t *testing.T, dst io.Writer) {
		t.Helper()
		if err := state.WriteHeader(&wire.Writer{Writer: dst}, 1, true); err != nil {
			t.Fatalf("WriteHeader of incomplete object: %v", err)
		}
	}
	for _, tc := range []struct {
		name, count, specs string
		graphs             int
		tail               func(*testing.T, io.Writer)
		want               string
	}{
		{name: "truncated-inline", count: "1", specs: "{}", graphs: 2, tail: truncatedObject},
		{name: "missing-private-owners", count: "1", specs: "{}", graphs: 2, tail: writeCheckpointMainMemoryFile},
		{name: "owner-graph-without-root", count: "1", specs: "{}", graphs: 2, tail: func(t *testing.T, dst io.Writer) {
			t.Helper()
			writeCheckpointMainMemoryFile(t, dst)
			if err := state.WriteHeader(&wire.Writer{Writer: dst}, 0, true); err != nil {
				t.Fatalf("Write empty graph header: %v", err)
			}
		}},
		{name: "trailing-data", count: "1", specs: "{}", graphs: 2, tail: func(t *testing.T, dst io.Writer) {
			t.Helper()
			writeCheckpointMainMemoryFile(t, dst)
			writeCheckpointPrivateOwners(t, dst)
			if _, err := io.WriteString(dst, "x"); err != nil {
				t.Fatalf("Write trailing byte: %v", err)
			}
		}},
		{name: "no-inline-tail", count: "1", specs: "{}", graphs: 2, want: "(0 bytes inline memory-file data; pages and metadata are in separate files, or the state file is truncated)"},
		{name: "invalid-count", count: "0", specs: "{}", graphs: 1, want: "generic-state"},
		{name: "invalid-specs", count: "1", specs: "not JSON", graphs: 1, want: "generic-state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			img := filepath.Join(dir, "state.img")
			f, err := os.Create(img)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			metadata := statefile.CompressionLevelNone.ToMetadata()
			metadata["container_count"] = tc.count
			metadata["container_specs"] = tc.specs
			metadata["runsc_version"] = "other-binary"
			w, err := statefile.NewWriter(f, nil, metadata)
			if err != nil {
				f.Close()
				t.Fatalf("NewWriter: %v", err)
			}
			ww := wire.Writer{Writer: w}
			value := wire.String("generic-state")
			for range tc.graphs {
				if err := state.WriteHeader(&ww, 1, true); err != nil {
					t.Fatalf("WriteHeader: %v", err)
				}
				wire.Save(&ww, wire.Uint(1))
				wire.Save(&ww, &value)
			}
			if tc.tail != nil {
				tc.tail(t, w)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			for _, mode := range []string{"text", "html"} {
				t.Run(mode, func(t *testing.T) {
					cmd := Statefile{ValidateMemoryFileTail: kernel.ValidateInlineMemoryFiles}
					fs := flag.NewFlagSet("statefile", flag.ContinueOnError)
					cmd.SetFlags(fs)
					out := filepath.Join(dir, mode)
					if err := fs.Parse([]string{"-html=" + fmt.Sprint(mode == "html"), "-output=" + out, img}); err != nil {
						t.Fatalf("Parse: %v", err)
					}
					status := cmd.Execute(t.Context(), fs)
					if tc.want == "" {
						if status != subcommands.ExitFailure {
							t.Errorf("statefile exit = %v, want failure", status)
						}
						if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
							t.Errorf("failed dump published output: stat error %v", err)
						}
						return
					}
					if status != subcommands.ExitSuccess {
						t.Fatalf("statefile exit = %v, want success", status)
					}
					got, err := os.ReadFile(out)
					if err != nil {
						t.Fatalf("ReadFile(dump): %v", err)
					}
					if !strings.Contains(string(got), tc.want) {
						t.Errorf("statefile output = %q, want %q", got, tc.want)
					}
					if tc.graphs == 1 && strings.Contains(string(got), "memory-file data") {
						t.Errorf("generic statefile output includes a memory-file summary: %q", got)
					}
				})
			}
		})
	}
}
