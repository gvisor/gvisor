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

package container

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/sandbox"
	"gvisor.dev/gvisor/runsc/specutils"
)

func metacopyPattern(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((int(seed) + i*31) & 0xff)
	}
	return b
}

func metacopyConfig(t *testing.T, overlay2 string) *config.Config {
	t.Helper()
	conf := testutil.TestConfig(t)
	if err := conf.Overlay2.Set(overlay2); err != nil {
		t.Fatalf("Overlay2.Set(%q): %v", overlay2, err)
	}
	return conf
}

func startMetacopyContainer(t *testing.T, overlay2, tarAnnotation string) (*Container, *config.Config) {
	t.Helper()
	conf := metacopyConfig(t, overlay2)
	spec, _ := sleepSpecConf(t)
	spec.Root.Readonly = false
	// Keep only /etc tmpfs so testutil.TmpDir() stays on the root overlay lower layer.
	spec.Mounts = []specs.Mount{{Type: "tmpfs", Destination: "/etc"}}
	if tarAnnotation != "" {
		spec.Annotations[specutils.AnnotationRootfsUpperTar] = tarAnnotation
		conf.AllowRootfsTarAnnotation = true
	}
	return startContainer(t, conf, spec, setupBundle(t, conf, spec), nil), conf
}

type tarEntryWant struct {
	allowed  [][]byte // Each allowed byte payload; empty slice means 0-byte payload.
	mode     int64    // If non-zero, required mode & 07777.
	mtime    int64    // If non-zero, required ModTime.Unix().
	required bool
}

func validateMetacopyTar(r io.ReadSeeker, wants map[string]tarEntryWant) error {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return err
	}
	seen := make(map[string]bool, len(wants))
	for tr := tar.NewReader(r); ; {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		for _, k := range []string{"SCHILY.xattr.trusted.overlay.metacopy", "SCHILY.xattr.trusted.overlay.redirect", "GVISOR.fscheckpoint.lower_redirect"} {
			if _, ok := hdr.PAXRecords[k]; ok {
				return fmt.Errorf("tar entry %s unexpectedly carries %s", hdr.Name, k)
			}
		}
		w, ok := wants[hdr.Name]
		if !ok {
			continue
		}
		seen[hdr.Name] = true
		data, err := io.ReadAll(tr)
		if err != nil {
			return fmt.Errorf("reading %s: %w", hdr.Name, err)
		}
		matched := false
		for _, exp := range w.allowed {
			if hdr.Size == int64(len(exp)) && bytes.Equal(data, exp) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("tar entry %s invalid payload (size=%d len=%d)", hdr.Name, hdr.Size, len(data))
		}
		if w.mode != 0 && hdr.Mode&07777 != w.mode {
			return fmt.Errorf("tar entry %s mode=%#o want=%#o", hdr.Name, hdr.Mode&07777, w.mode)
		}
		if w.mtime != 0 && hdr.ModTime.Unix() != w.mtime {
			return fmt.Errorf("tar entry %s mtime=%d want=%d", hdr.Name, hdr.ModTime.Unix(), w.mtime)
		}
	}
	for name, w := range wants {
		if w.required && !seen[name] {
			return fmt.Errorf("missing required tar entry %s", name)
		}
	}
	return nil
}

func TestOverlayMetacopy(t *testing.T) {
	lowerDir := makeTempDir(t, "metacopy-")
	const (
		bigSize       = 2 << 20 // Larger than the 1 MiB upper tmpfs limit.
		smallSize     = 8 << 10
		numFDFiles    = 32
		numRaceFiles  = 16
		numPromoFiles = 8
	)
	oldTime := time.Unix(1000000, 0)
	pathOf := func(name string) string { return filepath.Join(lowerDir, name) }
	tarEntry := func(p string) string { return "./" + strings.TrimPrefix(p, "/") }
	fixtures := map[string][]byte{
		"big":       metacopyPattern(1, bigSize),
		"write":     metacopyPattern(2, smallSize),
		"trunc":     metacopyPattern(3, smallSize),
		"otrunc":    metacopyPattern(4, bigSize),
		"tar":       metacopyPattern(5, smallSize),
		"atime":     metacopyPattern(6, smallSize),
		"fsize":     metacopyPattern(7, 128<<10),
		"readpromo": metacopyPattern(8, bigSize),
		"link":      metacopyPattern(9, smallSize),
	}
	raceWants := map[string]tarEntryWant{
		tarEntry(pathOf("tar")): {allowed: [][]byte{fixtures["tar"]}, required: true},
	}
	for i := range numFDFiles {
		name := fmt.Sprintf("fd%02d", i)
		fixtures[name] = metacopyPattern(byte(i)+10, 4<<10)
		raceWants[tarEntry(pathOf(name))] = tarEntryWant{allowed: [][]byte{fixtures[name], nil}, required: true}
	}
	for i := range numRaceFiles {
		name := fmt.Sprintf("race%02d", i)
		fixtures[name] = metacopyPattern(byte(i)+50, 4<<10)
		raceWants[tarEntry(pathOf(name))] = tarEntryWant{allowed: [][]byte{fixtures[name]}}
	}
	for i := range numPromoFiles {
		name := fmt.Sprintf("promo%02d", i)
		fixtures[name] = metacopyPattern(byte(i)+80, 64<<10)
		raceWants[tarEntry(pathOf(name))] = tarEntryWant{allowed: [][]byte{fixtures[name]}, mode: 04750, mtime: oldTime.Unix(), required: true}
	}
	for name, data := range fixtures {
		if err := os.WriteFile(pathOf(name), data, 0644); err != nil {
			t.Fatalf("WriteFile(%s): %v", name, err)
		}
		if name == "atime" || name == "readpromo" || strings.HasPrefix(name, "promo") {
			if err := os.Chtimes(pathOf(name), oldTime, oldTime); err != nil {
				t.Fatalf("Chtimes(%s): %v", name, err)
			}
		}
	}

	cont, conf := startMetacopyContainer(t, "root:memory,size=1m,metacopy=on", "")
	run := func(c *Container, cfg *config.Config, script string) string {
		t.Helper()
		out, err := executeCombinedOutput(cfg, c, nil, "/bin/sh", "-e", "-c", script)
		if err != nil {
			t.Fatalf("command %q failed: %v\noutput: %s", script, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	checkBytes := func(c *Container, cfg *config.Config, p string, want []byte) {
		t.Helper()
		if got, err := executeCombinedOutput(cfg, c, nil, "/bin/cat", p); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("cat(%s): len=%d want=%d err=%v", p, len(got), len(want), err)
		}
	}

	// Metadata-only copy-up of 2 MiB file on 1 MiB upper + ENOSPC rollback.
	bigPath := pathOf("big")
	wantBig := fmt.Sprintf("1234 5678 640 %d %x", bigSize, sha256.Sum256(fixtures["big"]))
	checkBig := func(phase string) {
		t.Helper()
		if got := run(cont, conf, fmt.Sprintf("printf '%%s %%s' \"$(stat -c '%%u %%g %%a %%s' %q)\" \"$(sha256sum %q | cut -d' ' -f1)\"", bigPath, bigPath)); got != wantBig {
			t.Fatalf("big %s = %q, want %q", phase, got, wantBig)
		}
		if blocks, err := strconv.ParseInt(run(cont, conf, fmt.Sprintf("stat -c %%b %q", bigPath)), 10, 64); err != nil || blocks <= 0 {
			t.Fatalf("big %s blocks = %d (err=%v), want > 0", phase, blocks, err)
		}
	}
	run(cont, conf, fmt.Sprintf("chown 1234:5678 %q && chmod 0640 %q", bigPath, bigPath))
	checkBig("after chmod")
	if out, err := executeCombinedOutput(conf, cont, nil, "/bin/sh", "-c", fmt.Sprintf("dd if=/dev/zero of=%q bs=1 count=1 conv=notrunc 2>&1", bigPath)); err == nil || !strings.Contains(string(out), "No space left on device") {
		t.Fatalf("write-open of 2 MiB file got err=%v output=%q, want ENOSPC", err, out)
	}
	run(cont, conf, fmt.Sprintf("dd if=/dev/zero of=%q bs=1024 count=64 status=none", pathOf("after_enospc")))
	checkBig("after ENOSPC")

	// Write-open, truncate, O_TRUNC, hard link, and RLIMIT_FSIZE exemption on metacopy.
	writePath, truncPath, otruncPath, linkPath, fsizePath := pathOf("write"), pathOf("trunc"), pathOf("otrunc"), pathOf("link"), pathOf("fsize")
	run(cont, conf, fmt.Sprintf("chown 1001:1001 %q && printf 'WXYZ' | dd of=%q bs=1 conv=notrunc status=none", writePath, writePath))
	checkBytes(cont, conf, writePath, append([]byte("WXYZ"), fixtures["write"][4:]...))
	if lower, err := os.ReadFile(writePath); err != nil || !bytes.Equal(lower, fixtures["write"]) {
		t.Fatalf("lower file modified after write-open (err=%v)", err)
	}
	run(cont, conf, fmt.Sprintf("chown 1002:1002 %q && truncate -s 16 %q && chown 1003:1003 %q && printf 'short' > %q && chmod 0640 %q && ln %q %q",
		truncPath, truncPath, otruncPath, otruncPath, linkPath, linkPath, pathOf("link2")))
	checkBytes(cont, conf, truncPath, fixtures["trunc"][:16])
	checkBytes(cont, conf, otruncPath, []byte("short"))
	checkBytes(cont, conf, pathOf("link2"), fixtures["link"])
	run(cont, conf, fmt.Sprintf("ulimit -f 64 && chmod 0640 %q && exec 3>>%q && exec 3>&-", fsizePath, fsizePath))
	if got, want := run(cont, conf, fmt.Sprintf("sha256sum %q | cut -d' ' -f1", fsizePath)), fmt.Sprintf("%x", sha256.Sum256(fixtures["fsize"])); got != want {
		t.Fatalf("fsize sha256 = %q, want %q", got, want)
	}

	// Reading updates upper atime without changing mtime/ctime (both stat & fstat).
	atimePath := pathOf("atime")
	run(cont, conf, fmt.Sprintf("chown 1005:1005 %q", atimePath))
	statCmd := fmt.Sprintf("stat -c '%%X %%.9Y %%.9Z' %q", atimePath)
	t0 := run(cont, conf, statCmd)
	f0 := strings.Fields(t0)
	run(cont, conf, fmt.Sprintf("dd if=%q of=/dev/null bs=16 count=1 status=none", atimePath))
	t1 := run(cont, conf, statCmd)
	f1 := strings.Fields(t1)
	if atime1, err := strconv.ParseInt(f1[0], 10, 64); err != nil || atime1 <= oldTime.Unix() || f1[1] != f0[1] || f1[2] != f0[2] {
		t.Fatalf("after read = %q (err=%v), want atime>%d mtime/ctime=(%s,%s)", t1, err, oldTime.Unix(), f0[1], f0[2])
	}
	if got := run(cont, conf, fmt.Sprintf("stat -c '%%X %%.9Y %%.9Z' - < %q", atimePath)); got != t1 {
		t.Fatalf("fstat = %q, want %q", got, t1)
	}

	// Metacopy chmod must not leak lower host FDs.
	run(cont, conf, fmt.Sprintf("for f in %q/fd*; do stat \"$f\" >/dev/null; done", lowerDir))
	fdDir := fmt.Sprintf("/proc/%d/fd", cont.Sandbox.Pid.Load())
	beforeFDs, _ := os.ReadDir(fdDir)
	run(cont, conf, fmt.Sprintf("for f in %q/fd*; do chmod 0640 \"$f\"; done", lowerDir))
	afterFDs, _ := os.ReadDir(fdDir)
	if delta := len(afterFDs) - len(beforeFDs); delta >= numFDFiles/2 {
		t.Fatalf("metacopy chmod leaked lower host FDs: before=%d after=%d", len(beforeFDs), len(afterFDs))
	}

	// Tar export inlines lower data, survives concurrent chmod + O_TRUNC + promotion,
	// and restores independently of the lower layer.
	tarPath := pathOf("tar")
	run(cont, conf, fmt.Sprintf("chown 1004:1004 %q && for f in %q/promo*; do chmod 04750 \"$f\"; done", tarPath, lowerDir))
	tarFile, err := os.CreateTemp(testutil.TmpDir(), "metacopy-upper-*.tar")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tarFile.Close(); os.Remove(tarFile.Name()) })
	if err := cont.TarRootfsUpperLayer(tarFile); err != nil {
		t.Fatalf("TarRootfsUpperLayer: %v", err)
	}
	if err := validateMetacopyTar(tarFile, map[string]tarEntryWant{
		tarEntry(tarPath): {allowed: [][]byte{fixtures["tar"]}, required: true},
	}); err != nil {
		t.Fatalf("validateMetacopyTar(snapshot): %v", err)
	}

	raceTar, err := os.CreateTemp(testutil.TmpDir(), "metacopy-race-*.tar")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raceTar.Close(); os.Remove(raceTar.Name()) })
	var stop atomic.Bool
	var nTars atomic.Int64
	raceErr := make(chan error, 1)
	go func() {
		var err error
		for iter := 0; err == nil && (!stop.Load() || iter == 0); iter++ {
			if _, err = raceTar.Seek(0, io.SeekStart); err == nil {
				err = raceTar.Truncate(0)
			}
			if err == nil {
				err = cont.TarRootfsUpperLayer(raceTar)
			}
			if err == nil {
				err = validateMetacopyTar(raceTar, raceWants)
			}
			nTars.Add(1)
		}
		raceErr <- err
	}()
	run(cont, conf, fmt.Sprintf("for f in %q/race*; do chmod 0640 \"$f\"; done; for f in %q/fd*; do : > \"$f\"; done; for f in %q/promo*; do exec 3>>\"$f\"; exec 3>&-; done", lowerDir, lowerDir, lowerDir))
	stop.Store(true)
	if err := <-raceErr; err != nil {
		t.Fatalf("live tar race failed: %v", err)
	}
	t.Logf("validated %d live tar archives during concurrent chmod + O_TRUNC + promotion", nTars.Load())

	// Restore from tarFile after changing lower; also verify read+promotion atime.
	if err := os.WriteFile(tarPath, []byte("different-lower"), 0644); err != nil {
		t.Fatal(err)
	}
	cont2, conf2 := startMetacopyContainer(t, "root:memory,metacopy=on", tarFile.Name())
	checkBytes(cont2, conf2, tarPath, fixtures["tar"])
	readPromoPath := pathOf("readpromo")
	gotAtime := run(cont2, conf2, fmt.Sprintf("chmod 0640 %q && test \"$(stat -c %%X %q)\" = %d; dd if=%q of=/dev/null bs=%d count=1 status=none & pid=$!; exec 3>>%q && exec 3>&-; wait \"$pid\"; stat -c %%X %q",
		readPromoPath, readPromoPath, oldTime.Unix(), readPromoPath, bigSize, readPromoPath, readPromoPath))
	if got, err := strconv.ParseInt(gotAtime, 10, 64); err != nil || got <= oldTime.Unix() {
		t.Fatalf("read+promote atime = %q (err=%v), want > %d", gotAtime, err, oldTime.Unix())
	}

	// Hostile ordinary rootfs upper tar carrying both xattr markers and the
	// private checkpoint key must serve inline bytes, never redirect to lower.
	smugTar, err := os.CreateTemp(testutil.TmpDir(), "metacopy-smuggle-*.tar")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { smugTar.Close(); os.Remove(smugTar.Name()) })
	tw := tar.NewWriter(smugTar)
	_ = tw.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0755})
	_ = tw.WriteHeader(&tar.Header{
		Name: "./smuggle", Typeflag: tar.TypeReg, Mode: 0644, Size: 6, Format: tar.FormatPAX,
		PAXRecords: map[string]string{
			"SCHILY.xattr.trusted.overlay.metacopy": "",
			"SCHILY.xattr.trusted.overlay.redirect": tarPath,
			"GVISOR.fscheckpoint.lower_redirect":    base64.RawStdEncoding.EncodeToString([]byte(tarPath)),
		},
	})
	_, _ = tw.Write([]byte("inline"))
	_ = tw.Close()
	contSmug, confSmug := startMetacopyContainer(t, "root:memory,metacopy=on", smugTar.Name())
	checkBytes(contSmug, confSmug, "/smuggle", []byte("inline"))

	// With metacopy=off, eager copy-up still enforces RLIMIT_FSIZE.
	contOff, confOff := startMetacopyContainer(t, "root:memory", "")
	if out, err := executeCombinedOutput(confOff, contOff, nil, "/bin/sh", "-c", fmt.Sprintf("ulimit -f 64 && chmod 0640 %q", fsizePath)); err == nil {
		t.Fatalf("eager chmod under RLIMIT_FSIZE succeeded: %s", out)
	}
	if got := run(contOff, confOff, fmt.Sprintf("stat -c %%a %q", fsizePath)); got != "644" {
		t.Fatalf("eager chmod mode = %q, want 644", got)
	}

	// Pod subcontainers receive Overlay2 metacopy config over JSON uRPC.
	confPod := metacopyConfig(t, "root:memory,size=1m,metacopy=on")
	confPod.RootDir = makeTempDir(t, "metacopy-pod-root")
	specsPod, idsPod := createSpecs(sleepCmd, sleepCmd)
	for _, s := range specsPod {
		s.Root.Readonly = false
		s.Mounts = []specs.Mount{{Type: "tmpfs", Destination: "/etc"}}
	}
	contsPod, cleanupPod, err := startContainers(confPod, specsPod, idsPod)
	if err != nil {
		t.Fatalf("startContainers(pod): %v", err)
	}
	t.Cleanup(cleanupPod)
	run(contsPod[1], confPod, fmt.Sprintf("chmod 0640 %q", bigPath))
}

func TestOverlayMetacopyFSCheckpointRestore(t *testing.T) {
	newSpec := func() *specs.Spec {
		spec := testutil.NewSpecWithArgs("sleep", "1000")
		spec.Root.Path = makeTempDir(t, "metacopy-fscheckpoint-root")
		spec.Root.Readonly = false
		if err := os.WriteFile(filepath.Join(spec.Root.Path, "foo"), []byte("abcdefgh"), 0644); err != nil {
			t.Fatalf("WriteFile(foo): %v", err)
		}
		for _, dir := range []string{"/bin", "/lib", "/lib64", "/usr"} {
			if _, err := os.Stat(dir); err == nil {
				spec.Mounts = append(spec.Mounts, specs.Mount{Type: "bind", Source: dir, Destination: dir, Options: []string{"rbind", "ro"}})
			}
		}
		return spec
	}

	confOn := metacopyConfig(t, "root:self,metacopy=on")
	spec1 := newSpec()
	cont1 := startContainer(t, confOn, spec1, setupBundle(t, confOn, spec1), nil)
	if out, err := executeCombinedOutput(confOn, cont1, nil, "/bin/sh", "-e", "-c", "chmod 0640 /foo && dd if=/dev/urandom of=/data bs=65536 count=16 status=none"); err != nil {
		t.Fatalf("chmod /foo + write /data: %v\noutput: %s", err, out)
	}
	imageDir := makeTempDir(t, "metacopy-fscheckpoint-img")
	if err := cont1.FSSave(confOn, imageDir, sandbox.FSSaveOpts{Paths: []string{"/"}}); err != nil {
		t.Fatalf("FSSave: %v", err)
	}
	if st, err := os.Stat(filepath.Join(imageDir, "pages.img")); err != nil || st.Size() == 0 {
		t.Fatalf("expected non-empty pages.img, got st=%v err=%v", st, err)
	}

	// Restoring with metacopy=on preserves metadata and reads lower data.
	spec2 := newSpec()
	cont2 := startContainer(t, confOn, spec2, setupBundle(t, confOn, spec2), func(args *Args) { args.FSRestoreImagePaths = []string{imageDir} })
	if out, err := executeCombinedOutput(confOn, cont2, nil, "/bin/sh", "-e", "-c", `printf '%s %s' "$(cat /foo)" "$(stat -c %a /foo)"`); err != nil || string(out) != "abcdefgh 640" {
		t.Fatalf("restored /foo got %q (err=%v), want %q", out, err, "abcdefgh 640")
	}

	// Restoring with metacopy=off rejects the checkpoint before page loading.
	confOff := metacopyConfig(t, "root:self")
	spec3 := newSpec()
	cont3, err := New(confOff, Args{ID: testutil.RandomContainerID(), Spec: spec3, BundleDir: setupBundle(t, confOff, spec3), FSRestoreImagePaths: []string{imageDir}})
	if err == nil {
		defer cont3.Destroy()
		err = cont3.Start(confOff)
	}
	if err == nil || !strings.Contains(err.Error(), "metacopy=on") {
		t.Fatalf("restore with metacopy=off got err=%v, want error mentioning metacopy=on", err)
	}
}
