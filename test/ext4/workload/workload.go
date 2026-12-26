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

// Binary workload executes portable ext4test Op traces, directory snapshots,
// and continuous fsync crash-writer workloads inside a Linux mount or runsc
// container.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/ext4/ext4test"
)

var (
	mode        = flag.String("mode", "exec", "mode: exec | exec-dag | snapshot | crash-writer | noop")
	dir         = flag.String("dir", "", "target mounted filesystem directory")
	opsPath     = flag.String("ops", "", "JSON input path containing []ext4test.Op")
	outPath     = flag.String("out", "", "JSON output path for ExecResult or TreeSnapshot")
	markersPath = flag.String("markers", "", "host-visible log file recording durable fsync markers")
	maxMarkers  = flag.Int("max-markers", 500, "maximum markers in crash-writer mode before exiting")
)

func main() {
	flag.Parse()
	if *mode == "noop" {
		return
	}
	if *dir == "" {
		fatalf("--dir is required")
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		fatalf("mkdir %s: %v", *dir, err)
	}

	switch *mode {
	case "exec":
		runExec()
	case "exec-dag":
		runExecDAG()
	case "snapshot":
		runSnapshot()
	case "crash-writer":
		runCrashWriter()
	default:
		fatalf("unknown --mode %q", *mode)
	}
}

func runExecDAG() {
	if *opsPath == "" || *outPath == "" {
		fatalf("exec-dag mode requires --ops and --out")
	}
	raw, err := os.ReadFile(*opsPath)
	if err != nil {
		fatalf("read dag %s: %v", *opsPath, err)
	}
	var dag ext4test.OpDAG
	if err := json.Unmarshal(raw, &dag); err != nil {
		fatalf("unmarshal dag: %v", err)
	}
	res, err := ext4test.ExecDAGOnDir(*dir, dag)
	if err != nil {
		fatalf("ExecDAGOnDir: %v", err)
	}
	writeJSON(*outPath, res)
}

func runExec() {
	if *opsPath == "" || *outPath == "" {
		fatalf("exec mode requires --ops and --out")
	}
	raw, err := os.ReadFile(*opsPath)
	if err != nil {
		fatalf("read ops %s: %v", *opsPath, err)
	}
	var ops []ext4test.Op
	if err := json.Unmarshal(raw, &ops); err != nil {
		fatalf("unmarshal ops: %v", err)
	}
	res, err := ext4test.ExecOpsOnDir(*dir, ops)
	if err != nil {
		fatalf("ExecOpsOnDir: %v", err)
	}
	writeJSON(*outPath, res)
}

func runSnapshot() {
	if *outPath == "" {
		fatalf("snapshot mode requires --out")
	}
	snap, err := ext4test.SnapshotDir(*dir)
	if err != nil {
		fatalf("SnapshotDir: %v", err)
	}
	writeJSON(*outPath, snap)
}

// runCrashWriter continuously writes durable fsync-ed marker files plus
// un-fsynced churn so an external SIGKILL leaves a dirty JBD2 journal where
// every marker recorded in --markers must survive Linux kernel recovery.
func runCrashWriter() {
	if *markersPath == "" {
		fatalf("crash-writer mode requires --markers")
	}
	mf, err := os.OpenFile(*markersPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		fatalf("open markers %s: %v", *markersPath, err)
	}
	defer mf.Close()

	for i := 0; i < *maxMarkers; i++ {
		name := fmt.Sprintf("marker_%06d.txt", i)
		payload := fmt.Sprintf("durable-ext4-marker-%06d-%d\n", i, i*31337)
		tmpPath := filepath.Join(*dir, name+".tmp")
		dstPath := filepath.Join(*dir, name)

		if err := writeAndFsyncFile(tmpPath, []byte(payload)); err != nil {
			fatalf("write marker %d: %v", i, err)
		}
		if err := unix.Rename(tmpPath, dstPath); err != nil {
			fatalf("rename marker %d: %v", i, err)
		}
		if err := fsyncDir(*dir); err != nil {
			fatalf("fsync dir %d: %v", i, err)
		}

		// Record durability ONLY after file + directory fsync succeeded.
		sum := sha256.Sum256([]byte(payload))
		line := fmt.Sprintf("%s %s\n", name, hex.EncodeToString(sum[:]))
		if _, err := mf.WriteString(line); err != nil {
			fatalf("write marker log %d: %v", i, err)
		}
		if err := mf.Sync(); err != nil {
			fatalf("sync marker log %d: %v", i, err)
		}

		// Emit un-fsynced background churn so SIGKILL catches live JBD2 activity.
		churnPath := filepath.Join(*dir, fmt.Sprintf("churn_%02d.tmp", i%4))
		_ = os.WriteFile(churnPath, []byte(payload), 0o644)
		time.Sleep(10 * time.Millisecond)
	}
}

func writeAndFsyncFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func fsyncDir(dirPath string) error {
	fd, err := unix.Open(dirPath, unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	err = unix.Fsync(fd)
	_ = unix.Close(fd)
	return err
}

func writeJSON(path string, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fatalf("marshal json: %v", err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		fatalf("write %s: %v", path, err)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "ext4-workload: "+format+"\n", args...)
	os.Exit(1)
}
