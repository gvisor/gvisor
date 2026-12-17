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

package state

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/state/statefile"
)

func TestRejectVA48CheckpointOnVA52(t *testing.T) {
	const child = "GVISOR_TEST_VA48_CHECKPOINT"
	if os.Getenv(child) != "1" {
		cmd := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.run=^TestRejectVA48CheckpointOnVA52$")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("checking VA48 restore: %v\n%s", err, out)
		}
		return
	}
	defer hostarch.SetPageShiftForTesting(14)()
	arch.ConfigureAddressSpace(1 << 48)
	metadata := statefile.CompressionLevelNone.ToMetadata()
	metadata["guest_page_size"] = "16384"
	metadata["guest_mmap_layout"] = mmapLayoutKey(1 << 48)
	if err := CheckRestoreMetadata(metadata, 1<<48); err != nil {
		t.Fatalf("compatible VA48 checkpoint rejected: %v", err)
	}
	var buf bytes.Buffer
	w, err := statefile.NewWriter(&buf, nil, metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	arch.ConfigureAddressSpace(1 << 52)
	for _, maxAddr := range []hostarch.Addr{1 << 48, 1 << 52} {
		if err := CheckRestoreMetadata(metadata, maxAddr); err == nil || !strings.Contains(err.Error(), "mmap layout") {
			t.Errorf("preflight on VA52 with limit %#x = %v, want layout error", maxAddr, err)
		}
		r, _, err := NewStatefileReader(io.NopCloser(bytes.NewReader(buf.Bytes())), nil, maxAddr)
		if r != nil {
			r.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "mmap layout") || previousMetadata != nil {
			t.Errorf("restore on VA52 with limit %#x = %v, want rejection before importing metadata", maxAddr, err)
		}
	}

	metadata[metadataMmapLayout] = mmapLayoutKey(1 << 52)
	arch.ConfigureAddressSpace(1 << 47)
	if err := CheckRestoreMetadata(metadata, 1<<47); err == nil || !strings.Contains(err.Error(), "mmap layout") {
		t.Errorf("VA52 checkpoint on VA47 = %v, want rejection despite matching default windows", err)
	}
}
