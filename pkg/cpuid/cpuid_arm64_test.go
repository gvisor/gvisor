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

//go:build arm64
// +build arm64

package cpuid

import (
	"bytes"
	"strings"
	"testing"
)

// cpuInfoFeatures returns the names on the Features line written by
// WriteCPUInfoTo for a feature set with the given host HWCAP words.
func cpuInfoFeatures(t *testing.T, hwCap1, hwCap2 uint64) string {
	t.Helper()
	fs := FeatureSet{hwCap: hwCap{hwCap1: hwCap1, hwCap2: hwCap2}}
	var buf bytes.Buffer
	fs.WriteCPUInfoTo(0, 1, fs.CPUFreqMHz(), &buf)
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(line, "Features") {
			_, names, ok := strings.Cut(line, ":")
			if !ok {
				t.Fatalf("Features line %q has no colon", line)
			}
			return strings.TrimSpace(names)
		}
	}
	t.Fatalf("no Features line in cpuinfo:\n%s", buf.String())
	return ""
}

// TestCPUInfoFeaturesMatchAllowedHWCap checks that /proc/cpuinfo lists exactly
// the bits that apps receive in AT_HWCAP and AT_HWCAP2, in bit order.
func TestCPUInfoFeaturesMatchAllowedHWCap(t *testing.T) {
	for _, tc := range []struct {
		name           string
		hwCap1, hwCap2 uint64
		want           string
	}{
		{
			name: "none",
		},
		{
			name:   "all host bits",
			hwCap1: ^uint64(0),
			hwCap2: ^uint64(0),
			want: "fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp " +
				"asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm " +
				"dit uscat ilrcpc flagm dcpodp flagm2 frint i8mm bf16 dgh",
		},
		{
			// cpuid, sve, ssbs, sb, paca and pacg are never given to apps.
			name:   "hidden bits only",
			hwCap1: HWCAP_CPUID | HWCAP_SVE | HWCAP_SSBS | HWCAP_SB | HWCAP_PACA | HWCAP_PACG,
			hwCap2: HWCAP2_SVE2 | HWCAP2_MTE,
		},
		{
			name:   "allowed and hidden bits",
			hwCap1: HWCAP_FP | HWCAP_CPUID | HWCAP_SVE | HWCAP_DIT | HWCAP_ILRCPC | HWCAP_SSBS,
			hwCap2: HWCAP2_DCPODP | HWCAP2_SVE2,
			want:   "fp dit ilrcpc dcpodp",
		},
		{
			name:   "new bits only",
			hwCap1: HWCAP_FLAGM | HWCAP_USCAT,
			want:   "uscat flagm",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := cpuInfoFeatures(t, tc.hwCap1, tc.hwCap2); got != tc.want {
				t.Errorf("Features = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestArchFlagOrderIncreasing checks that every defined feature is visited once,
// in increasing bit order.
func TestArchFlagOrderIncreasing(t *testing.T) {
	var prev Feature = -1
	count := 0
	archFlagOrder(func(f Feature) {
		if _, ok := allFeatures[f]; !ok {
			t.Errorf("archFlagOrder visited undefined feature %d", f)
		}
		if f <= prev {
			t.Errorf("archFlagOrder visited %v after %v, want increasing order", f, prev)
		}
		prev = f
		count++
	})
	if count != len(allFeatures) {
		t.Errorf("archFlagOrder visited %d features, want %d", count, len(allFeatures))
	}
}

func TestHWCap2FeatureSet(t *testing.T) {
	fs := FeatureSet{hwCap: hwCap{hwCap1: HWCAP_FP | 1<<32 | 1<<63, hwCap2: HWCAP2_DCPODP | HWCAP2_SVE2 | HWCAP2_BF16}}
	for _, f := range []Feature{32, 63} {
		if !fs.HasFeature(f) || (FeatureSet{hwCap: hwCap{hwCap2: ^uint64(0)}}).HasFeature(f) {
			t.Errorf("feature %d must read the AT_HWCAP word", f)
		}
	}
	if got, want := strings.Join(fs.FeatureNames(), " "), "fp dcpodp sve2 bf16"; got != want {
		t.Errorf("FeatureNames = %q, want %q", got, want)
	}
	wantMask := "0x00000001,0x00000000,0x00004003"
	if got := fs.FeatureMaskString(); got != wantMask {
		t.Errorf("FeatureMaskString = %q, want %q", got, wantMask)
	}
	if got, err := FeatureMaskStringFromNames(fs.FeatureNames()); err != nil || got != wantMask {
		t.Errorf("FeatureMaskStringFromNames = (%q, %v), want (%q, nil)", got, err, wantMask)
	}
}

func TestCheckHostCompatibleHWCap2(t *testing.T) {
	for _, tc := range []struct {
		name        string
		saved, host uint64
		wantMissing string
	}{
		{
			name:  "host superset",
			saved: HWCAP2_BF16,
			host:  HWCAP2_BF16 | HWCAP2_I8MM,
		},
		{
			name:  "hidden bits not required",
			saved: HWCAP2_BF16 | HWCAP2_SVE2 | HWCAP2_MTE,
			host:  HWCAP2_BF16,
		},
		{
			name:        "missing guest-visible bit",
			saved:       HWCAP2_I8MM | HWCAP2_BF16 | HWCAP2_SVE2 | HWCAP2_MTE,
			host:        HWCAP2_I8MM,
			wantMissing: "missing guest HWCAP2 bits: 0x4000",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved := FeatureSet{hwCap: hwCap{hwCap2: tc.saved}}
			host := FeatureSet{hwCap: hwCap{hwCap2: tc.host}}
			err := saved.checkCompatible(host)
			if tc.wantMissing == "" {
				if err != nil {
					t.Errorf("checkCompatible: %v", err)
				}
			} else if incompat, ok := err.(*ErrIncompatible); !ok || incompat.reason != tc.wantMissing {
				t.Errorf("checkCompatible = %v, want ErrIncompatible with reason %q", err, tc.wantMissing)
			}
		})
	}
}
