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

package cgroup2fs

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

const defaultIOWeight = 100

// +stateify savable
type ioLimits struct {
	rbps, wbps, riops, wiops uint64
}

// +stateify savable
type ioPolicy struct {
	weight uint64
	limits ioLimits
}

// +stateify savable
type ioControl struct {
	io   *ioController
	name string
}

func (ic *ioController) weight() uint64 {
	if ic.defaultWeight == 0 {
		return defaultIOWeight
	}
	return ic.defaultWeight
}

func formatRate(rate uint64) string {
	if rate == 0 {
		return "max"
	}
	return strconv.FormatUint(rate, 10)
}

func (f *ioControl) Generate(_ context.Context, buf *bytes.Buffer) error {
	ic := f.io
	ic.scheduler.mu.Lock()
	defer ic.scheduler.mu.Unlock()
	if ic.detached.Load() {
		return linuxerr.ENODEV
	}
	if f.name == "io.weight" {
		fmt.Fprintf(buf, "default %d\n", ic.weight())
	}
	keys := make([]uint32, 0, len(ic.policies))
	for minor := range ic.policies {
		keys = append(keys, minor)
	}
	slices.Sort(keys)
	for _, minor := range keys {
		p := ic.policies[minor]
		if f.name == "io.weight" {
			if p.weight != 0 {
				fmt.Fprintf(buf, "%d:%d %d\n", linux.UNNAMED_MAJOR, minor, p.weight)
			}
			continue
		}
		if l := p.limits; l != (ioLimits{}) {
			fmt.Fprintf(buf, "%d:%d rbps=%s wbps=%s riops=%s wiops=%s\n", linux.UNNAMED_MAJOR, minor, formatRate(l.rbps), formatRate(l.wbps), formatRate(l.riops), formatRate(l.wiops))
		}
	}
	return nil
}

func parseIOWeight(value string) (uint64, error) {
	w, err := strconv.ParseUint(value, 10, 64)
	if err != nil || w == 0 || w > 10000 {
		return 0, linuxerr.EINVAL
	}
	return w, nil
}

func (l *ioLimits) update(fields []string) error {
	for _, field := range fields {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			return linuxerr.EINVAL
		}
		var rate uint64
		if value != "max" {
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil || n == 0 {
				return linuxerr.EINVAL
			}
			rate = n
		}
		switch key {
		case "rbps":
			l.rbps = rate
		case "wbps":
			l.wbps = rate
		case "riops":
			l.riops = rate
		case "wiops":
			l.wiops = rate
		default:
			return linuxerr.EINVAL
		}
	}
	return nil
}

func (f *ioControl) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, _ int64) (int64, error) {
	if src.NumBytes() == 0 || src.NumBytes() > 4096 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	fields := strings.Fields(string(buf))
	if len(fields) == 0 || (f.name == "io.weight" && len(fields) > 2) {
		return 0, linuxerr.EINVAL
	}
	ic := f.io
	s := ic.scheduler
	s.mu.Lock()
	defer s.mu.Unlock()
	if ic.detached.Load() {
		return 0, linuxerr.ENODEV
	}
	if f.name == "io.weight" && (len(fields) == 1 || fields[0] == "default") {
		w, err := parseIOWeight(fields[len(fields)-1])
		if err != nil {
			return 0, err
		}
		s.setDefaultWeight(ic, w)
		return src.NumBytes(), nil
	}
	major, minorStr, ok := strings.Cut(fields[0], ":")
	minor64, err := strconv.ParseUint(minorStr, 10, 20)
	if !ok || err != nil || major != "0" || minor64 == 0 || len(fields) < 2 {
		return 0, linuxerr.EINVAL
	}
	minor := uint32(minor64)
	p := ic.policies[minor]
	if f.name == "io.max" {
		if err := p.limits.update(fields[1:]); err != nil {
			return 0, err
		}
	} else if fields[1] == "default" {
		p.weight = 0
	} else {
		w, err := parseIOWeight(fields[1])
		if err != nil {
			return 0, err
		}
		p.weight = w
	}
	// A visible root row pins this identity even after the mount goes away.
	root := ic
	for root.parent != nil {
		root = root.parent
	}
	root.mu.Lock()
	_, known := root.stats[uint64(minor)]
	root.mu.Unlock()
	if !known {
		return 0, linuxerr.ENODEV
	}
	s.setPolicy(ic, minor, p)
	return src.NumBytes(), nil
}
