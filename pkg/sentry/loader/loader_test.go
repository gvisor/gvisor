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

package loader

import (
	"os"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

func TestExecStackChargesLoaderCgroup(t *testing.T) {
	cpuid.Initialize()
	if err := usage.Init(); err != nil {
		t.Fatal(err)
	}
	fd, err := memutil.CreateMemFD("exec-stack", 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "exec-stack")
	mf, err := pgalloc.NewMemoryFile(file, pgalloc.MemoryFileOpts{})
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	defer mf.Destroy()
	const owner uint32 = 91
	ctx := contexttest.Context(t)
	defer pgalloc.MemoryFileFromContext(ctx).Destroy()
	ctx = context.WithValue(ctx, pgalloc.CtxMemoryFile, mf)
	ctx = context.WithValue(ctx, pgalloc.CtxMemoryCgroupID, owner)
	m, err := mm.NewMemoryManager(platform.FromContext(ctx), mf)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DecUsers(ctx)
	ac := arch.New(arch.Host)
	if _, err := m.SetMmapLayout(ac, limits.FromContext(ctx)); err != nil {
		t.Fatal(err)
	}
	stack, err := allocStack(ctx, m, ac)
	if err != nil {
		t.Fatal(err)
	}
	top := stack.Bottom
	argv := []string{"bin", strings.Repeat("x", int(hostarch.PageSize))}
	envv := []string{"DATA=" + strings.Repeat("y", int(hostarch.PageSize))}
	auxv := arch.Auxv{{Key: linux.AT_PAGESZ, Value: hostarch.Addr(hostarch.PageSize)}}
	if _, err := stack.Load(argv, envv, auxv); err != nil {
		t.Fatal(err)
	}
	ids := map[uint32]pgalloc.CgroupMemoryStats{owner: {}, 0: {}}
	if _, err := mf.CgroupUsage(ids); err != nil {
		t.Fatal(err)
	}
	want := uint64(top - stack.Bottom.RoundDown())
	if ids[owner].Anonymous < want || ids[0].Anonymous != 0 {
		t.Errorf("stack charges: owner=%d unowned=%d; want at least %d bytes charged to owner and none unowned", ids[owner].Anonymous, ids[0].Anonymous, want)
	}
}
