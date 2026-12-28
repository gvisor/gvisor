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

package usage

import (
	"sync"
	"testing"
)

const (
	oneGB = uint64(1) << 30
	twoGB = uint64(2) << 30
)

func setTotalMemoryForTest(t *testing.T, total uint64) {
	t.Helper()
	old := totalMemoryBytes.Load()
	t.Cleanup(func() { totalMemoryBytes.Store(old) })
	SetTotalMemoryBytes(total)
}

func TestRaiseTotalMemoryBytes(t *testing.T) {
	for _, test := range []struct {
		name    string
		total   uint64
		n       uint64
		want    uint64
		wantErr bool
	}{
		{name: "raise", total: oneGB, n: twoGB, want: twoGB},
		{name: "same", total: oneGB, n: oneGB, want: oneGB},
		// A shrinking cgroup must not fail runsc update.
		{name: "lower is ignored", total: twoGB, n: oneGB, want: twoGB},
		{name: "not set", total: 0, n: twoGB, want: 0, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			setTotalMemoryForTest(t, test.total)
			if err := RaiseTotalMemoryBytes(test.n); (err != nil) != test.wantErr {
				t.Errorf("RaiseTotalMemoryBytes(%d) = %v, want error %t", test.n, err, test.wantErr)
			}
			if got := totalMemoryBytes.Load(); got != test.want {
				t.Errorf("total memory = %d, want %d", got, test.want)
			}
		})
	}
}

func TestTotalMemory(t *testing.T) {
	for _, test := range []struct {
		name    string
		total   uint64
		memSize uint64
		used    uint64
		want    uint64
	}{
		{name: "set total wins over memSize", total: oneGB, memSize: 4 * oneGB, want: oneGB},
		{name: "set total wins over used", total: oneGB, used: 3 * oneGB, want: oneGB},
		{name: "unset uses floor", memSize: oneGB, want: MinimumTotalMemoryBytes},
		{name: "unset rounds used up", memSize: oneGB, used: 3 * oneGB, want: 4 * oneGB},
	} {
		t.Run(test.name, func(t *testing.T) {
			setTotalMemoryForTest(t, test.total)
			if got := TotalMemory(test.memSize, test.used); got != test.want {
				t.Errorf("TotalMemory(%d, %d) = %d, want %d", test.memSize, test.used, got, test.want)
			}
		})
	}
}

func TestRaiseTotalMemoryBytesConcurrentReaders(t *testing.T) {
	const from, to = oneGB / 8, twoGB
	setTotalMemoryForTest(t, from)

	done := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				// A memSize between the two totals exposes a reader mixing them.
				if got := TotalMemory(oneGB, 0); got != from && got != to {
					t.Errorf("TotalMemory() = %d, want %d or %d", got, from, to)
					return
				}
			}
		}()
	}
	if err := RaiseTotalMemoryBytes(to); err != nil {
		t.Errorf("RaiseTotalMemoryBytes(%d) failed: %v", to, err)
	}
	close(done)
	wg.Wait()
}

func TestRaiseTotalMemoryBytesConcurrentWriters(t *testing.T) {
	const writers = 16
	setTotalMemoryForTest(t, oneGB)

	var wg sync.WaitGroup
	for i := 1; i <= writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := RaiseTotalMemoryBytes(oneGB * uint64(i)); err != nil {
				t.Errorf("RaiseTotalMemoryBytes(%d) failed: %v", oneGB*uint64(i), err)
			}
		}()
	}
	wg.Wait()

	if got, want := TotalMemory(0, 0), oneGB*writers; got != want {
		t.Errorf("TotalMemory(0, 0) = %d, want %d", got, want)
	}
}
