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

package pgalloc

import (
	"bytes"
	"math/rand/v2"
	"testing"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
)

func TestSwapStoreIsolatesPages(t *testing.T) {
	var store swapStore
	page := bytes.Repeat([]byte{42}, int(hostarch.PageSize))
	first, err := store.put(page)
	if err != nil {
		t.Fatal(err)
	}
	clear(page)
	second, err := store.put(page)
	if err != nil {
		t.Fatal(err)
	}
	if store.bytes >= len(page) {
		t.Fatalf("two constant pages took %d bytes", store.bytes)
	}
	if err := store.read(first, page); err != nil || !bytes.Equal(page, bytes.Repeat([]byte{42}, len(page))) {
		t.Fatalf("first page changed after source and encoder reuse: %v", err)
	}
	store.release(first)
	if err := store.read(second, page); err != nil || !bytes.Equal(page, make([]byte, len(page))) {
		t.Fatalf("second page did not survive release of first: %v", err)
	}
	store.release(second)
	if store.pages != 0 || store.bytes != 0 {
		t.Fatalf("leaked %d slots, %d bytes", store.pages, store.bytes)
	}
}

func TestSwapStoreAdmission(t *testing.T) {
	var store swapStore
	page := make([]byte, hostarch.PageSize)
	rng := rand.NewChaCha8([32]byte{1})
	if _, err := rng.Read(page); err != nil {
		t.Fatal(err)
	}
	if _, err := store.put(page); err != linuxerr.E2BIG {
		t.Fatalf("incompressible page: got %v, want E2BIG", err)
	}
	clear(page)
	slot, err := store.put(page)
	if err != nil {
		t.Fatal(err)
	}
	store.bytes = maxSwapBytes - len(slot.data) + 1
	if _, err := store.put(page); err != linuxerr.ENOSPC {
		t.Fatalf("one byte short: got %v, want ENOSPC", err)
	}
	store.bytes--
	store.pages = maxSwapPages - 1
	last, err := store.put(page)
	if err != nil {
		t.Fatalf("last slot: %v", err)
	}
	store.bytes = 0
	if _, err := store.put(page); err != linuxerr.ENOSPC {
		t.Fatalf("slot limit: got %v, want ENOSPC", err)
	}
	if err := store.read(last, page); err != nil {
		t.Fatalf("admission failure damaged existing slot: %v", err)
	}
}

func TestSwapStoreRejectsCorruption(t *testing.T) {
	var store swapStore
	page := make([]byte, hostarch.PageSize)
	slot, err := store.put(page)
	if err != nil {
		t.Fatal(err)
	}
	slot.data[len(slot.data)-1] ^= 1
	if err := store.read(slot, page); err == nil {
		t.Fatal("accepted a page with a bad checksum")
	}
	slot.data[len(slot.data)-1] ^= 1
	if err := store.read(slot, page); err != nil {
		t.Fatalf("decoding a valid page after a bad checksum: %v", err)
	}
}
