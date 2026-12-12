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

package auth

import (
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// Default key quota limits.
//
// These correspond to Linux's kernel.keys sysctls (security/keys/key.c):
//
//	maxkeys       -> key_quota_maxkeys       (default 200)
//	maxbytes      -> key_quota_maxbytes      (default 20000)
//	root_maxkeys  -> key_quota_root_maxkeys  (default 1000000)
//	root_maxbytes -> key_quota_root_maxbytes (default 25000000)
const (
	// DefaultMaxKeys is the default maximum number of keys a single non-root
	// owner may allocate.
	DefaultMaxKeys = 200

	// DefaultMaxBytes is the default maximum number of key quota bytes a
	// single non-root owner may allocate.
	DefaultMaxBytes = 20000

	// DefaultRootMaxKeys is the default maximum number of keys root may
	// allocate.
	DefaultRootMaxKeys = 1000000

	// DefaultRootMaxBytes is the default maximum number of key quota bytes
	// root may allocate.
	DefaultRootMaxBytes = 25000000
)

// KeyQuotas enforces per-owner quotas on key allocation.
//
// Linux accounts key quotas per user (struct key_user) keyed only by the
// owner's kuid, globally across all user namespaces: key_user_lookup() keeps a
// single rbtree indexed by kuid (security/keys/key.c). Root-owned keys are
// limited by root_maxkeys/root_maxbytes; every other owner is limited by
// maxkeys/maxbytes. gVisor implements only keyrings, and a keyring's quota
// length is strlen(description)+1: key_type_keyring's def_datalen is 0
// (security/keys/keyring.c) and gVisor has no keyring link operation, so no
// KEYQUOTA_LINK_BYTES payload charge ever applies.
//
// A KeyQuotas is owned by a Kernel and shared by every UserNamespace's KeySet,
// so a KUID that is mapped into multiple user namespaces cannot exceed its
// quota once per namespace.
//
// A live key owns one count charge and its description's byte charge. The last
// reference releases both. Save/restore preserves the keys, their references,
// and their charges.
//
// +stateify savable
type KeyQuotas struct {
	// mu protects the limits and owners below.
	mu keyQuotasMutex `state:"nosave"`

	// maxKeys is the maximum number of keys a non-root owner may allocate.
	maxKeys int64

	// maxBytes is the maximum number of key quota bytes a non-root owner may
	// allocate.
	maxBytes int64

	// rootMaxKeys is the maximum number of keys root may allocate.
	rootMaxKeys int64

	// rootMaxBytes is the maximum number of key quota bytes root may allocate.
	rootMaxBytes int64

	// owners maps a key owner's KUID to its quota usage.
	owners map[KUID]keyOwnerQuota
}

// keyOwnerQuota is the quota usage of a single key owner.
//
// +stateify savable
type keyOwnerQuota struct {
	keys  int64
	bytes int64
}

// NewKeyQuotas returns a KeyQuotas with default limits.
func NewKeyQuotas() *KeyQuotas {
	return &KeyQuotas{
		maxKeys:      DefaultMaxKeys,
		maxBytes:     DefaultMaxBytes,
		rootMaxKeys:  DefaultRootMaxKeys,
		rootMaxBytes: DefaultRootMaxBytes,
		owners:       make(map[KUID]keyOwnerQuota),
	}
}

// MaxKeys returns the maximum number of keys a non-root owner may allocate.
func (q *KeyQuotas) MaxKeys() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.maxKeys
}

// SetMaxKeys sets the maximum number of keys a non-root owner may allocate.
func (q *KeyQuotas) SetMaxKeys(maxKeys int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.maxKeys = maxKeys
}

// MaxBytes returns the maximum number of key quota bytes a non-root owner may
// allocate.
func (q *KeyQuotas) MaxBytes() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.maxBytes
}

// SetMaxBytes sets the maximum number of key quota bytes a non-root owner may
// allocate.
func (q *KeyQuotas) SetMaxBytes(maxBytes int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.maxBytes = maxBytes
}

// RootMaxKeys returns the maximum number of keys root may allocate.
func (q *KeyQuotas) RootMaxKeys() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.rootMaxKeys
}

// SetRootMaxKeys sets the maximum number of keys root may allocate.
func (q *KeyQuotas) SetRootMaxKeys(rootMaxKeys int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.rootMaxKeys = rootMaxKeys
}

// RootMaxBytes returns the maximum number of key quota bytes root may allocate.
func (q *KeyQuotas) RootMaxBytes() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.rootMaxBytes
}

// SetRootMaxBytes sets the maximum number of key quota bytes root may allocate.
func (q *KeyQuotas) SetRootMaxBytes(rootMaxBytes int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.rootMaxBytes = rootMaxBytes
}

// charge records one key and its bytes atomically. An initial anonymous
// session can overrun the limit but still counts toward it.
//
// +checklocksexclude:q.mu
func (q *KeyQuotas) charge(kuid KUID, quotalen int64, overrun bool) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	owner := q.owners[kuid]
	maxKeys, maxBytes := q.maxKeys, q.maxBytes
	if kuid == RootKUID {
		maxKeys, maxBytes = q.rootMaxKeys, q.rootMaxBytes
	}
	if !overrun && (owner.keys+1 > maxKeys || owner.bytes+quotalen > maxBytes) {
		return linuxerr.EDQUOT
	}
	owner.keys++
	owner.bytes += quotalen
	q.owners[kuid] = owner
	return nil
}

// +checklocksexclude:q.mu
func (q *KeyQuotas) uncharge(kuid KUID, quotalen int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	owner := q.owners[kuid]
	owner.keys--
	owner.bytes -= quotalen
	if owner.keys == 0 {
		delete(q.owners, kuid)
		return
	}
	q.owners[kuid] = owner
}
