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
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

func quotaTestCreds(kuid KUID) *Credentials {
	ns := NewRootUserNamespace()
	if kuid == RootKUID {
		return NewRootCredentials(ns)
	}
	return NewUserCredentials(kuid, KGID(kuid), nil, nil, ns)
}

func TestKeyQuotasDefaults(t *testing.T) {
	q := NewKeyQuotas()
	if got := q.MaxKeys(); got != DefaultMaxKeys {
		t.Errorf("MaxKeys() = %d, want %d", got, DefaultMaxKeys)
	}
	if got := q.MaxBytes(); got != DefaultMaxBytes {
		t.Errorf("MaxBytes() = %d, want %d", got, DefaultMaxBytes)
	}
	if got := q.RootMaxKeys(); got != DefaultRootMaxKeys {
		t.Errorf("RootMaxKeys() = %d, want %d", got, DefaultRootMaxKeys)
	}
	if got := q.RootMaxBytes(); got != DefaultRootMaxBytes {
		t.Errorf("RootMaxBytes() = %d, want %d", got, DefaultRootMaxBytes)
	}
}

func TestKeyQuotaReturnsOnFinalReference(t *testing.T) {
	for _, tc := range []struct {
		name    string
		root    bool
		byCount bool
	}{
		{"root/count", true, true},
		{"root/bytes", true, false},
		{"nonroot/count", false, true},
		{"nonroot/bytes", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := NewKeyQuotas()
			owner := KUID(1000)
			if tc.root {
				owner = RootKUID
				if tc.byCount {
					q.SetRootMaxKeys(1)
				} else {
					q.SetRootMaxBytes(5)
				}
			} else if tc.byCount {
				q.SetMaxKeys(1)
			} else {
				q.SetMaxBytes(5)
			}
			creds := quotaTestCreds(owner)
			possessed := creds.PossessedKeys(nil, nil, nil)
			ks1 := creds.UserNamespace.Keys
			ks2 := &KeySet{}
			k, err := ks1.JoinNamedSession("abcd", creds, possessed, q)
			if err != nil {
				t.Fatalf("first allocation: %v", err)
			}
			id := k.ID
			otherRef, err := ks1.Lookup(id)
			k.DecRef()
			if err != nil {
				t.Fatalf("lookup of live key %d: %v", id, err)
			}
			if unexpected, err := ks2.JoinNamedSession("w", creds, possessed, q); err != linuxerr.EDQUOT {
				if unexpected != nil {
					unexpected.DecRef()
				}
				t.Errorf("allocation in a second set while key %d is live: %v, want EDQUOT", id, err)
			}
			otherCreds := quotaTestCreds(1001)
			independent, err := ks2.JoinNamedSession("w", otherCreds, otherCreds.PossessedKeys(nil, nil, nil), q)
			if err != nil {
				otherRef.DecRef()
				t.Fatalf("different owner's allocation: %v", err)
			}
			independent.DecRef()
			otherRef.DecRef()
			if dead, err := ks1.Lookup(id); err != linuxerr.ENOKEY {
				if dead != nil {
					dead.DecRef()
				}
				t.Errorf("lookup of released key %d: %v, want ENOKEY", id, err)
			}
			newKey, err := ks2.JoinNamedSession("wxyz", creds, possessed, q)
			if err != nil {
				t.Fatalf("allocation after final release: %v", err)
			}
			newKey.DecRef()
		})
	}
}

func TestUserSessionQuotaAfterNamespaceDestroy(t *testing.T) {
	q := NewKeyQuotas()
	q.SetMaxKeys(1)
	creds := quotaTestCreds(1000)
	child, err := creds.NewChildUserNamespace()
	if err != nil {
		t.Fatal(err)
	}
	childCreds := creds.ForkIntoUserNamespace(child)
	key, err := child.Keys.UserSession(childCreds, q)
	if err != nil {
		t.Fatalf("child user session: %v", err)
	}
	shared, err := child.Keys.UserSession(childCreds, q)
	if err != nil {
		key.DecRef()
		t.Fatalf("second lookup at the quota limit: %v", err)
	}
	if shared.ID != key.ID {
		t.Errorf("second lookup returned %d, want shared session %d", shared.ID, key.ID)
	}
	shared.DecRef()

	// The namespace drops its registry reference, but a task may still hold
	// the key after changing namespaces.
	child.Destroy(context.Background())
	if unexpected, err := creds.UserNamespace.Keys.UserSession(creds, q); err != linuxerr.EDQUOT {
		if unexpected != nil {
			unexpected.DecRef()
		}
		t.Errorf("parent allocation while a task retains the child key: %v, want EDQUOT", err)
	}
	key.DecRef()
	parentKey, err := creds.UserNamespace.Keys.UserSession(creds, q)
	if err != nil {
		t.Fatalf("parent allocation after the child key's final release: %v", err)
	}
	parentKey.DecRef()
	creds.UserNamespace.Destroy(context.Background())
}

func TestInitialAnonymousSessionCanOverrunQuota(t *testing.T) {
	q := NewKeyQuotas()
	q.SetMaxKeys(1)
	creds := quotaTestCreds(1000)
	ks := creds.UserNamespace.Keys
	possessed := creds.PossessedKeys(nil, nil, nil)
	first, err := ks.JoinNamedSession("first", creds, possessed, q)
	if err != nil {
		t.Fatal(err)
	}
	anonymous, err := ks.NewAnonymousSession(creds, q, nil)
	first.DecRef()
	if err != nil {
		t.Fatalf("initial anonymous session at quota: %v", err)
	}
	defer anonymous.DecRef()
	if replacement, err := ks.NewAnonymousSession(creds, q, anonymous); err != linuxerr.EDQUOT {
		if replacement != nil {
			replacement.DecRef()
		}
		t.Errorf("anonymous session replacement at quota: %v, want EDQUOT", err)
	}
	if fallback, err := ks.UserSession(creds, q); err != linuxerr.EDQUOT {
		if fallback != nil {
			fallback.DecRef()
		}
		t.Errorf("user session with anonymous charge still live: %v, want EDQUOT", err)
	}
}

func TestKeyQuotaLowerLimitPreservesLiveKeys(t *testing.T) {
	q := NewKeyQuotas()
	q.SetMaxBytes(10)
	creds := quotaTestCreds(1000)
	ks := creds.UserNamespace.Keys
	possessed := creds.PossessedKeys(nil, nil, nil)
	key, err := ks.JoinNamedSession("1234567", creds, possessed, q)
	if err != nil {
		t.Fatal(err)
	}
	defer key.DecRef()
	q.SetMaxBytes(5)
	if newKey, err := ks.JoinNamedSession("a", creds, possessed, q); err != linuxerr.EDQUOT {
		if newKey != nil {
			newKey.DecRef()
		}
		t.Errorf("allocation above the lowered limit: %v, want EDQUOT", err)
	}
	ref, err := ks.Lookup(key.ID)
	if err != nil {
		t.Fatalf("lookup of key after lowering the limit: %v", err)
	}
	ref.DecRef()
	q.SetMaxBytes(10)
	newKey, err := ks.JoinNamedSession("a", creds, possessed, q)
	if err != nil {
		t.Fatalf("allocation up to the restored limit: %v", err)
	}
	newKey.DecRef()
}

func TestKeyDescriptionTooLongDoesNotChargeQuota(t *testing.T) {
	q := NewKeyQuotas()
	q.SetRootMaxKeys(1)
	creds := quotaTestCreds(RootKUID)
	ks := creds.UserNamespace.Keys
	possessed := creds.PossessedKeys(nil, nil, nil)
	if k, err := ks.JoinNamedSession(strings.Repeat("a", MaxKeyDescSize), creds, possessed, q); err != linuxerr.EINVAL {
		if k != nil {
			k.DecRef()
		}
		t.Fatalf("oversized description: %v, want EINVAL", err)
	}
	key, err := ks.JoinNamedSession("a", creds, possessed, q)
	if err != nil {
		t.Fatalf("valid allocation after failed attempt: %v", err)
	}
	key.DecRef()
}
