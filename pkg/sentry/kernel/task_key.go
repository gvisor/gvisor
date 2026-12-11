// Copyright 2023 The gVisor Authors.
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

package kernel

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

// KeyLookupMode controls whether a session lookup can install a task keyring.
type KeyLookupMode int

const (
	// LookupExistingKey installs the shared user session if a task has no session.
	LookupExistingKey KeyLookupMode = iota
	// LookupOrCreateKey installs an anonymous session in place of the fallback.
	LookupOrCreateKey
)

// +checklocks:t.mu
func (t *Task) dropSessionKeyringLocked() {
	if key := t.sessionKeyring; key != nil {
		t.sessionKeyring = nil
		key.DecRef()
	}
}

// +checklocks:t.mu
func (t *Task) installAnonymousSessionLocked(creds *auth.Credentials) (*auth.Key, error) {
	key, err := creds.UserNamespace.Keys.NewAnonymousSession(creds, t.k.KeyQuotas, t.sessionKeyring)
	if err != nil {
		return nil, err
	}
	t.dropSessionKeyringLocked()
	t.sessionKeyring = key
	return key, nil
}

// JoinSessionKeyring joins or creates the named session. A nil description
// installs a new anonymous session. The returned serial carries no reference.
func (t *Task) JoinSessionKeyring(keyDesc *string) (auth.KeySerial, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	creds := t.Credentials()
	if keyDesc == nil {
		key, err := t.installAnonymousSessionLocked(creds)
		if err != nil {
			return 0, err
		}
		return key.ID, nil
	}

	possessed := creds.PossessedKeys(t.sessionKeyring, nil, nil)
	key, err := creds.UserNamespace.Keys.JoinNamedSession(*keyDesc, creds, possessed, t.k.KeyQuotas)
	if err != nil {
		return 0, err
	}
	t.dropSessionKeyringLocked()
	t.sessionKeyring = key
	return key.ID, nil
}

// lookupKeyLocked acquires a reference without checking operation permissions.
//
// +checklocks:t.mu
func (t *Task) lookupKeyLocked(creds *auth.Credentials, keyID auth.KeySerial, mode KeyLookupMode) (*auth.Key, error) {
	key := t.sessionKeyring
	if keyID != linux.KEY_SPEC_SESSION_KEYRING {
		// The task can still access its session after leaving its original namespace.
		if key != nil && key.ID == keyID {
			key.IncRef()
			return key, nil
		}
		return creds.UserNamespace.Keys.Lookup(keyID)
	}

	if key == nil {
		fallback, err := creds.UserNamespace.Keys.UserSession(creds, t.k.KeyQuotas)
		if err != nil {
			// Linux lookup_user_key leaves the search result at ENOKEY if
			// it cannot resolve the quota-accounted user session.
			return nil, linuxerr.ENOKEY
		}
		if mode == LookupExistingKey {
			t.sessionKeyring = fallback
			fallback.IncRef()
			return fallback, nil
		}
		fallback.DecRef()
	} else if mode == LookupExistingKey || !key.IsUserSession() {
		key.IncRef()
		return key, nil
	}

	key, err := t.installAnonymousSessionLocked(creds)
	if err != nil {
		return nil, linuxerr.ENOKEY
	}
	key.IncRef()
	return key, nil
}

// LookupKey acquires a reference to the searchable key identified by keyID.
// The caller must release the reference with DecRef.
func (t *Task) LookupKey(keyID auth.KeySerial, mode KeyLookupMode) (*auth.Key, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	creds := t.Credentials()
	key, err := t.lookupKeyLocked(creds, keyID, mode)
	if err != nil {
		return nil, err
	}
	session := t.sessionKeyring
	if session == nil && key.IsUserSession() && key.KUID() == creds.RealKUID {
		session = key
	}
	if !creds.HasKeyPermission(key, creds.PossessedKeys(session, nil, nil), auth.KeySearch) {
		key.DecRef()
		return nil, linuxerr.EACCES
	}
	return key, nil
}

// SetPermsOnKey sets permission bits using the task's credentials. If the
// special session ID is supplied, it may install an anonymous session.
func (t *Task) SetPermsOnKey(keyID auth.KeySerial, perms auth.KeyPermissions) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	creds := t.Credentials()
	key, err := t.lookupKeyLocked(creds, keyID, LookupOrCreateKey)
	if err != nil {
		return err
	}
	defer key.DecRef()
	possessed := creds.PossessedKeys(t.sessionKeyring, nil, nil)
	return key.SetPermsIfAllowed(creds, possessed, perms)
}
