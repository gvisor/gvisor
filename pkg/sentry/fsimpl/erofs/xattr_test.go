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

package erofs

import (
	"encoding/binary"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/erofs"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// newXattrTestImage returns an image whose file has the given permissions and
// the xattrs user.u, trusted.t, and security.capability.
func newXattrTestImage(mode uint16, capability string) []byte {
	// Sizes of the on-disk header of the xattr area, and of the units that
	// XattrCount counts after it.
	const headerSize, unitSize = 12, 4
	area := make([]byte, headerSize)
	for _, x := range []struct {
		index uint8
		name  string
		value string
	}{
		{index: 1, name: "u", value: "user-value"},
		{index: 4, name: "t", value: "trusted-value"},
		{index: 6, name: "capability", value: capability},
	} {
		area = append(area, uint8(len(x.name)), x.index)
		area = binary.LittleEndian.AppendUint16(area, uint16(len(x.value)))
		area = append(area, x.name...)
		area = append(area, x.value...)
		for len(area)%unitSize != 0 {
			area = append(area, 0)
		}
	}
	data := newTestImage(0, erofs.InodeCompact{
		Format:       erofs.InodeDataLayoutFlatPlain << erofs.InodeDataLayoutBit,
		XattrCount:   uint16((len(area)-headerSize)/unitSize + 1),
		Mode:         mode,
		RawBlockAddr: 4,
	})
	copy(data[testFileNid<<erofs.InodeSlotBits+erofs.InodeCompactSize:], area)
	return data
}

// testCapabilities returns security.capability values that grant CAP_NET_RAW,
// in v2 format and in v3 format with root ID 0.
func testCapabilities() (string, string) {
	caps := linux.VfsNsCapData{VfsCapData: linux.VfsCapData{
		MagicEtc:    linux.VFS_CAP_REVISION_2 | linux.VFS_CAP_FLAGS_EFFECTIVE,
		PermittedLo: 1 << linux.CAP_NET_RAW,
	}}
	v2 := caps.ToString()
	caps.ConvertToV3(0)
	return v2, caps.ToString()
}

func TestXattrs(t *testing.T) {
	// A v3 capability whose root ID is the namespace root reads back as v2.
	capV2, capV3 := testCapabilities()
	root := func(_ *testing.T, ns *auth.UserNamespace) *auth.Credentials {
		return auth.NewRootCredentials(ns)
	}
	user := func(_ *testing.T, ns *auth.UserNamespace) *auth.Credentials {
		return auth.NewUserCredentials(1000, 1000, nil, nil, ns)
	}
	childRoot := func(t *testing.T, ns *auth.UserNamespace) *auth.Credentials {
		t.Helper()
		creds := auth.NewRootCredentials(ns)
		child, err := creds.NewChildUserNamespace()
		if err != nil {
			t.Fatalf("NewChildUserNamespace() failed: %v", err)
		}
		return creds.ForkIntoUserNamespace(child)
	}
	allNames := []string{"security.capability", "trusted.t", "user.u"}
	untrustedNames := []string{"security.capability", "user.u"}

	for _, tc := range []struct {
		name       string
		mode       uint16
		creds      func(*testing.T, *auth.UserNamespace) *auth.Credentials
		names      []string
		userErr    *errors.Error
		trustedErr *errors.Error
		unknownErr *errors.Error
	}{
		{name: "root", mode: 0444, creds: root, names: allNames, unknownErr: linuxerr.EOPNOTSUPP},
		{name: "root without read permission", mode: 0200, creds: root, names: allNames, unknownErr: linuxerr.EOPNOTSUPP},
		{name: "user", mode: 0444, creds: user, names: untrustedNames, trustedErr: linuxerr.ENODATA, unknownErr: linuxerr.EOPNOTSUPP},
		{name: "user without read permission", mode: 0200, creds: user, names: untrustedNames, userErr: linuxerr.EACCES, trustedErr: linuxerr.ENODATA, unknownErr: linuxerr.EACCES},
		{name: "user on unreadable fifo", mode: linux.S_IFIFO | 0200, creds: user, names: untrustedNames, userErr: linuxerr.ENODATA, trustedErr: linuxerr.ENODATA, unknownErr: linuxerr.EACCES},
		{name: "child namespace root", mode: 0444, creds: childRoot, names: untrustedNames, trustedErr: linuxerr.ENODATA, unknownErr: linuxerr.EOPNOTSUPP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, vfsObj, rootVD := mountTestImage(t, newXattrTestImage(tc.mode, capV3))
			creds := tc.creds(t, auth.CredentialsFromContext(ctx).UserNamespace)
			pop := &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("file")}
			names, err := vfsObj.ListXattrAt(ctx, creds, pop, 0)
			slices.Sort(names)
			if err != nil || !slices.Equal(names, tc.names) {
				t.Errorf("ListXattrAt() = %q, %v, want %q", names, err, tc.names)
			}
			for _, x := range []struct {
				name  string
				raw   bool
				value string
				err   *errors.Error
			}{
				{name: "user.u", value: "user-value", err: tc.userErr},
				{name: "trusted.t", value: "trusted-value", err: tc.trustedErr},
				{name: "security.capability", value: capV2},
				{name: "security.capability", raw: true, value: capV3},
				{name: "security.missing", err: linuxerr.ENODATA},
				{name: linux.XATTR_NAME_POSIX_ACL_ACCESS, err: linuxerr.ENODATA},
				{name: "foo.bar", err: tc.unknownErr},
			} {
				value, err := vfsObj.GetXattrAt(ctx, creds, pop, &vfs.GetXattrOptions{Name: x.name, RawCapability: x.raw})
				if x.err != nil {
					if !linuxerr.Equals(x.err, err) {
						t.Errorf("GetXattrAt(%q, raw=%t) error = %v, want %v", x.name, x.raw, err, x.err)
					}
				} else if err != nil || value != x.value {
					t.Errorf("GetXattrAt(%q, raw=%t) = %q, %v, want %q", x.name, x.raw, value, err, x.value)
				}
			}
		})
	}
}

// TestFDXattrs checks that reads through an FD use the caller's credentials,
// not those the file was opened with.
func TestFDXattrs(t *testing.T) {
	capV2, capV3 := testCapabilities()
	ctx, vfsObj, rootVD := mountTestImage(t, newXattrTestImage(0444, capV3))
	userns := auth.CredentialsFromContext(ctx).UserNamespace
	pop := &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("file")}
	fd, err := vfsObj.OpenAt(ctx, auth.NewRootCredentials(userns), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(ctx)
	userCtx := auth.ContextWithCredentials(ctx, auth.NewUserCredentials(1000, 1000, nil, nil, userns))
	names, err := fd.ListXattr(userCtx, 0)
	slices.Sort(names)
	if want := []string{"security.capability", "user.u"}; err != nil || !slices.Equal(names, want) {
		t.Errorf("ListXattr() = %q, %v, want %q", names, err, want)
	}
	if _, err := fd.GetXattr(userCtx, &vfs.GetXattrOptions{Name: "trusted.t"}); !linuxerr.Equals(linuxerr.ENODATA, err) {
		t.Errorf("GetXattr(trusted.t) error = %v, want ENODATA", err)
	}
	for _, tc := range []struct {
		raw   bool
		value string
	}{
		{raw: false, value: capV2},
		{raw: true, value: capV3},
	} {
		value, err := fd.GetXattr(userCtx, &vfs.GetXattrOptions{Name: "security.capability", RawCapability: tc.raw})
		if err != nil || value != tc.value {
			t.Errorf("GetXattr(security.capability, raw=%t) = %q, %v, want %q", tc.raw, value, err, tc.value)
		}
	}
}
