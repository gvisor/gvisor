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

package licensecheck

import (
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// Verbatim notices from the modules that exposed incomplete discovery:
// https://github.com/JohnCGriffin/overflow/blob/46fa312c3/README.md
// https://github.com/aymanbagabas/go-udiff/tree/4608934d2
var (
	//go:embed testdata/overflow-readme.txt
	overflowReadme string
	//go:embed testdata/udiff-bsd.txt
	udiffBSD string
	//go:embed testdata/udiff-mit.txt
	udiffMIT string
)

func TestArchive(t *testing.T) {
	const (
		mirror = "https://bcr.cloudflaremirrors.com/github.com/a/b/v1.tar.gz"
		origin = "https://github.com/a/b/v1.tar.gz"
		sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	)
	for _, test := range []struct {
		name, repo string
		want       dep
		wantErr    string
	}{
		{
			name: "module",
			repo: `{"canonicalName": "b+", "moduleKey": "b@1", "attribute": [
				{"name": "url", "stringValue": ""},
				{"name": "urls", "stringListValue": ["` + mirror + `", "` + origin + `"]},
				{"name": "sha256", "stringValue": ""},
				{"name": "integrity", "stringValue": "sha256-ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="}]}`,
			want: dep{name: "b", version: origin, sha256: sha256, repo: "b+"},
		},
		{
			name: "extension repo",
			repo: `{"canonicalName": "llvm++llvm+llvm-project", "originalName": "llvm-project", "attribute": [
				{"name": "url", "stringValue": "https://example.com/llvm.tar.zst"},
				{"name": "sha256", "stringValue": "` + sha256 + `"}]}`,
			want: dep{name: "llvm-project", version: "https://example.com/llvm.tar.zst", sha256: sha256, repo: "llvm++llvm+llvm-project"},
		},
		{
			name:    "no URL",
			repo:    `{"originalName": "b", "attribute": [{"name": "sha256", "stringValue": "` + sha256 + `"}]}`,
			wantErr: "b has no URL",
		},
		{
			name:    "no hash",
			repo:    `{"originalName": "b", "attribute": [{"name": "url", "stringValue": "` + origin + `"}]}`,
			wantErr: "b has no SHA-256",
		},
		{
			name: "unsupported hash",
			repo: `{"originalName": "b", "attribute": [
				{"name": "url", "stringValue": "` + origin + `"},
				{"name": "integrity", "stringValue": "sha384-AAAA"}]}`,
			wantErr: "b has no SHA-256",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var bazel Bazel = func(string, ...string) (string, error) { return test.repo, nil }
			repos, err := bazel.showRepos(nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := repos[0].archive()
			if test.wantErr != "" {
				if err == nil || err.Error() != test.wantErr {
					t.Fatalf("archive() = %+v, %v, want error %q", got, err, test.wantErr)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("archive() = %+v, %v, want %+v", got, err, test.want)
			}
		})
	}
}

func TestRejectPipExtension(t *testing.T) {
	var bazel Bazel = func(string, ...string) (string, error) {
		return `{"extensionUsages":[{"key":"@@rules_python+//python/extensions:pip.bzl%pip","used_repos":["python_tools"]}]}`, nil
	}
	if _, err := enumerate(Paths{}, bazel); err == nil || !strings.Contains(err.Error(), "requires wheel license auditing") {
		t.Fatalf("enumerate() = %v, want unaudited pip extension error", err)
	}
}

func TestReadLicenses(t *testing.T) {
	for _, test := range []struct {
		name    string
		files   map[string]string
		source  string
		archive bool // Not a Go module.
		want    Licenses
		wantErr string
	}{
		{
			name: "split notices",
			files: map[string]string{
				"LICENSE-BSD": udiffBSD,
				"LICENSE-MIT": udiffMIT,
			},
			want: Licenses{"BSD-3-Clause", "MIT"},
		},
		{
			name: "source files alongside notices",
			files: map[string]string{
				"LICENSE":         udiffMIT,
				"LICENSE.docs":    udiffBSD,
				"license.go":      "package licensecheck\n",
				"license_test.go": "package licensecheck\n",
			},
			want: Licenses{"BSD-3-Clause", "MIT"},
		},
		{
			name: "unrecognized notice alongside known notice",
			files: map[string]string{
				"LICENSE":     "All rights reserved. Do not redistribute.",
				"LICENSE-MIT": udiffMIT,
			},
			wantErr: "LICENSE: cannot classify license text",
		},
		{
			name:  "readme grant",
			files: map[string]string{"README.md": overflowReadme},
			want:  Licenses{"MIT"},
		},
		{
			name: "archive readme is not a grant",
			files: map[string]string{
				"README.md": "Bundled zlib-ng uses the Apache License, Version 2.0.",
				"UNLICENSE": "This is free and unencumbered software released into the public domain.",
			},
			archive: true,
			wantErr: "no license notice at the root",
		},
		{
			name:    "selected archive readme",
			files:   map[string]string{"README.md": overflowReadme},
			source:  "README.md",
			archive: true,
			want:    Licenses{"MIT"},
		},
		{
			name: "primary notices take precedence",
			files: map[string]string{
				"License_BSD": udiffBSD,
				"README.md":   overflowReadme,
			},
			want: Licenses{"BSD-3-Clause"},
		},
		{
			name: "unrecognized primary notice",
			files: map[string]string{
				"COPYING":   "All rights reserved. Do not redistribute.",
				"README.md": overflowReadme,
			},
			wantErr: "cannot classify license text",
		},
		{
			name:    "readme reference is not a grant",
			files:   map[string]string{"README": "See https://opensource.org/licenses/MIT for background."},
			wantErr: "cannot classify license text",
		},
		{
			name: "root membership",
			files: map[string]string{
				"source.go":      udiffMIT,
				"nested/LICENSE": udiffMIT,
			},
			wantErr: "no license notice at the root",
		},
		{
			name:   "selected notice of a dual license",
			files:  map[string]string{"COPYING": udiffBSD, "LICENSE": udiffMIT},
			source: "LICENSE",
			want:   Licenses{"MIT"},
		},
		{
			name:   "selected nested notice",
			files:  map[string]string{"LICENSE": udiffMIT, "lib/NOTICE": udiffBSD},
			source: "lib/NOTICE",
			want:   Licenses{"BSD-3-Clause"},
		},
		{
			name:    "missing selected notice",
			files:   map[string]string{"LICENSE": udiffMIT},
			source:  "COPYING",
			wantErr: "file does not exist",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			repo := make(fstest.MapFS)
			for name, text := range test.files {
				repo[name] = &fstest.MapFile{Data: []byte(text)}
			}
			got, err := readLicenses(repo, test.source, !test.archive)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("readLicenses = %v, %v, want error %q", got, err, test.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(got, test.want) {
				t.Fatalf("readLicenses = %v, %v, want %v", got, err, test.want)
			}
		})
	}
}

func TestClassify(t *testing.T) {
	for _, test := range []struct {
		name, text string
		want       Licenses
		wantErr    bool
	}{
		{
			name: "apache",
			text: "Apache License\nVersion 2.0, January 2004\nhttp://www.apache.org/licenses/",
			want: Licenses{apache2},
		},
		{
			name: "apache-llvm",
			text: "Apache License v2.0 with LLVM Exceptions\n\nApache License\nVersion 2.0, January 2004",
			want: Licenses{apache2LLVM},
		},
		{
			name: "mit",
			text: "Permission is hereby granted, free of charge, to any person obtaining a copy of this software",
			want: Licenses{mit},
		},
		{
			name: "bsd3",
			text: "Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:\n3. Neither the name of the copyright holder...",
			want: Licenses{bsd3},
		},
		{
			// libbacktrace's license uses a different nonendorsement clause:
			// https://github.com/ianlancetaylor/libbacktrace/blob/793921876/LICENSE
			name: "bsd3 author name",
			text: `# Copyright (C) 2012-2016 Free Software Foundation, Inc.

# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are
# met:

#     (1) Redistributions of source code must retain the above copyright
#     notice, this list of conditions and the following disclaimer.

#     (2) Redistributions in binary form must reproduce the above copyright
#     notice, this list of conditions and the following disclaimer in
#     the documentation and/or other materials provided with the
#     distribution.

#     (3) The name of the author may not be used to
#     endorse or promote products derived from this software without
#     specific prior written permission.`,
			want: Licenses{bsd3},
		},
		{
			name: "bsd2",
			text: "Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met: 1... 2...",
			want: Licenses{bsd2},
		},
		{
			name: "cc0",
			text: "Creative Commons Legal Code\nCC0 1.0 Universal",
			want: Licenses{cc0},
		},
		{
			name: "isc",
			text: "Permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted",
			want: Licenses{isc},
		},
		{
			name: "lgpl21",
			text: "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1, February 1999",
			want: Licenses{lgpl21},
		},
		{
			name: "dual sorted",
			text: "Permission is hereby granted, free of charge, ...\n...\nApache License\nVersion 2.0",
			want: Licenses{apache2, mit},
		},
		{
			// MPL-2.0 mentions the GNU licenses in its "Secondary License"
			// clause; that must not count as LGPL/GPL.
			name: "mpl mentioning gnu",
			text: "Mozilla Public License Version 2.0\n1.12. \"Secondary License\" means either the GNU General Public License, Version 2.0, the GNU Lesser General Public License, Version 2.1, the GNU Affero General Public License, Version 3.0, or any later versions of those licenses.",
			want: Licenses{mpl2},
		},
		{
			name:    "unknown",
			text:    "All rights reserved. Do not redistribute.",
			wantErr: true,
		},
	} {
		got, err := classify(test.text)
		if (err != nil) != test.wantErr {
			t.Errorf("%s: err = %v, wantErr = %t", test.name, err, test.wantErr)
			continue
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: classify = %v, want %v", test.name, got, test.want)
		}
		for _, license := range got {
			if _, ok := knownLicenses[license]; !ok {
				t.Errorf("%s: classify returned unknown license %q", test.name, license)
			}
		}
	}
}

func TestCompare(t *testing.T) {
	audited := []Entry{
		{Dependency: "example.com/mod", Version: "v1.2.0", License: Licenses{mit}},
		{Dependency: "some-archive", Version: "https://github.com/a/b/v3.tar.gz", SHA256: "cafe", License: Licenses{apache2}},
	}
	for _, test := range []struct {
		name   string
		change func([]Entry) []Entry
		want   []string
	}{
		{
			name:   "same",
			change: func(entries []Entry) []Entry { return entries },
		},
		{
			name: "version",
			change: func(entries []Entry) []Entry {
				entries[0].Version = "v1.1.0"
				return entries
			},
			want: []string{`example.com/mod has version "v1.2.0", but is recorded as "v1.1.0"`},
		},
		{
			name: "sha256",
			change: func(entries []Entry) []Entry {
				entries[1].SHA256 = "beef"
				return entries
			},
			want: []string{`some-archive has sha256 "cafe", but is recorded with "beef"`},
		},
		{
			name: "license",
			change: func(entries []Entry) []Entry {
				entries[1].License = Licenses{mit}
				return entries
			},
			want: []string{"some-archive has license Apache-2.0, but is recorded with MIT"},
		},
		{
			name: "renamed",
			change: func(entries []Entry) []Entry {
				entries[1].Dependency = "old-archive"
				return entries
			},
			want: []string{
				"missing entry for some-archive",
				"stale entry for old-archive, which is no longer a dependency",
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := compare(test.change(slices.Clone(audited)), audited); !slices.Equal(got, test.want) {
				t.Errorf("compare() = %q, want %q", got, test.want)
			}
		})
	}
}

// repoRoot finds the directory containing both YAML files: the checkout root
// under `go test`, or the runfiles root under Bazel.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// First check upwards (works for `go test` and Bazel).
	curr := dir
	for range 8 {
		if _, err := os.Stat(filepath.Join(curr, "governance/licensing.yaml")); err == nil {
			return curr
		}
		curr = filepath.Dir(curr)
	}
	// In some test environments, the repo is in a subdirectory of the runfiles root.
	var found string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if rel, err := filepath.Rel(dir, path); err == nil && strings.Count(rel, string(filepath.Separator)) > 4 {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(filepath.ToSlash(path), "governance/licensing.yaml") {
			candidate := filepath.Dir(filepath.Dir(path))
			if _, err := os.Stat(filepath.Join(candidate, "tools/licensecheck/dependencies.yaml")); err == nil {
				found = candidate
				return fs.SkipAll
			}
		}
		return nil
	})
	if err == nil && found != "" {
		return found
	}
	t.Fatal("cannot find governance/licensing.yaml above or below the working directory")
	return ""
}

// TestLicensePolicy verifies that every dependency in dependencies.yaml
// either uses only licenses in governance/licensing.yaml's allowed_licenses,
// or is on its exceptions list.
func TestLicensePolicy(t *testing.T) {
	root := repoRoot(t)
	entries, err := readEntries(filepath.Join(root, "tools/licensecheck/dependencies.yaml"))
	if err != nil {
		t.Fatalf("cannot read dependencies.yaml: %v", err)
	}
	policy, err := ReadPolicy(filepath.Join(root, "governance/licensing.yaml"))
	if err != nil {
		t.Fatalf("cannot read licensing.yaml: %v", err)
	}
	for _, problem := range CheckPolicy(entries, policy) {
		t.Error(problem)
	}
}

func TestCheckPolicy(t *testing.T) {
	entries := []Entry{
		{Dependency: "a", License: Licenses{mit}},
		{Dependency: "b", License: Licenses{mpl2}},
		{Dependency: "c", License: Licenses{apache2, mpl2}},
		{Dependency: "d", License: Licenses{gpl2}},
	}
	policy := &Policy{
		AllowedLicenses: []License{apache2, mit},
		Exceptions: []Exception{
			{Dependency: "b", License: Licenses{mpl2}, ExceptionRationale: "vendored"},
			{Dependency: "c", License: Licenses{apache2, mpl2}, ExceptionRationale: "notices"},
		},
	}
	if problems := CheckPolicy(entries, policy); len(problems) != 1 || !strings.Contains(problems[0], "d uses disallowed licenses") {
		t.Errorf("CheckPolicy = %v, want a single problem for d", problems)
	}
	// A license mismatch, a stale exception, an unnecessary exception, and
	// the now-uncovered c and d are all flagged.
	policy.Exceptions = []Exception{
		{Dependency: "a", License: Licenses{mit}, ExceptionRationale: "redundant"},
		{Dependency: "b", License: Licenses{unlicense}, ExceptionRationale: "wrong license"},
		{Dependency: "z", License: Licenses{mpl2}, ExceptionRationale: "no longer a dependency"},
	}
	problems := CheckPolicy(entries, policy)
	for _, want := range []string{
		"unnecessary exception for a",
		"exception for b lists licenses Unlicense",
		"exception for z, which is not a dependency",
		"c uses disallowed licenses",
		"d uses disallowed licenses",
	} {
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, want) }) {
			t.Errorf("CheckPolicy = %v, missing problem %q", problems, want)
		}
	}
	if len(problems) != 5 {
		t.Errorf("CheckPolicy returned %d problems, want 5: %v", len(problems), problems)
	}
}

func TestArtifactLicensePolicy(t *testing.T) {
	e := Entry{Dependency: "bundle", License: Licenses{"LicenseRef-CodeQL-Bundle-2.27.1"}}
	policy := &Policy{AllowedLicenses: []License{mit}}
	if problems := CheckPolicy([]Entry{e}, policy); len(problems) != 1 || !strings.Contains(problems[0], "no exception") {
		t.Fatalf("CheckPolicy() = %v, want a missing exception", problems)
	}
	policy.Exceptions = []Exception{{Dependency: e.Dependency, License: e.License, ExceptionRationale: "Reviewed for this use."}}
	if problems := CheckPolicy([]Entry{e}, policy); len(problems) != 0 {
		t.Fatalf("CheckPolicy() = %v, want no problems", problems)
	}
}

// fakeBazel answers the queries of an audit for a workspace with one archive,
// two Go modules and one QEMU emulator.
func fakeBazel(outputBase string) Bazel {
	const goRepo = `{"canonicalName": "gazelle++go_deps+%[1]s", "repoRuleName": "go_repository", "originalName": "%[1]s", "attribute": [
		{"name": "importpath", "stringValue": "example.com/%[1]s"}, {"name": "version", "stringValue": "v1.1.0"}]}`
	const archive = `{"canonicalName": %q, "repoRuleName": "http_archive", "originalName": %q, "attribute": [
		{"name": "urls", "stringListValue": ["https://example.com/archive.tar.gz"]}, {"name": "sha256", "stringValue": "cafe"}]}`
	answers := map[string]string{
		"mod graph --depth=1 --extension_info=all --output=json": `{"extensionUsages": [
			{"key": "@@//:MODULE.bazel%@bazel_tools//tools/build_defs/repo:http.bzl http_archive", "used_repos": ["archive"]},
			{"key": "@@gazelle+//:extensions.bzl%go_deps", "used_repos": ["imported"]},
			{"key": "@@rules_python+//python/extensions:python.bzl%python", "used_repos": ["toolchain"]},
			{"key": "@@rules_qemu+//qemu/extension:qemu.bzl%qemu", "used_repos": ["qemu_user_toolchains"]}]}`,
		"mod dump_repo_mapping ": `{"archive": "+http_archive+archive", "imported": "gazelle++go_deps+imported", "qemu_user_toolchains": "qemu+hub"}`,
		"mod dump_repo_mapping gazelle++go_deps+imported": `{"imported": "gazelle++go_deps+imported", "indirect": "gazelle++go_deps+indirect",
			"config": "gazelle++go_deps+config", "unrelated": "gazelle++go_deps+unrelated", "tools": "gazelle++other+tools"}`,
		"mod dump_repo_mapping qemu+hub": `{"qemu_user_prebuilt_a": "qemu+a"}`,
		"mod show_repo --output=streamed_jsonproto @archive @@qemu+a": fmt.Sprintf(archive, "+http_archive+archive", "archive") + "\n" +
			fmt.Sprintf(archive, "qemu+a", "qemu_user_prebuilt_a"),
		"mod show_repo --output=streamed_jsonproto @@gazelle++go_deps+config @@gazelle++go_deps+imported @@gazelle++go_deps+indirect @@gazelle++go_deps+unrelated": `{"canonicalName": "gazelle++go_deps+config", "repoRuleName": "config"}` +
			fmt.Sprintf(goRepo, "imported") + fmt.Sprintf(goRepo, "indirect") + fmt.Sprintf(goRepo, "unrelated"),
		"fetch --repo=@@+http_archive+archive --repo=@@gazelle++go_deps+imported --repo=@@gazelle++go_deps+indirect":                 "",
		"fetch --repo=@@+http_archive+archive --repo=@@gazelle++go_deps+imported --repo=@@gazelle++go_deps+indirect --repo=@@qemu+a": "",
		"info output_base": outputBase + "\n",
	}
	return func(command string, args ...string) (string, error) {
		query := strings.Join(append([]string{command}, args...), " ")
		answer, ok := answers[query]
		if !ok {
			return "", fmt.Errorf("unexpected query %q", query)
		}
		return answer, nil
	}
}

func TestEnumerateErrors(t *testing.T) {
	goMod := filepath.Join(t.TempDir(), "go.mod")
	if err := os.WriteFile(goMod, []byte("module example.com/root\nrequire example.com/indirect v1.0.0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	errQuery := errors.New("query failed")
	for _, test := range []struct {
		name string
		// fail is a query that returns errQuery.
		fail string
		// old is replaced with new in every answer.
		old, new string
		wantErr  string
	}{
		{
			name:    "root mapping query",
			fail:    "mod dump_repo_mapping ",
			wantErr: errQuery.Error(),
		},
		{
			name:    "invalid root mapping",
			old:     `{"archive": "+http_archive+archive"`,
			new:     `{"archive"`,
			wantErr: "cannot parse repository mapping",
		},
		{
			name:    "QEMU toolchain not imported",
			old:     `"qemu_user_toolchains": "qemu+hub"`,
			new:     `"other": "qemu+hub"`,
			wantErr: "QEMU user toolchain repository is not imported",
		},
		{
			name:    "QEMU mapping query",
			fail:    "mod dump_repo_mapping qemu+hub",
			wantErr: errQuery.Error(),
		},
		{
			name:    "no QEMU emulators",
			old:     `"qemu_user_prebuilt_a": "qemu+a"`,
			wantErr: "QEMU user toolchain exposes no emulator archives",
		},
		{
			name:    "unsupported rule",
			old:     `"repoRuleName": "http_archive"`,
			new:     `"repoRuleName": "git_repository"`,
			wantErr: "unsupported repository rule git_repository for archive",
		},
		{
			name:    "no importpath",
			old:     "example.com/imported",
			wantErr: "go_repository gazelle++go_deps+imported has no importpath or version",
		},
		{
			name:    "no version",
			old:     "v1.1.0",
			wantErr: "go_repository gazelle++go_deps+imported has no importpath or version",
		},
		{
			name:    "aliased Go repo",
			old:     `"imported": "gazelle++go_deps+imported", "qemu_user_toolchains"`,
			new:     `"alias": "gazelle++go_deps+imported", "qemu_user_toolchains"`,
			wantErr: "cannot resolve Go repo imported",
		},
		{
			name:    "unreported Go repo",
			old:     `"canonicalName": "gazelle++go_deps+imported"`,
			new:     `"canonicalName": "gazelle++go_deps+unrelated"`,
			wantErr: "bazel mod show_repo reported no go_repository for [gazelle++go_deps+imported]",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := fakeBazel(t.TempDir())
			replaced := false
			bazel := func(command string, args ...string) (string, error) {
				if command+" "+strings.Join(args, " ") == test.fail {
					return "", errQuery
				}
				answer, err := fake(command, args...)
				if test.old != "" && strings.Contains(answer, test.old) {
					replaced = true
					answer = strings.ReplaceAll(answer, test.old, test.new)
				}
				return answer, err
			}
			got, err := enumerate(Paths{GoMod: goMod}, bazel)
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Errorf("enumerate() = %+v, %v, want error containing %q", got, err, test.wantErr)
			}
			if test.old != "" && !replaced {
				t.Errorf("no answer contains %q", test.old)
			}
		})
	}
}

func TestFetchAndVerify(t *testing.T) {
	const url = "https://example.com/archive.tar.gz"
	want := []Entry{
		{Dependency: "archive", Version: url, SHA256: "cafe", License: Licenses{mit}, LicenseSource: "LICENSE"},
		// go.mod requires v1.0.0 of both modules.
		{Dependency: "example.com/imported", Version: "v1.1.0", License: Licenses{bsd3}},
		{Dependency: "example.com/indirect", Version: "v1.1.0", License: Licenses{mit}},
		{Dependency: "example.com/provided", Version: "v1.0.0", License: Licenses{apache2}, LicenseSource: "https://example.com/provided"},
		{Dependency: "qemu_user_prebuilt_a", Version: url, SHA256: "cafe", License: Licenses{gpl2}, LicenseSource: "https://example.com/COPYING"},
	}
	for _, test := range []struct {
		name string
		// change edits the catalog before the audit.
		change func([]Entry) []Entry
		// verifyErr and fetchErr are empty if the mode must succeed.
		verifyErr, fetchErr string
		// kept is set if fetch must not repair the change.
		kept bool
	}{
		{
			name:   "current",
			change: func(entries []Entry) []Entry { return entries },
		},
		{
			name: "wrong license",
			change: func(entries []Entry) []Entry {
				entries[1].License = Licenses{mit}
				return entries
			},
			verifyErr: "1 problems",
		},
		{
			name:      "missing entry",
			change:    func(entries []Entry) []Entry { return slices.Delete(entries, 2, 3) },
			verifyErr: "1 problems",
		},
		{
			name: "missing notice",
			change: func(entries []Entry) []Entry {
				entries[0].LicenseSource = "COPYING"
				return entries
			},
			verifyErr: "1 problems",
			fetchErr:  "1 problems",
			kept:      true,
		},
		{
			name: "reviewed version changed",
			change: func(entries []Entry) []Entry {
				entries[3].Version = "v0.9.0"
				return entries
			},
			verifyErr: "1 problems",
			fetchErr:  "1 problems",
			kept:      true,
		},
		{
			name: "reviewed sha256 changed",
			change: func(entries []Entry) []Entry {
				entries[4].SHA256 = "beef"
				return entries
			},
			verifyErr: "1 problems",
			fetchErr:  "1 problems",
			kept:      true,
		},
		{
			name:      "duplicate entry",
			change:    func(entries []Entry) []Entry { return append(entries, entries[0]) },
			verifyErr: "duplicate entry for archive",
			fetchErr:  "duplicate entry for archive",
			kept:      true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, text string) string {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(text), 0644); err != nil {
					t.Fatal(err)
				}
				return path
			}
			write("external/+http_archive+archive/LICENSE", udiffMIT)
			write("external/gazelle++go_deps+imported/LICENSE", udiffBSD)
			write("external/gazelle++go_deps+indirect/LICENSE", udiffMIT)
			p := Paths{
				GoMod:  write("go.mod", "module example.com/root\nrequire (\nexample.com/imported v1.0.0\nexample.com/indirect v1.0.0\nexample.com/provided v1.0.0\n)\n"),
				YAML:   filepath.Join(dir, "dependencies.yaml"),
				Policy: write("licensing.yaml", "allowed_licenses: [Apache-2.0, BSD-3-Clause, GPL-2.0-only, MIT]\n"),
			}
			before := test.change(slices.Clone(want))
			if err := writeEntries(p.YAML, before); err != nil {
				t.Fatal(err)
			}
			bazel := fakeBazel(dir)
			check := func(mode string, err error, want string) {
				t.Helper()
				if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
					t.Errorf("%s = %v, want error containing %q", mode, err, want)
				}
			}
			check("Verify()", Verify(p, bazel), test.verifyErr)
			check("Fetch()", Fetch(p, bazel), test.fetchErr)
			after, err := readEntries(p.YAML)
			if err != nil {
				t.Fatal(err)
			}
			wantAfter := want
			if test.kept {
				wantAfter = before
			}
			if !slices.EqualFunc(after, wantAfter, func(a, b Entry) bool { return reflect.DeepEqual(a, b) }) {
				t.Errorf("Fetch() wrote %+v, want %+v", after, wantAfter)
			}
		})
	}
}

// TestFirstFetch checks that a fetch without a catalog reports, for each
// dependency that it cannot classify, the version and hash that its entry needs.
func TestFirstFetch(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, fstest.MapFS{
		"go.mod":                                     {Data: []byte("module example.com/root\nrequire (\nexample.com/imported v1.0.0\nexample.com/indirect v1.0.0\nexample.com/provided v1.0.0\n)\n")},
		"external/+http_archive+archive/LICENSE":     {Data: []byte(udiffMIT)},
		"external/gazelle++go_deps+imported/LICENSE": {Data: []byte(udiffBSD)},
		"external/gazelle++go_deps+indirect/LICENSE": {Data: []byte(udiffMIT)},
		"external/qemu+a/README":                     {Data: []byte("An emulator.")},
	}); err != nil {
		t.Fatal(err)
	}
	const url = "https://example.com/archive.tar.gz"
	p := Paths{
		GoMod: filepath.Join(dir, "go.mod"),
		YAML:  filepath.Join(dir, "dependencies.yaml"),
	}
	bazel := fakeBazel(dir)

	_, problems, err := audit(p, bazel, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{
		`example.com/provided: version "v1.0.0", sha256 "": no Bazel repo contains this Go module; set license_source`,
		`qemu_user_prebuilt_a: version "` + url + `", sha256 "cafe": no license notice at the root; set license_source`,
	}; !slices.Equal(problems, want) {
		t.Errorf("audit() reported %q, want %q", problems, want)
	}

	if err := Fetch(p, bazel); err == nil || !strings.Contains(err.Error(), "2 problems") {
		t.Errorf("Fetch() = %v, want 2 problems", err)
	}
	got, err := readEntries(p.YAML)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Entry{
		{Dependency: "archive", Version: url, SHA256: "cafe", License: Licenses{mit}},
		{Dependency: "example.com/imported", Version: "v1.1.0", License: Licenses{bsd3}},
		{Dependency: "example.com/indirect", Version: "v1.1.0", License: Licenses{mit}},
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("Fetch() wrote %+v, want %+v", got, want)
	}
}

func TestValidateSource(t *testing.T) {
	for _, test := range []struct {
		source string
		valid  bool
	}{
		{source: "", valid: true},
		{source: "LICENSE", valid: true},
		{source: "docs/LICENSE.txt", valid: true},
		{source: "https://example.com/LICENSE", valid: true},
		{source: "https://"},
		{source: "https:///LICENSE"},
		{source: "https://:443/LICENSE"},
		{source: "https:example.com"},
		{source: "https://example.com:port"},
		{source: "http://example.com/LICENSE"},
	} {
		path := filepath.Join(t.TempDir(), "dependencies.yaml")
		if err := writeEntries(path, []Entry{{Dependency: "archive", License: Licenses{mit}, LicenseSource: test.source}}); err != nil {
			t.Fatal(err)
		}
		if _, err := readEntries(path); (err == nil) != test.valid {
			t.Errorf("readEntries() with license_source %q = %v, want valid = %t", test.source, err, test.valid)
		}
	}
}

func TestValidateLicenses(t *testing.T) {
	for _, test := range []struct {
		licenses Licenses
		wantErr  string
	}{
		{licenses: Licenses{"LicenseRef-CodeQL-Bundle-2.27.1", mit}},
		{wantErr: "no license"},
		{licenses: Licenses{"LicenseRef-Code_QL"}, wantErr: "unknown license"},
		{licenses: Licenses{"LicenceRef-CodeQL"}, wantErr: "unknown license"},
		{licenses: Licenses{mit, apache2}, wantErr: "not sorted and unique"},
		{licenses: Licenses{mit, mit}, wantErr: "not sorted and unique"},
	} {
		err := test.licenses.validate()
		if test.wantErr == "" && err != nil || test.wantErr != "" && (err == nil || !strings.Contains(err.Error(), test.wantErr)) {
			t.Errorf("%v.validate() = %v, want error containing %q", test.licenses, err, test.wantErr)
		}
	}
}

func TestQemuUserRepoRefs(t *testing.T) {
	// A public hub maps indirect repos that the root module cannot import by
	// apparent name. Firmware and system tools are outside this user-mode audit.
	mapping := map[string]string{
		"qemu_user_prebuilt_linux_amd64_aarch64": "rules_qemu++qemu+arm",
		"qemu_user_prebuilt_linux_arm64_x86_64":  "rules_qemu++qemu+x86",
		"qemu_user_toolchains":                   "rules_qemu++qemu+hub",
		"qemu_system_data_prebuilt_linux_amd64":  "rules_qemu++qemu+firmware",
		"qemu_img_prebuilt_linux_amd64":          "rules_qemu++qemu+img",
	}
	got, err := qemuUserRepoRefs(mapping)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"@@rules_qemu++qemu+arm", "@@rules_qemu++qemu+x86"}
	if !slices.Equal(got, want) {
		t.Errorf("qemuUserRepoRefs() = %v, want %v", got, want)
	}
	for _, invalid := range []map[string]string{
		{},
		{"qemu_user_toolchains": "rules_qemu++qemu+hub"},
		{"qemu_user_prebuilt_linux_amd64_aarch64": ""},
	} {
		if _, err := qemuUserRepoRefs(invalid); err == nil {
			t.Errorf("qemuUserRepoRefs(%v) succeeded, want missing archive identity error", invalid)
		}
	}
}
