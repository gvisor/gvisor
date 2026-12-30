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

// Package licensecheck audits the licenses of gVisor's external dependencies.
//
// Dependencies are enumerated with `bazel mod`: the root module's direct
// bazel_deps, the http_archive/http_file repos declared in MODULE.bazel, the Go
// repos imported from the go_deps extension or required by go.mod, and the
// user-mode archives exposed by the QEMU toolchain.
//
// The audit asks Bazel to fetch these repos and classifies the license notices
// at their roots. Bazel checks each download against its pinned hash, so the
// audited text is the text in the source that gVisor builds. Fetch writes the
// result to a YAML file. Verify compares the result with that file.
//
// Some archives do not contain their license, and some licenses need a person
// to interpret them. The license_source field of an entry handles both cases;
// see Entry.
package licensecheck

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/modfile"
	yaml "gopkg.in/yaml.v3"
)

// Paths locates the audit's inputs and output, relative to the repo root.
type Paths struct {
	GoMod  string
	YAML   string
	Policy string
}

// Entry records the license of a single dependency.
type Entry struct {
	Dependency string `yaml:"dependency"`
	// Version is a Go module version or an archive URL.
	Version string `yaml:"version"`
	// SHA256 is the hash that Bazel pins for an archive. It is empty for Go
	// modules. Bazel checks these against a sum for the selected version, which
	// can come from the go.sum file of another Bazel module.
	SHA256  string   `yaml:"sha256,omitempty"`
	License Licenses `yaml:"license"`
	// LicenseSource replaces the default source of the license, which is all
	// notices at the root of the dependency. It is either the path of one file
	// in the dependency, or the https URL of terms that a person reviewed. The
	// audit does not read the URL: it keeps the recorded license while Version
	// and SHA256 match the dependency, and fails when they change.
	LicenseSource string `yaml:"license_source,omitempty"`
}

// reviewed returns whether a person, not the classifier, chose the license.
func (e Entry) reviewed() bool {
	return strings.HasPrefix(e.LicenseSource, "https://")
}

// validateSource checks that LicenseSource is a path or a complete https URL.
func (e Entry) validateSource() error {
	u, err := url.Parse(e.LicenseSource)
	if err != nil {
		return fmt.Errorf("%s: license_source: %w", e.Dependency, err)
	}
	if u.Scheme != "" && (!e.reviewed() || u.Hostname() == "") {
		return fmt.Errorf("%s: license_source %q is neither a path nor a complete https URL", e.Dependency, e.LicenseSource)
	}
	return nil
}

// License is a recognized SPDX identifier or a document-local LicenseRef.
type License string

const (
	apache2     License = "Apache-2.0"
	apache2LLVM License = "Apache-2.0 WITH LLVM-exception"
	bsd2        License = "BSD-2-Clause"
	bsd3        License = "BSD-3-Clause"
	bsd4        License = "BSD-4-Clause"
	cc0         License = "CC0-1.0"
	gpl2        License = "GPL-2.0-only"
	gpl3        License = "GPL-3.0-only"
	isc         License = "ISC"
	lgpl21      License = "LGPL-2.1-only"
	lgpl3       License = "LGPL-3.0-only"
	mit         License = "MIT"
	mpl2        License = "MPL-2.0"
	ncsa        License = "NCSA"
	spencer94   License = "Spencer-94"
	unlicense   License = "Unlicense"
	// noAssertion is the SPDX token for dependencies to which no software
	// license applies, e.g. a certificate bundle.
	noAssertion License = "NOASSERTION"
)

// knownLicenses is the set of known license identifiers.
var knownLicenses = map[License]struct{}{
	apache2:     {},
	apache2LLVM: {},
	bsd2:        {},
	bsd3:        {},
	bsd4:        {},
	cc0:         {},
	gpl2:        {},
	gpl3:        {},
	isc:         {},
	lgpl21:      {},
	lgpl3:       {},
	mit:         {},
	mpl2:        {},
	ncsa:        {},
	spencer94:   {},
	unlicense:   {},
	noAssertion: {},
}

// Licenses is the sorted set of licenses that apply to a dependency. It
// marshals as a plain string when there is a single license and as a list
// otherwise.
type Licenses []License

// String implements fmt.Stringer.String.
func (l Licenses) String() string {
	s := make([]string, len(l))
	for i, license := range l {
		s[i] = string(license)
	}
	return strings.Join(s, ", ")
}

// MarshalYAML implements yaml.Marshaler.MarshalYAML.
func (l Licenses) MarshalYAML() (any, error) {
	if len(l) == 1 {
		return string(l[0]), nil
	}
	s := make([]string, len(l))
	for i, license := range l {
		s[i] = string(license)
	}
	return s, nil
}

// UnmarshalYAML implements yaml.Unmarshaler.UnmarshalYAML.
func (l *Licenses) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		var s string
		if err := node.Decode(&s); err != nil {
			return err
		}
		*l = Licenses{License(s)}
		return nil
	case yaml.SequenceNode:
		var s []string
		if err := node.Decode(&s); err != nil {
			return err
		}
		if len(s) < 2 {
			return errors.New("a license list must have at least two entries; use a plain string for a single license")
		}
		*l = make(Licenses, len(s))
		for i, license := range s {
			(*l)[i] = License(license)
		}
		return nil
	default:
		return errors.New("license must be a string or a list of strings")
	}
}

// dep is a single external dependency.
type dep struct {
	name    string
	version string // See Entry.Version.
	sha256  string // See Entry.SHA256.
	repo    string // Canonical name of the Bazel repo; empty if there is none.
	// goModule is set for Go modules, and not for archives.
	goModule bool
}

const yamlHeader = `# Licenses of gVisor's external dependencies, as declared in MODULE.bazel and
# go.mod.
# Regenerate with: bazel run //tools/licensecheck/main:licensecheck -- --mode=fetch
# In the Make builder, use: make license-check ARGS=--mode=fetch
# Check with: make license-check
#
# The license comes from the notices at the root of the source that Bazel fetches.
# To use a different source, set license_source by hand to one of:
# - The path of one file in the dependency, for example to select one option of a
#   dual license.
# - The https URL of terms that you reviewed, for example when the dependency does
#   not contain its license. Then also set license, version and sha256 by hand, and
#   review the terms again when the version or sha256 changes.
# Fetch keeps license_source.
`

// Fetch audits every dependency and rewrites the YAML file.
func Fetch(p Paths, bazel Bazel) error {
	recorded, err := readEntries(p.YAML)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	entries, problems, err := audit(p, bazel, recorded)
	if err != nil {
		return err
	}
	if err := writeEntries(p.YAML, entries); err != nil {
		return err
	}
	return report(problems, fmt.Sprintf("edit or add these entries of %s by hand", p.YAML))
}

// Verify checks that the YAML file matches a new audit and conforms to the
// policy.
func Verify(p Paths, bazel Bazel) error {
	recorded, err := readEntries(p.YAML)
	if err != nil {
		return err
	}
	policy, err := ReadPolicy(p.Policy)
	if err != nil {
		return err
	}
	entries, problems, err := audit(p, bazel, recorded)
	if err != nil {
		return err
	}
	problems = slices.Concat(problems, compare(recorded, entries), CheckPolicy(recorded, policy))
	if err := report(problems, fmt.Sprintf("regenerate %s with licensecheck --mode=fetch, or amend %s", p.YAML, p.Policy)); err != nil {
		return err
	}
	fmt.Printf("the licenses of all %d dependencies match %s and conform to %s\n", len(entries), p.YAML, p.Policy)
	return nil
}

// report prints the problems and returns an error with advice if there are any.
func report(problems []string, advice string) error {
	if len(problems) == 0 {
		return nil
	}
	slices.Sort(problems)
	for _, problem := range problems {
		fmt.Fprintln(os.Stderr, problem)
	}
	return fmt.Errorf("%d problems; %s", len(problems), advice)
}

// audit returns the entry of every dependency, and one problem for each
// dependency whose license it cannot determine. Such a dependency keeps its
// recorded entry, if any.
func audit(p Paths, bazel Bazel, recorded []Entry) ([]Entry, []string, error) {
	byName := make(map[string]Entry)
	for _, e := range recorded {
		if _, ok := byName[e.Dependency]; ok {
			return nil, nil, fmt.Errorf("duplicate entry for %s in %s", e.Dependency, p.YAML)
		}
		byName[e.Dependency] = e
	}
	deps, err := enumerate(p, bazel)
	if err != nil {
		return nil, nil, err
	}
	var repos []string
	for _, d := range deps {
		if d.repo != "" && !byName[d.name].reviewed() {
			repos = append(repos, "--repo=@@"+d.repo)
		}
	}
	if len(repos) > 0 {
		if _, err := bazel("fetch", repos...); err != nil {
			return nil, nil, err
		}
	}
	outputBase, err := bazel("info", "output_base")
	if err != nil {
		return nil, nil, err
	}
	external := filepath.Join(strings.TrimSpace(outputBase), "external")

	var entries []Entry
	var problems []string
	for _, d := range deps {
		old, ok := byName[d.name]
		licenses, err := d.licenses(external, old)
		if err != nil {
			// A new dependency has no entry, so the problem has all that a
			// person needs to write one.
			problems = append(problems, fmt.Sprintf("%s: version %q, sha256 %q: %v", d.name, d.version, d.sha256, err))
			if ok {
				entries = append(entries, old)
			}
			continue
		}
		entries = append(entries, Entry{
			Dependency:    d.name,
			Version:       d.version,
			SHA256:        d.sha256,
			License:       licenses,
			LicenseSource: old.LicenseSource,
		})
	}
	return entries, problems, nil
}

// licenses returns the licenses of a dependency. external is the directory of
// the fetched repos.
func (d dep) licenses(external string, recorded Entry) (Licenses, error) {
	if recorded.reviewed() {
		if recorded.Version != d.version || recorded.SHA256 != d.sha256 {
			return nil, fmt.Errorf("license_source was reviewed for version %q, sha256 %q; review it again", recorded.Version, recorded.SHA256)
		}
		return recorded.License, recorded.License.validate()
	}
	if d.repo == "" {
		return nil, errors.New("no Bazel repo contains this Go module; set license_source")
	}
	return readLicenses(os.DirFS(filepath.Join(external, d.repo)), recorded.LicenseSource, d.goModule)
}

// licenseRefRE matches a reference to terms that are not on the SPDX list
// (SPDX 2.3, Annex D).
var licenseRefRE = regexp.MustCompile(`^LicenseRef-[A-Za-z0-9.-]+$`)

// validate checks licenses that a person recorded.
func (l Licenses) validate() error {
	if len(l) == 0 {
		return errors.New("no license")
	}
	for i, license := range l {
		if _, ok := knownLicenses[license]; !ok && !licenseRefRE.MatchString(string(license)) {
			return fmt.Errorf("unknown license %q", license)
		}
		if i > 0 && l[i-1] >= license {
			return errors.New("licenses are not sorted and unique")
		}
	}
	return nil
}

// compare returns one problem per recorded entry that is missing, stale or
// different from the audited one.
func compare(recorded, audited []Entry) []string {
	byName := make(map[string]Entry)
	for _, e := range recorded {
		byName[e.Dependency] = e
	}
	var problems []string
	for _, want := range audited {
		got, ok := byName[want.Dependency]
		delete(byName, want.Dependency)
		if !ok {
			problems = append(problems, fmt.Sprintf("missing entry for %s", want.Dependency))
			continue
		}
		if got.Version != want.Version {
			problems = append(problems, fmt.Sprintf("%s has version %q, but is recorded as %q", want.Dependency, want.Version, got.Version))
		}
		if got.SHA256 != want.SHA256 {
			problems = append(problems, fmt.Sprintf("%s has sha256 %q, but is recorded with %q", want.Dependency, want.SHA256, got.SHA256))
		}
		if !slices.Equal(got.License, want.License) {
			problems = append(problems, fmt.Sprintf("%s has license %v, but is recorded with %v", want.Dependency, want.License, got.License))
		}
	}
	for name := range byName {
		problems = append(problems, fmt.Sprintf("stale entry for %s, which is no longer a dependency", name))
	}
	return problems
}

// enumerate returns all external dependencies, sorted by name.
func enumerate(p Paths, bazel Bazel) ([]dep, error) {
	graphOut, err := bazel("mod", "graph", "--depth=1", "--extension_info=all", "--output=json")
	if err != nil {
		return nil, err
	}
	var graph modGraph
	if err := json.Unmarshal([]byte(graphOut), &graph); err != nil {
		return nil, fmt.Errorf("cannot parse bazel mod graph output: %w", err)
	}
	refs, importedGoRepos, err := graph.repoRefs(bazel)
	if err != nil {
		return nil, err
	}
	repos, err := bazel.showRepos(refs)
	if err != nil {
		return nil, err
	}
	var deps []dep
	for _, repo := range repos {
		switch repo.Rule {
		case "http_archive", "http_file", "llvm_project_archive":
			d, err := repo.archive()
			if err != nil {
				return nil, err
			}
			deps = append(deps, d)
		case "local_repository", "new_local_repository":
			// Local paths are part of the gVisor checkout, not external
			// dependencies.
		default:
			return nil, fmt.Errorf("unsupported repository rule %s for %s", repo.Rule, repo.name())
		}
	}
	modules, err := goModules(p.GoMod, bazel, importedGoRepos)
	if err != nil {
		return nil, err
	}
	deps = append(deps, modules...)
	slices.SortFunc(deps, func(a, b dep) int { return strings.Compare(a.name, b.name) })
	for i := 1; i < len(deps); i++ {
		if deps[i].name == deps[i-1].name {
			return nil, fmt.Errorf("duplicate dependency name %q", deps[i].name)
		}
	}
	return deps, nil
}

// goModules returns the Go modules that the root module imports or that go.mod
// requires.
func goModules(goModPath string, bazel Bazel, imported []string) ([]dep, error) {
	data, err := os.ReadFile(goModPath)
	if err != nil {
		return nil, err
	}
	goMod, err := modfile.Parse(goModPath, data, nil)
	if err != nil {
		return nil, err
	}
	required := make(map[string]string)
	for _, r := range goMod.Require {
		required[r.Mod.Path] = r.Mod.Version
	}
	var deps []dep
	if len(imported) > 0 {
		root, err := bazel.repoMapping("")
		if err != nil {
			return nil, err
		}
		direct := make(map[string]struct{})
		for _, name := range imported {
			canonical := root[name]
			if canonical == "" {
				return nil, fmt.Errorf("cannot resolve Go repo %s: the root module imports it under another name", name)
			}
			direct[canonical] = struct{}{}
		}
		// Indirect requirements have repos too, but the root module does not
		// import them. The repos of one extension can all refer to each other.
		siblings, err := bazel.repoMapping(root[imported[0]])
		if err != nil {
			return nil, err
		}
		prefix := strings.TrimSuffix(root[imported[0]], imported[0])
		var refs []string
		for _, canonical := range siblings {
			if strings.HasPrefix(canonical, prefix) {
				refs = append(refs, "@@"+canonical)
			}
		}
		slices.Sort(refs)
		repos, err := bazel.showRepos(slices.Compact(refs))
		if err != nil {
			return nil, err
		}
		for _, repo := range repos {
			if repo.Rule != "go_repository" {
				// The extension also creates its own configuration repo.
				continue
			}
			path, version := repo.attr("importpath"), repo.attr("version")
			_, isRequired := required[path]
			if _, isDirect := direct[repo.CanonicalName]; !isDirect && !isRequired {
				// Only other Bazel modules need it.
				continue
			}
			if path == "" || version == "" {
				return nil, fmt.Errorf("go_repository %s has no importpath or version", repo.CanonicalName)
			}
			delete(required, path)
			delete(direct, repo.CanonicalName)
			// The version can be higher than in go.mod, because Bazel also
			// considers the requirements of other Bazel modules.
			deps = append(deps, dep{name: path, version: version, repo: repo.CanonicalName, goModule: true})
		}
		if len(direct) > 0 {
			return nil, fmt.Errorf("bazel mod show_repo reported no go_repository for %v", slices.Sorted(maps.Keys(direct)))
		}
	}
	// The go_deps extension creates no repo for a Go module that is also a
	// Bazel module.
	for path, version := range required {
		deps = append(deps, dep{name: path, version: version, goModule: true})
	}
	return deps, nil
}

// Bazel runs a Bazel command and returns its standard output.
type Bazel func(command string, args ...string) (string, error)

// NewBazel returns a Bazel that runs the client with the startup options in
// client, and passes options to every command.
func NewBazel(client, options []string) Bazel {
	return func(command string, args ...string) (string, error) {
		cmd := exec.Command(client[0], slices.Concat(client[1:], []string{command}, options, args)...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("cannot run bazel %s: %w\n%s", command, err, stderr.String())
		}
		return stdout.String(), nil
	}
}

// repoMapping returns the canonical names of the repos visible to repo, by
// apparent name.
func (bazel Bazel) repoMapping(repo string) (map[string]string, error) {
	out, err := bazel("mod", "dump_repo_mapping", repo)
	if err != nil {
		return nil, err
	}
	var mapping map[string]string
	if err := json.Unmarshal([]byte(out), &mapping); err != nil {
		return nil, fmt.Errorf("cannot parse repository mapping of %q: %w", repo, err)
	}
	return mapping, nil
}

// showRepos returns the definitions of the given repos.
func (bazel Bazel) showRepos(refs []string) ([]repoInfo, error) {
	out, err := bazel("mod", slices.Concat([]string{"show_repo", "--output=streamed_jsonproto"}, refs)...)
	if err != nil {
		return nil, err
	}
	var repos []repoInfo
	for decoder := json.NewDecoder(strings.NewReader(out)); ; {
		var repo repoInfo
		if err := decoder.Decode(&repo); errors.Is(err, io.EOF) {
			return repos, nil
		} else if err != nil {
			return nil, fmt.Errorf("cannot parse bazel mod show_repo output: %w", err)
		}
		repos = append(repos, repo)
	}
}

// modGraph is the subset of `bazel mod graph --output=json` that enumerate
// uses.
type modGraph struct {
	Dependencies []struct {
		Key string `json:"key"` // "name@version".
	} `json:"dependencies"`
	ExtensionUsages []struct {
		Key       string   `json:"key"`
		UsedRepos []string `json:"used_repos"`
	} `json:"extensionUsages"`
}

// repoRefs selects the archives imported by the root module, as arguments for
// showRepos, and the names of the Go repos that it imports.
func (graph *modGraph) repoRefs(bazel Bazel) (refs, goRepos []string, _ error) {
	for _, m := range graph.Dependencies {
		refs = append(refs, m.Key)
	}
	for _, u := range graph.ExtensionUsages {
		switch {
		case strings.HasPrefix(u.Key, "@@//:MODULE.bazel%") &&
			(strings.HasSuffix(u.Key, " http_archive") || strings.HasSuffix(u.Key, " http_file")),
			// The public LLVM source extension supplies linked Clang libraries.
			u.Key == "@@llvm+//extensions:llvm.bzl%llvm":
			for _, r := range u.UsedRepos {
				refs = append(refs, "@"+r)
			}
		case strings.HasSuffix(u.Key, "%go_deps"):
			goRepos = append(goRepos, u.UsedRepos...)
		case strings.HasSuffix(u.Key, "%pip"):
			return nil, nil, fmt.Errorf("pip extension %s requires wheel license auditing", u.Key)
		case strings.HasSuffix(u.Key, "//qemu/extension:qemu.bzl%qemu"):
			// The public user toolchain refers to indirect archive repos. Audit
			// its complete user-mode family, including unselected architectures.
			root, err := bazel.repoMapping("")
			if err != nil {
				return nil, nil, err
			}
			hub := root["qemu_user_toolchains"]
			if hub == "" {
				return nil, nil, errors.New("QEMU user toolchain repository is not imported")
			}
			mapping, err := bazel.repoMapping(hub)
			if err != nil {
				return nil, nil, err
			}
			qemuRefs, err := qemuUserRepoRefs(mapping)
			if err != nil {
				return nil, nil, err
			}
			refs = append(refs, qemuRefs...)
		default:
			// Toolchain extensions (python, go_sdk, ...) are not audited.
		}
	}
	return refs, goRepos, nil
}

func qemuUserRepoRefs(mapping map[string]string) ([]string, error) {
	var refs []string
	for name, canonical := range mapping {
		if !strings.HasPrefix(name, "qemu_user_prebuilt_") {
			continue
		}
		if canonical == "" {
			return nil, fmt.Errorf("QEMU archive %s has no canonical repository name", name)
		}
		refs = append(refs, "@@"+canonical)
	}
	if len(refs) == 0 {
		return nil, errors.New("QEMU user toolchain exposes no emulator archives")
	}
	slices.Sort(refs)
	return refs, nil
}

// repoInfo is the subset of a repo definition in `bazel mod show_repo
// --output=streamed_jsonproto` that enumerate uses.
type repoInfo struct {
	CanonicalName string `json:"canonicalName"`
	Rule          string `json:"repoRuleName"`
	ModuleKey     string `json:"moduleKey"`    // "name@version", for modules.
	OriginalName  string `json:"originalName"` // For repos of an extension.
	Attributes    []struct {
		Name   string   `json:"name"`
		String string   `json:"stringValue"`
		List   []string `json:"stringListValue"`
	} `json:"attribute"`
}

// name returns the name of the repo in the YAML file.
func (r repoInfo) name() string {
	if module, _, ok := strings.Cut(r.ModuleKey, "@"); ok {
		return module
	}
	return r.OriginalName
}

// attr returns the value of a string attribute.
func (r repoInfo) attr(name string) string {
	for _, a := range r.Attributes {
		if a.Name == name {
			return a.String
		}
	}
	return ""
}

// archive returns the dependency that an archive repo downloads.
func (r repoInfo) archive() (dep, error) {
	var urls []string
	if url := r.attr("url"); url != "" {
		urls = append(urls, url)
	}
	for _, a := range r.Attributes {
		if a.Name == "urls" {
			urls = append(urls, a.List...)
		}
	}
	if len(urls) == 0 {
		return dep{}, fmt.Errorf("%s has no URL", r.name())
	}
	// Bazel puts the URLs of module mirrors first. Prefer the origin.
	url := urls[0]
	if i := slices.IndexFunc(urls, func(u string) bool { return strings.HasPrefix(u, "https://github.com/") }); i >= 0 {
		url = urls[i]
	}
	sha256 := r.attr("sha256")
	if integrity, ok := strings.CutPrefix(r.attr("integrity"), "sha256-"); ok && sha256 == "" {
		b, err := base64.StdEncoding.DecodeString(integrity)
		if err != nil {
			return dep{}, fmt.Errorf("%s has an invalid integrity: %w", r.name(), err)
		}
		sha256 = hex.EncodeToString(b)
	}
	if sha256 == "" {
		return dep{}, fmt.Errorf("%s has no SHA-256", r.name())
	}
	return dep{name: r.name(), version: url, sha256: sha256, repo: r.CanonicalName}, nil
}

// readLicenses classifies the file at source or, if source is empty, each
// license notice at the root of a repo, including files that split grants
// between names such as LICENSE-BSD and LICENSE-MIT. The README of a Go module
// may carry the grant when there are no primary notices; it must not override
// them. The README of an archive is not used: the terms can be in a place that
// the audit does not search, while the README only describes a bundled part.
func readLicenses(repo fs.FS, source string, goModule bool) (Licenses, error) {
	notices := []string{source}
	if source == "" {
		files, err := fs.ReadDir(repo, ".")
		if err != nil {
			return nil, err
		}
		notices = nil
		var readmes []string
		for _, f := range files {
			name := f.Name()
			// Go source files such as license.go are not license notices.
			if f.IsDir() || strings.HasSuffix(name, ".go") {
				continue
			}
			stem := strings.ToUpper(name)
			if i := strings.IndexAny(stem, ".-_"); i >= 0 {
				stem = stem[:i]
			}
			switch stem {
			case "LICENSE", "LICENCE", "COPYING":
				notices = append(notices, name)
			case "README":
				readmes = append(readmes, name)
			}
		}
		if len(notices) == 0 && goModule {
			notices = readmes
		}
		if len(notices) == 0 {
			return nil, errors.New("no license notice at the root; set license_source")
		}
	}
	var licenses Licenses
	for _, name := range notices {
		text, err := fs.ReadFile(repo, name)
		if err != nil {
			return nil, err
		}
		ids, err := classify(string(text))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		licenses = append(licenses, ids...)
	}
	slices.Sort(licenses)
	return slices.Compact(licenses), nil
}

// classify maps license text to the set of licenses it contains.
// Detection looks for phrases unique to each license and reports all that
// match. The GNU patterns match the dated titles of the full license texts,
// so that passing references (e.g. in MPL-2.0's "Secondary License" clause)
// do not trigger them.
func classify(text string) (Licenses, error) {
	t := strings.ToLower(strings.Join(strings.Fields(text), " "))
	var ids Licenses
	if strings.Contains(t, "apache license") && strings.Contains(t, "version 2.0") {
		if strings.Contains(t, "llvm exceptions") {
			ids = append(ids, apache2LLVM)
		} else {
			ids = append(ids, apache2)
		}
	}
	if strings.Contains(t, "permission is hereby granted, free of charge") {
		ids = append(ids, mit)
	}
	if strings.Contains(t, "redistribution and use in source and binary forms") {
		switch {
		case strings.Contains(t, "all advertising materials"):
			ids = append(ids, bsd4)
		case strings.Contains(t, "neither the name"), strings.Contains(t, "the name of the author may not be used"):
			ids = append(ids, bsd3)
		default:
			ids = append(ids, bsd2)
		}
	}
	if strings.Contains(t, "cc0 1.0 universal") {
		ids = append(ids, cc0)
	}
	if strings.Contains(t, "mozilla public license version 2.0") {
		ids = append(ids, mpl2)
	}
	if strings.Contains(t, "gnu lesser general public license version 2.1, february 1999") {
		ids = append(ids, lgpl21)
	}
	if strings.Contains(t, "gnu lesser general public license version 3, 29 june 2007") {
		ids = append(ids, lgpl3)
	}
	if strings.Contains(t, "gnu general public license version 2, june 1991") {
		ids = append(ids, gpl2)
	}
	if strings.Contains(t, "gnu general public license version 3, 29 june 2007") {
		ids = append(ids, gpl3)
	}
	if strings.Contains(t, "permission to use, copy, modify") && strings.Contains(t, "distribute this software for any purpose") {
		ids = append(ids, isc)
	}
	if strings.Contains(t, "this is free and unencumbered software") {
		ids = append(ids, unlicense)
	}
	if len(ids) == 0 {
		return nil, errors.New("cannot classify license text")
	}
	slices.Sort(ids)
	return ids, nil
}

// Policy is a dependency licensing policy (governance/licensing.yaml).
type Policy struct {
	AllowedLicenses []License   `yaml:"allowed_licenses"`
	Exceptions      []Exception `yaml:"exceptions"`
}

// Exception allows one dependency to use licenses outside
// Policy.AllowedLicenses. License must match the dependency's entry exactly,
// so that license changes appear during review.
type Exception struct {
	Dependency         string   `yaml:"dependency"`
	License            Licenses `yaml:"license"`
	ExceptionRationale string   `yaml:"exception_rationale"`
}

// ReadPolicy loads a licensing policy file.
func ReadPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var policy Policy
	if err := yaml.Unmarshal(data, &policy); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &policy, nil
}

// CheckPolicy returns a problem for every dependency whose licenses are
// neither all in policy.AllowedLicenses nor covered by an exception, and for
// every malformed, stale, or unnecessary exception.
func CheckPolicy(entries []Entry, policy *Policy) []string {
	allowed := make(map[License]struct{})
	for _, license := range policy.AllowedLicenses {
		allowed[license] = struct{}{}
	}
	conforms := func(l Licenses) bool {
		for _, license := range l {
			if _, ok := allowed[license]; !ok {
				return false
			}
		}
		return len(l) > 0
	}
	byName := make(map[string]Entry)
	for _, e := range entries {
		byName[e.Dependency] = e
	}
	var problems []string
	exceptions := make(map[string]struct{})
	for i, x := range policy.Exceptions {
		if _, ok := exceptions[x.Dependency]; ok {
			problems = append(problems, fmt.Sprintf("duplicate exception for %s", x.Dependency))
		}
		exceptions[x.Dependency] = struct{}{}
		if i > 0 && policy.Exceptions[i-1].Dependency >= x.Dependency {
			problems = append(problems, fmt.Sprintf("exceptions are not sorted by dependency at %s", x.Dependency))
		}
		if x.ExceptionRationale == "" {
			problems = append(problems, fmt.Sprintf("exception for %s has no rationale", x.Dependency))
		}
		e, ok := byName[x.Dependency]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("exception for %s, which is not a dependency", x.Dependency))
		case !slices.Equal(x.License, e.License):
			problems = append(problems, fmt.Sprintf("exception for %s lists licenses %v, but the dependency uses %v", x.Dependency, x.License, e.License))
		case conforms(e.License):
			problems = append(problems, fmt.Sprintf("unnecessary exception for %s, whose licenses are all allowed", x.Dependency))
		}
	}
	for _, e := range entries {
		if _, ok := exceptions[e.Dependency]; !conforms(e.License) && !ok {
			problems = append(problems, fmt.Sprintf("%s uses disallowed licenses %v and has no exception in the policy", e.Dependency, e.License))
		}
	}
	return problems
}

// readEntries loads the YAML file.
func readEntries(path string) ([]Entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	if err := yaml.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var errs []error
	for _, entry := range entries {
		errs = append(errs, entry.validateSource())
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return entries, nil
}

// writeEntries writes the YAML file.
func writeEntries(path string, entries []Entry) error {
	data, err := yaml.Marshal(entries)
	if err != nil {
		return err
	}
	return os.WriteFile(path, append([]byte(yamlHeader), data...), 0644)
}
