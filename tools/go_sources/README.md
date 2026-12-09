# Netstack sources for Go modules

The core netstack runtime packages (`gonet`, TCP/UDP/ICMP, IPv4, and IPv6)
and their dependencies have checked-in generated sources. The selection is in
`//pkg/tcpip:generated_sources`. Optional link integrations, nftables, and test-only
packages are not included. Other generation targets keep their existing behavior.
Bazel builds still compile the original generator outputs, not the checked-in
copies.

Update the copies with:

```sh
bazel run //pkg/tcpip:generated_sources
```

Check them with:

```sh
bazel test //pkg/tcpip:generated_sources_tests
```

`bazel_lib.write_source_files` provides the update command and tests that compare
the checked-in copies with newly generated files. An additional Bazel check
follows the selected packages' dependencies. It checks that every generated file
has an entry in a `go_generated_sources` declaration and a checked-in copy. It
also reports copies and entries that are no longer needed. Generation uses the
same setting as `//:gopath` to generate code for both supported architectures.

The copies have a `zz_generated_` filename prefix to avoid collisions between
Bazel output labels and checked-in source labels. Before copying a file, Bazel
adds a generated-code comment and formats Go source. This changes comments and
formatting only. The prefix preserves platform suffixes such as `_amd64.s` and
the `_unsafe.go` convention. Gazelle excludes these copies from Bazel library
sources.

When a generator adds or removes a source, update the package's
`go_generated_sources` declaration. When the selected packages' dependencies
change, also update the package list in `//pkg/tcpip:generated_sources`. Delete
copies that are no longer needed; the update command does not delete source
files.

Templates that share a directory with a Go package must not be Go
source inputs to the standard Go tool. Generic templates use `.go.tmpl` names;
rendered runtime templates are under `templates/`.

## Consumer regression test

Run:

```sh
tools/go_sources/netstack_test.sh
```

This creates a temporary consumer module, replaces `gvisor.dev/gvisor` with the
current checkout, runs `go get -u ./...`, and builds and links the consumer for
Linux amd64 and arm64 with cgo disabled. The consumer imports the selected
netstack entry points. The test does not invoke Bazel or regenerate sources.
It checks the source layout and transitive module updates that a normal Go
consumer sees. It does not promise that all repository packages or Bazel-only
tests work with the Go tool.

The `netstack` job in `.github/workflows/go.yml` runs this test separately from
the synthetic Go-branch tests. It requires network access because it tests the
latest transitive module versions. The generated-file checks run in Bazel and
do not update dependencies.
