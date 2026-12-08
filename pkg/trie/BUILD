load("//tools:defs.bzl", "go_library", "go_test")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "trie",
    srcs = ["trie.go"],
    importpath = "gvisor.dev/gvisor/pkg/trie",
    visibility = ["//:sandbox"],
)

go_test(
    name = "trie_test",
    srcs = ["trie_test.go"],
    embed = [":trie"],
    deps = [
        "@com_github_google_go_cmp//cmp:go_default_library",
        "@com_github_google_go_cmp//cmp/cmpopts:go_default_library",
    ],
)

starlark_sources()
