load("//tools:defs.bzl", "go_binary")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "emptyfile",
    srcs = ["main.go"],
    pure = True,
    visibility = ["//:sandbox"],
)
