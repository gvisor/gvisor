# These targets are not in //tools, because most builds load that package, and
# they must not depend on the search for source files.
load("@bazel_skylib//rules:native_binary.bzl", "native_binary", "native_test")
load("@starlark_sources//:paths.bzl", "PATHS")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

# Keep the native-sh-* and native-proto exceptions while BUILD files do not load
# these rules from rules_shell and protobuf.
BUILDIFIER_WARNINGS = "--warnings=-duplicated-name,-list-append,-native-py,-native-sh-binary,-native-sh-library,-native-sh-test,-native-proto"

native_test(
    name = "buildifier_test",
    src = "@buildifier_prebuilt//:buildifier",
    args = [
        "--mode=diff",
        "--lint=warn",
        BUILDIFIER_WARNINGS,
        "$(rootpaths @starlark_sources//:files)",
    ],
    data = ["@starlark_sources//:files"],
)

# "bazel run" this from the root of the source tree. Buildifier does not write
# through links, so this uses the paths of the files that buildifier_test checks.
native_binary(
    name = "buildifier_fix",
    src = "@buildifier_prebuilt//:buildifier",
    args = [
        "--mode=fix",
        "--lint=fix",
        BUILDIFIER_WARNINGS,
    ] + PATHS,
)
