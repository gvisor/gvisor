load("//tools:defs.bzl", "bzl_library")
load(":defs.bzl", "AUTODEP_PACKAGES")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

# Aliases to AUTODEP_PACKAGES, for deps that have a select(). An alias and its
# target can both be in deps.
[alias(
    name = pkg.replace("/", "_"),
    actual = "//" + pkg,
    visibility = ["//:sandbox"],
) for pkg in AUTODEP_PACKAGES]

bzl_library(
    name = "defs_bzl",
    srcs = ["defs.bzl"],
    visibility = ["//:sandbox"],
)
