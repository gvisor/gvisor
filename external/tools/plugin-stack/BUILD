load("//tools:defs.bzl", "bool_flag", "bzl_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

exports_files(glob([
    "*.BUILD",
    "*.patch",
]))

bool_flag(
    name = "tldk",
    build_setting_default = False,
    visibility = ["//visibility:public"],
)

config_setting(
    name = "plugin_tldk",
    flag_values = {":tldk": "true"},
    visibility = ["//visibility:public"],
)

bzl_library(
    name = "toolchain_bzl",
    srcs = ["toolchain.bzl"],
    deps = ["@rules_cc//cc:find_cc_toolchain_bzl"],
)
