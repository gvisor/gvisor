# This package contains a standalone rseq test binary. This binary must not
# depend on libc, which might use rseq itself.

load("//tools:arch.bzl", "select_arch")
load("//tools:defs.bzl", "cc_flags_supplier", "cc_library", "cc_toolchain", "host_tools_genrule")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

# Runs the C compiler from Bash.
# TODO(https://github.com/gvisor/gvisor/pull/16597): build with
# freestanding_cc_binary.
host_tools_genrule(
    name = "rseq_binary",
    srcs = [
        "critical.h",
        "critical_amd64.S",
        "critical_arm64.S",
        "rseq.cc",
        "start_amd64.S",
        "start_arm64.S",
        "syscalls.h",
        "test.h",
        "types.h",
        "uapi.h",
    ],
    # LINT.IfChange
    outs = ["rseq_binary.elf"],
    # LINT.ThenChange(../rseq.cc)
    cmd = "$(CC) " +
          "$(CC_FLAGS) " +
          "-I. " +
          "-Wall " +
          "-Werror " +
          "-O2 " +
          "-std=c++17 " +
          "-static " +
          "-nostdlib " +
          "-ffreestanding " +
          "-fno-exceptions " +
          "-o " +
          "$@ " +
          select_arch(
              amd64 = "$(execpath critical_amd64.S) $(execpath start_amd64.S) ",
              arm64 = "$(execpath critical_arm64.S) $(execpath start_arm64.S) ",
              no_match_error = "unsupported architecture",
          ) +
          "$(execpath rseq.cc)",
    toolchains = [
        cc_toolchain,
        ":no_pie_cc_flags",
    ],
    visibility = ["//:sandbox"],
)

cc_flags_supplier(
    name = "no_pie_cc_flags",
    features = ["-pie"],
)

cc_library(
    name = "lib",
    testonly = 1,
    hdrs = [
        "test.h",
        "uapi.h",
    ],
    visibility = ["//:sandbox"],
)
