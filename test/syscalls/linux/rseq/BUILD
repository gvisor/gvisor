# This package contains a standalone rseq test binary. This binary must not
# depend on libc, which might use rseq itself.

load("//tools:arch.bzl", "select_arch")
load("//tools:defs.bzl", "cc_library", "freestanding_cc_binary", "linux_headers")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

freestanding_cc_binary(
    name = "rseq",
    srcs = [
        "critical.h",
        "rseq.cc",
        "syscalls.h",
        "test.h",
        "types.h",
        "uapi.h",
    ] + select_arch(
        amd64 = [
            "critical_amd64.S",
            "start_amd64.S",
        ],
        arm64 = [
            "critical_arm64.S",
            "start_arm64.S",
        ],
        no_match_error = "unsupported architecture",
    ),
    out = "rseq",
    copts = [
        "-Wall",
        "-Werror",
        "-O2",
        "-ffreestanding",
        "-fno-exceptions",
        # The standalone fixture cannot link a sanitizer runtime.
        "-fno-sanitize=all",
        "-fno-stack-protector",
    ],
    libc_headers = True,
    linkopts = [
        # Clang still sees any global -fsanitize flags at link time.
        "-fno-sanitize-link-runtime",
        "-static",
        "-nostdlib",
    ],
    visibility = ["//:sandbox"],
    deps = [linux_headers],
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
