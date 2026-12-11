load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_generics:defs.bzl", "go_template_instance")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_template_instance(
    name = "native_mapping_set",
    out = "native_mapping_set.go",
    imports = {"hostarch": "gvisor.dev/gvisor/pkg/hostarch"},
    package = "platform",
    prefix = "nativeMapping",
    template = "//pkg/segment:generic_set",
    types = {
        "Key": "hostarch.Addr",
        "Range": "hostarch.AddrRange",
        "Value": "nativeMapping",
        "Functions": "nativeMappingSetFunctions",
    },
)

go_library(
    name = "platform",
    srcs = [
        ":native_mapping_set",
        "context.go",
        "cpuid_amd64.go",
        "cpuid_arm64.go",
        "mmap_min_addr.go",
        "native_mappings.go",
        "platform.go",
    ],
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/cpuid",
        "//pkg/fd",
        "//pkg/hostarch",
        "//pkg/pinring",
        "//pkg/seccomp",
        "//pkg/seccomp/precompiledseccomp",
        "//pkg/sentry/arch",
        "//pkg/sentry/hostmm",
        "//pkg/sentry/memmap",
        "//pkg/sync",
        "//pkg/timing",
        "//pkg/usermem",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "platform_test",
    srcs = [
        "native_mappings_test.go",
    ],
    embed = [":platform"],
    deps = [
        "//pkg/hostarch",
        "//pkg/sentry/arch",
        "//pkg/sentry/memmap",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
