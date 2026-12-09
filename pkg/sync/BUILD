load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    default_visibility = ["//:sandbox"],
    licenses = ["notice"],
)

go_library(
    name = "sync",
    srcs = [
        "aliases.go",
        "checklocks_off_unsafe.go",
        "checklocks_on_unsafe.go",
        "fence.go",
        "fence_amd64.s",
        "fence_arm64.s",
        "gate_unsafe.go",
        "goyield_go113_unsafe.go",
        "goyield_unsafe.go",
        "mutex_unsafe.go",
        "nocopy.go",
        "norace_unsafe.go",
        "race_amd64.s",
        "race_arm64.s",
        "race_unsafe.go",
        "runtime.go",
        "runtime_amd64.go",
        "runtime_go121_unsafe.go",
        "runtime_go124_unsafe.go",
        "runtime_go126_unsafe.go",
        "runtime_not_go121_unsafe.go",
        "runtime_other.go",
        "runtime_spinning_other.s",
        "runtime_unsafe.go",
        "rwmutex_unsafe.go",
        "seqcount.go",
        "sync.go",
        "templates/runtime_constants.tmpl.go",
        "templates/runtime_exectracer2.tmpl.go",
        "templates/runtime_spinning.tmpl.s",
        "templates/runtime_spinning_amd64.tmpl.s",
    ],
    marshal = False,
    stateify = False,
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/gohacks",
        "//pkg/goid",
    ],
)

go_test(
    name = "sync_test",
    size = "small",
    srcs = [
        "gate_test.go",
        "rwmutex_test.go",
        "seqcount_test.go",
    ],
    embed = [":sync"],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_runtime_constants_go_impl.go": ":runtime_constants_go_render",
        "zz_generated_runtime_exectracer2_go_impl.go": ":runtime_exectracer2_go_render",
        "zz_generated_runtime_spinning_asm_impl_amd64.s": ":runtime_spinning_asm_render_arch",
        "zz_generated_runtime_spinning_asm_impl_arm64.s": ":runtime_spinning_asm_render_arch",
    },
)
