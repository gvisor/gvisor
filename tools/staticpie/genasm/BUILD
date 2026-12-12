load("//tools:defs.bzl", "go_binary", "go_test")
load("//tools/staticpie:defs.bzl", "staticpie_blob")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "genasm",
    srcs = ["main.go"],
    pure = True,
    visibility = ["//pkg/staticpie:__pkg__"],
)

staticpie_blob(
    name = "pointer_table",
    testonly = True,
    src = "testdata/pointer_table.c",
)

staticpie_blob(
    name = "writable",
    testonly = True,
    src = "testdata/writable.c",
)

staticpie_blob(
    name = "libcall",
    testonly = True,
    src = "testdata/libcall.c",
    # The linker cannot resolve the call.
    link = False,
)

staticpie_blob(
    name = "page_relative",
    testonly = True,
    src = "testdata/page_relative.c",
    copts = ["-mcmodel=small"],
)

staticpie_blob(
    name = "not_first",
    testonly = True,
    src = "testdata/not_first.c",
)

staticpie_blob(
    name = "writable_rodata",
    testonly = True,
    src = "testdata/writable_rodata.c",
    link = False,
)

staticpie_blob(
    name = "aligned",
    testonly = True,
    src = "testdata/aligned.c",
)

staticpie_blob(
    name = "odd_rodata",
    testonly = True,
    src = "testdata/odd_rodata.c",
)

staticpie_blob(
    name = "ctor",
    testonly = True,
    src = "testdata/ctor.c",
    link = False,
)

staticpie_blob(
    name = "got",
    testonly = True,
    src = "testdata/got.c",
    # The weak symbol is undefined.
    link = False,
)

staticpie_blob(
    name = "aligned4096",
    testonly = True,
    src = "testdata/aligned4096.c",
)

go_test(
    name = "genasm_test",
    size = "small",
    srcs = [
        "main.go",
        "main_test.go",
    ],
    data = [
        ":aligned4096_linked",
        ":aligned_linked",
        ":aligned_object",
        ":ctor_object",
        ":got_object",
        ":libcall_object",
        ":not_first_linked",
        ":odd_rodata_linked",
        ":odd_rodata_object",
        ":page_relative_object",
        ":pointer_table_linked",
        ":pointer_table_object",
        ":writable_object",
        ":writable_rodata_object",
        "//pkg/staticpie:relocate_linked",
        "//pkg/staticpie:relocate_object",
    ],
    deps = ["//pkg/test/testutil"],
)
