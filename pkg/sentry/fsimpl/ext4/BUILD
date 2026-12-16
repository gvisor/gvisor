load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_generics:defs.bzl", "go_template_instance")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_template_instance(
    name = "fstree",
    out = "fstree.go",
    package = "ext4",
    prefix = "generic",
    template = "//pkg/sentry/vfs/genericfstree:generic_fstree",
    types = {
        "Dentry": "dentry",
        "Filesystem": "filesystem",
    },
)

go_template_instance(
    name = "dentry_list",
    out = "dentry_list.go",
    package = "ext4",
    prefix = "dentry",
    template = "//pkg/ilist:generic_list",
    types = {
        "Element": "*dentry",
        "Linker": "*dentry",
    },
)

go_template_instance(
    name = "inode_refs",
    out = "inode_refs.go",
    package = "ext4",
    prefix = "inode",
    template = "//pkg/refs:refs_template",
    types = {
        "T": "inode",
    },
)

go_library(
    name = "ext4",
    srcs = [
        "dentry.go",
        "dentry_list.go",
        "directory.go",
        "ext4.go",
        "filesystem.go",
        "filesystem_write.go",
        "fstree.go",
        "inode.go",
        "inode_ops.go",
        "inode_refs.go",
        "mappable.go",
        "regular_file.go",
        "save_restore.go",
    ],
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/abi/ext4",
        "//pkg/abi/linux",
        "//pkg/atomicbitops",
        "//pkg/context",
        "//pkg/errors",
        "//pkg/errors/linuxerr",
        "//pkg/ext4",
        "//pkg/fspath",
        "//pkg/hostarch",
        "//pkg/log",
        "//pkg/refs",
        "//pkg/safemem",
        "//pkg/sentry/checkpoint",
        "//pkg/sentry/fsutil",
        "//pkg/sentry/kernel/auth",
        "//pkg/sentry/kernel/pipe",
        "//pkg/sentry/ktime",
        "//pkg/sentry/memmap",
        "//pkg/sentry/pgalloc",
        "//pkg/sentry/socket/unix/transport",
        "//pkg/sentry/usage",
        "//pkg/sentry/vfs",
        "//pkg/sync",
        "//pkg/usermem",
        "@org_golang_x_sys//unix:go_default_library",
        "@org_golang_x_time//rate:go_default_library",
    ],
)

go_test(
    name = "ext4_test",
    size = "small",
    srcs = [
        "bench_test.go",
        "ext4_test.go",
        "mount_ro_test.go",
        "overlay_test.go",
    ],
    embed = [":ext4"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/errors/linuxerr",
        "//pkg/ext4",
        "//pkg/fspath",
        "//pkg/hostarch",
        "//pkg/sentry/checkpoint",
        "//pkg/sentry/contexttest",
        "//pkg/sentry/fsimpl/overlay",
        "//pkg/sentry/fsimpl/tmpfs",
        "//pkg/sentry/kernel/auth",
        "//pkg/sentry/memmap",
        "//pkg/sentry/pgalloc",
        "//pkg/sentry/socket/unix/transport",
        "//pkg/sentry/vfs",
        "//pkg/state",
        "//pkg/usermem",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "compatibility_test",
    size = "medium",
    srcs = [
        "compatibility_test.go",
    ],
    data = [
        "//pkg/ext4/ext4test:testdata",
    ],
    embed = [":ext4"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/errors",
        "//pkg/errors/linuxerr",
        "//pkg/ext4",
        "//pkg/ext4/ext4test",
        "//pkg/fspath",
        "//pkg/sentry/contexttest",
        "//pkg/sentry/kernel/auth",
        "//pkg/sentry/pgalloc",
        "//pkg/sentry/vfs",
        "//pkg/usermem",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
