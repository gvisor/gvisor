load("@rules_foreign_cc//foreign_cc:defs.bzl", "configure_make")
load("@rules_img//img:image.bzl", "image_manifest")
load("@rules_img//img:layer.bzl", "file_metadata", "image_layer", "layer_from_tar")
load("//images:img.bzl", "image_outputs")
load("//tools:defs.bzl", "pkg_tar")

package(
    default_applicable_licenses = ["//:license"],
    default_visibility = ["//test/runtimes:__pkg__"],
    licenses = ["notice"],
)

exports_files(glob(["*.patch"]))

_AMD64_LINUX = [
    "@platforms//cpu:x86_64",
    "@platforms//os:linux",
]

_PYTHON = "@node_runtime_python//:bin/python3"

_BUILD_JOBS = 8

_RUNTIME_DIRECTORY = "/root/node-v22.2.0"

_CXX_RUNTIME = {
    "/usr/lib/x86_64-linux-gnu/libc++.so.1": "@llvm//runtimes/libcxx:libcxx.shared",
    "/usr/lib/x86_64-linux-gnu/libc++abi.so.1": "@llvm//runtimes/libcxx:libcxxabi.shared",
    "/usr/lib/x86_64-linux-gnu/libunwind.so.1": "@llvm//runtimes/libunwind:libunwind.shared",
}

_PACKAGE_TESTS = "\"$$EXT_BUILD_ROOT$$/$(execpath " + _PYTHON + ")\" \"$$EXT_BUILD_ROOT$$/$(execpath :package_tests.py)\""

configure_make(
    name = "node_test_tree",
    build_data = [
        "package_tests.py",
        "@node_runtime_doc_deps//:archives",
        "@node_runtime_python//:files",
        _PYTHON,
    ] + _CXX_RUNTIME.values(),
    configure_in_place = True,
    # config.gypi goes in the image. Use Node’s normal prefix so it does
    # not contain the temporary directory selected by configure_make.
    configure_options = ["--prefix=/usr/local"],
    configure_prefix = _PACKAGE_TESTS + " configure " + " ".join([
        "\"$$EXT_BUILD_ROOT$$/$(execpath {})\"".format(lib)
        for lib in _CXX_RUNTIME.values()
    ]) + " --",
    # Node links its static libraries into a position-independent
    # executable. Its shared test addons can use the same compile flag.
    copts = ["-fPIC"],
    exec_compatible_with = _AMD64_LINUX,
    exec_properties = {
        # Reserve the CPUs used by Make and memory for concurrent V8 compilation.
        # https://www.buildbuddy.io/docs/rbe-platforms/#runner-resource-allocation
        "EstimatedCPU": str(_BUILD_JOBS),
        "EstimatedMemory": "16000000000",
    },
    lib_source = "@node_runtime_src//:sources",
    # V8 resolves the profiled executable's symbols relative to its
    # randomized load address. Override the toolchain's -no-pie after
    # rules_foreign_cc reads its flags. Clang still uses -shared for addons.
    # https://github.com/hermeticbuild/hermetic-llvm/blob/v0.8.27/toolchain/args/linux/BUILD.bazel
    linkopts = ["-pie"],
    out_data_files = ["node_tests.tar"],
    out_headers_only = True,
    out_include_dir = "",
    postfix_script = _PACKAGE_TESTS + " package {} {} $(execpaths @node_runtime_doc_deps//:archives)".format(_RUNTIME_DIRECTORY, _BUILD_JOBS),
    tags = ["manual"],
    target_compatible_with = _AMD64_LINUX,
    targets = [],
)

layer_from_tar(
    name = "node_tests_layer",
    src = ":node_test_tree",
    tags = ["manual"],
)

pkg_tar(
    name = "runtime_test_support",
    # Jammy and the Node tree provide the parent directories. Creating
    # them here would overwrite their metadata, including /root's mode.
    create_parents = False,
    # Bazel's source glob omits this empty directory from the Node
    # distribution, but the WASI readdir test counts it as a fixture entry.
    empty_dirs = [_RUNTIME_DIRECTORY.lstrip("/") + "/test/fixtures/wasi/subdir"],
    tags = ["manual"],
    # Keep the base image's libc and package database. These are the
    # binutils tools, notices and shared libraries absent from the base.
    deps = [
        "@node_runtime_binutils//binutils-common:data",
        "@node_runtime_binutils//binutils-x86-64-linux-gnu:data",
        "@node_runtime_binutils//libbinutils:data",
        "@node_runtime_binutils//libctf0:data",
    ],
)

layer_from_tar(
    name = "runtime_test_support_layer",
    src = ":runtime_test_support",
    tags = ["manual"],
)

image_layer(
    name = "runtime_tools_layer",
    srcs = {
        "/opt/python/": "@node_runtime_python//:files",
        "/usr/bin/dumb-init": "@node_runtime_dumb_init//file",
    } | _CXX_RUNTIME,
    create_parent_directories = "enabled",
    file_metadata = {"/usr/bin/dumb-init": file_metadata(mode = "0755")},
    symlinks = {
        # V8 calls the unprefixed tool names and parses GNU objdump's
        # section file offsets to turn virtual addresses into symbol offsets.
        "/usr/bin/nm": "/usr/bin/x86_64-linux-gnu-nm",
        "/usr/bin/objdump": "/usr/bin/x86_64-linux-gnu-objdump",
        "/usr/bin/python3": "/opt/python/bin/python3.10",
        "/usr/bin/python3.10": "/opt/python/bin/python3.10",
    },
    tags = ["manual"],
)

image_manifest(
    name = "node_image",
    base = "@test_ubuntu_jammy",
    cmd = [],
    entrypoint = ["/usr/bin/dumb-init"],
    layers = [
        ":node_tests_layer",
        ":runtime_test_support_layer",
        ":runtime_tools_layer",
    ],
    tags = ["manual"],
    target_compatible_with = _AMD64_LINUX,
    working_dir = _RUNTIME_DIRECTORY,
)

filegroup(
    name = "node_manifest",
    srcs = [":node_image"],
    output_group = "root_blob",
    tags = ["manual"],
)

image_outputs(
    name = "node",
    # Building Node from source belongs to the runtime and image jobs.
    # Keep the publishing wrappers out of general wildcard builds.
    context_tags = ["manual"],
    image = ":node_image",
    image_name = "runtimes/nodejs22.2.0",
)
