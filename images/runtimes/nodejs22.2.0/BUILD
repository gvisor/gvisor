load("@rules_cc//cc:defs.bzl", "cc_binary")
load("@rules_img//img:image.bzl", "image_manifest")
load("@rules_img//img:layer.bzl", "file_metadata", "image_layer")
load("//images:img.bzl", "image_outputs")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

# The root directory of Node's source archive.
_SOURCE_DIR = "/node-v22.2.0/"

_LINUX_AMD64 = [
    "@platforms//cpu:x86_64",
    "@platforms//os:linux",
]

# The addons that the selected tests load, and their sources. The tests look
# for them where node-gyp puts them.
_ADDONS = {
    "test/addons/async-hello-world/build/Release/binding.node": "test/addons/async-hello-world/binding.cc",
    "test/addons/callback-scope/build/Release/binding.node": "test/addons/callback-scope/binding.cc",
    "test/addons/dlopen-ping-pong/build/Release/binding.node": "test/addons/dlopen-ping-pong/binding.cc",
    "test/addons/dlopen-ping-pong/build/Release/ping.so": "test/addons/dlopen-ping-pong/ping.c",
    "test/addons/hello-world/build/Release/binding.node": "test/addons/hello-world/binding.cc",
    "test/addons/no-addons/build/Release/binding.node": "test/addons/hello-world/binding.cc",
    "test/addons/non-node-context/build/Release/binding.node": "test/addons/non-node-context/binding.cc",
    "test/addons/not-a-binding/build/Release/binding.node": "test/addons/not-a-binding/not_a_binding.c",
    "test/addons/openssl-providers/build/Release/binding.node": "test/addons/openssl-providers/binding.cc",
    "test/addons/register-signal-handler/build/Release/binding.node": "test/addons/register-signal-handler/binding.cc",
    "test/addons/stringbytes-external-exceed-max/build/Release/binding.node": "test/addons/stringbytes-external-exceed-max/binding.cc",
    "test/addons/uv-handle-leak/build/Release/binding.node": "test/addons/uv-handle-leak/binding.cc",
    "test/addons/worker-buffer-callback/build/Release/binding.node": "test/addons/worker-buffer-callback/binding.cc",
    "test/js-native-api/6_object_wrap/build/Release/6_object_wrap.node": "test/js-native-api/6_object_wrap/6_object_wrap.cc",
    "test/node-api/test_async/build/Release/test_async.node": "test/node-api/test_async/test_async.c",
    "test/node-api/test_async_context/build/Release/binding.node": "test/node-api/test_async_context/binding.c",
    "test/node-api/test_buffer/build/Release/test_buffer.node": "test/node-api/test_buffer/test_buffer.c",
    "test/node-api/test_callback_scope/build/Release/binding.node": "test/node-api/test_callback_scope/binding.c",
    "test/node-api/test_make_callback/build/Release/binding.node": "test/node-api/test_make_callback/binding.c",
    "test/node-api/test_worker_buffer_callback/build/Release/binding.node": "test/node-api/test_worker_buffer_callback/test_worker_buffer_callback.c",
}

[
    cc_binary(
        name = addon,
        srcs = ["@node_source//:" + source],
        linkshared = True,
        # node-gyp defines this macro, and the addons only need it to have a value.
        local_defines = ["NODE_GYP_MODULE_NAME=binding"],
        tags = ["manual"],
        target_compatible_with = _LINUX_AMD64,
        deps = [
            "@node_linux_amd64//:headers",
            "@node_source//:test_headers",
        ],
    )
    for addon, source in _ADDONS.items()
]

cc_binary(
    name = "overlapped-checker",
    srcs = ["@node_source//:test/overlapped-checker/main_unix.c"],
    tags = ["manual"],
    target_compatible_with = _LINUX_AMD64,
)

image_layer(
    name = "node_layer",
    srcs = {
        _SOURCE_DIR: "@node_source//:tree",
        _SOURCE_DIR + "config.gypi": "@node_linux_amd64//:include/node/config.gypi",
        _SOURCE_DIR + "out/Release/node": "@node_linux_amd64//:bin/node",
        _SOURCE_DIR + "out/Release/overlapped-checker": ":overlapped-checker",
    } | {_SOURCE_DIR + addon: ":" + addon for addon in _ADDONS},
    # Bazel does not keep the modes of the files, and some of them, such as the
    # fixtures in node_modules/.bin, must be executable.
    default_metadata = file_metadata(mode = "0755"),
    include_runfiles = False,
    symlinks = {_SOURCE_DIR + "out/Release/openssl-cli": "/usr/bin/openssl"},
)

image_manifest(
    name = "node_image",
    base = "@test_python_bookworm",
    cmd = [],
    layers = [":node_layer"],
    tags = ["manual"],
    target_compatible_with = _LINUX_AMD64,
    working_dir = _SOURCE_DIR,
)

image_outputs(
    name = "node",
    image = ":node_image",
    image_name = "runtimes/nodejs22.2.0",
)
