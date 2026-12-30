load("//tools:defs.bzl", "build_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

# For targets that will not normally build internally, we ensure that they are
# least build by a static BUILD test.
#
# This test is not in the root package, because it needs the Skylib patch in
# MODULE.bazel. Bazel does not apply the patch with --ignore_dev_dependency or
# if gVisor is not the root module, and such builds load the root package.
build_test(
    name = "build_test",
    targets = [
        "//test/e2e:integration_test",
        "//test/image:image_test",
        "//test/passt:passt_test",
        "//test/root:crictl_test",
        "//test/root:root_test",
        "//test/benchmarks/base:startup_test",
        "//test/benchmarks/base:size_test",
        "//test/benchmarks/base:sysbench_test",
        "//test/benchmarks/database:redis_test",
        "//test/benchmarks/fs:bazel_test",
        "//test/benchmarks/fs:fio_test",
        "//test/benchmarks/media:ffmpeg_test",
        "//test/benchmarks/ml:tensorflow_test",
        "//test/benchmarks/network:httpd_test",
        "//test/benchmarks/network:nginx_test",
        "//test/benchmarks/network:node_test",
        "//test/benchmarks/network:ruby_test",
    ],
)
