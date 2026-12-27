load("@rules_cc//cc:cc_library.bzl", "cc_library")

package(default_visibility = ["//visibility:public"])

# The glob does not enter directories that have their own BUILD file, such as the
# copy of Abseil in deps/v8. The tests do not read those.
filegroup(
    name = "tree",
    srcs = glob(["**"]),
)

cc_library(
    name = "test_headers",
    hdrs = glob(["test/js-native-api/**/*.h"]),
)

exports_files(glob([
    "test/**/*.c",
    "test/**/*.cc",
]))
