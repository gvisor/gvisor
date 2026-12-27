load("@rules_cc//cc:cc_library.bzl", "cc_library")

package(default_visibility = ["//visibility:public"])

exports_files([
    "bin/node",
    "include/node/config.gypi",
])

cc_library(
    name = "headers",
    hdrs = glob(["include/node/**/*.h"]),
    includes = ["include/node"],
)
