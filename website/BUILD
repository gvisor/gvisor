load("@bazel_lib//lib:copy_to_directory.bzl", "copy_to_directory")
load("@bazel_lib//lib:run_binary.bzl", "run_binary")
load("@rules_ruby//ruby:defs.bzl", "rb_binary")
load("//images:defs.bzl", "docker_image")
load("//tools:defs.bzl", "bzl_library")
load("//tools/yamltest:defs.bzl", "yaml_test")
load("//website:defs.bzl", "doc", "docs")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

docker_image(
    name = "website",
    data = ":files",
    statements = [
        "EXPOSE 8080/tcp",
        'ENTRYPOINT ["/server"]',
    ],
    tags = [
        "local",
        "manual",
        "no-sandbox",
    ],
)

# Render, validate, and package the website and its server.
run_binary(
    name = "files",
    srcs = [
        ":config",
        ":docs",
        ":static",
        ":syscallmd",
        ":timezone",
        "//website/blog:posts",
        "//website/cmd/server",
        "@website_publication_time//:time.txt",
    ],
    outs = ["files.tgz"],
    args = [
        "$@",
        "$(execpath @nodejs//:node_bin)",
        "$(execpath :timezone)",
        "$(execpath @website_publication_time//:time.txt)",
        "$(execpath //website/cmd/server)",
        "$(execpath :static)",
        "$(execpath :syscallmd)",
        "$(execpath :config)",
        "$(execpath :docs)",
        "$(execpath //website/blog:posts)",
    ],
    tags = ["manual"],
    tool = ":render",
    tools = ["@nodejs//:node_bin"],
)

# Jekyll evaluates publication dates in the site's timezone.
genrule(
    name = "timezone",
    srcs = ["@go_sdk//:lib/time/zoneinfo.zip"],
    outs = ["zoneinfo/America/Chicago"],
    cmd = "$(BSDTAR_BIN) -xf $< -C $(RULEDIR)/zoneinfo America/Chicago",
    toolchains = ["@bsd_tar_toolchains//:resolved_toolchain"],
    tools = ["@bsd_tar_toolchains//:resolved_toolchain"],
)

exports_files([
    "Gemfile",
    "Gemfile.lock",
])

rb_binary(
    name = "render",
    srcs = [
        "html_checks.rb",
        "render.rb",
    ],
    env = {"LC_ALL": "C.UTF-8"},
    main = "render.rb",
    tags = ["manual"],
    deps = ["@website_bundle"],
)

# static are the purely static parts of the site. These are effectively copied
# in after jekyll generates all the dynamic content.
copy_to_directory(
    name = "static",
    srcs = [
        "archive.key",
    ] + glob([
        "performance/**",
    ]),
    root_paths = ["website"],
)

# config is "mostly" static content. These are parts of the site that are
# present when jekyll runs, but are not dynamically generated.
copy_to_directory(
    name = "config",
    srcs = [
        "_config.yml",
        "//website/application_compatibility:index.html",
        "//website/blog:index.html",
        "//website/security_track_record:index.html",
    ] + glob([
        "_data/**",
        "assets/**",
        "css/**",
        "_includes/**",
        "_layouts/**",
        "_sass/**",
    ]),
    root_paths = ["website"],
)

# index is the index file.
doc(
    name = "index",
    src = "index.md",
    layout = "base",
    permalink = "/",
)

# docs is the dynamic content of the site.
docs(
    name = "docs",
    deps = [
        ":index",
        "//:adopters",
        "//:code_of_conduct",
        "//:contributing",
        "//:governance",
        "//:security",
        "//g3doc:community",
        "//g3doc:index",
        "//g3doc:release",
        "//g3doc:roadmap",
        "//g3doc:security_distributors",
        "//g3doc:style",
        "//g3doc/architecture_guide:intro_to_gvisor",
        "//g3doc/architecture_guide:networking",
        "//g3doc/architecture_guide:performance",
        "//g3doc/architecture_guide:platforms",
        "//g3doc/architecture_guide:resources",
        "//g3doc/architecture_guide:security",
        "//g3doc/proposals:gsoc_2021",
        "//g3doc/user_guide:FAQ",
        "//g3doc/user_guide:checkpoint_restore",
        "//g3doc/user_guide:compatibility",
        "//g3doc/user_guide:debugging",
        "//g3doc/user_guide:filesystem",
        "//g3doc/user_guide:fs_snapshot",
        "//g3doc/user_guide:fuse",
        "//g3doc/user_guide:gpu",
        "//g3doc/user_guide:install",
        "//g3doc/user_guide:networking",
        "//g3doc/user_guide:no_root_container",
        "//g3doc/user_guide:observability",
        "//g3doc/user_guide:platforms",
        "//g3doc/user_guide:production",
        "//g3doc/user_guide:rdma",
        "//g3doc/user_guide:rootfs_snapshot",
        "//g3doc/user_guide:rootless",
        "//g3doc/user_guide:runtime_monitoring",
        "//g3doc/user_guide:systemd",
        "//g3doc/user_guide:tpu",
        "//g3doc/user_guide/containerd:configuration",
        "//g3doc/user_guide/containerd:crio",
        "//g3doc/user_guide/containerd:quick_start",
        "//g3doc/user_guide/personalities:bwrap",
        "//g3doc/user_guide/quick_start:docker",
        "//g3doc/user_guide/quick_start:kubernetes",
        "//g3doc/user_guide/quick_start:oci",
        "//g3doc/user_guide/sdk:go",
        "//g3doc/user_guide/sdk:python",
        "//g3doc/user_guide/sdk:python_quickstart",
        "//g3doc/user_guide/sdk:quickstart",
        "//g3doc/user_guide/tutorials:cni",
        "//g3doc/user_guide/tutorials:docker",
        "//g3doc/user_guide/tutorials:docker_compose",
        "//g3doc/user_guide/tutorials:docker_in_gke_sandbox",
        "//g3doc/user_guide/tutorials:docker_in_gvisor",
        "//g3doc/user_guide/tutorials:falco",
        "//g3doc/user_guide/tutorials:knative",
        "//g3doc/user_guide/tutorials:kubernetes",
    ],
)

# Generate JSON for system call tables.
run_binary(
    name = "syscalljson",
    outs = ["syscalls.json"],
    args = [
        "--",
        "help",
        "syscalls",
        "-format",
        "json",
        "-filename",
        "$@",
    ],
    tool = "//runsc/cmd/sentry:gvisor_sentry",
)

# Generate Markdown from the JSON dump.
run_binary(
    name = "syscallmd",
    srcs = [":syscalljson"],
    args = [
        "-in",
        "$(execpath :syscalljson)",
        "-out",
        "$@",
    ],
    out_dirs = ["syscallsmd"],
    tool = "//website/cmd/syscalldocs",
)

bzl_library(
    name = "defs_bzl",
    srcs = ["defs.bzl"],
    visibility = ["//visibility:private"],
)

yaml_test(
    name = "cve_track_record_test",
    srcs = ["_data/cve-track-record.yml"],
    disallow_comments = True,
    schema = "//website:cve-track-record.schema.json",
)

yaml_test(
    name = "application_compatibility_test",
    srcs = ["_data/application-compatibility.yml"],
    schema = "//website:application-compatibility.schema.json",
)

bzl_library(
    name = "repositories_bzl",
    srcs = ["repositories.bzl"],
    visibility = ["//visibility:private"],
)
