"""Sources and locked build-time dependencies for the Node test image."""

def _node_source_impl(rctx):
    rctx.download_and_extract(url = rctx.attr.urls, sha256 = rctx.attr.sha256, strip_prefix = rctx.attr.strip_prefix)
    for patch in rctx.attr.patches:
        rctx.patch(patch, strip = 1)

    # Node's build system consumes all vendored sources, including ICU and V8
    # directories that declare Bazel packages. A Bazel glob stops at a package
    # boundary, so keep those directories inside the root package.
    dirs = [rctx.path("deps/icu-small"), rctx.path("deps/v8")]
    for _ in range(100):
        children = []
        for directory in dirs:
            for entry in directory.readdir():
                if entry.is_dir and entry.realpath == entry:
                    children.append(entry)
                elif entry.basename in ("BUILD", "BUILD.bazel"):
                    rctx.delete(entry)
        dirs = children
        if not dirs:
            break
    if dirs:
        fail("Node source tree exceeds the supported directory depth")

    rctx.file("BUILD.bazel", """
package(default_visibility = ["//visibility:public"])
exports_files(["tools/doc/package-lock.json"])
filegroup(name = "sources", srcs = glob(["**"]))
""", executable = False)
    return rctx.repo_metadata(reproducible = True)

node_source = repository_rule(
    implementation = _node_source_impl,
    attrs = {
        "patches": attr.label_list(allow_files = True),
        "sha256": attr.string(mandatory = True),
        "strip_prefix": attr.string(mandatory = True),
        "urls": attr.string_list(mandatory = True),
    },
)

def _npm_cache_inputs_impl(rctx):
    if rctx.path(rctx.attr.lock).dirname.get_child("npm-shrinkwrap.json").exists:
        fail("npm-shrinkwrap.json would override the audited Node.js package lock")
    packages = json.decode(rctx.read(rctx.attr.lock))["packages"]
    archives = {}
    for path, package in packages.items():
        if not path:
            continue
        url = package.get("resolved", "")
        integrity = package.get("integrity", "")
        if not url.startswith("https://registry.npmjs.org/") or not integrity.startswith("sha512-"):
            fail("{}: expected an integrity-pinned npm registry archive".format(path))
        if url in archives and archives[url] != integrity:
            fail("{}: conflicting integrity values for {}".format(path, url))
        archives[url] = integrity

    downloads = [
        rctx.download(url = url, integrity = integrity, output = "archives/{}.tgz".format(index), block = False)
        for index, (url, integrity) in enumerate(archives.items())
    ]
    for download in downloads:
        download.wait()
    rctx.file("BUILD.bazel", 'filegroup(name = "archives", srcs = glob(["archives/*.tgz"]), visibility = ["//visibility:public"])\n')
    return rctx.repo_metadata(reproducible = True)

npm_cache_inputs = repository_rule(
    implementation = _npm_cache_inputs_impl,
    attrs = {"lock": attr.label(allow_single_file = True, mandatory = True)},
)
