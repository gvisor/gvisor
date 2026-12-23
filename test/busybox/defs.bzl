"""Extracts BusyBox programs from a pulled BusyBox image."""

load("@rules_img//img:providers.bzl", "ImageIndexInfo")

def _busybox_bin_impl(ctx):
    manifests = [
        m
        for m in ctx.attr.image[ImageIndexInfo].manifests
        if m.os == "linux" and m.architecture == ctx.attr.architecture
    ]
    if len(manifests) != 1:
        fail("want 1 linux/%s manifest, got %d" % (ctx.attr.architecture, len(manifests)))
    layers = manifests[0].layers
    if len(layers) != 1 or not layers[0].blob:
        fail("want 1 layer blob in the linux/%s manifest" % ctx.attr.architecture)

    out = ctx.actions.declare_directory(ctx.attr.name)
    bsdtar = ctx.toolchains["@tar.bzl//tar/toolchain:type"]
    args = ctx.actions.args()
    args.add("--extract")
    args.add("--file", layers[0].blob)

    # In the image, bin/[ is the BusyBox binary and each program is a hard
    # link to it, so the hard links need bin/[ too.
    args.add_all(["\\["] + ctx.attr.programs, before_each = "--include", format_each = "bin/%s")

    # Extract into the output directory. bsdtar applies this to the targets
    # of the hard links too.
    args.add("-s", ",^bin/,%s/," % out.path)
    ctx.actions.run(
        executable = bsdtar.tarinfo.binary,
        arguments = [args],
        inputs = [layers[0].blob],
        outputs = [out],
        tools = bsdtar.default.files,
        mnemonic = "BusyboxBin",
        progress_message = "Extracting BusyBox programs %{label}",
    )
    return [DefaultInfo(
        files = depset([out]),
        runfiles = ctx.runfiles([out]),
    )]

busybox_bin = rule(
    implementation = _busybox_bin_impl,
    doc = """A directory of BusyBox programs, for use as /bin in a sandbox.

The programs are statically linked, so they need no other files.
""",
    attrs = {
        "architecture": attr.string(
            doc = "The OCI architecture of the programs, such as amd64.",
            mandatory = True,
        ),
        "image": attr.label(
            doc = "A pulled multi-architecture BusyBox image with one layer.",
            mandatory = True,
            providers = [ImageIndexInfo],
        ),
        "programs": attr.string_list(
            doc = "The names of the programs to take from bin/ in the image.",
            mandatory = True,
        ),
    },
    toolchains = ["@tar.bzl//tar/toolchain:type"],
)
