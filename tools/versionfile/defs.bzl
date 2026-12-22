"""Files that contain the gVisor version."""

def _version_file_impl(ctx):
    args = ctx.actions.args()
    args.add("-status", ctx.info_file)
    args.add("-format", ctx.attr.format)
    args.add("-out", ctx.outputs.out)
    ctx.actions.run(
        executable = ctx.executable._versionfile,
        arguments = [args],
        inputs = [ctx.info_file],
        outputs = [ctx.outputs.out],
        mnemonic = "VersionFile",
        progress_message = "Writing %{output}",
        toolchain = None,
    )

version_file = rule(
    implementation = _version_file_impl,
    doc = """Writes a file that contains the gVisor version.

The version comes from STABLE_VERSION in the stable workspace status, from its
first digit.
""",
    attrs = {
        "format": attr.string(
            doc = "The contents of the file, with {VERSION} for the version.",
            mandatory = True,
        ),
        "out": attr.output(mandatory = True),
        "_versionfile": attr.label(
            default = "//tools/versionfile",
            cfg = "exec",
            executable = True,
        ),
    },
)
