"""Test image archives and contexts for the Make image targets."""

load("@rules_img//img:image.bzl", "image_manifest")
load("@rules_img//img:layer.bzl", "file_metadata", "image_layer")
load("@rules_img//img:load.bzl", "image_load")
load("@rules_pkg//pkg:mappings.bzl", "pkg_files")
load("//tools:defs.bzl", "pkg_tar", "select_arch")
load("//tools/bazeldefs:defs.bzl", "transition_allowlist")

def _static_image_platform(_settings, attr):
    return {"//command_line_option:platforms": [attr.platform]}

_static_image_transition = transition(
    implementation = _static_image_platform,
    inputs = [],
    outputs = ["//command_line_option:platforms"],
)

def _static_image_binary_impl(ctx):
    return [DefaultInfo(files = depset(ctx.files.binary))]

_static_image_binary = rule(
    implementation = _static_image_binary_impl,
    attrs = {
        "binary": attr.label(cfg = _static_image_transition, mandatory = True),
        "platform": attr.string(mandatory = True),
        "_allowlist_function_transition": attr.label(default = transition_allowlist),
    },
)

def static_image_binary(name, binary):
    """Build an image payload with the LLVM sysroot that provides static libc."""
    _static_image_binary(
        name = name,
        binary = binary,
        platform = select_arch(
            amd64 = str(Label("@llvm//platforms:linux_x86_64_musl")),
            arm64 = str(Label("@llvm//platforms:linux_aarch64_musl")),
        ),
    )

def image_outputs(name, image, image_name):
    """Exposes a Docker-save archive and Make's content-addressed context.

    Args:
      name: Prefix for the archive and context target names.
      image: The image_manifest target.
      image_name: Stable image name relative to images/, such as basic/alpine.
    """
    image_load(
        name = name + "_load",
        image = image,
        tag = "gvisor.dev/images/%s:latest" % image_name,
        tags = ["manual"],
    )
    native.filegroup(
        name = name + "_archive",
        srcs = [":" + name + "_load"],
        output_group = "tarball",
        tags = ["manual"],
    )
    pkg_files(
        name = name + "_files",
        srcs = [":" + name + "_archive"],
        renames = {":" + name + "_archive": "image.tar"},
    )
    pkg_tar(
        name = name + "_context",
        srcs = [":" + name + "_files"],
        package_dir = "images/" + image_name,
    )

def executable_image(name, image_name, executables, **kwargs):
    """Packages executable files in a Linux image for the Make image targets.

    Args:
      name: Prefix for the layer, manifest, and Make targets.
      image_name: Image name relative to images/.
      executables: Map of paths in the image to executable targets.
      **kwargs: Additional image_manifest attributes, such as base or cmd.
    """
    image_layer(
        name = name + "_layer",
        srcs = executables,
        default_metadata = file_metadata(mode = "0755"),
        include_runfiles = False,
    )
    image_manifest(
        name = name + "_image",
        layers = [":" + name + "_layer"],
        tags = ["manual"],
        target_compatible_with = ["@platforms//os:linux"],
        **kwargs,
    )
    image_outputs(
        name = name,
        image = ":" + name + "_image",
        image_name = image_name,
    )
