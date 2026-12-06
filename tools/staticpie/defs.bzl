"""Rules for the relocation code of static PIEs."""

load("//tools:arch.bzl", "select_arch")
load("//tools:defs.bzl", "cc_toolchain")

def staticpie_blob(name, src, copts = [], link = True, **kwargs):
    """Compiles and links freestanding, position-independent C code.

    Creates the targets name + "_object", the compiled object, and
    name + "_linked", the object linked with //tools/staticpie:blob.lds.

    Args:
        name: the name prefix of the targets.
        src: the C source file.
        copts: additional compiler options.
        link: whether to create name + "_linked".
        **kwargs: other arguments for the genrules.
    """
    native.genrule(
        name = name + "_object",
        srcs = [src],
        outs = [name + ".o"],
        cmd = "$(CC) $(CC_FLAGS) " +
              "-Wall -Wextra -Werror -Wno-unused-command-line-argument " +
              "-O2 " +
              "-fpie " +
              "-fvisibility=hidden " +
              "-ffreestanding " +
              "-fno-builtin " +
              "-fno-jump-tables " +
              "-fno-strict-aliasing " +
              "-fno-stack-protector " +
              "-fno-asynchronous-unwind-tables " +
              "-fno-unwind-tables " +
              "-mgeneral-regs-only " +
              # Use the base instruction set, which all CPUs that Go
              # supports have, and no control-flow protection, whatever the
              # defaults of the compiler are. Go code does not support
              # control-flow protection.
              select_arch(
                  amd64 = "-march=x86-64 -fcf-protection=none ",
                  arm64 = "-march=armv8-a -mbranch-protection=none ",
              ) +
              # The Go linker puts the code at an address with an alignment
              # smaller than a page. The tiny code model makes the code use
              # ADR instead of ADRP, which depends on the page offset.
              select_arch(
                  amd64 = "",
                  arm64 = "-mcmodel=tiny ",
              ) +
              # Omit debugging information, which contains absolute paths.
              "-g0 " +
              " ".join(copts) + " " +
              "-c $(location " + src + ") -o $@",
        toolchains = [
            "//tools/staticpie:no_pie_cc_flags",
            cc_toolchain,
        ],
        **kwargs
    )
    if not link:
        return
    native.genrule(
        name = name + "_linked",
        srcs = [
            "//tools/staticpie:blob.lds",
            ":" + name + "_object",
        ],
        outs = [name + ".elf"],
        cmd = "$(LD) -pie --no-dynamic-linker -z noexecstack " +
              "-T $(location //tools/staticpie:blob.lds) " +
              "$(location :" + name + "_object) -o $@",
        features = ["-pie"],
        toolchains = [cc_toolchain],
        **kwargs
    )
