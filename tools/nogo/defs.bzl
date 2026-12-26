"""Nogo rules."""

load("//tools:arch.bzl", "ARCHITECTURES", "arch_transition")
load("//tools/bazeldefs:go.bzl", "go_archive", "go_compiler_export", "go_context", "go_embed_libraries", "go_has_source", "go_importpath", "go_rule", "go_source_files", "go_test_archive", "nogo_extra_proto_deps")

NogoConfigInfo = provider(
    "information about a nogo configuration",
    fields = {
        "srcs": "the collection of configuration files",
    },
)

def _nogo_config_impl(ctx):
    return [NogoConfigInfo(
        srcs = ctx.files.srcs,
    )]

nogo_config = rule(
    implementation = _nogo_config_impl,
    attrs = {
        "srcs": attr.label_list(
            doc = "a list of yaml files (schema defined by tool/nogo/config.go).",
            allow_files = True,
        ),
    },
)

# TODO(mpratt): It should be possible to migrate uses of these to
# extracting the target platform directly from the context.
NogoTargetInfo = provider(
    "information about the Go target",
    fields = {
        "goarch": "the build architecture (GOARCH)",
        "goos": "the build OS target (GOOS)",
    },
)

def _nogo_target_impl(ctx):
    return [NogoTargetInfo(
        goarch = ctx.attr.goarch,
        goos = ctx.attr.goos,
    )]

nogo_target = go_rule(
    rule,
    implementation = _nogo_target_impl,
    attrs = {
        "goarch": attr.string(
            doc = "the Go build architecture (propagated to other rules).",
            mandatory = True,
        ),
        "goos": attr.string(
            doc = "the Go OS target (propagated to other rules).",
            mandatory = True,
        ),
    },
)

def _nogo_objdump_impl(ctx):
    # The Go SDK ships objdump as source only. Build it once here, rather than
    # having each analysis build it on demand via "go tool objdump".
    go_ctx = go_context(ctx)
    out = ctx.actions.declare_file(ctx.label.name)
    ctx.actions.run_shell(
        inputs = go_ctx.runfiles,
        outputs = [out],
        command = """
set -eu
export GOCACHE="$PWD/$2.gocache"
trap 'rm -rf "$GOCACHE"' EXIT
"$1" build -trimpath -ldflags=-buildid= -o "$2" cmd/objdump
""",
        arguments = [go_ctx.go.path, out.path],
        env = {
            "CGO_ENABLED": "0",
            "GO111MODULE": "off",
            "GOENV": "off",
            "GOTELEMETRY": "off",
            "GOTOOLCHAIN": "local",
        },
        mnemonic = "GoObjdump",
        progress_message = "Building objdump",
        toolchain = None,
    )
    return [DefaultInfo(files = depset([out]))]

nogo_objdump = go_rule(
    rule,
    implementation = _nogo_objdump_impl,
)

# NogoStdlibInfo is the set of standard library facts and types.
NogoStdlibInfo = provider(
    "information for nogo analysis (standard library facts and types)",
    fields = {
        "exports": "directory of standard library export data",
        "facts": "serialized standard library facts",
        "raw_findings": "depset of raw package findings files",
    },
)

def _nogo_stdlib_impl(ctx):
    # Build the configuration for the stdlib.
    args = ctx.actions.args()
    go_ctx, inputs, raw_findings = _nogo_config(ctx, args, deps = [])

    # GOVERSION of std is set by the std go.mod.
    args.add("-GOVERSION-mod-file=%s" % go_ctx.stdlib_mod.path)

    # Build the analyzer command.
    exports = ctx.actions.declare_directory(ctx.label.name + ".exports")
    facts_file = ctx.actions.declare_file(ctx.label.name + ".facts")
    findings_file = ctx.actions.declare_file(ctx.label.name + ".raw_findings")
    stdlib_srcs = go_ctx.stdlib_srcs if type(go_ctx.stdlib_srcs) == "list" else go_ctx.stdlib_srcs.to_list()
    args.add_all([
        "bundle",
        "-export=%s" % exports.path,
        "-findings=%s" % findings_file.path,
        "-facts=%s" % facts_file.path,
        "-root=.*?/src/",
    ])
    args.add_all(stdlib_srcs)
    ctx.actions.run(
        # For the standard library, we need to include the full set of Go
        # sources in the inputs.
        inputs = inputs + stdlib_srcs,
        outputs = [exports, facts_file, findings_file],
        tools = depset(go_ctx.runfiles.to_list() + ctx.files._nogo),
        executable = ctx.files._nogo[0],
        env = go_ctx.env,
        mnemonic = "GoStandardLibraryAnalysis",
        progress_message = "Analyzing Go Standard Library",
        # Since these actions are generally I/O bound, reading source files,
        # facts, binaries and serializing results, disable sandboxing. This can
        # be enabled without any issues for correctness, but we want to avoid
        # paying the FUSE penalty.
        execution_requirements = {"no-sandbox": "1"},
        arguments = [args],
        toolchain = None,
    )

    # Return the stdlib facts as output.
    return [NogoStdlibInfo(
        exports = exports,
        facts = facts_file,
        raw_findings = depset([findings_file], transitive = [raw_findings]),
    ), DefaultInfo(
        # Declare the exports, facts and findings as default outputs. This is not
        # strictly required, but ensures that the target still perform analysis
        # when built directly rather than just indirectly via a nogo_test.
        files = depset([exports, facts_file, findings_file]),
    )]

nogo_stdlib = go_rule(
    rule,
    implementation = _nogo_stdlib_impl,
    attrs = {
        "_nogo": attr.label(
            default = "//tools/nogo:nogo_tool",
            cfg = "exec",
        ),
        "_objdump": attr.label(
            default = "//tools/nogo:objdump_tool",
            cfg = "exec",
        ),
        "_target": attr.label(
            default = "//tools/nogo:target",
            cfg = "target",
        ),
    },
)

# NogoInfo is the serialized set of package facts for a nogo analysis.
#
# Each go_library rule will generate a corresponding nogo rule, which will run
# with the source files as input. Note however, that the individual nogo rules
# are simply stubs that enter into the shadow dependency tree (the "aspect").
NogoInfo = provider(
    "information for nogo analysis",
    fields = {
        "facts": "serialized package facts",
        "transitive_facts": "depset of (import path, facts file) pairs",
        "raw_findings": "depset of raw package findings files",
        "importpath": "package import path",
        "export": "package export data",
        "srcs": "srcs (for go_test support)",
        "deps": "deps of the sources, including those of embedded targets",
    },
)

def _nogo_config(ctx, args, deps, attr = None):
    # Build a configuration for the given set of deps. This is most basic
    # configuration and is used by the stdlib. For a more complete config, the
    # _nogo_package_config function may be used.
    #
    # Returns (go_ctx, inputs, raw_findings).
    nogo_target_info = ctx.attr._target[NogoTargetInfo]
    go_ctx = go_context(ctx, goos = nogo_target_info.goos, goarch = nogo_target_info.goarch, attr = attr)
    args.add_all(go_ctx.nogo_args)
    objdump = ctx.files._objdump[0]
    args.add_all([
        "-go=%s" % go_ctx.go.path,
        "-objdump=%s" % objdump.path,
        "-GOOS=%s" % go_ctx.goos,
        "-GOARCH=%s" % go_ctx.goarch,
        "-tags=%s" % (",".join(go_ctx.gotags)),
    ])
    inputs = [objdump]
    finding_sets = []
    fact_sets = []
    for dep in deps:
        extras = nogo_extra_proto_deps(dep)
        for importpath, _, x_file in extras:
            args.add("-import=%s=%s" % (importpath, x_file.path))
            inputs.append(x_file)

        # There will be no file attribute set for all transitive dependencies
        # that are not go_library or go_binary rules, such as a proto rules.
        # This is handled by the ctx.rule.kind check above.
        info = dep[NogoInfo]
        if not hasattr(info, "facts"):
            continue

        # Configure where to find the export data.
        args.add("-import=%s=%s" % (info.importpath, info.export.path))
        fact_sets.append(info.transitive_facts)

        inputs.append(info.export)
        finding_sets.append(info.raw_findings)

    # Export data can expose types and methods from indirect imports. Their
    # facts must be available even without a direct source import.
    for importpath, facts_file in depset(transitive = fact_sets).to_list():
        args.add("-facts=%s=%s" % (importpath, facts_file.path))
        inputs.append(facts_file)

    return go_ctx, inputs, depset(transitive = finding_sets)

def _nogo_package_config(ctx, args, deps, importpath, archive, attr = None):
    # See _nogo_config. This includes package details.
    #
    # Returns (go_ctx, inputs, raw_findings).
    go_ctx, inputs, raw_findings = _nogo_config(ctx, args, deps, attr = attr)

    # GOVERSION of packages are set by the project language version.
    args.add("-GOVERSION=%s" % go_ctx.lang_version)

    # Add the compiled package itself for analyzers that inspect object code.
    args.add("-archive=%s=%s" % (importpath, archive.path))
    inputs.append(archive)

    # Add the standard library facts and types.
    stdlib_info = ctx.attr._nogo_stdlib[NogoStdlibInfo]
    args.add("-stdlib-exports=%s" % stdlib_info.exports.path)
    inputs.append(stdlib_info.exports)
    stdlib_facts = stdlib_info.facts
    if stdlib_facts:
        inputs.append(stdlib_facts)
        args.add("-bundle=%s" % stdlib_facts.path)

    # Propagate the findings of all dependencies, because only the top-level
    # nogo_test can filter them with a configuration.
    raw_findings = depset(transitive = [stdlib_info.raw_findings, raw_findings])
    return go_ctx, inputs, raw_findings

def _nogo_aspect_impl(target, ctx):
    # If this is a nogo rule itself (and not the shadow of a go_library or
    # go_binary rule created by such a rule), then we simply return nothing.
    # All work is done in the shadow properties for go rules.
    #
    # Note that we almost exclusively use go_library, not go_tool_library.
    # This is because nogo is manually annotated, so the go_tool_library kind
    # is not needed to avoid dependency loops. Unfortunately, bazel coverdata
    # is exported *only* as a go_tool_library. This does not cause a problem,
    # since there is guaranteed to be no conflict. However for consistency,
    # we should not introduce new go_tool_library dependencies unless strictly
    # necessary.
    if ctx.rule.kind == "go_cross_binary":
        return [ctx.rule.attr.target[NogoInfo]]

    compiler_export = go_compiler_export(target, ctx.rule)
    is_binary = ctx.rule.kind in ("go_binary", "go_non_executable_binary")
    is_test = ctx.rule.kind in ("go_test", "_static_go_test")

    # Embedded sources need the dependencies of their own rules.
    deps = getattr(ctx.rule.attr, "deps", []) + [
        dep
        for embed in go_embed_libraries(ctx.rule)
        for dep in embed[NogoInfo].deps
    ]
    if is_binary or is_test or ctx.rule.kind in ("go_library", "go_tool_library"):
        srcs = ctx.rule.files.srcs
    elif ctx.rule.kind in ("go_proto_library", "go_wrap_cc"):
        if not go_has_source(target) and compiler_export == None:
            fail("%s has no Go sources, and go_compiler_export returns None for it" % target.label)
        srcs = []

        # The generated code also imports the runtime of the proto compilers.
        deps = deps + [
            dep
            for compiler in getattr(ctx.rule.attr, "compilers", [])
            for dep in compiler[NogoInfo].deps
        ]
    else:
        # Proto compilers and source-only embeds have dependencies, but no
        # package to analyze.
        return [NogoInfo(deps = deps)]

    # The source view includes the sources of embedded targets.
    if go_has_source(target):
        srcs = go_source_files(target)
    else:
        # Binary/test targets may expose only an archive. Retain their own
        # sources and rules_go's prepend order for each embed.
        for embed in go_embed_libraries(ctx.rule):
            embed_srcs = go_source_files(embed) if go_has_source(embed) else embed[NogoInfo].srcs
            srcs = embed_srcs + srcs

    # Binary analysis needs the compiled Go archive, not the linked executable:
    # the linker can remove functions that checkescape still needs to inspect.
    archive = go_test_archive(target) if is_test else go_archive(target)
    importpath = "test" if is_test else go_importpath(target)

    # Use the analyzed rule's transitioned Go configuration, including its build
    # tags, rather than the aspect's own attributes.
    args = ctx.actions.args()
    go_ctx, inputs, raw_findings = _nogo_package_config(ctx, args, deps, importpath, archive, attr = ctx.rule.attr)

    # Build the argument file, and the runner.
    # Keep these separate from the rules_go package outputs.
    export_file = ctx.actions.declare_file(ctx.label.name + ".gvisor_nogo.x")
    facts_file = ctx.actions.declare_file(ctx.label.name + ".gvisor_nogo.facts")
    findings_file = ctx.actions.declare_file(ctx.label.name + ".findings")
    args.add_all([
        "check",
        "-export=%s" % export_file.path,
        "-findings=%s" % findings_file.path,
        "-facts=%s" % facts_file.path,
        "-package=%s" % importpath,
    ])
    args.add_all(srcs)
    ctx.actions.run(
        inputs = inputs + srcs,
        outputs = [export_file, findings_file, facts_file],
        tools = depset(go_ctx.runfiles.to_list() + ctx.files._nogo),
        executable = ctx.files._nogo[0],
        env = go_ctx.env,
        mnemonic = "GoStaticAnalysis",
        progress_message = "Analyzing %s" % target.label,
        # See above.
        execution_requirements = {"no-sandbox": "1"},
        arguments = [args],
        toolchain = None,
    )

    # Return the package facts as output.
    return [
        NogoInfo(
            facts = facts_file,
            transitive_facts = depset(
                [(importpath, facts_file)],
                transitive = [
                    dep[NogoInfo].transitive_facts
                    for dep in deps
                    if hasattr(dep[NogoInfo], "transitive_facts")
                ],
            ),
            raw_findings = depset([findings_file], transitive = [raw_findings]),
            importpath = importpath,
            export = compiler_export or export_file,
            srcs = srcs,
            deps = deps,
        ),
    ]

nogo_aspect = go_rule(
    aspect,
    implementation = _nogo_aspect_impl,
    attr_aspects = [
        "deps",
        "library",
        "embed",
        "target",
        "compilers",
    ],
    attrs = {
        "_nogo": attr.label(
            default = "//tools/nogo:nogo_tool",
            cfg = "exec",
        ),
        "_objdump": attr.label(
            default = "//tools/nogo:objdump_tool",
            cfg = "exec",
        ),
        "_target": attr.label(
            default = "//tools/nogo:target",
            cfg = "target",
        ),
        # The name of this attribute must not be _stdlib, since that
        # appears to be reserved for some internal bazel use.
        "_nogo_stdlib": attr.label(
            default = "//tools/nogo:stdlib",
            cfg = "target",
        ),
    },
)

_TEST_FINDINGS = {arch: "nogo.%s.findings" % arch for arch in ARCHITECTURES}

def _nogo_test_impl(ctx):
    """Check nogo findings."""

    reports = {}

    # Collect all architecture-targets.
    for (arch, deps) in ctx.split_attr.deps.items():
        # Ensure there's a single dependency.
        if len(deps) != 1:
            fail("nogo_test requires exactly one dep.")
        raw_findings = deps[0][NogoInfo].raw_findings

        # Build a step that applies the configuration.
        config_srcs = ctx.attr.config[NogoConfigInfo].srcs
        findings = ctx.actions.declare_file(ctx.label.name + "." + arch + ".findings")
        args = ctx.actions.args()
        args.add("filter")
        args.add_all(config_srcs, format_each = "-config=%s")
        args.add("-output=%s" % findings.path)
        args.add_all(raw_findings)
        ctx.actions.run(
            inputs = depset(ctx.files.srcs + config_srcs, transitive = [raw_findings]),
            outputs = [findings],
            tools = depset(ctx.files._nogo),
            executable = ctx.files._nogo[0],
            mnemonic = "GoStaticAnalysis",
            progress_message = "Generating %s" % ctx.label,
            arguments = [args],
            toolchain = None,
        )

        reports[_TEST_FINDINGS[arch]] = findings

    # Keep this separate from the rules_go diagnostic directory.
    runner = ctx.actions.declare_file(ctx.label.name + ".runner")
    ctx.actions.symlink(output = runner, target_file = ctx.executable._nogo_target, is_executable = True)
    return [DefaultInfo(
        runfiles = ctx.runfiles(
            files = [ctx.executable._nogo_target],
            symlinks = reports,
        ).merge(ctx.attr._nogo_target[DefaultInfo].default_runfiles),
        executable = runner,
    ), OutputGroupInfo(
        # Tricorder consumes the per-architecture outputs of GoStaticAnalysis.
        nogo_findings = depset(reports.values()),
    )]

_nogo_test = rule(
    implementation = _nogo_test_impl,
    attrs = {
        "config": attr.label(
            mandatory = True,
            doc = "A rule of kind nogo_config.",
        ),
        "deps": attr.label_list(
            aspects = [nogo_aspect],
            doc = "Exactly one Go dependency to be analyzed.",
            cfg = arch_transition,
        ),
        "srcs": attr.label_list(
            allow_files = True,
            doc = "Relevant src files. This is ignored except to make the nogo_test directly affected by the files.",
        ),
        "_nogo": attr.label(
            default = "//tools/nogo:nogo_tool",
            cfg = "exec",
        ),
        "_nogo_target": attr.label(
            default = "//tools/nogo:nogo",
            cfg = "target",
            executable = True,
        ),
        "_target": attr.label(
            default = "//tools/nogo:target",
            cfg = arch_transition,
        ),
    },
    test = True,
)

def nogo_test_args(args = []):
    """Returns the analyzer arguments for checking the per-architecture reports."""
    return ["filter", "-test", "-text"] + args + _TEST_FINDINGS.values()

def nogo_test(name, args = [], **kwargs):
    """Checks the already-filtered reports for every architecture."""
    _nogo_test(
        name = name,
        args = nogo_test_args(args),
        **kwargs,
    )

def _nogo_aspect_tricorder_impl(target, _ctx):
    if OutputGroupInfo not in target:
        return []
    if not hasattr(target[OutputGroupInfo], "nogo_findings"):
        return []
    return [
        OutputGroupInfo(tricorder = target[OutputGroupInfo].nogo_findings),
    ]

# Trivial aspect that forwards the findings from a nogo_test rule to
# go/tricorder, which reads from the `tricorder` output group.
nogo_aspect_tricorder = aspect(
    implementation = _nogo_aspect_tricorder_impl,
)

def _nogo_facts_render_impl(ctx):
    facts = ctx.attr._nogo_stdlib[NogoStdlibInfo].facts
    args = ctx.actions.args()
    args.add("render")
    args.add("-stdlib-facts", facts)
    args.add("-template", ctx.file.template)
    args.add("-output", ctx.outputs.output)
    ctx.actions.run(
        inputs = [facts, ctx.file.template],
        outputs = [ctx.outputs.output],
        executable = ctx.executable._nogo,
        mnemonic = "GoRuntimeTemplate",
        arguments = [args],
    )

    return [DefaultInfo(files = depset([ctx.outputs.output]))]

nogo_facts_render = rule(
    implementation = _nogo_facts_render_impl,
    attrs = {
        "template": attr.label(
            allow_single_file = True,
            doc = "Template to be rendered for the output.",
            mandatory = True,
        ),
        "output": attr.output(
            doc = "Output file to be rendered.",
            mandatory = True,
        ),
        "_nogo": attr.label(
            default = "//tools/nogo:nogo_tool",
            cfg = "exec",
            executable = True,
        ),
        # See _nogo_aspect, above.
        "_nogo_stdlib": attr.label(
            default = "//tools/nogo:stdlib",
            cfg = "target",
        ),
    },
)
