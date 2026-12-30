"""Wrappers for website documentation."""

load("//tools:defs.bzl", "short_path")

# DocInfo is a provider which simple adds sufficient metadata to the source
# files (and additional data files) so that a jeyll header can be constructed
# dynamically. This is done the via BUILD system so that the plain
# documentation files can be viewable without non-compliant markdown headers.
DocInfo = provider(
    "Encapsulates information for a documentation page.",
    fields = [
        "layout",
        "description",
        "permalink",
        "category",
        "subcategory",
        "weight",
        "editpath",
        "authors",
        "include_in_menu",
        "body_classes",
    ],
)

def _doc_impl(ctx):
    return [
        DefaultInfo(
            files = depset(ctx.files.src + ctx.files.data),
        ),
        DocInfo(
            layout = ctx.attr.layout,
            description = ctx.attr.description,
            permalink = ctx.attr.permalink,
            category = ctx.attr.category,
            subcategory = ctx.attr.subcategory,
            weight = ctx.attr.weight,
            editpath = short_path(ctx.files.src[0].short_path),
            authors = ctx.attr.authors,
            include_in_menu = ctx.attr.include_in_menu,
            body_classes = ctx.attr.body_classes,
        ),
    ]

doc = rule(
    implementation = _doc_impl,
    doc = "Annotate a document for jekyll headers.",
    attrs = {
        "src": attr.label(
            doc = "The markdown source file.",
            mandatory = True,
            allow_single_file = True,
        ),
        "data": attr.label_list(
            doc = "Additional data files (e.g. images).",
            allow_files = True,
        ),
        "layout": attr.string(
            doc = "The document layout.",
            default = "docs",
        ),
        "description": attr.string(
            doc = "The document description.",
            default = "",
        ),
        "permalink": attr.string(
            doc = "The document permalink.",
            mandatory = True,
        ),
        "category": attr.string(
            doc = "The document category.",
            default = "",
        ),
        "subcategory": attr.string(
            doc = "The document subcategory.",
            default = "",
        ),
        "weight": attr.string(
            doc = "The document weight.",
            default = "50",
        ),
        "authors": attr.string_list(),
        "include_in_menu": attr.bool(
            doc = "Include document in the navigation menu.",
            default = True,
        ),
        "body_classes": attr.string_list(
            doc = "Classes to add to the body tag.",
            default = [],
        ),
    },
)

def _docs_impl(ctx):
    output = ctx.actions.declare_directory(ctx.label.name)
    files = []
    for dep in ctx.attr.deps:
        doc = dep[DocInfo]

        # Sanity check the permalink.
        if not doc.permalink.endswith("/"):
            fail("permalink %s for target %s should end with /" % (
                doc.permalink,
                ctx.label.name,
            ))

        # Construct the header. It is YAML, in which a JSON string is a quoted
        # scalar. An empty description stays null, because an empty string is
        # true in Liquid and header.html would write an empty og:description.
        header = """\
description: {description}
permalink: {permalink}
category: {category}
subcategory: {subcategory}
weight: {weight}
editpath: {editpath}
authors: {authors}
layout: {layout}
include_in_menu: {include_in_menu}
body_classes: {body_classes}""".format(**({k: getattr(doc, k) for k in dir(doc)} | {
            "description": json.encode(doc.description) if doc.description else "",
        }))

        for f in dep.files.to_list():
            # Is this a markdown file? If not, then we ensure that it ends up
            # in the same path as the permalink for relative addressing.
            if not f.basename.endswith(".md"):
                files.append({"dest": doc.permalink + f.basename, "src": f.path})
                continue

            # Is this a post? If yes, then we must put this in the _posts
            # directory. This directory is treated specially with respect to
            # pagination and page generation.
            dest = f.short_path
            if doc.layout == "post":
                dest = "_posts/" + f.basename
            files.append({
                "dest": dest,
                "header": header,
                "page": True,
                "src": f.path,
            })

    manifest = ctx.actions.declare_file(ctx.label.name + ".json")
    ctx.actions.write(manifest, json.encode(files))
    ctx.actions.run(
        inputs = depset([manifest], transitive = [dep.files for dep in ctx.attr.deps]),
        outputs = [output],
        mnemonic = "GvisorWebsiteDocs",
        progress_message = "Generating %{label}",
        executable = ctx.executable._docgen,
        arguments = ["-manifest", manifest.path, "-out", output.path],
        toolchain = None,
    )
    return [DefaultInfo(
        files = depset([output]),
    )]

docs = rule(
    implementation = _docs_impl,
    doc = "Render site inputs from doc dependencies.",
    attrs = {
        "deps": attr.label_list(
            doc = "All document dependencies.",
        ),
        "_docgen": attr.label(
            default = "//website/cmd/docgen",
            cfg = "exec",
            executable = True,
        ),
    },
)
