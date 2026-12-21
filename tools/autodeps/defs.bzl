"""Dependencies of generated Go code.

Gazelle cannot read generated Go files, so it does not put their imports in
`deps`. The go_library and go_test macros add these dependencies themselves.
"""

load("//tools/go_marshal:defs.bzl", "marshal_deps")

# TEMPLATE_DEPS maps a go_template to the gVisor packages that it imports. Add
# an entry when a template imports a gVisor package. Packages in the imports
# attribute of a go_template_instance are not added. generic_fstree is not
# listed: //pkg/sentry/vfs is not visible here, and its users import it.
TEMPLATE_DEPS = {
    Label("//pkg/refs:refs_template"): ["pkg/atomicbitops", "pkg/refs"],
    Label("//pkg/sync/atomicptrmap:generic_atomicptrmap"): ["pkg/gohacks", "pkg/sync"],
    Label("//pkg/sync/locking:generic_mutex"): ["pkg/sync", "pkg/sync/locking"],
    Label("//pkg/sync/locking:generic_rwmutex"): ["pkg/sync", "pkg/sync/locking"],
    Label("//pkg/sync/seqatomic:generic_seqatomic"): ["pkg/gohacks", "pkg/sync"],
}

# MACRO_DEPS maps a macro, called from a BUILD file, to the packages that its
# generated code imports.
MACRO_DEPS = {
    "precompiled_seccomp_rules": ["pkg/seccomp/precompiledseccomp"],
}

# STATE_DEPS are the packages that go_stateify output imports.
STATE_DEPS = ["pkg/state"]

# MARSHAL_DEPS are the packages that go_marshal output imports.
MARSHAL_DEPS = [dep.removeprefix("//") for dep in marshal_deps]

# AUTODEP_PACKAGES are all packages that add_generated_deps can add.
AUTODEP_PACKAGES = sorted({
    pkg: True
    for pkgs in list(TEMPLATE_DEPS.values()) + list(MACRO_DEPS.values()) + [STATE_DEPS, MARSHAL_DEPS]
    for pkg in pkgs
}.keys())

def _outputs(rule):
    outs = []
    for attr in ["out", "outs"]:
        v = rule.get(attr)
        if type(v) == "string":
            outs.append(v)
        elif type(v) in ("list", "tuple"):
            outs.extend(v)
    return [o for o in outs if o]

def generated_deps(name, srcs):
    """Returns the packages that the generated files in srcs import.

    Only outputs of rules in TEMPLATE_DEPS or MACRO_DEPS count. Fails if a local
    file in srcs is not a source file and not a rule or rule output declared
    earlier in the BUILD file.

    Args:
      name: the name of the calling target.
      srcs: a list of source labels.

    Returns:
      A list of package paths, such as "pkg/sync".
    """
    here = native.package_relative_label(":" + name)
    local = {}
    for s in srcs:
        label = native.package_relative_label(s)
        if label.repo_name == here.repo_name and label.package == here.package:
            local[label] = True

    pkgs = {}
    known = {}
    for r in native.existing_rules().values():
        known[native.package_relative_label(":" + r["name"])] = True
        outs = [native.package_relative_label(o) for o in _outputs(r)]
        for o in outs:
            known[o] = True
        if r["kind"] == "go_template_instance":
            found = TEMPLATE_DEPS.get(native.package_relative_label(r["template"]), [])
        else:
            found = MACRO_DEPS.get(r.get("generator_function", ""), [])
        if found and [o for o in outs if o in local]:
            for p in found:
                pkgs[p] = True

    unknown = [label for label in local if label not in known]
    if unknown:
        files = native.glob([label.name for label in unknown], allow_empty = True)
        missing = [label.name for label in unknown if label.name not in files]
        if missing:
            fail("%s: %s must be source files, or rules or rule outputs declared before %s" % (name, missing, name))
    return pkgs.keys()

def add_generated_deps(deps, pkgs):
    """Returns deps with the packages in pkgs added.

    If deps is a list, missing targets are added. Otherwise deps has a
    select(), so aliases from //tools/autodeps are added.

    Args:
      deps: the deps value of the calling target.
      pkgs: a list of package paths from AUTODEP_PACKAGES.

    Returns:
      The new deps value.
    """
    pkgs = {pkg: True for pkg in pkgs}.keys()
    if not pkgs:
        return deps
    if type(deps) == "list":
        have = {native.package_relative_label(d): True for d in deps}
        return deps + ["//" + pkg for pkg in pkgs if Label("//" + pkg) not in have]
    return deps + ["//tools/autodeps:" + pkg.replace("/", "_") for pkg in pkgs]
