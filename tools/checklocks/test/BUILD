load("//pkg/sync/locking:locking.bzl", "declare_mutex", "declare_rwmutex")
load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

# These locks have the methods that bypass lockdep.
declare_mutex(
    name = "bypass_mutex",
    out = "bypass_mutex.go",
    package = "test",
    prefix = "bypass",
)

declare_rwmutex(
    name = "bypass_rwmutex",
    out = "bypass_rwmutex.go",
    package = "test",
    prefix = "bypassRead",
)

go_library(
    name = "test",
    srcs = [
        "aliases.go",
        "alignment.go",
        "anon.go",
        "atomics.go",
        "basics.go",
        "branches.go",
        "bypass.go",
        "bypass_mutex.go",
        "bypass_rwmutex.go",
        "closures.go",
        "cyclic.go",
        "declarations.go",
        "defer.go",
        "generics.go",
        "globals.go",
        "incompat.go",
        "inferred.go",
        "locker.go",
        "methods.go",
        "parameters.go",
        "private_globals.go",
        "return.go",
        "rwmutex.go",
        "test.go",
    ],
    # Disable generated marshal/state sources so they do not add unexpected
    # diagnostics to this fixture.
    marshal = False,
    stateify = False,
    deps = [
        "//pkg/atomicbitops",
        "//pkg/sync",
        "//pkg/sync/locking",
        "//tools/checklocks/test/crosspkg",
    ],
)
