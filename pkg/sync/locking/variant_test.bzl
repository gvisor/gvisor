"""Run the locking tests with the runtime lock-order checker."""

load("@with_cfg.bzl", "with_cfg")
load("//tools:defs.bzl", "go_test")

_lockdep_flag = Label("//tools:enable_lockdep")
_lockdep_go_test, _lockdep_go_test_internal = with_cfg(go_test).set(_lockdep_flag, True).build()
_no_lockdep_go_test, _no_lockdep_go_test_internal = with_cfg(go_test).set(_lockdep_flag, False).build()

def locking_test_matrix(name, **kwargs):
    """Run the same fixtures with and without the runtime checker."""
    go_test(name = name, **kwargs)
    _lockdep_go_test(name = name + "_lockdep", nogo = False, tags = ["manual"], **kwargs)
    _no_lockdep_go_test(name = name + "_no_lockdep", nogo = False, tags = ["manual"], **kwargs)
    native.test_suite(
        name = name + "_matrix",
        tags = ["manual"],
        tests = [
            ":" + name + "_lockdep",
            ":" + name + "_no_lockdep",
        ],
    )
