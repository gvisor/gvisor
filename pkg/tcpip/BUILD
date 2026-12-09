load("//tools:defs.bzl", "go_library", "go_test")
load("//tools:deps.bzl", "deps_test")
load("//tools/go_generics:defs.bzl", "go_template_instance")
load("//tools/go_sources:defs.bzl", "go_generated_sources", "go_generated_sources_suite")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_generated_sources_suite(
    name = "generated_sources",
    packages = [
        "//pkg/atomicbitops",
        "//pkg/bits",
        "//pkg/buffer",
        "//pkg/context",
        "//pkg/cpuid",
        "//pkg/goid",
        "//pkg/gomaxprocs",
        "//pkg/ilist",
        "//pkg/pool",
        "//pkg/rand",
        "//pkg/refs",
        "//pkg/sleep",
        "//pkg/state",
        "//pkg/sync",
        "//pkg/sync/locking",
        "//pkg/tcpip",
        "//pkg/tcpip/adapters/gonet",
        "//pkg/tcpip/checksum",
        "//pkg/tcpip/hash/jenkins",
        "//pkg/tcpip/header",
        "//pkg/tcpip/header/parse",
        "//pkg/tcpip/internal/tcp",
        "//pkg/tcpip/network/internal/fragmentation",
        "//pkg/tcpip/network/internal/ip",
        "//pkg/tcpip/network/internal/multicast",
        "//pkg/tcpip/network/ipv4",
        "//pkg/tcpip/network/ipv6",
        "//pkg/tcpip/ports",
        "//pkg/tcpip/seqnum",
        "//pkg/tcpip/stack",
        "//pkg/tcpip/transport",
        "//pkg/tcpip/transport/icmp",
        "//pkg/tcpip/transport/internal/network",
        "//pkg/tcpip/transport/internal/noop",
        "//pkg/tcpip/transport/packet",
        "//pkg/tcpip/transport/raw",
        "//pkg/tcpip/transport/tcp",
        "//pkg/tcpip/transport/tcpconntrack",
        "//pkg/tcpip/transport/udp",
        "//pkg/waiter",
    ],
    deps = [
        "//pkg/tcpip/adapters/gonet",
        "//pkg/tcpip/network/ipv4",
        "//pkg/tcpip/network/ipv6",
        "//pkg/tcpip/transport/icmp",
        "//pkg/tcpip/transport/tcp",
        "//pkg/tcpip/transport/udp",
    ],
)

go_template_instance(
    name = "sock_err_list",
    out = "sock_err_list.go",
    package = "tcpip",
    prefix = "sockError",
    template = "//pkg/ilist:generic_list",
    types = {
        "Element": "*SockError",
        "Linker": "*SockError",
    },
)

go_template_instance(
    name = "route_list",
    out = "route_list.go",
    package = "tcpip",
    prefix = "Route",
    template = "//pkg/ilist:generic_list",
    types = {
        "Element": "*Route",
        "Linker": "*Route",
    },
)

go_library(
    name = "tcpip",
    srcs = [
        "errors.go",
        "errors_linux.go",
        "route_list.go",
        "sock_err_list.go",
        "socketops.go",
        "stdclock.go",
        "stdclock_state.go",
        "tcpip.go",
        "timer.go",
    ],
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/atomicbitops",
        "//pkg/buffer",
        "//pkg/log",
        "//pkg/rand",
        "//pkg/sync",
        "//pkg/waiter",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

deps_test(
    name = "netstack_deps_test",
    # NOTE: Try not to let allowed or allowed_prefixes to grow large.
    #
    # Netstack is intentionally somewhat separate from the rest of gVisor; it is
    # intended to be usable separately as a library. Therefore we limit its
    # dependencies to a small set of packages. If you're adding dependencies,
    # consider whether netstack should really depend on them.
    allowed = [
        # gVisor deps.
        "//pkg/atomicbitops",
        "//pkg/bits",
        "//pkg/context",
        "//pkg/buffer",
        "//pkg/cpuid",
        "//pkg/gohacks",
        "//pkg/goid",
        "//pkg/gomaxprocs",
        "//pkg/ilist",
        "//pkg/linewriter",
        "//pkg/log",
        "//pkg/pool",
        "//pkg/rand",
        "//pkg/rawfile",
        "//pkg/refs",
        "//pkg/sleep",
        "//pkg/state",
        "//pkg/state/wire",
        "//pkg/sync",
        "//pkg/sync/locking",
        "//pkg/waiter",
        "//pkg/xdp",

        # Other deps.
        "@com_github_google_btree//:go_default_library",
        "@org_golang_x_exp//constraints:go_default_library",
        "@org_golang_x_sys//cpu:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
        "@org_golang_x_time//rate:go_default_library",
    ],
    allowed_prefixes = [
        "//pkg/tcpip",
        "@org_golang_x_sys//internal/unsafeheader",
    ],
    targets = [
        "//pkg/tcpip",
        "//pkg/tcpip/adapters/gonet",
        "//pkg/tcpip/link/channel",
        "//pkg/tcpip/header",
        "//pkg/tcpip/link/fdbased",
        "//pkg/tcpip/link/loopback",
        "//pkg/tcpip/link/qdisc/fifo",
        "//pkg/tcpip/link/sniffer",
        "//pkg/tcpip/network/arp",
        "//pkg/tcpip/network/ipv4",
        "//pkg/tcpip/network/ipv6",
        "//pkg/tcpip/stack",
        "//pkg/tcpip/transport/icmp",
        "//pkg/tcpip/transport/raw",
        "//pkg/tcpip/transport/tcp",
        "//pkg/tcpip/transport/udp",
    ],
)

go_test(
    name = "tcpip_test",
    size = "small",
    srcs = [
        "errors_test.go",
        "tcpip_test.go",
    ],
    embed = [":tcpip"],
    deps = [
        "//pkg/state",
        "@com_github_google_go_cmp//cmp:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "tcpip_x_test",
    size = "small",
    srcs = ["timer_test.go"],
    deps = [
        ":tcpip",
        "//pkg/state",
        "//pkg/tcpip/faketime",
    ],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_route_list.go": ":route_list",
        "zz_generated_sock_err_list.go": ":sock_err_list",
        "zz_generated_tcpip_linux_state_autogen.go": ":tcpip_linux_state_autogen",
        "zz_generated_tcpip_state_autogen.go": ":tcpip_state_autogen",
    },
)
