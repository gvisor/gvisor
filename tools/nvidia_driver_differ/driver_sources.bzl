"""Headers of the NVIDIA drivers that nvproxy supports."""

# The SHA-256 of the public source archive of each driver that nvproxy
# supports. None means that NVIDIA did not publish the source.
_ARCHIVE_SHA256 = {
    "535.129.03": "170ee91b6cd6c801bba0de91e0d62af8e574adde38120bc762784755b5a9821d",
    "535.183.06": "e315198a26a5b789fb09ac2a2088b3d4e68a54b3334d4445c1a18a0cb07ff125",
    "535.247.01": "80683aa89727af062f8f1d2159d79ae552c0e841eedf792aae6d65b90a65d4ab",
    "535.261.03": "9be9d0ad5739bff1dd7e485a2822163aa385fcc80782db40e7265de5f4884ef2",
    "535.274.02": "650bd931c636110b678ed2950e0cfa69a95ec3a744ae55b01b7b52c124abc86b",
    "535.288.01": "187c407dab1d618a9650da67e978c094f96a6a613a2ac564189438138ad72101",
    "535.309.01": "d11b4b3e3965882127ed21f4d7c44687e6539a967558f534b8b4c139441d0244",
    "550.90.12": "e9483c8b1ee7124ce69cb3a3ccdd30b4291e1edf211626f8a51514294dd97171",
    "570.124.06": "46f8515b31a0d14f236bfbd3e8c9b5db79411ae0d0359677b1fac5631bddf651",
    "570.133.20": "688a9402b40ae3d14ce4f4c37ec10c3006b50ff62494d85ac4d055f2ce6f0de6",
    "570.172.08": "f0cee2dd20ec8988bcb20c9b2edbdf53bb3abc4ee32024125054ed44a263f5be",
    "570.195.03": "125e166874507dbdfed0f681cab86f87f6be3271dfc9ae0dda1089ba443c00f6",
    "570.211.01": "010b32b06bf222d627cfa69623b38c2c2ee0b79b257e8773582351dfc07532bd",
    "580.65.06": "551232c35d4917dfad4f7dfebd80569572591a527f3b2c2ef6a74ed657e41fb9",
    "580.95.05": "22880783ab1af3f55359076d37b9f12f84cc143e4dc44f22f50c8e77526957a0",
    "580.105.08": "4e254bdf0e428b40626e5c51df7ce99f7f119de8abc32e78f43360623668aebf",
    "580.126.09": "3e03459fb05e9b8f0573a8229005f4096fc4f98678373b09687d0a448d6840bb",
    "580.126.20": "e31da352c9cf7462ada61e6d731900f75c40b464d8981cd501da935fd577a522",
    "580.159.03": "c6e6de2829d62b3c3db8ea7c747c3e7bc373ef06a8d4dc88ba935facd615e70f",
    "580.159.04": "cbe87400e2f6b04e39915caae082bcbba17cc6cd66dcd11337b1fa2cb6059434",
    "580.167.08": "cdcab4792b7a6df76ed215db5f20a1aa493b5d426968bde45abed0d2d0abf40e",
    "580.173.02": "a2cd41cf100a81d90de9d5ca192b828ed8a63408330acef7931df00487acd82f",
    "580.173.10": None,
    "580.178.04": "f30d4c20feda9f570a69084573a72423067e1e2d46c50ca58c391664872a9e01",
    "580.196.07": "3342cfc0e91c7e9c63c1ba24bcb850881068f5cfaf4c7ec45ad954b49c5a14f2",
    "580.196.11": "a53a8f44770cf2a5bef06f22f95308b0e658e2f57151063ab67fee263e5d2458",
    "590.48.01": "ff37d04cdf57c31498422da34fb1fd59ee45d1303f6d84e020c770f633240ec4",
    "595.112.07": "6bf8f19b9d7fa6ca0029100fe09f8a72d413df67e08ad4428b1b358ec10d28c0",
    "610.57.04": "619d7b5ce1f79c3211afdbf87d02b2174d268b10d005c5b8f994be22299be681",
    "615.15.00": None,
    "615.62.00": None,
    "615.71.09": "caf48cda7d5fe7374d1d24ca4a90efb4dc783eefabfad5fa4b64fdc24213b62a",
    "615.71.10": "9eb698055a9b395e76bc2191395f59fce3d686e370d797a5da37d3278aba1ef6",
    "615.78.08": "eac0ecd52facab28ad2963cf7e03ae8d2289d596ad590c703b5f72d65899e2bf",
    "620.06.00": None,
    "620.30.00": None,
    "620.32.00": None,
    "620.47.00": None,
    "620.51.00": None,
    "620.51.03": None,
    "620.70.06": "bc9fa156dcdc5e0ed19c3c9ea70cfe2b8c9a0fdc415426af1ba5c3a1f9a7238d",
    "620.70.10": "8bfa5918adfd05ca51dd341b5a3406b7538f9cebd3fdb997fe903addeb4ef142",
}

# The directories that the parser reads. See parser/sources.go.
_HEADER_DIRS = [
    "kernel-open/common/inc",
    "kernel-open/nvidia-uvm",
    "src/common/sdk/nvidia/inc",
    "src/common/shared/inc",
    "src/nvidia/arch/nvalloc/unix/include",
]

def _nvidia_driver_sources_impl(ctx):
    downloads = {}
    for version, sha256 in _ARCHIVE_SHA256.items():
        if sha256 == None:
            ctx.file(version + "/NOT_PUBLISHED")
            continue
        downloads[version] = ctx.download(
            # LINT.IfChange
            url = "{}/archive/refs/tags/{}.tar.gz".format(ctx.attr.url, version),
            # LINT.ThenChange(parser/auxiliary_files.go)
            output = version + ".tar.gz",
            sha256 = sha256,
            block = False,
        )

    copying = None
    for version, download in downloads.items():
        download.wait()
        archive = version + ".tar.gz"
        ctx.extract(archive, output = "archive", strip_prefix = "open-gpu-kernel-modules-" + version)

        # The license audit in tools/licensecheck/dependencies.yaml covers all
        # versions, so all versions must have the same license. Keep one copy
        # with the headers, because some of them have no license text.
        if copying == None:
            ctx.rename("archive/COPYING", "COPYING")
            copying = ctx.read("COPYING")
        elif ctx.read("archive/COPYING") != copying:
            fail("The license of driver {} differs from the audited one".format(version))

        # Keep only the headers. The complete sources need 4 GB.
        for directory in _HEADER_DIRS:
            ctx.rename("archive/" + directory, version + "/" + directory)
        ctx.delete("archive")
        ctx.delete(archive)

    ctx.file("BUILD.bazel", """
exports_files(["BUILD.bazel"])

filegroup(
    name = "headers",
    srcs = glob([
        "*/NOT_PUBLISHED",
        "*/**/*.h",
    ]) + ["COPYING"],
    visibility = ["//visibility:public"],
)
""")

    # The result depends only on this file, the URL and the pinned archives.
    return ctx.repo_metadata(reproducible = True)

nvidia_driver_sources = repository_rule(
    implementation = _nvidia_driver_sources_impl,
    attrs = {"url": attr.string(mandatory = True)},
)
