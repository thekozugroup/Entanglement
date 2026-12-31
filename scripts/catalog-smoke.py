#!/usr/bin/env python3
"""Prove that the catalog plugins work on a real daemon.

    cargo build --locked -p entangle-cli -p entangle-bin
    python3 scripts/catalog-smoke.py

Every plugin in the catalog is built from source and signed with a throwaway
key. A daemon in a temporary HOME loads them and gets real input; the output is
checked without using the code of the plugin. The stream plugin is driven by a
second, paired profile over the signed stream protocol, and the metrics judge
`semantic-equivalent` tasks. The docker plugin is tier 5: it has a profile and
a daemon of its own with cap 5, and lists the containers of a stand-in Docker
Engine. The other plugins run under cap 2.

Needs Python 3.11, the wasm32-wasip2 target and, on the first run, access to
crates.io. Not covered: tasks dispatched to another node, a second machine
(both profiles are on loopback), transports other than iroh, and the value of
a metric's distance (metric-bleu-4 is only shown two equal outputs, which it
must accept; the other metrics must also refuse equal outputs they cannot
read). Of the docker plugin only `help` and `list` are called, and `list` only
under the Landlock sandbox, which alone lets it open another socket than
/var/run/docker.sock.

A NONE line names a check that this host cannot run.

Exit status: 0 no check failed or was skipped, 1 otherwise, 128+N stopped by
signal N.
"""

import argparse
import gzip
import json
from pathlib import Path
import struct
import sys
import tomllib
import zlib

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_docker import StandInEngine  # noqa: E402
from smoke_formats import png_decode, png_encode, qr_decode  # noqa: E402
from smoke_harness import (  # noqa: E402
    REPO,
    CommandFailed,
    Interrupted,
    Node,
    NotCovered,
    Report,
    Sandbox,
    binaries,
    cargo_target_dir,
    clean_env,
    expect,
    free_udp_port,
    pair,
)

# Workloads: `check(invoke)`, where `invoke(input) -> output` runs the plugin.

LOGS = b"".join(
    b'{"service":"gateway","level":"INFO","status":200,"request_id":%d}\n' % i for i in range(512)
)


def compress_round_trip(invoke):
    packed = invoke(b"compress:gzip:6\n" + LOGS)
    header = struct.unpack("<4sBBBBII", packed[:16])
    expect(header == (b"ENTZ", 1, 1, 6, 0, len(LOGS), zlib.crc32(LOGS)), f"header {header}")
    expect(gzip.decompress(packed[16:]) == LOGS, "gzip does not read the body")
    expect(invoke(packed) == LOGS, "the round trip changed the bytes")
    return f"{len(LOGS)} -> {len(packed)} bytes"


def compress_reads_gzip(invoke):
    out = invoke(b"decompress:gzip\n" + gzip.compress(LOGS, mtime=0))
    expect(out == LOGS, "output differs")


def csv_statistics(invoke):
    sales = (
        b"\xef\xbb\xbfregion,units,revenue,note\r\n"
        b'"Seattle, WA",3,90.5,"paid\r\nonline"\r\n'
        b'"Portland, OR",1,30.5,"refund ""review"""\r\n'
        b'"Seattle, WA",2,60,\r\n'
    )

    def numeric(name, low, high, mean, total):
        values = {"min": low, "max": high, "mean": mean, "sum": total}
        return {"name": name, "type": "numeric", "count": 3, "nulls": 0, **values}

    def text(name, count, nulls):
        return {"name": name, "type": "text", "count": count, "nulls": nulls, "distinct": 2}

    stats = json.loads(invoke(sales))
    expected = {
        "rows": 3,
        "columns": [
            text("region", 3, 0),
            numeric("units", 1, 3, 2, 6),
            numeric("revenue", 30.5, 90.5, 181 / 3, 181),
            text("note", 2, 1),
        ],
    }
    expect(stats == expected, f"got {stats}")


def image_thumbnail(invoke):
    left, right = (210, 30, 45, 255), (20, 80, 200, 255)
    source = png_encode(320, 180, lambda x, _: left if x < 160 else right)
    request = b'{"width":80,"height":80,"fit":"contain","format":"png"}\n'
    width, height, pixel = png_decode(invoke(request + source))
    expect((width, height) == (80, 45), f"size {width}x{height}")
    for x, want in ((10, left), (70, right)):
        got = pixel(x, 22)
        close = all(abs(a - b) <= 1 for a, b in zip(got, want))
        expect(close, f"pixel ({x}, 22) is {got}, want {want}")
    return "320x180 -> 80x45"


def image_dehaze(invoke):
    # A hazy scene: a dark left half and a bright right half, both lifted
    # towards white. Removing haze makes the dark half darker.
    dark, bright = (30000, 31000, 32000), (60000, 60000, 60000)

    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    row = b"\0" + struct.pack(">3H", *dark) * 48 + struct.pack(">3H", *bright) * 48
    out = invoke(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">2I5B", 96, 64, 16, 2, 0, 0, 0))
        + chunk(b"gAMA", struct.pack(">I", 100000))
        + chunk(b"IDAT", zlib.compress(row * 64))
        + chunk(b"IEND", b"")
    )
    header = struct.unpack_from(">2I2B", out, 16)
    expect(header == (96, 64, 16, 2), f"header {header}")
    offset, idat = 8, b""
    while offset < len(out):
        (length,) = struct.unpack_from(">I", out, offset)
        if out[offset + 4 : offset + 8] == b"IDAT":
            idat += out[offset + 8 : offset + 8 + length]
        offset += 12 + length
    # The first pixel of the first row has no neighbour, so every PNG filter
    # leaves its value unchanged.
    first = struct.unpack_from(">3H", zlib.decompress(idat), 1)
    expect(all(got < was for got, was in zip(first, dark)), f"pixel (0, 0) is {first}")
    return f"dark half {dark[0]} -> {first[0]}"


def json_query_wildcard(invoke):
    data = {"services": [{"p95_ms": 36}, {"p95_ms": 110}, {"name": "jobs"}]}
    out = invoke(json.dumps({"query": "services[*].p95_ms", "data": data}).encode())
    expect(json.loads(out) == [36, 110], f"got {out!r}")


def json_query_bad_envelope(invoke):
    try:
        out = invoke(b'{"query":"a"}')
    except CommandFailed as error:
        expect("missing required field" in error.stderr, f"another error: {error}")
        return "refused"
    expect(False, f"accepted an envelope without data: {out!r}")


def markdown_render(invoke):
    source = (
        b"# Release notes\n\n- **Fixed** retry handling.\n- ~~Removed~~ legacy flag.\n\n"
        b"See [operator guide](https://docs.example.net/operations).\n"
    )
    html = invoke(source)
    expected = (
        b"<h1>Release notes</h1>\n<ul>\n<li><strong>Fixed</strong> retry handling.</li>\n"
        b"<li><del>Removed</del> legacy flag.</li>\n</ul>\n"
        b'<p>See <a href="https://docs.example.net/operations">operator guide</a>.</p>\n'
    )
    expect(html == expected, f"got {html!r}")


def markdown_neutralises_scripts(invoke):
    html = invoke(b"<script>alert(1)</script>\n\n[go](javascript:alert(1))\n")
    expect(b"<script" not in html and b"javascript:" not in html, f"got {html!r}")
    expect(b"&lt;script&gt;" in html and b'href="#"' in html, f"got {html!r}")


def qr_symbol(invoke):
    url = "https://docs.example.net/operations"
    qr = json.loads(invoke(f"#!qr format=json ecc=q\n{url}".encode()))
    text, level = qr_decode(qr["matrix"])
    expect((text, level) == (url, "Q"), f"the symbol reads as {text!r} at level {level}")
    return f"version {qr['version']}, read back"


WORKLOADS = {
    "compress": (
        ("gzip round trip", compress_round_trip),
        ("reads foreign gzip", compress_reads_gzip),
    ),
    "csv-stats": (("column statistics", csv_statistics),),
    "image-dehaze": (("removes haze from an RGB16 PNG", image_dehaze),),
    "image-resize": (("PNG thumbnail", image_thumbnail),),
    "json-query": (
        ("wildcard query", json_query_wildcard),
        ("refuses a bad envelope", json_query_bad_envelope),
    ),
    "markdown-html": (
        ("renders release notes", markdown_render),
        ("neutralises scripts", markdown_neutralises_scripts),
    ),
    "qr-encode": (("QR symbol", qr_symbol),),
}
STREAMS = ("stream-lines",)
# Tier 5: checked in a profile of its own (`docker_checks`).
DOCKER = "docker"

# Metrics: the plugin whose output is compared, and its input.
MARKDOWN = ("markdown-html", b"# Release notes for the next version\n")
NUMBERS = ("json-query", b'{"query":"p95[*]","data":{"p95":[36,110]}}')
LOGPROBS = (
    "json-query",
    b'{"query":"top[*]","data":{"top":[{"the":-0.1,"a":-2.5},{"cat":-0.3}]}}',
)
PICTURE = (
    "image-resize",
    b'{"width":80,"height":80,"fit":"contain","format":"png"}\n'
    + png_encode(320, 180, lambda x, _: (210, 30, 45, 255) if x < 160 else (20, 80, 200, 255)),
)
METRICS = {
    "metric-bleu-4": MARKDOWN,
    "metric-embedding-cosine": MARKDOWN,
    "metric-image-ssim": PICTURE,
    "metric-logprob-kl": LOGPROBS,
    "metric-numerical-l2-relative": NUMBERS,
}
# Outputs that a metric must refuse although the replicas' outputs are equal,
# because it cannot read them. A metric that accepts everything fails here.
# metric-bleu-4 gives every pair of byte strings a distance, so it has none.
REFUSED = {
    "metric-embedding-cosine": PICTURE,  # not UTF-8
    "metric-image-ssim": MARKDOWN,
    "metric-logprob-kl": MARKDOWN,
    "metric-numerical-l2-relative": MARKDOWN,
}


def checked_plugins():
    return set(WORKLOADS) | set(STREAMS) | set(METRICS) | {DOCKER}


class CatalogSmoke:
    def __init__(self, sandbox, report, options, bins):
        self.report = report
        self.options = options
        self.catalog = options.catalog.resolve()
        self.sandbox = sandbox
        self.target_dir = options.target_dir.resolve()
        env = clean_env()
        # `daemon` runs the plugins, `client` submits streams, and `docker`
        # holds the one plugin that needs cap 5.
        self.daemon = Node(sandbox, "daemon", bins, env)
        self.client = Node(sandbox, "client", bins, env)
        self.docker = Node(sandbox, "docker", bins, env)
        report.logs += [self.daemon.log, self.docker.log]
        self.ids = {}

    def run(self):
        if not self.report.run("setup: two profiles, paired", self.setup):
            return
        self.report.run("catalog: every plugin listed", self.list_catalog)
        for name, kind in self.kinds.items():
            if name == DOCKER:
                continue
            self.report.run(f"{name}: build and sign", lambda: self.build(self.daemon, name))
            if name not in checked_plugins():
                self.report.run(f"{name}: has a smoke check", lambda: expect(False, "none yet"))
        started = self.report.run("daemon: starts", self.daemon.start_daemon)
        for name, kind in self.kinds.items():
            if kind == "plugin" and name != DOCKER:
                needs = ["daemon: starts", f"{name}: build and sign"]
                self.report.run(f"{name}: load", lambda: self.load(self.daemon, name), needs=needs)
        self.workloads()
        for name in STREAMS:
            self.report.run(
                f"{name}: stream over the signed protocol",
                lambda: self.stream(name),
                needs=[f"{name}: load"],
            )
        for metric in METRICS:
            self.metric_checks(metric)
        if started:
            self.report.run("daemon: lists the loaded plugins", self.listed)
            self.report.run("daemon: stops cleanly", self.daemon.stop_daemon)
        if DOCKER in self.kinds:
            self.docker_checks()

    def setup(self):
        for node in (self.daemon, self.client):
            node.cli("init", "--non-interactive")
        pair(self.client, self.daemon)
        peers = tomllib.loads((self.client.state / "peers.toml").read_text())["peer"]
        expect(len(peers) == 1, f"the client has {len(peers)} peers")
        self.worker_id = bytes(peers[0]["peer_id"]).hex()
        port = free_udp_port()
        self.worker_address = f"{peers[0]['public_key_hex']}@127.0.0.1:{port}"
        mesh = '[mesh]\ntransports = ["iroh"]\n'
        # Tier 2 is what the metrics declare; no catalog plugin needs more.
        security = "[security]\nmax_tier_allowed = 2\n"
        self.daemon.configure(
            f'{mesh}multi_node = true\n[scheduler]\nbind = "127.0.0.1:{port}"\nrelay = false\n'
            f"{security}"
        )
        self.client.configure(f'{mesh}[scheduler]\nbind = "127.0.0.1:0"\nrelay = false\n{security}')

    def list_catalog(self):
        out = self.daemon.cli("plugins", "available", "--catalog", self.catalog, "--json")
        listing = json.loads(out)
        self.kinds = {entry["name"]: entry["kind"] for entry in listing["plugins"]}
        expect(not listing["problems"], f"problems: {listing['problems']}")
        on_disk = {path.parent.name for path in self.catalog.glob("*/entangle.toml")}
        expect(
            set(self.kinds) == on_disk, f"listed {sorted(self.kinds)}, on disk {sorted(on_disk)}"
        )
        gone = checked_plugins() - on_disk
        expect(not gone, f"checks without a plugin: {sorted(gone)}")
        return f"{len(self.kinds)} plugins"

    kinds = {}

    def build(self, node, name):
        # One directory per plugin: the flags of a package build name the
        # plugin's path, so in a shared directory each build would replace the
        # dependencies that the one before had compiled.
        node.cli(
            "plugins",
            "install",
            name,
            "--catalog",
            self.catalog,
            "--no-load",
            timeout=900,
            env={"CARGO_TARGET_DIR": str(self.target_dir / name)},
        )
        manifest = tomllib.loads((self.package(node, name) / "entangle.toml").read_text())
        self.ids[name] = manifest["plugin"]["id"]
        return f"tier {manifest['plugin']['tier']}"

    def package(self, node, name):
        return node.state / "plugins" / name

    def load(self, node, name):
        node.cli("plugins", "load", self.package(node, name), timeout=120)

    def invoke(self, node, name, payload):
        input_file, output_file = node.home / "input", node.home / "output"
        input_file.write_bytes(payload)
        output_file.unlink(missing_ok=True)
        node.cli(
            "plugins",
            "invoke",
            self.ids[name],
            "--input-file",
            input_file,
            "--output-file",
            output_file,
        )
        return output_file.read_bytes()

    def docker_checks(self):
        profile, started = f"{DOCKER}: a profile with cap 5", f"{DOCKER}: daemon starts"
        build, load = f"{DOCKER}: build and sign", f"{DOCKER}: load"
        self.report.run(profile, self.setup_docker)
        self.report.run(build, lambda: self.build(self.docker, DOCKER), needs=[profile])
        running = self.report.run(started, self.docker.start_daemon, needs=[profile])
        self.report.run(load, lambda: self.load(self.docker, DOCKER), needs=[started, build])
        self.report.run(f"{DOCKER}: answers help", self.docker_help, needs=[load])
        self.report.run(
            f"{DOCKER}: lists containers of a stand-in engine", self.docker_list, needs=[load]
        )
        if running:
            self.report.run(f"{DOCKER}: daemon stops cleanly", self.docker.stop_daemon)

    def setup_docker(self):
        self.docker.cli("init", "--non-interactive")
        self.docker.configure("[mesh]\ntransports = []\n[security]\nmax_tier_allowed = 5\n")

    def docker_help(self):
        answer = json.loads(self.invoke(self.docker, DOCKER, b'{"op":"help"}'))
        allowed = answer.get("allowed", {})
        expect(allowed.get("images") == [], f"without docker.toml no image may run: {answer}")

    def docker_list(self):
        if b"Linux Landlock available" not in self.docker.cli("print-platform"):
            raise NotCovered(
                "another socket than /var/run/docker.sock needs Landlock; "
                "`cargo test` in plugins/docker covers list"
            )
        engine = StandInEngine(self.sandbox, self.sandbox.dir / "engine.sock")
        publisher = self.ids[DOCKER].split("/")[0]
        config = self.docker.state / "data" / "plugins" / publisher / DOCKER / "docker.toml"
        config.write_text(f"socket = {json.dumps(str(engine.socket))}\n", encoding="utf-8")
        answer = json.loads(self.invoke(self.docker, DOCKER, b'{"op":"list","all":true}'))
        seen = [(c["name"], c["image"], c["state"], c["own"]) for c in answer["containers"]]
        expect(seen == [("web", "nginx:1.27", "running", False)], f"got {answer}")
        asked = [path for path in engine.requests if path.endswith("/containers/json?all=true")]
        expect(len(asked) == 1, f"the engine was asked {engine.requests}")
        return "1 container"

    def workloads(self):
        for name, checks in WORKLOADS.items():
            for label, check in checks:
                self.report.run(
                    f"{name}: {label}",
                    lambda: check(lambda payload: self.invoke(self.daemon, name, payload)),
                    needs=[f"{name}: load"],
                )

    def stream(self, name):
        out = self.client.cli(
            "compute",
            "stream",
            self.ids[name],
            "--peer",
            self.worker_address,
            "--input",
            "alpha\nbeta\ngamma",
            "--json",
        )
        *chunks, end = [json.loads(line) for line in out.splitlines()]
        texts = [chunk["text"] for chunk in chunks]
        expect(texts == ["alpha\n", "beta\n", "gamma"], f"chunks {texts}")
        expect(all(chunk["signature"] == "verified" for chunk in chunks), "unverified chunk")
        expect(end["status"] == "complete", f"ended {end}")
        expect(end["executor"] == self.worker_id, f"executor {end['executor']}")
        return f"{len(chunks)} signed chunks"

    def semantic(self, metric, task):
        name, payload = task
        input_file = self.daemon.home / "input"
        input_file.write_bytes(payload)
        out = self.daemon.cli(
            "compute",
            "dispatch",
            self.ids[name],
            "--input-file",
            input_file,
            "--json",
            "--integrity",
            "semantic-equivalent",
            "--metric",
            self.ids[metric],
            "--threshold",
            "0.15",
        )
        return json.loads(out)

    def metric_checks(self, metric):
        task = METRICS[metric]
        needs = [f"{metric}: build and sign", f"{task[0]}: load"]

        def agrees():
            result = self.semantic(metric, task)
            expect(result["pair_agreement"] == [1, 1], f"agreement {result['pair_agreement']}")
            errors = [replica.get("error") for replica in result["replicas"]]
            expect(errors == [None, None], f"replicas {result['replicas']}")
            return f"{metric} on {task[0]}: 1 of 1 pairs"

        self.report.run(f"{metric}: accepts equal outputs", agrees, needs=needs)
        refused = REFUSED.get(metric)
        if refused is None:
            return

        def refuses():
            # The two outputs are equal and this metric cannot read them, so it
            # reports them as incomparable. This shows that the metric decides.
            try:
                result = self.semantic(metric, refused)
            except CommandFailed as error:
                expect("ENTANGLE-E0314" in error.stderr, f"another error: {error}")
                return "ENTANGLE-E0314"
            expect(False, f"accepted: {result['pair_agreement']}")

        needs = [f"{metric}: build and sign", f"{refused[0]}: load"]
        self.report.run(f"{metric}: rejects outputs it cannot read", refuses, needs=needs)

    def listed(self):
        loaded = json.loads(self.daemon.cli("plugins", "list", "--json"))["plugins"]
        # A plugin that was not built or loaded has its own FAIL or SKIP line.
        expected = sorted(
            self.ids[name]
            for name in self.kinds
            if name != DOCKER and self.report.passed(f"{name}: load")
        )
        expect(sorted(loaded) == expected, f"loaded {sorted(loaded)}, expected {expected}")
        return f"{len(loaded)} plugins"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    target = cargo_target_dir()
    parser.add_argument(
        "--bin-dir",
        type=Path,
        default=target / "debug",
        help="directory of entangle and entangled (default: %(default)s)",
    )
    parser.add_argument("--catalog", type=Path, default=REPO / "plugins")
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=target / "catalog-smoke",
        help="directory for the plugin builds, one cargo target directory per plugin "
        "(kept between runs)",
    )
    parser.add_argument("--keep", action="store_true", help="keep the temporary directory")
    options = parser.parse_args(argv)
    bins = binaries(options.bin_dir)

    report = Report()
    status = None
    try:
        with Sandbox(keep=options.keep) as sandbox:
            for executable in bins:
                version = sandbox.run([executable, "--version"], env=clean_env())[0]
                print(f"using {executable}: {version.decode().strip()}", flush=True)
            CatalogSmoke(sandbox, report, options, bins).run()
    except Interrupted as stop:
        status = 128 + stop.signum
    print(report.table(), flush=True)
    if status is not None:
        return status
    return 0 if report.ok() else 1


if __name__ == "__main__":
    sys.exit(main())
