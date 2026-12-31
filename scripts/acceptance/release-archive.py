#!/usr/bin/env python3
"""A release archive, from the download to a paired device.

Checks the archive's checksums, and stops if they are wrong. Then it checks the
member list and programs with the functions of scripts/release, unpacks it, and
follows docs/tutorial.md in an empty home directory with the programs of the
archive: identity, a plugin from examples/hash-it, tier enforcement, daemon,
logs, trace, doctor, pairing.

Give an archive with its .sha256 and .b3 files beside it, or --build-from with a
directory of programs: then scripts/release/package.py makes the archive first
(needs b3sum), and glibc may be as new as the one of this machine. Compiling the
plugin needs cargo and the wasm32-wasip2 target; --plugin-binary does without.
"""

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from lib import (
    Node, REPO, arguments, clean_env, execute, expect, need, plugin_project,
    refused, wait_until,
)
from smoke_harness import pair

sys.path.insert(0, str(REPO / "scripts/release"))

import layout  # noqa: E402
import package  # noqa: E402
import smoke  # noqa: E402

# BLAKE3 of "hello", from another implementation than the one in the plugin.
HELLO = "ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f"
SUFFIX = ".tar.gz"
# Compiling a small crate and the SDK on a busy machine.
BUILD_SECONDS = 1200


def version_of(archive, target):
    """The version in the archive's name, which must be one of a release."""
    match = re.fullmatch(rf"entanglement-(v.+)-{re.escape(target)}{re.escape(SUFFIX)}", archive.name)
    if not match:
        raise layout.ReleaseError(f"{archive.name} is no archive for {target}")
    return layout.check_tag(match[1])


def check_sidecar(archive, suffix, digest):
    """The file beside the archive names the archive and has its digest."""
    text = archive.with_name(archive.name + suffix).read_text()
    wanted = f"{digest(archive)}  {archive.name}\n"
    expect(text == wanted, f"{archive.name}{suffix} has {text!r}, and the archive needs {wanted!r}")


def build(sandbox, programs, target):
    """Make an archive as release.yml does, for a test version."""
    reported = subprocess.run([programs / "entangle", "--version"], capture_output=True, text=True,
                              check=True).stdout.split()[-1]
    output = sandbox.dir / "download"
    name = package.package(REPO, programs, output, f"v{reported}", target, 0)
    return output / name


def scenario(sandbox, report, options):
    target = smoke.host_target()
    state = {"archive": options.archive}

    def make():
        major, minor = map(int, os.confstr("CS_GNU_LIBC_VERSION").split()[1].split(".")[:2])
        layout.GLIBC_CEILING = max(layout.GLIBC_CEILING, (major, minor))
        state["archive"] = build(sandbox, options.build_from.resolve(), target)
        report.fact("archive", f"built from {options.build_from}, may need glibc {major}.{minor}")

    if options.build_from and not report.run("package", make):
        return
    archive = state["archive"].resolve()

    def checksums():
        check_sidecar(archive, ".sha256", package.sha256)
        if shutil.which("b3sum"):
            check_sidecar(archive, ".b3", package.blake3)
        else:
            report.fact("BLAKE3", "not checked, b3sum is not installed")

    def unpack():
        state["version"] = version_of(archive, target)
        root = smoke.unpack(archive, layout.archive_stem(state["version"], target), sandbox.dir)
        for name in layout.BINARIES:
            layout.check_program(root / name, target)
        for document in layout.DOCUMENTS:
            expect((root / Path(document).name).stat().st_size, f"{document} is empty")
        state["programs"] = [root / name for name in layout.BINARIES]

    # Nothing of an archive that is not the published one is unpacked or run.
    if not report.run("checksums", checksums):
        return
    if not report.run("members, CPU and libraries", unpack):
        return
    programs = state["programs"]
    alice = Node(sandbox, "alice", programs, clean_env())
    bob = Node(sandbox, "bob", programs, clean_env())
    dist = sandbox.dir / "dist"

    def text(node, *args, **kwargs):
        return node.cli(*args, **kwargs).decode()

    def versions():
        wanted = layout.program_version(state["version"])
        for program in programs:
            shown = sandbox.run([program, "--version"], env=alice.env)[0].decode()
            expect(shown.split() == [program.name, wanted], f"{program.name} says {shown!r}")
        return wanted

    def identity():
        for node in (alice, bob):
            node.cli("init", "--non-interactive", "--label", node.name)
            key = node.state / "identity.key"
            expect(key.stat().st_mode & 0o777 == 0o600, f"mode {key.stat().st_mode:o}")
        shown = text(alice, "version")
        fingerprint = re.search(r"Fingerprint +([0-9a-f]{4}(?:-[0-9a-f]{4}){7}) ", shown)
        expect(fingerprint, f"no fingerprint in:\n{shown}")

    def plugin():
        project, source = plugin_project(REPO / "examples/hash-it", options.plugin_binary,
                                         sandbox.dir / "project")
        shown = text(alice, "plugins", "build", project, "--out", dist, *source,
                     timeout=BUILD_SECONDS)
        key = re.search(r"entangle keyring add ([0-9a-f]{64}) ", shown)
        expect(key, f"no publisher key in:\n{shown}")
        refused(lambda: alice.cli("plugins", "load", dist, "--allow-local"), "ENTANGLE-E")
        alice.cli("keyring", "add", key[1], "--name", "self")
        expect("self" in text(alice, "keyring", "list"), "the key is not listed")
        alice.cli("plugins", "load", dist, "--allow-local")

    def tier():
        project = sandbox.dir / "too-much"
        project.mkdir()
        manifest = (REPO / "examples/hash-it/entangle.toml").read_text()
        changed = manifest.replace("[capabilities]", '[capabilities]\n"host.docker-socket" = {}')
        expect(changed != manifest, "the example has no [capabilities]")
        (project / "entangle.toml").write_text(changed)
        refused(lambda: alice.cli("plugins", "build", project, "--wasm", dist / "plugin.wasm",
                                  "--out", sandbox.dir / "too-much-dist"),
                "ENTANGLE-E0042", "host.docker-socket")

    def daemon():
        alice.start_daemon()
        alice.cli("plugins", "load", dist)
        listed = text(alice, "plugins", "list")
        state["plugin"] = next((w for w in listed.split() if w.endswith("/hash-it@0.1.0")), None)
        expect(state["plugin"], f"not listed: {listed}")
        answer = text(alice, "plugins", "invoke", state["plugin"], "--input", "hello", "--raw")
        expect(answer == HELLO, f"{answer!r}")
        file = sandbox.dir / "input"
        file.write_bytes(b"hello")
        answer = text(alice, "plugins", "invoke", "hash-it", "--input-file", file, "--raw")
        expect(answer == HELLO, f"from a file: {answer!r}")

    def logs_and_trace():
        line = "hashing 5 bytes"
        wait_until("the plugin's output", lambda: line in text(alice, "logs", "hash-it"), 30)
        shown = text(alice, "compute", "dispatch", state["plugin"], "--input", "hello")
        expect(HELLO in shown, f"{shown}")
        task = re.search(r"entangle trace task ([0-9a-f-]{36})", shown)
        expect(task, f"no task id in:\n{shown}")
        wait_until("the trace", lambda: task[1][:8] in text(alice, "trace", "task", task[1]), 30)

    def doctor():
        shown = text(alice, "doctor")
        expect(re.search(r"Summary: .*\b0 fail", shown), shown)
        expect(re.search(r"\[ok\] +daemon-version-match", shown), shown)

    def pairing():
        pair(alice, bob)
        expect("bob" in text(alice, "peers", "list"), "alice does not list bob")
        expect("alice" in text(bob, "peers", "list"), "bob does not list alice")

    report.run("both programs report the version", versions)
    if not report.run("identity in an empty home", identity):
        return
    report.run("build a plugin, trust its publisher, load it", plugin)
    report.run("a capability above the tier is refused", tier,
               ["build a plugin, trust its publisher, load it"])
    started = ["daemon: load and invoke"]
    report.run(started[0], daemon, ["build a plugin, trust its publisher, load it"])
    report.run("logs and trace", logs_and_trace, started)
    report.run("doctor", doctor, started)
    report.run("pair by hand", pairing)
    report.run("the daemon ends on SIGTERM", alice.stop_daemon, started)


if __name__ == "__main__":
    parser = arguments(__doc__, bin_dir=False)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("archive", nargs="?", type=Path, help="entanglement-v<version>-<target>.tar.gz")
    source.add_argument("--build-from", type=Path, metavar="DIR",
                        help="package entangle and entangled of this directory first")
    parser.add_argument("--plugin-binary", type=Path, metavar="FILE",
                        help="sign this built plugin instead of compiling examples/hash-it")
    options = parser.parse_args()
    need("readelf", *(["b3sum"] if options.build_from else []),
         *([] if options.plugin_binary else ["cargo"]))
    execute(__file__, options, lambda sandbox, report: scenario(sandbox, report, options))
