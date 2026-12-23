#!/usr/bin/env python3
"""Unpack a release archive on the machine it is for, and run its programs.

Checks the member list, the CPU and glibc requirements and the version both
programs report, then creates an identity in an empty home directory, starts
the daemon, asks it for its status and stops it.
"""

import argparse
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time

from layout import BINARIES, DIRECTORY_MODE, MEMBERS, ReleaseError
from layout import archive_stem, check_program, main, program_version

HOSTS = {
    ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("Linux", "aarch64"): "aarch64-unknown-linux-gnu",
    ("Darwin", "arm64"): "aarch64-apple-darwin",
    ("Darwin", "x86_64"): "x86_64-apple-darwin",
}
COMMAND_SECONDS = 60
DAEMON_SECONDS = 60


def host_target():
    host = (platform.system(), platform.machine())
    if host not in HOSTS:
        raise ReleaseError(f"no release target runs on {host[0]} {host[1]}")
    return HOSTS[host]


def unpack(archive, stem, destination):
    """Extract exactly the expected members; refuse every other name and type."""
    expected = {stem: DIRECTORY_MODE, **{f"{stem}/{name}": mode for name, mode in MEMBERS.items()}}
    root = destination / stem
    try:
        with tarfile.open(archive, "r:gz") as tar:
            for info in tar:
                mode = expected.pop(info.name, None)
                if mode is None:
                    raise ReleaseError(f"{archive.name} has an unexpected member {info.name!r}")
                if info.mode != mode or not (info.isdir() if info.name == stem else info.isreg()):
                    raise ReleaseError(f"{archive.name}: {info.name} has the wrong type or mode")
                if info.isdir():
                    root.mkdir()
                    continue
                path = root / Path(info.name).name
                with tar.extractfile(info) as source, path.open("xb") as target:
                    shutil.copyfileobj(source, target)
                path.chmod(mode)
    except (tarfile.TarError, EOFError) as error:
        raise ReleaseError(f"{archive.name} is not a readable archive: {error}") from None
    if expected:
        raise ReleaseError(f"{archive.name} lacks {', '.join(sorted(expected))}")
    return root


def call(program, *arguments, home):
    environment = {**os.environ, "HOME": str(home)}
    return subprocess.run([str(program), *arguments], env=environment, cwd=home, text=True,
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=COMMAND_SECONDS)


def expect_success(program, *arguments, home):
    done = call(program, *arguments, home=home)
    if done.returncode:
        raise ReleaseError(
            f"{program.name} {' '.join(arguments)} exits with {done.returncode}: "
            f"{(done.stderr or done.stdout).strip()}"
        )
    return done.stdout.strip()


def run_daemon(programs, home):
    expect_success(programs / "entangle", "init", "--non-interactive", home=home)
    log_path = home / "daemon.log"
    with log_path.open("wb") as log:
        daemon = subprocess.Popen(
            [str(programs / "entangled"), "run"], cwd=home, stdin=subprocess.DEVNULL, stdout=log,
            stderr=log, env={**os.environ, "HOME": str(home)},
        )
        try:
            deadline = time.monotonic() + DAEMON_SECONDS
            while call(programs / "entangled", "status", home=home).returncode:
                if daemon.poll() is not None:
                    raise ReleaseError(f"entangled run exits with {daemon.returncode}")
                if time.monotonic() > deadline:
                    raise ReleaseError("entangled does not answer `entangled status`")
                time.sleep(0.2)
            daemon.send_signal(signal.SIGTERM)
            if daemon.wait(timeout=COMMAND_SECONDS):
                raise ReleaseError(f"entangled exits with {daemon.returncode} on SIGTERM")
        except (ReleaseError, subprocess.TimeoutExpired):
            print(log_path.read_text(errors="replace")[-8000:])
            raise
        finally:
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait()


def smoke(archive, version):
    target = host_target()
    stem = archive_stem(version, target)
    if archive.name != stem + ".tar.gz":
        raise ReleaseError(f"{archive.name} is not the archive of {version} for {target}")
    with tempfile.TemporaryDirectory(prefix="smoke-") as scratch:
        programs = unpack(archive, stem, Path(scratch))
        home = Path(scratch) / "home"
        home.mkdir()
        for name in BINARIES:
            check_program(programs / name, target)
            reported = expect_success(programs / name, "--version", home=home)
            if reported != f"{name} {program_version(version)}":
                raise ReleaseError(f"{name} in {archive.name} reports {reported!r}")
        run_daemon(programs, home)
    print(f"{archive.name}: both programs run and report {program_version(version)}")


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("directory", type=Path, help="directory that holds the archive")
    options = parser.parse_args()
    archive = options.directory / f"{archive_stem(options.version, host_target())}.tar.gz"
    smoke(archive, options.version)


if __name__ == "__main__":
    main(run)
