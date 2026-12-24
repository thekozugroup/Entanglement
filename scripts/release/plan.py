#!/usr/bin/env python3
"""Decide what the release workflow builds from the commit that is checked out.

With --tag, HEAD must be the commit of that tag and the workspace version must
be the tag's. Without it, the build is a trial of the packaging and gets a
version that cannot be mistaken for a release. Prints `name=value` lines for
$GITHUB_OUTPUT.
"""

import argparse
from pathlib import Path
import re
import subprocess

from layout import ReleaseError, check_tag, main


def git(repository, *arguments):
    done = subprocess.run(
        ["git", "-C", str(repository), *arguments], capture_output=True, text=True
    )
    if done.returncode:
        raise ReleaseError(f"git {arguments[0]}: {done.stderr.strip()}")
    return done.stdout.strip()


def workspace_version(repository):
    section = ""
    for line in (Path(repository) / "Cargo.toml").read_text(encoding="utf-8").splitlines():
        if line.startswith("["):
            section = line.strip()
        elif section == "[workspace.package]":
            version = re.fullmatch(r'version\s*=\s*"([^"]+)"\s*', line)
            if version:
                return version[1]
    raise ReleaseError("Cargo.toml has no version in [workspace.package]")


def plan(repository, tag):
    commit = git(repository, "rev-parse", "HEAD^{commit}")
    cargo_version = workspace_version(repository)
    if tag:
        check_tag(tag)
        tagged = git(repository, "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")
        if tagged != commit:
            raise ReleaseError(f"{tag} is commit {tagged}, but {commit} is checked out")
        if tag != f"v{cargo_version}":
            raise ReleaseError(
                f"the tag is {tag}, but Cargo.toml says version {cargo_version}: "
                "the programs would report the wrong version"
            )
        version = tag
    else:
        separator = "." if "-" in cargo_version else "-"
        version = check_tag(f"v{cargo_version}{separator}dev.{commit[:12]}")
    epoch = git(repository, "log", "-1", "--no-show-signature", "--format=%ct", commit)
    return {"version": version, "commit": commit, "epoch": epoch}


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default="", help="release tag, empty for a trial build")
    parser.add_argument("--repository", type=Path, default=Path("."))
    options = parser.parse_args()
    for name, value in plan(options.repository, options.tag).items():
        print(f"{name}={value}")


if __name__ == "__main__":
    main(run)
