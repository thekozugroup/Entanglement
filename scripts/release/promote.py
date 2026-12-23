#!/usr/bin/env python3
"""The steps that turn the draft of a tag run into a published release.

  gate     the tag run, CI and the other checks of the tagged commit passed;
           prints `commit=<sha>` for $GITHUB_OUTPUT
  fetch    download the draft and record what was downloaded
  verify   check both signatures and the checksums of the downloaded files
  publish  publish the draft, if it still holds exactly the verified files

Every step reads the same directory: the assets in `assets/`, and what is known
about the draft in `draft.json`. `gh` needs GH_TOKEN; `fetch` and `publish` need
one with `contents: write`, because GitHub hides drafts from read-only tokens.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from ceremony import RECORDS, release_key
from layout import KEY_SIDECAR, ReleaseError, archive_names, asset_names, check_tag, main
from package import blake3, sha256

DEFAULT_BRANCH = "main"
# The workflows that must have passed on the tagged commit.
CHECKS = ("ci.yml", "reproducibility.yml", "advisories.yml")
CHECK_EVENTS = ("push", "schedule", "workflow_dispatch")
ISSUER = "https://token.actions.githubusercontent.com"


def gh(*arguments, stdout=subprocess.PIPE):
    done = subprocess.run(["gh", "api", *arguments], stdout=stdout, stderr=subprocess.PIPE)
    if done.returncode:
        raise ReleaseError(f"gh api {arguments[-1]}: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def api(path, *arguments):
    return json.loads(gh(*arguments, path))


def pages(path, key=None):
    """All objects of a paginated list."""
    separator = "&" if "?" in path else "?"
    number = 1
    while True:
        page = api(f"{path}{separator}per_page=100&page={number}")
        entries = page[key] if key else page
        yield from entries
        if len(entries) < 100:
            return
        number += 1


def tagged_commit(repository, tag):
    target = api(f"repos/{repository}/git/ref/tags/{tag}")["object"]
    while target["type"] == "tag":
        target = api(f"repos/{repository}/git/tags/{target['sha']}")["object"]
    if target["type"] != "commit":
        raise ReleaseError(f"{tag} does not name a commit")
    return target["sha"]


def newest_run(repository, workflow, commit, branch, events):
    runs = [
        run
        for run in pages(
            f"repos/{repository}/actions/workflows/{workflow}/runs?head_sha={commit}",
            "workflow_runs",
        )
        # A run of a fork's pull request can carry any branch name.
        if run["head_sha"] == commit
        and run["head_branch"] == branch
        and run["event"] in events
        and run["head_repository"]["full_name"] == repository
    ]
    if not runs:
        raise ReleaseError(f"{workflow} has not run for {commit} on {branch}")
    return max(runs, key=lambda run: run["run_number"])


def gate(repository, tag):
    commit = tagged_commit(repository, tag)
    failures = []
    for workflow, branch, events in [
        ("release.yml", tag, ("push",)),
        *((check, DEFAULT_BRANCH, CHECK_EVENTS) for check in CHECKS),
    ]:
        try:
            run = newest_run(repository, workflow, commit, branch, events)
            if run["status"] != "completed" or run["conclusion"] != "success":
                raise ReleaseError(
                    f"{workflow} is {run['conclusion'] or run['status']}: {run['html_url']}"
                )
            print(f"{workflow}: passed, {run['html_url']}", file=sys.stderr)
        except ReleaseError as error:
            failures.append(str(error))
    if failures:
        raise ReleaseError("; ".join(failures))
    release_key(RECORDS.read_text(encoding="utf-8"))
    return commit


def find_draft(repository, tag):
    releases = [r for r in pages(f"repos/{repository}/releases") if r["tag_name"] == tag]
    if any(not release["draft"] for release in releases):
        raise ReleaseError(f"{tag} is published already")
    if len(releases) != 1:
        raise ReleaseError(f"expected one draft for {tag}, found {len(releases)}")
    return releases[0]


def check_assets(names, tag):
    expected = asset_names(tag)
    if sorted(names) == sorted(expected):
        return
    missing, extra = sorted(expected - set(names)), sorted(set(names) - expected)
    problems = []
    if missing:
        problems.append(f"lacks {', '.join(missing)}")
    if extra:
        problems.append(f"has the unknown files {', '.join(extra)}")
    if any(name.endswith(KEY_SIDECAR) for name in missing):
        problems.append("sign the archives with the release key and upload the .ed25519 files "
                        "(docs/release/publishing.md)")
    raise ReleaseError(f"the draft {'; '.join(problems) or 'has two files of one name'}")


def download(repository, asset, path):
    with path.open("xb") as file:
        gh("-H", "Accept: application/octet-stream",
           f"repos/{repository}/releases/assets/{asset['id']}", stdout=file)


def fetch(repository, tag, directory, commit):
    # `gate` checked this commit. A tag moved since then names another one.
    if tagged_commit(repository, tag) != commit:
        raise ReleaseError(f"{tag} was moved after its checks were read")
    draft = find_draft(repository, tag)
    check_assets([asset["name"] for asset in draft["assets"]], tag)
    assets = directory / "assets"
    assets.mkdir(parents=True)
    digests = {}
    for asset in draft["assets"]:
        download(repository, asset, assets / asset["name"])
        digests[asset["name"]] = sha256(assets / asset["name"])
    description = {
        "tag": tag, "commit": commit, "release": draft["id"],
        "sha256": digests,
    }
    (directory / "draft.json").write_text(json.dumps(description, indent=2) + "\n")


def read_draft(directory, tag):
    draft = json.loads((directory / "draft.json").read_text())
    if draft["tag"] != tag:
        raise ReleaseError(f"{directory} holds the draft of {draft['tag']}, not of {tag}")
    return draft


def expect_success(command):
    print("+", " ".join(command), flush=True)
    if subprocess.run(command).returncode:
        raise ReleaseError(f"{Path(command[0]).name} {command[1]} rejects {command[-1]}")


def verify(repository, tag, directory, entangle):
    draft = read_draft(directory, tag)
    assets = directory / "assets"
    names = [path.name for path in assets.iterdir()]
    check_assets(names, tag)
    for name in names:
        if sha256(assets / name) != draft["sha256"].get(name):
            raise ReleaseError(f"{name} is not the file that was downloaded from the draft")

    key, fingerprint = release_key(RECORDS.read_text(encoding="utf-8"))
    key_file = directory / "release-key"
    key_file.write_bytes(bytes.fromhex(key))
    if blake3(key_file)[:32] != fingerprint:
        raise ReleaseError("the ceremony record's fingerprint is not that of its public key")

    identity = f"https://github.com/{repository}/.github/workflows/release.yml@refs/tags/{tag}"
    for name in archive_names(tag):
        archive = assets / name
        for suffix, digest in ((".sha256", sha256), (".b3", blake3)):
            if (assets / (name + suffix)).read_text() != f"{digest(archive)}  {name}\n":
                raise ReleaseError(f"{name}{suffix} does not match the archive")
        # What a user runs: the signature by the release key and the cosign
        # bundle, with the certificate pinned to this tag.
        expect_success([str(entangle), "release", "verify", "--tag", tag, "--release-key", key,
                        str(archive)])
        # What a user cannot know: the bundle is from this commit, so the tag
        # did not move after the draft was built.
        expect_success([
            "cosign", "verify-blob", "--bundle", f"{archive}.sigstore",
            "--certificate-identity", identity, "--certificate-oidc-issuer", ISSUER,
            "--certificate-github-workflow-sha", draft["commit"],
            "--certificate-github-workflow-trigger", "push", str(archive),
        ])
    print(f"{tag}: {len(names)} files verified")


def publish(repository, tag, directory):
    verified = read_draft(directory, tag)
    draft = find_draft(repository, tag)
    if draft["id"] != verified["release"]:
        raise ReleaseError("the draft was replaced after it was verified")
    if tagged_commit(repository, tag) != verified["commit"]:
        raise ReleaseError(f"{tag} was moved after the draft was verified")
    check_assets([asset["name"] for asset in draft["assets"]], tag)
    again = directory / "again"
    again.mkdir()
    for asset in draft["assets"]:
        download(repository, asset, again / asset["name"])
        if sha256(again / asset["name"]) != verified["sha256"][asset["name"]]:
            raise ReleaseError(f"{asset['name']} was replaced after it was verified")
    release = api(f"repos/{repository}/releases/{draft['id']}", "--method", "PATCH",
                  "--field", "draft=false")
    if release["draft"]:
        raise ReleaseError("GitHub still reports a draft")
    print(f"published {release['html_url']}")


def run():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=("gate", "fetch", "verify", "publish"))
    parser.add_argument("--tag", required=True)
    parser.add_argument("--directory", type=Path, default=Path("release"))
    parser.add_argument("--commit", help="the commit that gate printed (step fetch)")
    parser.add_argument("--entangle", type=Path, help="the program that verifies (step verify)")
    options = parser.parse_args()
    repository = os.environ["GITHUB_REPOSITORY"]
    tag = check_tag(options.tag)
    if options.step == "gate":
        print(f"commit={gate(repository, tag)}")
    elif options.step == "fetch":
        if options.commit is None:
            parser.error("fetch needs --commit")
        fetch(repository, tag, options.directory, options.commit)
    elif options.step == "verify":
        if options.entangle is None:
            parser.error("verify needs --entangle")
        verify(repository, tag, options.directory, options.entangle)
    else:
        publish(repository, tag, options.directory)


if __name__ == "__main__":
    main(run)
