#!/usr/bin/env python3
"""The steps that turn the draft of a tag run into a published release.

  presign  for the custodians, before they sign: everything that `gate` and
           `verify` check, except the signatures of the release key
  gate     the tagged commit is on main, and the tag run, CI and the other
           checks of it passed; prints `commit=<sha>` and `checked=<time>` for
           $GITHUB_OUTPUT
  fetch    download the release and record what was downloaded; prints
           `digest=<sha256 of the record>` for $GITHUB_OUTPUT
  check    the downloaded files are the ones that `fetch` recorded
  verify   check both signatures and the checksums of the downloaded files
  publish  publish the draft, if it still holds exactly the verified files

`presign` reads GITHUB_REPOSITORY and the login of `gh`; the other steps run in
publish-release.yml. They read the same directory: the assets in `assets/`, and
what is known about the release in `draft.json`. The jobs pass the digest of
that record to each other as a job output, which no other job can change; the
directory itself travels as an artifact, which a job of the same run could
replace. `gh` needs GH_TOKEN; `fetch` and `publish` need one with
`contents: write`, because GitHub hides drafts from read-only tokens.

Publishing can be repeated: for a release that is public already, the steps
check the same things and change nothing.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from ceremony import RECORDS, release_key
from layout import KEY_SIDECAR, TAG, ReleaseError, archive_names, asset_names, check_tag, main
from package import blake3, sha256

DEFAULT_BRANCH = "main"
# The workflows that must have passed on the tagged commit.
CHECKS = ("ci.yml", "reproducibility.yml", "advisories.yml")
CHECK_EVENTS = ("push", "schedule", "workflow_dispatch")
# The approval of the `release` environment can take days, and "Re-run failed
# jobs" keeps the old results of the jobs that passed. Such results say nothing
# about advisories that are published in the meantime. The age counts from the
# start of `gate`, because every other job of the run starts after it.
MAX_AGE_SECONDS = 24 * 60 * 60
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
    # cosign takes an empty commit for "any commit".
    if target["type"] != "commit" or not re.fullmatch(r"[0-9a-f]{40}", target["sha"]):
        raise ReleaseError(f"{tag} does not name a commit")
    return target["sha"]


def check_on_main(repository, commit):
    """The branch name of a workflow run does not show this: a tag can be named main."""
    head = api(f"repos/{repository}/git/ref/heads/{DEFAULT_BRANCH}")["object"]["sha"]
    status = api(f"repos/{repository}/compare/{commit}...{head}")["status"]
    if status not in ("ahead", "identical"):
        raise ReleaseError(f"{commit} is not in the history of {DEFAULT_BRANCH}")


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


def precedence(tag):
    """Sorts release tags; a version with a suffix comes before the one without."""
    numbers, dash, _ = tag[1:].partition("-")
    return (*(int(number) for number in numbers.split(".")), not dash)


def published_versions(repository):
    """The published releases without a suffix, except those with other names."""
    return [
        release["tag_name"]
        for release in pages(f"repos/{repository}/releases")
        if not release["draft"] and TAG.fullmatch(release["tag_name"])
        and "-" not in release["tag_name"]
    ]


def check_newest_of_its_line(repository, tag):
    newer = [
        other
        for other in published_versions(repository)
        if precedence(other)[:2] == precedence(tag)[:2] and precedence(other) > precedence(tag)
    ]
    if newer:
        raise ReleaseError(
            f"{max(newer, key=precedence)} is published already, and {tag} is older. "
            "Release the change under a higher version"
        )


def gate(repository, tag):
    commit = tagged_commit(repository, tag)
    check_on_main(repository, commit)
    check_newest_of_its_line(repository, tag)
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


def find_release(repository, tag):
    releases = [r for r in pages(f"repos/{repository}/releases") if r["tag_name"] == tag]
    if len(releases) != 1:
        raise ReleaseError(f"expected one draft or release for {tag}, found {len(releases)}")
    return releases[0]


def check_assets(names, expected):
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


def download_all(repository, release, assets, expected):
    """Download every file of the release into a new directory; returns the digests."""
    check_assets([asset["name"] for asset in release["assets"]], expected)
    assets.mkdir(parents=True)
    digests = {}
    for asset in release["assets"]:
        download(repository, asset, assets / asset["name"])
        digests[asset["name"]] = sha256(assets / asset["name"])
    return digests


def fetch(repository, tag, directory, commit):
    # `gate` checked this commit. A tag moved since then names another one.
    if tagged_commit(repository, tag) != commit:
        raise ReleaseError(f"{tag} was moved after its checks were read")
    draft = find_release(repository, tag)
    description = {
        "tag": tag, "commit": commit, "release": draft["id"],
        "sha256": download_all(repository, draft, directory / "assets", asset_names(tag)),
    }
    (directory / "draft.json").write_text(json.dumps(description, indent=2) + "\n")
    return sha256(directory / "draft.json")


def check(tag, directory, digest):
    """What `fetch` recorded, after checking that the record and the files are unchanged."""
    if sha256(directory / "draft.json") != digest:
        raise ReleaseError(f"{directory}/draft.json is not the record that fetch wrote")
    draft = json.loads((directory / "draft.json").read_text())
    if draft["tag"] != tag:
        raise ReleaseError(f"{directory} holds the draft of {draft['tag']}, not of {tag}")
    assets = directory / "assets"
    names = [path.name for path in assets.iterdir()]
    check_assets(names, asset_names(tag))
    for name in names:
        if sha256(assets / name) != draft["sha256"].get(name):
            raise ReleaseError(f"{name} is not the file that was downloaded from the draft")
    return draft


def expect_success(command):
    print("+", " ".join(command), flush=True)
    if subprocess.run(command).returncode:
        raise ReleaseError(f"{Path(command[0]).name} {command[1]} rejects {command[-1]}")


def verify_build(repository, tag, assets, commit):
    """Every archive matches its checksum files and was signed by the tag run of `commit`."""
    identity = f"https://github.com/{repository}/.github/workflows/release.yml@refs/tags/{tag}"
    for name in archive_names(tag):
        archive = assets / name
        for suffix, digest in ((".sha256", sha256), (".b3", blake3)):
            if (assets / (name + suffix)).read_text() != f"{digest(archive)}  {name}\n":
                raise ReleaseError(f"{name}{suffix} does not match the archive")
        # What `entangle release verify` cannot know: the bundle is from this
        # commit, so the tag did not move after the draft was built.
        expect_success([
            "cosign", "verify-blob", "--bundle", f"{archive}.sigstore",
            "--certificate-identity", identity, "--certificate-oidc-issuer", ISSUER,
            "--certificate-github-workflow-sha", commit,
            "--certificate-github-workflow-trigger", "push", str(archive),
        ])


def presign(repository, tag, directory):
    commit = gate(repository, tag)
    draft = find_release(repository, tag)
    if not draft["draft"]:
        raise ReleaseError(f"{tag} is published already")
    expected = {name for name in asset_names(tag) if not name.endswith(KEY_SIDECAR)}
    assets = directory / "assets"
    download_all(repository, draft, assets, expected)
    verify_build(repository, tag, assets, commit)
    print(f"The archives in {assets} were built by the tag run of {tag} from the commit\n"
          f"  {commit}\n"
          "Sign them only if this is the commit that you reviewed.")


def verify(repository, tag, directory, digest, entangle):
    draft = check(tag, directory, digest)
    key, fingerprint = release_key(RECORDS.read_text(encoding="utf-8"))
    key_file = directory / "release-key"
    key_file.write_bytes(bytes.fromhex(key))
    if blake3(key_file)[:32] != fingerprint:
        raise ReleaseError("the ceremony record's fingerprint is not that of its public key")

    assets = directory / "assets"
    verify_build(repository, tag, assets, draft["commit"])
    for name in archive_names(tag):
        # What a user runs: the signature by the release key and the cosign
        # bundle, with the certificate pinned to this tag.
        expect_success([str(entangle), "release", "verify", "--tag", tag, "--release-key", key,
                        str(assets / name)])
    print(f"{tag}: {len(draft['sha256'])} files verified")


def publish(repository, tag, directory, digest, checked):
    verified = check(tag, directory, digest)
    if time.time() - checked > MAX_AGE_SECONDS:
        raise ReleaseError("the checks of this run are over a day old: start the workflow again")
    release = find_release(repository, tag)
    if release["id"] != verified["release"]:
        raise ReleaseError("the draft was replaced after it was verified")
    if tagged_commit(repository, tag) != verified["commit"]:
        raise ReleaseError(f"{tag} was moved after the draft was verified")
    now = download_all(repository, release, directory / "again", asset_names(tag))
    if now != verified["sha256"]:
        raise ReleaseError("a file of the draft was replaced after it was verified")
    check_newest_of_its_line(repository, tag)
    if not release["draft"]:
        # The answer to an earlier request was lost, or only the image is missing.
        print(f"{release['html_url']} is public already, with exactly the verified files")
        return
    # scripts/install.sh installs the release that GitHub marks as the latest.
    # Without this field GitHub marks the one that was published last.
    newest = "-" not in tag and all(
        precedence(tag) > precedence(other) for other in published_versions(repository)
    )
    release = api(f"repos/{repository}/releases/{release['id']}", "--method", "PATCH",
                  "--field", "draft=false",
                  "--field", f"prerelease={'true' if '-' in tag else 'false'}",
                  # The API takes this one as a string.
                  "--raw-field", f"make_latest={'true' if newest else 'false'}")
    if release["draft"]:
        raise ReleaseError("GitHub still reports a draft")
    print(f"published {release['html_url']}")


def run():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=("presign", "gate", "fetch", "check", "verify", "publish"))
    parser.add_argument("--tag", required=True)
    parser.add_argument("--directory", type=Path, default=Path("release"))
    parser.add_argument("--commit", help="the commit that gate printed (step fetch)")
    parser.add_argument("--digest", help="the digest that fetch printed (the steps after it)")
    parser.add_argument("--checked", type=int, help="the time that gate printed (step publish)")
    parser.add_argument("--entangle", type=Path, help="the program that verifies (step verify)")
    options = parser.parse_args()
    repository = os.environ["GITHUB_REPOSITORY"]
    tag = check_tag(options.tag)
    if options.step == "presign":
        presign(repository, tag, options.directory)
    elif options.step == "gate":
        checked = int(time.time())
        print(f"commit={gate(repository, tag)}\nchecked={checked}")
    elif options.step == "fetch":
        if options.commit is None:
            parser.error("fetch needs --commit")
        print(f"digest={fetch(repository, tag, options.directory, options.commit)}")
    elif options.digest is None:
        parser.error(f"{options.step} needs --digest")
    elif options.step == "check":
        check(tag, options.directory, options.digest)
    elif options.step == "verify":
        if options.entangle is None:
            parser.error("verify needs --entangle")
        verify(repository, tag, options.directory, options.digest, options.entangle)
    elif options.checked is None:
        parser.error("publish needs --checked")
    else:
        publish(repository, tag, options.directory, options.digest, options.checked)


if __name__ == "__main__":
    main(run)
