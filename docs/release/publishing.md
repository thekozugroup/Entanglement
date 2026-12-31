# Publishing a release

A release is made in two workflow runs with a person between them:

1. A pushed tag starts [`release.yml`](../../.github/workflows/release.yml). It
   builds the archives, signs them with cosign and uploads them as a **draft**.
2. Two custodians of the release key add the Ed25519 signatures on their own
   machine and upload them to the draft.
3. A maintainer starts [`publish-release.yml`](../../.github/workflows/publish-release.yml).
   It checks everything again and publishes the draft and the container image.

The release key is never on a GitHub runner, and neither workflow can publish a
release that lacks its signature. A person with write access can still publish a
draft by hand on GitHub; the workflows do not prevent that. Users notice it,
because `entangle release verify` fails without both signatures.

Status: no release has been made yet, and no release key exists
([key ceremony](../governance/key-ceremony.md)). The scripts in
`scripts/release/` are tested. The two workflows themselves have not run.

## Before the tag

- [ ] The version in the root `Cargo.toml` is the version of the tag without the
      `v`. The run stops if they differ.
- [ ] `CHANGELOG.md` has a section `## [X.Y.Z]`. It becomes the text of the
      release.
- [ ] The commit is on `main` and was itself the head of a push. GitHub runs CI
      once per push, for its last commit, and step 3 asks for the CI result of
      exactly this commit.
- [ ] `ci.yml`, `reproducibility.yml` and `advisories.yml` are green for it.
- [ ] The [reproducibility checklist](./reproducibility-checklist.md) is done.
- [ ] The newest note in `docs/governance/rotations.md` is at most 35 days old
      and lists two holders of every role (`cargo xtask rotation-note-check`
      passes). While a role has one declared holder in
      `docs/maintainers/roles.toml`, no note passes and no release can be made.
- [ ] `docs/governance/key-ceremony.md` on `main` holds the completed record of
      the production ceremony. Step 3 takes the release public key from it.

To try the build without a tag, start `release.yml` by hand with an empty `tag`
field. It builds, packages and starts all four archives under a version such as
`v0.1.0-dev.0123456789ab`, signs nothing and creates no release. With a tag in
the field it does the same for the source of that tag. A trial run goes on when
the rotation-note check fails, so read the result of that step.

## 1. Push the tag

```sh
git tag --annotate v0.1.0 --message "Entanglement v0.1.0"
git push origin v0.1.0
```

The run

- stops if the tagged commit is not in the history of `main`,
- stops if the newest rotation note is older than 35 days or lists fewer than two
  holders for a role,
- shows a warning (it does not stop) when a role has fewer than two active
  holders (`cargo xtask bus-factor`),
- builds every target twice, on two machines of the platform itself, and stops
  if the two archives differ or an archive does not have the compared digest,
- stops if a Linux program needs a glibc above 2.35, or a library other than
  those of glibc and the GCC runtime,
- unpacks each archive, checks the version both programs report, and starts and
  stops the daemon,
- signs the archives with cosign, checks these signatures, and creates the
  draft.

If a step fails, nothing is public. Correct the cause and tag a new version, or
delete the tag and the draft and push the tag again.

## 2. Sign with the release key

Only people with write access see the draft. The signature says that the
custodians accept these archives, so check first where they come from. On a
machine with network, `gh` (logged in with write access), `cosign` 2.6.5 or a
later 2.x, or 3.1.3 or later (versions before 2.4.2 reject every bundle),
`b3sum` and a current checkout of `main`:

```sh
export GITHUB_REPOSITORY=thekozugroup/Entanglement
TAG=v0.1.0
git switch main && git pull --ff-only &&
  python3 scripts/release/promote.py presign --tag "$TAG" --directory ~/"$TAG"
```

`presign` downloads the 16 files of the draft and stops unless

- the tagged commit is in the history of `main`,
- the tag run, `ci.yml`, `reproducibility.yml` and `advisories.yml` passed for
  it, and no newer patch of the same minor version is published,
- every archive matches its checksum files, and its cosign bundle was made by the
  tag run of this tag from this commit.

It ends by printing the commit. Sign only if this is the commit that you
reviewed. Do not use the copy of the script that belongs to the tag: whoever
made the tag could have changed it.

Then two custodians sign, as in the
[key ceremony](../governance/key-ceremony.md). The signing machine should be
offline while `release.pem` exists: carry the archives there and the `.ed25519`
files back.

```sh
cd ~/v0.1.0/assets
entangle release key combine A.share B.share --out release.pem
for archive in entanglement-*.tar.gz; do
  entangle release sign "$archive" --key release.pem
done
shred -u release.pem

gh release upload v0.1.0 --repo thekozugroup/Entanglement ./*.ed25519
```

The draft now has 20 files: for each of the four targets the archive, `.sha256`,
`.b3`, `.sigstore` and `.ed25519`.

## 3. Publish

```sh
gh workflow run publish-release.yml --repo thekozugroup/Entanglement --ref main --field tag=v0.1.0
```

| Job | Stops when |
|---|---|
| `gate` | the run is not on `main`; the tagged commit is not in the history of `main`; a newer patch of the same minor version is published; the tag run, or the newest run of `ci.yml`, `reproducibility.yml` or `advisories.yml` on `main` for the tagged commit, did not pass; there is no completed ceremony record; the rotation note is stale or lists fewer than two holders for a role |
| `advisories` | a lockfile of the tagged commit has an advisory or a yanked version today |
| `fetch` | the tag was moved after `gate`; there is no draft or release, or it does not hold exactly the 20 files |
| `verify` | a checksum file, a release-key signature or a cosign bundle does not match, or the bundle was made for another commit |
| `run-archives` | after `verify` passed: an archive does not run on Ubuntu 22.04 (x86_64, arm64) or macOS 15 (arm64, x86_64) |
| `publish` | the draft or the tag changed after `verify`; `gate` started more than a day ago |
| `docker-publish` | the image does not build. The release is public by then |

The scripts, the public key and the `entangle` that verifies come from `main`,
not from the tag or the archive.

A failed run can be repeated, with "Re-run failed jobs", "Re-run all jobs" or a
new start. If the release is public already, the run checks the same things,
changes nothing in the release, and builds and pushes the image again.
"Re-run failed jobs" keeps the results of the jobs that passed, also those of
`advisories`. A run that started more than a day ago, for example before the
signatures were uploaded, therefore cannot publish: use "Re-run all jobs" or a
new start, so that the advisories are checked again. An advisory that appears
after the release is public also stops a new start that is only meant to push the
image.

The release with the highest version becomes the "latest" release, which
`scripts/install.sh` installs by default. A patch of an older minor version does
not, and a version with a suffix such as `-rc.1` is marked as a pre-release.

## 4. After publishing

- [ ] Section 5 of the [reproducibility checklist](./reproducibility-checklist.md).
- [ ] Homebrew: no workflow updates the formula. In
      [`packaging/homebrew/entangle.rb`](../../packaging/homebrew/entangle.rb)
      replace the version and the four `sha256` values as its header describes,
      with the digests of the published `.sha256` files, and copy the file to the
      tap repository as `Formula/entangle.rb`. The tap repository
      (`homebrew-entanglement`) must exist first.

## Repository settings

These are the owner's to set; the workflows work without them.

- Environment `release`: required reviewers, and only the branch `main` may use
  it. The `publish` job runs in this environment.
- A tag ruleset for `v*`: only release leads may create, move or delete them.
- Immutable releases, so that the files of a published release cannot be
  replaced.
- Branch protection on `main` with the check `phase-1-acceptance`, which passes
  when every job of `ci.yml` passed.

## Rebuilding a published archive

The archive depends on the source, the toolchain, the runner image and the path
of the checkout (`/home/runner/work/Entanglement/Entanglement` on Linux). On the
same image and path:

```sh
git checkout v0.1.0
cargo build --release --workspace --bins --locked --target x86_64-unknown-linux-gnu
python3 scripts/release/package.py --version v0.1.0 --target x86_64-unknown-linux-gnu \
  --programs target/x86_64-unknown-linux-gnu/release \
  --epoch "$(git log -1 --format=%ct)" --output rebuilt
sha256sum rebuilt/*.tar.gz
```

The tag run does this comparison on a second machine. A rebuild in another
environment (other linker, C compiler or paths) is not expected to match.
