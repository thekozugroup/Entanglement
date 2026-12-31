# Supply-chain audits (cargo-vet)

Spec §10.1. CI job `cargo-vet` (`.github/workflows/ci.yml`) runs
`cargo vet --locked` and fails when a dependency in `Cargo.lock` has neither an
audit nor an exemption.

| File | Holds |
|------|-------|
| `config.toml` | the public audit sets that are imported, the policy, and the exemptions |
| `audits.toml` | this project's own criteria and audits; there are no audits yet |
| `imports.lock` | copies of the imported audits that are in use |

**An exemption is not a review.** It records that a version is in use and that
neither this project nor an imported set has audited it to the level that the
policy asks for. `cargo vet --locked` prints how many crates are audited and how
many are exempted.

## Policy

- Dependencies of a build need `safe-to-deploy`; test dependencies need
  `safe-to-run`.
- `ed25519-dalek`, `biscuit-auth`, `blake3` and everything they depend on need
  `crypto-safe`, a review by the security lead. It is a criterion of this
  project, so no imported audit grants it.
- That holds for the versions that this project's own crates use, and for what
  those depend on. Another version of the same crate, which only third-party
  dependencies use, needs `safe-to-deploy` only. At present this is the case for
  the Ed25519 code that iroh uses, among it `ed25519-dalek` 3.0.0,
  `curve25519-dalek` 5.1.0, `ed25519` 3.0.0, `signature` 3.0.0 and `sha2` 0.11.3.
  The other versions of `sha2` are under `biscuit-auth` or the `ed25519-dalek`
  of this project and need `crypto-safe`.
- Other cryptographic crates, such as `ring`, `rustls`, `argon2` and
  `chacha20poly1305`, need `safe-to-deploy` only.
- `cargo vet` covers the root `Cargo.lock`. The plugins, examples and test
  fixtures have lockfiles of their own, which it does not cover.

## Commands

CI uses this version. Another version may format the files differently.

```bash
cargo install cargo-vet --version 0.10.5 --locked
cargo vet --locked      # the check of CI
```

After a change of `Cargo.lock`, regenerate the exemptions and commit the result:

```bash
cargo vet regenerate exemptions
```

It fetches the imported sets again and rewrites the exemptions so that the check
passes. Read the diff before you commit it: each new or changed exemption is a
version that nobody has reviewed.

## Changing a pinned version

The versions that the root `Cargo.toml` states with `=` are changed in three
steps:

1. Edit the version in the root `Cargo.toml`.
2. `cargo update --workspace`. It changes in `Cargo.lock` only what the edit
   needs.
3. `cargo vet regenerate exemptions`.

Without step 2, step 3 stops because `Cargo.lock` does not match `Cargo.toml`,
and suggests `cargo generate-lockfile`. Do not run that: it resolves every
dependency again, and step 3 then exempts all the unrelated updates.

## Auditing a crate

`cargo vet suggest` lists the smallest reviews first. Read the source with
`cargo vet inspect <crate> <version>` or `cargo vet diff <crate> <old> <new>`,
then record the result with `cargo vet certify`. Only the person who did the
review certifies it, under their own name.
