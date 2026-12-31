# Security advisories in dependencies

[`advisories.yml`](../../.github/workflows/advisories.yml) checks every
`Cargo.lock` in the repository against the RustSec database: on every push to
`main`, on every pull request and once a day. The plugins, the examples and the
test fixtures have lockfiles of their own and are checked separately. When the
daily run fails it opens an issue with the label `advisory`, unless one is open.

wasmtime is the largest trusted dependency. Its advisories are in RustSec as
well; the project publishes them first at
<https://github.com/bytecodealliance/wasmtime/security/advisories>.

## What to do about an advisory

1. **Read it and decide whether it can be reached.** Note in the issue which
   crates bring the dependency in (`cargo tree --locked --invert <crate>`) and
   whether our code calls the affected part. "Not reachable" lowers the
   urgency; it does not close the issue.
2. **Update.** `cargo update --package <crate> --precise <version>` in the
   directory of the lockfile; write `<crate>@<old version>` if the lockfile holds
   more than one version. A version that the root `Cargo.toml` pins with `=` is
   edited there first, and then `cargo update --workspace` brings `Cargo.lock` in
   line. Do not run `cargo generate-lockfile`, which updates every dependency. If
   the fix needs a major version, that is a normal code change with its tests.
   After a change of the root `Cargo.lock`, run
   `cargo vet regenerate exemptions`
   ([`supply-chain/README.md`](../../supply-chain/README.md)). If the lockfile
   belongs to a source of a committed `.wasm` fixture, run that fixture's
   `build.sh` and commit the result.
3. **If there is no fix**, prefer to remove the feature or the dependency. An
   entry in `ignore` of `deny.toml` is the last choice. It needs the advisory
   id, the reason why it does not apply and the date of the next review, and the
   security lead approves it.
4. **Decide about a release.** An advisory leads to an extra patch release when a
   published version is affected and the affected code can be reached. The
   limits in this table are a proposal that the owner has not confirmed yet:

   | Severity and reach | Extra release |
   |---|---|
   | Critical or high, reachable by a plugin, a peer or a downloaded file | as soon as the fix is merged, at most 7 days after publication |
   | Medium, reachable | within 30 days |
   | Low, or not reachable | with the next planned release |

   `SECURITY.md` promises a fix or a detailed plan within 30 days for high and
   critical severity. The release itself follows [publishing.md](./publishing.md).
   Its notes name the advisory and the affected versions.

`publish-release.yml` refuses to publish a commit whose newest advisory check on
`main` failed. There is no switch to skip that: correct the lockfile, or add the
reviewed `ignore` entry of step 3.
