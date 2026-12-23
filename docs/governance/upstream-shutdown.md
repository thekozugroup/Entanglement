# If the project stops

What an operator does when this project is wound down or abandoned, or its
GitHub organisation or plugin registry disappears (spec §12.1, the registry
kill-switch).

## What exists today

- No release has been published.
- The project publishes no plugin registry and runs no mirror. No mirror host is
  compiled into `entangle`, so nothing switches over by itself. The architecture
  describes a hard-coded fallback host; the implementation note in §12.1 records
  that it is not built.
- There is one maintainer. Nobody is committed to keep the repository online if
  that person stops.

## What keeps working

| What you do | What it needs from outside the machine |
|---|---|
| Run the daemon and the plugins already installed | Nothing from this project |
| `entangle plugins install <name>` (builds from a local plugin catalog) | The catalog sources and the crates they depend on |
| `entangle plugins install oci://…` | The registry in the reference, or your mirror |
| `entangle plugins install https://…` | The host in the URL |
| `entangle plugins install ./file.entanglepack` | The file |
| Pairing and remote work over `local` | The other device on the same network |
| Remote work over `tailscale` | Your tailnet |
| Remote work over `iroh` | Third-party relay servers when a direct connection fails; `[scheduler] relay = false` turns them off |
| Build `entangle` from source | A copy of the repository and its dependencies |

Publisher trust is local. A package installs only if it verifies against your
keyring (`~/.entangle/keyring.toml`), wherever it came from. A publisher or a
registry that disappears does not change what you trust.

## Point the CLI at a mirror

```console
$ entangle mirror set https://mirror.example.org
$ entangle mirror get
$ entangle mirror unset
```

The mirror is asked first and the registry named in the reference second. The
daemon does not pull from registries, so nothing has to restart. A mirror cannot
make an unsigned or changed package install. `docs/operations.md` §13 lists what
a mirror can still do, such as withhold a package or serve an old listing.

## Run a mirror

Any OCI registry works. It must hold the same repository paths as the registry it
replaces, without that registry's host name.

1. Push each package file you have to the same repository path and tag:

   ```console
   $ entangle plugins publish ./hello-1.0.0.tar.zst oci://mirror.example.org/acme/hello:1.0.0
   ```

   The publisher's signature travels inside the package. You do not sign it again.

2. To let users verify tag listings, sign them with a key that is not a
   publisher key, and give users the public key for
   `~/.entangle/mirror-keys.toml`:

   ```console
   $ entangle plugins mirror-sign oci://mirror.example.org/acme/hello --key listing.pem
   ```

   A listing expires (7 days by default, `--ttl-days`), so sign again before then.

3. Tell users to run `entangle mirror set https://mirror.example.org`.

## Do before you need it

- Keep the package files of the plugins you depend on. `entangle pack <name>…
  -o site.entanglepack` bundles installed plugins into one file that installs
  offline.
- Keep a clone of the source repository, and the output of `cargo vendor` if you
  must build without crates.io.
- Keep a backup of your keyring and identity (`entangle backup`,
  `docs/operations.md` §7).

## What a fork has to change

- `scripts/install.sh` downloads releases from this repository (`REPO=`).
- `entangle release verify` expects a cosign bundle signed by the release
  workflow of this repository. A fork passes
  `--certificate-identity-regexp` or changes `identity_regexp_for_tag`
  (`crates/entangle-cli/src/cmd/release.rs`), and uses its own release key.
- Report security problems to whoever maintains the fork. The address in
  `SECURITY.md` belongs to this project.
