# Files written with biscuit-auth 6 and ed25519-dalek 2

Keys, signatures, tokens and state files as commit `e730112` writes them. That
commit is the last one with `biscuit-auth` 6.0.0, `ed25519-dalek` 2.2.0 and
`curve25519-dalek` 4.1.3. The tests read these files with the crates of today:
what a node has stored must stay valid.

The private keys are the seeds `11…11` (node), `22…22` (peer) and `33…33`
(publisher). They are public and exist only for these tests. Never trust them
and never put them in a keyring.

| File | Content | Read by |
|---|---|---|
| `keys.json` | the three keys as PEM, their fingerprints, signatures | `entangle-signing/tests/older_files.rs` |
| `ed25519-verdicts.txt` | keys and signatures at the edges of the rules, and what `IdentityPublicKey` answered for each | the same |
| `package/` | an artifact and a manifest with the publisher signature; the archive signature and the mirror listing of `entangle-oci` | the same, `entangle-oci/tests/older_files.rs` |
| `shares.txt` | a 2-of-3 share set of the node's seed | `entangle-signing/tests/older_files.rs` |
| `tokens.json` | tokens the node issued to the peer, with their revocation ids | `entangle-biscuits/tests/older_tokens.rs` |
| `pairing.json` | the three messages of a pairing | `entangle-pairing/tests/older_messages.rs` |
| `state/` | keyring, peer list and revocation set of the node after it paired twice with the peer; the two tokens it issued, of which the first is revoked | `entangle-peers/tests/older_files.rs` and others |
| `node.backup` | `entangle backup` of that state, passphrase `correct horse battery` | `entangle-cli/tests/backup.rs` |

## How they were made

`generate.rs` made all of them. It needs the crates of that commit, so it is not
part of the workspace:

```sh
git worktree add ../older e730112 && cd ../older
mkdir crates/entangle-cli/examples
cp <this directory>/generate.rs crates/entangle-cli/examples/
# add to [dev-dependencies] of crates/entangle-cli/Cargo.toml:
#   biscuit-auth = { workspace = true }
#   curve25519-dalek = "=4.1.3"
cargo build -p entangle-cli --bin entangle --example generate
target/debug/examples/generate <output directory> "$PWD/target/debug/entangle"
```

The keys of appended token blocks, the share set and the backup are random, so a
second run writes other bytes. Do not regenerate the files to make a test pass:
a test that fails here means that existing nodes lose something they stored.
