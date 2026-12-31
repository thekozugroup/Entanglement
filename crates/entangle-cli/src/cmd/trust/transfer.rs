//! `entangle trust export-revocations` and `import-revocations`: revocations
//! travel between nodes as a file that an operator carries.
//!
//! A record is signed by the node that revoked the key. An import takes only
//! records whose issuer is a trusted peer of this node, shows what they would
//! do, and changes nothing before the operator agrees.

use super::daemon::{loaded_plugins, tell_daemon};
use super::{date, report, Fingerprint, Names};
use crate::config;
use anyhow::{bail, Context as _};
use entangle_fsutil::read_state_file;
use entangle_peers::{PeerStore, TrustLevel};
use entangle_signing::revocation::{issuer_fingerprint, parse_export, RevocationRecord};
use entangle_signing::{IdentityKeyPair, RevocationError, RevocationSet};
use entangle_types::peer_id::PeerId;
use entangle_types::text::clean_text;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

/// The largest file that is imported. 1024 records with the longest reasons
/// fit in it.
const MAX_IMPORT_BYTES: u64 = 1024 * 1024;

/// Print the export file of this node.
pub(super) fn export() -> anyhow::Result<()> {
    let files = Files::of_home();
    let set = RevocationSet::load(&files.set)?;
    // A node without an identity has issued nothing.
    let text = set.export(&files.own_key()?.unwrap_or_default())?;
    if parse_export(&text)?.is_empty() {
        eprintln!("note: this node has no active revocation of its own; the export is empty");
    }
    print!("{text}");
    Ok(())
}

/// Add the records in `file`, after the operator agreed or with `yes`.
///
/// `socket`: as for [`tell_daemon`].
pub(super) async fn import(
    file: &Path,
    from: Option<&str>,
    yes: bool,
    socket: Option<&Path>,
) -> anyhow::Result<()> {
    let from = from.map(crate::cmd::peers::parse_peer_id).transpose()?;
    let files = Files::of_home();
    // Read once: what is shown is what is applied.
    let records = read_import(file)?;
    let keys: BTreeSet<Fingerprint> = records.iter().map(|r| r.key).collect();

    let set = RevocationSet::load(&files.set)?;
    let new = files.accept(&mut set.clone(), records, from.as_ref())?;
    let done = if new.is_empty() {
        "nothing new: this node knows every record in the file already".to_owned()
    } else {
        let shown = std::io::stdout().write_all(preview(&new, &set, socket).await.as_bytes());
        if !yes {
            shown.context("nothing was changed: the revocations cannot be shown")?;
            if !confirm()? {
                bail!("nothing was changed");
            }
        }
        // With --yes nobody has to read the list, so output that cannot be
        // written does not keep the revocations from being applied.
        //
        // The peers and the set may have changed while the question was open.
        let added = RevocationSet::edit(&files.set, |set| files.accept(set, new, from.as_ref()))?;
        format!(
            "imported {} record(s) into {}",
            added.len(),
            files.set.display()
        )
    };

    let set = RevocationSet::load(&files.set)?;
    let expected: Vec<_> = keys.into_iter().map(|k| (k, set.is_revoked(&k))).collect();
    let answer = tell_daemon(&files.set, socket, &expected).await;
    println!("{done}");
    report(answer?);
    Ok(())
}

fn read_import(file: &Path) -> anyhow::Result<Vec<RevocationRecord>> {
    let what = || format!("{}; nothing was imported", file.display());
    let bytes = read_state_file(file, MAX_IMPORT_BYTES)
        .and_then(|c| c.ok_or_else(|| std::io::ErrorKind::NotFound.into()))
        .with_context(what)?
        .bytes;
    let text = String::from_utf8(bytes)
        .map_err(|_| RevocationError::Malformed("the file is not UTF-8 text".into()))
        .with_context(what)?;
    parse_export(&text).with_context(what)
}

/// The files that decide what is accepted.
struct Files {
    set: PathBuf,
    peers: PathBuf,
    identity: PathBuf,
}

impl Files {
    fn of_home() -> Self {
        Self {
            set: config::publisher_revocations_path(),
            peers: config::entangle_dir().join("peers.toml"),
            identity: config::identity_path(),
        }
    }

    /// The public key of this node, `None` if it has no identity yet.
    fn own_key(&self) -> anyhow::Result<Option<[u8; 32]>> {
        let what = || self.identity.display().to_string();
        let pem = match std::fs::read_to_string(&self.identity) {
            Ok(pem) => pem,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(what),
        };
        let own = IdentityKeyPair::from_pem(&pem).with_context(what)?;
        Ok(Some(*own.public().as_bytes()))
    }

    /// Add `records` to `set` if every issuer is a trusted peer now, and is
    /// `from` if that is given. Returns the records that were new.
    fn accept(
        &self,
        set: &mut RevocationSet,
        records: Vec<RevocationRecord>,
        from: Option<&PeerId>,
    ) -> anyhow::Result<Vec<RevocationRecord>> {
        let peers = PeerStore::open(&self.peers).with_context(|| {
            format!(
                "nothing was imported: no peer is trusted without {}",
                self.peers.display()
            )
        })?;
        let trusted: BTreeSet<[u8; 32]> = peers
            .list()
            .iter()
            .filter(|p| p.trust == TrustLevel::Trusted)
            .filter_map(|p| p.public_key_bytes())
            .collect();
        if let Some(from) = from {
            let other = records
                .iter()
                .find(|r| PeerId::from_public_key_bytes(&r.issuer) != *from);
            if let Some(record) = other {
                return Err(RevocationError::Issuer {
                    issuer: hex::encode(issuer_fingerprint(&record.issuer)),
                    reason: "it is not the peer given with --from",
                }
                .into());
            }
        }
        let own = self.own_key()?.unwrap_or_default();
        Ok(set.accept(records, &own, |issuer| trusted.contains(issuer))?)
    }
}

/// What `new` would do: first the keys with loaded plugins, then the other
/// keys that this node knows, then the rest, and last a line that counts each
/// group.
async fn preview(new: &[RevocationRecord], set: &RevocationSet, socket: Option<&Path>) -> String {
    let names = Names::load();
    names.warn_unreadable();
    let mut plugins: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let in_daemon = loaded_plugins(socket).await;
    match &in_daemon {
        Ok(loaded) => {
            for id in loaded {
                let publisher = id.split('/').next().unwrap_or_default().to_owned();
                plugins.entry(publisher).or_default().push(id.clone());
            }
        }
        Err(e) => {
            let _ = writeln!(
                std::io::stderr(),
                "warning: the plugins loaded in the daemon are not known: {e}"
            );
        }
    }
    let loaded = |r: &RevocationRecord| plugins.get(&hex::encode(r.key));

    let mut sorted: Vec<_> = new.iter().collect();
    sorted.sort_by_key(|r| {
        let known =
            names.publishers.contains_key(&r.key) || !names.node_key_notes(&r.key).is_empty();
        (loaded(r).is_none(), !known, r.key)
    });
    let mut lines = vec![format!("{} new revocation(s):", new.len())];
    for record in &sorted {
        lines.push(format!(
            "\n{}{}",
            hex::encode(record.key),
            names.quoted(&record.key)
        ));
        for plugin in loaded(record).into_iter().flatten() {
            lines.push(format!("  loaded:  {}", clean_text(plugin)));
        }
        lines.push(format!("  issuer:  {}", names.issuer(&record.issuer)));
        lines.push(format!("  date:    {}", date(record.revoked_at)));
        if !record.reason.is_empty() {
            lines.push(format!("  reason:  {}", clean_text(&record.reason)));
        }
        if set.is_known(&record.key) && !set.is_revoked(&record.key) {
            lines.push("  note:    you lifted an earlier revocation of this key".into());
        }
        for note in names.node_key_notes(&record.key) {
            lines.push(format!("  note:    {note}"));
        }
    }
    let count = |test: &dyn Fn(&RevocationRecord) -> bool| {
        let keys: BTreeSet<_> = new.iter().filter(|r| test(r)).map(|r| r.key).collect();
        keys.len()
    };
    let with_plugins = match in_daemon {
        Ok(_) => format!("{} with loaded plugins", count(&|r| loaded(r).is_some())),
        Err(_) => "loaded plugins unknown".into(),
    };
    lines.push(format!(
        "\n{} key(s) in all: {with_plugins}, {} in a keyring of this node, {} of paired peers{}\n",
        count(&|_| true),
        count(&|r| names.publishers.contains_key(&r.key)),
        count(&|r| names.is_peer(&r.key)),
        if new.iter().any(|r| names.own == Some(r.key)) {
            "; this node's own key is among them"
        } else {
            ""
        },
    ));
    lines.join("\n")
}

/// Ask at the terminal. Without one nobody can agree, and `--yes` is needed.
fn confirm() -> anyhow::Result<bool> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        bail!("nothing was changed: there is no terminal to ask at; `--yes` imports without a question");
    }
    eprint!("Revoke these keys on this node? [y/N]: ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    stdin.lock().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_peers::TrustedPeer;

    /// What was allowed in the preview is checked again when it is applied.
    #[test]
    fn a_peer_that_was_removed_after_the_preview_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let files = Files {
            set: dir.path().join("set.toml"),
            peers: dir.path().join("peers.toml"),
            identity: dir.path().join("identity.key"),
        };
        let issuer = IdentityKeyPair::from_seed(&[1; 32]);
        let public = *issuer.public().as_bytes();
        let id = PeerId::from_public_key_bytes(&public);
        let peers = PeerStore::open(&files.peers).unwrap();
        peers
            .add(TrustedPeer::new(id, hex::encode(public), "peer".into()))
            .unwrap();
        let mut theirs = RevocationSet::new();
        theirs.revoke([2; 16], "", 1, &issuer).unwrap();
        let records = parse_export(&theirs.export(&public).unwrap()).unwrap();

        let previewed = files
            .accept(&mut RevocationSet::new(), records.clone(), Some(&id))
            .unwrap();
        assert_eq!(previewed, records);
        let other = PeerId::from_public_key_bytes(&[9; 32]);
        for (from, change) in [(other, false), (id, true)] {
            if change {
                peers.remove(&id).unwrap();
            }
            let err = RevocationSet::edit(&files.set, |set| {
                files.accept(set, previewed.clone(), Some(&from))
            })
            .unwrap_err();
            assert!(err.to_string().contains("ENTANGLE-E0954"), "{err}");
            assert!(!files.set.exists());
        }
    }
}
