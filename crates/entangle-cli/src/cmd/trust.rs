//! `entangle trust` — revoke publisher keys on this node.
//!
//! `keyring remove` forgets a key: its plugins cannot be loaded any more, and
//! the next `keyring add` trusts it again. A revocation stays: a signed record
//! in `~/.entangle/revoked-publishers.toml` ([`RevocationSet`]) keeps the key
//! out of every keyring until `entangle trust lift`, and a running daemon
//! unloads the plugins of the key at once.
//!
//! Nothing is sent to other nodes. `export-revocations` and
//! `import-revocations` carry revocations to them as a file ([`transfer`]).

mod daemon;
mod transfer;

use crate::cmd::oci::mirror_keys_path;
use crate::config;
use crate::identity::ensure_identity;
use anyhow::Context as _;
use clap::{Args, Subcommand};
use daemon::{tell_daemon, Answer};
use entangle_peers::{PeerStore, TrustLevel};
use entangle_signing::revocation::{issuer_fingerprint, parse_lower_hex, Lifted};
use entangle_signing::{IdentityKeyPair, IdentityPublicKey, Keyring, RevocationSet};
use entangle_types::text::clean_text;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

type Fingerprint = [u8; 16];

/// Arguments for the `trust` top-level subcommand.
#[derive(Args)]
pub struct TrustArgs {
    #[command(subcommand)]
    pub cmd: TrustCmd,
}

/// `entangle trust` subcommands.
#[derive(Subcommand)]
pub enum TrustCmd {
    /// Revoke a publisher key: unload its plugins and never accept it again.
    ///
    /// From then on nothing signed with the key is accepted on this node, and
    /// the key cannot be added to a keyring, until `entangle trust lift`. A
    /// running daemon unloads its plugins at once; calls still running on
    /// them are stopped after 10 seconds. Repeating the command is harmless
    /// and tells the daemon again.
    ///
    /// Other nodes are not told: see `entangle trust export-revocations`.
    Revoke {
        /// The key: a fingerprint (32 hex digits), a public key (64 hex
        /// digits), either with an optional `ed25519:` in front, or the exact
        /// name of a publisher in the keyring.
        key: String,
        /// Why, for the list of revocations. At most 200 bytes. An export
        /// carries it to other nodes.
        #[arg(long, default_value = "")]
        reason: String,
        #[command(flatten)]
        daemon: DaemonArgs,
    },
    /// List the revocations this node knows, active and lifted.
    Revocations {
        /// Emit JSON instead of the plain-text table.
        #[arg(long)]
        json: bool,
    },
    /// End the revocation of a publisher key.
    ///
    /// The key is trusted again if it still has its keyring entry. Plugins
    /// that the revocation unloaded are not loaded again.
    Lift {
        /// The key, as for `entangle trust revoke`.
        key: String,
        #[command(flatten)]
        daemon: DaemonArgs,
    },
    /// Print the active revocations of this node, for import on other nodes.
    ///
    /// Only revocations that this node itself issued are exported, signed
    /// with its identity. Redirect the output to a file and carry it to the
    /// other nodes.
    ExportRevocations,
    /// Accept the revocations that a trusted peer exported.
    ///
    /// Shows what the file would revoke here and asks. A file with a record
    /// that is not from a trusted peer, or is not signed correctly, is
    /// refused as a whole. A revocation that you lifted does not come back.
    ImportRevocations {
        /// The file from `entangle trust export-revocations`.
        file: PathBuf,
        /// Accept only records of the peer with this peer id.
        #[arg(long, value_name = "PEER-ID")]
        from: Option<String>,
        /// Do not ask. A script with this option gives the decision to every
        /// peer whose files it imports.
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        daemon: DaemonArgs,
    },
}

/// Which daemon a command tells about its change.
#[derive(Args)]
pub struct DaemonArgs {
    /// The socket of the daemon of this home, if it was started with
    /// `entangled run --socket`.
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
}

/// Errors of `entangle trust` that the set of revocations does not have
/// itself.
#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    /// The argument names no key, or more than one.
    #[error("ENTANGLE-E0955: {0}")]
    Key(String),
    /// The set is saved, and a daemon that may be running does not enforce it
    /// or did not say that it does.
    #[error("ENTANGLE-E0956: the change is saved in {}, but {reason}", path.display())]
    Daemon {
        /// The set of revoked keys.
        path: PathBuf,
        /// What is known, and what to do.
        reason: String,
    },
}

/// Run `entangle trust`.
pub async fn run(args: TrustArgs) -> anyhow::Result<()> {
    match args.cmd {
        TrustCmd::Revoke {
            key,
            reason,
            daemon,
        } => revoke(&key, &reason, daemon.socket.as_deref()).await,
        TrustCmd::Revocations { json } => revocations(json),
        TrustCmd::Lift { key, daemon } => lift(&key, daemon.socket.as_deref()).await,
        TrustCmd::ExportRevocations => transfer::export(),
        TrustCmd::ImportRevocations {
            file,
            from,
            yes,
            daemon,
        } => transfer::import(&file, from.as_deref(), yes, daemon.socket.as_deref()).await,
    }
}

// ---------------------------------------------------------------------------
// Keys and names
// ---------------------------------------------------------------------------

/// The key that `text` names (see [`TrustCmd::Revoke`]).
///
/// Text with the length of a key in hex digits is always a key, so a
/// publisher cannot choose a name that stands for another key.
fn parse_key(text: &str) -> anyhow::Result<Fingerprint> {
    let fail = |why: String| Err(TrustError::Key(why).into());
    let digits = text.strip_prefix("ed25519:").unwrap_or(text);
    if matches!(digits.len(), 32 | 64) && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Some(fingerprint) = parse_lower_hex::<16>(digits) {
            return Ok(fingerprint);
        }
        let Some(key) = parse_lower_hex::<32>(digits) else {
            return fail(format!("write the key {digits} in lower-case hex digits"));
        };
        return match IdentityPublicKey::from_bytes(&key) {
            Ok(key) => Ok(key.fingerprint()),
            Err(_) => fail(format!("{digits} is not a public key")),
        };
    }
    if digits != text {
        return fail("after `ed25519:` come 32 hex digits (a fingerprint) or 64 (a key)".into());
    }
    // Only a name needs the keyring: a damaged one must not stand in the way
    // of revoking a key by its fingerprint.
    let path = config::keyring_path();
    let keyring = Keyring::load(&path, &RevocationSet::new())?;
    let mut found: Vec<Fingerprint> = keyring
        .entries()
        .filter(|e| e.publisher_name == text)
        .map(|e| e.fingerprint)
        .collect();
    found.sort_unstable();
    let name = clean_text(text);
    match found[..] {
        [key] => Ok(key),
        [] => fail(format!(
            "no publisher in {} is named \"{name}\"; give a fingerprint of 32 lower-case hex \
             digits, as `entangle keyring list` shows it",
            path.display()
        )),
        _ => fail(format!(
            "\"{name}\" is the name of {} publishers; give the fingerprint of one: {}",
            found.len(),
            found.iter().map(hex::encode).collect::<Vec<_>>().join(", ")
        )),
    }
}

/// What this node calls the keys it knows.
struct Names {
    /// The keys of all keyrings, with the file they are in.
    publishers: BTreeMap<Fingerprint, (String, PathBuf)>,
    /// The paired peers. A peer id is the fingerprint of the peer's key.
    peers: BTreeMap<Fingerprint, (String, TrustLevel)>,
    /// This node, if it has an identity.
    own: Option<Fingerprint>,
    /// The files that could not be read, for a warning: their names are
    /// missing here.
    unreadable: Vec<String>,
}

impl Names {
    fn load() -> Self {
        let mut names = Self {
            publishers: BTreeMap::new(),
            peers: BTreeMap::new(),
            own: None,
            unreadable: Vec::new(),
        };
        for path in [
            mirror_keys_path(),
            config::release_keyring_path(),
            config::keyring_path(),
        ] {
            // The three files have one format. Only names are read here, also
            // those of revoked keys: nothing is trusted by this.
            match Keyring::load(&path, &RevocationSet::new()) {
                Ok(ring) => names.publishers.extend(ring.entries().map(|e| {
                    let name = clean_text(&e.publisher_name);
                    (e.fingerprint, (name, path.clone()))
                })),
                Err(e) => names.unreadable.push(e.to_string()),
            }
        }
        match PeerStore::open(config::entangle_dir().join("peers.toml")) {
            Ok(store) => names.peers.extend(store.list().into_iter().filter_map(|p| {
                let key = issuer_fingerprint(&p.public_key_bytes()?);
                Some((key, (clean_text(&p.display_name), p.trust)))
            })),
            Err(e) => names.unreadable.push(e.to_string()),
        }
        // Without an identity there is none to create: this only reads.
        names.own = std::fs::read_to_string(config::identity_path())
            .ok()
            .and_then(|pem| IdentityKeyPair::from_pem(&pem).ok())
            .map(|own| own.fingerprint());
        names
    }

    /// ` "name"`, or nothing for a key in no keyring.
    fn quoted(&self, key: &Fingerprint) -> String {
        match self.publishers.get(key) {
            Some((name, _)) => format!(" \"{name}\""),
            None => String::new(),
        }
    }

    /// Not with `eprintln!`: a closed stderr must not end an import that has
    /// still to be applied.
    fn warn_unreadable(&self) {
        for file in &self.unreadable {
            let _ = writeln!(
                std::io::stderr(),
                "warning: names and warnings may be missing: {file}"
            );
        }
    }

    /// What revoking `key` means if it is also the key of a node.
    fn node_key_notes(&self, key: &Fingerprint) -> Vec<String> {
        let mut notes = Vec::new();
        if self.own == Some(*key) {
            notes.push(
                "this is the key of this node itself: plugins that you signed here are refused \
                 too, and a peer that imports this revocation accepts no later one from this node"
                    .into(),
            );
        }
        if let Some((name, trust)) = self.peers.get(key) {
            if trust.may_connect() {
                notes.push(format!(
                    "this is also the key of the paired peer \"{name}\", which can still \
                     connect; `entangle mesh revoke {}` ends that",
                    hex::encode(key)
                ));
            }
            if *trust == TrustLevel::Trusted {
                notes.push(
                    "revocations that this peer issues are refused on this node from then on"
                        .into(),
                );
            }
        }
        notes
    }

    /// Whether `key` is the key of a paired peer that may connect.
    fn is_peer(&self, key: &Fingerprint) -> bool {
        self.peers
            .get(key)
            .is_some_and(|(_, trust)| trust.may_connect())
    }

    /// Who issued a record.
    fn issuer(&self, issuer: &[u8; 32]) -> String {
        let key = issuer_fingerprint(issuer);
        if self.own == Some(key) {
            return "this node".into();
        }
        match self.peers.get(&key) {
            Some((name, _)) => format!("{name} ({})", hex::encode(key)),
            None => hex::encode(key),
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// A date for a time that another node may have written. A time after the
/// year 9999 is shown as the number it is.
fn date(unix_seconds: u64) -> String {
    const YEAR_10000: u64 = 253_402_300_800;
    if unix_seconds < YEAR_10000 {
        crate::cmd::logs::format_timestamp(unix_seconds * 1000)
    } else {
        unix_seconds.to_string()
    }
}

// ---------------------------------------------------------------------------
// revoke / lift
// ---------------------------------------------------------------------------

async fn revoke(text: &str, reason: &str, socket: Option<&Path>) -> anyhow::Result<()> {
    let key = parse_key(text)?;
    let fingerprint = hex::encode(key);
    let path = config::publisher_revocations_path();
    let saved = RevocationSet::edit(&path, |set| {
        // Under the lock, so that a change of the identity cannot come between
        // reading it and saving the record it signs.
        let own = ensure_identity(&config::identity_path())
            .with_context(|| format!("{}", config::identity_path().display()))?;
        Ok::<_, anyhow::Error>(set.revoke(key, reason, now(), &own)?)
    });
    let new = match saved {
        Ok(new) => new,
        Err(e) => return Err(not_saved(e, &key, &path, socket).await),
    };
    let answer = tell_daemon(&path, socket, &[(key, true)]).await;

    let names = Names::load();
    let name = names.quoted(&key);
    if new {
        println!("revoked {fingerprint}{name}");
    } else {
        println!("already revoked by this node: {fingerprint}{name}");
    }
    println!("saved in {}", path.display());
    warn_about(&key, &names);

    report(answer?);
    Ok(())
}

/// The error of a `trust revoke` that saved nothing because of `error`. The
/// key can be revoked all the same, by an earlier record of this node or of
/// another one. Then the daemon is told again, which is what a repeated
/// command is for.
async fn not_saved(
    error: anyhow::Error,
    key: &Fingerprint,
    path: &Path,
    socket: Option<&Path>,
) -> anyhow::Error {
    const STOP: &str = "Until this is repaired `entangle plugins unload`, or stopping the daemon, \
                        stops the plugins of the key";
    let fingerprint = hex::encode(key);
    match RevocationSet::load(path) {
        Ok(set) if set.is_revoked(key) => {
            let daemon = match tell_daemon(path, socket, &[(*key, true)]).await {
                Ok(answer) => {
                    report(answer);
                    String::new()
                }
                Err(TrustError::Daemon { reason, .. }) => {
                    format!(". ENTANGLE-E0956: it is not certain that the daemon enforces it: {reason}")
                }
                Err(other) => format!(". {other}"),
            };
            error.context(format!(
                "the key {fingerprint} was revoked before and stays revoked; only the new record \
                 was not saved{daemon}"
            ))
        }
        Ok(_) => error.context(format!(
            "the key {fingerprint} is NOT revoked and nothing was saved. {STOP}"
        )),
        Err(_) => error.context(format!(
            "nothing was saved, and it is not known whether the key {fingerprint} is revoked. {STOP}"
        )),
    }
}

/// What the operator should know about the key he revoked.
fn warn_about(key: &Fingerprint, names: &Names) {
    names.warn_unreadable();
    if !names.publishers.contains_key(key) {
        eprintln!(
            "warning: this key is in no keyring of this node; compare the fingerprint with the \
             one you meant"
        );
    }
    for note in names.node_key_notes(key) {
        eprintln!("warning: {note}");
    }
}

async fn lift(text: &str, socket: Option<&Path>) -> anyhow::Result<()> {
    let key = parse_key(text)?;
    let fingerprint = hex::encode(key);
    let path = config::publisher_revocations_path();
    let lifted = RevocationSet::edit(&path, |set| match set.lift(&key, now()) {
        Lifted::Unknown => Err(anyhow::Error::from(TrustError::Key(format!(
            "the key {fingerprint} was never revoked on this node; `entangle trust revocations` \
             lists the revoked keys"
        )))),
        done => Ok(done),
    })?;
    let answer = tell_daemon(&path, socket, &[(key, false)]).await;

    let names = Names::load();
    let name = names.quoted(&key);
    if lifted == Lifted::Lifted {
        println!("lifted the revocation of {fingerprint}{name}");
    } else {
        println!("not revoked any more: {fingerprint}{name}");
    }
    println!("saved in {}", path.display());
    names.warn_unreadable();
    match names.publishers.get(&key) {
        Some((_, file)) => println!(
            "the key is trusted again: it is still in {}",
            file.display()
        ),
        None => println!("the key is in no keyring; `entangle keyring add` trusts it again"),
    }

    if let Answer::Applied { .. } = answer? {
        println!("the daemon accepts the key again; it loads no plugin by itself");
    }
    Ok(())
}

/// Say what a change did to the plugins in the daemon.
fn report(answer: Answer) {
    match answer {
        Answer::Applied {
            unloaded,
            draining,
            grace,
        } => {
            let grace = grace.as_secs_f64();
            if unloaded.is_empty() {
                println!("the daemon enforces the change; no loaded plugin was affected");
            } else {
                for plugin in unloaded {
                    println!("unloaded {}", clean_text(&plugin));
                }
                println!("calls still running on these plugins are stopped after {grace} seconds");
            }
            // Out of the list of loaded plugins before this command, but the
            // code of the publisher still runs.
            for plugin in draining {
                println!(
                    "calls still running on {}, which was unloaded or replaced before, are \
                     stopped after at most {grace} seconds",
                    clean_text(&plugin)
                );
            }
        }
        Answer::NoDaemon => println!(
            "no daemon uses {}; the change counts from its next start. If entangled runs as \
             another user, run this command as that user: `sudo -u <USER> env HOME=<ITS HOME> \
             entangle trust ...`",
            config::entangle_dir().display()
        ),
    }
}

// ---------------------------------------------------------------------------
// revocations
// ---------------------------------------------------------------------------

fn revocations(json: bool) -> anyhow::Result<()> {
    let set = config::load_revocations()?;
    let names = Names::load();
    names.warn_unreadable();
    if json {
        let list: Vec<_> = set
            .records()
            .map(|stored| {
                let record = &stored.record;
                serde_json::json!({
                    "key": hex::encode(record.key),
                    "name": names.publishers.get(&record.key).map(|(name, _)| name),
                    "active": stored.is_active(),
                    "lifted_at": stored.lifted_at,
                    "issuer": hex::encode(record.issuer),
                    "issuer_fingerprint": hex::encode(issuer_fingerprint(&record.issuer)),
                    "own": names.own == Some(issuer_fingerprint(&record.issuer)),
                    "reason": record.reason,
                    "revoked_at": record.revoked_at,
                    "counter": record.counter,
                })
            })
            .collect();
        println!("{}", serde_json::json!({ "revocations": list }));
        return Ok(());
    }
    if set.records().next().is_none() {
        println!("no publisher key was ever revoked on this node");
        return Ok(());
    }
    for stored in set.records() {
        let record = &stored.record;
        println!("{}{}", hex::encode(record.key), names.quoted(&record.key));
        match stored.lifted_at {
            None => println!("  state:   REVOKED"),
            Some(at) => println!("  state:   lifted {}", date(at)),
        }
        println!(
            "  issuer:  {}, record {}",
            names.issuer(&record.issuer),
            record.counter
        );
        println!("  date:    {}", date(record.revoked_at));
        if !record.reason.is_empty() {
            println!("  reason:  {}", clean_text(&record.reason));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_date_that_no_calendar_has_is_a_number() {
        assert_eq!(date(1_798_000_000), "2026-12-23T04:26:40.000Z");
        assert_eq!(date(i64::MAX as u64), i64::MAX.to_string());
        assert_eq!(date(u64::MAX), u64::MAX.to_string());
    }

    #[test]
    fn a_key_is_lower_case_hex_with_the_length_of_a_key() {
        let own = IdentityKeyPair::from_seed(&[7; 32]);
        let (key, short) = (hex::encode(own.public().as_bytes()), own.fingerprint_hex());
        for text in [&key, &short] {
            assert_eq!(parse_key(text).unwrap(), own.fingerprint());
            let prefixed = format!("ed25519:{text}");
            assert_eq!(parse_key(&prefixed).unwrap(), own.fingerprint());
            let upper = text.to_uppercase();
            assert_ne!(&upper, text);
            let err = parse_key(&upper).unwrap_err().to_string();
            assert!(err.starts_with("ENTANGLE-E0955"), "{err}");
        }
        let no_point = "02".to_owned() + &"00".repeat(31);
        for text in ["ed25519:", "ed25519:abc", "ed25519:a name", &no_point] {
            let err = parse_key(text).unwrap_err().to_string();
            assert!(err.starts_with("ENTANGLE-E0955"), "{text}: {err}");
        }
    }
}
