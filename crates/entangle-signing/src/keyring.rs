//! Trusted-publisher keyring, stored as TOML on disk.
//!
//! Default path: `~/.entangle/keyring.toml`
//!
//! The file is shared: several CLI commands write it, and a running daemon
//! reads it at every plugin load. Every write replaces the file atomically, so
//! a reader never sees half a file, and every change goes through
//! [`Keyring::edit`], which holds a lock from the read to the write.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::path::{Path, PathBuf};

use entangle_fsutil::{
    check_owner, read_state_file, resolve_symlink, write_private_atomically, FileLock,
};
use entangle_types::text::clean_text;
use thiserror::Error;

use crate::keypair::IdentityPublicKey;
use crate::revocation::{RevocationError, RevocationSet};

/// The largest keyring file that is read or written (4 MiB, roughly 15,000
/// publishers).
pub const MAX_KEYRING_BYTES: u64 = 4 * 1024 * 1024;

/// Errors from reading and writing a keyring file.
///
/// Whoever gets one of the read errors has no trust data at all, which is not
/// the same as an empty keyring: refuse what the keyring would have decided.
#[derive(Debug, Error)]
pub enum KeyringError {
    /// The file exists but cannot be read, is not a regular file, or is larger
    /// than [`MAX_KEYRING_BYTES`].
    #[error("ENTANGLE-E0436: cannot read the keyring {}: {source}", path.display())]
    Unreadable {
        /// The keyring file.
        path: PathBuf,
        /// What failed.
        source: io::Error,
    },
    /// The file is not a TOML keyring.
    #[error("ENTANGLE-E0437: the keyring {} is damaged: {reason}", path.display())]
    Malformed {
        /// The keyring file.
        path: PathBuf,
        /// What the parser found, and where.
        reason: String,
    },
    /// An entry's public key is not the key that its fingerprint names. The
    /// key would otherwise vouch for another publisher's plugins.
    #[error(
        "ENTANGLE-E0438: the keyring {} is damaged: the public key of the entry {name:?} does \
         not have the recorded fingerprint {fingerprint}",
        path.display()
    )]
    EntryMismatch {
        /// The keyring file.
        path: PathBuf,
        /// The publisher name in the entry.
        name: String,
        /// The fingerprint (hex) in the entry.
        fingerprint: String,
    },
    /// The set of revoked publishers cannot be used, so no key of the keyring
    /// can be trusted.
    #[error(transparent)]
    Revocations(#[from] RevocationError),
    /// The file cannot be locked or written. It still has its old content.
    #[error("ENTANGLE-E0439: cannot change the keyring {}: {source}", path.display())]
    Unwritable {
        /// The keyring file.
        path: PathBuf,
        /// What failed.
        source: io::Error,
    },
}

/// A single trusted-publisher record.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TrustEntry {
    /// 16-byte BLAKE3 fingerprint of the publisher key (hex-encoded on disk).
    #[serde(
        serialize_with = "serialize_fp_hex",
        deserialize_with = "deserialize_fp_hex"
    )]
    pub fingerprint: [u8; 16],
    /// Raw 32-byte verifying key (hex-encoded on disk).
    #[serde(
        serialize_with = "serialize_pk_hex",
        deserialize_with = "deserialize_pk_hex"
    )]
    pub public_key: [u8; 32],
    /// Human-readable publisher name.
    pub publisher_name: String,
    /// Unix timestamp (seconds) when this entry was added.
    pub added_at: u64,
    /// Free-form note, e.g. "vendor X official key".
    pub note: String,
}

// ---------------------------------------------------------------------------
// TOML on-disk schema wrapper
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize)]
struct KeyringFile {
    #[serde(default)]
    entries: Vec<TrustEntry>,
}

/// An in-memory set of trusted publisher keys, keyed by 16-byte fingerprint.
///
/// The keyring also knows which keys are revoked on this node. A revoked key
/// keeps its entry (a lift makes it count again), but [`Keyring::lookup`] does
/// not find it.
#[derive(Clone, Debug, Default)]
pub struct Keyring {
    entries: HashMap<[u8; 16], TrustEntry>,
    /// Never written to the keyring file; may name keys without an entry.
    revoked: BTreeSet<[u8; 16]>,
}

impl Keyring {
    /// Create an empty keyring.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or replace a trust entry.
    pub fn add(&mut self, e: TrustEntry) {
        self.entries.insert(e.fingerprint, e);
    }

    /// Remove an entry by fingerprint, returning it if present.
    pub fn remove(&mut self, fp: &[u8; 16]) -> Option<TrustEntry> {
        self.entries.remove(fp)
    }

    /// Look up a trusted key by fingerprint. A revoked key is not found.
    ///
    /// Use this, not [`Keyring::entries`], to decide whether a key is trusted.
    pub fn lookup(&self, fp: &[u8; 16]) -> Option<&TrustEntry> {
        self.entries.get(fp).filter(|_| !self.is_revoked(fp))
    }

    /// Whether the key is revoked on this node, with or without an entry. A
    /// verifier asks this before [`Keyring::lookup`], to report a revoked key
    /// as such and not as unknown.
    pub fn is_revoked(&self, fp: &[u8; 16]) -> bool {
        self.revoked.contains(fp)
    }

    /// The fingerprints of all revoked keys.
    pub fn revoked_keys(&self) -> &BTreeSet<[u8; 16]> {
        &self.revoked
    }

    /// Trust no key that `set` revokes, from now on. Replaces what an earlier
    /// call set. [`Keyring::load`] does this; a keyring that is built in
    /// memory needs the call.
    pub fn apply_revocations(&mut self, set: &RevocationSet) {
        self.revoked = set.revoked_keys();
    }

    /// Iterate over all entries, those of revoked keys included.
    pub fn entries(&self) -> impl Iterator<Item = &TrustEntry> {
        self.entries.values()
    }

    /// Load a keyring from a TOML file. No key that `revoked` revokes is
    /// trusted ([`Keyring::apply_revocations`]).
    ///
    /// Only a missing file is an empty keyring. A file that cannot be read or
    /// parsed, or that has an entry whose public key does not match its
    /// fingerprint, is an error.
    pub fn load(path: &Path, revoked: &RevocationSet) -> Result<Self, KeyringError> {
        let mut keyring = Self::read(path)?;
        keyring.apply_revocations(revoked);
        Ok(keyring)
    }

    fn read(path: &Path) -> Result<Self, KeyringError> {
        let contents = read_state_file(path, MAX_KEYRING_BYTES).map_err(|source| {
            KeyringError::Unreadable {
                path: path.to_path_buf(),
                source,
            }
        })?;
        let Some(contents) = contents else {
            return Ok(Self::new());
        };
        let malformed = |reason: String| KeyringError::Malformed {
            path: path.to_path_buf(),
            reason,
        };
        let raw =
            std::str::from_utf8(&contents.bytes).map_err(|_| malformed("not UTF-8 text".into()))?;
        let file: KeyringFile = toml::from_str(raw).map_err(|e| malformed(one_line(raw, &e)))?;
        let mut kr = Self::new();
        for e in file.entries {
            if !e.is_consistent() {
                return Err(KeyringError::EntryMismatch {
                    path: path.to_path_buf(),
                    name: e.publisher_name,
                    fingerprint: hex::encode(e.fingerprint),
                });
            }
            kr.add(e);
        }
        Ok(kr)
    }

    /// Change the keyring file at `path` without losing another process's
    /// change: takes the file's lock, loads it, runs `change` and saves the
    /// result, then releases the lock.
    ///
    /// Nothing is written when `change` fails or leaves an existing file's
    /// entries as they were. A missing file is created. `change` runs with the
    /// lock held, so it must not wait for the user.
    ///
    /// Another user's keyring is refused ([`check_owner`]), whatever `change`
    /// would do: its owner could not read the new file.
    ///
    /// `change` gets the entries only: it does not learn which keys are
    /// revoked. Whoever adds a key checks that first.
    pub fn edit<T, E: From<KeyringError>>(
        path: &Path,
        change: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, E> {
        let unwritable = |source: io::Error| KeyringError::Unwritable {
            path: path.to_path_buf(),
            source,
        };
        check_owner(path).map_err(unwritable)?;
        let _lock = FileLock::acquire(path).map_err(unwritable)?;
        let old = Self::read(path)?;
        let mut new = old.clone();
        let out = change(&mut new)?;
        if new.entries != old.entries || !path.exists() {
            new.save(path)?;
        }
        Ok(out)
    }

    /// Replace the TOML file at `path` with this keyring, creating parent
    /// directories as needed.
    ///
    /// The file is replaced atomically and always has mode `0600`: the trust
    /// roots decide which plugins load, so other users must not be able to
    /// change them. A symbolic link at `path` stays, and its target is
    /// replaced. This takes no lock; use [`Keyring::edit`] to change a file
    /// that another process can write too.
    pub fn save(&self, path: &Path) -> Result<(), KeyringError> {
        let unwritable = |source: io::Error| KeyringError::Unwritable {
            path: path.to_path_buf(),
            source,
        };
        let mut entries: Vec<TrustEntry> = self.entries.values().cloned().collect();
        entries.sort_by_key(|e| (e.added_at, e.fingerprint));
        let raw = toml::to_string_pretty(&KeyringFile { entries })
            .map_err(|e| unwritable(io::Error::other(e)))?;
        if raw.len() as u64 > MAX_KEYRING_BYTES {
            return Err(unwritable(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the new content is larger than the limit of {MAX_KEYRING_BYTES} bytes"),
            )));
        }
        write_private_atomically(&resolve_symlink(path), raw.as_bytes()).map_err(unwritable)
    }
}

impl TrustEntry {
    /// Whether [`TrustEntry::public_key`] is a valid key and has
    /// [`TrustEntry::fingerprint`].
    pub fn is_consistent(&self) -> bool {
        IdentityPublicKey::from_bytes(&self.public_key)
            .is_ok_and(|key| key.fingerprint() == self.fingerprint)
    }
}

/// The parser's message with its line number. Its own `Display` quotes the
/// source over several lines, which does not fit a log line or an RPC error.
///
/// The message quotes names and values of the file, which may come from
/// somebody else: it is cleaned for a terminal and cut to
/// [`MAX_MESSAGE_CHARS`].
pub(crate) fn one_line(raw: &str, e: &toml::de::Error) -> String {
    let mut message = clean_text(e.message());
    if let Some((end, _)) = message.char_indices().nth(MAX_MESSAGE_CHARS) {
        message.truncate(end);
        message.push_str("...");
    }
    match e.span().and_then(|s| raw.get(..s.start)) {
        Some(before) => format!("line {}: {message}", before.matches('\n').count() + 1),
        None => message,
    }
}

/// The most characters of a parser's message that [`one_line`] repeats.
const MAX_MESSAGE_CHARS: usize = 200;

// ---------------------------------------------------------------------------
// Serde helpers: fixed-size byte arrays as hex strings
// ---------------------------------------------------------------------------

fn serialize_fp_hex<S>(v: &[u8; 16], s: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    s.serialize_str(&hex::encode(v))
}

fn deserialize_fp_hex<'de, D>(d: D) -> Result<[u8; 16], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let txt = <String as serde::Deserialize>::deserialize(d)?;
    let b = hex::decode(&txt).map_err(serde::de::Error::custom)?;
    b.try_into()
        .map_err(|_| serde::de::Error::custom("expected 16-byte fingerprint hex"))
}

fn serialize_pk_hex<S>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    s.serialize_str(&hex::encode(v))
}

fn deserialize_pk_hex<'de, D>(d: D) -> Result<[u8; 32], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let txt = <String as serde::Deserialize>::deserialize(d)?;
    let b = hex::decode(&txt).map_err(serde::de::Error::custom)?;
    b.try_into()
        .map_err(|_| serde::de::Error::custom("expected 32-byte public key hex"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(byte: u8) -> TrustEntry {
        let key = crate::IdentityKeyPair::from_seed(&[byte; 32]).public();
        TrustEntry {
            fingerprint: key.fingerprint(),
            public_key: *key.as_bytes(),
            publisher_name: format!("publisher-{byte}"),
            added_at: 0,
            note: String::new(),
        }
    }

    fn load(path: &Path) -> Result<Keyring, KeyringError> {
        Keyring::load(path, &RevocationSet::new())
    }

    fn count(path: &Path) -> usize {
        load(path).unwrap().entries().count()
    }

    #[test]
    fn save_sets_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.toml");

        let mut kr = Keyring::new();
        kr.add(entry(1));
        kr.save(&path).expect("save must succeed");

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "keyring file must be 0600, got {mode:04o}");
    }

    #[test]
    fn save_tightens_permissions_on_existing_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.toml");

        // Pre-create the file with loose permissions.
        std::fs::write(&path, "entries = []\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let mut kr = Keyring::new();
        kr.add(entry(2));
        kr.save(&path).expect("save must succeed");

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "save over an existing file must tighten to 0600, got {mode:04o}"
        );
    }

    #[test]
    fn save_load_round_trip_preserves_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.toml");

        let mut kr = Keyring::new();
        kr.add(entry(3));
        kr.add(entry(4));
        kr.save(&path).unwrap();

        let loaded = load(&path).unwrap();
        assert_eq!(loaded.lookup(&entry(3).fingerprint), Some(&entry(3)));
        assert_eq!(loaded.lookup(&entry(4).fingerprint), Some(&entry(4)));
    }

    /// Without the lock some of these additions are lost: each thread reads
    /// the file, adds its key and writes the file back.
    #[test]
    fn concurrent_edits_keep_every_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.toml");
        std::thread::scope(|scope| {
            for t in 0..8u8 {
                let path = &path;
                scope.spawn(move || {
                    for i in 0..4u8 {
                        Keyring::edit(path, |kr| {
                            kr.add(entry(t * 4 + i));
                            Ok::<_, KeyringError>(())
                        })
                        .unwrap();
                    }
                });
            }
        });
        assert_eq!(count(&path), 32);
    }

    /// Without the atomic replacement a reader sees a truncated file, which is
    /// an empty keyring or a parse error.
    #[test]
    fn a_reader_never_sees_half_a_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.toml");
        let mut kr = Keyring::new();
        for i in 0..40 {
            kr.add(entry(i));
        }
        kr.save(&path).unwrap();
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                for _ in 0..100 {
                    kr.save(&path).unwrap();
                }
            });
            while !writer.is_finished() {
                assert_eq!(count(&path), 40);
            }
        });
    }

    #[test]
    fn a_failed_or_empty_edit_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.toml");
        // The comment is lost by any rewrite, so it shows whether one happened.
        let mut text = String::from("# operator notes\n");
        let mut kr = Keyring::new();
        kr.add(entry(1));
        kr.save(&path).unwrap();
        text.push_str(&std::fs::read_to_string(&path).unwrap());
        std::fs::write(&path, &text).unwrap();

        Keyring::edit(&path, |kr| {
            kr.add(entry(1));
            Ok::<_, KeyringError>(())
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

        #[derive(Debug)]
        struct Refused;
        impl From<KeyringError> for Refused {
            fn from(e: KeyringError) -> Self {
                panic!("{e}")
            }
        }
        Keyring::edit(&path, |kr| {
            kr.add(entry(2));
            Err::<(), _>(Refused)
        })
        .unwrap_err();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    #[test]
    fn an_edit_creates_a_missing_file_and_refuses_a_damaged_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/keyring.toml");
        Keyring::edit(&path, |_| Ok::<_, KeyringError>(())).unwrap();
        assert!(path.exists());
        assert_eq!(count(&path), 0);

        std::fs::write(&path, "entries = [[[").unwrap();
        let err = Keyring::edit(&path, |kr| {
            kr.add(entry(1));
            Ok::<_, KeyringError>(())
        })
        .unwrap_err();
        assert!(matches!(err, KeyringError::Malformed { .. }), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "entries = [[[");
    }

    /// Only a missing file is an empty keyring.
    #[test]
    fn a_file_that_cannot_be_used_is_an_error_not_an_empty_keyring() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(count(&dir.path().join("missing.toml")), 0);

        // A directory, a path below a regular file, and a file over the limit.
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        let huge = dir.path().join("huge");
        std::fs::File::create(&huge)
            .unwrap()
            .set_len(MAX_KEYRING_BYTES + 1)
            .unwrap();
        for path in [dir.path().to_path_buf(), file.join("keyring.toml"), huge] {
            let err = load(&path).unwrap_err();
            assert!(matches!(err, KeyringError::Unreadable { .. }), "{err}");
            assert!(err.to_string().contains("ENTANGLE-E0436"), "{err}");
        }

        let bad = dir.path().join("bad.toml");
        std::fs::write(&bad, "entries = []\nentries = 1\n").unwrap();
        let err = load(&bad).unwrap_err().to_string();
        assert!(err.contains("ENTANGLE-E0437"), "{err}");
        assert!(err.contains("line 2") && !err.contains('\n'), "{err}");
    }

    /// A key under another publisher's fingerprint would vouch for that
    /// publisher's plugins.
    #[test]
    fn a_key_that_does_not_match_its_fingerprint_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.toml");
        let mut forged = entry(1);
        forged.public_key = entry(2).public_key;
        let mut kr = Keyring::new();
        kr.add(entry(3));
        kr.add(forged);
        kr.save(&path).unwrap();
        let err = load(&path).unwrap_err();
        assert!(
            matches!(&err, KeyringError::EntryMismatch { name, .. } if name == "publisher-1"),
            "{err}"
        );
        assert!(err.to_string().contains("ENTANGLE-E0438"), "{err}");
    }

    /// Users link state files from another directory: an edit changes the
    /// target and keeps the link.
    #[test]
    fn an_edit_keeps_a_symbolic_link() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("dotfiles-keyring.toml");
        let link = dir.path().join("keyring.toml");
        Keyring::new().save(&target).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        Keyring::edit(&link, |kr| {
            kr.add(entry(5));
            Ok::<_, KeyringError>(())
        })
        .unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(count(&target), 1);
    }

    /// The replacement would belong to whoever runs the command, and the
    /// owner's daemon could not read it any more.
    #[test]
    fn an_edit_of_another_users_keyring_is_refused_and_changes_nothing() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.toml");
        let mut kr = Keyring::new();
        kr.add(entry(1));
        kr.save(&path).unwrap();
        // Only root can give a file away. Another user edits a file of root.
        if std::os::unix::fs::chown(&path, Some(65534), None).is_err() {
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink("/etc/passwd", &path).unwrap();
        }
        let before = std::fs::metadata(&path).unwrap();

        let err = Keyring::edit(&path, |kr| {
            kr.add(entry(2));
            Ok::<_, KeyringError>(())
        })
        .unwrap_err();
        assert!(matches!(err, KeyringError::Unwritable { .. }), "{err}");
        let text = err.to_string();
        let owner = format!("sudo -u '#{}'", before.uid());
        assert!(text.contains("E0439") && text.contains(&owner), "{text}");

        let after = std::fs::metadata(&path).unwrap();
        assert_eq!((after.uid(), after.ino()), (before.uid(), before.ino()));
        // A lock file of this user would shut the owner out as well.
        assert!(!entangle_fsutil::lock_path(&path).exists());
    }

    /// A revoked key keeps its entry on disk and in memory, and is trusted by
    /// nobody who looks it up.
    #[test]
    fn a_revoked_key_is_listed_but_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.toml");
        let mut kr = Keyring::new();
        kr.add(entry(1));
        kr.add(entry(2));
        kr.save(&path).unwrap();
        let mut set = RevocationSet::new();
        let own = crate::IdentityKeyPair::from_seed(&[9; 32]);
        let revoked = entry(1).fingerprint;
        set.revoke(revoked, "", 0, &own).unwrap();

        let loaded = Keyring::load(&path, &set).unwrap();
        assert!(loaded.is_revoked(&revoked) && loaded.lookup(&revoked).is_none());
        assert!(loaded.lookup(&entry(2).fingerprint).is_some());
        assert_eq!(loaded.entries().count(), 2);

        // Neither a save nor an edit loses the entry or stores the set.
        loaded.save(&path).unwrap();
        Keyring::edit(&path, |kr| {
            assert!(kr.lookup(&revoked).is_some());
            kr.add(entry(3));
            Ok::<_, KeyringError>(())
        })
        .unwrap();
        assert_eq!(count(&path), 3);

        set.lift(&revoked, 1);
        let mut kr = Keyring::load(&path, &set).unwrap();
        assert!(kr.lookup(&revoked).is_some());
        // A key that is revoked before it has an entry.
        set.revoke(entry(4).fingerprint, "", 0, &own).unwrap();
        kr.apply_revocations(&set);
        kr.add(entry(4));
        assert!(kr.lookup(&entry(4).fingerprint).is_none());
    }
}
