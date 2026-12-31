use crate::{
    cache::{FileCache, MAX_FILE_BYTES},
    errors::PeerStoreError,
    peer::{TrustLevel, TrustedPeer},
};
use entangle_fsutil::{check_owner, read_state_file, write_private_atomically, FileLock};
use entangle_types::peer_id::PeerId;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

/// On-disk TOML envelope.  Uses `[[peer]]` array-of-tables for readability.
#[derive(Default, Serialize, Deserialize)]
struct DiskFormat {
    #[serde(default, rename = "peer")]
    peers: Vec<TrustedPeer>,
}

/// What the allowlist file holds.
#[derive(Clone, Default)]
pub(crate) struct Allowlist {
    /// The usable entries, by id.
    pub(crate) peers: HashMap<PeerId, TrustedPeer>,
    /// The entries whose key does not belong to their id. They admit nobody.
    /// They are kept, also when the file is written again, because they may
    /// name a revoked peer.
    damaged: Vec<TrustedPeer>,
}

impl Allowlist {
    /// Whether the entry of `id` keeps it from connecting. A usable entry
    /// decides. Without one, a damaged entry denies the peer that its id
    /// names and the peer that its key belongs to, because either of the two
    /// can be the damaged part.
    fn denies(&self, id: &PeerId) -> bool {
        let names = |p: &TrustedPeer| {
            let key = p.public_key_bytes();
            p.peer_id == *id || key.is_some_and(|k| PeerId::from_public_key_bytes(&k) == *id)
        };
        match self.peers.get(id) {
            Some(peer) => !peer.trust.may_connect(),
            None => self.damaged.iter().any(names),
        }
    }

    /// The entry recorded under `id`, usable or damaged, for an operation
    /// that replaces or removes it. If there is more than one, it carries the
    /// revocation ids of all, so that no issued token is forgotten.
    pub(crate) fn record(&self, id: &PeerId) -> Option<TrustedPeer> {
        let damaged = self.damaged.iter().filter(|p| p.peer_id == *id);
        let mut entries = self.peers.get(id).into_iter().chain(damaged);
        let mut record = entries.next()?.clone();
        for token in entries.flat_map(|p| &p.issued_token_revocation_ids) {
            if !record.issued_token_revocation_ids.contains(token) {
                record.issued_token_revocation_ids.push(token.clone());
            }
        }
        Some(record)
    }

    /// Remove every entry recorded under `id`.
    fn remove(&mut self, id: &PeerId) -> Option<TrustedPeer> {
        let record = self.record(id);
        self.peers.remove(id);
        self.damaged.retain(|p| p.peer_id != *id);
        record
    }
}

/// Thread-safe, optionally-persistent peer allowlist.
///
/// A persistent store follows its file: every query sees what the file holds
/// at that moment, also after a change by another process. A file that
/// exists but cannot be read or parsed denies every peer:
/// [`PeerStore::get`] finds nobody, [`PeerStore::list`] is empty, and
/// [`PeerStore::check`] says why.
///
/// Clone is cheap: clones share the cached file.
#[derive(Clone)]
pub struct PeerStore {
    backing: Arc<Backing>,
}

enum Backing {
    /// In-memory only (useful in tests).
    Memory(RwLock<Arc<Allowlist>>),
    File(FileCache<Allowlist>),
}

impl PeerStore {
    /// Create an in-memory-only store (no persistence).
    pub fn new() -> Self {
        Self {
            backing: Arc::new(Backing::Memory(RwLock::default())),
        }
    }

    /// Open the TOML file at `path`. Fails if it exists but cannot be read
    /// or parsed.
    ///
    /// If the file does not yet exist the store starts empty and will create
    /// it (including parent directories) on the first write.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PeerStoreError> {
        let path = path.as_ref();
        for skipped in &load(path)?.skipped {
            eprintln!("entangle-peers: {skipped}");
        }
        Ok(Self {
            backing: Arc::new(Backing::File(FileCache::new(path, |bytes| {
                let loaded = parse(bytes)?;
                for skipped in &loaded.skipped {
                    tracing::warn!("{skipped}");
                }
                Ok(loaded.list)
            }))),
        })
    }

    /// The backing file, if persistent.
    pub fn path(&self) -> Option<&Path> {
        match &*self.backing {
            Backing::Memory(_) => None,
            Backing::File(file) => Some(file.path()),
        }
    }

    /// The allowlist as it is now, or [`PeerStoreError::Unusable`].
    pub(crate) fn current(&self) -> Result<Arc<Allowlist>, PeerStoreError> {
        match &*self.backing {
            Backing::Memory(list) => Ok(Arc::clone(&list.read())),
            Backing::File(file) => file.current(),
        }
    }

    /// [`PeerStore::current`], with nobody on it when the file is unusable
    /// (the cache has logged that).
    fn current_or_deny(&self) -> Arc<Allowlist> {
        self.current().unwrap_or_default()
    }

    /// Whether the allowlist can be used. An error
    /// ([`PeerStoreError::Unusable`]) means that every peer is denied until
    /// the file is fixed.
    pub fn check(&self) -> Result<(), PeerStoreError> {
        self.current().map(drop)
    }

    /// Whether `peer_id` may submit work here and be given work: paired at a
    /// level that [`TrustLevel::may_execute`] admits. `false` for an unknown
    /// peer and while the file is unusable.
    pub fn may_execute(&self, peer_id: &PeerId) -> bool {
        self.current_or_deny()
            .peers
            .get(peer_id)
            .is_some_and(|p| p.trust.may_execute())
    }

    /// Whether `peer_id` may connect and be queried
    /// ([`TrustLevel::may_connect`]). `false` for an unknown peer and while
    /// the file is unusable.
    pub fn may_connect(&self, peer_id: &PeerId) -> bool {
        self.current_or_deny()
            .peers
            .get(peer_id)
            .is_some_and(|p| p.trust.may_connect())
    }

    /// Whether `peer_id` is listed as revoked. `true` also for a peer whose
    /// only entry is damaged (its key does not belong to its id), and while
    /// the file is unusable, because it could name the peer; `false` for an
    /// unknown peer.
    pub fn is_revoked(&self, peer_id: &PeerId) -> bool {
        self.current().map_or(true, |list| list.denies(peer_id))
    }

    /// The record of `peer_id` if it may run work, else the reason why not
    /// ([`PeerStoreError::NotTrusted`], [`PeerStoreError::Unusable`]).
    pub fn require_executor(&self, peer_id: &PeerId) -> Result<TrustedPeer, PeerStoreError> {
        let list = self.current()?;
        let reason = match list.peers.get(peer_id) {
            Some(p) if p.trust.may_execute() => return Ok(p.clone()),
            Some(p) if p.trust.may_connect() => {
                "it is paired as an observer, which may connect and be queried but not run work"
            }
            Some(_) => "it is revoked; pair it again with `entangle pair`",
            None => "pair it first (`entangle pair` / `entangle mesh trust`)",
        };
        Err(PeerStoreError::NotTrusted {
            peer: *peer_id,
            reason,
        })
    }

    /// Number of peers that may run work. Observers and revoked peers do not
    /// count, and an unusable file has none.
    pub fn trusted_count(&self) -> usize {
        self.try_trusted_count().unwrap_or(0)
    }

    /// [`PeerStore::trusted_count`], or [`PeerStoreError::Unusable`]: for a
    /// caller that must tell "nobody is trusted" from "nobody can be".
    pub fn try_trusted_count(&self) -> Result<usize, PeerStoreError> {
        let list = self.current()?;
        Ok(list
            .peers
            .values()
            .filter(|p| p.trust.may_execute())
            .count())
    }

    /// Add or replace a peer (last-write-wins on `peer_id` collision).
    pub fn add(&self, peer: TrustedPeer) -> Result<(), PeerStoreError> {
        self.locked_mutate(|list| {
            list.remove(&peer.peer_id);
            list.peers.insert(peer.peer_id, peer);
            Ok(())
        })
    }

    /// Remove a peer by id, also one whose entry is damaged.  Returns the
    /// removed entry, if any.
    pub fn remove(&self, peer_id: &PeerId) -> Result<Option<TrustedPeer>, PeerStoreError> {
        self.locked_mutate(|list| Ok(list.remove(peer_id)))
    }

    /// Retrieve a peer by id, whatever its trust level. A damaged entry is
    /// not found.
    pub fn get(&self, peer_id: &PeerId) -> Option<TrustedPeer> {
        self.current_or_deny().peers.get(peer_id).cloned()
    }

    /// Return all peers in an unspecified order.
    pub fn list(&self) -> Vec<TrustedPeer> {
        self.current_or_deny().peers.values().cloned().collect()
    }

    /// `true` when no peers are present.
    pub fn is_empty(&self) -> bool {
        self.current_or_deny().peers.is_empty()
    }

    /// Number of peers in the store.
    pub fn len(&self) -> usize {
        self.current_or_deny().peers.len()
    }

    /// Flip a peer's trust level to [`TrustLevel::Revoked`].
    pub fn revoke(&self, peer_id: &PeerId) -> Result<(), PeerStoreError> {
        self.locked_mutate(|list| {
            let damaged = list.damaged.iter_mut().filter(|p| p.peer_id == *peer_id);
            let mut found = false;
            for entry in list.peers.get_mut(peer_id).into_iter().chain(damaged) {
                entry.trust = TrustLevel::Revoked;
                found = true;
            }
            if !found {
                return Err(PeerStoreError::NotFound(peer_id.to_hex()));
            }
            Ok(())
        })
    }

    /// Update `last_seen_at` for `peer_id` to the current Unix second.
    ///
    /// No-ops (without error) if the peer is not in the store.
    pub fn touch_last_seen(&self, peer_id: &PeerId) -> Result<(), PeerStoreError> {
        self.locked_mutate(|list| {
            if let Some(entry) = list.peers.get_mut(peer_id) {
                entry.last_seen_at = Some(
                    SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                );
            }
            Ok(())
        })
    }

    // ------------------------------------------------------------------
    // Private helpers
    // ------------------------------------------------------------------

    /// Run a read-modify-write and persist it.
    ///
    /// For persistent stores this holds an advisory exclusive [`FileLock`]
    /// across the whole operation and changes a fresh copy of the file, so
    /// concurrent CLI invocations serialize and cannot clobber each other's
    /// changes (each `save` rewrites the whole file). The cache follows the
    /// saved file, so a failed save changes nothing. The file of another user
    /// is refused ([`PeerStoreError::Unwritable`]). For in-memory stores it
    /// simply mutates the list.
    pub(crate) fn locked_mutate<F, R>(&self, f: F) -> Result<R, PeerStoreError>
    where
        F: FnOnce(&mut Allowlist) -> Result<R, PeerStoreError>,
    {
        let path = match &*self.backing {
            Backing::Memory(list) => return f(Arc::make_mut(&mut list.write())),
            Backing::File(file) => file.path(),
        };
        // Serialize concurrent writers; released when `_lock` drops.
        let _lock = lock_own_file(path)?;
        let mut list = load(path)?.list;
        let result = f(&mut list)?;
        save(path, &list)?;
        Ok(result)
    }
}

// ----------------------------------------------------------------------
// Free helpers: load, save
// ----------------------------------------------------------------------

/// Take the lock of the trust file at `path`, which must belong to this user:
/// the file is replaced, and its owner could not read the new one. Creates a
/// missing directory with mode 0700.
pub(crate) fn lock_own_file(path: &Path) -> Result<FileLock, PeerStoreError> {
    check_owner(path)
        .and_then(|()| FileLock::acquire(path))
        .map_err(|source| PeerStoreError::Unwritable {
            path: path.to_path_buf(),
            source,
        })
}

/// An allowlist file, and one message per damaged entry.
#[derive(Default)]
struct Loaded {
    list: Allowlist,
    skipped: Vec<String>,
}

/// Load and validate the on-disk allowlist. A missing file is empty.
fn load(path: &Path) -> Result<Loaded, PeerStoreError> {
    match read_state_file(path, MAX_FILE_BYTES)? {
        Some(contents) => parse(&contents.bytes),
        None => Ok(Loaded::default()),
    }
}

/// Parse and validate an allowlist.
///
/// Entries whose `public_key_hex` does not decode to a 32-byte key that
/// derives to their recorded `peer_id` do not fail the whole load: they are
/// kept apart, so a single corrupt entry denies only the peers it names.
/// Malformed TOML is [`PeerStoreError::Parse`].
fn parse(bytes: &[u8]) -> Result<Loaded, PeerStoreError> {
    let parsed: DiskFormat = from_toml(bytes)?;
    let mut loaded = Loaded::default();
    for peer in parsed.peers {
        match peer.validate() {
            Ok(()) => {
                loaded.list.peers.insert(peer.peer_id, peer);
            }
            Err(e) => {
                let id = peer.peer_id.to_hex();
                loaded.skipped.push(format!(
                    "skipping peer {id} with invalid id/key: {e}. It is refused like a revoked \
                     peer: correct the entry, pair the peer again, or remove it with \
                     `entangle peers remove {id}`"
                ));
                loaded.list.damaged.push(peer);
            }
        }
    }
    Ok(loaded)
}

/// Parse a trust file. The error names the line and column but not the text
/// there (see [`PeerStoreError::Parse`]).
pub(crate) fn from_toml<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, PeerStoreError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    toml::from_str(text).map_err(|e| {
        let place = match e.span().and_then(|s| text.get(..s.start)) {
            Some(before) => {
                let line = before.matches('\n').count() + 1;
                let column = before.chars().rev().take_while(|c| *c != '\n').count() + 1;
                format!("line {line}, column {column}: ")
            }
            None => String::new(),
        };
        PeerStoreError::Parse(format!("{place}{}", e.message()))
    })
}

/// Serialize `list` to TOML, damaged entries included, and write it durably
/// over `path`.
fn save(path: &Path, list: &Allowlist) -> Result<(), PeerStoreError> {
    let entries = list.peers.values().chain(&list.damaged);
    let mut peers: Vec<_> = entries.cloned().collect();
    // Deterministic ordering for stable diffs.
    peers.sort_by_key(|p| p.peer_id.to_hex());
    let disk = DiskFormat { peers };
    let s = toml::to_string(&disk)?;
    write_private_atomically(path, s.as_bytes())?;
    Ok(())
}

impl Default for PeerStore {
    fn default() -> Self {
        Self::new()
    }
}

// ======================================================================
// Tests
// ======================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::TrustedPeer;
    use entangle_types::peer_id::PeerId;

    fn make_peer(seed: u8, name: &str) -> TrustedPeer {
        let key = [seed; 32];
        let peer_id = PeerId::from_public_key_bytes(&key);
        TrustedPeer::new(peer_id, hex::encode(key), name.to_string())
    }

    // ------------------------------------------------------------------

    #[test]
    fn empty_store_is_empty() {
        let store = PeerStore::new();
        assert_eq!(store.len(), 0);
        assert!(store.is_empty());
    }

    #[test]
    fn add_and_get() {
        let store = PeerStore::new();
        let peer = make_peer(1, "alice");
        let id = peer.peer_id;
        store.add(peer.clone()).unwrap();
        assert_eq!(store.len(), 1);
        assert!(!store.is_empty());
        let got = store.get(&id).expect("peer should be present");
        assert_eq!(got, peer);
    }

    #[test]
    fn remove_peer() {
        let store = PeerStore::new();
        let peer = make_peer(2, "bob");
        let id = peer.peer_id;
        store.add(peer).unwrap();
        let removed = store.remove(&id).unwrap();
        assert!(removed.is_some());
        assert!(store.is_empty());
        // Removing again returns None (not an error).
        let none = store.remove(&id).unwrap();
        assert!(none.is_none());
    }

    #[test]
    fn revoke_flips_trust_level() {
        let store = PeerStore::new();
        let peer = make_peer(3, "carol");
        let id = peer.peer_id;
        store.add(peer).unwrap();
        store.revoke(&id).unwrap();
        let got = store.get(&id).unwrap();
        assert_eq!(got.trust, TrustLevel::Revoked);
    }

    #[test]
    fn revoke_unknown_peer_errors() {
        let store = PeerStore::new();
        let id = PeerId::from_public_key_bytes(&[9u8; 32]);
        assert!(matches!(
            store.revoke(&id),
            Err(PeerStoreError::NotFound(_))
        ));
    }

    #[test]
    fn round_trip_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");

        // Write 3 peers.
        {
            let store = PeerStore::open(&path).unwrap();
            store.add(make_peer(10, "alpha")).unwrap();
            store.add(make_peer(11, "beta")).unwrap();
            store.add(make_peer(12, "gamma")).unwrap();
            assert_eq!(store.len(), 3);
        }

        // Re-open from disk and verify all 3 are present.
        {
            let store = PeerStore::open(&path).unwrap();
            assert_eq!(store.len(), 3);
            let names: std::collections::HashSet<_> =
                store.list().into_iter().map(|p| p.display_name).collect();
            assert!(names.contains("alpha"));
            assert!(names.contains("beta"));
            assert!(names.contains("gamma"));
        }
    }

    #[test]
    fn touch_last_seen_updates_field() {
        let store = PeerStore::new();
        let peer = make_peer(20, "dave");
        let id = peer.peer_id;
        store.add(peer).unwrap();

        assert!(store.get(&id).unwrap().last_seen_at.is_none());
        store.touch_last_seen(&id).unwrap();
        assert!(store.get(&id).unwrap().last_seen_at.is_some());
    }

    #[test]
    fn add_same_peer_id_overwrites() {
        let store = PeerStore::new();
        let peer_a = make_peer(30, "original");
        let id = peer_a.peer_id;
        store.add(peer_a).unwrap();

        // Same peer_id, different display_name.
        let mut peer_b = make_peer(30, "replacement");
        peer_b.peer_id = id;
        store.add(peer_b).unwrap();

        assert_eq!(store.len(), 1);
        assert_eq!(store.get(&id).unwrap().display_name, "replacement");
    }

    #[test]
    fn open_creates_parent_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("dir").join("peers.toml");
        let store = PeerStore::open(&path).unwrap();
        store.add(make_peer(40, "eve")).unwrap();
        assert!(path.exists());
    }

    #[test]
    fn a_missing_state_directory_is_created_for_the_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

        let peers = dir.path().join("a");
        PeerStore::open(peers.join("peers.toml"))
            .unwrap()
            .add(make_peer(1, "a"))
            .unwrap();
        assert_eq!(mode(&peers), 0o700);

        let revocations = dir.path().join("b");
        crate::RevocationStore::at(revocations.join(crate::REVOCATIONS_FILE))
            .revoke(&[vec![1]], &make_peer(1, "a").peer_id, "test")
            .unwrap();
        assert_eq!(mode(&revocations), 0o700);
    }

    #[test]
    fn a_persistent_store_names_its_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let store = PeerStore::open(&path).unwrap();
        assert_eq!(store.path(), Some(path.as_path()));
        assert_eq!(PeerStore::new().path(), None);
    }

    #[test]
    fn truncated_toml_is_parse_error_not_panic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");

        // Serialize one valid peer, then keep only the first half — this lands
        // mid-record and is no longer valid TOML.
        let good = make_peer(7, "good");
        let full = toml::to_string(&DiskFormat { peers: vec![good] }).unwrap();
        let truncated = &full[..full.len() / 2];
        std::fs::write(&path, truncated).unwrap();

        let res = PeerStore::open(&path);
        assert!(matches!(res, Err(PeerStoreError::Parse(_))));
    }

    #[test]
    fn saved_file_has_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let store = PeerStore::open(&path).unwrap();
        store.add(make_peer(5, "erin")).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "expected 0600, got {:o}", mode & 0o777);
    }

    #[test]
    fn crash_between_temp_write_and_rename_preserves_previous_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");

        // Establish a good previous version.
        {
            let store = PeerStore::open(&path).unwrap();
            store.add(make_peer(1, "alice")).unwrap();
        }
        let before = std::fs::read_to_string(&path).unwrap();

        // Simulate a process that crashed after writing its temp file but
        // before renaming it over the target: a stray temp with garbage.
        let stray = dir.path().join(".peers.toml.tmp.99999.123456789.0");
        std::fs::write(&stray, "this is [ not valid toml").unwrap();

        // The previous file is untouched and still parses to the same content.
        assert_eq!(before, std::fs::read_to_string(&path).unwrap());
        let store = PeerStore::open(&path).unwrap();
        assert_eq!(store.len(), 1);

        // A subsequent save is NOT blocked by the leftover stale temp file
        // (unique temp names never collide with a stray one).
        store.add(make_peer(2, "bob")).unwrap();
        assert_eq!(PeerStore::open(&path).unwrap().len(), 2);
        assert!(stray.exists(), "stray temp is left untouched, just ignored");
    }

    #[test]
    fn stale_temp_file_does_not_block_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");

        // Pre-seed a leftover temp file from a hypothetical crashed writer.
        let stale = dir.path().join(".peers.toml.tmp.4242.7.0");
        std::fs::write(&stale, "leftover").unwrap();

        let store = PeerStore::open(&path).unwrap();
        store.add(make_peer(3, "carol")).unwrap();
        assert!(path.exists());
        assert_eq!(PeerStore::open(&path).unwrap().len(), 1);
    }

    #[test]
    fn open_skips_peer_with_mismatched_id_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");

        // `good` has a matching id/key; `bad` records a key that derives to a
        // different id. Build the file through the real serializer (PeerId is
        // stored as a byte array on disk, not hex).
        let good = make_peer(7, "good");
        let bad = TrustedPeer::new(
            PeerId::from_public_key_bytes(&[9u8; 32]),
            hex::encode([8u8; 32]),
            "bad".into(),
        );
        let good_id = good.peer_id;
        let bad_id = bad.peer_id;
        let contents = toml::to_string(&DiskFormat {
            peers: vec![good, bad],
        })
        .unwrap();
        std::fs::write(&path, contents).unwrap();

        let store = PeerStore::open(&path).unwrap();
        assert_eq!(store.len(), 1);
        assert!(store.get(&good_id).is_some());
        assert!(store.get(&bad_id).is_none());
    }

    /// Entries 1 (revoked) and 2 (trusted) are intact, 3 (revoked) has
    /// another key, 4 (trusted) another id.
    #[test]
    fn a_damaged_entry_denies_the_peers_it_names_and_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let id = |seed: u8| PeerId::from_public_key_bytes(&[seed; 32]);
        let mut wrong_key = at_level(3, TrustLevel::Revoked);
        wrong_key.public_key_hex.pop();
        wrong_key.issued_token_revocation_ids = vec!["aa".into()];
        let mut wrong_id = make_peer(4, "p");
        wrong_id.peer_id = id(40);
        let peers = vec![
            at_level(1, TrustLevel::Revoked),
            make_peer(2, "p"),
            wrong_key,
            wrong_id,
        ];
        std::fs::write(&path, toml::to_string(&DiskFormat { peers }).unwrap()).unwrap();

        let store = PeerStore::open(&path).unwrap();
        let revoked = |store: &PeerStore| [1, 2, 3, 4, 40, 9].map(|n| store.is_revoked(&id(n)));
        assert_eq!(revoked(&store), [true, false, true, true, true, false]);
        for n in [3, 4, 40] {
            assert!(!store.may_connect(&id(n)) && store.get(&id(n)).is_none());
        }
        assert_eq!(store.len(), 2);

        // A change of another entry keeps them.
        store.add(make_peer(5, "p")).unwrap();
        store.revoke(&id(2)).unwrap();
        let store = PeerStore::open(&path).unwrap();
        assert_eq!(revoked(&store), [true, true, true, true, true, false]);

        // They can be revoked, removed and replaced by the id they record.
        // What their token needs to be revoked is not lost.
        store.revoke(&id(40)).unwrap();
        assert!(store.remove(&id(40)).unwrap().is_some());
        assert!(!store.is_revoked(&id(40)) && !store.is_revoked(&id(4)));
        let tokens = crate::RevocationStore::new();
        store.add_paired(make_peer(3, "p"), &tokens).unwrap();
        assert!(tokens.any_revoked(&[vec![0xaa]]).unwrap());
        assert!(store.may_execute(&id(3)) && !store.is_revoked(&id(3)));
        assert_eq!(load(&path).unwrap().list.damaged.len(), 0);
    }

    #[test]
    fn a_usable_entry_decides_over_a_damaged_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let mut damaged = at_level(1, TrustLevel::Revoked);
        damaged.public_key_hex.pop();
        damaged.issued_token_revocation_ids = vec!["aa".into()];
        let peers = vec![make_peer(1, "p"), damaged];
        std::fs::write(&path, toml::to_string(&DiskFormat { peers }).unwrap()).unwrap();
        let store = PeerStore::open(&path).unwrap();
        let id = make_peer(1, "p").peer_id;
        assert!(store.may_connect(&id) && !store.is_revoked(&id));

        let tokens = crate::RevocationStore::new();
        store.remove_revoking(&id, &tokens).unwrap().unwrap();
        assert!(tokens.any_revoked(&[vec![0xaa]]).unwrap());
        assert!(load(&path).unwrap().list.damaged.is_empty());
    }

    #[test]
    fn concurrent_writers_do_not_clobber() {
        // Two stores backed by the same file, writing different peers. Because
        // each mutation re-reads under the advisory lock, both survive.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");

        let a = PeerStore::open(&path).unwrap();
        let b = PeerStore::open(&path).unwrap();
        a.add(make_peer(1, "a")).unwrap();
        b.add(make_peer(2, "b")).unwrap();

        assert_eq!(PeerStore::open(&path).unwrap().len(), 2);
    }

    fn at_level(seed: u8, trust: TrustLevel) -> TrustedPeer {
        let mut peer = make_peer(seed, "p");
        peer.trust = trust;
        peer
    }

    /// The daemon's handle and the CLI's are different stores on one file.
    #[test]
    fn an_open_store_sees_what_another_process_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let daemon = PeerStore::open(&path).unwrap();
        let clone = daemon.clone();
        let cli = PeerStore::open(&path).unwrap();
        let peer = make_peer(1, "a");
        let id = peer.peer_id;
        assert!(daemon.is_empty() && !daemon.may_execute(&id));

        cli.add(peer).unwrap();
        for store in [&daemon, &clone] {
            assert_eq!(store.len(), 1);
            assert_eq!(store.list().len(), 1);
            assert!(store.get(&id).is_some() && store.may_execute(&id));
        }

        cli.revoke(&id).unwrap();
        assert_eq!(daemon.get(&id).unwrap().trust, TrustLevel::Revoked);
        assert!(!daemon.may_execute(&id) && !daemon.may_connect(&id));
        assert!(daemon.is_revoked(&id));

        cli.remove(&id).unwrap();
        assert!(daemon.get(&id).is_none() && clone.is_empty());
        assert!(!daemon.is_revoked(&id), "an unknown peer is not revoked");
    }

    #[test]
    fn an_unusable_file_denies_every_peer_until_it_is_fixed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let store = PeerStore::open(&path).unwrap();
        let peer = make_peer(1, "a");
        let id = peer.peer_id;
        store.add(peer).unwrap();
        assert!(store.may_execute(&id));
        let good = std::fs::read(&path).unwrap();

        std::fs::write(&path, "[[peer]\nnot toml").unwrap();
        assert!(!store.may_execute(&id) && !store.may_connect(&id));
        assert!(store.is_revoked(&id) && store.is_revoked(&make_peer(9, "x").peer_id));
        assert!(store.get(&id).is_none() && store.list().is_empty());
        assert_eq!((store.len(), store.trusted_count()), (0, 0));
        for e in [
            store.check().unwrap_err(),
            store.require_executor(&id).unwrap_err(),
        ] {
            assert!(matches!(e, PeerStoreError::Unusable { .. }), "{e}");
        }
        assert!(matches!(
            store.try_trusted_count(),
            Err(PeerStoreError::Unusable { .. })
        ));
        // A write must not replace the damaged file with a new one.
        assert!(store.add(make_peer(2, "b")).is_err());
        assert!(PeerStore::open(&path).is_err());

        std::fs::write(&path, good).unwrap();
        store.check().unwrap();
        assert!(store.may_execute(&id));
        assert_eq!(store.try_trusted_count().unwrap(), 1);

        // Only a missing file means that there are no peers.
        std::fs::remove_file(&path).unwrap();
        store.check().unwrap();
        assert!(store.is_empty());
    }

    #[test]
    fn the_files_of_another_user_are_not_changed() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let peer = make_peer(1, "a");
        let id = peer.peer_id;
        let peers = dir.path().join("peers.toml");
        let tokens = dir.path().join("revoked-tokens.toml");
        PeerStore::open(&peers).unwrap().add(peer).unwrap();
        std::fs::write(&tokens, "").unwrap();
        for path in [&peers, &tokens] {
            std::fs::remove_file(entangle_fsutil::lock_path(path)).ok();
            // Only root can give a file away. Another user edits a file of root.
            if std::os::unix::fs::chown(path, Some(65534), None).is_err() {
                std::fs::remove_file(path).unwrap();
                std::os::unix::fs::symlink("/etc/passwd", path).unwrap();
            }
        }
        let owner_and_file = |path: &Path| {
            let meta = std::fs::metadata(path).unwrap();
            (meta.uid(), meta.ino())
        };
        let before = [&peers, &tokens].map(|p| owner_and_file(p));

        let store = PeerStore {
            backing: Arc::new(Backing::File(FileCache::new(&peers, |b| {
                parse(b).map(|l| l.list)
            }))),
        };
        let revocations = crate::RevocationStore::at(&tokens);
        for (path, err) in [
            (&peers, store.add(make_peer(2, "b")).unwrap_err()),
            (
                &tokens,
                revocations.revoke(&[vec![1]], &id, "test").unwrap_err(),
            ),
        ] {
            let text = err.to_string();
            let hint = format!("sudo -u '#{}'", before[0].0);
            assert!(text.contains("ENTANGLE-E0290"), "{text}");
            assert!(text.contains(&hint), "{text}");
            assert!(text.contains(&path.display().to_string()), "{text}");
            // A lock file of this user would shut the owner out as well.
            assert!(!entangle_fsutil::lock_path(path).exists());
        }
        assert_eq!([&peers, &tokens].map(|p| owner_and_file(p)), before);
    }

    /// The reason goes to logs, `diag/mesh` and bug reports.
    #[test]
    fn the_reason_names_the_place_but_not_the_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let token = "5ec2e7".repeat(40);
        let mut peer = make_peer(1, "a");
        peer.capability_token = Some(token.clone());
        PeerStore::open(&path).unwrap().add(peer).unwrap();
        let good = std::fs::read_to_string(&path).unwrap();
        let entry = format!("capability_token = \"{token}\"");
        assert!(good.contains(&entry));
        let line = 1 + good.lines().position(|l| l == entry).unwrap();

        for damaged in [
            format!("capability_token = \"{token}"),
            format!("capability_token = {token}\""),
            format!("capability_token = {token}"),
            format!("capability_token = \"{token}\" x"),
            format!("capability_token \"{token}\""),
            format!("capability_token = [\"{token}\"]"),
            format!("{entry}\n{entry}"),
        ] {
            std::fs::write(&path, good.replace(&entry, &damaged)).unwrap();
            // Both what the daemon logs and shows, and what the CLI prints.
            for e in [
                PeerStore::open(&path).err().unwrap(),
                PeerStore {
                    backing: Arc::new(Backing::File(FileCache::new(&path, |b| {
                        parse(b).map(|l| l.list)
                    }))),
                }
                .check()
                .unwrap_err(),
            ] {
                let text = format!("{e} {e:?}");
                assert!(!text.contains("5ec2e7"), "{damaged}: {text}");
                let near = (line..=line + 1).any(|l| text.contains(&format!("line {l}, column ")));
                assert!(near, "{damaged}: {text}");
                assert!(std::error::Error::source(&e).is_none());
            }
        }
    }

    #[test]
    fn a_failed_change_is_not_visible() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let store = PeerStore::open(&path).unwrap();
        store.add(make_peer(1, "a")).unwrap();
        let result: Result<(), _> = store.locked_mutate(|list| {
            list.peers.clear();
            Err(PeerStoreError::Hex("no".into()))
        });
        assert!(result.is_err());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn only_trusted_peers_may_run_work() {
        let store = PeerStore::new();
        for (seed, trust, connect, execute) in [
            (1, TrustLevel::Trusted, true, true),
            (2, TrustLevel::Observer, true, false),
            (3, TrustLevel::Revoked, false, false),
        ] {
            let mut peer = at_level(seed, trust);
            peer.capability_token = Some("aa".into());
            let id = peer.peer_id;
            store.add(peer.clone()).unwrap();
            assert_eq!(store.may_connect(&id), connect, "{trust:?}");
            assert_eq!(store.is_revoked(&id), !connect, "{trust:?}");
            assert_eq!(store.may_execute(&id), execute, "{trust:?}");
            assert_eq!(store.require_executor(&id).is_ok(), execute, "{trust:?}");
            assert_eq!(
                peer.presentable_token().is_some(),
                execute,
                "a peer that gets no work gets no token: {trust:?}"
            );
        }
        assert_eq!((store.len(), store.trusted_count()), (3, 1));
        let reason = |seed| {
            store
                .require_executor(&make_peer(seed, "").peer_id)
                .unwrap_err()
                .to_string()
        };
        assert!(reason(2).contains("ENTANGLE-E0108") && reason(2).contains("observer"));
        assert!(reason(3).contains("revoked"), "{}", reason(3));
        assert!(reason(4).contains("entangle pair"), "{}", reason(4));
    }
}
