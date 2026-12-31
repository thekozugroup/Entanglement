//! The local set of revoked capability-token ids (spec §6.5: revocation is
//! local; there is no revocation gossip).
//!
//! `entangle peers remove` (and `entangle mesh untrust` / `mesh revoke`)
//! copies the revocation ids of the `mesh.peer` token this node issued to
//! the peer into this set, so a token handed out while pairing stays dead
//! even if the peer is later re-added to the allowlist by hand. Re-pairing
//! issues a new token (and revokes the one it supersedes).
//!
//! # Persistence
//!
//! `~/.entangle/revoked-tokens.toml`, written atomically with mode `0600`
//! under the same advisory lock discipline as `peers.toml`:
//!
//! ```toml
//! [[revoked]]
//! id = "<hex revocation id>"
//! peer_id = "<hex peer id the token was issued to>"
//! revoked_at = 1735689600
//! reason = "peers remove"
//! ```
//!
//! A reader re-checks the file's stamp on every query and reloads it when it
//! changed, so a daemon sees a CLI revocation at once, without a restart. A
//! file that exists but cannot be read or parsed is an **error**
//! (`ENTANGLE-E0107`) — callers that gate on it refuse every token rather
//! than treat it as empty.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use entangle_fsutil::{read_state_file, write_private_atomically, FileLock};
use entangle_types::peer_id::PeerId;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::cache::{FileCache, MAX_FILE_BYTES};
use crate::errors::PeerStoreError;
use crate::peer::{TrustLevel, TrustedPeer};
use crate::store::{from_toml, PeerStore};

/// File name of the revocation set inside `~/.entangle/`.
pub const REVOCATIONS_FILE: &str = "revoked-tokens.toml";

/// One revoked token id and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedToken {
    /// Hex of the revocation id (a biscuit block signature).
    pub id: String,
    /// Hex peer id the token was issued to.
    pub peer_id: String,
    /// Unix seconds.
    pub revoked_at: u64,
    /// The operation that revoked it (`peers remove`, `re-paired`, ...).
    #[serde(default)]
    pub reason: String,
}

#[derive(Default, Serialize, Deserialize)]
struct DiskFormat {
    #[serde(default, rename = "revoked")]
    entries: Vec<RevokedToken>,
}

/// The parsed set.
#[derive(Default)]
struct Revoked {
    entries: Vec<RevokedToken>,
    ids: HashSet<Vec<u8>>,
}

/// The persisted revocation set. Clone is not provided: share it in an
/// `Arc`.
pub struct RevocationStore {
    backing: Backing,
}

enum Backing {
    Memory(RwLock<Arc<Revoked>>),
    File(FileCache<Revoked>),
}

impl std::fmt::Debug for RevocationStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationStore")
            .field("path", &self.path())
            .finish_non_exhaustive()
    }
}

impl Default for RevocationStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationStore {
    /// An in-memory set (tests).
    pub fn new() -> Self {
        Self {
            backing: Backing::Memory(RwLock::default()),
        }
    }

    /// The set persisted at `path` (created on the first revocation). Fails
    /// if the file exists but cannot be read or parsed.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PeerStoreError> {
        let store = Self::at(path);
        store.current()?;
        Ok(store)
    }

    /// The set persisted at `path`, loaded lazily: nothing is read until the
    /// first query, and a file that cannot be read then makes that query
    /// (and every one after it, until the file is fixed) an error. For a
    /// long-running reader that must start even when the file is damaged and
    /// fail closed per query instead.
    pub fn at(path: impl AsRef<Path>) -> Self {
        Self {
            backing: Backing::File(FileCache::new(path.as_ref(), parse)),
        }
    }

    /// The backing file, if persistent.
    pub fn path(&self) -> Option<&Path> {
        match &self.backing {
            Backing::Memory(_) => None,
            Backing::File(file) => Some(file.path()),
        }
    }

    /// The set as it is now.
    fn current(&self) -> Result<Arc<Revoked>, PeerStoreError> {
        match &self.backing {
            Backing::Memory(set) => Ok(Arc::clone(&set.read())),
            Backing::File(file) => file.current(),
        }
    }

    /// Add `ids` (raw revocation ids of a token issued to `peer`) to the
    /// set, persisting it. Returns how many were not already revoked.
    pub fn revoke(
        &self,
        ids: &[Vec<u8>],
        peer: &PeerId,
        reason: &str,
    ) -> Result<usize, PeerStoreError> {
        if ids.is_empty() {
            return Ok(0);
        }
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let add = |entries: &mut Vec<RevokedToken>| {
            let mut known: HashSet<String> = entries.iter().map(|e| e.id.clone()).collect();
            let mut added = 0;
            for id in ids {
                let hex_id = hex::encode(id);
                if known.insert(hex_id.clone()) {
                    entries.push(RevokedToken {
                        id: hex_id,
                        peer_id: peer.to_hex(),
                        revoked_at: now,
                        reason: reason.to_owned(),
                    });
                    added += 1;
                }
            }
            added
        };
        let path = match &self.backing {
            Backing::Memory(set) => {
                let mut set = set.write();
                let mut entries = set.entries.clone();
                let added = add(&mut entries);
                *set = Arc::new(Revoked::new(entries)?);
                return Ok(added);
            }
            Backing::File(file) => file.path(),
        };
        // Creates a missing directory with mode 0700.
        let _lock = FileLock::acquire(path)?;
        let mut entries = match read_state_file(path, MAX_FILE_BYTES)? {
            Some(contents) => parse(&contents.bytes)?.entries,
            None => Vec::new(),
        };
        let added = add(&mut entries);
        if added > 0 {
            let text = toml::to_string(&DiskFormat { entries })?;
            write_private_atomically(path, text.as_bytes())?;
        }
        Ok(added)
    }

    /// Whether any of `ids` is revoked, re-reading the file if it changed.
    pub fn any_revoked(&self, ids: &[Vec<u8>]) -> Result<bool, PeerStoreError> {
        let set = self.current()?;
        Ok(ids.iter().any(|id| set.ids.contains(id)))
    }

    /// Every revoked id, re-reading the file if it changed.
    pub fn list(&self) -> Result<Vec<RevokedToken>, PeerStoreError> {
        Ok(self.current()?.entries.clone())
    }

    /// Number of revoked ids.
    pub fn len(&self) -> Result<usize, PeerStoreError> {
        Ok(self.current()?.ids.len())
    }

    /// Whether nothing is revoked.
    pub fn is_empty(&self) -> Result<bool, PeerStoreError> {
        Ok(self.len()? == 0)
    }
}

impl Revoked {
    fn new(entries: Vec<RevokedToken>) -> Result<Self, PeerStoreError> {
        let ids = entries
            .iter()
            .map(|e| {
                hex::decode(&e.id)
                    .map_err(|err| PeerStoreError::Hex(format!("revoked id {:?}: {err}", e.id)))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { entries, ids })
    }
}

fn parse(bytes: &[u8]) -> Result<Revoked, PeerStoreError> {
    Revoked::new(from_toml::<DiskFormat>(bytes)?.entries)
}

impl PeerStore {
    /// `entangle peers remove`: revoke the token this node issued to
    /// `peer_id` (first, so a failure leaves the peer in place), then drop
    /// the peer. Returns the removed record.
    pub fn remove_revoking(
        &self,
        peer_id: &PeerId,
        revocations: &RevocationStore,
    ) -> Result<Option<TrustedPeer>, PeerStoreError> {
        let current = self.record(peer_id)?;
        if let Some(peer) = &current {
            revocations.revoke(&peer.issued_revocation_ids(), peer_id, "peers remove")?;
        }
        self.remove(peer_id)
    }

    /// `entangle mesh revoke`: revoke the issued token, then mark the peer
    /// [`TrustLevel::Revoked`].
    pub fn revoke_revoking(
        &self,
        peer_id: &PeerId,
        revocations: &RevocationStore,
    ) -> Result<(), PeerStoreError> {
        let peer = self
            .record(peer_id)?
            .ok_or_else(|| PeerStoreError::NotFound(peer_id.to_hex()))?;
        revocations.revoke(&peer.issued_revocation_ids(), peer_id, "peer revoked")?;
        self.revoke(peer_id)
    }

    /// Store a freshly paired peer. When a record for it already exists, the
    /// token this node issued earlier is superseded and revoked (so one
    /// peer never holds two live tokens from this node).
    pub fn add_paired(
        &self,
        peer: TrustedPeer,
        revocations: &RevocationStore,
    ) -> Result<(), PeerStoreError> {
        if let Some(old) = self.record(&peer.peer_id)? {
            let fresh: HashSet<String> = peer.issued_token_revocation_ids.iter().cloned().collect();
            let stale: Vec<Vec<u8>> = old
                .issued_revocation_ids()
                .into_iter()
                .filter(|id| !fresh.contains(&hex::encode(id)))
                .collect();
            revocations.revoke(&stale, &peer.peer_id, "re-paired")?;
        }
        self.add(peer)
    }

    /// `entangle mesh trust`: add a peer by hand. An existing record keeps
    /// its address and its token fields (the token it presents, and the
    /// issued token's revocation ids) unless `peer` carries its own, so re-trusting a
    /// paired peer never loses the ability to revoke what it was issued.
    pub fn add_keeping_tokens(&self, mut peer: TrustedPeer) -> Result<(), PeerStoreError> {
        if let Some(old) = self.record(&peer.peer_id)? {
            if peer.capability_token.is_none() && old.trust != TrustLevel::Revoked {
                peer.capability_token = old.capability_token;
            }
            if peer.issued_token_revocation_ids.is_empty() {
                peer.issued_token_revocation_ids = old.issued_token_revocation_ids;
            }
            if peer.address.is_none() {
                peer.address = old.address;
            }
        }
        self.add(peer)
    }

    /// The current on-disk record of `peer_id` (in-memory for a
    /// non-persistent store).
    fn record(&self, peer_id: &PeerId) -> Result<Option<TrustedPeer>, PeerStoreError> {
        Ok(self.current()?.get(peer_id).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(seed: u8) -> TrustedPeer {
        let key = [seed; 32];
        TrustedPeer::new(
            PeerId::from_public_key_bytes(&key),
            hex::encode(key),
            "p".into(),
        )
    }

    #[test]
    fn revocations_persist_with_0600_and_are_seen_by_other_readers() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(REVOCATIONS_FILE);
        let writer = RevocationStore::open(&path).unwrap();
        let reader = RevocationStore::open(&path).unwrap();
        assert!(!reader.any_revoked(&[vec![1, 2]]).unwrap());

        let p = PeerId::from_public_key_bytes(&[1; 32]);
        assert_eq!(
            writer.revoke(&[vec![1, 2], vec![3]], &p, "test").unwrap(),
            2
        );
        assert_eq!(
            writer.revoke(&[vec![1, 2]], &p, "test").unwrap(),
            0,
            "idempotent"
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // The other handle sees the change without being told.
        assert!(reader.any_revoked(&[vec![9], vec![3]]).unwrap());
        assert_eq!(reader.len().unwrap(), 2);
        assert_eq!(
            RevocationStore::open(&path).unwrap().list().unwrap()[0].peer_id,
            p.to_hex()
        );
    }

    #[test]
    fn an_unreadable_set_is_an_error_not_an_empty_set() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(REVOCATIONS_FILE);
        let store = RevocationStore::open(&path).unwrap();
        std::fs::write(&path, "[[revoked]\nnot toml").unwrap();
        assert!(store.any_revoked(&[vec![1]]).is_err());
        std::fs::write(
            &path,
            "[[revoked]]\nid = \"zz\"\npeer_id = \"\"\nrevoked_at = 0\n",
        )
        .unwrap();
        assert!(
            store.any_revoked(&[vec![1]]).is_err(),
            "bad hex fails closed"
        );
        assert!(RevocationStore::open(&path).is_err());
        let lazy = RevocationStore::at(&path);
        assert!(
            lazy.any_revoked(&[vec![1]]).is_err(),
            "a lazy reader fails per query"
        );
        std::fs::remove_file(&path).unwrap();
        assert!(
            !lazy.any_revoked(&[vec![1]]).unwrap(),
            "and recovers once the file is gone"
        );
    }

    #[test]
    fn a_set_is_empty_only_while_nothing_is_revoked_and_it_can_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(REVOCATIONS_FILE);
        let store = RevocationStore::open(&path).unwrap();
        assert!(store.is_empty().unwrap());
        store.revoke(&[vec![1]], &peer(1).peer_id, "test").unwrap();
        assert!(!store.is_empty().unwrap());
        std::fs::write(&path, "not toml [").unwrap();
        assert!(store.is_empty().is_err());
    }

    #[test]
    fn revoking_what_is_already_revoked_does_not_write_the_file() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(REVOCATIONS_FILE);
        let store = RevocationStore::open(&path).unwrap();
        let p = peer(1).peer_id;
        store.revoke(&[vec![1]], &p, "test").unwrap();
        // A write replaces the file, which gives it another inode.
        let inode = std::fs::metadata(&path).unwrap().ino();
        assert_eq!(store.revoke(&[vec![1]], &p, "again").unwrap(), 0);
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
    }

    #[test]
    fn debug_output_names_the_file_and_no_token_id() {
        // The directory name holds two of the strings that are searched for.
        let dir = tempfile::Builder::new()
            .prefix("222-deadbeef-")
            .tempdir()
            .unwrap();
        let path = dir.path().join(REVOCATIONS_FILE);
        let file = RevocationStore::open(&path).unwrap();
        let memory = RevocationStore::new();
        assert_eq!(file.path(), Some(path.as_path()));
        assert_eq!(memory.path(), None);

        let p = peer(1).peer_id;
        let id = vec![0xde, 0xad, 0xbe, 0xef];
        for store in [&file, &memory] {
            store.revoke(std::slice::from_ref(&id), &p, "test").unwrap();
            let text = format!("{store:?} {store:#?}");
            assert!(text.contains("RevocationStore"), "{text}");
            // The path is not searched: it can hold any of these strings.
            let rest = text.replace(&format!("{path:?}"), "");
            for secret in ["deadbeef", "222", &p.to_hex()] {
                assert!(!rest.contains(secret), "{text}");
            }
        }
        assert!(format!("{file:?}").contains(&format!("{path:?}")));
    }

    #[test]
    fn a_file_of_16_mib_is_read_and_a_larger_one_is_refused() {
        const LIMIT: usize = 16 * 1024 * 1024;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(REVOCATIONS_FILE);
        // One entry, then a comment up to the wanted size.
        let mut text = "[[revoked]]\nid = \"01\"\npeer_id = \"\"\nrevoked_at = 0\n#".to_owned();
        text.push_str(&"x".repeat(LIMIT - text.len()));
        std::fs::write(&path, &text).unwrap();
        let store = RevocationStore::open(&path).unwrap();
        assert!(store.any_revoked(&[vec![1]]).unwrap());

        text.push('x');
        std::fs::write(&path, &text).unwrap();
        let err = RevocationStore::open(&path).unwrap_err().to_string();
        assert!(err.contains("limit of 16777216 bytes"), "{err}");
    }

    /// The file is linked to a volume that is unmounted while the store is
    /// in use.
    #[test]
    fn a_link_without_a_target_is_not_an_empty_set() {
        let dir = tempfile::tempdir().unwrap();
        let (real, path) = (dir.path().join("real"), dir.path().join(REVOCATIONS_FILE));
        RevocationStore::at(&real)
            .revoke(&[vec![1]], &peer(1).peer_id, "test")
            .unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        let store = RevocationStore::open(&path).unwrap();
        assert!(store.any_revoked(&[vec![1]]).unwrap());

        let away = dir.path().join("away");
        std::fs::rename(&real, &away).unwrap();
        for id in [1, 2] {
            let err = store.any_revoked(&[vec![id]]).unwrap_err().to_string();
            assert!(err.contains("ENTANGLE-E0107"), "{err}");
        }
        assert!(RevocationStore::open(&path).is_err());

        std::fs::rename(&away, &real).unwrap();
        assert!(store.any_revoked(&[vec![1]]).unwrap());
        assert!(!store.any_revoked(&[vec![2]]).unwrap());
    }

    #[test]
    fn removing_a_peer_revokes_its_issued_token_and_re_adding_does_not_revive_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = PeerStore::open(dir.path().join("peers.toml")).unwrap();
        let revs = RevocationStore::open(dir.path().join(REVOCATIONS_FILE)).unwrap();
        let p = peer(4).with_tokens(Some(&[0xaa]), &[vec![7, 7]]);
        let id = p.peer_id;
        store.add_paired(p, &revs).unwrap();
        assert!(!revs.any_revoked(&[vec![7, 7]]).unwrap());

        let removed = store.remove_revoking(&id, &revs).unwrap();
        assert!(removed.is_some());
        assert!(store.get(&id).is_none());
        assert!(revs.any_revoked(&[vec![7, 7]]).unwrap());

        // Manual re-add (`mesh trust`): the peer is allowlisted again, the
        // old token stays revoked.
        store.add_keeping_tokens(peer(4)).unwrap();
        assert!(store.get(&id).is_some());
        assert!(revs.any_revoked(&[vec![7, 7]]).unwrap());
    }

    #[test]
    fn revoking_a_peer_revokes_its_issued_token() {
        let store = PeerStore::new();
        let revs = RevocationStore::new();
        let p = peer(5).with_tokens(None, &[vec![1]]);
        let id = p.peer_id;
        store.add(p).unwrap();
        store.revoke_revoking(&id, &revs).unwrap();
        assert_eq!(store.get(&id).unwrap().trust, TrustLevel::Revoked);
        assert!(revs.any_revoked(&[vec![1]]).unwrap());
        assert!(matches!(
            store.revoke_revoking(&PeerId::from_public_key_bytes(&[9; 32]), &revs),
            Err(PeerStoreError::NotFound(_))
        ));
    }

    #[test]
    fn re_pairing_supersedes_and_revokes_the_old_issued_token() {
        let store = PeerStore::new();
        let revs = RevocationStore::new();
        store
            .add_paired(peer(6).with_tokens(Some(&[1]), &[vec![10]]), &revs)
            .unwrap();
        store
            .add_paired(peer(6).with_tokens(Some(&[2]), &[vec![20]]), &revs)
            .unwrap();
        assert!(revs.any_revoked(&[vec![10]]).unwrap());
        assert!(!revs.any_revoked(&[vec![20]]).unwrap());
        let id = peer(6).peer_id;
        assert_eq!(
            store.get(&id).unwrap().capability_token_bytes(),
            Some(vec![2])
        );
    }

    #[test]
    fn re_trusting_by_hand_keeps_the_token_fields() {
        let store = PeerStore::new();
        let mut p = peer(8).with_tokens(Some(&[5]), &[vec![6]]);
        p.address = Some("somewhere".into());
        let id = p.peer_id;
        store.add(p).unwrap();
        let mut by_hand = peer(8);
        by_hand.display_name = "renamed".into();
        store.add_keeping_tokens(by_hand).unwrap();
        let got = store.get(&id).unwrap();
        assert_eq!(got.display_name, "renamed");
        assert_eq!(got.capability_token_bytes(), Some(vec![5]));
        assert_eq!(got.issued_revocation_ids(), vec![vec![6]]);
        assert_eq!(got.address.as_deref(), Some("somewhere"));
    }

    #[test]
    fn a_record_with_its_own_token_replaces_the_stored_token() {
        let store = PeerStore::new();
        store
            .add(peer(8).with_tokens(Some(&[5]), &[vec![6]]))
            .unwrap();
        store
            .add_keeping_tokens(peer(8).with_tokens(Some(&[9]), &[]))
            .unwrap();
        let got = store.get(&peer(8).peer_id).unwrap();
        assert_eq!(got.capability_token_bytes(), Some(vec![9]));
        assert_eq!(got.issued_revocation_ids(), vec![vec![6]]);
    }

    #[test]
    fn re_trusting_a_revoked_peer_does_not_bring_back_the_token_it_presented() {
        let store = PeerStore::new();
        let p = peer(8).with_tokens(Some(&[5]), &[vec![6]]);
        let id = p.peer_id;
        store.add(p).unwrap();
        store.revoke(&id).unwrap();
        store.add_keeping_tokens(peer(8)).unwrap();
        let got = store.get(&id).unwrap();
        assert_eq!(got.trust, TrustLevel::Trusted);
        assert!(!got.has_capability_token());
        // What this node issued can still be revoked.
        assert_eq!(got.issued_revocation_ids(), vec![vec![6]]);
    }
}
