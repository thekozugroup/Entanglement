//! Revoked publisher keys, stored in `~/.entangle/revoked-publishers.toml`.
//!
//! `entangle trust revoke` adds a signed [`RevocationRecord`] to the file. As
//! long as a record for a key is active, no keyring of this node vouches for
//! that key ([`crate::Keyring::load`] takes the set as a parameter). A lift
//! keeps the record and marks it with a time, so the file is also the memory
//! of every record this node has seen: a record that is imported again after a
//! lift changes nothing, and only a new record revokes the key again.
//!
//! A record is a statement of the node that signed it. Whether a statement of
//! another node is accepted is decided by [`RevocationSet::accept`] and by the
//! operator who confirms the import.
//!
//! Signatures are checked when a record is accepted, not each time the file is
//! read: who can write this file can write `keyring.toml` as well.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use entangle_fsutil::{
    check_owner, read_state_file, resolve_symlink, write_private_atomically, FileLock,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::keypair::{IdentityKeyPair, IdentityPublicKey};
use crate::keyring::one_line;
use crate::signature::Signature;

/// File name of the set below the state directory.
pub const PUBLISHER_REVOCATIONS_FILE: &str = "revoked-publishers.toml";
/// The largest set that is read or written (8 MiB).
pub const MAX_REVOCATIONS_BYTES: u64 = 8 * 1024 * 1024;
/// The longest [`RevocationRecord::reason`], in bytes.
pub const MAX_REASON_BYTES: usize = 200;
/// The most records in one export file, and the most records of one other
/// issuer in the set.
pub const MAX_IMPORT_RECORDS: usize = 1024;
/// The most records of all other issuers together in the set. At the largest
/// size of a record they fill less than half of [`MAX_REVOCATIONS_BYTES`], so
/// imports cannot keep this node from adding a revocation of its own.
pub const MAX_FOREIGN_RECORDS: usize = 4096;

/// Version of the set and of the export file.
const FORMAT_VERSION: u32 = 1;
/// TOML integers are signed.
const MAX_INTEGER: u64 = i64::MAX as u64;
/// BLAKE3 `derive_key` context of the signed digest, so that the signature of
/// a revocation is never valid for another statement and vice versa.
const REVOCATION_DOMAIN: &str = "entangle-signing 2026 publisher revocation v1";

/// The publisher key is revoked on this node, whatever a keyring says.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error(
    "ENTANGLE-E0951: the publisher key {fingerprint} is revoked on this node; \
     `entangle trust revocations` shows by whom and why, `entangle trust lift {fingerprint}` \
     ends the revocation"
)]
pub struct RevokedKey {
    /// Fingerprint of the key, in hex.
    pub fingerprint: String,
}

impl RevokedKey {
    /// The error for the key with this fingerprint.
    pub fn new(key: &[u8; 16]) -> Self {
        Self {
            fingerprint: hex::encode(key),
        }
    }
}

/// Errors from reading and changing the set of revoked publishers.
#[derive(Debug, Error)]
pub enum RevocationError {
    /// The set exists but cannot be used. Nobody knows which keys are revoked
    /// then, so whoever gets this error trusts no publisher key at all.
    #[error(
        "ENTANGLE-E0950: cannot use the revoked publishers in {}: {reason}. No publisher key is \
         trusted until the file is repaired; deleting it would lift every revocation",
        path.display()
    )]
    Unusable {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// The set cannot be locked or written. It still has its old content.
    #[error(
        "ENTANGLE-E0952: cannot change the revoked publishers in {}: {source}. Nothing was \
         revoked or lifted",
        path.display()
    )]
    Unwritable {
        /// The file.
        path: PathBuf,
        /// What failed.
        source: io::Error,
    },
    /// Text that should hold revocation records does not, or a record has a
    /// wrong signature.
    #[error("ENTANGLE-E0953: malformed publisher revocations: {0}")]
    Malformed(String),
    /// A record is not from a node whose revocations are accepted here.
    #[error("ENTANGLE-E0954: refused a revocation issued by {issuer}: {reason}")]
    Issuer {
        /// Fingerprint of the issuer, in hex. A peer id has the same form.
        issuer: String,
        /// Why its records are not accepted.
        reason: &'static str,
    },
    /// A size limit.
    #[error("ENTANGLE-E0957: {0}")]
    Limit(String),
}

/// A signed statement: `issuer` declares that the publisher key `key` must not
/// be trusted any more.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationRecord {
    /// Public key of the node that revokes.
    #[serde(with = "lower_hex")]
    pub issuer: [u8; 32],
    /// Fingerprint of the revoked publisher key. Not the key itself: a plugin
    /// id and a signature bundle name a publisher by the fingerprint only.
    #[serde(with = "lower_hex")]
    pub key: [u8; 16],
    /// Why, in at most [`MAX_REASON_BYTES`] bytes without control characters.
    pub reason: String,
    /// Unix time in seconds, as the issuer reports it.
    pub revoked_at: u64,
    /// Counts the records of one issuer, for order and display only. No
    /// decision depends on it.
    pub counter: u64,
    /// Signature of `issuer` over [`RevocationRecord::digest`].
    #[serde(with = "lower_hex")]
    pub signature: [u8; 64],
}

impl RevocationRecord {
    fn sign(
        key: [u8; 16],
        reason: &str,
        revoked_at: u64,
        counter: u64,
        issuer: &IdentityKeyPair,
    ) -> Self {
        let mut record = Self {
            issuer: *issuer.public().as_bytes(),
            key,
            reason: reason.to_owned(),
            revoked_at,
            counter,
            signature: [0; 64],
        };
        record.signature = issuer.sign(&record.digest()).0;
        record
    }

    /// What is signed, and the identity of the record: two records with one
    /// digest are the same statement, whatever their signature bytes are.
    ///
    /// Every field has a fixed width (the reason enters as its hash), so no
    /// two records give the same input.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(REVOCATION_DOMAIN);
        hasher.update(&self.issuer);
        hasher.update(&self.key);
        hasher.update(blake3::hash(self.reason.as_bytes()).as_bytes());
        hasher.update(&self.revoked_at.to_be_bytes());
        hasher.update(&self.counter.to_be_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Check the limits of the fields and that `issuer` signed the record.
    /// Says nothing about whether the issuer may revoke anything here.
    pub fn verify(&self) -> Result<(), RevocationError> {
        self.check_fields().map_err(RevocationError::Malformed)?;
        IdentityPublicKey::from_bytes(&self.issuer)
            .map_err(|_| "the issuer is not a public key".to_owned())
            .and_then(|issuer| {
                issuer
                    .verify_strict(&self.digest(), &Signature(self.signature))
                    .map_err(|_| "the signature is wrong".to_owned())
            })
            .map_err(|why| {
                RevocationError::Malformed(format!(
                    "the record for the key {}: {why}",
                    hex::encode(self.key)
                ))
            })
    }

    fn check_fields(&self) -> Result<(), String> {
        check_reason(&self.reason)?;
        if self.revoked_at > MAX_INTEGER || self.counter > MAX_INTEGER || self.counter == 0 {
            return Err("a time or a counter is out of range".into());
        }
        Ok(())
    }
}

/// The fingerprint of an issuer's key, which is also its peer id.
pub fn issuer_fingerprint(issuer: &[u8; 32]) -> [u8; 16] {
    let mut fingerprint = [0; 16];
    fingerprint.copy_from_slice(&blake3::hash(issuer).as_bytes()[..16]);
    fingerprint
}

fn check_reason(reason: &str) -> Result<(), String> {
    if reason.len() > MAX_REASON_BYTES {
        return Err(format!(
            "the reason has {} bytes, the limit is {MAX_REASON_BYTES}",
            reason.len()
        ));
    }
    if reason.chars().any(char::is_control) {
        return Err("the reason contains a control character".into());
    }
    Ok(())
}

/// A record in the set of this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRevocation {
    /// The signed statement.
    pub record: RevocationRecord,
    /// When the operator of this node lifted it (Unix seconds). `None`: it is
    /// active.
    pub lifted_at: Option<u64>,
}

impl StoredRevocation {
    /// Whether the record revokes its key now.
    pub fn is_active(&self) -> bool {
        self.lifted_at.is_none()
    }
}

/// What [`RevocationSet::lift`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifted {
    /// The key was revoked and no longer is.
    Lifted,
    /// All records of the key were lifted before.
    AlreadyLifted,
    /// There is no record of the key.
    Unknown,
}

/// Every revocation record this node knows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevocationSet {
    /// The highest counter this node has issued.
    counter: u64,
    /// By [`RevocationRecord::digest`].
    records: BTreeMap<[u8; 32], StoredRevocation>,
}

impl RevocationSet {
    /// An empty set: nobody is revoked.
    pub fn new() -> Self {
        Self::default()
    }

    /// Read the set at `path`.
    ///
    /// Only a path where there is nothing at all is an empty set. A symbolic
    /// link without a target is an error, like a file that cannot be read or
    /// parsed: "empty" would trust every revoked key again.
    pub fn load(path: &Path) -> Result<Self, RevocationError> {
        let unusable = |reason: String| RevocationError::Unusable {
            path: path.to_path_buf(),
            reason,
        };
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => return Err(unusable(e.to_string())),
        }
        let contents = read_state_file(path, MAX_REVOCATIONS_BYTES)
            .map_err(|e| unusable(e.to_string()))?
            .ok_or_else(|| {
                unusable("it is a symbolic link to a file that does not exist".into())
            })?;
        let text = std::str::from_utf8(&contents.bytes)
            .map_err(|_| unusable("it is not UTF-8 text".into()))?;
        Self::parse(text).map_err(unusable)
    }

    /// The set in `text`, the content of such a file (for example out of a
    /// backup archive). Signatures are not checked.
    pub fn from_toml(text: &str) -> Result<Self, RevocationError> {
        Self::parse(text).map_err(RevocationError::Malformed)
    }

    fn parse(text: &str) -> Result<Self, String> {
        let file: SetFile = parse_versioned(text)?;
        if file.counter > MAX_INTEGER {
            return Err("the counter is out of range".into());
        }
        let mut set = Self {
            counter: file.counter,
            records: BTreeMap::new(),
        };
        for stored in file.records {
            let stored = StoredRevocation::from(stored);
            stored.record.check_fields()?;
            if stored.lifted_at.is_some_and(|at| at > MAX_INTEGER) {
                return Err("a time is out of range".into());
            }
            let key = hex::encode(stored.record.key);
            if set.records.insert(stored.record.digest(), stored).is_some() {
                return Err(format!("the same record for the key {key} is in it twice"));
            }
        }
        Ok(set)
    }

    /// Change the file at `path` without losing another process's change:
    /// takes the file's lock, reads it, runs `change` and replaces it, then
    /// releases the lock.
    ///
    /// Nothing is written when `change` fails or changes nothing. `change`
    /// runs with the lock held, so it must not wait for the user and must not
    /// take the lock of another file.
    ///
    /// Another user's file is refused ([`check_owner`]), whatever `change`
    /// would do: its owner could not read the new file, and then accepts no
    /// publisher key at all.
    pub fn edit<T, E: From<RevocationError>>(
        path: &Path,
        change: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, E> {
        let unwritable = |source: io::Error| RevocationError::Unwritable {
            path: path.to_path_buf(),
            source,
        };
        check_owner(path).map_err(unwritable)?;
        let _lock = FileLock::acquire(path).map_err(unwritable)?;
        let old = Self::load(path)?;
        let mut new = old.clone();
        let out = change(&mut new)?;
        if new != old {
            new.save(path)?;
        }
        Ok(out)
    }

    /// Replace the file, mode 0600. A symbolic link at `path` stays and its
    /// target is replaced.
    fn save(&self, path: &Path) -> Result<(), RevocationError> {
        let unwritable = |source: io::Error| RevocationError::Unwritable {
            path: path.to_path_buf(),
            source,
        };
        let file = SetFile {
            version: FORMAT_VERSION,
            counter: self.counter,
            records: self.records().cloned().map(StoredRecord::from).collect(),
        };
        let text = toml::to_string(&file).map_err(|e| unwritable(io::Error::other(e)))?;
        if text.len() as u64 > MAX_REVOCATIONS_BYTES {
            return Err(unwritable(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the new content is larger than the limit of {MAX_REVOCATIONS_BYTES} bytes"
                ),
            )));
        }
        write_private_atomically(&resolve_symlink(path), text.as_bytes()).map_err(unwritable)
    }

    /// Whether an active record revokes the key with this fingerprint.
    pub fn is_revoked(&self, key: &[u8; 16]) -> bool {
        self.active().any(|r| r.key == *key)
    }

    /// The fingerprints of all revoked keys.
    pub fn revoked_keys(&self) -> BTreeSet<[u8; 16]> {
        self.active().map(|r| r.key).collect()
    }

    /// Whether a record of the key exists, active or lifted.
    pub fn is_known(&self, key: &[u8; 16]) -> bool {
        self.records.values().any(|s| s.record.key == *key)
    }

    /// Every record, active and lifted, the oldest first.
    pub fn records(&self) -> impl Iterator<Item = &StoredRevocation> {
        let mut sorted: Vec<_> = self.records.iter().collect();
        sorted.sort_by_key(|(digest, s)| (s.record.revoked_at, s.record.counter, **digest));
        sorted.into_iter().map(|(_, stored)| stored)
    }

    fn active(&self) -> impl Iterator<Item = &RevocationRecord> {
        self.records
            .values()
            .filter(|s| s.is_active())
            .map(|s| &s.record)
    }

    /// Whether `issuer` has an active record for `key`.
    fn has_active_from(&self, issuer: &[u8; 32], key: &[u8; 16]) -> bool {
        self.active().any(|r| r.issuer == *issuer && r.key == *key)
    }

    /// Revoke `key` with a record signed by `own`, the identity of this node.
    ///
    /// Returns `false`, and changes nothing, if this node already has an
    /// active record of its own for the key. An active record of another node
    /// does not count: only own records are exported.
    pub fn revoke(
        &mut self,
        key: [u8; 16],
        reason: &str,
        now: u64,
        own: &IdentityKeyPair,
    ) -> Result<bool, RevocationError> {
        check_reason(reason).map_err(RevocationError::Limit)?;
        if self.has_active_from(own.public().as_bytes(), &key) {
            return Ok(false);
        }
        self.issue(key, reason, now, own);
        Ok(true)
    }

    /// Add an active record signed by `own`.
    fn issue(&mut self, key: [u8; 16], reason: &str, now: u64, own: &IdentityKeyPair) {
        self.counter = self.counter.saturating_add(1).min(MAX_INTEGER);
        let record = RevocationRecord::sign(key, reason, now.min(MAX_INTEGER), self.counter, own);
        // A counter that stands at its maximum can give a record that exists
        // and was lifted. Inserting makes it active again.
        self.records.insert(
            record.digest(),
            StoredRevocation {
                record,
                lifted_at: None,
            },
        );
    }

    /// End the revocation of `key`: marks all its active records, whoever
    /// issued them. A new record revokes the key again.
    pub fn lift(&mut self, key: &[u8; 16], now: u64) -> Lifted {
        let mut result = Lifted::Unknown;
        for stored in self.records.values_mut().filter(|s| s.record.key == *key) {
            if stored.is_active() {
                stored.lifted_at = Some(now.min(MAX_INTEGER));
                result = Lifted::Lifted;
            } else if result == Lifted::Unknown {
                result = Lifted::AlreadyLifted;
            }
        }
        result
    }

    /// Add records that other nodes issued, and return the new ones.
    ///
    /// `own` is the public key of this node and `trusted` says whether a
    /// public key belongs to a peer whose revocations count here. A record
    /// that is in the set already, active or lifted, is skipped. Nothing is
    /// added if any record is refused: because of its issuer (`own`, not
    /// `trusted`, or a key that is itself revoked), a wrong field or
    /// signature, or a limit.
    pub fn accept(
        &mut self,
        records: Vec<RevocationRecord>,
        own: &[u8; 32],
        trusted: impl Fn(&[u8; 32]) -> bool,
    ) -> Result<Vec<RevocationRecord>, RevocationError> {
        let revoked = self.revoked_keys();
        for record in &records {
            let fingerprint = issuer_fingerprint(&record.issuer);
            let refused = if record.issuer == *own {
                Some("it is this node; its own revocations are not imported")
            } else if !trusted(&record.issuer) {
                Some("it is not a peer with the trust level \"trusted\"")
            } else if revoked.contains(&fingerprint) {
                Some("its key is revoked as a publisher key on this node")
            } else {
                None
            };
            if let Some(reason) = refused {
                return Err(RevocationError::Issuer {
                    issuer: hex::encode(fingerprint),
                    reason,
                });
            }
        }
        for record in &records {
            record.verify()?;
        }
        let mut new = self.clone();
        let mut added = Vec::new();
        for record in records {
            if let std::collections::btree_map::Entry::Vacant(slot) =
                new.records.entry(record.digest())
            {
                slot.insert(StoredRevocation {
                    record: record.clone(),
                    lifted_at: None,
                });
                added.push(record);
            }
        }
        new.check_foreign_limits(own, &added)?;
        *self = new;
        Ok(added)
    }

    /// The limits for the records of other nodes, after `added` joined them.
    fn check_foreign_limits(
        &self,
        own: &[u8; 32],
        added: &[RevocationRecord],
    ) -> Result<(), RevocationError> {
        if added.is_empty() {
            return Ok(());
        }
        let mut per_issuer: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        for stored in self.records.values() {
            if stored.record.issuer != *own {
                *per_issuer.entry(stored.record.issuer).or_default() += 1;
            }
        }
        for record in added {
            let count = per_issuer.get(&record.issuer).copied().unwrap_or(0);
            if count > MAX_IMPORT_RECORDS {
                return Err(RevocationError::Limit(format!(
                    "the issuer {} would have {count} records here, the limit is \
                     {MAX_IMPORT_RECORDS}; nothing was imported",
                    hex::encode(issuer_fingerprint(&record.issuer))
                )));
            }
        }
        let total: usize = per_issuer.values().sum();
        if total > MAX_FOREIGN_RECORDS {
            let mut most: Vec<_> = per_issuer.into_iter().collect();
            most.sort_by_key(|(issuer, count)| (std::cmp::Reverse(*count), *issuer));
            let most: Vec<String> = most
                .iter()
                .take(4)
                .map(|(i, n)| format!("{} ({n})", hex::encode(issuer_fingerprint(i))))
                .collect();
            return Err(RevocationError::Limit(format!(
                "there would be {total} records of other nodes here, the limit is \
                 {MAX_FOREIGN_RECORDS}; nothing was imported. The issuers with the most records: {}",
                most.join(", ")
            )));
        }
        Ok(())
    }

    /// The active records that `issuer` signed, as a file for other nodes.
    /// [`parse_export`] reads it.
    pub fn export(&self, issuer: &[u8; 32]) -> Result<String, RevocationError> {
        let records: Vec<RevocationRecord> = self
            .records()
            .filter(|s| s.is_active() && s.record.issuer == *issuer)
            .map(|s| s.record.clone())
            .collect();
        if records.len() > MAX_IMPORT_RECORDS {
            return Err(RevocationError::Limit(format!(
                "{} active revocations do not fit in one export file, the limit is \
                 {MAX_IMPORT_RECORDS}",
                records.len()
            )));
        }
        toml::to_string(&ExportFile {
            version: FORMAT_VERSION,
            records,
        })
        .map_err(|e| RevocationError::Malformed(e.to_string()))
    }

    /// Sign every active record of `old` again with `new`, for a node that
    /// changes its identity: other nodes accept a record only from a key they
    /// trust. The counters continue and the old records stay.
    ///
    /// A key for which `new` already has an active record is skipped, so the
    /// call can be repeated. Returns how many records were added.
    pub fn reissue(
        &mut self,
        old: &[u8; 32],
        new: &IdentityKeyPair,
        now: u64,
    ) -> Result<usize, RevocationError> {
        let again: Vec<([u8; 16], String)> = self
            .records()
            .filter(|s| s.is_active() && s.record.issuer == *old)
            .map(|s| (s.record.key, s.record.reason.clone()))
            .collect();
        let mut added = 0;
        for (key, reason) in again {
            added += usize::from(self.revoke(key, &reason, now, new)?);
        }
        Ok(added)
    }

    /// Add an archived set to this one: all records of both, the higher
    /// counter. A record that is active on either side is active afterwards,
    /// one that is lifted on both keeps the later time.
    ///
    /// Returns the keys that were not revoked before and are now.
    pub fn merge(&mut self, archived: &Self) -> BTreeSet<[u8; 16]> {
        let before = self.revoked_keys();
        self.counter = self.counter.max(archived.counter);
        for (digest, theirs) in &archived.records {
            self.records
                .entry(*digest)
                .and_modify(|ours| {
                    ours.lifted_at = match (ours.lifted_at, theirs.lifted_at) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        _ => None,
                    }
                })
                .or_insert_with(|| theirs.clone());
        }
        &self.revoked_keys() - &before
    }
}

/// Read a file that [`RevocationSet::export`] wrote. The syntax, the limits of
/// the fields and the number of records are checked, not the signatures and
/// issuers: [`RevocationSet::accept`] does that. The caller limits the length
/// of `text`.
pub fn parse_export(text: &str) -> Result<Vec<RevocationRecord>, RevocationError> {
    let file: ExportFile = parse_versioned(text).map_err(RevocationError::Malformed)?;
    if file.records.len() > MAX_IMPORT_RECORDS {
        return Err(RevocationError::Limit(format!(
            "the file has {} records, the limit is {MAX_IMPORT_RECORDS}",
            file.records.len()
        )));
    }
    let mut seen = BTreeSet::new();
    for record in &file.records {
        record.check_fields().map_err(RevocationError::Malformed)?;
        if !seen.insert(record.digest()) {
            return Err(RevocationError::Malformed(format!(
                "the same record for the key {} is in the file twice",
                hex::encode(record.key)
            )));
        }
    }
    Ok(file.records)
}

// ---------------------------------------------------------------------------
// TOML on-disk schema
// ---------------------------------------------------------------------------

/// Reads only the version, so that a file of a later format is reported as
/// such and not as an unknown field.
#[derive(Deserialize)]
struct VersionOnly {
    version: Option<u32>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetFile {
    version: u32,
    counter: u64,
    #[serde(default)]
    records: Vec<StoredRecord>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportFile {
    version: u32,
    #[serde(default)]
    records: Vec<RevocationRecord>,
}

/// [`StoredRevocation`] as one table. `serde(flatten)` does not work together
/// with `deny_unknown_fields`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRecord {
    #[serde(with = "lower_hex")]
    issuer: [u8; 32],
    #[serde(with = "lower_hex")]
    key: [u8; 16],
    reason: String,
    revoked_at: u64,
    counter: u64,
    #[serde(with = "lower_hex")]
    signature: [u8; 64],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lifted_at: Option<u64>,
}

impl From<StoredRecord> for StoredRevocation {
    fn from(r: StoredRecord) -> Self {
        Self {
            record: RevocationRecord {
                issuer: r.issuer,
                key: r.key,
                reason: r.reason,
                revoked_at: r.revoked_at,
                counter: r.counter,
                signature: r.signature,
            },
            lifted_at: r.lifted_at,
        }
    }
}

impl From<StoredRevocation> for StoredRecord {
    fn from(s: StoredRevocation) -> Self {
        let RevocationRecord {
            issuer,
            key,
            reason,
            revoked_at,
            counter,
            signature,
        } = s.record;
        Self {
            issuer,
            key,
            reason,
            revoked_at,
            counter,
            signature,
            lifted_at: s.lifted_at,
        }
    }
}

fn parse_versioned<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String> {
    let VersionOnly { version } = toml::from_str(text).map_err(|e| one_line(text, &e))?;
    match version {
        Some(FORMAT_VERSION) => toml::from_str(text).map_err(|e| one_line(text, &e)),
        Some(other) => Err(format!(
            "format version {other} is not supported (expected {FORMAT_VERSION})"
        )),
        // Also the answer to an empty or truncated file.
        None => Err("the key `version` is missing".into()),
    }
}

/// Decode exactly `N` bytes of lower-case hex.
///
/// Upper case is refused, so that one key has one spelling in every file and
/// on the command line.
pub fn parse_lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    hex::decode(text).ok()?.try_into().ok()
}

/// Fixed-size bytes as lower-case hex.
mod lower_hex {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        let text = String::deserialize(d)?;
        super::parse_lower_hex(&text).ok_or_else(|| {
            serde::de::Error::custom(format!("expected {} lower-case hex digits", 2 * N))
        })
    }
}

#[cfg(test)]
mod tests;
