//! Where the runtime takes the trusted publisher keys from.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use entangle_signing::{Keyring, KeyringError, RevocationError, RevocationSet};
use parking_lot::RwLock;

/// The publisher keyring behind [`crate::Kernel`] and
/// [`crate::MetricRegistry`], without the keys that are revoked.
///
/// [`KeyringSource::file`] reads both files again for every decision, so a key
/// that `entangle keyring add` or `remove` or `entangle trust revoke` changed
/// counts from the next plugin or metric load on. A file that cannot be read
/// or parsed is an error, and the load is refused: it is never treated as
/// empty, and the content of an earlier read is not used instead.
///
/// A [`Keyring`] (or a shared `Arc<RwLock<Keyring>>`) converts into a source
/// that is held in memory, for tools with a fixed keyring and for tests.
#[derive(Clone, Debug)]
pub struct KeyringSource(Source);

#[derive(Clone, Debug)]
enum Source {
    Memory(Arc<RwLock<Keyring>>),
    File {
        keyring: Arc<Path>,
        revocations: Arc<Path>,
    },
}

impl KeyringSource {
    /// The keyring file at `keyring` and the set of revoked publishers at
    /// `revocations` ([`entangle_signing::revocation`]). A missing keyring
    /// trusts nobody, a missing set revokes nobody.
    pub fn file(keyring: impl Into<PathBuf>, revocations: impl Into<PathBuf>) -> Self {
        Self(Source::File {
            keyring: keyring.into().into(),
            revocations: revocations.into().into(),
        })
    }

    /// The keys trusted now. Reads the files (two short blocking reads) if the
    /// source has them. A failure is also logged: the caller that sees the
    /// error can be a remote client.
    pub fn load(&self) -> Result<Keyring, KeyringError> {
        match &self.0 {
            Source::Memory(keyring) => Ok(keyring.read().clone()),
            Source::File {
                keyring,
                revocations,
            } => RevocationSet::load(revocations)
                .map_err(KeyringError::from)
                .and_then(|revoked| Keyring::load(keyring, &revoked))
                .inspect_err(|e| {
                    tracing::error!(
                        path = %keyring.display(),
                        error = %e,
                        "publisher keyring unusable: no plugin or metric can be loaded until it is fixed"
                    );
                }),
        }
    }

    /// Every revocation record in the file. For a source in memory: only the
    /// keys that were applied to its keyring ([`Keyring::apply_revocations`]).
    pub(crate) fn revocations(&self) -> Result<Revocations, RevocationError> {
        match &self.0 {
            Source::Memory(keyring) => Ok(Revocations {
                revoked: keyring.read().revoked_keys().clone(),
                records: None,
            }),
            Source::File { revocations, .. } => {
                let set = RevocationSet::load(revocations)?;
                Ok(Revocations {
                    revoked: set.revoked_keys(),
                    records: Some(set),
                })
            }
        }
    }
}

/// What a [`KeyringSource`] says about revoked keys.
pub(crate) struct Revocations {
    /// Fingerprints of the revoked keys.
    pub(crate) revoked: BTreeSet<[u8; 16]>,
    /// All records, active and lifted, if the source is a file.
    records: Option<RevocationSet>,
}

impl Revocations {
    /// Whether nothing explains why `key`, revoked before, is not any more:
    /// a lift keeps the record, so the file was deleted or edited by hand.
    pub(crate) fn lost(&self, key: &[u8; 16]) -> bool {
        self.records.as_ref().is_some_and(|set| !set.is_known(key))
    }
}

impl From<Keyring> for KeyringSource {
    fn from(keyring: Keyring) -> Self {
        Arc::new(RwLock::new(keyring)).into()
    }
}

impl From<Arc<RwLock<Keyring>>> for KeyringSource {
    fn from(keyring: Arc<RwLock<Keyring>>) -> Self {
        Self(Source::Memory(keyring))
    }
}
