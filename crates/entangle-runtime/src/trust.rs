//! Where the runtime takes the trusted publisher keys from.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use entangle_signing::{Keyring, KeyringError};
use parking_lot::RwLock;

/// The publisher keyring behind [`crate::Kernel`] and
/// [`crate::MetricRegistry`].
///
/// [`KeyringSource::file`] reads the file again for every decision, so a key
/// that `entangle keyring add` or `remove` changed counts from the next plugin
/// or metric load on. A file that cannot be read or parsed is an error, and
/// the load is refused: it is never treated as an empty keyring, and the keys
/// of an earlier read are not used instead.
///
/// A [`Keyring`] (or a shared `Arc<RwLock<Keyring>>`) converts into a source
/// that is held in memory, for tools with a fixed keyring and for tests.
#[derive(Clone, Debug)]
pub struct KeyringSource(Source);

#[derive(Clone, Debug)]
enum Source {
    Memory(Arc<RwLock<Keyring>>),
    File(Arc<Path>),
}

impl KeyringSource {
    /// The keyring file at `path`. A missing file trusts nobody.
    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self(Source::File(path.into().into()))
    }

    /// The keys trusted now. Reads the file (a short blocking read) if the
    /// source is one. A failure is also logged: the caller that sees the error
    /// can be a remote client.
    pub fn load(&self) -> Result<Keyring, KeyringError> {
        match &self.0 {
            Source::Memory(keyring) => Ok(keyring.read().clone()),
            Source::File(path) => Keyring::load(path).inspect_err(|e| {
                tracing::error!(
                    path = %path.display(),
                    error = %e,
                    "publisher keyring unusable: no plugin or metric can be loaded until it is fixed"
                );
            }),
        }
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
