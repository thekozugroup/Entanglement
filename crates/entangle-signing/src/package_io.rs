//! Size and type limits for the files of a plugin package directory.
//!
//! A package directory comes from somebody else, and its files are read before
//! any signature is checked. [`read_package_file`] therefore bounds what one
//! file can cost: at most the given number of bytes, only a regular file, and
//! no wait on a FIFO or device. The package builder, the runtime loader and
//! the metric loader use the same limits.

use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

/// Largest `entangle.toml` (1 MiB). The same value as
/// `entangle_manifest::loader::MAX_MANIFEST_BYTES`.
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Largest signature bundle, `plugin.wasm.sig` or `plugin.bin.sig` (64 KiB).
pub const MAX_SIGNATURE_BYTES: u64 = 64 * 1024;
/// Largest WebAssembly component, `plugin.wasm` (256 MiB).
pub const MAX_COMPONENT_BYTES: u64 = 256 * 1024 * 1024;
/// Largest native executable, `plugin.bin` (1 GiB). Larger than the limit for
/// a component, because a native plugin links its libraries and models in.
pub const MAX_NATIVE_BYTES: u64 = 1024 * 1024 * 1024;
/// Largest `provenance.json` (1 MiB).
pub const MAX_PROVENANCE_BYTES: u64 = 1024 * 1024;
/// Largest cosign bundle, `<signature file>.sigstore` (1 MiB). A bundle with
/// its certificate and transparency log proof is a few tens of KiB.
pub const MAX_COSIGN_BUNDLE_BYTES: u64 = 1024 * 1024;

/// Why a package file was not read.
#[derive(Debug, Error)]
pub enum PackageFileError {
    /// The operating system could not open or read the file.
    #[error("cannot read {}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// What failed.
        source: io::Error,
    },
    /// The file is a symbolic link, is not a regular file, or is larger than
    /// its limit.
    #[error("ENTANGLE-E0440: package file refused: {0}")]
    Refused(String),
    /// The signature bundle is not a TOML signature bundle.
    #[error("ENTANGLE-E0441: the signature bundle {} is not valid: {reason:?}", path.display())]
    MalformedSignature {
        /// The signature bundle file.
        path: PathBuf,
        /// What the parser found.
        reason: String,
    },
}

/// Read the package file at `path`, at most `max_len` bytes.
///
/// A symbolic link at `path` itself is refused; the package directory may be
/// reached through one. The read blocks: async callers use `spawn_blocking`.
pub fn read_package_file(path: &Path, max_len: u64) -> Result<Vec<u8>, PackageFileError> {
    entangle_fsutil::read_regular(path, max_len).map_err(|e| {
        // The reader's own refusals; they name the file.
        if e.kind() == io::ErrorKind::InvalidData {
            PackageFileError::Refused(e.to_string())
        } else {
            PackageFileError::Io {
                path: path.to_path_buf(),
                source: e,
            }
        }
    })
}

/// [`read_package_file`] for a file that a package need not have: `None` when
/// there is no file at `path`. A file that is refused is an error, not `None`.
pub fn read_optional_package_file(
    path: &Path,
    max_len: u64,
) -> Result<Option<Vec<u8>>, PackageFileError> {
    match read_package_file(path, max_len) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(PackageFileError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_regular_file_within_the_limit_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("entangle.toml");
        std::fs::write(&file, "12345678").unwrap();
        assert_eq!(read_package_file(&file, 8).unwrap(), b"12345678");

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        for (path, max, why) in [
            (file.as_path(), 7, "limit of 7 bytes"),
            (&link, 8, "symbolic link"),
            (dir.path(), 8, "not a regular file"),
        ] {
            let err = read_package_file(path, max).unwrap_err();
            assert!(matches!(err, PackageFileError::Refused(_)), "{err}");
            let text = err.to_string();
            assert!(
                text.contains("ENTANGLE-E0440") && text.contains(why),
                "{text}"
            );
            assert!(read_optional_package_file(path, max).is_err());
        }

        let missing = dir.path().join("missing");
        let err = read_package_file(&missing, 8).unwrap_err();
        assert!(
            matches!(&err, PackageFileError::Io { source, .. }
                if source.kind() == io::ErrorKind::NotFound),
            "{err}"
        );
        assert!(err.to_string().contains("missing"), "{err}");
        assert!(read_optional_package_file(&missing, 8).unwrap().is_none());
        assert_eq!(
            read_optional_package_file(&file, 8).unwrap().unwrap(),
            b"12345678"
        );
    }
}
