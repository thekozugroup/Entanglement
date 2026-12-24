//! On-disk plugin package loader.

use std::path::{Path, PathBuf};

use entangle_signing::package_io::{
    read_optional_package_file, read_package_file, PackageFileError, MAX_COMPONENT_BYTES,
    MAX_COSIGN_BUNDLE_BYTES, MAX_MANIFEST_BYTES, MAX_NATIVE_BYTES, MAX_SIGNATURE_BYTES,
};
use entangle_signing::SignatureBundle;

/// Artifact file name of a WebAssembly plugin.
pub const WASM_ARTIFACT: &str = "plugin.wasm";
/// Artifact file name of a native (tier 4–5) plugin.
pub const NATIVE_ARTIFACT: &str = "plugin.bin";

/// An on-disk plugin "package": the bytes + manifest + signature bundle.
///
/// Expected layout:
/// ```text
/// <dir>/entangle.toml                        — manifest
/// <dir>/plugin.wasm     | <dir>/plugin.bin   — wasm component | native executable
/// <dir>/plugin.wasm.sig | <dir>/plugin.bin.sig — TOML signature bundle
/// <signature bundle>.sigstore                — cosign bundle over that file (optional)
/// ```
/// `plugin.wasm` wins when both artifacts exist. The file name is only a
/// convention: the kernel checks the artifact's *bytes* against the
/// manifest's declared runtime (ATC-MAN-3), so renaming a native executable
/// to `plugin.wasm` does not get it run as wasm, or the reverse.
pub struct PluginPackage {
    /// The package directory.
    pub dir: PathBuf,
    /// Path to the `entangle.toml` manifest.
    pub manifest_path: PathBuf,
    /// Path to the compiled artifact.
    pub artifact_path: PathBuf,
    /// Path to the signature bundle file.
    pub signature_path: PathBuf,
    /// Path of the cosign bundle over the signature bundle file. Most
    /// packages have none.
    pub cosign_path: PathBuf,
    /// Raw bytes of the artifact.
    pub bytes: Vec<u8>,
    /// Raw bytes of the manifest (`entangle.toml`).
    ///
    /// Read once so that the exact bytes covered by the signature bundle's
    /// manifest hash are the same bytes the kernel parses — no window for the
    /// file to change between hashing and parsing.
    pub manifest_bytes: Vec<u8>,
}

impl PluginPackage {
    /// Load a package from a directory using the conventional file layout.
    ///
    /// Reads the artifact and `entangle.toml` into memory; the signature
    /// path is stored for later loading by the kernel. Each file
    /// must be a regular file (a symbolic link is refused) within its limit,
    /// see [`entangle_signing::package_io`]. The read blocks: async callers
    /// use `spawn_blocking`.
    pub fn from_directory(dir: &Path) -> Result<Self, PackageFileError> {
        let manifest_path = dir.join("entangle.toml");
        // Not `exists()`, which follows a link: a link is an artifact here,
        // and the read refuses it.
        let present = |name: &str| std::fs::symlink_metadata(dir.join(name)).is_ok();
        let (artifact_name, max_artifact) = if present(WASM_ARTIFACT) {
            (WASM_ARTIFACT, MAX_COMPONENT_BYTES)
        } else if present(NATIVE_ARTIFACT) {
            (NATIVE_ARTIFACT, MAX_NATIVE_BYTES)
        } else {
            return Err(PackageFileError::Io {
                path: dir.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "no plugin artifact: expected {WASM_ARTIFACT} (wasm) or \
                         {NATIVE_ARTIFACT} (native)"
                    ),
                ),
            });
        };
        let artifact_path = dir.join(artifact_name);
        let signature_path = dir.join(format!("{artifact_name}.sig"));
        let manifest_bytes = read_package_file(&manifest_path, MAX_MANIFEST_BYTES)?;
        let bytes = read_package_file(&artifact_path, max_artifact)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            manifest_path,
            artifact_path,
            cosign_path: entangle_signing::cosign::bundle_path(&signature_path),
            signature_path,
            bytes,
            manifest_bytes,
        })
    }
}

/// Read and parse the signature bundle at `path`
/// ([`PluginPackage::signature_path`]), with the same rules as
/// [`PluginPackage::from_directory`]. Also returns the bytes of the file: they
/// are what a cosign signature covers.
pub(crate) fn read_signature(path: &Path) -> Result<(Vec<u8>, SignatureBundle), PackageFileError> {
    let bytes = read_package_file(path, MAX_SIGNATURE_BYTES)?;
    let malformed = |reason: String| PackageFileError::MalformedSignature {
        path: path.to_path_buf(),
        reason,
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| malformed("not UTF-8 text".into()))?;
    let bundle = toml::from_str(text).map_err(|e| malformed(e.message().to_owned()))?;
    Ok((bytes, bundle))
}

/// Read the cosign bundle at `path` ([`PluginPackage::cosign_path`]) with the
/// same rules, `None` when the package has none.
pub(crate) fn read_cosign_bundle(path: &Path) -> Result<Option<Vec<u8>>, PackageFileError> {
    read_optional_package_file(path, MAX_COSIGN_BUNDLE_BYTES)
}

// `load_manifest` and the loader must accept the same files.
const _: () = assert!(MAX_MANIFEST_BYTES == entangle_manifest::loader::MAX_MANIFEST_BYTES);
