//! Load a [`ValidatedManifest`] from disk.

use std::path::Path;

use thiserror::Error;

use crate::schema::Manifest;
use crate::validate::{validate, ValidatedManifest, ValidationError};

/// Largest `entangle.toml` that [`load_manifest`] reads (1 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Errors that can occur while loading a manifest from disk.
#[derive(Debug, Error)]
pub enum LoadError {
    /// An I/O error occurred while reading the file.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    /// The file contents could not be parsed as TOML.
    #[error("toml parse: {0}")]
    Parse(#[from] toml::de::Error),

    /// The manifest parsed as TOML but failed semantic validation.
    #[error("validation: {0}")]
    Validation(#[from] ValidationError),
}

/// Read, parse, and validate the `entangle.toml` at `path`, including its
/// `[lifecycle]` and `[limits]` tables (see [`crate::lifecycle`] and
/// [`crate::limits`]).
///
/// This is the primary entry point for consuming a manifest file. The file must
/// be a regular file, not a symbolic link, of at most [`MAX_MANIFEST_BYTES`].
///
/// # Errors
/// Returns [`LoadError::Io`] if the file cannot be read or is refused,
/// [`LoadError::Parse`] if the TOML is malformed, or
/// [`LoadError::Validation`] if it fails semantic validation.
pub fn load_manifest(path: &Path) -> Result<ValidatedManifest, LoadError> {
    let bytes = entangle_fsutil::read_regular(path, MAX_MANIFEST_BYTES)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let raw: Manifest = toml::from_str(text)?;
    let validated = validate(raw)?;
    // `[lifecycle]` and `[limits]` are not part of the raw `Manifest`;
    // validate them from the same text, exactly as the kernel does at load
    // (`ENTANGLE-E0780`, `ENTANGLE-E0967`).
    crate::lifecycle::parse(text, validated.runtime)?;
    crate::limits::parse(text, validated.runtime)?;
    Ok(validated)
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // Test 9 — load_manifest round-trip via tempfile.
    #[test]
    fn load_manifest_valid_roundtrip() {
        use std::io::Write;

        // publisher must be exactly 32 lowercase hex chars (BLAKE3-16).
        // tier=3 (Networked), compute.cpu min_tier=Sandboxed(2) → valid.
        let toml_content = r#"
[plugin]
id = "aabbccddeeff00112233445566778899/hello-world@0.1.0"
version = "0.1.0"
tier = 3
runtime = "wasm"
description = "A basic test plugin"

[capabilities]
"compute.cpu" = {}

[build]
wit_world = "entangle:plugin/hello@0.1.0"
target = "wasm32-wasip2"
"#;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("entangle.toml");
        let mut f = std::fs::File::create(&path).expect("create file");
        f.write_all(toml_content.as_bytes()).expect("write");
        drop(f);

        let vm = load_manifest(&path).expect("should load and validate");
        // effective_tier = max(declared=Networked(3), implied=Sandboxed(2)) = Networked.
        use entangle_types::tier::Tier;
        assert_eq!(vm.effective_tier, Tier::Networked);
    }

    #[test]
    fn load_manifest_refuses_a_link_and_an_oversized_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("entangle.toml");
        std::fs::File::create(&path)
            .unwrap()
            .set_len(MAX_MANIFEST_BYTES + 1)
            .unwrap();
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        for (path, why) in [(&path, "larger than the limit"), (&link, "symbolic link")] {
            let err = load_manifest(path).expect_err(why);
            assert!(matches!(err, LoadError::Io(_)), "{err}");
            assert!(err.to_string().contains(why), "{err}");
        }
    }

    /// `[lifecycle]` and `[limits]` are validated too: a manifest the kernel
    /// would refuse (`ENTANGLE-E0780`, `ENTANGLE-E0967`) does not load here
    /// either.
    #[test]
    fn load_manifest_refuses_an_invalid_lifecycle_or_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("entangle.toml");
        let head = "[plugin]\nid = \"aabbccddeeff00112233445566778899/n@0.1.0\"\n\
                    version = \"0.1.0\"\ntier = 5\nruntime = \"native\"\n";
        std::fs::write(
            &path,
            format!("{head}\n[lifecycle]\nactivation = \"lazy\"\n"),
        )
        .unwrap();
        let err = load_manifest(&path).expect_err("native + lazy");
        assert!(err.to_string().contains("ENTANGLE-E0780"), "{err}");
        std::fs::write(&path, format!("{head}\n[limits]\nmax-processes = 0\n")).unwrap();
        let err = load_manifest(&path).expect_err("no processes at all");
        assert!(err.to_string().contains("ENTANGLE-E0967"), "{err}");
        std::fs::write(&path, head).unwrap();
        load_manifest(&path).expect("no [lifecycle]: the default");
    }
}
