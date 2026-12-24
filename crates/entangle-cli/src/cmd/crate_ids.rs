//! Crate identities that do not depend on where the source is checked out.
//!
//! cargo passes rustc `-C metadata=<hash>` for every crate. rustc mixes the
//! hash into symbol names and into the order in which it emits items, so it
//! reaches the finished artifact. cargo computes it from the package's source
//! id, and for a path dependency outside the project's workspace that is the
//! absolute path of the dependency: a plugin built against an SDK checkout in
//! another directory is then a different component. cargo also mixes in the
//! hashes of the dependencies, and for build scripts and proc macros the
//! host triple, so the difference reaches the crates that depend on them.
//!
//! The package build therefore runs rustc through this module. The `entangle`
//! executable is cargo's `RUSTC_WRAPPER`; it replaces the value of
//! `-C metadata` by a hash of the package name and version, the crate name,
//! the crate types, the target and the features ([`stable_id`]) and then runs
//! rustc. Everything else of the command line is passed on unchanged, and so
//! is a command line without `-C metadata` (cargo's and build scripts'
//! questions to the compiler).
//!
//! The same hash is in the name of a package's `OUT_DIR`, and so in the panic
//! locations of code that its build script generates. That directory is
//! remapped to one named after the package ([`remap_out_dir`]).
//!
//! The scheme has a name ([`SCHEME`]) that `provenance.json` records. A
//! change to what [`stable_id`] hashes or [`remap_out_dir`] writes needs a new
//! name.
//!
//! # Not covered
//! Within one build a package name and version identify one package, unless
//! `Cargo.lock` lists the same name and version from two sources. cargo's own
//! value is kept for those packages ([`ambiguous_packages`]). A crate that
//! stores the text of `env!("OUT_DIR")` or `env!("CARGO_MANIFEST_DIR")` stores
//! the path itself; rustc remaps only the paths that it writes on its own.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::Command;

use sha2::{Digest as _, Sha256};

/// Name of the scheme implemented by [`stable_id`], as recorded in
/// `provenance.json`.
pub const SCHEME: &str = "entangle-crate-ids-1";

/// Set (to the scheme name) for the cargo process of a package build: tells
/// the `entangle` executable that cargo runs it as a rustc wrapper.
const SCHEME_VAR: &str = "ENTANGLE_RUSTC_CRATE_IDS";

/// The packages of [`ambiguous_packages`], `name@version` separated by `,`.
const KEEP_VAR: &str = "ENTANGLE_RUSTC_CRATE_IDS_KEEP";

/// Make the cargo process `cmd` compile with [`SCHEME`]. `lockfile` is the
/// text of the project's `Cargo.lock`.
pub fn use_stable_ids(cmd: &mut Command, lockfile: &str) -> std::io::Result<()> {
    cmd.env("RUSTC_WRAPPER", std::env::current_exe()?)
        .env(SCHEME_VAR, SCHEME)
        .env(
            KEEP_VAR,
            ambiguous_packages(lockfile)
                .into_iter()
                .collect::<Vec<_>>()
                .join(","),
        );
    Ok(())
}

/// Every `name@version` that `lockfile` lists more than once.
fn ambiguous_packages(lockfile: &str) -> BTreeSet<String> {
    let doc: toml::Table = toml::from_str(lockfile).unwrap_or_default();
    let mut seen = BTreeSet::new();
    let mut twice = BTreeSet::new();
    for p in doc
        .get("package")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
    {
        let field = |k: &str| p.get(k).and_then(|v| v.as_str()).unwrap_or_default();
        let id = format!("{}@{}", field("name"), field("version"));
        if !seen.insert(id.clone()) {
            twice.insert(id);
        }
    }
    twice
}

/// When cargo started this process as the rustc wrapper of a package build,
/// run the compiler and return its exit code. `None` otherwise: the process
/// is an ordinary `entangle` command.
///
/// Call this before anything else in `main`.
pub fn run_as_rustc_wrapper() -> Option<i32> {
    let scheme = std::env::var_os(SCHEME_VAR)?;
    let mut args = std::env::args_os().skip(1);
    let rustc = args.next()?;
    // The variable is inherited by everything cargo starts. A build script
    // that runs `entangle <subcommand>` gets the ordinary command.
    let is_program = rustc.to_string_lossy().contains(['/', '\\'])
        || Path::new(&rustc).file_stem() == Some(OsStr::new("rustc"))
        || Some(&rustc) == std::env::var_os("RUSTC").as_ref();
    if !is_program {
        return None;
    }
    if scheme != SCHEME {
        eprintln!(
            "error: ENTANGLE-E0972: {SCHEME_VAR}={} is not a crate identity scheme of this \
             `entangle` (it has {SCHEME})",
            scheme.to_string_lossy()
        );
        return Some(1);
    }
    let var = |k: &str| std::env::var(k).ok();
    let mut args: Vec<OsString> = args.collect();
    if let (Some(name), Some(version)) = (var("CARGO_PKG_NAME"), var("CARGO_PKG_VERSION")) {
        let id = format!("{name}@{version}");
        if args.iter().any(|a| a.as_encoded_bytes().starts_with(b"@")) {
            eprintln!(
                "error: ENTANGLE-E0972: cargo passed the compiler arguments of {id} in a file \
                 (the command line is too long); its crate identity cannot be set"
            );
            return Some(1);
        }
        if let Some(at) = metadata_position(&args) {
            let keep = var(KEEP_VAR).unwrap_or_default();
            if !keep.split(',').any(|k| k == id) {
                args[at] = format!("metadata={}", stable_id(&args, &name, &version)).into();
            }
            if let Some(out_dir) = std::env::var_os("OUT_DIR") {
                args.push(remap_out_dir(&out_dir, &name, &version));
            }
        }
    }
    let mut cmd = Command::new(&rustc);
    cmd.args(args);
    let failed = |e: std::io::Error| {
        eprintln!(
            "error: ENTANGLE-E0972: cannot run the compiler {}: {e}",
            rustc.to_string_lossy()
        );
        1
    };
    // Replace this process where that is possible, so that signals and
    // cargo's job server reach rustc directly.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        Some(failed(cmd.exec()))
    }
    #[cfg(not(unix))]
    Some(match cmd.status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => failed(e),
    })
}

/// Where the value of cargo's `-C metadata=…` is in a rustc command line.
/// Only the first one is cargo's; one in the user's `RUSTFLAGS` comes later
/// and is kept (it is recorded with the flags).
fn metadata_position(args: &[OsString]) -> Option<usize> {
    args.windows(2)
        .position(|w| {
            w[0] == "-C"
                && w[1]
                    .to_str()
                    .is_some_and(|value| value.starts_with("metadata="))
        })
        .map(|at| at + 1)
}

/// The rustc flag that gives a package's generated source files a path
/// without cargo's hash. rustc uses the last matching prefix, so this goes
/// after the flags of the build.
fn remap_out_dir(out_dir: &OsStr, name: &str, version: &str) -> OsString {
    let mut flag = OsString::from("--remap-path-prefix=");
    flag.push(out_dir);
    flag.push(format!("=/entangle/target/build/{name}-{version}/out"));
    flag
}

/// The identity of the crate that `args` compiles: 16 hex digits, as long as
/// cargo's own value.
fn stable_id(args: &[OsString], name: &str, version: &str) -> String {
    // Each kind of field in its own list, sorted: cargo may order the
    // arguments differently in another release.
    let mut fields = BTreeSet::new();
    for w in args.windows(2) {
        let value = w[1].to_string_lossy();
        match w[0].to_str() {
            Some("--crate-name") => fields.insert(("crate-name", value.into_owned())),
            Some("--crate-type") => fields.insert(("crate-type", value.into_owned())),
            // A custom target is given as the path of its JSON file.
            Some("--target") => fields.insert((
                "target",
                Path::new(value.as_ref())
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
            )),
            Some("--cfg") if value.starts_with("feature=") => {
                fields.insert(("cfg", value.into_owned()))
            }
            _ => continue,
        };
    }
    let mut h = Sha256::new();
    let mut add = |s: &str| {
        h.update((s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    };
    for s in [SCHEME, name, version] {
        add(s);
    }
    for (kind, value) in &fields {
        add(kind);
        add(value);
    }
    hex::encode(&h.finalize()[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn id_of(list: &[&str], name: &str, version: &str) -> String {
        stable_id(&args(list), name, version)
    }

    const BASE: &[&str] = &[
        "--crate-name",
        "sdk",
        "/any/where/src/lib.rs",
        "--crate-type",
        "rlib",
        "--cfg",
        "feature=\"a\"",
        "-C",
        "metadata=0011223344556677",
        "-C",
        "extra-filename=-8899",
        "--target",
        "wasm32-wasip2",
    ];

    #[test]
    fn the_identity_ignores_paths_and_cargos_own_value() {
        let id = id_of(BASE, "sdk", "0.1.0");
        assert_eq!(id.len(), 16);
        assert_ne!(id, "0011223344556677");
        let mut moved = BASE.to_vec();
        moved[2] = "/some/other/place/src/lib.rs";
        moved[8] = "metadata=ffffffffffffffff";
        moved[10] = "extra-filename=-7777";
        assert_eq!(id_of(&moved, "sdk", "0.1.0"), id);
        // Fixed: changing it silently would break the verification of every
        // package that records this scheme.
        assert_eq!(id, "4874933277269d53");
    }

    #[test]
    fn crates_that_can_meet_in_one_build_have_different_identities() {
        let mut ids = BTreeSet::new();
        ids.insert(id_of(BASE, "sdk", "0.1.0"));
        ids.insert(id_of(BASE, "sdk", "0.2.0"));
        ids.insert(id_of(BASE, "other", "0.1.0"));
        for (at, value) in [
            (1, "sdk_macros"),
            (4, "proc-macro"),
            (6, "feature=\"b\""),
            (12, "x86_64-unknown-linux-gnu"),
        ] {
            let mut a = BASE.to_vec();
            a[at] = value;
            ids.insert(id_of(&a, "sdk", "0.1.0"));
        }
        // A host crate has no --target at all.
        ids.insert(id_of(&BASE[..11], "sdk", "0.1.0"));
        assert_eq!(ids.len(), 8);
    }

    #[test]
    fn only_cargos_metadata_argument_is_found() {
        let mut a = args(BASE);
        a.extend(args(&["-C", "metadata=from-rustflags"]));
        assert_eq!(metadata_position(&a), Some(8));
        // A question to the compiler has none and is passed on as it is.
        let probe = args(&["-", "--crate-name", "___", "--print=cfg"]);
        assert_eq!(metadata_position(&probe), None);
    }

    #[test]
    fn the_out_dir_is_remapped_without_cargos_hash() {
        assert_eq!(
            remap_out_dir(OsStr::new("/t/build/sdk-0a1b/out"), "sdk", "0.1.0"),
            "--remap-path-prefix=/t/build/sdk-0a1b/out=/entangle/target/build/sdk-0.1.0/out"
        );
    }

    #[test]
    fn packages_listed_twice_in_the_lockfile_are_ambiguous() {
        let lock = "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n\n\
                    [[package]]\nname = \"a\"\nversion = \"1.0.0\"\n\
                    source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
                    [[package]]\nname = \"a\"\nversion = \"2.0.0\"\n\n\
                    [[package]]\nname = \"b\"\nversion = \"1.0.0\"\n";
        assert_eq!(
            ambiguous_packages(lock).into_iter().collect::<Vec<_>>(),
            ["a@1.0.0"]
        );
        assert!(ambiguous_packages("not toml [").is_empty());
    }
}
