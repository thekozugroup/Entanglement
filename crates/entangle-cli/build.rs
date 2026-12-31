//! Records the compiler's version for `entangle version`.
//!
//! The value depends on the compiler only, so two builds with the same
//! toolchain still give the same bytes.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let rustc = std::env::var_os("RUSTC").expect("cargo sets RUSTC");
    let out = Command::new(&rustc)
        .arg("--version")
        .output()
        .unwrap_or_else(|e| panic!("running {rustc:?} --version: {e}"));
    assert!(out.status.success(), "{rustc:?} --version: {}", out.status);
    let version = String::from_utf8(out.stdout).expect("rustc prints UTF-8");
    println!("cargo:rustc-env=ENTANGLE_RUSTC_VERSION={}", version.trim());
}
