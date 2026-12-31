//! `metric-image-ssim` — a `SemanticEquivalent` metric (spec §7.5) for image
//! outputs: one minus the mean SSIM of the two decoded images.
//!
//! The component implements `entangle:integrity/metric@0.1.0`:
//! `compare(a, b) -> f64`. It runs only on the submitter, at tier 2, once per
//! replica pair. See `README.md` for the accepted inputs and the exact
//! definition.
//!
//! Layout: [`mod@decode`] turns PNG or JPEG bytes into samples and [`ssim`]
//! computes the distance. Neither uses wasm-only types, so both are exercised
//! with `cargo test` on the host target.
#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod decode;
pub mod ssim;

pub use decode::{decode, DecodeError, Image, MAX_INPUT_BYTES, MAX_PIXELS, MAX_SIDE};
pub use ssim::{distance, ssim_distance, WINDOW};

/// wasm entry point: generated bindings for the `metric-plugin` world plus the
/// export. Generated code needs `unsafe` (canonical ABI glue), allowed here
/// only.
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code, missing_docs)]
mod component {
    wit_bindgen::generate!({
        world: "metric-plugin",
        path: "../../crates/entangle-wit/wit-integrity",
    });

    struct ImageSsim;

    impl exports::entangle::integrity::metric::Guest for ImageSsim {
        fn compare(a: Vec<u8>, b: Vec<u8>) -> f64 {
            crate::ssim::distance(&a, &b)
        }
    }

    export!(ImageSsim);
}
