//! `metric-logprob-kl` — a `SemanticEquivalent` metric (spec §7.5) for LLM
//! outputs that carry per-token log probabilities: the symmetrised
//! Kullback-Leibler divergence, averaged over token positions.
//!
//! The component implements `entangle:integrity/metric@0.1.0`:
//! `compare(a, b) -> f64`. See `README.md` for the input format and the exact
//! definition. [`kl`] holds all of it and is tested natively.
#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod kl;

pub use kl::{distance, parse, Position, FLOOR, MAX_INPUT_BYTES};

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

    struct LogprobKl;

    impl exports::entangle::integrity::metric::Guest for LogprobKl {
        fn compare(a: Vec<u8>, b: Vec<u8>) -> f64 {
            crate::kl::distance(&a, &b)
        }
    }

    export!(LogprobKl);
}
