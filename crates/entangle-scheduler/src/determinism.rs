//! Which functions a component may import and still run under a
//! `Deterministic` policy (spec §7.5).
//!
//! The list names what is permitted, so a function that is added later is
//! refused until somebody decides about it here. A component is judged by the
//! functions it imports, not by the interfaces it names: a component that
//! reads a file names `wasi:clocks/wall-clock`, but only for a type.
//!
//! On the list:
//!
//! * `wasi:io/*`, `wasi:cli/*`, `wasi:filesystem/*`. `wasi:cli/environment`
//!   and the arguments are empty on this host, and every component of the Rust
//!   standard library imports them.
//! * `wasi:random/insecure-seed`, because the kernel computes the seed from
//!   the input of the task ([`Kernel::invoke_once`]).
//! * `entangle:plugin/logging` and `entangle:plugin/stream`, and of
//!   `entangle:plugin/capability` the functions `fetch`, `release` and `drop`.
//!
//! Not on it, among others: clocks, random numbers, sockets, and
//! `entangle:plugin/host-info`, whose answer differs between nodes.
//!
//! A native plugin has no imports. For it only the manifest counts
//! ([`crate::submit::check_determinism`]).
//!
//! [`Kernel::invoke_once`]: entangle_runtime::Kernel::invoke_once

use entangle_runtime::Kernel;
use entangle_types::plugin_id::PluginId;
use entangle_types::task::IntegrityPolicy;

use crate::submit::SubmitError;

/// Packages and interfaces of which every function is permitted.
const PERMITTED: [&str; 6] = [
    "wasi:io/",
    "wasi:cli/",
    "wasi:filesystem/",
    "wasi:random/insecure-seed#",
    "entangle:plugin/logging#",
    "entangle:plugin/stream#",
];

/// Single permitted functions.
const PERMITTED_FUNCTIONS: [&str; 3] = [
    "entangle:plugin/capability#fetch",
    "entangle:plugin/capability#release",
    "entangle:plugin/capability#drop",
];

/// How many functions the refusal names.
const MAX_NAMED: usize = 8;

/// Those of `imports` ([`CompiledPlugin::imported_functions`]) whose results
/// can differ between two runs on the same input.
///
/// [`CompiledPlugin::imported_functions`]: entangle_host::CompiledPlugin::imported_functions
pub fn nondeterministic_imports(imports: &[String]) -> Vec<&str> {
    imports
        .iter()
        .map(String::as_str)
        .filter(|function| {
            !PERMITTED.iter().any(|p| function.starts_with(p))
                && !PERMITTED_FUNCTIONS.contains(function)
        })
        .collect()
}

/// Refuse a `Deterministic` policy for `plugin` when the component that
/// `kernel` has loaded for it imports a function whose results can differ.
///
/// Passes when `assumed` is set (the submitter vouches for the plugin), when
/// the plugin is not loaded here, and when the task asks for `component` and
/// another one is loaded: whoever runs that component checks it.
pub fn check_imports(
    kernel: &Kernel,
    plugin: &PluginId,
    policy: &IntegrityPolicy,
    component: Option<&[u8; 32]>,
    assumed: bool,
) -> Result<(), SubmitError> {
    if assumed || !matches!(policy, IntegrityPolicy::Deterministic { .. }) {
        return Ok(());
    }
    let Some(source) = kernel
        .resolve(plugin)
        .and_then(|loaded| kernel.loaded_source(&loaded))
    else {
        return Ok(());
    };
    if component.is_some_and(|asked| hex::encode(asked) != source.artifact_digest) {
        return Ok(());
    }
    let found = nondeterministic_imports(&source.imports);
    if found.is_empty() {
        return Ok(());
    }
    let mut functions = found[..found.len().min(MAX_NAMED)].join(", ");
    if found.len() > MAX_NAMED {
        functions.push_str(&format!(" and {} more", found.len() - MAX_NAMED));
    }
    Err(SubmitError::NondeterministicImports {
        plugin: plugin.to_string(),
        functions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(function: &str) -> bool {
        !nondeterministic_imports(&[function.to_owned()]).is_empty()
    }

    #[test]
    fn only_listed_functions_are_permitted() {
        for function in [
            "wasi:io/streams#[method]output-stream.blocking-write-and-flush",
            "wasi:cli/environment#get-environment",
            "wasi:cli/exit#exit",
            "wasi:filesystem/types#[method]descriptor.stat",
            "wasi:random/insecure-seed#insecure-seed",
            "entangle:plugin/logging#log",
            "entangle:plugin/stream#yield-chunk",
            "entangle:plugin/capability#fetch",
            "entangle:plugin/capability#release",
        ] {
            assert!(!refused(function), "{function}");
        }
        for function in [
            "wasi:clocks/wall-clock#now",
            "wasi:clocks/monotonic-clock#now",
            "wasi:random/random#get-random-bytes",
            "wasi:random/insecure#get-insecure-random-u64",
            "wasi:sockets/tcp#[method]tcp-socket.start-connect",
            "wasi:http/outgoing-handler#handle",
            "entangle:plugin/host-info#get",
            "entangle:plugin/capability#request",
            "entangle:plugin/mesh#call",
            "acme:other/thing#go",
            // Imported at the root of the component.
            "wasi",
            "now",
        ] {
            assert!(refused(function), "{function}");
        }
    }
}
