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

use entangle_runtime::{Kernel, PluginSource, RuntimeError};
use entangle_types::plugin_id::PluginId;
use entangle_types::task::IntegrityPolicy;

use crate::submit::{check_declaration, SubmitError};
use crate::wire::RemoteErrorCode;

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

/// What `kernel` has loaded for `plugin`, if a task that names `component` can
/// be judged by it. `None` when the plugin is not loaded here, and when
/// another component is: whoever runs the named one checks it.
pub(crate) fn judged_here(
    kernel: &Kernel,
    plugin: &PluginId,
    component: Option<&[u8; 32]>,
) -> Option<PluginSource> {
    let source = kernel.loaded_source(&kernel.resolve(plugin)?)?;
    let other = component.is_some_and(|asked| source.component().as_ref() != Some(asked));
    (!other).then_some(source)
}

/// Why the node that was about to run a task does not run it.
#[derive(Debug)]
pub(crate) enum NotRun {
    /// It has not loaded what the task asks for.
    Kernel(Box<RuntimeError>),
    /// Two runs of what it has loaded may differ.
    Policy(SubmitError),
}

impl NotRun {
    /// What a worker answers.
    pub fn code(&self) -> RemoteErrorCode {
        match self {
            Self::Kernel(e) => match **e {
                RuntimeError::ComponentMismatch { .. } => RemoteErrorCode::ComponentMismatch,
                _ => RemoteErrorCode::PluginNotLoaded,
            },
            Self::Policy(_) => RemoteErrorCode::Nondeterministic,
        }
    }
}

impl std::fmt::Display for NotRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kernel(e) => e.fmt(f),
            Self::Policy(e) => e.fmt(f),
        }
    }
}

/// The checks of the node that runs a task, made directly before the run, and
/// the component to run.
///
/// Under `Deterministic` this is always `Some`: the component that was judged.
/// The kernel compares it with what it runs, so a plugin that is loaded or
/// replaced after the check does not run unchecked. For the same reason a
/// plugin that is not loaded is an error here and does not pass, as it does in
/// [`check_imports`]. For every other policy it is `component`.
pub(crate) fn component_to_run(
    kernel: &Kernel,
    plugin: &PluginId,
    policy: &IntegrityPolicy,
    component: Option<[u8; 32]>,
    assumed: bool,
) -> Result<Option<[u8; 32]>, NotRun> {
    if !matches!(policy, IntegrityPolicy::Deterministic { .. }) {
        return Ok(component);
    }
    let Some(source) = judged_here(kernel, plugin, component.as_ref()) else {
        let refusal = match component {
            Some(expected) if kernel.resolve(plugin).is_some() => RuntimeError::ComponentMismatch {
                plugin: plugin.clone(),
                expected,
            },
            _ => RuntimeError::NotLoaded(plugin.clone()),
        };
        return Err(NotRun::Kernel(Box::new(refusal)));
    };
    check_declaration(plugin, &source).map_err(NotRun::Policy)?;
    if !assumed {
        check_source_imports(plugin, &source).map_err(NotRun::Policy)?;
    }
    // A digest that cannot be read is no component, so the kernel refuses it.
    Ok(Some(source.component().unwrap_or([0xFF; 32])))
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
    match judged_here(kernel, plugin, component) {
        Some(source) => check_source_imports(plugin, &source),
        None => Ok(()),
    }
}

/// [`check_imports`] for what was loaded as `source`.
fn check_source_imports(plugin: &PluginId, source: &PluginSource) -> Result<(), SubmitError> {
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
    use crate::test_support::{digest, Publisher, HELLO, STRESS};

    /// Whoever runs a `Deterministic` task gets the component that was
    /// checked, and an error when there is nothing to check.
    #[tokio::test]
    async fn a_run_is_bound_to_the_component_that_was_checked() {
        let publisher = Publisher::new();
        let kernel = publisher.kernel();
        let id = publisher.id();
        let strict = IntegrityPolicy::Deterministic { replicas: 1 };
        let run = |policy: &IntegrityPolicy, component, assumed| {
            component_to_run(&kernel, &id, policy, component, assumed)
                .map_err(|refusal| (refusal.code(), refusal.to_string()))
        };

        let (code, _) = run(&strict, None, false).unwrap_err();
        assert_eq!(code, RemoteErrorCode::PluginNotLoaded);
        // The kernel answers for every other policy.
        assert_eq!(run(&IntegrityPolicy::None, None, false), Ok(None));

        publisher.load(&kernel, HELLO, "").await;
        assert_eq!(run(&strict, None, false), Ok(Some(digest(HELLO))));
        assert_eq!(run(&strict, None, true), Ok(Some(digest(HELLO))));
        let (code, why) = run(&strict, Some([7; 32]), false).unwrap_err();
        assert_eq!(code, RemoteErrorCode::ComponentMismatch);
        assert!(why.starts_with("ENTANGLE-E0214"), "{why}");

        kernel.unload(&id).await.expect("unloads");
        publisher.load(&kernel, STRESS, "").await;
        let (code, why) = run(&strict, None, false).unwrap_err();
        assert_eq!(code, RemoteErrorCode::Nondeterministic);
        assert!(why.starts_with("ENTANGLE-E0220"), "{why}");
        assert_eq!(run(&strict, None, true), Ok(Some(digest(STRESS))));
        assert_eq!(run(&IntegrityPolicy::None, None, false), Ok(None));
    }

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
