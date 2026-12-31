//! Naming a loaded plugin on the command line.
//!
//! `<publisher>/<name>@<version>` is the exact form (spec §9.3). The commands
//! that act on a loaded plugin also take it without the publisher, the version
//! or both, when exactly one loaded plugin matches. All of them go through this
//! module.

use std::str::FromStr;

use anyhow::{anyhow, bail};
use entangle_rpc::{Client as RpcClient, RpcError};
use entangle_types::plugin_id::{is_valid_name, PluginId};

/// A plugin as typed by the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PluginRef {
    /// `<publisher>/<name>@<version>`.
    Exact(PluginId),
    /// The same without the publisher, the version or both.
    Partial {
        publisher: Option<String>,
        name: String,
        version: Option<String>,
    },
}

/// Whether `spec` is meant as the exact form, which is not looked up.
fn is_exact(spec: &str) -> bool {
    spec.contains('/') && spec.contains('@')
}

impl FromStr for PluginRef {
    type Err = anyhow::Error;

    fn from_str(spec: &str) -> anyhow::Result<Self> {
        if is_exact(spec) {
            return PluginId::from_str(spec)
                .map(Self::Exact)
                .map_err(|e| anyhow!("invalid plugin id {spec:?}: {e}"));
        }
        let (rest, version) = match spec.split_once('@') {
            Some((rest, version)) => (rest, Some(version)),
            None => (spec, None),
        };
        let (publisher, name) = match rest.split_once('/') {
            Some((publisher, name)) => (Some(publisher), name),
            None => (None, rest),
        };
        let publisher_ok =
            publisher.is_none_or(|p| p.len() == 32 && p.bytes().all(|b| b.is_ascii_hexdigit()));
        if !publisher_ok || !is_valid_name(name) {
            bail!(
                "invalid plugin id {spec:?}: expected <publisher>/<name>@<version>, \
                 <publisher>/<name>, <name>@<version> or <name>"
            );
        }
        // Parsed under a stand-in publisher, for the check of the version and
        // the spelling the loaded ids have.
        let version = version
            .map(|v| PluginId::from_str(&format!("{:032}/{name}@{v}", 0)))
            .transpose()
            .map_err(|e| anyhow!("invalid plugin id {spec:?}: {e}"))?
            .map(|id| id.version.to_string());
        Ok(Self::Partial {
            publisher: publisher.map(str::to_ascii_lowercase),
            name: name.to_owned(),
            version,
        })
    }
}

impl PluginRef {
    /// The plugin's name.
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Exact(id) => &id.name,
            Self::Partial { name, .. } => name,
        }
    }

    /// Whether `id` is a plugin this reference names.
    pub(crate) fn matches(&self, id: &PluginId) -> bool {
        match self {
            Self::Exact(exact) => exact == id,
            Self::Partial {
                publisher,
                name,
                version,
            } => {
                *name == id.name
                    && publisher.as_ref().is_none_or(|p| *p == id.publisher)
                    && version
                        .as_ref()
                        .is_none_or(|v| *v == id.version.to_string())
            }
        }
    }
}

/// The full id that `spec` means among the `loaded` plugin ids.
///
/// An exact id is returned as typed, loaded or not: whoever runs the command
/// answers for it (a version replaced by a hot reload still has an answer).
pub(crate) fn resolve(spec: &str, loaded: &[String]) -> anyhow::Result<String> {
    if is_exact(spec) {
        return Ok(spec.to_owned());
    }
    let wanted: PluginRef = spec.parse()?;
    let found: Vec<&str> = loaded
        .iter()
        .filter(|id| PluginId::from_str(id).is_ok_and(|id| wanted.matches(&id)))
        .map(String::as_str)
        .collect();
    match found[..] {
        [id] => Ok(id.to_owned()),
        [] => bail!(
            "ENTANGLE-E0762: no loaded plugin is called {spec:?}; `entangle plugins list` \
             shows the loaded ones"
        ),
        _ => bail!(
            "ENTANGLE-E0763: {spec:?} matches {} loaded plugins; name one in full:\n  {}",
            found.len(),
            found.join("\n  ")
        ),
    }
}

/// [`resolve`] against the running daemon's plugins, which are only listed
/// when `spec` is not the exact form. With no daemon, `spec` comes back unchanged, so
/// that the command reports that (or takes its `--allow-local` path).
pub(crate) async fn resolve_on_daemon(client: &RpcClient, spec: &str) -> anyhow::Result<String> {
    if is_exact(spec) {
        return Ok(spec.to_owned());
    }
    match client.plugins_list().await {
        Ok(r) => resolve(spec, &r.plugins),
        Err(RpcError::DaemonNotRunning(_)) => Ok(spec.to_owned()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0123456789abcdef0123456789abcdef";
    const B: &str = "fedcba9876543210fedcba9876543210";

    fn loaded() -> Vec<String> {
        vec![
            format!("{A}/hello@0.1.0"),
            format!("{B}/hello@2.0.0"),
            format!("{A}/compress@1.0.0"),
        ]
    }

    #[test]
    fn a_name_or_publisher_and_name_find_the_one_match() {
        let l = loaded();
        assert_eq!(resolve("compress", &l).unwrap(), l[2]);
        assert_eq!(resolve(&format!("{B}/hello"), &l).unwrap(), l[1]);
        let upper = format!("{}/hello", B.to_ascii_uppercase());
        assert_eq!(resolve(&upper, &l).unwrap(), l[1]);
    }

    #[test]
    fn a_name_and_version_find_the_one_match() {
        let l = loaded();
        assert_eq!(resolve("hello@2.0.0", &l).unwrap(), l[1]);
        assert_eq!(resolve("compress@1.0.0", &l).unwrap(), l[2]);
        let err = resolve("hello@9.9.9", &l).unwrap_err().to_string();
        assert!(err.contains("ENTANGLE-E0762"), "{err}");
        let twice = vec![format!("{A}/hello@0.1.0"), format!("{B}/hello@0.1.0")];
        let err = resolve("hello@0.1.0", &twice).unwrap_err().to_string();
        assert!(err.contains("ENTANGLE-E0763"), "{err}");
    }

    #[test]
    fn an_exact_id_is_not_looked_up() {
        let exact = format!("{A}/absent@9.9.9");
        assert_eq!(resolve(&exact, &loaded()).unwrap(), exact);
    }

    #[test]
    fn several_matches_are_listed_and_none_is_an_error() {
        let l = loaded();
        let err = resolve("hello", &l).unwrap_err().to_string();
        assert!(err.contains("ENTANGLE-E0763"), "{err}");
        assert!(err.contains(&l[0]) && err.contains(&l[1]), "{err}");
        assert!(!err.contains("compress"), "{err}");
        for absent in ["absent", &format!("{B}/compress")] {
            let err = resolve(absent, &l).unwrap_err().to_string();
            assert!(err.contains("ENTANGLE-E0762"), "{err}");
        }
    }

    #[test]
    fn a_malformed_reference_is_not_reported_as_not_loaded() {
        for bad in ["", "Hello", "abc/hello", "a/b/c", "hello@one", "@0.1.0"] {
            let err = resolve(bad, &loaded()).unwrap_err().to_string();
            assert!(err.starts_with("invalid plugin id"), "{bad:?}: {err}");
        }
    }
}
