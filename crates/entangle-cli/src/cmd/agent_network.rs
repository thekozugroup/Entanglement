//! The network of an agent session (spec §8.3): the gateway, the API hosts of
//! the agent, the hosts that the user allowed, and nothing else.
//!
//! The list comes from the adapter, from `[agent] allow_hosts` in the user's
//! own `config.toml` and from `--allow-host`; never from a file of the
//! project. The proxy that enforces it is `entangle_sandbox::egress`.

use std::time::Duration;

use anyhow::{Context as _, Result};
use entangle_agent_host::adapters::Adapter;
use entangle_bin::config::AgentSection;
use entangle_sandbox::egress::{
    EgressHost, EgressLimits, EgressOptions, EgressScope, Refusals, UpstreamProxy,
};

/// How long a name keeps the addresses it was resolved to. A session lasts for
/// hours, and the addresses of a service change.
const PIN_TTL: Duration = Duration::from_secs(5 * 60);

/// `--net`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Net {
    /// The gateway, the agent's API hosts, `[agent] allow_hosts` and
    /// `--allow-host`.
    #[default]
    Allowlist,
    /// Every host this machine reaches.
    Open,
}

/// The proxy of a session, without the port of its gateway, which is not
/// known yet. Checks every entry and the user's own proxy, so that a mistake
/// is reported before anything is started.
pub(crate) fn options(adapter: &dyn Adapter, flags: &[String]) -> Result<EgressOptions> {
    let path = crate::config::config_path();
    let configured = crate::config::load(&path)
        .with_context(|| format!("reading [agent] allow_hosts from {}", path.display()))?
        .agent
        .allow_hosts;
    let (upstream, ignored) = UpstreamProxy::from_env(|name| std::env::var(name).ok())
        .map_err(|e| anyhow::anyhow!("{e}. Pass --net open to let the agent use it itself"))?;
    if !ignored.is_empty() {
        let entries: Vec<String> = ignored.iter().map(ToString::to_string).collect();
        eprintln!(
            "warning: no_proxy: these entries have no effect, only names and single addresses \
             are understood: {}",
            entries.join(", ")
        );
    }
    let scope = scope(adapter, &configured, flags)?;
    let mut options = EgressOptions::new(adapter.name(), scope);
    options.upstream = upstream;
    options.limits = EgressLimits::agent();
    options.pin_ttl = Some(PIN_TTL);
    Ok(options)
}

/// Whether `agent run` would accept the hosts in `[agent]`.
pub(crate) fn check(config: &AgentSection) -> Result<()> {
    user_hosts(&config.allow_hosts, CONFIGURED).map(drop)
}

/// The name of the setting in messages.
const CONFIGURED: &str = "[agent] allow_hosts";

/// The entries that the user wrote at `place`.
fn user_hosts(entries: &[String], place: &str) -> Result<Vec<EgressHost>> {
    entries
        .iter()
        .map(|entry| EgressHost::for_user(entry).map_err(|e| anyhow::anyhow!("{place}: {e}")))
        .collect()
}

fn scope(adapter: &dyn Adapter, configured: &[String], flags: &[String]) -> Result<EgressScope> {
    let mut hosts = Vec::new();
    for host in adapter.api_hosts() {
        hosts.push(EgressHost::public(host.parse()?));
    }
    hosts.extend(user_hosts(configured, CONFIGURED)?);
    hosts.extend(user_hosts(flags, "--allow-host")?);
    Ok(EgressScope { lan: false, hosts })
}

/// The allowed hosts, for the report at the start of a session.
pub(crate) fn describe(scope: &EgressScope) -> String {
    let mut hosts: Vec<String> = scope.hosts.iter().map(|h| h.host.to_string()).collect();
    hosts.dedup();
    format!(
        "network: the gateway and {}. --allow-host <host[:port]> adds a host for this session, \
         `[agent] allow_hosts` in config.toml for every one; --net open removes the limit",
        hosts.join(", ")
    )
}

/// What was refused in a session, for its end. `None` when nothing was.
pub(crate) fn summary(refusals: &Refusals) -> Option<String> {
    let count = refusals.entries.len();
    if count == 0 {
        return None;
    }
    let mut out = format!(
        "network: {count} destination{} refused in this session",
        if count == 1 { " was" } else { "s were" }
    );
    for entry in &refusals.entries {
        let times = if entry.count == 1 { "time" } else { "times" };
        out.push_str(&format!(
            "\n  {}  ({} {times})  ",
            entry.destination, entry.count
        ));
        match entry.remedy() {
            Some(host) => out.push_str(&format!("allow with: --allow-host {host}")),
            None => out.push_str(&entry.reason.to_string()),
        }
    }
    if refusals.truncated() {
        out.push_str(&format!(
            "\n  and more: {} refused connections in all",
            refusals.total
        ));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_sandbox::egress::{RefusalReason, Refused};

    /// An agent that cannot reach its own service is of no use.
    #[test]
    fn every_adapter_names_its_api_hosts() {
        for adapter in entangle_agent_host::registry() {
            let hosts = adapter.api_hosts();
            assert!(!hosts.is_empty(), "{}", adapter.name());
            for host in hosts {
                let entry = EgressHost::for_user(host).unwrap();
                assert_eq!(entry.host.port(), Some(443), "{host}");
                assert!(!entry.host.is_wildcard(), "{host}");
            }
            let scope = scope(adapter.as_ref(), &[], &[]).unwrap();
            assert!(!scope.lan && scope.hosts.iter().all(|h| !h.allow_private));
        }
    }

    #[test]
    fn a_bad_entry_names_the_place_where_it_stands() {
        let adapter = entangle_agent_host::find_adapter("claude-code").unwrap();
        let bad = ["localhost:1".to_owned()];
        let ok = ["git.corp".to_owned()];
        let err = scope(adapter.as_ref(), &bad, &ok).unwrap_err().to_string();
        assert!(
            err.starts_with("[agent] allow_hosts: ENTANGLE-E0674"),
            "{err}"
        );
        let err = scope(adapter.as_ref(), &ok, &bad).unwrap_err().to_string();
        assert!(err.starts_with("--allow-host: ENTANGLE-E0674"), "{err}");
        let scope = scope(adapter.as_ref(), &ok, &[]).unwrap();
        assert!(scope.hosts.last().unwrap().allow_private);
        assert!(describe(&scope).contains("git.corp"));
    }

    #[test]
    fn the_summary_offers_the_flag_only_where_it_helps() {
        assert_eq!(summary(&Refusals::default()), None);
        let entry = |destination: &str, reason, count| Refused {
            destination: destination.to_owned(),
            reason,
            count,
        };
        let refusals = Refusals {
            entries: vec![
                entry("registry.npmjs.org:443", RefusalReason::NotAllowed, 4),
                entry("127.0.0.1:5432", RefusalReason::Loopback, 1),
                entry("<malformed>", RefusalReason::Malformed, 1),
            ],
            total: 6,
        };
        assert_eq!(
            summary(&refusals).unwrap(),
            "network: 3 destinations were refused in this session\n  \
             registry.npmjs.org:443  (4 times)  allow with: --allow-host registry.npmjs.org:443\n  \
             127.0.0.1:5432  (1 time)  a loopback address\n  \
             <malformed>  (1 time)  not a host name or address with a port"
        );
        let more = Refusals {
            total: 200,
            ..refusals
        };
        assert!(summary(&more)
            .unwrap()
            .ends_with("200 refused connections in all"));
    }
}
