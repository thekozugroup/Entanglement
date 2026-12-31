//! Audit log — every broker decision is recorded here.
//!
//! All grant, deny, register, and release events are appended to an in-memory
//! log and emitted to `tracing` at `INFO` level under the `entangle::audit`
//! target. Callers may snapshot the log for inspection or export.
//!
//! The in-memory buffer is bounded (see [`AuditLog::with_capacity`]): once
//! `max_events` is reached the oldest events are evicted and counted in
//! [`AuditLog::dropped`], so a long-running daemon cannot grow without limit.
//! Every event is still emitted to `tracing` before any eviction, so a
//! persistent subscriber keeps the full history.

use entangle_types::{plugin_id::PluginId, tier::Tier};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

/// How a capability grant was given (spec §4.6: the "grant-method" of the
/// audit record).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GrantMethod {
    /// Resolved from the manifest when the plugin was loaded
    /// ([`Broker::grant_declared`](crate::Broker::grant_declared)).
    Load,
    /// Requested by the running plugin with `capability.fetch`
    /// ([`Broker::grant_by_key`](crate::Broker::grant_by_key)).
    Fetch,
    /// Given for a capability token that a caller presented
    /// ([`Broker::grant_with_biscuit`](crate::Broker::grant_with_biscuit)).
    CapabilityToken,
    /// Given by the program that embeds the broker
    /// ([`Broker::grant`](crate::Broker::grant)).
    Host,
}

impl GrantMethod {
    /// The name used in the audit log and by `entangle perms list`.
    pub const fn as_str(self) -> &'static str {
        match self {
            GrantMethod::Load => "load",
            GrantMethod::Fetch => "fetch",
            GrantMethod::CapabilityToken => "capability-token",
            GrantMethod::Host => "host",
        }
    }
}

/// A single auditable decision made by the broker.
#[derive(Clone, Debug)]
pub enum AuditEvent {
    /// A plugin was successfully registered with the broker.
    PluginRegistered {
        /// The registered plugin.
        plugin: PluginId,
        /// Tier explicitly declared in the plugin manifest.
        declared_tier: Tier,
        /// Tier implied by the plugin's capability set.
        implied_tier: Tier,
        /// Effective runtime ceiling (`max(declared, implied)`).
        effective_tier: Tier,
        /// Wall-clock time of registration.
        at: SystemTime,
    },
    /// A plugin was removed from the broker.
    PluginUnregistered {
        /// The removed plugin.
        plugin: PluginId,
        /// Wall-clock time of removal.
        at: SystemTime,
    },
    /// A capability grant was issued to a plugin.
    CapabilityGranted {
        /// The plugin that received the grant.
        plugin: PluginId,
        /// Human-readable capability name (e.g. `"compute.cpu"`).
        ///
        /// A [`Cow`] so the fieldless capability kinds — which are the ones a
        /// busy daemon grants over and over — can carry their `&'static str`
        /// name without a per-event allocation.
        capability: Cow<'static, str>,
        /// How the grant was given.
        method: GrantMethod,
        /// What the grant covers: the capability's parameters
        /// (`CapabilityKind::params`), empty when it takes none.
        scope: String,
        /// Monotonic grant identifier.
        grant_id: u64,
        /// Wall-clock time of the grant.
        at: SystemTime,
    },
    /// A capability request was denied.
    CapabilityDenied {
        /// The plugin whose request was denied.
        plugin: PluginId,
        /// Human-readable capability name.
        capability: Cow<'static, str>,
        /// Human-readable denial reason.
        reason: Cow<'static, str>,
        /// Wall-clock time of the denial.
        at: SystemTime,
    },
    /// A capability was revoked from a plugin by the operator (spec §4.6);
    /// `grant_ids` lists the outstanding grants withdrawn with it.
    CapabilityRevoked {
        /// The plugin the capability was revoked from.
        plugin: PluginId,
        /// The capability's manifest key (e.g. `"net.wan"`).
        capability: Cow<'static, str>,
        /// The grants withdrawn by the revocation (possibly none).
        grant_ids: Vec<u64>,
        /// Wall-clock time of the revocation.
        at: SystemTime,
    },
    /// An outstanding capability grant was released.
    CapabilityReleased {
        /// The plugin whose grant was released.
        plugin: PluginId,
        /// Human-readable capability name.
        capability: Cow<'static, str>,
        /// The grant identifier that was released.
        grant_id: u64,
        /// Wall-clock time of the release.
        at: SystemTime,
    },
    /// `ENTANGLE-W0214` — a plugin was unloaded and disabled because the
    /// operator lowered `[security] max_tier_allowed` below its tier
    /// (spec §9.4.1, lowering workflow step 4). One event per plugin.
    PluginDisabledByCeiling {
        /// The unloaded plugin.
        plugin: PluginId,
        /// The plugin's effective tier.
        tier: Tier,
        /// The ceiling before the change.
        old_ceiling: Tier,
        /// The ceiling now in force.
        new_ceiling: Tier,
        /// Wall-clock time of the unload.
        at: SystemTime,
    },
    /// `ENTANGLE-I0215` — summary written after a ceiling was lowered.
    CeilingLowered {
        /// The ceiling before the change.
        old_ceiling: Tier,
        /// The ceiling now in force.
        new_ceiling: Tier,
        /// How many plugins were unloaded to honour it.
        unloaded: u32,
        /// Wall-clock time of the change.
        at: SystemTime,
    },
    /// `ENTANGLE-I0217` — the tier ceiling was raised at runtime (spec
    /// §9.4.1: raising is "a privileged, audited operation"). Raising never
    /// unloads anything.
    CeilingRaised {
        /// The ceiling before the change.
        old_ceiling: Tier,
        /// The ceiling now in force.
        new_ceiling: Tier,
        /// Wall-clock time of the change.
        at: SystemTime,
    },
    /// `ENTANGLE-I0216` — the operator cancelled a ceiling lowering; the
    /// previous ceiling stays in force.
    CeilingLoweringCancelled {
        /// The ceiling that remains in force.
        current: Tier,
        /// The ceiling the operator asked for and then cancelled.
        requested: Tier,
        /// Wall-clock time of the cancellation.
        at: SystemTime,
    },
}

/// Discriminator for filtering [`AuditEvent`]s.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuditKind {
    /// Matches [`AuditEvent::PluginRegistered`].
    PluginRegistered,
    /// Matches [`AuditEvent::PluginUnregistered`].
    PluginUnregistered,
    /// Matches [`AuditEvent::CapabilityGranted`].
    CapabilityGranted,
    /// Matches [`AuditEvent::CapabilityDenied`].
    CapabilityDenied,
    /// Matches [`AuditEvent::CapabilityReleased`].
    CapabilityReleased,
    /// Matches [`AuditEvent::CapabilityRevoked`].
    CapabilityRevoked,
    /// Matches [`AuditEvent::PluginDisabledByCeiling`] (`ENTANGLE-W0214`).
    PluginDisabledByCeiling,
    /// Matches [`AuditEvent::CeilingLowered`] (`ENTANGLE-I0215`).
    CeilingLowered,
    /// Matches [`AuditEvent::CeilingLoweringCancelled`] (`ENTANGLE-I0216`).
    CeilingLoweringCancelled,
    /// Matches [`AuditEvent::CeilingRaised`] (`ENTANGLE-I0217`).
    CeilingRaised,
}

impl AuditEvent {
    /// Discriminator for this event variant.
    pub fn kind(&self) -> AuditKind {
        match self {
            AuditEvent::PluginRegistered { .. } => AuditKind::PluginRegistered,
            AuditEvent::PluginUnregistered { .. } => AuditKind::PluginUnregistered,
            AuditEvent::CapabilityGranted { .. } => AuditKind::CapabilityGranted,
            AuditEvent::CapabilityDenied { .. } => AuditKind::CapabilityDenied,
            AuditEvent::CapabilityReleased { .. } => AuditKind::CapabilityReleased,
            AuditEvent::CapabilityRevoked { .. } => AuditKind::CapabilityRevoked,
            AuditEvent::PluginDisabledByCeiling { .. } => AuditKind::PluginDisabledByCeiling,
            AuditEvent::CeilingLowered { .. } => AuditKind::CeilingLowered,
            AuditEvent::CeilingLoweringCancelled { .. } => AuditKind::CeilingLoweringCancelled,
            AuditEvent::CeilingRaised { .. } => AuditKind::CeilingRaised,
        }
    }

    /// Stable `ENTANGLE-W/I` code for operator-facing events, if this event
    /// has one (the ceiling-lowering family, spec §9.4.1).
    pub fn code(&self) -> Option<&'static str> {
        match self {
            AuditEvent::PluginDisabledByCeiling { .. } => Some("ENTANGLE-W0214"),
            AuditEvent::CeilingLowered { .. } => Some("ENTANGLE-I0215"),
            AuditEvent::CeilingLoweringCancelled { .. } => Some("ENTANGLE-I0216"),
            AuditEvent::CeilingRaised { .. } => Some("ENTANGLE-I0217"),
            _ => None,
        }
    }

    /// Wall-clock timestamp recorded with this event.
    pub fn at(&self) -> SystemTime {
        match *self {
            AuditEvent::PluginRegistered { at, .. } => at,
            AuditEvent::PluginUnregistered { at, .. } => at,
            AuditEvent::CapabilityGranted { at, .. } => at,
            AuditEvent::CapabilityDenied { at, .. } => at,
            AuditEvent::CapabilityReleased { at, .. } => at,
            AuditEvent::CapabilityRevoked { at, .. } => at,
            AuditEvent::PluginDisabledByCeiling { at, .. } => at,
            AuditEvent::CeilingLowered { at, .. } => at,
            AuditEvent::CeilingLoweringCancelled { at, .. } => at,
            AuditEvent::CeilingRaised { at, .. } => at,
        }
    }
}

/// Default retention cap for [`AuditLog`] — see [`AuditLog::with_capacity`].
pub const DEFAULT_MAX_EVENTS: usize = 10_000;

/// Thread-safe, bounded, append-only log of [`AuditEvent`]s.
///
/// Retains at most `max_events` events in memory; older events are evicted
/// FIFO and counted in [`AuditLog::dropped`].
pub struct AuditLog {
    events: parking_lot::Mutex<VecDeque<AuditEvent>>,
    max_events: usize,
    dropped: AtomicU64,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_EVENTS)
    }
}

impl AuditLog {
    /// Construct a log retaining at most `max_events` events in memory
    /// (values below 1 are clamped to 1).
    pub fn with_capacity(max_events: usize) -> Self {
        Self {
            events: parking_lot::Mutex::new(VecDeque::new()),
            max_events: max_events.max(1),
            dropped: AtomicU64::new(0),
        }
    }

    /// The maximum number of events retained in memory.
    pub fn max_events(&self) -> usize {
        self.max_events
    }

    /// Number of events evicted so far to stay within [`AuditLog::max_events`].
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Append an event to the log and emit it via `tracing`.
    ///
    /// When the log is at capacity the oldest retained event is evicted and
    /// the dropped counter incremented.
    pub fn record(&self, e: AuditEvent) {
        // Operator-facing events carry their stable code as a field (so the
        // daemon log can be grepped for e.g. `ENTANGLE-W0214`, spec §9.4.1
        // step 4), and W-codes are logged as warnings.
        match e.code() {
            Some(code) if code.starts_with("ENTANGLE-W") => {
                tracing::warn!(target: "entangle::audit", code, event = ?e, "broker audit")
            }
            Some(code) => {
                tracing::info!(target: "entangle::audit", code, event = ?e, "broker audit")
            }
            // Method and scope are fields of their own, so that a log can be
            // searched for them without parsing the Debug text of the event.
            None => match &e {
                AuditEvent::CapabilityGranted { method, scope, .. } => tracing::info!(
                    target: "entangle::audit",
                    method = method.as_str(),
                    scope = scope.as_str(),
                    event = ?e,
                    "broker audit"
                ),
                _ => tracing::info!(target: "entangle::audit", event = ?e, "broker audit"),
            },
        }
        let mut events = self.events.lock();
        while events.len() >= self.max_events {
            events.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        events.push_back(e);
    }

    /// Return a point-in-time snapshot of all currently retained events
    /// (oldest first).
    pub fn snapshot(&self) -> Vec<AuditEvent> {
        self.events.lock().iter().cloned().collect()
    }

    /// Return the number of events currently retained (excludes dropped ones).
    pub fn len(&self) -> usize {
        self.events.lock().len()
    }

    /// Returns `true` when no events are currently retained.
    pub fn is_empty(&self) -> bool {
        self.events.lock().is_empty()
    }

    /// Filtered snapshot: retained events with `at >= since` and matching
    /// `kind` (if `kind` is `Some`). Mainly intended for the operator-facing
    /// `entangle perms log` command (Phase 2 CLI).
    pub fn filter(&self, since: SystemTime, kind: Option<AuditKind>) -> Vec<AuditEvent> {
        self.events
            .lock()
            .iter()
            .filter(|e| e.at() >= since && kind.map(|k| e.kind() == k).unwrap_or(true))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_types::plugin_id::PluginId;

    fn plugin(name: &str) -> PluginId {
        PluginId::new("a".repeat(32), name, "0.1.0".parse().unwrap()).unwrap()
    }

    #[test]
    fn kind_discriminator_round_trips_every_variant() {
        let now = SystemTime::now();
        let cases = [
            (
                AuditEvent::PluginRegistered {
                    plugin: plugin("a"),
                    declared_tier: Tier::Pure,
                    implied_tier: Tier::Pure,
                    effective_tier: Tier::Pure,
                    at: now,
                },
                AuditKind::PluginRegistered,
            ),
            (
                AuditEvent::PluginUnregistered {
                    plugin: plugin("b"),
                    at: now,
                },
                AuditKind::PluginUnregistered,
            ),
            (
                AuditEvent::CapabilityGranted {
                    plugin: plugin("c"),
                    capability: "compute.cpu".into(),
                    method: GrantMethod::Load,
                    scope: String::new(),
                    grant_id: 1,
                    at: now,
                },
                AuditKind::CapabilityGranted,
            ),
            (
                AuditEvent::CapabilityDenied {
                    plugin: plugin("d"),
                    capability: "host.docker-socket".into(),
                    reason: "x".into(),
                    at: now,
                },
                AuditKind::CapabilityDenied,
            ),
            (
                AuditEvent::CapabilityReleased {
                    plugin: plugin("e"),
                    capability: "compute.cpu".into(),
                    grant_id: 1,
                    at: now,
                },
                AuditKind::CapabilityReleased,
            ),
        ];
        for (e, k) in cases {
            assert_eq!(e.kind(), k);
            assert_eq!(e.at(), now);
        }
    }

    #[test]
    fn filter_since_drops_older_events() {
        let log = AuditLog::default();
        let earlier = SystemTime::UNIX_EPOCH;
        let later = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(86_400);
        log.record(AuditEvent::PluginRegistered {
            plugin: plugin("old"),
            declared_tier: Tier::Pure,
            implied_tier: Tier::Pure,
            effective_tier: Tier::Pure,
            at: earlier,
        });
        log.record(AuditEvent::PluginRegistered {
            plugin: plugin("new"),
            declared_tier: Tier::Pure,
            implied_tier: Tier::Pure,
            effective_tier: Tier::Pure,
            at: later,
        });
        let kept = log.filter(later, None);
        assert_eq!(kept.len(), 1, "filter must drop the earlier event");
        assert_eq!(kept[0].at(), later);
    }

    #[test]
    fn filter_by_kind_only_returns_matching_variants() {
        let log = AuditLog::default();
        let t = SystemTime::UNIX_EPOCH;
        log.record(AuditEvent::CapabilityGranted {
            plugin: plugin("x"),
            capability: "compute.cpu".into(),
            method: GrantMethod::Load,
            scope: String::new(),
            grant_id: 1,
            at: t,
        });
        log.record(AuditEvent::CapabilityDenied {
            plugin: plugin("x"),
            capability: "host.docker-socket".into(),
            reason: "not declared".into(),
            at: t,
        });
        let denied = log.filter(t, Some(AuditKind::CapabilityDenied));
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].kind(), AuditKind::CapabilityDenied);
    }

    /// Spec §9.4.1 step 4: "the daemon emits a structured ENTANGLE-W0214
    /// warning per plugin". The `entangle::audit` log line of an event with a
    /// stable code carries that code as a field, and W-codes log at WARN.
    #[test]
    fn coded_events_log_their_code_and_warnings_at_warn_level() {
        use std::sync::{Arc, Mutex};
        #[derive(Clone)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf(Arc::new(Mutex::new(Vec::new())));
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        let log = AuditLog::default();
        tracing::subscriber::with_default(subscriber, || {
            log.record(AuditEvent::PluginDisabledByCeiling {
                plugin: plugin("hot"),
                tier: Tier::Native,
                old_ceiling: Tier::Native,
                new_ceiling: Tier::Networked,
                at: SystemTime::UNIX_EPOCH,
            });
            log.record(AuditEvent::CeilingLowered {
                old_ceiling: Tier::Native,
                new_ceiling: Tier::Networked,
                unloaded: 1,
                at: SystemTime::UNIX_EPOCH,
            });
        });
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "{out}");
        assert!(
            lines[0].contains("WARN") && lines[0].contains("ENTANGLE-W0214"),
            "{out}"
        );
        assert!(
            lines[1].contains("INFO") && lines[1].contains("ENTANGLE-I0215"),
            "{out}"
        );
    }

    fn registered(name: &str, at: SystemTime) -> AuditEvent {
        AuditEvent::PluginRegistered {
            plugin: plugin(name),
            declared_tier: Tier::Pure,
            implied_tier: Tier::Pure,
            effective_tier: Tier::Pure,
            at,
        }
    }

    #[test]
    fn record_caps_at_max_events_and_counts_dropped() {
        let log = AuditLog::with_capacity(3);
        assert_eq!(log.max_events(), 3);

        let t = SystemTime::UNIX_EPOCH;
        for name in ["a", "b", "c", "d", "e"] {
            log.record(registered(name, t));
        }

        assert_eq!(log.len(), 3, "log must retain at most max_events");
        assert_eq!(
            log.dropped(),
            2,
            "two oldest events must be counted dropped"
        );

        // The snapshot keeps the newest events, oldest first.
        let names: Vec<String> = log
            .snapshot()
            .iter()
            .map(|e| match e {
                AuditEvent::PluginRegistered { plugin, .. } => plugin.name.clone(),
                _ => unreachable!("only PluginRegistered recorded"),
            })
            .collect();
        assert_eq!(names, ["c", "d", "e"]);
    }

    #[test]
    fn default_log_uses_default_cap_and_drops_nothing_when_under_it() {
        let log = AuditLog::default();
        assert_eq!(log.max_events(), DEFAULT_MAX_EVENTS);
        log.record(registered("x", SystemTime::UNIX_EPOCH));
        assert_eq!(log.len(), 1);
        assert_eq!(log.dropped(), 0);
        assert!(!log.is_empty());
    }

    #[test]
    fn zero_capacity_is_clamped_to_one() {
        let log = AuditLog::with_capacity(0);
        assert_eq!(log.max_events(), 1);
        let t = SystemTime::UNIX_EPOCH;
        log.record(registered("a", t));
        log.record(registered("b", t));
        assert_eq!(log.len(), 1);
        assert_eq!(log.dropped(), 1);
    }
}
