//! Failure handling for dispatched work (spec §7.1 `retry`, §7.6): what is
//! retried, where a retry goes, and speculative copies of stragglers.
//!
//! # What is retryable — the precise rule
//!
//! A failed attempt is retried only when the failure says nothing about the
//! task itself, i.e. exactly when its [`RetryCause`] is one of:
//!
//! * [`RetryCause::LostAfterSend`] — the transport failed **after the
//!   request was sent and before any answer arrived**
//!   ([`RouteError::Failed`], `ENTANGLE-E0432`): the worker crashed, was
//!   restarted, or the connection to it was lost mid-task;
//! * [`RetryCause::Silent`] — the worker sent nothing for
//!   [`crate::remote::worker_silence`] after the request was sent (`E0432`
//!   with `E0328` or `E0329`): it is frozen, or behind a network that drops
//!   everything without an error;
//! * [`RetryCause::Unreachable`] — the peer was lost: no transport could
//!   connect to it ([`RouteError::Unreachable`], `E0431`), or no transport
//!   knows an address for it any more ([`RouteError::NoRoute`], `E0430`).
//!   Nothing was delivered.
//!
//! A worker that refuses the task because of what the worker is did no work
//! ([`RetryCause::Refused`]): it does not have the plugin loaded any more,
//! has another build of it than the task asks for, lacks a resource, does not
//! run the metric, or uses another wire version. The task moves on at once to
//! another node that may run it, without a backoff and without using up an attempt, asks each
//! node at most once, and stops after
//! [`MAX_REFUSALS`](crate::dispatcher::MAX_REFUSALS) moves. If no node is
//! left, a replica of a replicated task runs on this node when this node can
//! run it, and a single-replica task that was lost before goes back to the
//! worker it was lost on, as a retry. Otherwise it fails: with
//! `ENTANGLE-E0404`, which names the nodes, when nothing ran, and with the
//! error of the attempt that may have run when there was one. An attempt that
//! found no free place on this node's side (`ENTANGLE-E0332`) did not run
//! either: it is final, and the error of an earlier attempt that may have run
//! is reported instead of it.
//!
//! If the key of the plugin's publisher is revoked on this node meanwhile, no
//! further attempt is sent (`ENTANGLE-E0951`).
//!
//! Streams have two more causes ([`RetryCause::Stalled`],
//! [`RetryCause::Busy`]; see [`crate::stream::supervise`]), and there a
//! refusal uses up an attempt. One-shot dispatch does not use them.
//!
//! Everything else is final and is never retried: an answer from the worker
//! — a plugin error (`PluginFailed`; `OneShotTask`'s `rerun_failed`
//! runs such a task once more, which is not a retry), a timeout or another
//! error of the run (`Execution`), a policy refusal (`PolicyHashMismatch`, `PolicyMutation`), a capability-token
//! refusal (`CapabilityRequired`, `CapabilityRejected`), `NotAuthorized`,
//! `DuplicateTask`, `Internal` —, an integrity failure on the submitter
//! (oversized output, policy-hash mismatch), an answer that could not be
//! decoded, and a **timeout**: a task that did not answer within its own
//! `timeout_ms` (plus the transport overhead) ran into its own limit, and
//! running it again would only run into it again. The worker is told to
//! stop it with a `Cancel` control frame.
//!
//! Before a retry after [`RetryCause::LostAfterSend`], the attempt that was
//! lost is cancelled on its worker with a `Cancel` control frame (waited
//! for, bounded by [`crate::dispatcher::CANCEL_TIMEOUT`]): only the
//! connection may have been lost, and the worker may still run that copy.
//! After [`RetryCause::Silent`] the frame is sent too, but the retry does
//! not wait for it: a worker that is silent does not answer it either.
//!
//! # Where a retry goes
//!
//! To a different node when one is eligible (resources fit, plugin loaded or
//! not known to be missing, reputation not `Excluded` for the policy, on a
//! `TrustedExecutor` allowlist when there is one), in the order of
//! [`crate::reserve`]; this node is one of them
//! ([`Dispatcher::with_local`](crate::Dispatcher::with_local)). Never to a
//! worker that already holds a replica of the same replicated task, nor to
//! one this replica already tried. A single-replica task whose worker was
//! lost after the request was sent may go back to the same worker when no
//! other is eligible (it may have restarted) and it still is eligible when
//! the backoff ends; an unreachable worker is never retried. The target is
//! chosen after the backoff, so a worker excluded or removed from the pool
//! meanwhile is not used. Every retry is a new request with a fresh task id and
//! a fresh per-attempt capability token.
//!
//! # Speculative execution
//!
//! See [`SpeculationConfig`]: when a remote attempt runs past a threshold, a
//! backup copy starts on another eligible node (same rules as a retry) that
//! has a free task slot. An attempt on this node gets no backup copy. The first
//! **valid** result wins and the other copy is cancelled with a `Cancel`
//! control frame. For a replicated policy a backup only ever
//! replaces the slow replica — it never adds a vote. A failure of the plugin
//! in one copy is final once the other one has ended without a valid result,
//! however that one ended: nothing is retried after it.
//!
//! [`RouteError::Failed`]: crate::transport::RouteError::Failed
//! [`RouteError::Unreachable`]: crate::transport::RouteError::Unreachable
//! [`RouteError::NoRoute`]: crate::transport::RouteError::NoRoute

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use entangle_types::plugin_id::PluginId;
use parking_lot::Mutex;

/// Why a failed attempt may be retried (see the module docs for the rule).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RetryCause {
    /// The transport failed after the request was sent and before any
    /// answer arrived: the worker crashed or the connection was lost.
    LostAfterSend,
    /// The worker sent nothing for too long after the request was sent; the
    /// connection reported no error.
    Silent,
    /// The peer could not be reached at all; nothing was delivered.
    Unreachable,
    /// A stalled stream was preempted to be reassigned (streams only).
    Stalled,
    /// The worker did no work because it has no room now. It may take the
    /// same request later.
    Busy,
    /// The worker did no work and will not take this request, for example
    /// because the plugin is not loaded there. Another worker may.
    Refused,
}

impl RetryCause {
    /// Metric label (`entangle_scheduler_retries_total{cause}`).
    pub const fn label(self) -> &'static str {
        match self {
            Self::LostAfterSend | Self::Silent => "lost_after_send",
            Self::Unreachable => "unreachable",
            Self::Stalled => "stalled",
            Self::Busy => "busy",
            Self::Refused => "refused",
        }
    }

    /// Whether a retry may go back to the worker that failed (only when no
    /// other is eligible): one that may have restarted, or that was busy.
    pub const fn may_return_to_same_worker(self) -> bool {
        matches!(self, Self::LostAfterSend | Self::Silent | Self::Busy)
    }
}

impl std::fmt::Display for RetryCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// When to start a backup copy of a slow remote attempt (spec §7.6,
/// straggler mitigation). Default: [`SpeculationConfig::Off`].
///
/// Off by default on purpose: a backup is a second execution of the task on
/// another machine — more load on the mesh, and twice the work a
/// non-idempotent plugin does — which an operator should opt into
/// (`[scheduler] speculation`).
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub enum SpeculationConfig {
    /// Never start backups.
    #[default]
    Off,
    /// Start a backup once an attempt has run this long.
    After(Duration),
    /// Start a backup once an attempt has run `factor` times the median
    /// duration of this plugin's successful attempts on this node — but
    /// only once `min_samples` durations are known, and never before
    /// `floor`.
    MedianMultiple {
        /// Multiple of the median, e.g. `2.0`.
        factor: f64,
        /// Durations needed before the median is trusted.
        min_samples: usize,
        /// The earliest a backup may start.
        floor: Duration,
    },
}

impl SpeculationConfig {
    /// The threshold for a `plugin` attempt, if a backup may be started at
    /// all.
    pub fn threshold(&self, plugin: &PluginId, history: &DurationHistory) -> Option<Duration> {
        match *self {
            Self::Off => None,
            Self::After(d) => Some(d),
            Self::MedianMultiple {
                factor,
                min_samples,
                floor,
            } => {
                if !factor.is_finite() || factor <= 0.0 {
                    return None;
                }
                let median = history.median(plugin, min_samples)?;
                // A product too large for a `Duration` (a huge factor) is
                // a threshold that is never reached: no backup.
                let scaled = Duration::try_from_secs_f64(median.as_secs_f64() * factor).ok()?;
                Some(scaled.max(floor))
            }
        }
    }

    /// Whether backups are on.
    pub const fn enabled(&self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Durations of each plugin's recent successful attempts on this node, for
/// [`SpeculationConfig::MedianMultiple`]. Bounded: at most
/// [`DurationHistory::SAMPLES`] durations per plugin and
/// [`DurationHistory::PLUGINS`] plugins (the oldest plugin entry is
/// forgotten first).
#[derive(Debug, Default)]
pub struct DurationHistory {
    inner: Mutex<HistoryInner>,
}

#[derive(Debug, Default)]
struct HistoryInner {
    per_plugin: HashMap<PluginId, VecDeque<Duration>>,
    order: VecDeque<PluginId>,
}

impl DurationHistory {
    /// Durations kept per plugin.
    pub const SAMPLES: usize = 32;
    /// Plugins tracked.
    pub const PLUGINS: usize = 256;

    /// An empty history.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one successful attempt of `plugin` that took `took`.
    pub fn record(&self, plugin: &PluginId, took: Duration) {
        let mut inner = self.inner.lock();
        if !inner.per_plugin.contains_key(plugin) {
            if inner.order.len() >= Self::PLUGINS {
                if let Some(old) = inner.order.pop_front() {
                    inner.per_plugin.remove(&old);
                }
            }
            inner.order.push_back(plugin.clone());
        }
        let samples = inner.per_plugin.entry(plugin.clone()).or_default();
        if samples.len() >= Self::SAMPLES {
            samples.pop_front();
        }
        samples.push_back(took);
    }

    /// The median of `plugin`'s recorded durations, once at least
    /// `min_samples` (and at least one) are known.
    pub fn median(&self, plugin: &PluginId, min_samples: usize) -> Option<Duration> {
        let inner = self.inner.lock();
        let samples = inner.per_plugin.get(plugin)?;
        if samples.is_empty() || samples.len() < min_samples {
            return None;
        }
        let mut sorted: Vec<Duration> = samples.iter().copied().collect();
        sorted.sort_unstable();
        Some(sorted[sorted.len() / 2])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plugin(n: u8) -> PluginId {
        format!("0123456789abcdef0123456789abcdef/p{n}@0.1.0")
            .parse()
            .expect("plugin id")
    }

    #[test]
    fn median_needs_enough_samples_and_is_bounded() {
        let h = DurationHistory::new();
        let p = plugin(1);
        assert_eq!(h.median(&p, 1), None);
        for ms in [30, 10, 20] {
            h.record(&p, Duration::from_millis(ms));
        }
        assert_eq!(h.median(&p, 4), None, "three samples are not four");
        assert_eq!(h.median(&p, 3), Some(Duration::from_millis(20)));
        for _ in 0..100 {
            h.record(&p, Duration::from_millis(5));
        }
        assert_eq!(
            h.median(&p, 1),
            Some(Duration::from_millis(5)),
            "only the last {} samples count",
            DurationHistory::SAMPLES
        );
        for n in 0..=DurationHistory::PLUGINS as u16 {
            h.record(
                &format!("0123456789abcdef0123456789abcdef/q{n}@0.1.0")
                    .parse()
                    .expect("id"),
                Duration::from_millis(1),
            );
        }
        assert_eq!(h.median(&p, 1), None, "the oldest plugin was forgotten");
    }

    #[test]
    fn thresholds() {
        let h = DurationHistory::new();
        let p = plugin(2);
        assert_eq!(SpeculationConfig::Off.threshold(&p, &h), None);
        assert_eq!(
            SpeculationConfig::After(Duration::from_millis(250)).threshold(&p, &h),
            Some(Duration::from_millis(250))
        );
        let median = SpeculationConfig::MedianMultiple {
            factor: 3.0,
            min_samples: 2,
            floor: Duration::from_millis(50),
        };
        assert_eq!(median.threshold(&p, &h), None, "no history, no backup");
        h.record(&p, Duration::from_millis(100));
        h.record(&p, Duration::from_millis(100));
        assert_eq!(median.threshold(&p, &h), Some(Duration::from_millis(300)));
        h.record(&p, Duration::from_millis(1));
        h.record(&p, Duration::from_millis(1));
        h.record(&p, Duration::from_millis(1));
        assert_eq!(
            median.threshold(&p, &h),
            Some(Duration::from_millis(50)),
            "never below the floor"
        );
        let nan = SpeculationConfig::MedianMultiple {
            factor: f64::NAN,
            min_samples: 1,
            floor: Duration::ZERO,
        };
        assert_eq!(nan.threshold(&p, &h), None);
    }

    /// A factor so large that the threshold overflows `Duration` means "no
    /// backup", not a panic in the dispatcher.
    #[test]
    fn a_huge_factor_never_panics_and_starts_no_backup() {
        let h = DurationHistory::new();
        let p = plugin(3);
        h.record(&p, Duration::from_secs(10));
        for factor in [1e30, f64::MAX] {
            let c = SpeculationConfig::MedianMultiple {
                factor,
                min_samples: 1,
                floor: Duration::ZERO,
            };
            assert_eq!(c.threshold(&p, &h), None, "factor {factor}");
        }
    }

    #[test]
    fn only_a_lost_or_busy_worker_may_be_retried_in_place() {
        assert!(RetryCause::LostAfterSend.may_return_to_same_worker());
        assert!(!RetryCause::Unreachable.may_return_to_same_worker());
        assert!(!RetryCause::Stalled.may_return_to_same_worker());
        assert!(RetryCause::Busy.may_return_to_same_worker());
        assert!(!RetryCause::Refused.may_return_to_same_worker());
    }

    /// Every cause has its own metric label.
    #[test]
    fn every_cause_is_a_metric_label() {
        let causes = [
            RetryCause::LostAfterSend,
            RetryCause::Unreachable,
            RetryCause::Stalled,
            RetryCause::Busy,
            RetryCause::Refused,
        ];
        assert_eq!(
            causes.map(RetryCause::label),
            entangle_observability::catalog::RETRY_CAUSES
        );
    }
}
