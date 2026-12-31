//! Greedy multi-criteria placement algorithm.
//!
//! Score = w_fit * resource_fit
//!       + w_local * locality
//!       + w_bw * bandwidth_match
//!       + w_load * (1 - load)
//!       - w_cost * cost
//!
//! Where:
//! - `resource_fit` = 1.0 if all required resources are present and sufficient; 0.0 otherwise.
//! - `locality` = 1.0 if rtt_ms < 5 (LAN); decays linearly to 0 at rtt_ms = 200.
//! - `bandwidth_match` = clamp(actual_bw / required_bw, 0, 1), and 1.0 for a node that reports
//!   no bandwidth.
//! - `load` = tasks running divided by task slots.
//! - `cost` = relative cost factor.
//!
//! The dispatcher does not use this score alone: [`crate::reserve`] first
//! leaves out the nodes that cannot run the task and then orders the rest.

use std::cmp::Ordering;

use crate::wire::RemoteErrorCode;
use crate::worker::WorkerInfo;
use entangle_types::peer_id::PeerId;
use entangle_types::plugin_id::PluginId;
use entangle_types::resource::{GpuBackend, ResourceSpec};
use entangle_types::task::PolicyKind;
use entangle_types::text::clean_text;

/// The result of a successful placement decision.
#[derive(Clone, Debug)]
pub struct PlacementChoice {
    /// The peer chosen to execute the task.
    pub peer_id: PeerId,
    /// Computed score for the chosen worker.
    pub score: f32,
    /// Human-readable explanation of why this worker was chosen.
    pub reason: String,
}

/// Errors that can arise during placement.
#[derive(Clone, Debug, thiserror::Error)]
pub enum PlacementError {
    /// The worker pool had no live workers at all.
    #[error("ENTANGLE-E0405: no node is known that could run the task")]
    NoWorkers,
    /// Nodes are known, but none can run the task.
    #[error("ENTANGLE-E0404: {0}")]
    NoMatch(Box<NoMatch>),
}

/// How many nodes a [`NoMatch`] message names.
pub const MAX_NAMED_NODES: usize = 16;

/// Which requirement excluded which node.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NoMatch {
    /// The plugin of the task, if the question was about one.
    pub plugin: Option<PluginId>,
    /// How many nodes can run it all the same, and how many are needed (for
    /// a replicated task; 0 otherwise).
    pub found: usize,
    /// See `found`.
    pub needed: usize,
    /// The other nodes and what they lack.
    pub nodes: Vec<ExcludedNode>,
}

impl std::fmt::Display for NoMatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.plugin {
            Some(plugin) if self.needed > 1 => write!(
                f,
                "{plugin} needs {} nodes, and {} can run it: ",
                self.needed, self.found
            )?,
            Some(plugin) => write!(f, "no node can run {plugin}: ")?,
            None => write!(f, "no node fits the task: ")?,
        }
        for (i, node) in self.nodes.iter().take(MAX_NAMED_NODES).enumerate() {
            write!(f, "{}{node}", if i == 0 { "" } else { "; " })?;
        }
        match self.nodes.len().saturating_sub(MAX_NAMED_NODES) {
            0 => Ok(()),
            more => write!(f, "; and {more} more"),
        }
    }
}

/// A node that cannot run a task.
#[derive(Clone, Debug, PartialEq)]
pub struct ExcludedNode {
    /// The node.
    pub peer_id: PeerId,
    /// Its display name; `None` for this node.
    pub name: Option<String>,
    /// Everything that speaks against it.
    pub reasons: Vec<Exclusion>,
}

impl std::fmt::Display for ExcludedNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.name {
            None => f.write_str("this node: ")?,
            Some(name) => {
                let id = self.peer_id.to_hex();
                // The name comes from the peer.
                let name: String = clean_text(name).chars().take(64).collect();
                write!(f, "{name} ({}...): ", &id[..8.min(id.len())])?;
            }
        }
        for (i, reason) in self.reasons.iter().enumerate() {
            write!(f, "{}{reason}", if i == 0 { "" } else { ", " })?;
        }
        Ok(())
    }
}

/// Why a node cannot run a task.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Exclusion {
    /// Not enough cores.
    Cpu {
        /// What the node has.
        have: f32,
        /// What the task asks for.
        need: f32,
    },
    /// Not enough memory, or not known how much there is (0).
    Memory {
        /// What the node has.
        have: u64,
        /// What the task asks for.
        need: u64,
    },
    /// No GPU.
    Gpu,
    /// Not enough video memory.
    GpuMemory {
        /// What the node has.
        have: u64,
        /// What the task asks for.
        need: u64,
    },
    /// A GPU of another kind.
    GpuBackend {
        /// What the node has.
        have: GpuBackend,
        /// What the task asks for.
        need: GpuBackend,
    },
    /// No NPU, or one of another vendor.
    Npu,
    /// Not enough of a custom resource.
    Custom {
        /// Its name.
        name: String,
        /// What the node has.
        have: f32,
        /// What the task asks for.
        need: f32,
    },
    /// The plugin is not loaded there.
    PluginMissing,
    /// The plugin is loaded there from another artifact than the task names.
    OtherComponent,
    /// The plugin is loaded but of the other kind; whether a stream plugin
    /// was asked for.
    PluginKind {
        /// What the task needs.
        stream: bool,
    },
    /// The node answered lately that it does not have the plugin loaded.
    PluginRefused,
    /// The node was asked to run this task and did not take it.
    Refused(RemoteErrorCode),
    /// Its reputation for the integrity policy is too low.
    Reputation {
        /// The policy.
        policy: PolicyKind,
        /// The score.
        score: f64,
    },
    /// Not on the allowlist of the task.
    NotAllowed,
    /// On the allowlist of the task, but this node does not know it, or does
    /// not trust it.
    Unknown,
    /// It speaks this other version of the scheduler protocol.
    OtherVersion(u16),
    /// It does not accept work from this node.
    NotAuthorized,
    /// No transport to other nodes is running.
    NoTransport,
    /// All its task slots are taken (only a backup copy asks for a free one).
    Full,
    /// It has run, or holds, a copy of the same task.
    Used,
    /// The task asks for resources, and nothing is known about the hardware
    /// of the node.
    HardwareUnknown,
}

impl std::fmt::Display for Exclusion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let gib = |bytes: u64| bytes as f64 / f64::from(1u32 << 30);
        match self {
            Self::Cpu { have, need } => write!(f, "{have} CPU cores, {need} asked"),
            Self::Memory { have: 0, need } => {
                write!(f, "memory unknown, {:.1} GiB asked", gib(*need))
            }
            Self::Memory { have, need } => {
                write!(
                    f,
                    "{:.1} GiB memory, {:.1} GiB asked",
                    gib(*have),
                    gib(*need)
                )
            }
            Self::Gpu => f.write_str("no GPU"),
            Self::GpuMemory { have, need } => write!(
                f,
                "{:.1} GiB GPU memory, {:.1} GiB asked",
                gib(*have),
                gib(*need)
            ),
            Self::GpuBackend { have, need } => write!(f, "GPU is {have:?}, {need:?} asked"),
            Self::Npu => f.write_str("no such NPU"),
            Self::Custom { name, have, need } => write!(f, "{have} {name}, {need} asked"),
            Self::OtherComponent => {
                f.write_str("the plugin is loaded there as another component (ENTANGLE-E0214)")
            }
            Self::PluginMissing => f.write_str("plugin not loaded"),
            Self::PluginKind { stream: true } => f.write_str("the plugin is not a stream plugin"),
            Self::PluginKind { stream: false } => f.write_str("the plugin is a stream plugin"),
            Self::PluginRefused => f.write_str("refused the task: plugin not loaded"),
            Self::Refused(why) => write!(f, "refused the task: {why}"),
            Self::Reputation { policy, score } => {
                write!(f, "reputation for \"{policy}\" is excluded ({score:.2})")
            }
            Self::NotAllowed => f.write_str("not on the allowlist of the task"),
            Self::Unknown => f.write_str("not known or not trusted"),
            Self::OtherVersion(v) => write!(
                f,
                "speaks scheduler protocol {v}, this node {}",
                crate::wire::WIRE_VERSION
            ),
            Self::NotAuthorized => f.write_str("does not accept work from this node"),
            Self::NoTransport => f.write_str("no transport is running"),
            Self::Full => f.write_str("no free task slot"),
            Self::Used => f.write_str("already used for this task"),
            Self::HardwareUnknown => f.write_str("hardware not known"),
        }
    }
}

/// Choose the best worker for `spec` using a greedy multi-criteria score.
///
/// Returns [`PlacementError::NoWorkers`] when the slice is empty, or
/// [`PlacementError::NoMatch`] when no worker meets the hard constraints.
pub fn choose(
    workers: &[WorkerInfo],
    spec: &ResourceSpec,
) -> Result<PlacementChoice, PlacementError> {
    let mut ranked = rank(workers, spec)?;
    // `rank` never returns an empty list: it fails with `NoMatch` instead.
    Ok(ranked.swap_remove(0))
}

/// Every worker that satisfies `spec`, best first.
///
/// Same score as [`choose`] (whose result is always `rank(..)[0]`): higher
/// score first, ties broken by the lower `peer_id`. Workers whose score is
/// not finite are dropped. Replicated integrity policies use this to put
/// replicas on *distinct* machines, best-placed first.
///
/// Fails like [`choose`]: [`PlacementError::NoWorkers`] for an empty slice,
/// [`PlacementError::NoMatch`] when no worker qualifies.
pub fn rank(
    workers: &[WorkerInfo],
    spec: &ResourceSpec,
) -> Result<Vec<PlacementChoice>, PlacementError> {
    if workers.is_empty() {
        return Err(PlacementError::NoWorkers);
    }

    let no_match = |reasons: &dyn Fn(&WorkerInfo) -> Vec<Exclusion>| {
        PlacementError::NoMatch(Box::new(NoMatch {
            nodes: workers
                .iter()
                .map(|w| ExcludedNode {
                    peer_id: w.peer_id,
                    name: Some(w.display_name.clone()),
                    reasons: reasons(w),
                })
                .collect(),
            ..NoMatch::default()
        }))
    };
    let mut scored: Vec<(f32, &WorkerInfo)> = workers
        .iter()
        .filter(|w| resource_gaps(w, spec).is_empty())
        .map(|w| (score(w, spec), w))
        // Non-finite scores are filtered out; if that leaves nothing,
        // placement fails *closed* with `NoMatch`.
        .filter(|(score, _)| score.is_finite())
        .collect();

    // Highest score first using `total_cmp` (a total order over f32 that never
    // collapses to `Equal` the way `partial_cmp().unwrap_or(Equal)` does),
    // with a deterministic tie-break on `peer_id` so identical workers always
    // rank the same, lowest-`peer_id` first, regardless of pool iteration
    // order.
    scored.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.peer_id.cmp(&b.1.peer_id))
    });

    if scored.is_empty() {
        return Err(no_match(&|w| resource_gaps(w, spec)));
    }

    Ok(scored
        .into_iter()
        .map(|(score, w)| PlacementChoice {
            peer_id: w.peer_id,
            score,
            reason: reason(w),
        })
        .collect())
}

/// Why a node that fits was chosen, for the audit.
pub(crate) fn reason(w: &WorkerInfo) -> String {
    format!(
        "fit ok, rtt={}ms, bw={} bps, load={:.2}, cost={:.2}",
        w.rtt_ms, w.network_bandwidth_bps, w.load, w.cost,
    )
}

/// The score of a node that fits `spec` (see the module docs).
pub(crate) fn score(w: &WorkerInfo, spec: &ResourceSpec) -> f32 {
    let (w_fit, w_local, w_bw, w_load, w_cost) = (1.0_f32, 0.6, 0.4, 0.5, 0.3);
    let fit = 1.0_f32;
    let locality = if w.rtt_ms < 5 {
        1.0
    } else if w.rtt_ms >= 200 {
        0.0
    } else {
        1.0 - (w.rtt_ms.saturating_sub(5) as f32) / 195.0
    };
    // A worker with 0 has not measured it and counts as if it had enough.
    let bw = if spec.network_bandwidth_bps == 0 || w.network_bandwidth_bps == 0 {
        1.0
    } else {
        (w.network_bandwidth_bps as f32 / spec.network_bandwidth_bps as f32).min(1.0)
    };
    // A poisoned advert can carry a non-finite `load` (e.g. "NaN"/"inf"
    // parsed from an unauthenticated mDNS packet). `f32::clamp` returns
    // NaN for a NaN input, so guard on `is_finite` first and treat a
    // non-finite load as fully-saturated (worst) rather than trusting it.
    let load_term = if w.load.is_finite() {
        (1.0 - w.load).clamp(0.0, 1.0)
    } else {
        0.0
    };
    // Clamp `cost` at 0 so a negative (or NaN) cost cannot turn the
    // `- w_cost * cost` penalty into an unbounded score *bonus*.
    let cost = w.cost.max(0.0);
    w_fit * fit + w_local * locality + w_bw * bw + w_load * load_term - w_cost * cost
}

/// What `w` lacks to run a task that asks for `spec`; empty when it fits.
/// Bandwidth is not a requirement here, because nothing measures it: it only
/// counts in the score.
pub fn resource_gaps(w: &WorkerInfo, spec: &ResourceSpec) -> Vec<Exclusion> {
    let mut gaps = Vec::new();
    // Reject the worker unless `cpu_cores` is strictly comparable AND at least
    // `spec.cpu_cores`. `partial_cmp` returns `None` for a NaN `cpu_cores`, which
    // fails the `matches!` and rejects the worker — the incomparable case is made
    // explicit rather than hidden inside a negated float comparison.
    if !matches!(
        w.cpu_cores.partial_cmp(&spec.cpu_cores),
        Some(Ordering::Greater | Ordering::Equal)
    ) {
        gaps.push(Exclusion::Cpu {
            have: w.cpu_cores,
            need: spec.cpu_cores,
        });
    }
    if w.memory_bytes < spec.memory_bytes {
        gaps.push(Exclusion::Memory {
            have: w.memory_bytes,
            need: spec.memory_bytes,
        });
    }
    match (&spec.gpu, &w.gpu) {
        (None, _) => {}
        (Some(_), None) => gaps.push(Exclusion::Gpu),
        (Some(req), Some(have)) => {
            if have.vram_min_bytes < req.vram_min_bytes {
                gaps.push(Exclusion::GpuMemory {
                    have: have.vram_min_bytes,
                    need: req.vram_min_bytes,
                });
            }
            if !backend_matches(have.backend, req.backend) {
                gaps.push(Exclusion::GpuBackend {
                    have: have.backend,
                    need: req.backend,
                });
            }
        }
    }
    if let Some(req) = &spec.npu {
        let fits = w.npu.as_ref().is_some_and(|have| {
            req.vendor.is_empty() || req.vendor.eq_ignore_ascii_case(&have.vendor)
        });
        if !fits {
            gaps.push(Exclusion::Npu);
        }
    }
    for (name, &need) in &spec.custom {
        let have = w.custom.get(name).copied().unwrap_or(0.0);
        // Not `have < need`: a NaN never satisfies.
        if !matches!(
            have.partial_cmp(&need),
            Some(Ordering::Greater | Ordering::Equal)
        ) {
            gaps.push(Exclusion::Custom {
                name: name.clone(),
                have,
                need,
            });
        }
    }
    gaps
}

/// Returns `true` if `have` satisfies the `req` backend constraint.
fn backend_matches(have: GpuBackend, req: GpuBackend) -> bool {
    matches!(req, GpuBackend::Any) || have == req
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::WorkerInfo;
    use entangle_types::resource::{GpuBackend, GpuRequirement, NpuRequirement, ResourceSpec};

    fn peer(byte: u8) -> PeerId {
        PeerId::from_public_key_bytes(&[byte; 32])
    }

    #[allow(clippy::too_many_arguments)]
    fn worker(
        peer_id: PeerId,
        rtt_ms: u32,
        load: f32,
        cpu_cores: f32,
        memory_bytes: u64,
        gpu: Option<GpuRequirement>,
        npu: Option<NpuRequirement>,
        cost: f32,
    ) -> WorkerInfo {
        WorkerInfo {
            peer_id,
            display_name: "node".into(),
            cpu_cores,
            memory_bytes,
            gpu,
            npu,
            network_bandwidth_bps: 1_000_000_000,
            rtt_ms,
            load,
            cost,
            custom: Default::default(),
        }
    }

    fn basic_spec() -> ResourceSpec {
        ResourceSpec {
            cpu_cores: 1.0,
            memory_bytes: 1024,
            ..ResourceSpec::default()
        }
    }

    #[test]
    fn choose_picks_lowest_rtt_when_resources_equal() {
        let p1 = peer(1);
        let p2 = peer(2);
        let workers = vec![
            worker(p1, 100, 0.1, 4.0, 8 * 1024 * 1024 * 1024, None, None, 1.0),
            worker(p2, 2, 0.1, 4.0, 8 * 1024 * 1024 * 1024, None, None, 1.0),
        ];
        let result = choose(&workers, &basic_spec()).unwrap();
        assert_eq!(result.peer_id, p2, "low-rtt worker should win");
    }

    #[test]
    fn choose_filters_workers_lacking_gpu_when_required() {
        let p1 = peer(1); // no GPU
        let p2 = peer(2); // has GPU
        let workers = vec![
            worker(p1, 1, 0.0, 4.0, 8 * 1024 * 1024 * 1024, None, None, 1.0),
            worker(
                p2,
                5,
                0.0,
                4.0,
                8 * 1024 * 1024 * 1024,
                Some(GpuRequirement {
                    vram_min_bytes: 4 * 1024 * 1024 * 1024,
                    backend: GpuBackend::Metal,
                }),
                None,
                1.0,
            ),
        ];
        let spec = ResourceSpec {
            cpu_cores: 1.0,
            memory_bytes: 1024,
            gpu: Some(GpuRequirement {
                vram_min_bytes: 2 * 1024 * 1024 * 1024,
                backend: GpuBackend::Metal,
            }),
            ..ResourceSpec::default()
        };
        let result = choose(&workers, &spec).unwrap();
        assert_eq!(result.peer_id, p2, "only GPU worker should be chosen");
    }

    #[test]
    fn choose_filters_workers_with_insufficient_memory() {
        let p1 = peer(1); // 512 MiB
        let p2 = peer(2); // 8 GiB
        let workers = vec![
            worker(p1, 1, 0.0, 4.0, 512 * 1024 * 1024, None, None, 1.0),
            worker(p2, 2, 0.0, 4.0, 8 * 1024 * 1024 * 1024, None, None, 1.0),
        ];
        let spec = ResourceSpec {
            cpu_cores: 1.0,
            memory_bytes: 2 * 1024 * 1024 * 1024, // require 2 GiB
            ..ResourceSpec::default()
        };
        let result = choose(&workers, &spec).unwrap();
        assert_eq!(result.peer_id, p2);
    }

    #[test]
    fn choose_filters_workers_with_wrong_gpu_backend() {
        let p1 = peer(1); // CUDA
        let p2 = peer(2); // Metal
        let workers = vec![
            worker(
                p1,
                1,
                0.0,
                4.0,
                8 * 1024 * 1024 * 1024,
                Some(GpuRequirement {
                    vram_min_bytes: 4 * 1024 * 1024 * 1024,
                    backend: GpuBackend::Cuda,
                }),
                None,
                1.0,
            ),
            worker(
                p2,
                2,
                0.0,
                4.0,
                8 * 1024 * 1024 * 1024,
                Some(GpuRequirement {
                    vram_min_bytes: 4 * 1024 * 1024 * 1024,
                    backend: GpuBackend::Metal,
                }),
                None,
                1.0,
            ),
        ];
        let spec = ResourceSpec {
            cpu_cores: 1.0,
            memory_bytes: 1024,
            gpu: Some(GpuRequirement {
                vram_min_bytes: 1024,
                backend: GpuBackend::Metal,
            }),
            ..ResourceSpec::default()
        };
        let result = choose(&workers, &spec).unwrap();
        assert_eq!(
            result.peer_id, p2,
            "only Metal worker should match Metal spec"
        );
    }

    #[test]
    fn choose_returns_no_match_when_pool_empty_after_filter() {
        let p1 = peer(1); // 256 MiB — below threshold
        let workers = vec![worker(p1, 1, 0.0, 4.0, 256 * 1024 * 1024, None, None, 1.0)];
        let spec = ResourceSpec {
            cpu_cores: 1.0,
            memory_bytes: 8 * 1024 * 1024 * 1024,
            ..ResourceSpec::default()
        };
        assert!(matches!(
            choose(&workers, &spec),
            Err(PlacementError::NoMatch(_))
        ));
    }

    #[test]
    fn choose_prefers_low_load_among_equal_locality() {
        let p1 = peer(1); // load 0.9
        let p2 = peer(2); // load 0.1
                          // Same rtt_ms (both LAN) so locality is identical; load should decide.
        let workers = vec![
            worker(p1, 1, 0.9, 4.0, 8 * 1024 * 1024 * 1024, None, None, 1.0),
            worker(p2, 1, 0.1, 4.0, 8 * 1024 * 1024 * 1024, None, None, 1.0),
        ];
        let result = choose(&workers, &basic_spec()).unwrap();
        assert_eq!(result.peer_id, p2, "low-load worker should win");
    }

    #[test]
    fn gpu_any_backend_matches_metal_and_cuda() {
        // Both Metal and CUDA workers must pass the GpuBackend::Any filter.
        // Use rtt=1 vs rtt=100 so locality strongly separates them.
        let p_metal = peer(1);
        let p_cuda = peer(2);
        let workers = vec![
            worker(
                p_metal,
                1, // LAN — locality 1.0
                0.0,
                4.0,
                8 * 1024 * 1024 * 1024,
                Some(GpuRequirement {
                    vram_min_bytes: 4 * 1024 * 1024 * 1024,
                    backend: GpuBackend::Metal,
                }),
                None,
                1.0,
            ),
            worker(
                p_cuda,
                100, // WAN — locality ~0.49
                0.0,
                4.0,
                8 * 1024 * 1024 * 1024,
                Some(GpuRequirement {
                    vram_min_bytes: 4 * 1024 * 1024 * 1024,
                    backend: GpuBackend::Cuda,
                }),
                None,
                1.0,
            ),
        ];
        let spec = ResourceSpec {
            cpu_cores: 1.0,
            memory_bytes: 1024,
            gpu: Some(GpuRequirement {
                vram_min_bytes: 1024,
                backend: GpuBackend::Any,
            }),
            ..ResourceSpec::default()
        };
        // Both satisfy GpuBackend::Any; p_metal wins on locality.
        let result = choose(&workers, &spec).unwrap();
        assert_eq!(
            result.peer_id, p_metal,
            "GpuBackend::Any should accept both Metal and CUDA"
        );
    }

    #[test]
    fn choose_rejects_worker_with_too_little_vram() {
        let p1 = peer(7);
        let workers = vec![worker(
            p1,
            1,
            0.0,
            4.0,
            8 * 1024 * 1024 * 1024,
            Some(GpuRequirement {
                vram_min_bytes: 2 * 1024 * 1024 * 1024,
                backend: GpuBackend::Metal,
            }),
            None,
            1.0,
        )];
        let spec = ResourceSpec {
            cpu_cores: 1.0,
            memory_bytes: 1024,
            gpu: Some(GpuRequirement {
                vram_min_bytes: 8 * 1024 * 1024 * 1024,
                backend: GpuBackend::Metal,
            }),
            ..ResourceSpec::default()
        };
        let err = choose(&workers, &spec).expect_err("under-VRAM must NoMatch");
        assert!(matches!(err, PlacementError::NoMatch(_)));
    }

    #[test]
    fn choose_rejects_npu_vendor_mismatch_case_insensitive() {
        let p1 = peer(8);
        let workers = vec![worker(
            p1,
            1,
            0.0,
            4.0,
            8 * 1024 * 1024 * 1024,
            None,
            Some(NpuRequirement {
                vendor: "Qualcomm".into(),
            }),
            1.0,
        )];
        let spec = ResourceSpec {
            cpu_cores: 1.0,
            memory_bytes: 1024,
            npu: Some(NpuRequirement {
                vendor: "apple".into(),
            }),
            ..ResourceSpec::default()
        };
        let err = choose(&workers, &spec).expect_err("npu mismatch must NoMatch");
        assert!(matches!(err, PlacementError::NoMatch(_)));
    }

    #[test]
    fn choose_npu_vendor_match_is_case_insensitive() {
        let p1 = peer(9);
        let workers = vec![worker(
            p1,
            1,
            0.0,
            4.0,
            8 * 1024 * 1024 * 1024,
            None,
            Some(NpuRequirement {
                vendor: "APPLE".into(),
            }),
            1.0,
        )];
        let spec = ResourceSpec {
            cpu_cores: 1.0,
            memory_bytes: 1024,
            npu: Some(NpuRequirement {
                vendor: "apple".into(),
            }),
            ..ResourceSpec::default()
        };
        let pick = choose(&workers, &spec).expect("case-insensitive match must succeed");
        assert_eq!(pick.peer_id, p1);
    }

    #[test]
    fn choose_no_workers_returns_no_workers_error() {
        let err = choose(&[], &basic_spec()).expect_err("empty pool must NoWorkers");
        assert!(matches!(err, PlacementError::NoWorkers));
    }

    #[test]
    fn choose_filters_nan_cpu_worker() {
        // A worker advertising `cpu_cores = NaN` (reachable via an
        // unauthenticated mDNS parse of "NaN") must be filtered out, not slip
        // through the CPU constraint because every comparison against NaN is
        // false.
        let p_nan = peer(1);
        let p_ok = peer(2);
        let workers = vec![
            worker(
                p_nan,
                1,
                0.0,
                f32::NAN,
                8 * 1024 * 1024 * 1024,
                None,
                None,
                1.0,
            ),
            worker(p_ok, 1, 0.0, 4.0, 8 * 1024 * 1024 * 1024, None, None, 1.0),
        ];
        let pick = choose(&workers, &basic_spec()).unwrap();
        assert_eq!(pick.peer_id, p_ok, "NaN-cpu worker must be filtered out");

        // When the NaN worker is the *only* candidate, placement fails closed.
        let only_nan = vec![worker(
            p_nan,
            1,
            0.0,
            f32::NAN,
            8 * 1024 * 1024 * 1024,
            None,
            None,
            1.0,
        )];
        assert!(matches!(
            choose(&only_nan, &basic_spec()),
            Err(PlacementError::NoMatch(_))
        ));
    }

    #[test]
    fn choose_poisoned_worker_cannot_outrank_honest() {
        // Poisoned advert: non-finite `load` and hugely-negative `cost` — the
        // values an unauthenticated mDNS packet can inject. Give the poisoned
        // worker the *lower* peer_id so a broken tie-break would hand it the
        // win; correct guards must still pick the honest worker on score.
        let honest = peer(1);
        let poison = peer(2);
        let workers = vec![
            worker(honest, 1, 0.1, 4.0, 8 * 1024 * 1024 * 1024, None, None, 1.0),
            // NaN load ⇒ load_term 0 (worst); negative cost ⇒ clamped to 0
            // (no bonus). It cannot beat an honest, lightly-loaded node.
            worker(
                poison,
                1,
                f32::NAN,
                4.0,
                8 * 1024 * 1024 * 1024,
                None,
                None,
                -1000.0,
            ),
        ];
        let pick = choose(&workers, &basic_spec()).unwrap();
        assert_eq!(
            pick.peer_id, honest,
            "poisoned load/cost advert must not outrank an honest worker"
        );
    }

    #[test]
    fn choose_is_stable_lowest_peer_id_on_tie() {
        // Two byte-for-byte identical workers must yield the *same* winner —
        // the lowest peer_id — no matter what order the pool hands them over.
        let p1 = peer(1);
        let p2 = peer(2);
        let lowest = p1.min(p2);
        let w1 = worker(p1, 1, 0.1, 4.0, 8 * 1024 * 1024 * 1024, None, None, 1.0);
        let w2 = worker(p2, 1, 0.1, 4.0, 8 * 1024 * 1024 * 1024, None, None, 1.0);

        let forward = choose(&[w1.clone(), w2.clone()], &basic_spec()).unwrap();
        let reversed = choose(&[w2, w1], &basic_spec()).unwrap();
        assert_eq!(forward.peer_id, lowest);
        assert_eq!(
            reversed.peer_id, lowest,
            "tie-break must be order-independent (lowest peer_id wins)"
        );
    }

    #[test]
    fn rank_orders_best_first_and_agrees_with_choose() {
        let spec = ResourceSpec::default();
        let workers = vec![
            worker(peer(3), 150, 0.0, 4.0, 0, None, None, 0.0),
            worker(peer(1), 1, 0.9, 4.0, 0, None, None, 0.0),
            worker(peer(2), 1, 0.0, 4.0, 0, None, None, 0.0),
        ];
        let ranked = rank(&workers, &spec).expect("rank");
        assert_eq!(ranked.len(), 3);
        assert!(ranked.windows(2).all(|w| w[0].score >= w[1].score));
        assert_eq!(ranked[0].peer_id, peer(2), "idle LAN worker is best");
        assert_eq!(choose(&workers, &spec).unwrap().peer_id, ranked[0].peer_id);
        assert!(matches!(rank(&[], &spec), Err(PlacementError::NoWorkers)));
    }
}
