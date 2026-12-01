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
//! - `bandwidth_match` = 1.0 after filtering workers below the bandwidth minimum.
//! - `load` includes reported load plus in-flight submissions per advertised CPU core.
//! - `cost` = relative cost factor.

use std::cmp::Ordering;

use crate::worker::WorkerInfo;
use entangle_types::peer_id::PeerId;
use entangle_types::resource::{GpuBackend, ResourceSpec};

/// Tiny tasks keep the latency/load policy and never trigger measurement.
pub(crate) const MIN_UPLOAD_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy)]
pub(crate) enum UploadLink {
    Local,
    Measured(u64),
    Unknown,
}

impl UploadLink {
    fn score(self, bytes: usize, explore: bool) -> f32 {
        if bytes < MIN_UPLOAD_BYTES {
            return 1.0;
        }
        match self {
            Self::Local => 1.0,
            // Half of the bandwidth weight at 250ms predicted upload time.
            Self::Measured(bps) => (1.0 / (1.0 + bytes as f64 * 32.0 / bps as f64)) as f32,
            Self::Unknown if explore => 1.0,
            Self::Unknown => 0.0,
        }
    }
}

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
    #[error("no live workers in pool")]
    NoWorkers,
    /// Workers exist but none satisfies the resource spec.
    #[error("no worker satisfies the resource spec: {0}")]
    NoMatch(String),
}

/// Choose the best worker for `spec` using a greedy multi-criteria score.
///
/// Returns [`PlacementError::NoWorkers`] when the slice is empty, or
/// [`PlacementError::NoMatch`] when no worker meets the hard constraints.
pub fn choose(
    workers: &[WorkerInfo],
    spec: &ResourceSpec,
) -> Result<PlacementChoice, PlacementError> {
    choose_from(
        workers.iter().map(|w| (w, 0, UploadLink::Unknown, ())),
        spec,
        0,
        false,
        |_| true,
    )
    .map(|(choice, ())| choice)
}

pub(crate) fn choose_from<'a, T>(
    workers: impl Iterator<Item = (&'a WorkerInfo, usize, UploadLink, T)>,
    spec: &ResourceSpec,
    upload_bytes: usize,
    explore: bool,
    ready: impl Fn(&T) -> bool,
) -> Result<(PlacementChoice, T), PlacementError> {
    let mut workers = workers.peekable();
    if workers.peek().is_none() {
        return Err(PlacementError::NoWorkers);
    }

    let (w_fit, w_local, w_bw, w_load, w_cost) = (1.0_f32, 0.6, 0.4, 0.5, 0.3);

    let best = workers
        .filter(|(w, ..)| satisfies(w, spec))
        .map(|(w, in_flight, link, reservation)| {
            let locality = if w.rtt_ms < 5 {
                1.0
            } else if w.rtt_ms >= 200 {
                0.0
            } else {
                1.0 - (w.rtt_ms.saturating_sub(5) as f32) / 195.0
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
            // Device-advertised bandwidth only affects the existing hard filter.
            let pending_load = in_flight as f32 / w.cpu_cores.max(1.0);
            let score = w_fit
                + w_local * locality
                + w_bw * link.score(upload_bytes, explore)
                + w_load * (load_term - pending_load)
                - w_cost * cost;
            (score, w, in_flight, link, reservation)
        })
        .filter(|(score, ..)| score.is_finite())
        .max_by(|a, b| {
            // A transient zero is a preference, after hard eligibility. A sole
            // eligible worker can still accept a session freed since its report.
            ready(&a.4)
                .cmp(&ready(&b.4))
                .then_with(|| a.0.total_cmp(&b.0))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| b.1.peer_id.cmp(&a.1.peer_id))
        });

    let (top_score, top_worker, in_flight, link, reservation) =
        best.ok_or_else(|| PlacementError::NoMatch(format!("{spec:?}")))?;

    let bandwidth_label = if upload_bytes >= MIN_UPLOAD_BYTES {
        "advertised_bw"
    } else {
        "bw"
    };
    let upload = if upload_bytes >= MIN_UPLOAD_BYTES {
        match link {
            UploadLink::Local => ", upload=local".to_string(),
            UploadLink::Unknown => ", measured_upload_bps=unknown".to_string(),
            UploadLink::Measured(bps) => format!(", measured_upload_bps={bps}"),
        }
    } else {
        String::new()
    };
    Ok((
        PlacementChoice {
            peer_id: top_worker.peer_id,
            score: top_score,
            reason: format!(
                "fit ok, rtt={}ms, {bandwidth_label}={} bps, load={:.2}, cost={:.2}, in_flight={in_flight}{upload}",
                top_worker.rtt_ms,
                top_worker.network_bandwidth_bps,
                top_worker.load,
                top_worker.cost,
            ),
        },
        reservation,
    ))
}

/// Returns `true` if `w` meets all hard resource constraints in `spec`.
pub(crate) fn satisfies(w: &WorkerInfo, spec: &ResourceSpec) -> bool {
    // Reject the worker unless `cpu_cores` is strictly comparable AND at least
    // `spec.cpu_cores`. `partial_cmp` returns `None` for a NaN `cpu_cores`, which
    // fails the `matches!` and rejects the worker — the incomparable case is made
    // explicit rather than hidden inside a negated float comparison.
    if !matches!(
        w.cpu_cores.partial_cmp(&spec.cpu_cores),
        Some(Ordering::Greater | Ordering::Equal)
    ) {
        return false;
    }
    if w.memory_bytes < spec.memory_bytes || w.network_bandwidth_bps < spec.network_bandwidth_bps {
        return false;
    }
    if let Some(req) = &spec.gpu {
        let Some(have) = &w.gpu else {
            return false;
        };
        if have.vram_min_bytes < req.vram_min_bytes {
            return false;
        }
        if !backend_matches(have.backend, req.backend) {
            return false;
        }
    }
    if let Some(req) = &spec.npu {
        let Some(have) = &w.npu else {
            return false;
        };
        if !req.vendor.is_empty() && !req.vendor.eq_ignore_ascii_case(&have.vendor) {
            return false;
        }
    }
    true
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
    fn bandwidth_minimum_is_required_even_when_the_slower_worker_scores_better() {
        let mut slower = worker(peer(1), 1, 0.0, 4.0, 1024, None, None, 0.0);
        slower.network_bandwidth_bps = 999;
        let mut exact = worker(peer(2), 200, 1.0, 4.0, 1024, None, None, 5.0);
        exact.network_bandwidth_bps = 1000;
        let spec = ResourceSpec {
            network_bandwidth_bps: 1000,
            ..basic_spec()
        };

        assert!(matches!(
            choose(std::slice::from_ref(&slower), &spec),
            Err(PlacementError::NoMatch(_))
        ));
        let expected = exact.peer_id;
        assert_eq!(choose(&[slower, exact], &spec).unwrap().peer_id, expected);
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
}
