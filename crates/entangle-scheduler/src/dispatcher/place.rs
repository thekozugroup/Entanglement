//! Which node an attempt of a task goes to: the dispatcher's side of
//! [`crate::reserve`].

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use entangle_types::peer_id::PeerId;
use entangle_types::resource::ResourceSpec;
use entangle_types::task::{IntegrityPolicy, OneShotTask};

use super::{AttemptEnd, DispatchError, Dispatcher, SlotCtx};
use crate::integrity::{deterministic_quorum, pair_count, ReplicaBytes, ReplicaResult};
use crate::placement::{
    resource_gaps, ExcludedNode, Exclusion, NoMatch, PlacementChoice, PlacementError,
};
use crate::report::{NodeCapabilities, PluginState};
use crate::report_poll::ReportPoller;
use crate::reserve::{PlacementRequest, PlacementView};
use crate::retry::RetryCause;
use crate::wire::RemoteErrorCode;
use crate::worker::Reservation;

/// How long a task that nobody seems to be able to run waits for new reports,
/// at most; never longer than half of its own time.
const MAX_REFRESH_WAIT: Duration = Duration::from_secs(2);

/// How often a task moves on because a node did no work, for example because
/// the plugin is not loaded there. Each move sends the input again.
pub const MAX_REFUSALS: usize = 8;

/// A node chosen for an attempt, with the attempt counted on it.
pub(super) type Placed = (PlacementChoice, Reservation);

/// The nodes of a replicated task.
pub(super) struct Replicas {
    /// Distinct nodes, best first. This node is among them only if the task
    /// prefers it.
    pub nodes: Vec<Placed>,
    /// Why this node cannot run the replicas for which there is no node.
    pub local_gap: Option<PlacementError>,
}

/// What `task` needs from a node.
pub(super) fn request_of<'a>(
    task: &'a OneShotTask,
    exclude: &'a HashSet<PeerId>,
) -> PlacementRequest<'a> {
    PlacementRequest {
        plugin: &task.plugin,
        stream: false,
        resources: &task.resources,
        kind: task.integrity.kind(),
        allowlist: match &task.integrity {
            IntegrityPolicy::TrustedExecutor { allowlist } => Some(allowlist),
            _ => None,
        },
        prefer: &task.affinity.prefer,
        component: task.component.as_ref(),
        exclude,
        needs_free_slot: false,
    }
}

fn asks_for_nothing(spec: &ResourceSpec) -> bool {
    spec.cpu_cores == 0.0
        && spec.memory_bytes == 0
        && spec.gpu.is_none()
        && spec.npu.is_none()
        && spec.custom.values().all(|need| *need == 0.0)
}

/// A refusal with `why`, as a reason not to choose the node.
const fn refusal(why: RemoteErrorCode) -> Exclusion {
    match why {
        RemoteErrorCode::PluginNotLoaded => Exclusion::PluginRefused,
        other => Exclusion::Refused(other),
    }
}

/// Say of the nodes that answered and did no work what they answered, instead
/// of only that they were asked already.
fn name_refusals(
    mut error: PlacementError,
    refused: &[(PeerId, RemoteErrorCode)],
) -> PlacementError {
    if let PlacementError::NoMatch(no_match) = &mut error {
        for node in &mut no_match.nodes {
            let answer = refused.iter().find(|(peer, _)| *peer == node.peer_id);
            if let (Some((_, why)), [Exclusion::Used]) = (answer, node.reasons.as_slice()) {
                node.reasons = vec![refusal(*why)];
            }
        }
    }
    error
}

/// The replicas without which `policy` accepts nothing.
fn least_replicas(policy: &IntegrityPolicy) -> usize {
    match policy {
        IntegrityPolicy::Deterministic { replicas } => deterministic_quorum(*replicas),
        IntegrityPolicy::SemanticEquivalent {
            replicas, quorum, ..
        } => (1..=usize::from(*replicas))
            .find(|n| pair_count(*n) >= usize::from(*quorum))
            .unwrap_or(usize::from(*replicas)),
        _ => 1,
    }
}

impl Dispatcher {
    /// Make this node a candidate for its own tasks, under the same checks as
    /// every other: hardware, plugins, slots, cost.
    ///
    /// Without this the dispatcher knows nothing about its own node. It then
    /// runs a task on its kernel only when it knows no worker that the task
    /// allows, or has no transport, and only if the task asks for no
    /// resources.
    #[must_use]
    pub fn with_local(mut self, node: Arc<NodeCapabilities>) -> Self {
        self.local = Some(node);
        self
    }

    /// Ask the workers for new reports before a task is refused because
    /// nobody can run it.
    #[must_use]
    pub fn with_reports(mut self, reports: Arc<ReportPoller>) -> Self {
        self.reports = Some(reports);
        self
    }

    pub(super) fn view(&self) -> PlacementView<'_> {
        PlacementView {
            ttl: self.worker_ttl,
            reputation: self.verifier.reputation(),
            local: self.local.as_deref().map(|n| (self.local_peer_id, n)),
            remote: self.connected_remote().is_some(),
        }
    }

    /// Get new reports, if there is somebody to ask. `false`: nothing can have
    /// changed.
    async fn refresh_reports(&self, time_left: Duration) -> bool {
        match &self.reports {
            Some(reports) if self.connected_remote().is_some() => {
                reports.refresh(MAX_REFRESH_WAIT.min(time_left / 2)).await;
                true
            }
            _ => false,
        }
    }

    /// [`Dispatcher::refresh_reports`] before `task` has started: the time it
    /// took is taken from the task's own.
    async fn refresh_for(&self, task: &mut OneShotTask) -> bool {
        let started = Instant::now();
        let refreshed = self
            .refresh_reports(Duration::from_millis(task.timeout_ms))
            .await;
        let waited = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        task.timeout_ms = task.timeout_ms.saturating_sub(waited).max(1);
        refreshed
    }

    /// The node for a task with one replica.
    pub(super) async fn place(&self, task: &mut OneShotTask) -> Result<Placed, DispatchError> {
        let nobody = HashSet::new();
        // In strict mode a worker is chosen also when nothing can reach it,
        // so that the caller can report that.
        let view = PlacementView {
            remote: self.connected_remote().is_some() || self.strict_remote,
            ..self.view()
        };
        let mut refusal = match self.workers.reserve(&request_of(task, &nobody), &view) {
            Ok(placed) => return Ok(placed),
            Err(e) => e,
        };
        if self.refresh_for(task).await {
            refusal = match self.workers.reserve(&request_of(task, &nobody), &view) {
                Ok(placed) => return Ok(placed),
                Err(e) => e,
            };
        }
        let nobody_else = self.connected_remote().is_none() || {
            let allowlist = request_of(task, &nobody).allowlist;
            let mut live = self.workers.live(self.worker_ttl).into_iter();
            !live.any(|w| allowlist.is_none_or(|a| a.contains(&w.peer_id)))
        };
        if self.local.is_none() && nobody_else && asks_for_nothing(&task.resources) {
            tracing::debug!(
                plugin = %task.plugin,
                "no worker, or no transport to one; running the task on the local kernel"
            );
            let choice = PlacementChoice {
                peer_id: self.local_peer_id,
                score: 0.0,
                reason: "no workers — falling back to local".into(),
            };
            return Ok((choice, self.workers.hold(self.local_peer_id)));
        }
        Err(refusal.into())
    }

    /// The nodes for the `n` replicas of `task`: distinct workers first, and
    /// this node for the rest. A task that prefers this node gets it for one
    /// replica by the order that holds for every node. Fails when this node
    /// cannot run the rest and the others alone cannot reach the quorum.
    pub(super) async fn place_replicas(
        &self,
        n: usize,
        task: &mut OneShotTask,
    ) -> Result<Replicas, DispatchError> {
        let me = self.local_peer_id;
        let here = self
            .view()
            .local
            .filter(|_| task.affinity.prefer.contains(&me));
        let exclude: HashSet<PeerId> = here.is_none().then_some(me).into_iter().collect();
        let view = PlacementView {
            local: here,
            remote: self.connected_remote().is_some() || self.strict_remote,
            ..self.view()
        };
        let least = least_replicas(&task.integrity);
        let (mut nodes, mut refusal) =
            self.workers
                .reserve_many(n, &request_of(task, &exclude), &view);
        if nodes.len() < least && self.local_gaps(task).is_some() && self.refresh_for(task).await {
            // Give the places back before others are taken.
            nodes.clear();
            (nodes, refusal) = self
                .workers
                .reserve_many(n, &request_of(task, &exclude), &view);
        }
        let found = nodes.len();
        let local_gap = self.local_gaps(task).filter(|_| found < n).map(|reasons| {
            let mut nodes = match refusal {
                PlacementError::NoMatch(refusal) => refusal.nodes,
                PlacementError::NoWorkers => Vec::new(),
            };
            nodes.retain(|n| n.peer_id != self.local_peer_id);
            nodes.insert(
                0,
                ExcludedNode {
                    peer_id: self.local_peer_id,
                    name: None,
                    reasons,
                },
            );
            PlacementError::NoMatch(Box::new(NoMatch {
                plugin: Some(task.plugin.clone()),
                found,
                needed: least,
                nodes,
            }))
        });
        match local_gap {
            Some(gap) if found < least => Err(gap.into()),
            local_gap => Ok(Replicas { nodes, local_gap }),
        }
    }

    /// Why this node cannot run a replica of `task`, if so.
    fn local_gaps(&self, task: &OneShotTask) -> Option<Vec<Exclusion>> {
        let Some(node) = &self.local else {
            // Nothing is known about this node.
            return (!asks_for_nothing(&task.resources)).then(|| vec![Exclusion::HardwareUnknown]);
        };
        let mut gaps = resource_gaps(node.worker_info(), &task.resources);
        match node.knows(&task.plugin, false) {
            PluginState::Loaded | PluginState::Unknown => {}
            PluginState::OtherKind => gaps.push(Exclusion::PluginKind { stream: false }),
            PluginState::Missing => gaps.push(Exclusion::PluginMissing),
        }
        if let Some(asked) = task.component {
            if node.component(&task.plugin).is_some_and(|c| c != asked) {
                gaps.push(Exclusion::OtherComponent);
            }
        }
        (!gaps.is_empty()).then_some(gaps)
    }

    /// Whether this node can re-run `task` for a spot-check.
    pub(super) fn can_recheck(&self, task: &OneShotTask) -> bool {
        match &self.local {
            Some(_) => self.local_gaps(task).is_none(),
            None => self.kernel.plugin_world(&task.plugin) == Some("plugin"),
        }
    }

    /// The workers that could run `task` and are not among `exclude`.
    pub(super) fn other_workers(
        &self,
        task: &OneShotTask,
        exclude: &HashSet<PeerId>,
    ) -> Vec<PeerId> {
        let view = PlacementView {
            local: None,
            ..self.view()
        };
        let mut workers = self.workers.candidates(&request_of(task, exclude), &view);
        workers.retain(|p| *p != self.local_peer_id);
        workers
    }

    /// A node for a retry or, with `backup`, for a backup copy, claimed as a
    /// replica holder: the best that holds no replica of the task and was not
    /// tried for this one; for a single-replica task that was lost after the
    /// request was sent, `lost`, the worker it was lost on, when there is no
    /// other.
    pub(super) fn claim_failover(
        &self,
        ctx: &SlotCtx,
        tried: &HashSet<PeerId>,
        backup: bool,
        lost: Option<PeerId>,
    ) -> Option<Reservation> {
        match (self.claim(ctx, tried, backup), lost) {
            (Ok(place), _) => Some(place),
            // Only while it is still eligible: live in the pool, its
            // reputation not `Excluded`, resources as before.
            (Err(_), Some(lost)) if !ctx.replicated => {
                let (only, nobody) = ([lost], HashSet::new());
                let request = PlacementRequest {
                    allowlist: Some(&only),
                    ..request_of(&ctx.task, &nobody)
                };
                let (_, place) = self.workers.reserve(&request, &self.view()).ok()?;
                Some(place)
            }
            _ => None,
        }
    }

    /// The best node that has nothing to do with the task yet, claimed as a
    /// replica holder.
    fn claim(
        &self,
        ctx: &SlotCtx,
        tried: &HashSet<PeerId>,
        needs_free_slot: bool,
    ) -> Result<Reservation, PlacementError> {
        loop {
            let mut exclude = ctx.holders.lock().clone();
            exclude.extend(tried);
            let request = PlacementRequest {
                needs_free_slot,
                ..request_of(&ctx.task, &exclude)
            };
            let (_, place) = self.workers.reserve(&request, &self.view())?;
            // Another slot of the task may have claimed it since.
            if ctx.holders.lock().insert(place.peer()) {
                return Ok(place);
            }
        }
    }

    /// The next node after `refused` nodes, the last one just now, did no
    /// work. The error names them and what they answered. A replica for which
    /// no other worker is left runs here, also next to others of the same
    /// task, as in [`Dispatcher::place_replicas`].
    pub(super) async fn after_refusal(
        &self,
        ctx: &SlotCtx,
        tried: &HashSet<PeerId>,
        refused: &[(PeerId, RemoteErrorCode)],
    ) -> Result<Reservation, PlacementError> {
        let here = || {
            let me = self.local_peer_id;
            let can = ctx.replicated
                && !refused.iter().any(|(peer, _)| *peer == me)
                && self.local_gaps(&ctx.task).is_none();
            can.then(|| {
                ctx.holders.lock().insert(me);
                self.workers.hold(me)
            })
        };
        if refused.len() > MAX_REFUSALS {
            if let Some(place) = here() {
                return Ok(place);
            }
            let names = self.workers.snapshot(self.worker_ttl);
            return Err(PlacementError::NoMatch(Box::new(NoMatch {
                plugin: Some(ctx.task.plugin.clone()),
                nodes: refused
                    .iter()
                    .map(|(peer, why)| ExcludedNode {
                        peer_id: *peer,
                        name: Some(
                            names
                                .get(peer)
                                .map_or_else(String::new, |w| w.info.display_name.clone()),
                        ),
                        reasons: vec![refusal(*why)],
                    })
                    .collect(),
                ..NoMatch::default()
            })));
        }
        let nobody = match self.claim(ctx, tried, false) {
            Ok(place) => return Ok(place),
            Err(e) => e,
        };
        if let Some(place) = here() {
            return Ok(place);
        }
        let left = ctx.deadline.saturating_duration_since(Instant::now());
        if self.refresh_reports(left).await && Instant::now() < ctx.deadline {
            return self
                .claim(ctx, tried, false)
                .map_err(|e| name_refusals(e, refused));
        }
        Err(name_refusals(nobody, refused))
    }

    /// One attempt on this node's kernel.
    pub(super) async fn local_attempt(&self, task: &OneShotTask, ctx: &SlotCtx) -> AttemptEnd {
        let mut replica = if ctx.replicated {
            self.local_replica(task, &ctx.envelope).await
        } else {
            // Enforce the task's policy on the local kernel (TrustedExecutor
            // allowlist, Deterministic { 0 | 1 } as a single invocation).
            let run = async {
                let task = self.checked_here(task)?;
                let run = self.kernel.invoke_with_integrity(&task, self.local_peer_id);
                run.await.map_err(DispatchError::from)
            };
            let outcome = run.await.map(|out| ReplicaBytes {
                bytes: out.output,
                observed_policy_hash: ctx.envelope.recompute_hash(),
                component: Some(out.component),
            });
            ReplicaResult {
                peer: self.local_peer_id,
                remote: false,
                outcome,
            }
        };
        // Unloaded or replaced since it was chosen. If a revocation did that, no other
        // node gets the task. Without a description of this node it was not
        // chosen for the plugin, and the error of the kernel stands.
        let not_loaded = matches!(
            &replica.outcome,
            Err(DispatchError::Runtime(
                entangle_runtime::RuntimeError::NotLoaded(_)
                    | entangle_runtime::RuntimeError::ComponentMismatch { .. }
            ))
        );
        let revoked = match self.kernel.check_publisher(&task.plugin) {
            Err(revoked) if not_loaded => {
                replica.outcome = Err(revoked.into());
                true
            }
            _ => false,
        };
        let refused = not_loaded && !revoked && self.local.is_some();
        AttemptEnd {
            replica,
            cause: refused.then_some(RetryCause::Refused),
            not_started: revoked,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::{WorkerInfo, WorkerPool};
    use entangle_runtime::{Kernel, KernelConfig};
    use entangle_signing::{IdentityKeyPair, Keyring, RevocationSet};

    /// A task that was placed here just before the revocation unloaded its
    /// plugin fails with that reason and does not move on.
    #[tokio::test]
    async fn a_task_that_a_revocation_overtakes_here_does_not_move_on() {
        let publisher = IdentityKeyPair::generate();
        let mut set = RevocationSet::new();
        set.revoke(publisher.fingerprint(), "", 0, &IdentityKeyPair::generate())
            .unwrap();
        let mut keyring = Keyring::new();
        keyring.apply_revocations(&set);
        let kernel = Arc::new(Kernel::new(KernelConfig::default(), keyring).unwrap());
        kernel.apply_revocations().await.unwrap();

        let me = PeerId::from_public_key_bytes(&[1; 32]);
        let info = WorkerInfo {
            peer_id: me,
            display_name: "me".into(),
            cpu_cores: 1.0,
            memory_bytes: 0,
            gpu: None,
            npu: None,
            network_bandwidth_bps: 0,
            rtt_ms: 0,
            load: 0.0,
            cost: 1.0,
            custom: Default::default(),
        };
        let node = Arc::new(NodeCapabilities::new(Arc::clone(&kernel), info));
        let d = Dispatcher::new(WorkerPool::new(), kernel, me).with_local(node);
        let attempt = |publisher: String| {
            let id = format!("{publisher}/demo@0.1.0").parse().unwrap();
            let task = Arc::new(OneShotTask::with_defaults(id, Vec::new()));
            let ctx = SlotCtx {
                envelope: Arc::new(d.verifier.validate_submit(&task.integrity).unwrap()),
                task,
                deadline: Instant::now() + Duration::from_secs(60),
                replicated: false,
                holders: Arc::default(),
                threshold: None,
            };
            let d = &d;
            async move { d.local_attempt(&ctx.task, &ctx).await }
        };

        let end = attempt(publisher.fingerprint_hex()).await;
        assert!(matches!(
            end.replica.outcome,
            Err(DispatchError::PublisherRevoked(_))
        ));
        assert_eq!((end.cause, end.not_started), (None, true));
        // Unloaded for another reason, it does.
        let end = attempt(IdentityKeyPair::generate().fingerprint_hex()).await;
        assert_eq!(end.cause, Some(RetryCause::Refused));
    }
}
