//! Choosing a node for an attempt and counting the attempt on it, in one
//! step.
//!
//! [`WorkerPool::reserve`] leaves out every node that cannot run the task,
//! orders the others, and counts one more attempt on the best one before it
//! gives the pool's lock back. Tasks that are placed at the same time
//! therefore see each other and spread over the nodes. The count is taken
//! back when the [`Reservation`] is dropped.
//!
//! # Order
//!
//! 1. a worker that did not answer the last question for a report comes after
//!    all others: one that is switched off looks idle for ever;
//! 2. a node with a free task slot before a full one;
//! 3. the nodes that the task prefers, in the order it names them;
//! 4. a node that is known to have the plugin before one of which this is not
//!    known;
//! 5. among full nodes the one with the lower load;
//! 6. the higher [score](crate::placement);
//! 7. this node, because nothing has to be sent;
//! 8. the lower peer id.
//!
//! Task slots are advice. A node that is full still runs what it is given,
//! so a task never fails because every node is busy.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use entangle_types::peer_id::PeerId;
use entangle_types::plugin_id::PluginId;
use entangle_types::resource::ResourceSpec;
use entangle_types::task::PolicyKind;

use crate::placement::{
    reason, resource_gaps, score, ExcludedNode, Exclusion, NoMatch, PlacementChoice, PlacementError,
};
use crate::report::{NodeCapabilities, PluginState};
use crate::reputation::ReputationStore;
use crate::worker::{Entry, Inner, Knows, ReportStatus, Reservation, WorkerInfo, WorkerPool};

/// What an attempt needs from a node.
#[derive(Clone, Copy, Debug)]
pub struct PlacementRequest<'a> {
    /// The plugin.
    pub plugin: &'a PluginId,
    /// Whether it runs as a stream.
    pub stream: bool,
    /// The resources the task asks for.
    pub resources: &'a ResourceSpec,
    /// The kind of its integrity policy, for which a node's reputation must
    /// not be excluded.
    pub kind: PolicyKind,
    /// The only nodes that may run it, if it names them.
    pub allowlist: Option<&'a [PeerId]>,
    /// The nodes it prefers, the best first. This orders the nodes that can
    /// run the task and makes none eligible.
    pub prefer: &'a [PeerId],
    /// The component that must run. A node that reports another one for the
    /// plugin is left out; one that reports none is asked.
    pub component: Option<&'a [u8; 32]>,
    /// Nodes that hold or had a copy of the same task.
    pub exclude: &'a HashSet<PeerId>,
    /// Take only a node with a free slot (backup copies).
    pub needs_free_slot: bool,
}

/// What the choice is made from, besides the pool.
#[derive(Clone, Copy, Debug)]
pub struct PlacementView<'a> {
    /// How old an entry of the pool may be.
    pub ttl: Duration,
    /// What this node observed about its peers.
    pub reputation: &'a ReputationStore,
    /// This node, if it is a candidate.
    pub local: Option<(PeerId, &'a NodeCapabilities)>,
    /// Whether a transport to other nodes runs. Without one they are left
    /// out.
    pub remote: bool,
}

/// A node that can run the task, with what decides the order.
struct Candidate {
    info: WorkerInfo,
    /// `false`: the hardware in `info` is an assumption.
    hardware_known: bool,
    silent: bool,
    occupied: u32,
    slots: u32,
    /// Its place among the preferred nodes; `usize::MAX` for all others.
    preference: usize,
    known: bool,
    local: bool,
    score: f32,
}

impl Candidate {
    fn full(&self) -> bool {
        self.occupied >= self.slots
    }

    /// See the module docs.
    fn order(&self, other: &Self) -> std::cmp::Ordering {
        self.silent
            .cmp(&other.silent)
            .then(self.full().cmp(&other.full()))
            .then(self.preference.cmp(&other.preference))
            .then(other.known.cmp(&self.known))
            .then_with(|| {
                if self.full() && other.full() {
                    self.info.load.total_cmp(&other.info.load)
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then(other.score.total_cmp(&self.score))
            .then(other.local.cmp(&self.local))
            .then(self.info.peer_id.cmp(&other.info.peer_id))
    }
}

/// What is evaluated before the pool's lock is taken, because it reads other
/// locks or a file.
struct Answers {
    /// The peers that may be given work, with the reputation of those that
    /// are excluded for it.
    admitted: HashMap<PeerId, Option<f64>>,
    local: Option<LocalAnswers>,
    plugin: String,
}

struct LocalAnswers {
    peer: PeerId,
    info: WorkerInfo,
    plugin: PluginState,
    component: Option<[u8; 32]>,
    running: u32,
    slots: u32,
}

impl WorkerPool {
    /// Choose the best node for `request` and count an attempt on it.
    ///
    /// Fails with [`PlacementError::NoMatch`], which says for every node what
    /// speaks against it, or with [`PlacementError::NoWorkers`] when no node
    /// is known at all.
    pub fn reserve(
        &self,
        request: &PlacementRequest<'_>,
        view: &PlacementView<'_>,
    ) -> Result<(PlacementChoice, Reservation), PlacementError> {
        let (mut chosen, refusal) = self.reserve_many(1, request, view);
        match chosen.pop() {
            Some(first) => Ok(first),
            None => Err(refusal),
        }
    }

    /// The best `n` nodes, or as many as there are, best first, with an
    /// attempt counted on each. The error says what speaks against the
    /// others.
    pub fn reserve_many(
        &self,
        n: usize,
        request: &PlacementRequest<'_>,
        view: &PlacementView<'_>,
    ) -> (Vec<(PlacementChoice, Reservation)>, PlacementError) {
        let answers = self.answers(request, view);
        let mut inner = self.inner.write();
        let (mut candidates, excluded) = evaluate(&inner, request, view, &answers);
        candidates.sort_by(Candidate::order);
        let chosen = candidates
            .into_iter()
            .take(n)
            .map(|c| {
                let choice = PlacementChoice {
                    peer_id: c.info.peer_id,
                    score: c.score,
                    reason: if c.local {
                        format!("this node, {}", reason(&c.info))
                    } else {
                        reason(&c.info)
                    },
                };
                (choice, inner.hold(c.info.peer_id))
            })
            .collect();
        drop(inner);
        (chosen, refusal(request, excluded))
    }

    /// Every node that can run `request`, in no particular order and without
    /// counting anything.
    pub fn candidates(
        &self,
        request: &PlacementRequest<'_>,
        view: &PlacementView<'_>,
    ) -> Vec<PeerId> {
        let answers = self.answers(request, view);
        let (candidates, _) = evaluate(&self.inner.read(), request, view, &answers);
        candidates.into_iter().map(|c| c.info.peer_id).collect()
    }

    fn answers(&self, request: &PlacementRequest<'_>, view: &PlacementView<'_>) -> Answers {
        let peers: Vec<PeerId> = self.inner.read().workers.keys().copied().collect();
        Answers {
            admitted: self
                .admitted(peers.into_iter())
                .into_iter()
                .map(|peer| {
                    let excluded = (!view.reputation.is_eligible(&peer, request.kind))
                        .then(|| view.reputation.get(&peer, request.kind));
                    (peer, excluded)
                })
                .collect(),
            local: view.local.map(|(peer, node)| LocalAnswers {
                peer,
                info: WorkerInfo {
                    peer_id: peer,
                    // Nothing is sent to this node.
                    network_bandwidth_bps: u64::MAX,
                    ..node.worker_info().clone()
                },
                plugin: node.knows(request.plugin, request.stream),
                component: request
                    .component
                    .and_then(|_| node.component(request.plugin)),
                running: node.running_tasks(),
                slots: node.task_slots(),
            }),
            plugin: request.plugin.to_string(),
        }
    }
}

fn refusal(request: &PlacementRequest<'_>, nodes: Vec<ExcludedNode>) -> PlacementError {
    if nodes.is_empty() {
        return PlacementError::NoWorkers;
    }
    PlacementError::NoMatch(Box::new(NoMatch {
        plugin: Some(request.plugin.clone()),
        nodes,
        ..NoMatch::default()
    }))
}

fn evaluate(
    inner: &Inner,
    request: &PlacementRequest<'_>,
    view: &PlacementView<'_>,
    answers: &Answers,
) -> (Vec<Candidate>, Vec<ExcludedNode>) {
    let mut candidates = Vec::new();
    let mut excluded = Vec::new();
    let preference = |peer: &PeerId| {
        let place = request.prefer.iter().position(|p| p == peer);
        place.unwrap_or(usize::MAX)
    };
    let other_component = |reported: Option<[u8; 32]>| {
        let differs = request
            .component
            .is_some_and(|asked| reported.is_some_and(|r| r != *asked));
        differs.then_some(Exclusion::OtherComponent)
    };
    let mut judge = |candidate: Candidate, mut reasons: Vec<Exclusion>| {
        let gaps = resource_gaps(&candidate.info, request.resources);
        if candidate.hardware_known {
            reasons.extend(gaps);
        } else if !gaps.is_empty() {
            reasons.push(Exclusion::HardwareUnknown);
        }
        if request
            .allowlist
            .is_some_and(|a| !a.contains(&candidate.info.peer_id))
        {
            reasons.push(Exclusion::NotAllowed);
        }
        if request.needs_free_slot && candidate.full() {
            reasons.push(Exclusion::Full);
        }
        // Said only of a node that nothing else speaks against.
        if reasons.is_empty() && request.exclude.contains(&candidate.info.peer_id) {
            reasons.push(Exclusion::Used);
        }
        if reasons.is_empty() && candidate.score.is_finite() {
            candidates.push(candidate);
        } else {
            excluded.push(ExcludedNode {
                peer_id: candidate.info.peer_id,
                name: (!candidate.local).then_some(candidate.info.display_name),
                reasons,
            });
        }
    };

    if let Some(local) = &answers.local {
        let held = inner.held(&local.peer);
        // A task of this dispatcher is counted by its reservation first and by
        // the kernel once it runs there: never add the two.
        let occupied = local.running.max(held);
        let mut info = local.info.clone();
        info.load = occupied as f32 / local.slots.max(1) as f32;
        let reasons = plugin_gap(local.plugin, request.stream)
            .into_iter()
            .chain(other_component(local.component));
        judge(
            Candidate {
                hardware_known: true,
                silent: false,
                occupied,
                slots: local.slots,
                preference: preference(&local.peer),
                known: true,
                local: true,
                score: score(&info, request.resources),
                info,
            },
            reasons.collect(),
        );
    }

    let local_peer = answers.local.as_ref().map(|l| l.peer);
    let mut peers: Vec<(&PeerId, &Entry)> = inner
        .workers
        .iter()
        .filter(|(peer, entry)| {
            entry.at.elapsed() < view.ttl
                && Some(**peer) != local_peer
                && answers.admitted.contains_key(peer)
        })
        .collect();
    peers.sort_by_key(|(peer, _)| **peer);
    for (peer, entry) in &peers {
        let held = inner.held(peer);
        let mut reasons = Vec::new();
        if !view.remote {
            reasons.push(Exclusion::NoTransport);
        }
        match entry.status {
            ReportStatus::OtherVersion(v) => reasons.push(Exclusion::OtherVersion(v)),
            ReportStatus::NotAuthorized => reasons.push(Exclusion::NotAuthorized),
            _ => {}
        }
        if let Some(Some(score)) = answers.admitted.get(peer) {
            reasons.push(Exclusion::Reputation {
                policy: request.kind,
                score: *score,
            });
        }
        let known = match entry.knows(request.plugin, &answers.plugin, request.stream) {
            Knows::Refused => {
                reasons.push(Exclusion::PluginRefused);
                false
            }
            Knows::Report(state) => {
                reasons.extend(plugin_gap(state, request.stream));
                state == PluginState::Loaded
            }
        };
        if request.component.is_some() {
            let reported = entry.component(&answers.plugin, request.stream);
            reasons.extend(other_component(reported));
        }
        let info = entry.info(held);
        judge(
            Candidate {
                hardware_known: entry.hardware_known(),
                silent: entry.status == ReportStatus::Failed,
                occupied: entry.occupied(held),
                slots: entry.slots(),
                preference: preference(peer),
                known,
                local: false,
                score: score(&info, request.resources),
                info,
            },
            reasons,
        );
    }

    let known: HashSet<PeerId> = peers.iter().map(|(p, _)| **p).chain(local_peer).collect();
    for peer in request.allowlist.unwrap_or_default() {
        if !known.contains(peer) && !excluded.iter().any(|e| e.peer_id == *peer) {
            excluded.push(ExcludedNode {
                peer_id: *peer,
                name: Some("peer".into()),
                reasons: vec![Exclusion::Unknown],
            });
        }
    }
    (candidates, excluded)
}

fn plugin_gap(state: PluginState, stream: bool) -> Option<Exclusion> {
    match state {
        PluginState::Loaded | PluginState::Unknown => None,
        PluginState::Missing => Some(Exclusion::PluginMissing),
        PluginState::OtherKind => Some(Exclusion::PluginKind { stream }),
    }
}

#[cfg(test)]
mod tests;
