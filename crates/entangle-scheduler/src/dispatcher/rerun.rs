//! Running a failed task once more ([`OneShotTask::rerun_failed`]), to tell a
//! failure from a flaky one (spec §7.5, workload C).
//!
//! Only a failure of the plugin itself counts: it returned an error or
//! trapped. The task then runs a second time under a new id, with the time
//! that is left of the first run's deadline, on another node that can run it
//! if there is one and else on the same one. If the other node does no work
//! for the task, it goes back to the one that failed. If the second run
//! succeeds, its output is the result, which says that the task is flaky. The
//! side effects of the plugin happen twice.
//!
//! A backup copy ([`crate::retry`]) is a second run already. If the plugin
//! fails in one copy and succeeds in the other, the task is flaky; if it fails
//! in both, the task has failed twice. Neither runs again.
//!
//! A timeout, a refusal and a lost worker are not a failed test. A test that
//! reports its failure in a successful output is not seen, because the
//! scheduler does not read outputs.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use entangle_runtime::RuntimeError;
use entangle_types::peer_id::PeerId;
use entangle_types::task::OneShotTask;

use super::place::{request_of, Placed};
use super::{AttemptKind, DispatchError, Dispatcher, SingleRun};
use crate::integrity::ReplicaResult;
use crate::placement::PlacementChoice;
use crate::reserve::PlacementRequest;
use crate::retry::RetryCause;
use crate::wire::RemoteErrorCode;
use crate::work_unit::PolicyEnvelope;

/// The least time for which a second run is started.
const LEAST_TIME: Duration = Duration::from_millis(1);

/// Whether the plugin itself failed.
pub(super) fn plugin_failed(error: &DispatchError) -> bool {
    match error {
        DispatchError::Runtime(e) => e.is_plugin_failure(),
        DispatchError::RemoteRejected { code, .. } => *code == RemoteErrorCode::PluginFailed,
        _ => false,
    }
}

/// Whether the node started the plugin and says how that ended.
fn ran_and_failed(error: &DispatchError) -> bool {
    match error {
        DispatchError::Runtime(e) => matches!(
            e,
            RuntimeError::Host(_)
                | RuntimeError::Native(_)
                | RuntimeError::HostPanicked { .. }
                | RuntimeError::Stopped(_)
        ),
        DispatchError::RemoteRejected { code, .. } => !code.did_no_work(),
        DispatchError::OutputSizeExceeded(_) | DispatchError::ComponentMismatch { .. } => true,
        _ => false,
    }
}

/// Whether the plugin certainly did not run in an attempt that ended with
/// `replica` for the reason `cause`. A lost worker may have run it.
pub(super) fn did_no_work(replica: &ReplicaResult, cause: Option<RetryCause>) -> bool {
    match &replica.outcome {
        Ok(_) => false,
        Err(DispatchError::RemoteTransport { .. }) => {
            matches!(cause, Some(RetryCause::Refused | RetryCause::Unreachable))
        }
        Err(error) => !ran_and_failed(error),
    }
}

/// `first` with an error that says why there is no second result.
fn not_repeated(mut first: SingleRun, why: String) -> SingleRun {
    first.slot.replica.outcome =
        first
            .slot
            .replica
            .outcome
            .map_err(|error| DispatchError::NotRepeated {
                first: Box::new(error),
                why,
            });
    first
}

impl Dispatcher {
    /// Run `task` again if `first` ended with a failure of the plugin. The
    /// result is that of the last run that counts, with the attempts of all,
    /// and whether the plugin succeeded after it had failed.
    pub(super) async fn rerun_failed(
        &self,
        task: &OneShotTask,
        envelope: &PolicyEnvelope,
        mut first: SingleRun,
        deadline: Instant,
    ) -> (SingleRun, bool) {
        if !task.rerun_failed {
            return (first, false);
        }
        match &first.slot.replica.outcome {
            Ok(_) => {
                let flaky = !first.slot.plugin_failures.is_empty();
                return (first, flaky);
            }
            Err(e) if !plugin_failed(e) => return (first, false),
            Err(_) => {}
        }
        if let [failure, _, ..] = &first.slot.plugin_failures[..] {
            // The backup copy was the second run.
            let failure = failure.clone();
            first.slot.replica.outcome =
                first
                    .slot
                    .replica
                    .outcome
                    .map_err(|error| DispatchError::FailedTwice {
                        first: failure,
                        second: Box::new(error),
                    });
            return (first, false);
        }

        let failed_on = first.slot.replica.peer;
        let Some(place) = self.rerun_place(task, failed_on) else {
            return (not_repeated(first, "no node can run it now".into()), false);
        };
        let Some(mut second) = self.run_again(task, envelope, place, deadline).await else {
            return (not_repeated(first, "no time is left".into()), false);
        };
        let asked_again = second.slot.attempts.iter().any(|a| a.peer == failed_on);
        if second.slot.nothing_ran && !asked_again {
            // Nobody has run it a second time. The node that failed can.
            if let Some(place) = self.place_on(task, failed_on) {
                if let Some(mut third) = self.run_again(task, envelope, place, deadline).await {
                    let mut attempts = std::mem::take(&mut second.slot.attempts);
                    attempts.append(&mut third.slot.attempts);
                    third.slot.attempts = attempts;
                    second = third;
                }
            }
        }

        let mut attempts = std::mem::take(&mut first.slot.attempts);
        attempts.append(&mut second.slot.attempts);
        second.slot.attempts = attempts;
        let error = match second.slot.replica.outcome {
            Ok(_) => return (second, true),
            // Acceptance judges these.
            Err(
                error @ (DispatchError::OutputSizeExceeded(_)
                | DispatchError::ComponentMismatch { .. }),
            ) => error,
            Err(error) if ran_and_failed(&error) => DispatchError::FailedTwice {
                first: first.slot.plugin_failures.pop().unwrap_or_default(),
                second: Box::new(error),
            },
            Err(error) => {
                first.slot.attempts = second.slot.attempts;
                return (not_repeated(first, error.to_string()), false);
            }
        };
        second.slot.replica.outcome = Err(error);
        (second, false)
    }

    /// Run `task` on `place` under a new id, with the time that is left.
    /// `None` if none is.
    async fn run_again(
        &self,
        task: &OneShotTask,
        envelope: &PolicyEnvelope,
        place: Placed,
        deadline: Instant,
    ) -> Option<SingleRun> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left < LEAST_TIME {
            return None;
        }
        let again = OneShotTask {
            id: uuid::Uuid::new_v4(),
            timeout_ms: u64::try_from(left.as_millis()).unwrap_or(u64::MAX),
            ..task.clone()
        };
        tracing::info!(
            next = %place.0.peer_id,
            plugin = %task.plugin,
            task_id = %task.id,
            rerun_id = %again.id,
            "the plugin failed; running the task once more"
        );
        let run = self.run_single(&again, envelope, place, deadline, AttemptKind::Rerun);
        Some(run.await)
    }

    /// A node for the second run: another one than `failed_on` if there is
    /// one, else the same.
    fn rerun_place(&self, task: &OneShotTask, failed_on: PeerId) -> Option<Placed> {
        let failed = HashSet::from([failed_on]);
        match self
            .workers
            .reserve(&request_of(task, &failed), &self.view())
        {
            Ok(placed) => Some(placed),
            Err(_) => self.place_on(task, failed_on),
        }
    }

    /// `peer`, if it still can run `task`.
    fn place_on(&self, task: &OneShotTask, peer: PeerId) -> Option<Placed> {
        let (only, nobody) = ([peer], HashSet::new());
        let request = PlacementRequest {
            allowlist: Some(&only),
            ..request_of(task, &nobody)
        };
        if let Ok(placed) = self.workers.reserve(&request, &self.view()) {
            return Some(placed);
        }
        // Without a description of this node, placement does not offer it.
        (peer == self.local_peer_id && self.local.is_none()).then(|| {
            let choice = PlacementChoice {
                peer_id: peer,
                score: 0.0,
                reason: "second run on the local kernel".into(),
            };
            (choice, self.workers.hold(peer))
        })
    }
}

/// The deadline of a task that starts now.
pub(super) fn deadline_of(task: &OneShotTask) -> Instant {
    let now = Instant::now();
    now.checked_add(Duration::from_millis(task.timeout_ms))
        .unwrap_or(now + Duration::from_secs(60 * 60 * 24 * 365))
}
