//! Running a failed task once more ([`OneShotTask::rerun_failed`]), to tell a
//! failure from a flaky one (spec §7.5, workload C).
//!
//! Only a failure of the plugin itself counts: it returned an error or
//! trapped. The task then runs a second time under a new id, with the time
//! that is left of the first run's deadline, on another node that can run it
//! if there is one and else on the same one. If the second run succeeds, its
//! output is the result, which says that the task is flaky. The side effects
//! of the plugin happen twice.
//!
//! A timeout, a refusal and a lost worker are not a failed test. A test that
//! reports its failure in a successful output is not seen, because the
//! scheduler does not read outputs.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use entangle_types::peer_id::PeerId;
use entangle_types::task::OneShotTask;

use super::place::{request_of, Placed};
use super::{AttemptKind, DispatchError, Dispatcher, SingleRun};
use crate::placement::PlacementChoice;
use crate::wire::RemoteErrorCode;
use crate::work_unit::PolicyEnvelope;

/// The least time for which a second run is started.
const LEAST_TIME: Duration = Duration::from_millis(1);

/// Whether the plugin itself failed.
fn plugin_failed(error: &DispatchError) -> bool {
    match error {
        DispatchError::Runtime(e) => e.is_plugin_failure(),
        DispatchError::RemoteRejected { code, .. } => *code == RemoteErrorCode::PluginFailed,
        _ => false,
    }
}

impl Dispatcher {
    /// Run `task` again if `first` ended with a failure of the plugin. The
    /// result is that of the last run, with the attempts of both, and whether
    /// the second one succeeded after the first failed.
    pub(super) async fn rerun_failed(
        &self,
        task: &OneShotTask,
        envelope: &PolicyEnvelope,
        first: SingleRun,
        deadline: Instant,
    ) -> (SingleRun, bool) {
        let failure = match &first.slot.replica.outcome {
            Err(e) if task.rerun_failed && plugin_failed(e) => e.to_string(),
            _ => return (first, false),
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left < LEAST_TIME {
            return (first, false);
        }
        let again = OneShotTask {
            id: uuid::Uuid::new_v4(),
            timeout_ms: u64::try_from(left.as_millis()).unwrap_or(u64::MAX),
            ..task.clone()
        };
        let failed_on = first.slot.replica.peer;
        let Some((chosen, place)) = self.rerun_place(&again, failed_on) else {
            return (first, false);
        };
        tracing::info!(
            failed_on = %failed_on,
            next = %chosen.peer_id,
            plugin = %task.plugin,
            task_id = %task.id,
            rerun_id = %again.id,
            "the plugin failed; running the task once more"
        );
        let mut second = self
            .run_single(
                &again,
                envelope,
                (chosen, place),
                deadline,
                AttemptKind::Rerun,
            )
            .await;
        let mut attempts = first.slot.attempts;
        attempts.append(&mut second.slot.attempts);
        second.slot.attempts = attempts;
        let flaky = second.slot.replica.outcome.is_ok();
        second.slot.replica.outcome = second.slot.replica.outcome.map_err(|error| match error {
            // Acceptance judges these.
            DispatchError::OutputSizeExceeded(_) | DispatchError::ComponentMismatch { .. } => error,
            error => DispatchError::FailedTwice {
                first: failure,
                second: Box::new(error),
            },
        });
        (second, flaky)
    }

    /// A node for the second run: another one than `failed_on` if there is
    /// one, else the same.
    fn rerun_place(&self, task: &OneShotTask, failed_on: PeerId) -> Option<Placed> {
        let view = self.view();
        let (failed, nobody) = (HashSet::from([failed_on]), HashSet::new());
        for exclude in [&failed, &nobody] {
            if let Ok(placed) = self.workers.reserve(&request_of(task, exclude), &view) {
                return Some(placed);
            }
        }
        // Without a description of this node, placement does not offer it.
        (failed_on == self.local_peer_id).then(|| {
            let choice = PlacementChoice {
                peer_id: failed_on,
                score: 0.0,
                reason: "second run on the local kernel".into(),
            };
            (choice, self.workers.hold(failed_on))
        })
    }
}

/// The deadline of a task that starts now.
pub(super) fn deadline_of(task: &OneShotTask) -> Instant {
    let now = Instant::now();
    now.checked_add(Duration::from_millis(task.timeout_ms))
        .unwrap_or(now + Duration::from_secs(60 * 60 * 24 * 365))
}
