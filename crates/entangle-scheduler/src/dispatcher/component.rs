//! Comparing the component that a worker reports with this node's own copy of
//! the plugin, when the task does not name one.

use entangle_types::task::OneShotTask;

use super::Dispatcher;
use crate::integrity::ReplicaReport;

impl Dispatcher {
    /// Note in each report of another node whether it ran the component that
    /// this node has loaded for exactly this plugin id, and warn when it did
    /// not. That is no fault: `plugins install` builds the plugin on each
    /// machine, and two builds can differ. Nothing is noted when the task
    /// names its component, because then it was compared already, and for a
    /// native plugin, whose artifact depends on the platform.
    pub(super) fn compare_components(&self, task: &OneShotTask, reports: &mut [ReplicaReport]) {
        if task.component.is_some() || self.kernel.native_sandbox(&task.plugin).is_some() {
            return;
        }
        // Of exactly this id: a version that replaced it by a hot reload is
        // another plugin.
        let Some(source) = self.kernel.loaded_source(&task.plugin) else {
            return;
        };
        for report in reports.iter_mut().filter(|r| r.remote) {
            let Some(reported) = report.component else {
                continue;
            };
            let same = hex::encode(reported) == source.artifact_digest;
            report.component_match = Some(same);
            if !same {
                tracing::warn!(
                    peer = %report.peer,
                    plugin = %task.plugin,
                    here = %source.artifact_digest,
                    there = %hex::encode(reported),
                    "the worker runs another build of the plugin than the one loaded here; name \
                     the component of the task to refuse this"
                );
            }
        }
    }
}
