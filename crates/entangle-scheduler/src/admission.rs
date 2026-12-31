//! What an executor checks about a task besides who sent it: that this node
//! has the resources that the task asks for, and that its operator accepts
//! the metric of the task's policy.
//!
//! The check of the resources is made at admission. It limits no memory and
//! gives a plugin no GPU. Custom resources are compared with what the
//! operator declares and are not counted down by the tasks that run.

use std::str::FromStr;

use entangle_types::peer_id::PeerId;
use entangle_types::plugin_id::PluginId;
use entangle_types::resource::ResourceSpec;
use entangle_types::task::IntegrityPolicy;

use crate::placement::{resource_gaps, Exclusion};
use crate::wire::RemoteErrorCode;
use crate::worker::WorkerInfo;

/// The most entries of `[compute] refuse_metrics`.
pub const MAX_REFUSED_METRICS: usize = 256;

/// Why this node does not take a task.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AdmissionError {
    /// The node lacks a resource. The text names what is missing and not how
    /// much the node has.
    #[error("ENTANGLE-E0216: this node does not have what the task asks for: {0}")]
    ResourcesUnavailable(String),
    /// The operator refuses the metric.
    #[error("ENTANGLE-E0217: this node takes no task that is verified with the metric {0}")]
    MetricRefused(String),
}

impl AdmissionError {
    /// The code of the answer to a one-shot task.
    pub const fn code(&self) -> RemoteErrorCode {
        match self {
            Self::ResourcesUnavailable(_) => RemoteErrorCode::ResourcesUnavailable,
            Self::MetricRefused(_) => RemoteErrorCode::MetricRefused,
        }
    }
}

/// An entry of `[compute] refuse_metrics`: `<publisher>/<name>` for every
/// version of a metric, or `<publisher>/<name>@<version>` for one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusedMetric {
    /// The plugin id; without a version in the entry its version is 0.0.0.
    plugin: PluginId,
    every_version: bool,
}

impl FromStr for RefusedMetric {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let every_version = !s.contains('@');
        let id = if every_version {
            format!("{s}@0.0.0")
        } else {
            s.to_owned()
        };
        let plugin = id
            .parse()
            .map_err(|e| format!("{s:?} is not <publisher>/<name> or a plugin id: {e}"))?;
        Ok(Self {
            plugin,
            every_version,
        })
    }
}

impl RefusedMetric {
    fn matches(&self, metric: &PluginId) -> bool {
        self.plugin.publisher == metric.publisher
            && self.plugin.name == metric.name
            && (self.every_version || self.plugin.version == metric.version)
    }
}

/// What this node offers to the tasks of its peers.
#[derive(Clone, Debug)]
pub struct Offer {
    hardware: WorkerInfo,
    refused_metrics: Vec<RefusedMetric>,
}

impl Default for Offer {
    /// A node about whose hardware nothing is known: it takes only tasks that
    /// ask for nothing.
    fn default() -> Self {
        Self::new(WorkerInfo {
            peer_id: PeerId::from_public_key_bytes(&[0; 32]),
            display_name: String::new(),
            cpu_cores: 0.0,
            memory_bytes: 0,
            gpu: None,
            npu: None,
            network_bandwidth_bps: 0,
            rtt_ms: 0,
            load: 0.0,
            cost: 0.0,
            custom: Default::default(),
        })
    }
}

impl Offer {
    /// A node with `hardware`, the record that it also gives to its peers.
    pub const fn new(hardware: WorkerInfo) -> Self {
        Self {
            hardware,
            refused_metrics: Vec::new(),
        }
    }

    /// Refuse the tasks whose outputs are compared with one of `metrics`.
    #[must_use]
    pub fn refusing_metrics(mut self, metrics: Vec<RefusedMetric>) -> Self {
        self.refused_metrics = metrics;
        self
    }

    /// Whether this node has what `spec` asks for.
    pub fn check_resources(&self, spec: &ResourceSpec) -> Result<(), AdmissionError> {
        let gaps = resource_gaps(&self.hardware, spec);
        if gaps.is_empty() {
            return Ok(());
        }
        let missing: Vec<&str> = gaps
            .iter()
            .map(|gap| match gap {
                Exclusion::Cpu { .. } => "CPU cores",
                Exclusion::Memory { .. } => "memory",
                Exclusion::Gpu => "a GPU",
                Exclusion::GpuMemory { .. } => "GPU memory",
                Exclusion::GpuBackend { .. } => "a GPU with this backend",
                Exclusion::Npu => "such an NPU",
                Exclusion::Custom { name, .. } => name,
                _ => "a resource",
            })
            .collect();
        Err(AdmissionError::ResourcesUnavailable(missing.join(", ")))
    }

    /// Whether the operator accepts the metric of `policy`, if it has one.
    pub fn check_metric(&self, policy: &IntegrityPolicy) -> Result<(), AdmissionError> {
        match policy {
            IntegrityPolicy::SemanticEquivalent { metric, .. }
                if self
                    .refused_metrics
                    .iter()
                    .any(|refused| refused.matches(&metric.plugin)) =>
            {
                Err(AdmissionError::MetricRefused(metric.plugin.to_string()))
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_types::task::MetricRef;

    #[test]
    fn a_node_without_a_record_takes_only_tasks_that_ask_for_nothing() {
        let offer = Offer::default();
        assert_eq!(offer.check_resources(&ResourceSpec::default()), Ok(()));
        let ask = ResourceSpec {
            cpu_cores: 0.5,
            custom: [("scanner".to_owned(), 2.0)].into(),
            ..ResourceSpec::default()
        };
        let err = offer.check_resources(&ask).unwrap_err();
        let text = err.to_string();
        assert!(text.starts_with("ENTANGLE-E0216"), "{text}");
        assert!(text.ends_with("CPU cores, scanner"), "{text}");
        assert_eq!(err.code(), RemoteErrorCode::ResourcesUnavailable);
    }

    #[test]
    fn a_metric_is_refused_in_every_version_or_in_one() {
        const PUBLISHER: &str = "0123456789abcdef0123456789abcdef";
        let policy = |version: &str| IntegrityPolicy::SemanticEquivalent {
            replicas: 3,
            quorum: 2,
            metric: MetricRef {
                plugin: format!("{PUBLISHER}/bleu@{version}").parse().unwrap(),
                publisher_key: [1; 32],
                artifact_blake3: [2; 32],
            },
            threshold: 0.15,
        };
        let refusing = |entry: String| {
            Offer::default().refusing_metrics(vec![entry.parse().expect("an entry")])
        };
        let every = refusing(format!("{PUBLISHER}/bleu"));
        let one = refusing(format!("{PUBLISHER}/bleu@1.0.0"));
        let other = refusing(format!("{PUBLISHER}/blue"));
        for (offer, version, refused) in [
            (&every, "1.0.0", true),
            (&every, "2.0.0", true),
            (&one, "1.0.0", true),
            (&one, "2.0.0", false),
            (&other, "1.0.0", false),
        ] {
            let result = offer.check_metric(&policy(version));
            assert_eq!(result.is_err(), refused, "{version}: {result:?}");
        }
        assert_eq!(every.check_metric(&IntegrityPolicy::None), Ok(()));
        for bad in ["", "bleu", "x/y/z", "0123456789abcdef0123456789abcdef/a@b"] {
            assert!(bad.parse::<RefusedMetric>().is_err(), "{bad:?}");
        }
    }
}
