//! `compute/dispatch` between its JSON form and the scheduler's types. The
//! daemon uses it, and the CLI for a task that it runs in its own process.

use entangle_rpc::methods::{
    ComputeAttempt, ComputeDispatchParams, ComputeDispatchResult, ComputeReplica,
};
use entangle_scheduler::{Attempt, AttemptKind, AttemptOutcome, DispatchResult};
use entangle_types::peer_id::PeerId;
use entangle_types::resource::{GpuBackend, GpuRequirement, NpuRequirement, ResourceSpec};
use entangle_types::task::{Affinity, OneShotTask};

/// The name that stands for every NPU vendor.
const ANY: &str = "any";

/// What parameters say about the component, the resources and the preferred
/// nodes of a task.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TaskNeeds {
    /// The component that must run.
    pub component: Option<[u8; 32]>,
    /// What its node must have.
    pub resources: ResourceSpec,
    /// Which nodes come first.
    pub affinity: Affinity,
}

/// Read [`TaskNeeds`] from `params`. The error is a text for the caller.
pub fn task_needs(params: &ComputeDispatchParams) -> Result<TaskNeeds, String> {
    let prefer = params
        .prefer
        .iter()
        .map(|id| {
            PeerId::from_hex(id)
                .map_err(|e| format!("ENTANGLE-E0605: invalid preferred peer id {id:?}: {e}"))
        })
        .collect::<Result<_, _>>()?;
    let needs = TaskNeeds {
        component: params
            .component
            .as_deref()
            .map(parse_component)
            .transpose()?,
        resources: resources(params)?,
        affinity: Affinity { prefer },
    };
    needs.affinity.validate().map_err(|e| e.to_string())?;
    Ok(needs)
}

/// Set the [`TaskNeeds`] of `params`, and how a failure is handled.
pub fn apply_params(params: &ComputeDispatchParams, task: &mut OneShotTask) -> Result<(), String> {
    let needs = task_needs(params)?;
    task.component = needs.component;
    task.resources = needs.resources;
    task.affinity = needs.affinity;
    task.assume_deterministic = params.assume_deterministic;
    task.rerun_failed = params.rerun_failed;
    Ok(())
}

fn resources(params: &ComputeDispatchParams) -> Result<ResourceSpec, String> {
    let backend = params
        .gpu_backend
        .as_deref()
        .map(str::parse::<GpuBackend>)
        .transpose()
        .map_err(|e| e.to_string())?;
    let gpu = params.gpu_required || params.gpu_vram_min_bytes > 0 || backend.is_some();
    let spec = ResourceSpec {
        cpu_cores: params.cpu_cores,
        memory_bytes: params.memory_bytes,
        gpu: gpu.then(|| GpuRequirement {
            vram_min_bytes: params.gpu_vram_min_bytes,
            backend: backend.unwrap_or(GpuBackend::Any),
        }),
        npu: params.npu_vendor.as_deref().map(npu),
        network_bandwidth_bps: params.network_bandwidth_bps,
        custom: params.custom_resources.clone(),
    };
    spec.validate().map_err(|e| e.to_string())?;
    Ok(spec)
}

/// The NPU requirement for a vendor name or `any`.
pub fn npu(vendor: &str) -> NpuRequirement {
    NpuRequirement {
        vendor: if vendor == ANY { "" } else { vendor }.to_owned(),
    }
}

/// Fill in the resources of `params`, as [`apply_params`] reads them.
pub fn set_resources(params: &mut ComputeDispatchParams, spec: ResourceSpec) {
    params.cpu_cores = spec.cpu_cores;
    params.memory_bytes = spec.memory_bytes;
    params.gpu_required = spec.gpu.is_some();
    if let Some(gpu) = spec.gpu {
        params.gpu_vram_min_bytes = gpu.vram_min_bytes;
        params.gpu_backend =
            (gpu.backend != GpuBackend::Any).then(|| gpu.backend.as_str().to_owned());
    }
    params.npu_vendor = spec.npu.map(|npu| {
        if npu.vendor.is_empty() {
            ANY.to_owned()
        } else {
            npu.vendor
        }
    });
    params.network_bandwidth_bps = spec.network_bandwidth_bps;
    params.custom_resources = spec.custom;
}

/// A component digest: 64 hexadecimal digits.
pub fn parse_component(hex_digits: &str) -> Result<[u8; 32], String> {
    let mut digest = [0; 32];
    hex::decode_to_slice(hex_digits, &mut digest).map_err(|e| {
        format!(
            "ENTANGLE-E0605: {hex_digits:?} is not the BLAKE3 digest of a component \
             (64 hexadecimal digits): {e}"
        )
    })?;
    Ok(digest)
}

/// The scheduler's attempt records in RPC form.
fn rpc_attempts(attempts: &[Attempt]) -> Vec<ComputeAttempt> {
    attempts
        .iter()
        .map(|a| ComputeAttempt {
            replica: a.replica,
            peer: a.peer.to_hex(),
            remote: a.remote,
            kind: a.kind.label().to_owned(),
            cause: match a.kind {
                AttemptKind::Retry(cause) => Some(cause.label().to_owned()),
                _ => None,
            },
            outcome: a.outcome.label().to_owned(),
            error: match &a.outcome {
                AttemptOutcome::Failed(why) => Some(why.clone()),
                _ => None,
            },
            elapsed_ms: u64::try_from(a.elapsed.as_millis()).unwrap_or(u64::MAX),
        })
        .collect()
}

/// Render a dispatch result for the wire, including the integrity audit.
pub fn compute_result(result: DispatchResult) -> ComputeDispatchResult {
    ComputeDispatchResult {
        chosen_peer: result.chosen.peer_id.to_hex(),
        score: result.chosen.score,
        reason: result.chosen.reason,
        output: result.output,
        task_id: None,
        policy_hash: Some(result.policy_hash.to_hex()),
        replicas: result
            .replicas
            .iter()
            .map(|r| ComputeReplica {
                peer: r.peer.to_hex(),
                remote: r.remote,
                status: r.status.label().to_owned(),
                error: r.status.error().map(str::to_owned),
                observed_policy_hash: r.observed_policy_hash.map(|h| h.to_hex()),
                output_bytes: r.output_bytes,
                component: r.component.map(hex::encode),
                component_match: r.component_match,
            })
            .collect(),
        pair_agreement: result.pair_agreement,
        spot_check: Some(result.spot_check.label().to_owned()),
        attempts: rpc_attempts(&result.attempts),
        executed_component: result.executed_component.map(hex::encode),
        flaky: result.flaky,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> ComputeDispatchParams {
        ComputeDispatchParams {
            timeout_ms: 1,
            ..ComputeDispatchParams::default()
        }
    }

    fn task() -> OneShotTask {
        let plugin = "0123456789abcdef0123456789abcdef/x@0.1.0".parse().unwrap();
        OneShotTask::with_defaults(plugin, vec![])
    }

    #[test]
    fn resources_survive_the_way_through_the_json_form() {
        let full = ResourceSpec {
            cpu_cores: 1.5,
            memory_bytes: 7,
            gpu: Some(GpuRequirement {
                vram_min_bytes: 9,
                backend: GpuBackend::Cuda,
            }),
            npu: Some(npu("apple")),
            network_bandwidth_bps: 11,
            custom: [("scanner".to_owned(), 2.0)].into(),
        };
        let any = ResourceSpec {
            gpu: Some(GpuRequirement {
                vram_min_bytes: 0,
                backend: GpuBackend::Any,
            }),
            npu: Some(npu("any")),
            ..ResourceSpec::default()
        };
        for spec in [ResourceSpec::default(), any, full] {
            let mut sent = params();
            set_resources(&mut sent, spec.clone());
            let json = serde_json::to_string(&sent).unwrap();
            let mut got = task();
            apply_params(&serde_json::from_str(&json).unwrap(), &mut got).unwrap();
            assert_eq!(got.resources, spec);
        }
    }

    #[test]
    fn a_field_that_cannot_be_read_is_an_error() {
        type Change = fn(&mut ComputeDispatchParams);
        let cases: [(Change, &str); 6] = [
            (|p| p.component = Some("12".into()), "E0605"),
            (|p| p.prefer = vec!["desk".into()], "E0605"),
            (|p| p.prefer = vec!["00".repeat(16); 65], "E0218"),
            (|p| p.gpu_backend = Some("opencl".into()), "E0218"),
            (|p| p.npu_vendor = Some("v".repeat(65)), "E0218"),
            (
                |p| p.custom_resources = [("x".to_owned(), -1.0)].into(),
                "E0218",
            ),
        ];
        for (change, code) in cases {
            let mut bad = params();
            change(&mut bad);
            let err = task_needs(&bad).unwrap_err();
            assert!(err.contains(code), "{err}");
        }
    }
}
