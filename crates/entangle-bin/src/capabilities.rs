//! This node as a place for tasks: its hardware for the scheduler, and what
//! `diag/mesh` says about the nodes tasks are placed on.

use std::sync::Arc;

use entangle_mesh_local::HardwareAdvert;
use entangle_rpc::methods::DiagWorker;
use entangle_scheduler::report::WorkerReport;
use entangle_scheduler::{NodeCapabilities, WorkerInfo, WorkerPool, WorkerSnapshot};
use entangle_types::peer_id::PeerId;
use entangle_types::resource::{GpuRequirement, NpuRequirement};

/// `hardware` as the scheduler describes a node.
pub fn describe(peer_id: PeerId, name: &str, hardware: &HardwareAdvert) -> WorkerInfo {
    WorkerInfo {
        peer_id,
        display_name: name.to_owned(),
        cpu_cores: hardware.cpu_cores,
        memory_bytes: hardware.memory_bytes,
        gpu: hardware.gpu_backend.map(|backend| GpuRequirement {
            vram_min_bytes: hardware.gpu_vram_bytes,
            backend,
        }),
        npu: hardware
            .npu_vendor
            .as_ref()
            .filter(|v| !v.is_empty())
            .map(|vendor| NpuRequirement {
                vendor: vendor.clone(),
            }),
        network_bandwidth_bps: hardware.network_bandwidth_bps,
        rtt_ms: 0,
        load: 0.0,
        cost: 1.0,
        custom: Default::default(),
    }
}

/// What `diag/mesh` says about this node.
pub fn diag_local(node: &Arc<NodeCapabilities>, pool: &WorkerPool) -> DiagWorker {
    let report = node.report();
    DiagWorker {
        report: "none".into(),
        reserved: pool.reserved(&node.worker_info().peer_id),
        ..diag(
            node.worker_info(),
            "local",
            Some(&report),
            node.task_slots(),
        )
    }
}

/// What `diag/mesh` says about a peer. `sighted` says whether its mDNS record
/// describes its hardware.
pub fn diag_peer(worker: &WorkerSnapshot, sighted: bool) -> DiagWorker {
    let report = worker.report.as_ref().map(|(r, _)| &**r);
    let source = match report {
        Some(_) => "report",
        None if sighted => "mdns",
        None => "default",
    };
    DiagWorker {
        report: worker.status.as_str().into(),
        question_age_secs: worker.asked_ago.map(|ago| ago.as_secs()),
        report_age_secs: worker.report.as_ref().map(|(_, age)| age.as_secs()),
        reserved: worker.reserved,
        ..diag(&worker.info, source, report, worker.task_slots)
    }
}

fn diag(
    info: &WorkerInfo,
    source: &str,
    report: Option<&WorkerReport>,
    task_slots: u32,
) -> DiagWorker {
    DiagWorker {
        source: source.into(),
        cpu_cores: info.cpu_cores,
        memory_bytes: info.memory_bytes,
        gpu: info.gpu.as_ref().map(|gpu| {
            let backend = format!("{:?}", gpu.backend).to_lowercase();
            match gpu.vram_min_bytes {
                0 => backend,
                bytes => format!("{backend}, {:.1} GiB", bytes as f64 / f64::from(1u32 << 30)),
            }
        }),
        npu: info.npu.as_ref().map(|npu| npu.vendor.clone()),
        cost: info.cost,
        task_slots,
        running_tasks: report.map_or(0, |r| r.running_tasks),
        plugins: report
            .map(|r| r.plugins.iter().map(|p| p.id.clone()).collect())
            .unwrap_or_default(),
        plugins_omitted: report.map_or(0, |r| r.plugins_omitted),
        ..DiagWorker::default()
    }
}
