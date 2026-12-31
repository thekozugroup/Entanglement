//! The question for a capability report, against a real server: who gets an
//! answer, and what is in it.

use std::sync::Arc;

use entangle_runtime::{Kernel, KernelConfig};
use entangle_scheduler::capability::CapabilityGate;
use entangle_scheduler::report::REPORT_VERSION;
use entangle_scheduler::wire::{decode_response, encode_request, ControlFrame};
use entangle_scheduler::{
    NodeCapabilities, RemoteErrorCode, RemoteOutcome, RemoteRequest, RemoteTaskServer,
    StaticAllowlist, StreamServer, WorkerInfo, WorkerReport,
};
use entangle_signing::{IdentityKeyPair, Keyring};
use entangle_types::peer_id::PeerId;
use entangle_types::resource::{GpuBackend, GpuRequirement, NpuRequirement};

fn peer(b: u8) -> PeerId {
    PeerId::from_public_key_bytes(&[b; 32])
}

struct Node {
    server: RemoteTaskServer,
    capabilities: Arc<NodeCapabilities>,
}

/// A server that lets peer 1 submit work.
fn node() -> Node {
    let identity = IdentityKeyPair::generate();
    let kernel = Arc::new(Kernel::new(KernelConfig::default(), Keyring::new()).unwrap());
    let allowlist = Arc::new(StaticAllowlist::new().allow(peer(1)));
    let gate = Arc::new(CapabilityGate::for_identity(&identity).unwrap());
    let streams = StreamServer::new(kernel.clone(), allowlist.clone(), identity);
    let hardware = WorkerInfo {
        peer_id: gate.local_peer_id(),
        display_name: "me".into(),
        cpu_cores: 6.5,
        memory_bytes: 1 << 34,
        gpu: Some(GpuRequirement {
            vram_min_bytes: 1 << 33,
            backend: GpuBackend::Cuda,
        }),
        npu: Some(NpuRequirement {
            vendor: "intel\u{1b}é".into(),
        }),
        network_bandwidth_bps: 0,
        rtt_ms: 0,
        load: 0.0,
        cost: 2.5,
        custom: Default::default(),
    };
    let capabilities =
        Arc::new(NodeCapabilities::new(kernel.clone(), hardware).with_streams(Arc::new(streams)));
    Node {
        server: RemoteTaskServer::new(kernel, allowlist, gate),
        capabilities,
    }
}

async fn ask(server: &RemoteTaskServer, from: PeerId) -> RemoteOutcome {
    let question = encode_request(&RemoteRequest::control(ControlFrame::capabilities())).unwrap();
    let answer = server.handle(from, question).await;
    decode_response(&answer, 0).unwrap().outcome
}

#[tokio::test]
async fn only_a_peer_that_may_submit_work_gets_the_report() {
    let n = node();
    let server = n.server.with_capabilities(n.capabilities);
    let RemoteOutcome::Capabilities { report } = ask(&server, peer(1)).await else {
        panic!("a report");
    };
    let report = WorkerReport::decode(&report).unwrap();
    assert_eq!(report.v, REPORT_VERSION);
    assert_eq!((report.cpu_cores, report.memory_bytes), (6.5, 1 << 34));
    assert_eq!(
        report.gpu.map(|g| (g.vram_bytes, g.backend)),
        Some((1 << 33, 2))
    );
    assert_eq!(report.npu.as_deref(), Some("intel"), "printable only");
    assert_eq!((report.cost, report.task_slots), (2.5, 6));
    assert!(report.free_stream_slots > 0);

    assert!(matches!(
        ask(&server, peer(2)).await,
        RemoteOutcome::Err {
            code: RemoteErrorCode::NotAuthorized,
            ..
        }
    ));
}

/// The answer of a node of the same protocol version that predates the
/// question.
#[tokio::test]
async fn a_node_without_reports_says_so() {
    let n = node();
    assert!(matches!(
        ask(&n.server, peer(1)).await,
        RemoteOutcome::Err {
            code: RemoteErrorCode::MalformedRequest,
            ..
        }
    ));
}
