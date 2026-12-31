//! The component and the resources of a stream.

use std::sync::Arc;

use entangle_mesh_iroh::{duplex_pair, FramedStream, MAX_FRAME_BYTES};
use entangle_scheduler::capability::StaticTokens;
use entangle_scheduler::reputation::ReputationStore;
use entangle_scheduler::stream::frame::{decode_frame, encode_frame, AcceptedFrame, Frame};
use entangle_scheduler::stream::{
    ChunkPoll, Reason, Side, StreamError, StreamHandle, StreamOptions, StreamOutcome, StreamServer,
    SubmitterReport,
};
use entangle_scheduler::{Offer, StaticAllowlist};
use entangle_signing::IdentityKeyPair;
use entangle_types::resource::{GpuBackend, GpuRequirement};
use entangle_types::task::{PolicyKind, StreamingTask};

use super::mesh::hardware;
use super::support::{digest, peer_of, Publisher};

const LINES: &[u8] = include_bytes!("../fixtures/stream-lines.wasm");

fn ends(submitter: &IdentityKeyPair, executor: &IdentityKeyPair) -> (FramedStream, FramedStream) {
    duplex_pair(
        *submitter.public().as_bytes(),
        *executor.public().as_bytes(),
        MAX_FRAME_BYTES,
        64 * 1024,
    )
}

/// Run `task` on a server with `LINES` loaded that has a GPU if `gpu` says
/// so, and return what the submitter reports.
async fn run(publisher: &Publisher, task: &StreamingTask, gpu: bool) -> SubmitterReport {
    let (submitter, executor) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let kernel = publisher.kernel();
    publisher.load(&kernel, LINES, "").await;
    let mut info = hardware(peer_of(&executor));
    if gpu {
        info.gpu = Some(GpuRequirement {
            vram_min_bytes: 1 << 30,
            backend: GpuBackend::Vulkan,
        });
    }
    let server = StreamServer::new(
        kernel,
        Arc::new(StaticAllowlist::new().allow(peer_of(&submitter))),
        executor.clone(),
    )
    .with_offer(Offer::new(info));
    let tokens = StaticTokens::new();
    tokens.paired_with(&executor, peer_of(&submitter)).unwrap();
    let (near, far) = ends(&submitter, &executor);
    let served = tokio::spawn(async move { server.handle(far).await });
    let options = StreamOptions {
        capability: Some(Arc::new(tokens)),
        ..StreamOptions::default()
    };
    let mut handle = StreamHandle::start(near, task, options).expect("starts");
    // The plugin reads its input to the end. A refused stream takes none.
    let _ = handle.finish_input().await;
    while let ChunkPoll::Chunk(_) = handle.next().await {}
    let report = handle.finish().await;
    let _ = served.await.expect("no panic");
    report
}

fn error_of(report: &SubmitterReport) -> Option<&StreamError> {
    match &report.outcome {
        StreamOutcome::Complete(_) => None,
        StreamOutcome::Interrupted(error) => Some(error),
    }
}

fn refusal(report: &SubmitterReport) -> (Reason, String) {
    match error_of(report) {
        Some(StreamError::PeerAborted {
            by: Side::Executor,
            reason,
            message,
        }) => (*reason, message.clone()),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_stream_runs_only_the_component_that_it_names() {
    let publisher = Publisher::new();
    let mut task = StreamingTask::with_defaults(publisher.id(), b"a\nb\n".to_vec());
    task.component = Some(digest(LINES));
    let report = run(&publisher, &task, false).await;
    assert!(error_of(&report).is_none(), "{:?}", report.outcome);
    assert_eq!(report.component, Some(digest(LINES)));

    task.component = Some([7; 32]);
    let report = run(&publisher, &task, false).await;
    let (reason, message) = refusal(&report);
    assert_eq!(reason, Reason::ComponentMismatch);
    assert!(message.starts_with("ENTANGLE-E0214"), "{message}");
    assert_eq!(report.component, None, "it was not accepted");
}

#[tokio::test]
async fn a_stream_that_asks_for_a_gpu_needs_an_executor_with_one() {
    let publisher = Publisher::new();
    let mut task = StreamingTask::with_defaults(publisher.id(), b"a\n".to_vec());
    task.resources.gpu = Some(GpuRequirement {
        vram_min_bytes: 0,
        backend: GpuBackend::Any,
    });
    // The submitter narrows its token to GPU work by itself.
    let report = run(&publisher, &task, true).await;
    assert!(error_of(&report).is_none(), "{:?}", report.outcome);
    let report = run(&publisher, &task, false).await;
    let (reason, message) = refusal(&report);
    assert_eq!(reason, Reason::ResourcesUnavailable);
    assert!(message.starts_with("ENTANGLE-E0216"), "{message}");
}

/// An executor that accepts the stream and says that it runs something else.
#[tokio::test]
async fn an_executor_that_accepts_with_another_component_is_not_listened_to() {
    let publisher = Publisher::new();
    let (submitter, executor) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let (near, mut far) = ends(&submitter, &executor);
    let reputation = Arc::new(ReputationStore::new());
    let mut task = StreamingTask::with_defaults(publisher.id(), Vec::new());
    task.component = Some([7; 32]);
    let options = StreamOptions {
        reputation: Some(Arc::clone(&reputation)),
        ..StreamOptions::default()
    };
    let mut handle = StreamHandle::start(near, &task, options).unwrap();
    let open = far.recv().await.unwrap().expect("Open");
    let Frame::Open(open) = decode_frame(&open, Side::Submitter).unwrap() else {
        panic!("Open comes first");
    };
    assert_eq!(open.component, Some([7; 32]));
    let accepted = Frame::Accepted(AcceptedFrame {
        observed_policy_hash: open.policy_hash,
        channel: open.channel,
        input_window: 4,
        timeout_ms: open.timeout_ms,
        component: [8; 32],
    });
    far.send(&encode_frame(&accepted).unwrap()).await.unwrap();
    assert!(!matches!(handle.next().await, ChunkPoll::Chunk(_)));
    let report = handle.finish().await;
    let error = error_of(&report).expect("it failed").to_string();
    assert!(error.starts_with("ENTANGLE-E0215"), "{error}");
    let score = reputation.get(&peer_of(&executor), PolicyKind::None);
    assert!(score < 1.0, "{score}");
}

#[tokio::test]
async fn an_open_frame_of_version_1_is_refused_with_both_versions() {
    let publisher = Publisher::new();
    let (submitter, executor) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let server = StreamServer::new(
        publisher.kernel(),
        Arc::new(StaticAllowlist::new().allow(peer_of(&submitter))),
        executor.clone(),
    );
    let (mut near, far) = ends(&submitter, &executor);
    let served = tokio::spawn(async move { server.handle(far).await });
    near.send(&[1, 0, 9, 9, 9]).await.unwrap();
    let answer = near.recv().await.unwrap().expect("an answer");
    match decode_frame(&answer, Side::Executor).unwrap() {
        Frame::Error { reason, message } => {
            assert_eq!(reason, Reason::UnsupportedVersion);
            assert!(message.starts_with("ENTANGLE-E0360"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    assert!(served.await.unwrap().is_err());
}
