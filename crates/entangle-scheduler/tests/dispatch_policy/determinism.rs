//! The functions a component imports, and the `Deterministic` policy.

use entangle_scheduler::{Dispatcher, WorkerPool};
use entangle_signing::IdentityKeyPair;
use entangle_types::task::{IntegrityPolicy, OneShotTask};

use super::support::{digest, peer_of, Publisher, CAPS, HELLO, STRESS};

/// A dispatcher without a mesh, with `wasm` loaded.
async fn local(wasm: &[u8], extra: &str) -> (Publisher, Dispatcher, OneShotTask) {
    let publisher = Publisher::new();
    let kernel = publisher.kernel();
    let id = publisher.load(&kernel, wasm, extra).await;
    let me = peer_of(&IdentityKeyPair::generate());
    let mut task = OneShotTask::with_defaults(id, b"spin:1".to_vec());
    task.integrity = IntegrityPolicy::Deterministic { replicas: 1 };
    (
        publisher,
        Dispatcher::new(WorkerPool::new(), kernel, me),
        task,
    )
}

#[tokio::test]
async fn a_component_that_reads_a_clock_is_refused_unless_the_submitter_vouches_for_it() {
    let (_p, dispatcher, mut task) = local(STRESS, "").await;
    let err = dispatcher.dispatch_one_shot(task.clone()).await;
    let text = err.expect_err("refused").to_string();
    assert!(text.starts_with("ENTANGLE-E0220"), "{text}");
    assert!(text.contains("wasi:clocks/monotonic-clock#now"), "{text}");
    assert!(text.contains("--assume-deterministic"), "{text}");

    // Another component than the one loaded here is not judged by this one.
    // The kernel then refuses to run it.
    task.component = Some([7; 32]);
    let err = dispatcher.dispatch_one_shot(task.clone()).await;
    let text = err.expect_err("refused").to_string();
    assert!(text.contains("ENTANGLE-E0214"), "{text}");

    task.component = Some(digest(STRESS));
    task.assume_deterministic = true;
    let out = dispatcher.dispatch_one_shot(task.clone()).await;
    assert_eq!(out.expect("runs").output, b"spun");

    // Every other policy runs it without asking.
    task.assume_deterministic = false;
    task.integrity = IntegrityPolicy::None;
    dispatcher.dispatch_one_shot(task).await.expect("runs");
}

#[tokio::test]
async fn a_component_without_such_imports_runs() {
    let (_p, dispatcher, task) = local(HELLO, "").await;
    dispatcher.dispatch_one_shot(task).await.expect("runs");
}

#[tokio::test]
async fn sockets_are_refused_and_file_types_that_name_a_clock_are_not_the_reason() {
    let (_p, dispatcher, task) = local(CAPS, "").await;
    let err = dispatcher.dispatch_one_shot(task).await;
    let text = err.expect_err("refused").to_string();
    assert!(text.starts_with("ENTANGLE-E0220"), "{text}");
    assert!(text.contains("wasi:sockets/"), "{text}");
    assert!(!text.contains("wasi:clocks/"), "{text}");
}

/// What the publisher declares cannot be overridden by a task.
#[tokio::test]
async fn the_override_does_not_reach_the_manifest() {
    let (_p, dispatcher, mut task) = local(HELLO, "pure = false").await;
    task.assume_deterministic = true;
    let err = dispatcher.dispatch_one_shot(task).await;
    let text = err.expect_err("refused").to_string();
    assert!(text.starts_with("ENTANGLE-E0470"), "{text}");
}

#[tokio::test]
async fn a_bad_resource_specification_is_refused_before_anything_runs() {
    let (_p, dispatcher, mut task) = local(HELLO, "").await;
    task.resources.custom.insert("x".into(), f32::NAN);
    let err = dispatcher.dispatch_one_shot(task).await;
    let text = err.expect_err("refused").to_string();
    assert!(text.starts_with("ENTANGLE-E0218"), "{text}");
}
