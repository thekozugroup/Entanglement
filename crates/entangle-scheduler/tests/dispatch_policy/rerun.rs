//! Running a failed task once more, and comparing a worker's build of a
//! plugin with the one loaded here.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use entangle_scheduler::wire::{
    decode_response, encode_response, RemoteErrorCode, RemoteOutcome, RemoteTaskResponse,
};
use entangle_scheduler::{AttemptKind, AttemptOutcome, DispatchError, Dispatcher, WorkerPool};
use entangle_signing::IdentityKeyPair;
use entangle_types::task::{IntegrityPolicy, PolicyKind};

use super::mesh::Mesh;
use super::support::{digest, peer_of, Publisher, HELLO, STRESS};

/// Answers the first `failures` tasks with a failure of the plugin.
fn failing_at_first(failures: usize) -> impl Fn(Vec<u8>) -> Vec<u8> + Send + Sync {
    let seen = AtomicUsize::new(0);
    move |answer| {
        if seen.fetch_add(1, Ordering::SeqCst) < failures {
            let failed = RemoteTaskResponse::err(
                RemoteErrorCode::PluginFailed,
                "ENTANGLE-E0505: plugin returned error: the test failed",
            );
            encode_response(&failed).unwrap()
        } else {
            answer
        }
    }
}

#[tokio::test]
async fn a_task_that_fails_once_and_then_succeeds_is_flaky() {
    let mesh = Mesh::plain(&[HELLO, HELLO]).await;
    mesh.workers[0].answers_through(failing_at_first(usize::MAX));
    let dispatcher = mesh.dispatcher();
    let mut task = mesh.task(b"x");
    let first_id = task.id;

    // Without the option a failure is final.
    let err = dispatcher
        .dispatch_one_shot(task.clone())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("the test failed"), "{err}");
    assert_eq!((mesh.tasks_of(0), mesh.tasks_of(1)), (1, 0));

    task.rerun_failed = true;
    let result = dispatcher.dispatch_one_shot(task).await.expect("passes");
    assert!(result.flaky);
    assert_eq!(result.output, b"Hello, x!");
    let [first, second] = &result.attempts[..] else {
        panic!("{:?}", result.attempts)
    };
    assert_eq!(first.peer, mesh.workers[0].peer);
    assert!(
        matches!(&first.outcome, AttemptOutcome::Failed(why) if why.contains("the test failed"))
    );
    assert_eq!(
        second.peer, mesh.workers[1].peer,
        "another node, if there is one"
    );
    assert_eq!(second.kind, AttemptKind::Rerun);
    assert_eq!(second.outcome, AttemptOutcome::Used);
    assert_eq!(first.task_id, first_id);
    assert_ne!(second.task_id, first_id, "a second run is a new request");
    // A failed test is no fault of the worker.
    let reputation = dispatcher.verifier().reputation();
    assert_eq!(reputation.get(&mesh.workers[0].peer, PolicyKind::None), 1.0);
}

#[tokio::test]
async fn the_only_node_runs_the_task_again_itself() {
    let mesh = Mesh::plain(&[HELLO]).await;
    mesh.workers[0].answers_through(failing_at_first(1));
    let mut task = mesh.task(b"x");
    task.rerun_failed = true;
    let result = mesh.dispatcher().dispatch_one_shot(task.clone()).await;
    let result = result.expect("passes");
    assert!(result.flaky);
    assert_eq!(mesh.tasks_of(0), 2);
    let mut ids = mesh.task_ids();
    ids.dedup();
    assert_eq!(ids.len(), 2, "a worker refuses an id that it still runs");

    // A task that passes at once is not flaky and runs once.
    let result = mesh.dispatcher().dispatch_one_shot(task).await.unwrap();
    assert!(!result.flaky);
    assert_eq!(mesh.tasks_of(0), 3);
}

#[tokio::test]
async fn a_task_that_fails_twice_fails() {
    let mesh = Mesh::plain(&[HELLO, HELLO]).await;
    for worker in &mesh.workers {
        worker.answers_through(failing_at_first(usize::MAX));
    }
    let mut task = mesh.task(b"x");
    task.rerun_failed = true;
    let err = mesh.dispatcher().dispatch_one_shot(task).await.unwrap_err();
    assert!(matches!(err, DispatchError::FailedTwice { .. }), "{err:?}");
    let text = err.to_string();
    assert_eq!(text.matches("the test failed").count(), 2, "{text}");
    assert_eq!(
        (mesh.tasks_of(0), mesh.tasks_of(1)),
        (1, 1),
        "two runs, no more"
    );
}

/// Only a failure of the plugin is run again, and with several replicas
/// nothing is.
#[tokio::test]
async fn a_timeout_is_not_run_again_and_replicas_refuse_the_option() {
    let mesh = Mesh::plain(&[STRESS, STRESS]).await;
    let mut task = mesh.task(b"spin:60000");
    task.timeout_ms = 300;
    task.rerun_failed = true;
    let err = mesh.dispatcher().dispatch_one_shot(task.clone()).await;
    let err = err.unwrap_err();
    assert!(err.to_string().contains("ENTANGLE-E0504"), "{err}");
    assert_eq!((mesh.tasks_of(0), mesh.tasks_of(1)), (1, 0));

    task.integrity = IntegrityPolicy::Deterministic { replicas: 2 };
    task.assume_deterministic = true;
    let err = mesh.dispatcher().dispatch_one_shot(task).await.unwrap_err();
    assert!(err.to_string().starts_with("ENTANGLE-E0221"), "{err}");
    assert_eq!((mesh.tasks_of(0), mesh.tasks_of(1)), (1, 0));
}

/// The second run has only what is left of the first one's time.
#[tokio::test]
async fn the_second_run_gets_the_time_that_is_left() {
    let mesh = Mesh::plain(&[STRESS]).await;
    // The first answer comes after 1.5 s and is a failure.
    mesh.workers[0].answers_through(failing_at_first(1));
    let mut task = mesh.task(b"spin:1500");
    task.timeout_ms = 2_900;
    task.rerun_failed = true;
    let started = std::time::Instant::now();
    let err = mesh.dispatcher().dispatch_one_shot(task).await;
    let err = err.expect_err("1.4 s are not enough for the second run");
    let text = err.to_string();
    assert!(text.contains("ENTANGLE-E0504"), "{text}");
    assert!(text.contains("the test failed"), "{text}");
    assert!(started.elapsed().as_secs() < 20);
    assert_eq!(mesh.tasks_of(0), 2);
}

/// The rule holds for a task that runs on this node too.
#[tokio::test]
async fn a_failed_local_run_is_repeated() {
    let publisher = Publisher::new();
    let kernel = publisher.kernel();
    let id = publisher.load(&kernel, STRESS, "").await;
    let me = peer_of(&IdentityKeyPair::generate());
    let dispatcher = Dispatcher::new(WorkerPool::new(), kernel, me);
    let mut task =
        entangle_types::task::OneShotTask::with_defaults(id, b"spin:not-a-number".to_vec());
    task.rerun_failed = true;
    let err = dispatcher.dispatch_one_shot(task).await.unwrap_err();
    let text = err.to_string();
    assert_eq!(text.matches("ENTANGLE-E0505").count(), 2, "{text}");
}

/// Two nodes can have different builds of one plugin. Without a named
/// component this is said, not refused.
#[tokio::test]
async fn another_build_on_a_worker_is_noted() {
    let mesh = Mesh::plain(&[HELLO, STRESS]).await;
    mesh.publisher.load(&mesh.kernel, HELLO, "").await;
    let dispatcher = mesh.dispatcher();
    let on = |i: usize| {
        let mut task = mesh.task(b"spin:1");
        task.integrity = IntegrityPolicy::TrustedExecutor {
            allowlist: vec![mesh.workers[i].peer],
        };
        task
    };
    for (i, same) in [(0, true), (1, false)] {
        let result = dispatcher.dispatch_one_shot(on(i)).await.expect("runs");
        assert_eq!(result.replicas[0].component_match, Some(same), "{i}");
    }
    let mut named = on(1);
    named.component = Some(digest(STRESS));
    let result = dispatcher.dispatch_one_shot(named).await.expect("runs");
    assert_eq!(result.replicas[0].component_match, None);
}

/// A worker that is asked to check another worker's result and reports
/// another component: its output is not compared, and it loses reputation.
#[tokio::test]
async fn a_spot_check_does_not_use_the_output_of_another_component() {
    use entangle_scheduler::{SpotCheck, SpotCheckConfig, SpotCheckVerdict};
    let mesh = Mesh::plain(&[HELLO, HELLO]).await;
    mesh.workers[1].answers_through(|answer| {
        let mut response = decode_response(&answer, u64::MAX).unwrap();
        if matches!(response.outcome, RemoteOutcome::Ok { .. }) {
            response.component = Some([0xEE; 32]);
        }
        encode_response(&response).unwrap()
    });
    let dispatcher = mesh.dispatcher().with_spot_checks(SpotCheckConfig {
        probability: 1.0,
        ..SpotCheckConfig::default()
    });
    let mut task = mesh.task(b"x");
    task.component = Some(digest(HELLO));
    task.integrity = IntegrityPolicy::Deterministic { replicas: 1 };
    let result = dispatcher.dispatch_one_shot(task).await.expect("runs");
    let SpotCheck::Scheduled(handle) = result.spot_check else {
        panic!("{:?}", result.spot_check)
    };
    let record = handle.outcome().await.expect("a verdict");
    assert!(
        matches!(record.verdict, SpotCheckVerdict::Inconclusive(_)),
        "{:?}",
        record.verdict
    );
    assert_eq!(record.penalised, [mesh.workers[1].peer]);
    let reputation = Arc::clone(dispatcher.verifier().reputation());
    assert!(reputation.get(&mesh.workers[1].peer, PolicyKind::Deterministic) < 1.0);
}
