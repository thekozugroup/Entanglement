//! Running a failed task once more, and comparing a worker's build of a
//! plugin with the one loaded here.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use entangle_scheduler::wire::{
    decode_response, encode_response, RemoteErrorCode, RemoteOutcome, RemoteTaskResponse,
};
use entangle_scheduler::{
    AttemptKind, AttemptOutcome, DispatchError, DispatchResult, Dispatcher, SpeculationConfig,
    WorkerPool,
};
use entangle_signing::IdentityKeyPair;
use entangle_types::task::{IntegrityPolicy, PolicyKind};

use super::mesh::Mesh;
use super::support::{digest, peer_of, Publisher, HELLO, STRESS};

/// Answers the first `failures` tasks with a failure of the plugin.
fn failing_at_first(failures: usize) -> impl Fn(Vec<u8>) -> Vec<u8> + Send + Sync {
    let seen = AtomicUsize::new(0);
    move |answer| {
        if seen.fetch_add(1, Ordering::SeqCst) < failures {
            plugin_failure()
        } else {
            answer
        }
    }
}

fn error(code: RemoteErrorCode, message: &str) -> Vec<u8> {
    encode_response(&RemoteTaskResponse::err(code, message)).unwrap()
}

fn plugin_failure() -> Vec<u8> {
    error(
        RemoteErrorCode::PluginFailed,
        "ENTANGLE-E0505: plugin returned error: the test failed",
    )
}

/// The peers of the attempts, as the numbers of the workers, and their kinds.
fn attempts(mesh: &Mesh, result: &DispatchResult) -> Vec<(usize, &'static str, &'static str)> {
    let number = |peer| mesh.workers.iter().position(|w| w.peer == peer).unwrap();
    result
        .attempts
        .iter()
        .map(|a| (number(a.peer), a.kind.label(), a.outcome.label()))
        .collect()
}

/// A node that does no work for the second run does not use it up: the node
/// that failed runs it.
#[tokio::test]
async fn a_refusal_does_not_use_up_the_second_run() {
    for code in [
        RemoteErrorCode::CapabilityRequired,
        RemoteErrorCode::CapabilityRejected,
        RemoteErrorCode::NotAuthorized,
        RemoteErrorCode::Nondeterministic,
    ] {
        let mesh = Mesh::plain(&[HELLO, HELLO]).await;
        mesh.workers[0].answers_through(failing_at_first(1));
        mesh.workers[1].answers_through(move |_| error(code, "not here"));
        let mut task = mesh.task(b"x");
        task.rerun_failed = true;
        let result = mesh.dispatcher().dispatch_one_shot(task).await;
        let result = result.expect("the first node runs it again");
        assert!(result.flaky);
        assert_eq!(result.chosen.peer_id, mesh.workers[0].peer);
        assert_eq!(
            attempts(&mesh, &result),
            [
                (0, "first", "failed"),
                (1, "rerun", "failed"),
                (0, "rerun", "used")
            ],
            "{code}"
        );
        let mut ids = mesh.task_ids();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 3, "each run is a new request");
    }
}

/// The same for a node that no transport can connect to. It got no request, so
/// it certainly did not run the plugin.
#[tokio::test]
async fn an_unreachable_node_does_not_use_up_the_second_run() {
    let mesh = Mesh::plain(&[HELLO, HELLO]).await;
    mesh.workers[0].answers_through(failing_at_first(1));
    mesh.workers[1].cannot_be_reached();
    let mut task = mesh.task(b"x");
    assert_eq!(task.retry.max_attempts, 1);
    task.rerun_failed = true;
    let result = mesh.dispatcher().dispatch_one_shot(task).await;
    let result = result.expect("the first node runs it again");
    assert!(result.flaky);
    assert_eq!(result.output, b"Hello, x!");
    assert_eq!(result.chosen.peer_id, mesh.workers[0].peer);
    assert_eq!(
        attempts(&mesh, &result),
        [
            (0, "first", "failed"),
            (1, "rerun", "failed"),
            (0, "rerun", "used")
        ]
    );
    assert_eq!((mesh.tasks_of(0), mesh.tasks_of(1)), (2, 0));
}

/// Without a second run of the plugin the task has not failed twice: the
/// error is the one of the first run, and says why there is no second one.
#[tokio::test]
async fn a_task_without_a_second_run_reports_its_first_failure() {
    let mesh = Mesh::plain(&[HELLO, HELLO]).await;
    let runs = AtomicUsize::new(0);
    mesh.workers[0].answers_through(move |_| match runs.fetch_add(1, Ordering::SeqCst) {
        0 => plugin_failure(),
        _ => error(RemoteErrorCode::NotAuthorized, "not any more"),
    });
    mesh.workers[1].answers_through(|_| error(RemoteErrorCode::CapabilityRequired, "no token"));
    let mut task = mesh.task(b"x");
    task.rerun_failed = true;
    let first_failure = |err: DispatchError, why: &str| {
        let text = err.to_string();
        let DispatchError::NotRepeated { first, .. } = err else {
            panic!("{text}")
        };
        assert!(first.to_string().contains("the test failed"), "{first}");
        assert!(text.starts_with(&first.to_string()), "{text}");
        assert!(text.contains(why), "{text}");
        assert!(!text.contains("failed too"), "{text}");
    };
    let err = mesh.dispatcher().dispatch_one_shot(task.clone()).await;
    first_failure(err.unwrap_err(), "not any more");
    assert_eq!((mesh.tasks_of(0), mesh.tasks_of(1)), (2, 1));

    // A lost worker may have run the plugin, so nobody runs it a third time.
    let mesh = Mesh::plain(&[HELLO, HELLO]).await;
    mesh.workers[0].answers_through(failing_at_first(1));
    mesh.workers[1].answers_through(|_| Vec::new());
    task.plugin = mesh.publisher.id();
    let err = mesh.dispatcher().dispatch_one_shot(task).await;
    first_failure(err.unwrap_err(), "connection lost");
    assert_eq!((mesh.tasks_of(0), mesh.tasks_of(1)), (1, 1));
}

/// Something that happens once, for which answers can wait.
#[derive(Clone, Default)]
struct Event(Arc<(Mutex<bool>, Condvar)>);

impl Event {
    fn happened(&self) {
        *self.0 .0.lock().unwrap() = true;
        self.0 .1.notify_all();
    }

    fn wait(&self) {
        tokio::task::block_in_place(|| {
            let done = self.0 .0.lock().unwrap();
            let wait = self
                .0
                 .1
                .wait_timeout_while(done, Duration::from_secs(30), |d| !*d);
            assert!(*wait.unwrap().0, "it did not happen");
        });
    }
}

/// Two workers with a backup copy on the second one. The plugin fails on the
/// first one once the backup copy runs, and the backup copy gets `backup` as
/// its answer after that. Later tasks get the true answer from the first
/// worker, and `backup` from the second one.
async fn with_backup(
    backup: impl Fn(Vec<u8>) -> Vec<u8> + Send + Sync + 'static,
) -> (Mesh, Result<DispatchResult, DispatchError>) {
    let mesh = Mesh::plain(&[HELLO, HELLO]).await;
    let (started, failed) = (Event::default(), Event::default());
    let fail_once = failing_at_first(1);
    {
        let (started, failed) = (started.clone(), failed.clone());
        mesh.workers[0].answers_through(move |answer| {
            started.wait();
            let answer = fail_once(answer);
            failed.happened();
            answer
        });
    }
    mesh.workers[1].answers_through(move |answer| {
        started.happened();
        failed.wait();
        // The answer of the first copy is already on its way.
        tokio::task::block_in_place(|| std::thread::sleep(Duration::from_millis(500)));
        backup(answer)
    });
    let dispatcher = mesh
        .dispatcher()
        .with_speculation(SpeculationConfig::After(Duration::from_millis(50)));
    let mut task = mesh.task(b"x");
    task.retry.max_attempts = 3;
    task.rerun_failed = true;
    let result = dispatcher.dispatch_one_shot(task).await;
    (mesh, result)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_copy_does_not_hide_that_the_plugin_failed() {
    let (mesh, result) = with_backup(|answer| answer).await;
    let result = result.expect("the backup copy passes");
    assert!(result.flaky);
    assert_eq!(
        attempts(&mesh, &result),
        [(0, "first", "failed"), (1, "speculative", "used")],
        "the backup copy was the second run"
    );
}

/// The plugin failed in one copy, and the other one ended without a result:
/// that is a failed test and no lost worker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_that_is_lost_after_the_plugin_failed_is_not_retried() {
    type Answer = fn(Vec<u8>) -> Vec<u8>;
    let lost: Answer = |_| Vec::new();
    let refused: Answer = |_| error(RemoteErrorCode::PluginNotLoaded, "not here");
    for answer in [lost, refused] {
        let (mesh, result) = with_backup(answer).await;
        // The first run ends with its two copies. No retry comes before the
        // second run.
        let kinds: Vec<_> = match &result {
            Ok(result) => attempts(&mesh, result)
                .iter()
                .map(|(_, kind, _)| *kind)
                .collect(),
            Err(e) => panic!("the first worker runs it again: {e}"),
        };
        assert_eq!(kinds[..3], ["first", "speculative", "rerun"], "{kinds:?}");
        assert!(result.unwrap().flaky);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plugin_that_fails_in_both_copies_has_failed_twice() {
    let (mesh, result) = with_backup(|_| plugin_failure()).await;
    let err = result.unwrap_err();
    assert!(matches!(err, DispatchError::FailedTwice { .. }), "{err:?}");
    assert_eq!(
        (mesh.tasks_of(0), mesh.tasks_of(1)),
        (1, 1),
        "two runs, no more"
    );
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
