//! What a worker checks about a one-shot task before it runs it, and what the
//! submitter makes of the answer.

use entangle_scheduler::capability::{task_binding, HeldToken};
use entangle_scheduler::wire::{
    decode_response, encode_request, encode_response, RemoteErrorCode, RemoteOutcome,
    RemoteRequest, RemoteTaskRequest, RequestFrame, WIRE_VERSION,
};
use entangle_scheduler::{AttemptKind, DispatchError, Offer, RetryCause};
use entangle_types::resource::{GpuBackend, GpuRequirement};
use entangle_types::task::{IntegrityPolicy, MetricRef, OneShotTask, PolicyKind};

use super::mesh::Mesh;
use super::support::{digest, HELLO, STRESS};

const GIB: u64 = 1 << 30;

fn gpu() -> Option<GpuRequirement> {
    Some(GpuRequirement {
        vram_min_bytes: 4 * GIB,
        backend: GpuBackend::Cuda,
    })
}

/// The answer of worker 0 to `body`, whose token was made for `bound`.
async fn ask(mesh: &Mesh, body: RemoteTaskRequest, bound: &RemoteTaskRequest) -> RemoteOutcome {
    use entangle_scheduler::capability::present_to;
    let source: std::sync::Arc<dyn entangle_scheduler::CapabilityTokens> =
        std::sync::Arc::new(mesh.tokens.clone());
    let token = present_to(
        Some(&source),
        &mesh.workers[0].peer,
        task_binding(bound),
        bound.resources.requests_gpu(),
    );
    let frame = encode_request(&RemoteRequest::task(body.with_capability(token))).unwrap();
    let answer = mesh.workers[0].server.handle(mesh.submitter, frame).await;
    decode_response(&answer, u64::MAX).expect("decodes").outcome
}

fn body_of(task: &OneShotTask) -> RemoteTaskRequest {
    match RemoteRequest::for_task(task).unwrap().frame {
        RequestFrame::Task(body) => body,
        RequestFrame::Control(_) => unreachable!(),
    }
}

fn refused(outcome: RemoteOutcome, expected: RemoteErrorCode) -> String {
    match outcome {
        RemoteOutcome::Err { code, message } => {
            assert_eq!(code, expected, "{message}");
            message
        }
        other => panic!("expected {expected}, got {other:?}"),
    }
}

/// A change of anything that the worker acts on, after the token was made,
/// makes the token useless.
#[tokio::test]
async fn the_token_is_bound_to_every_field_that_the_worker_acts_on() {
    let mesh = Mesh::plain(&[HELLO]).await;
    let mut task = mesh.task(b"x");
    task.component = Some(digest(HELLO));
    let base = body_of(&task);
    assert!(matches!(
        ask(&mesh, base.clone(), &base).await,
        RemoteOutcome::Ok { .. }
    ));
    type Change = fn(&mut RemoteTaskRequest);
    let changes: [(&str, Change); 8] = [
        ("input", |b| b.input = b"y".to_vec()),
        ("timeout", |b| b.timeout_ms += 1),
        ("input limit", |b| b.max_input_bytes += 1),
        ("output limit", |b| b.max_output_bytes += 1),
        ("component", |b| b.component = None),
        ("override", |b| b.assume_deterministic = true),
        ("resources", |b| {
            b.resources = (&entangle_types::resource::ResourceSpec {
                memory_bytes: 1,
                ..Default::default()
            })
                .into();
        }),
        ("task id", |b| b.task_id = [9; 16]),
    ];
    for (what, change) in changes {
        let mut changed = base.clone();
        change(&mut changed);
        let message = refused(
            ask(&mesh, changed, &base).await,
            RemoteErrorCode::CapabilityRejected,
        );
        assert!(message.starts_with("ENTANGLE-E0456"), "{what}: {message}");
    }
}

/// A frame of another version is refused at once, with an answer that names
/// both versions. A worker of another version costs a task no attempt.
#[tokio::test]
async fn another_wire_version_is_refused_and_the_task_moves_on() {
    let mesh = Mesh::plain(&[HELLO, HELLO]).await;
    for version in [2u16, 3, 5] {
        let mut request = RemoteRequest::for_task(&mesh.task(b"x")).unwrap();
        request.v = version;
        let answer = mesh.workers[0]
            .server
            .handle(mesh.submitter, encode_request(&request).unwrap())
            .await;
        let outcome = decode_response(&answer, u64::MAX).unwrap().outcome;
        let message = refused(outcome, RemoteErrorCode::UnsupportedVersion);
        assert!(message.contains("ENTANGLE-E0330"), "{message}");
    }

    // What a worker of version 3 answers: its own version, first.
    mesh.workers[0].answers_through(|mut answer| {
        assert_eq!(answer[0], u8::try_from(WIRE_VERSION).unwrap());
        answer[0] = 3;
        answer
    });
    let dispatcher = mesh.dispatcher();
    let result = dispatcher.dispatch_one_shot(mesh.task(b"x")).await;
    let result = result.expect("the other worker runs it, with one attempt allowed");
    assert_eq!(result.chosen.peer_id, mesh.workers[1].peer);
    assert_eq!(
        result.attempts[1].kind,
        AttemptKind::Retry(RetryCause::Refused)
    );
    // It is not asked again.
    dispatcher.dispatch_one_shot(mesh.task(b"y")).await.unwrap();
    assert_eq!(mesh.tasks_of(0), 1);
}

/// Every worker says which component it ran, whatever the policy.
#[tokio::test]
async fn a_result_names_the_component_under_every_policy() {
    let mesh = Mesh::plain(&[HELLO]).await;
    let dispatcher = mesh.dispatcher();
    for policy in [
        IntegrityPolicy::None,
        IntegrityPolicy::Deterministic { replicas: 1 },
        IntegrityPolicy::TrustedExecutor {
            allowlist: vec![mesh.workers[0].peer],
        },
    ] {
        let mut task = mesh.task(b"x");
        task.integrity = policy;
        let result = dispatcher.dispatch_one_shot(task).await.expect("runs");
        assert_eq!(result.executed_component, Some(digest(HELLO)));
    }
}

#[tokio::test]
async fn a_worker_with_another_component_refuses_and_the_next_one_runs_the_task() {
    let mesh = Mesh::plain(&[STRESS, HELLO]).await;
    let dispatcher = mesh.dispatcher();
    let mut task = mesh.task(b"x");
    task.component = Some(digest(HELLO));
    let result = dispatcher.dispatch_one_shot(task.clone()).await;
    let result = result.expect("the second worker has it, with one attempt allowed");
    assert_eq!(result.output, b"Hello, x!");
    assert_eq!((mesh.tasks_of(0), mesh.tasks_of(1)), (1, 1));

    // Nobody has this one. The error says what each worker answered.
    task.component = Some([7; 32]);
    let err = dispatcher.dispatch_one_shot(task).await.unwrap_err();
    let text = err.to_string();
    assert!(text.starts_with("ENTANGLE-E0404"), "{text}");
    assert!(text.contains("component-mismatch"), "{text}");
    // A refusal is no misbehaviour.
    let reputation = dispatcher.verifier().reputation();
    assert_eq!(reputation.get(&mesh.workers[0].peer, PolicyKind::None), 1.0);
}

/// A worker that says that it ran another component than the one named: the
/// output is discarded and the worker loses reputation. It is not run again
/// elsewhere, as after every other broken answer.
#[tokio::test]
async fn a_worker_that_reports_another_component_loses_its_result() {
    let mesh = Mesh::plain(&[HELLO, HELLO, HELLO]).await;
    let lie = |answer: Vec<u8>| {
        let mut response = decode_response(&answer, u64::MAX).unwrap();
        if response.component.is_some() {
            response.component = Some([0xEE; 32]);
        }
        encode_response(&response).unwrap()
    };
    mesh.workers[0].answers_through(lie);
    let dispatcher = mesh.dispatcher();
    let score = |kind| {
        let reputation = dispatcher.verifier().reputation();
        reputation.get(&mesh.workers[0].peer, kind)
    };
    let mut task = mesh.task(b"x");
    task.component = Some(digest(HELLO));
    task.retry.max_attempts = 3;
    let err = dispatcher.dispatch_one_shot(task.clone()).await;
    let err = err.expect_err("the output is not returned");
    assert!(matches!(err, DispatchError::ComponentMismatch { .. }));
    assert!(err.to_string().starts_with("ENTANGLE-E0215"), "{err}");
    assert_eq!((mesh.tasks_of(0), mesh.tasks_of(1)), (1, 0));
    assert!(score(PolicyKind::None) < 1.0);

    // As one replica of three it does not count, and the others decide.
    task.integrity = IntegrityPolicy::Deterministic { replicas: 3 };
    let result = dispatcher.dispatch_one_shot(task.clone()).await;
    let result = result.expect("two of three agree");
    assert_eq!(result.output, b"Hello, x!");
    let error = result.replicas[0].status.error().expect("failed");
    assert!(error.contains("ENTANGLE-E0215"), "{error}");
    assert!(score(PolicyKind::Deterministic) < 1.0);

    // Without a named component its claim is only recorded.
    task.component = None;
    task.integrity = IntegrityPolicy::None;
    let result = dispatcher.dispatch_one_shot(task).await.expect("runs");
    assert_eq!(result.executed_component, Some([0xEE; 32]));
}

/// The worker decides by its own record, not by what the submitter believes
/// about it.
#[tokio::test]
async fn a_worker_refuses_what_it_does_not_have_and_runs_nothing() {
    let mesh = Mesh::new(&[HELLO, HELLO], |i, mut hardware| {
        if i == 1 {
            hardware.gpu = gpu();
            hardware.custom.insert("scanner".into(), 1.0);
        }
        Offer::new(hardware)
    })
    .await;
    let mut events = mesh.workers[0].kernel.bus().subscribe();
    let dispatcher = mesh.dispatcher_with(|_, mut info| {
        info.gpu = gpu();
        info.custom.insert("scanner".into(), 1.0);
        info
    });
    let mut task = mesh.task(b"x");
    task.resources.gpu = Some(GpuRequirement {
        vram_min_bytes: GIB,
        backend: GpuBackend::Any,
    });
    task.resources.custom.insert("scanner".into(), 1.0);
    let result = dispatcher.dispatch_one_shot(task.clone()).await;
    let result = result.expect("the second worker has both");
    assert_eq!(result.chosen.peer_id, mesh.workers[1].peer);
    let first = format!("{:?}", result.attempts[0].outcome);
    assert!(first.contains("resources-unavailable"), "{first}");
    assert!(first.contains("ENTANGLE-E0216"), "{first}");
    assert!(first.contains("a GPU, scanner"), "{first}");
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), events.recv())
            .await
            .is_err(),
        "nothing ran on the first worker"
    );
}

/// A request for a GPU needs a token for GPU work. The submitter narrows its
/// token by itself, on every attempt.
#[tokio::test]
async fn a_gpu_task_needs_a_gpu_token_and_the_submitter_makes_it() {
    let mesh = Mesh::new(&[HELLO], |_, mut hardware| {
        hardware.gpu = gpu();
        Offer::new(hardware)
    })
    .await;
    let mut task = mesh.task(b"x");
    task.resources.gpu = gpu();
    let body = body_of(&task);
    assert!(matches!(
        ask(&mesh, body.clone(), &body).await,
        RemoteOutcome::Ok { .. }
    ));

    // The same request with a token that is not for GPU work.
    let peer = mesh.workers[0].peer;
    let held: HeldToken = {
        use entangle_scheduler::CapabilityTokens as _;
        mesh.tokens.token_for(&peer).expect("held")
    };
    let mut plain = body_of(&task);
    plain.task_id = [3; 16];
    plain.capability = Some(held.present(task_binding(&plain)).unwrap());
    let frame = encode_request(&RemoteRequest::task(plain)).unwrap();
    let answer = mesh.workers[0].server.handle(mesh.submitter, frame).await;
    let message = refused(
        decode_response(&answer, u64::MAX).unwrap().outcome,
        RemoteErrorCode::CapabilityRejected,
    );
    assert!(message.starts_with("ENTANGLE-E0462"), "{message}");

    let dispatcher = mesh.dispatcher_with(|_, mut info| {
        info.gpu = gpu();
        info
    });
    dispatcher.dispatch_one_shot(task).await.expect("runs");
}

#[tokio::test]
async fn a_worker_refuses_a_metric_that_its_operator_does_not_accept() {
    const METRIC: &str = "0123456789abcdef0123456789abcdef/bleu";
    let mesh = Mesh::new(&[HELLO], |_, hardware| {
        Offer::new(hardware).refusing_metrics(vec![METRIC.parse().unwrap()])
    })
    .await;
    let key = entangle_signing::IdentityKeyPair::generate();
    let policy = |plugin: String| IntegrityPolicy::SemanticEquivalent {
        replicas: 2,
        quorum: 1,
        metric: MetricRef {
            plugin: plugin.parse().unwrap(),
            publisher_key: *key.public().as_bytes(),
            artifact_blake3: [1; 32],
        },
        threshold: 0.5,
    };
    let mut task = mesh.task(b"x");
    task.integrity = policy(format!("{}/other@1.0.0", key.fingerprint_hex()));
    let body = body_of(&task);
    assert!(matches!(
        ask(&mesh, body.clone(), &body).await,
        RemoteOutcome::Ok { .. }
    ));
    let mesh = Mesh::new(&[HELLO], |_, hardware| {
        let entry = format!("{}/other", key.fingerprint_hex());
        Offer::new(hardware).refusing_metrics(vec![entry.parse().unwrap()])
    })
    .await;
    let mut task = mesh.task(b"x");
    task.integrity = policy(format!("{}/other@1.0.0", key.fingerprint_hex()));
    let body = body_of(&task);
    let message = refused(
        ask(&mesh, body.clone(), &body).await,
        RemoteErrorCode::MetricRefused,
    );
    assert!(message.starts_with("ENTANGLE-E0217"), "{message}");
}

/// The worker reads the imports of its own copy; the submitter has none.
#[tokio::test]
async fn a_worker_refuses_a_deterministic_task_for_a_component_that_reads_a_clock() {
    let mesh = Mesh::plain(&[STRESS]).await;
    let dispatcher = mesh.dispatcher();
    let mut task = mesh.task(b"spin:1");
    task.integrity = IntegrityPolicy::Deterministic { replicas: 1 };
    let err = dispatcher.dispatch_one_shot(task.clone()).await;
    let text = err.expect_err("refused").to_string();
    assert!(text.contains("(nondeterministic)"), "{text}");
    assert!(text.contains("ENTANGLE-E0220"), "{text}");
    task.assume_deterministic = true;
    let result = dispatcher.dispatch_one_shot(task).await;
    assert_eq!(result.expect("runs").output, b"spun");
}

/// The answer tells a failure of the plugin from a timeout.
#[tokio::test]
async fn an_error_of_the_plugin_has_a_code_of_its_own() {
    let mesh = Mesh::plain(&[STRESS]).await;
    let body = body_of(&mesh.task(b"spin:not-a-number"));
    let message = refused(
        ask(&mesh, body.clone(), &body).await,
        RemoteErrorCode::PluginFailed,
    );
    assert!(message.contains("ENTANGLE-E0505"), "{message}");
    let mut slow = mesh.task(b"spin:60000");
    slow.timeout_ms = 200;
    let body = body_of(&slow);
    let message = refused(
        ask(&mesh, body.clone(), &body).await,
        RemoteErrorCode::Execution,
    );
    assert!(message.contains("ENTANGLE-E0504"), "{message}");
}

/// What the manifest of another build declares says nothing about the
/// component that the task names, on a worker and on the submitter.
#[tokio::test]
async fn another_build_that_is_not_deterministic_does_not_stop_a_named_one() {
    let mesh = Mesh::plain(&[STRESS, HELLO]).await;
    let first = &mesh.workers[0].kernel;
    mesh.replace(first, STRESS, "pure = false").await;
    let mut task = mesh.task(b"x");
    task.integrity = IntegrityPolicy::Deterministic { replicas: 1 };
    task.component = Some(digest(HELLO));
    let dispatcher = mesh.dispatcher();
    let result = dispatcher.dispatch_one_shot(task.clone()).await;
    let result = result.expect("the second worker has the component");
    assert_eq!(result.chosen.peer_id, mesh.workers[1].peer);
    assert_eq!((mesh.tasks_of(0), mesh.tasks_of(1)), (1, 1));
    let first = format!("{:?}", result.attempts[0].outcome);
    assert!(first.contains("component-mismatch"), "{first}");

    mesh.replace(&mesh.kernel, STRESS, "pure = false").await;
    let result = dispatcher.dispatch_one_shot(task.clone()).await;
    result.expect("the submitter does not run it");

    // The build that is loaded here is still judged, by its name too.
    for component in [None, Some(digest(STRESS))] {
        task.component = component;
        let err = dispatcher.dispatch_one_shot(task.clone()).await;
        let text = err.expect_err("refused").to_string();
        assert!(text.starts_with("ENTANGLE-E0470"), "{text}");
    }
}
