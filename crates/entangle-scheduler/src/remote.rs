//! Cross-node task dispatch: the client half that ships a task to a peer, and
//! the server half that executes one on behalf of a peer.
//!
//! # Client half
//!
//! [`RemoteDispatch`] turns a `PeerId` chosen by placement into an actual
//! round-trip: encode a [`RemoteTaskRequest`], hand it to a
//! [`TransportRouter`], which picks a transport for the peer (spec §6.1:
//! `local`, then `tailscale`, then `iroh`, honouring `[mesh] preferred` and
//! per-peer overrides) and sends it as `entangle/scheduler/1`, and decode
//! the answer under a deadline. Every failure is a typed [`DispatchError`];
//! none of them hang.
//!
//! A task may run as long as its own deadline allows, whatever the
//! transport's request timeout is. The executor sends a small frame every
//! [`running_interval`] while it works, and an executor that sent nothing for
//! [`worker_silence`] is taken for lost, which the dispatcher may retry
//! elsewhere ([`crate::retry`]). When the deadline passes first, the
//! executor is told to stop with a [`ControlAction::Cancel`] frame on a new
//! connection. [`RemoteDispatch::new`] keeps the single-transport
//! form: one [`MeshTransport`] speaking [`ALPN_SCHEDULER`] and a
//! [`PeerAddressBook`].
//!
//! # Server half
//!
//! [`RemoteTaskServer`] is the inverse. **It is the security boundary of this
//! feature**: it turns an inbound frame into a local plugin execution, so
//! everything it accepts is something a remote machine made this machine do.
//!
//! The gate is [`PeerAllowlist`], checked **before the payload is even
//! decoded**:
//!
//! * the peer id is the one the transport authenticated during its handshake
//!   (QUIC for iroh, the signed key exchange for tailscale), i.e. the peer
//!   proved possession of the Ed25519 secret key behind it — it is not a
//!   claim in the payload;
//! * an id absent from the allowlist, or present but revoked, gets
//!   [`RemoteErrorCode::NotAuthorized`] and nothing else happens.
//!
//! A task frame from an allowlisted peer must then carry a capability token
//! ([`crate::capability`]): an attenuation of the `mesh.peer` token this
//! node issued to that peer while pairing, bound to this request, expiring
//! within 60 s, with a fresh nonce. (The client half attenuates it for each
//! attempt, once the attempt's link has connected, so transport fallbacks
//! do not age it.) [`CapabilityGate`] verifies it — root this node's key,
//! holder the transport-authenticated caller, binding, expiry (with the
//! late-arrival grace the frame's received size earns), nonce, revocation
//! set — before anything else runs; a missing token is
//! [`RemoteErrorCode::CapabilityRequired`] and a bad one
//! [`RemoteErrorCode::CapabilityRejected`]. Control frames carry no token:
//! they only address the caller's own in-flight tasks and never execute
//! anything.
//!
//! The token also says whether the task asks for a GPU, and is bound to
//! everything in the frame that the executor acts on: the component, the
//! resources, the limits and the deadline.
//!
//! A plugin that holds `host.docker-socket` never runs for a peer
//! ([`crate::host_only`]); its task is refused with
//! [`RemoteErrorCode::NotAuthorized`].
//!
//! The executor refuses a task whose resources this node does not have and a
//! metric that its operator does not accept ([`crate::admission`]), and runs
//! only the component that the task names, if it names one. It then clamps
//! what an authorized peer can ask for:
//! the timeout is capped ([`MAX_REMOTE_TASK_TIMEOUT_MS`]) so a caller cannot
//! pin a worker indefinitely, input and output sizes are capped, and the task
//! always runs exactly once, whatever its integrity policy is, so a caller
//! cannot request N replicas and amplify one frame into N executions.
//!
//! # Integrity envelope (INV-INT-1)
//!
//! A task frame carries the task's integrity policy as canonical bytes plus
//! `policy_hash` ([`crate::work_unit`]). The executor:
//!
//! 1. verifies `SHA-256(policy) == policy_hash` **before executing** — a
//!    mismatch is [`RemoteErrorCode::PolicyHashMismatch`] and nothing runs;
//! 2. records the task as in flight, keyed by the transport-authenticated
//!    caller and the task id (a second frame with the same id while the first
//!    runs is [`RemoteErrorCode::DuplicateTask`] — still one execution per
//!    frame, never two per id);
//! 3. refuses a `SemanticEquivalent` metric reference whose publisher key
//!    does not hash to its plugin id, then logs the policy (metric included)
//!    for audit only — it never loads or runs a metric (§7.5 Rules 2–3);
//! 4. re-verifies the hash before answering and echoes the hash it observed
//!    in [`RemoteOutcome::Ok`], which the caller checks.
//!
//! A [`ControlFrame`] that would change the policy of an in-flight task is
//! refused with [`RemoteErrorCode::PolicyMutation`]; the running task keeps
//! its original policy. Control frames pass the same allowlist gate as task
//! frames, can only address the sending peer's own tasks, and never execute
//! anything.
//!
//! [`ALPN_SCHEDULER`]: entangle_mesh_iroh::ALPN_SCHEDULER
//! [`MeshTransport`]: entangle_mesh_iroh::MeshTransport
//! [`TransportRouter`]: crate::transport::TransportRouter

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{
    DynMeshTransport, ExchangeLimits, IrohPeer, MeshIroh, Progress, ProgressFor, RefusalReason,
};
use entangle_runtime::{IntegrityError, Kernel, RuntimeError};
use entangle_types::peer_id::PeerId;
use entangle_types::plugin_id::PluginId;
use entangle_types::task::{IntegrityPolicy, OneShotTask, TaskId};
use parking_lot::{Mutex, RwLock};
use tracing::Instrument as _;

use crate::admission::Offer;
use crate::capability::{present_to, task_binding, CapabilityGate, CapabilityTokens, GatePath};
use crate::dispatcher::DispatchError;
use crate::refusals::RefusalLog;
use crate::report::{NodeCapabilities, ReportError, WorkerReport};
use crate::retry::RetryCause;
use crate::transport::{
    AttemptCell, DialTarget, IrohLink, Link, LinkError, Outbound, RouteError, TransportKind,
    TransportRouter,
};
use crate::wire::{
    append_capability, decode_request, decode_response, encode_request, encode_response,
    response_cap, running_frame, task_timeout_ms, ControlAction, ControlFrame, RemoteErrorCode,
    RemoteOutcome, RemoteRequest, RemoteTaskRequest, RemoteTaskResponse, RequestFrame, WireError,
    MAX_CAPABILITY_EXTENSION_BYTES,
};
use crate::work_unit::{hash_canonical, PolicyEnvelope, PolicyHash};

// ─── client half ─────────────────────────────────────────────────────────────

/// Resolves a [`PeerId`] to something dialable.
///
/// Placement decides *who* runs a task; this decides *how to reach them*. The
/// two are separate because a peer can be a legitimate placement target long
/// before this node has learned a working address for it.
pub trait PeerAddressBook: std::fmt::Debug + Send + Sync {
    /// The peer's current dialable descriptor, or `None` if unknown.
    fn lookup(&self, peer: &PeerId) -> Option<IrohPeer>;
}

/// A simple in-memory [`PeerAddressBook`], cheap to clone and share.
#[derive(Clone, Debug, Default)]
pub struct PeerDirectory {
    inner: Arc<RwLock<HashMap<PeerId, IrohPeer>>>,
    allowlist: Option<Arc<dyn PeerAllowlist>>,
}

impl PeerDirectory {
    /// An empty directory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Show only entries of peers `allowlist` admits at the moment of the
    /// query. The other entries stay stored, so a peer that is paired later
    /// is found from then on, and one that is revoked is not.
    #[must_use]
    pub fn with_allowlist(mut self, allowlist: Arc<dyn PeerAllowlist>) -> Self {
        self.allowlist = Some(allowlist);
        self
    }

    fn admits(&self, peer: &PeerId) -> bool {
        self.allowlist
            .as_ref()
            .is_none_or(|a| a.is_authorized(peer))
    }

    /// Record (or replace) the address for `peer.peer_id`.
    pub fn insert(&self, peer: IrohPeer) {
        self.inner.write().insert(peer.peer_id, peer);
    }

    /// Forget a peer's address. Returns the previous entry, if any.
    pub fn remove(&self, peer: &PeerId) -> Option<IrohPeer> {
        self.inner.write().remove(peer)
    }

    /// Number of known addresses.
    pub fn len(&self) -> usize {
        self.peers().len()
    }

    /// Every peer with a known address.
    pub fn peers(&self) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = self.inner.read().keys().copied().collect();
        peers.retain(|p| self.admits(p));
        peers
    }

    /// Whether the directory is empty.
    pub fn is_empty(&self) -> bool {
        self.peers().is_empty()
    }
}

impl PeerAddressBook for PeerDirectory {
    fn lookup(&self, peer: &PeerId) -> Option<IrohPeer> {
        if !self.admits(peer) {
            return None;
        }
        self.inner.read().get(peer).cloned()
    }
}

/// Slack added to a task's own timeout to form the end-to-end deadline for a
/// remote round-trip: connection setup, framing and the return leg.
pub const DEFAULT_REMOTE_OVERHEAD: Duration = Duration::from_secs(10);

/// How often an executor tells the submitter that a task with `timeout` is
/// still running: a twelfth of the timeout, at least 1.5 s and at most 5 s.
/// Both sides compute it from the timeout in the request, so the shorter a
/// task may take, the sooner its executor is found to be lost and the more
/// of the timeout is left for a retry.
pub fn running_interval(timeout: Duration) -> Duration {
    (timeout / 12).clamp(Duration::from_millis(1500), Duration::from_secs(5))
}

/// How long the executor of a task with `timeout` may send nothing before
/// the submitter takes it for lost: four [`running_interval`]s, which is
/// three missed frames and some delay (6 s to 20 s).
pub fn worker_silence(timeout: Duration) -> Duration {
    running_interval(timeout) * 4
}

/// How long the `Cancel` frame for a task that missed its deadline may take
/// to be delivered. Nobody waits for it, so it leaves room for a slow dial.
const DEADLINE_CANCEL_TIMEOUT: Duration = Duration::from_secs(10);

/// The client half of cross-node dispatch.
///
/// Holds a [`TransportRouter`] (one transport or several). Attach one to a
/// [`Dispatcher`] with [`Dispatcher::with_remote`] to make remote placements
/// actually go remote.
///
/// [`Dispatcher`]: crate::Dispatcher
/// [`Dispatcher::with_remote`]: crate::Dispatcher::with_remote
#[derive(Clone)]
pub struct RemoteDispatch {
    router: Arc<TransportRouter>,
    overhead: Duration,
    /// Instead of [`worker_silence`].
    worker_silence: Option<Duration>,
    /// Where the token to present to each peer comes from; `None` falls back
    /// to the router's ([`TransportRouter::capability_tokens`]).
    tokens: Option<Arc<dyn CapabilityTokens>>,
}

impl std::fmt::Debug for RemoteDispatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteDispatch")
            .field("router", &self.router)
            .field("overhead", &self.overhead)
            .finish()
    }
}

impl RemoteDispatch {
    /// Build a single-transport client over `transport`, resolving peers
    /// through `addresses` (an iroh-only [`TransportRouter`]).
    ///
    /// `transport` must be speaking [`ALPN_SCHEDULER`]; a transport on another
    /// ALPN will fail to connect rather than silently mis-route.
    ///
    /// [`ALPN_SCHEDULER`]: entangle_mesh_iroh::ALPN_SCHEDULER
    pub fn new(transport: DynMeshTransport, addresses: Arc<dyn PeerAddressBook>) -> Self {
        let local = transport.local_peer_id();
        Self::with_router(Arc::new(
            TransportRouter::new(local).with_link(Arc::new(IrohLink::new(transport, addresses))),
        ))
    }

    /// Build a client that sends every request through `router`.
    pub fn with_router(router: Arc<TransportRouter>) -> Self {
        Self {
            router,
            overhead: DEFAULT_REMOTE_OVERHEAD,
            worker_silence: None,
            tokens: None,
        }
    }

    /// Present tokens from `tokens` (instead of the router's) on every task
    /// frame: each request carries a fresh per-request attenuation of the
    /// token held for its peer (see [`crate::capability`]).
    #[must_use]
    pub fn with_capability_tokens(mut self, tokens: Arc<dyn CapabilityTokens>) -> Self {
        self.tokens = Some(tokens);
        self
    }

    fn token_source(&self) -> Option<&Arc<dyn CapabilityTokens>> {
        self.tokens.as_ref().or(self.router.capability_tokens())
    }

    /// Override the slack added to the task timeout when forming the deadline.
    #[must_use]
    pub fn with_overhead(mut self, overhead: Duration) -> Self {
        self.overhead = overhead;
        self
    }

    /// Take every executor for lost after `silence` instead of
    /// [`worker_silence`]. It must be longer than the executors'
    /// [`running_interval`]; shorter values are for tests.
    #[must_use]
    pub fn with_worker_silence(mut self, silence: Duration) -> Self {
        self.worker_silence = Some(silence);
        self
    }

    /// This node's own peer id.
    pub fn local_peer_id(&self) -> PeerId {
        self.router.local_peer_id()
    }

    /// The router that picks a transport per peer.
    pub const fn router(&self) -> &Arc<TransportRouter> {
        &self.router
    }

    /// Ship `task` to `peer` and return the output bytes it produced.
    ///
    /// Seals the task's policy, dispatches it, and refuses an answer whose
    /// echoed policy hash differs from the one sent (`ENTANGLE-E0315`). The
    /// whole exchange is bounded by `task.timeout_ms` plus the configured
    /// overhead, and a peer that sends nothing for [`worker_silence`] ends it
    /// earlier, so an unreachable or silent peer yields
    /// [`DispatchError::RemoteTransport`] rather than a hang.
    pub async fn dispatch(
        &self,
        task: &OneShotTask,
        peer: PeerId,
    ) -> Result<Vec<u8>, DispatchError> {
        let envelope = PolicyEnvelope::seal(&task.integrity)?;
        let replica = self.dispatch_sealed(task, peer, &envelope).await?;
        if replica.observed_policy_hash != envelope.hash() {
            return Err(IntegrityError::PolicyHashMismatch {
                peer: peer.to_hex(),
                expected: envelope.hash().to_hex(),
                observed: replica.observed_policy_hash.to_hex(),
            }
            .into());
        }
        Ok(replica.output)
    }

    /// Ship `task`, with its already-sealed policy `envelope`, to `peer`.
    ///
    /// Returns the output together with the policy hash the executor echoed;
    /// comparing that echo with `envelope.hash()` is the caller's job (the
    /// acceptance pipeline does it for every replica). An answer larger than
    /// `task.max_output_bytes` is refused while decoding, before its bytes
    /// are handed to anyone, as [`DispatchError::OutputSizeExceeded`] — also
    /// when trailing bytes follow it, and when the transport already refused
    /// its frame as over the transport cap (then `actual` is the declared
    /// frame length).
    pub async fn dispatch_sealed(
        &self,
        task: &OneShotTask,
        peer: PeerId,
        envelope: &PolicyEnvelope,
    ) -> Result<RemoteReplica, DispatchError> {
        self.dispatch_sealed_routed(task, peer, envelope).await.0
    }

    /// [`RemoteDispatch::dispatch_sealed`], also returning the transport the
    /// request went out on (`None` when no transport was tried, e.g. no
    /// route). The `remote.dispatch` span carries it as `transport`.
    pub async fn dispatch_sealed_routed(
        &self,
        task: &OneShotTask,
        peer: PeerId,
        envelope: &PolicyEnvelope,
    ) -> (Result<RemoteReplica, DispatchError>, Option<TransportKind>) {
        let attempt = self.dispatch_attempt(task, peer, envelope).await;
        (attempt.result, attempt.transport)
    }

    /// One attempt at running `task` on `peer`: the result, the transport
    /// that carried it, and — when it failed in a way that says nothing
    /// about the task — why it may be retried (see [`crate::retry`]).
    pub async fn dispatch_attempt(
        &self,
        task: &OneShotTask,
        peer: PeerId,
        envelope: &PolicyEnvelope,
    ) -> RemoteAttempt {
        let span = tracing::info_span!(
            "remote.dispatch",
            otel.kind = "client",
            task_id = %task.id,
            peer = %peer,
            plugin = %task.plugin,
            transport = tracing::field::Empty,
            otel.status_code = tracing::field::Empty,
            otel.status_message = tracing::field::Empty,
        );
        let RoundTrip {
            response,
            transport: kind,
            cause,
            other_version,
            not_sent,
            ..
        } = self
            .dispatch_traced(task, peer, envelope)
            .instrument(span.clone())
            .await;
        span.record("transport", TransportKind::label(kind));
        let result = response.and_then(|response| match response.outcome {
            // The one place that every remote attempt passes: the output of
            // another component than the task names is not given to anybody.
            RemoteOutcome::Ok { .. }
                if task.component.is_some() && response.component != task.component =>
            {
                Err(DispatchError::ComponentMismatch {
                    peer,
                    expected: task.component.unwrap_or_default(),
                    reported: response.component.unwrap_or_default(),
                })
            }
            RemoteOutcome::Ok {
                output,
                observed_policy_hash,
            } => Ok(RemoteReplica {
                output,
                observed_policy_hash,
                component: response.component,
            }),
            RemoteOutcome::Ack { .. } | RemoteOutcome::Capabilities { .. } => {
                Err(DispatchError::RemoteTransport {
                    peer,
                    reason: "peer answered a task frame with the answer to a control frame".into(),
                })
            }
            RemoteOutcome::Err { code, message } => Err(DispatchError::RemoteRejected {
                peer,
                code,
                message,
            }),
        });
        if let Err(e) = &result {
            entangle_observability::context::record_error(&span, &e.to_string());
        }
        // Only a failure is retryable. A worker of another version decoded
        // nothing, so it did no work.
        let cause = match &result {
            Ok(_) => None,
            Err(DispatchError::RemoteRejected { code, .. }) if code.another_may_run_it() => {
                Some(RetryCause::Refused)
            }
            Err(_) if other_version.is_some() => Some(RetryCause::Refused),
            Err(_) => cause,
        };
        RemoteAttempt {
            result,
            transport: kind,
            cause,
            other_version,
            not_sent,
        }
    }

    /// Ask `peer` to stop executing this node's task `task_id` (a
    /// [`ControlAction::Cancel`] frame), bounded by `timeout`. `Ok` when
    /// the peer stopped it; [`RemoteErrorCode::UnknownTask`] when it was no
    /// longer running there.
    pub async fn send_cancel(
        &self,
        peer: PeerId,
        task_id: TaskId,
        timeout: Duration,
    ) -> Result<(), DispatchError> {
        self.send_control(peer, ControlFrame::cancel(task_id), timeout)
            .await
            .map(|_| ())
    }

    /// Send the task frame, carrying the current span's `traceparent` when a
    /// trace is being recorded.
    async fn dispatch_traced(
        &self,
        task: &OneShotTask,
        peer: PeerId,
        envelope: &PolicyEnvelope,
    ) -> RoundTrip {
        let budget = Duration::from_millis(task.timeout_ms).saturating_add(self.overhead);
        let body = RemoteTaskRequest::sealed(task, envelope)
            .with_traceparent(entangle_observability::context::current_traceparent());
        // The capability token is attenuated per attempt, once the attempt's
        // link has connected ([`TaskFrame`]): dialling and falling back
        // across transports never use up its 60 s, and every attempt carries
        // a fresh nonce, a new request as far as the executor's replay cache
        // is concerned.
        let bound = TokenFor {
            binding: task_binding(&body),
            requests_gpu: body.resources.requests_gpu(),
        };
        let request = RemoteRequest::task(body);
        self.round_trip(
            peer,
            &request,
            Some(bound),
            budget,
            task.max_output_bytes,
            None,
        )
        .await
    }

    /// Send a control frame about one of this node's in-flight tasks on
    /// `peer`, bounded by `timeout`.
    ///
    /// Returns the task's (unchanged) policy hash when the peer acknowledges.
    /// A policy-mutation attempt is refused by the peer and surfaces as
    /// [`IntegrityError::PolicyMutation`] (`ENTANGLE-E0316`); any other
    /// refusal as [`DispatchError::RemoteRejected`].
    pub async fn send_control(
        &self,
        peer: PeerId,
        frame: ControlFrame,
        timeout: Duration,
    ) -> Result<PolicyHash, DispatchError> {
        self.send_control_via(peer, frame, timeout, None).await
    }

    /// [`RemoteDispatch::send_control`] restricted to one transport (`None`:
    /// the router's choice). `entangle diag mesh --probe` uses this to probe
    /// each path separately.
    pub async fn send_control_via(
        &self,
        peer: PeerId,
        frame: ControlFrame,
        timeout: Duration,
        only: Option<TransportKind>,
    ) -> Result<PolicyHash, DispatchError> {
        let task_id = TaskId::from_bytes(frame.task_id);
        let trip = self
            .round_trip(peer, &RemoteRequest::control(frame), None, timeout, 0, only)
            .await;
        control_outcome(peer, task_id, trip.response?)
    }

    /// Ask `peer` what it can run and how busy it is, bounded by `timeout`.
    ///
    /// The answer comes from the peer that the transport authenticated, and
    /// is checked before it is returned ([`WorkerReport::decode`]).
    pub async fn worker_report(
        &self,
        peer: PeerId,
        timeout: Duration,
    ) -> Result<WorkerReport, ReportError> {
        let request = RemoteRequest::control(ControlFrame::capabilities());
        let trip = self
            .round_trip(peer, &request, None, timeout, 0, None)
            .await;
        if let Some(got) = trip.other_version {
            return Err(ReportError::OtherVersion { got });
        }
        match trip.response.map(|r| r.outcome) {
            Ok(RemoteOutcome::Capabilities { report }) => WorkerReport::decode(&report),
            Ok(RemoteOutcome::Err { code, message }) => Err(match code {
                RemoteErrorCode::NotAuthorized => ReportError::NotAuthorized,
                RemoteErrorCode::MalformedRequest => ReportError::Unsupported,
                other => ReportError::Failed(format!("{other}: {message}")),
            }),
            Ok(RemoteOutcome::Ok { .. } | RemoteOutcome::Ack { .. }) => Err(ReportError::Invalid(
                "the answer to another question".into(),
            )),
            // The peer closed the connection right after the handshake. Only
            // missing trust lasts; a peer at its connection limit is asked
            // again like one that did not answer.
            Err(e) => Err(match trip.refusal {
                Some(RefusalReason::NotAllowed) => ReportError::NotAuthorized,
                Some(RefusalReason::Busy) | None => ReportError::Failed(e.to_string()),
            }),
        }
    }

    /// Encode, send, and decode one request under `budget`. A task frame
    /// bound to `capability` carries a token from this client's source,
    /// attenuated for each attempt ([`TaskFrame`]); `request` itself
    /// carries none. Returns the transport that carried it (or was being
    /// tried when the budget ran out), if any.
    async fn round_trip(
        &self,
        peer: PeerId,
        request: &RemoteRequest,
        capability: Option<TokenFor>,
        budget: Duration,
        max_output_bytes: u64,
        only: Option<TransportKind>,
    ) -> RoundTrip {
        let tokens = capability.and_then(|bound| {
            self.token_source()
                .filter(|source| source.token_for(&peer).is_some())
                .map(|source| (Arc::clone(source), bound))
        });
        let frame = match TaskFrame::new(request, peer, tokens) {
            Ok(f) => Arc::new(f),
            Err(e) => {
                return RoundTrip::failed(
                    DispatchError::RemoteTransport {
                        peer,
                        reason: format!("encoding request: {e}"),
                    },
                    None,
                    None,
                )
            }
        };

        // INV-INT-2: a task answer bigger than the task's `max_output_bytes`
        // is an oversized output wherever it is caught — by the decoder, or
        // by the transport refusing its frame — so the acceptance pipeline
        // always warns and penalises. `actual` is then the frame length the
        // peer declared, an upper bound on its output.
        let (running_task, silence) = match &request.frame {
            RequestFrame::Task(task) => (
                Some(TaskId::from_bytes(task.task_id)),
                Some(
                    self.worker_silence
                        .unwrap_or_else(|| worker_silence(Duration::from_millis(task.timeout_ms))),
                ),
            ),
            RequestFrame::Control(_) => (None, None),
        };
        let is_task = running_task.is_some();
        let oversized = |actual: u64| {
            DispatchError::OutputSizeExceeded(
                entangle_types::errors::EntangleError::OutputSizeExceeded {
                    declared: max_output_bytes,
                    actual,
                    peer: peer.to_hex(),
                },
            )
        };

        // The transport call runs on its own task so that it does not inherit
        // the caller's tracing span: the transport (iroh) creates long-lived
        // connection tasks and spans while dialling, and a child span that
        // outlives the request would keep this request's span — and every
        // ancestor — open, delaying its export until the connection ends.
        // The task is still owned by this call: it is aborted when the budget
        // runs out *and* when this future is dropped (a cancelled dispatch),
        // exactly as an inline `await` would have been.
        let limits = ExchangeLimits {
            total: budget,
            silence,
            max_response_bytes: response_cap(max_output_bytes),
            progress_frame: is_task.then(running_frame),
        };
        let max_response_bytes = limits.max_response_bytes;
        let attempt = Arc::new(AttemptCell::default());
        let mut io = {
            let router = Arc::clone(&self.router);
            let attempt = Arc::clone(&attempt);
            let frame = Arc::clone(&frame);
            AbortOnDrop(tokio::spawn(async move {
                router
                    .request_within(
                        peer,
                        &|| frame.build(),
                        only,
                        &attempt,
                        Some(budget),
                        Some(&limits),
                    )
                    .await
            }))
        };
        // The overhead is for the way there and back. A task that still
        // waits for a place at its own deadline has no use for it.
        let own_time = if is_task {
            budget.saturating_sub(self.overhead)
        } else {
            budget
        };
        let answer = match tokio::time::timeout(own_time, &mut io).await {
            Err(_) if !attempt.waits_for_place() => {
                tokio::time::timeout(budget.saturating_sub(own_time), &mut io).await
            }
            in_time => in_time,
        };
        let answer = match answer {
            Ok(Ok(result)) => result,
            Ok(Err(join)) => {
                return RoundTrip::failed(
                    DispatchError::RemoteTransport {
                        peer,
                        reason: format!("transport task failed: {join}"),
                    },
                    attempt.get(),
                    None,
                )
            }
            // Nothing was sent, and the peer has nothing to do with it.
            Err(_elapsed) if attempt.waits_for_place() => {
                let error = RouteError::NoPlace {
                    peer,
                    transport: attempt.get().unwrap_or(TransportKind::Iroh),
                    waited: own_time,
                };
                return RoundTrip {
                    not_sent: true,
                    ..RoundTrip::failed(
                        DispatchError::RemoteTransport {
                            peer,
                            reason: error.to_string(),
                        },
                        error.transport(),
                        None,
                    )
                };
            }
            // The task ran into its own timeout (plus the overhead): never
            // retryable — it would only run into it again.
            Err(_elapsed) => {
                // The router's future was dropped before it could note this.
                // A task that runs out of its time says nothing about the path.
                if let Some(kind) = attempt.get().filter(|_| !is_task) {
                    self.router.note_no_answer(peer, kind, only);
                }
                self.cancel_overdue(peer, running_task, &frame);
                return RoundTrip::failed(
                    DispatchError::RemoteTransport {
                        peer,
                        reason: format!(
                            "ENTANGLE-E0331: no answer within {}ms (request budget including \
                             {}ms overhead)",
                            budget.as_millis(),
                            self.overhead.as_millis()
                        ),
                    },
                    attempt.get(),
                    None,
                );
            }
        };
        let (raw, kind) = match answer {
            Ok(ok) => ok,
            Err(e) => {
                let kind = e.transport();
                // A frame-cap refusal is about the answer only when the cap
                // is the one for answers, or our own request fit under it.
                if let RouteError::FrameTooLarge { declared, max, .. } = &e {
                    let answer = *max == max_response_bytes || frame.sent_len() <= *max;
                    if is_task && answer && *declared > max_output_bytes {
                        return RoundTrip::failed(oversized(*declared), kind, None);
                    }
                }
                if matches!(
                    &e,
                    RouteError::Failed {
                        timed_out: true,
                        ..
                    }
                ) {
                    self.cancel_overdue(peer, running_task, &frame);
                }
                // The precise retry rule (see `crate::retry`): lost after
                // the request was sent (a silent peer included), or the peer
                // could not be reached. A timeout in the transport is the
                // task's own budget, not a lost peer: never retried.
                let cause = match &e {
                    RouteError::Failed { silent: true, .. } => Some(RetryCause::Silent),
                    RouteError::Failed {
                        timed_out: false, ..
                    } => Some(RetryCause::LostAfterSend),
                    RouteError::Unreachable { .. } | RouteError::NoRoute { .. } => {
                        Some(RetryCause::Unreachable)
                    }
                    _ => None,
                };
                let refusal = match &e {
                    RouteError::Unreachable { refusal, .. } => *refusal,
                    _ => None,
                };
                return RoundTrip {
                    refusal,
                    not_sent: matches!(e, RouteError::NoPlace { .. }),
                    ..RoundTrip::failed(
                        DispatchError::RemoteTransport {
                            peer,
                            reason: e.to_string(),
                        },
                        kind,
                        cause.filter(|_| is_task),
                    )
                };
            }
        };

        // The peer's answer is untrusted input: size-check it against *our*
        // limit, not anything it told us.
        let mut other_version = None;
        let decoded = decode_response(&raw, max_output_bytes).map_err(|e| match e {
            WireError::OutputTooLarge { actual, .. } => oversized(actual),
            // Over the wire cap (reachable only with a transport whose own
            // cap is larger) and over the task's limit: oversized too.
            WireError::FrameTooLarge { actual, .. }
                if is_task && actual as u64 > max_output_bytes =>
            {
                oversized(actual as u64)
            }
            other => {
                if let WireError::UnsupportedVersion { got, .. } = &other {
                    other_version = Some(*got);
                }
                DispatchError::RemoteTransport {
                    peer,
                    reason: other.to_string(),
                }
            }
        });
        RoundTrip {
            response: decoded,
            transport: Some(kind),
            cause: None,
            other_version,
            refusal: None,
            not_sent: false,
        }
    }

    /// `task` missed its deadline on `peer`: tell `peer` to stop it, in the
    /// background. Nothing is sent if no link ever asked for the task's
    /// frame, because then `peer` never got it.
    ///
    /// The connection the task was sent on is closed as well, which also
    /// stops it on a peer that sees that; the frame reaches a peer that does
    /// not.
    fn cancel_overdue(&self, peer: PeerId, task: Option<TaskId>, frame: &TaskFrame) {
        let Some(task_id) = task.filter(|_| frame.was_built()) else {
            return;
        };
        let this = self.clone();
        tokio::spawn(async move {
            match this
                .send_cancel(peer, task_id, DEADLINE_CANCEL_TIMEOUT)
                .await
            {
                Ok(()) => {
                    tracing::info!(%peer, task = %task_id, "task missed its deadline and was cancelled on its worker");
                }
                // Usually `UnknownTask`: it had already ended there.
                Err(e) => {
                    tracing::debug!(%peer, task = %task_id, error = %e, "task missed its deadline; cancel frame not acknowledged");
                }
            }
        });
    }
}

/// What one request/response exchange came to.
struct RoundTrip {
    response: Result<RemoteTaskResponse, DispatchError>,
    transport: Option<TransportKind>,
    /// Set only for a failure that may be retried.
    cause: Option<RetryCause>,
    /// The envelope version of the peer, if it is not this node's.
    other_version: Option<u16>,
    /// What the peer said when it closed the connection without reading the
    /// request, if it did.
    refusal: Option<RefusalReason>,
    /// See [`RemoteAttempt::not_sent`].
    not_sent: bool,
}

impl RoundTrip {
    fn failed(
        error: DispatchError,
        transport: Option<TransportKind>,
        cause: Option<RetryCause>,
    ) -> Self {
        Self {
            response: Err(error),
            transport,
            cause,
            other_version: None,
            refusal: None,
            not_sent: false,
        }
    }
}

/// One attempt at a remote task ([`RemoteDispatch::dispatch_attempt`]).
#[derive(Debug)]
pub struct RemoteAttempt {
    /// The output, or why there is none.
    pub result: Result<RemoteReplica, DispatchError>,
    /// The transport that carried it (or was being tried), if any.
    pub transport: Option<TransportKind>,
    /// Why the failure may be retried; `None` for a success and for every
    /// failure the rule in [`crate::retry`] does not retry.
    pub cause: Option<RetryCause>,
    /// The version of the scheduler protocol that the peer speaks, if it is
    /// not this node's.
    pub other_version: Option<u16>,
    /// No place for the request became free in time (`ENTANGLE-E0332`): the
    /// peer never got it.
    pub not_sent: bool,
}

/// The request that a capability token is made for.
#[derive(Clone, Copy)]
struct TokenFor {
    /// See [`task_binding`].
    binding: [u8; 32],
    /// Whether it needs a token for GPU work.
    requests_gpu: bool,
}

/// One request as it goes out on each attempt: encoded once without a
/// capability token, and — for a task frame to a peer this node holds a
/// token for — given a token attenuated for the attempt that sends it
/// ([`TaskFrame::build`], called by the link once it has connected,
/// immediately before writing; see [`Outbound`]).
struct TaskFrame {
    /// The [`encode_request`] encoding without a token. The token's block
    /// is always the last one, so an attempt appends it
    /// ([`append_capability`]).
    tokenless: Vec<u8>,
    peer: PeerId,
    /// Where the token comes from, and what it is bound to.
    tokens: Option<(Arc<dyn CapabilityTokens>, TokenFor)>,
    /// The length of the frame the last attempt built.
    sent_len: std::sync::atomic::AtomicUsize,
    /// Whether an attempt asked for the frame, i.e. may have sent it.
    built: std::sync::atomic::AtomicBool,
}

impl TaskFrame {
    /// Encode `request` (which carries no token) for `peer`. With `tokens`,
    /// the frame must leave room for the largest token a peer accepts, so
    /// that no attempt can fail to attach one.
    fn new(
        request: &RemoteRequest,
        peer: PeerId,
        tokens: Option<(Arc<dyn CapabilityTokens>, TokenFor)>,
    ) -> Result<Self, WireError> {
        let tokenless = encode_request(request)?;
        if tokens.is_some() {
            let with_room = tokenless
                .len()
                .saturating_add(MAX_CAPABILITY_EXTENSION_BYTES);
            if with_room > entangle_mesh_iroh::MAX_FRAME_BYTES {
                return Err(WireError::FrameTooLarge {
                    actual: with_room,
                    max: entangle_mesh_iroh::MAX_FRAME_BYTES,
                });
            }
        }
        Ok(Self {
            sent_len: std::sync::atomic::AtomicUsize::new(tokenless.len()),
            built: std::sync::atomic::AtomicBool::new(false),
            tokenless,
            peer,
            tokens,
        })
    }

    /// The bytes for one attempt: a fresh attenuation (new nonce, expiry
    /// 60 s from now) appended to the tokenless frame.
    fn build(&self) -> Vec<u8> {
        let mut frame = self.tokenless.clone();
        if let Some((source, bound)) = &self.tokens {
            let token = present_to(Some(source), &self.peer, bound.binding, bound.requests_gpu);
            if let Some(token) = token {
                // `new` left room for any token `present_to` returns, so
                // this fails only for a token over the cap; the frame then
                // goes without one, and a peer that requires tokens refuses
                // it with an error naming the fix (re-pair).
                if let Err(e) = append_capability(&mut frame, &token) {
                    tracing::warn!(peer = %self.peer, error = %e, "capability token cannot be attached; sending none (re-pair with `entangle pair`)");
                }
            }
        }
        self.sent_len
            .store(frame.len(), std::sync::atomic::Ordering::Relaxed);
        self.built.store(true, std::sync::atomic::Ordering::Relaxed);
        frame
    }

    /// Whether any attempt got as far as asking for the frame.
    fn was_built(&self) -> bool {
        self.built.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The length of the last frame built (the tokenless length before any
    /// attempt).
    fn sent_len(&self) -> usize {
        self.sent_len.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// What a control frame's answer means for the caller.
// `DispatchError` is the error type of every remote call in this crate (the
// async APIs returning it are not subject to this lint); boxing it here
// alone would only add an unwrap at both call sites.
#[allow(clippy::result_large_err)]
fn control_outcome(
    peer: PeerId,
    task_id: TaskId,
    response: RemoteTaskResponse,
) -> Result<PolicyHash, DispatchError> {
    match response.outcome {
        RemoteOutcome::Ack {
            observed_policy_hash,
            ..
        } => Ok(observed_policy_hash),
        RemoteOutcome::Err {
            code: RemoteErrorCode::PolicyMutation,
            ..
        } => Err(IntegrityError::PolicyMutation {
            peer: peer.to_hex(),
            task_id: task_id.to_string(),
        }
        .into()),
        RemoteOutcome::Err { code, message } => Err(DispatchError::RemoteRejected {
            peer,
            code,
            message,
        }),
        RemoteOutcome::Ok { .. } | RemoteOutcome::Capabilities { .. } => {
            Err(DispatchError::RemoteTransport {
                peer,
                reason: "peer answered a control frame with the answer to another request".into(),
            })
        }
    }
}

/// Send one control frame to `target` over `link` directly — whatever the
/// link's availability and the routing policy say — bounded by `timeout`.
///
/// For diagnostics that probe one specific path (`entangle diag mesh
/// --probe`). The answer is interpreted as by
/// [`RemoteDispatch::send_control`].
pub async fn send_control_over(
    link: &dyn Link,
    target: &DialTarget,
    frame: ControlFrame,
    timeout: Duration,
) -> Result<PolicyHash, DispatchError> {
    let peer = target.peer_id();
    let task_id = TaskId::from_bytes(frame.task_id);
    let bytes = encode_request(&RemoteRequest::control(frame)).map_err(|e| {
        DispatchError::RemoteTransport {
            peer,
            reason: format!("encoding request: {e}"),
        }
    })?;
    let build = || bytes.clone();
    let outbound = Outbound::new(&build);
    let raw = match tokio::time::timeout(timeout, link.request(target, &outbound)).await {
        Ok(Ok(raw)) => raw,
        Ok(Err(
            LinkError::Connect(why)
            | LinkError::Refused { why, .. }
            | LinkError::Transport(why)
            | LinkError::Silent(why)
            | LinkError::TimedOut(why),
        )) => return Err(DispatchError::RemoteTransport { peer, reason: why }),
        Ok(Err(LinkError::NoPlace(waited))) => {
            return Err(DispatchError::RemoteTransport {
                peer,
                reason: RouteError::NoPlace {
                    peer,
                    transport: link.kind(),
                    waited,
                }
                .to_string(),
            })
        }
        Ok(Err(LinkError::FrameTooLarge { declared, max })) => {
            return Err(DispatchError::RemoteTransport {
                peer,
                reason: format!("frame declares {declared} bytes, cap is {max} bytes"),
            })
        }
        Err(_) => {
            return Err(DispatchError::RemoteTransport {
                peer,
                reason: format!("no answer within {}ms", timeout.as_millis()),
            })
        }
    };
    let response = decode_response(&raw, 0).map_err(|e| DispatchError::RemoteTransport {
        peer,
        reason: e.to_string(),
    })?;
    control_outcome(peer, task_id, response)
}

/// A spawned task that is aborted when this handle is dropped, so the task
/// cannot outlive the future that awaits it. (A plain `JoinHandle` detaches
/// its task on drop.)
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        // A no-op once the task has finished.
        self.0.abort();
    }
}

impl<T> std::future::Future for AbortOnDrop<T> {
    type Output = Result<T, tokio::task::JoinError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0).poll(cx)
    }
}

/// One remote replica's answer: output plus the policy hash the executor
/// echoed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteReplica {
    /// Raw output bytes.
    pub output: Vec<u8>,
    /// The policy hash the executor reported observing.
    pub observed_policy_hash: PolicyHash,
    /// The BLAKE3 digest of the component the executor reported running,
    /// when it was asked (`TrustedExecutor` tasks) and reported one.
    pub component: Option<[u8; 32]>,
}

// ─── server half ─────────────────────────────────────────────────────────────

/// Decides whether a peer may make this node execute work.
///
/// The daemon implements this over its persisted `PeerStore`; tests use
/// [`StaticAllowlist`]. The `peer` handed to [`PeerAllowlist::is_authorized`]
/// is always transport-authenticated, never self-reported.
pub trait PeerAllowlist: std::fmt::Debug + Send + Sync {
    /// `true` only if `peer` is explicitly trusted to submit work here.
    ///
    /// Implementations must fail **closed**: unknown, revoked, and
    /// error-while-checking all mean `false`.
    fn is_authorized(&self, peer: &PeerId) -> bool;
}

/// A fixed set of authorized peers.
///
/// Useful for tests and for a statically-configured node. An empty allowlist
/// authorizes nobody, which is the correct default.
#[derive(Clone, Debug, Default)]
pub struct StaticAllowlist(HashSet<PeerId>);

impl StaticAllowlist {
    /// An allowlist authorizing nobody.
    pub fn new() -> Self {
        Self::default()
    }

    /// Authorize `peer`.
    #[must_use]
    pub fn allow(mut self, peer: PeerId) -> Self {
        self.0.insert(peer);
        self
    }
}

impl FromIterator<PeerId> for StaticAllowlist {
    fn from_iter<I: IntoIterator<Item = PeerId>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl PeerAllowlist for StaticAllowlist {
    fn is_authorized(&self, peer: &PeerId) -> bool {
        self.0.contains(peer)
    }
}

/// Ceiling applied to any peer-supplied `timeout_ms` before it reaches the
/// kernel (5 minutes), mirroring the daemon's local `plugins/invoke` clamp.
///
/// A remote caller must not be able to pin a worker indefinitely.
pub const MAX_REMOTE_TASK_TIMEOUT_MS: u64 = 5 * 60 * 1_000;

/// In-flight tasks on an executor: `(authenticated caller, task id)` → the
/// policy hash the task was accepted with, and the signal that cancels it.
type InFlight = Arc<Mutex<HashMap<(PeerId, [u8; 16]), (PolicyHash, Arc<tokio::sync::Notify>)>>>;

/// Removes an in-flight entry when the execution finishes, however it ends.
struct InFlightGuard {
    table: InFlight,
    key: (PeerId, [u8; 16]),
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.table.lock().remove(&self.key);
    }
}

/// Counts a frame that is dropped before it is answered.
struct CountAbandoned<'a> {
    metrics: Option<&'a entangle_observability::Registry>,
    from: PeerId,
    transport: TransportKind,
    answered: bool,
}

impl Drop for CountAbandoned<'_> {
    fn drop(&mut self) {
        if self.answered {
            return;
        }
        tracing::info!(
            peer = %self.from,
            transport = self.transport.as_str(),
            "scheduler: the submitter is gone; its request was stopped"
        );
        if let Some(reg) = self.metrics {
            entangle_observability::catalog::remote_serve(
                reg,
                "abandoned",
                self.transport.as_str(),
            );
        }
    }
}

/// The server half: executes tasks on the local kernel for authorized peers.
///
/// Clone is cheap; one instance serves every inbound connection, and clones
/// share the in-flight table.
#[derive(Clone)]
pub struct RemoteTaskServer {
    kernel: Arc<Kernel>,
    allowlist: Arc<dyn PeerAllowlist>,
    gate: Arc<CapabilityGate>,
    local_peer_id: PeerId,
    max_timeout_ms: u64,
    max_input_bytes: u64,
    max_output_bytes: u64,
    in_flight: InFlight,
    /// Instead of [`running_interval`].
    running_interval: Option<Duration>,
    /// Metrics sink; `None` until [`RemoteTaskServer::with_metrics`].
    metrics: Option<entangle_observability::Registry>,
    /// What this node reports about itself; `None`: no report.
    capabilities: Option<Arc<NodeCapabilities>>,
    /// What this node has, and which metrics its operator refuses.
    offer: Offer,
    /// Of peers that may submit work.
    refusals: RefusalLog,
    /// Of all others.
    outsiders: RefusalLog,
}

impl std::fmt::Debug for RemoteTaskServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteTaskServer")
            .field("local_peer_id", &self.local_peer_id)
            .field("allowlist", &self.allowlist)
            .field("requires_tokens", &self.gate.requires_tokens())
            .field("max_timeout_ms", &self.max_timeout_ms)
            .field("max_input_bytes", &self.max_input_bytes)
            .field("max_output_bytes", &self.max_output_bytes)
            .field("in_flight", &self.in_flight.lock().len())
            .finish()
    }
}

impl RemoteTaskServer {
    /// Serve `kernel` to the peers `allowlist` authorizes, each request
    /// also authorised by a capability token that `gate` verifies (the
    /// gate's key is this node's identity; its peer id is this node's).
    pub fn new(
        kernel: Arc<Kernel>,
        allowlist: Arc<dyn PeerAllowlist>,
        gate: Arc<CapabilityGate>,
    ) -> Self {
        Self {
            kernel,
            allowlist,
            local_peer_id: gate.local_peer_id(),
            gate,
            max_timeout_ms: MAX_REMOTE_TASK_TIMEOUT_MS,
            max_input_bytes: OneShotTask::DEFAULT_MAX_INPUT_BYTES,
            max_output_bytes: OneShotTask::DEFAULT_MAX_OUTPUT_BYTES,
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            running_interval: None,
            metrics: None,
            capabilities: None,
            offer: Offer::default(),
            refusals: RefusalLog::default(),
            outsiders: RefusalLog::default(),
        }
    }

    /// Take the tasks that `offer` allows. Without this only tasks that ask
    /// for no resources are taken.
    #[must_use]
    pub fn with_offer(mut self, offer: Offer) -> Self {
        self.offer = offer;
        self
    }

    /// Answer the question for a capability report
    /// ([`ControlAction::Capabilities`]) from `capabilities`. The peers that
    /// may submit work, and no others, get an answer.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Arc<NodeCapabilities>) -> Self {
        self.capabilities = Some(capabilities);
        self
    }

    /// Count every answered frame by outcome and transport into `registry`
    /// (`entangle_remote_serve_total`; outcomes: `ok`, `ack`, `report`, a
    /// [`RemoteErrorCode`] label, or `abandoned` for a frame whose sender was
    /// gone before the answer was ready; transport: `iroh` or `tailscale`, the one
    /// that carried the frame).
    #[must_use]
    pub fn with_metrics(mut self, registry: entangle_observability::Registry) -> Self {
        self.metrics = Some(registry);
        self
    }

    /// Tell submitters that a task is still running every `interval` instead
    /// of every [`running_interval`]. A longer interval makes submitters take
    /// this node for lost; shorter ones are for tests.
    #[must_use]
    pub fn with_running_interval(mut self, interval: Duration) -> Self {
        self.running_interval = Some(interval);
        self
    }

    /// How often `from` is told that the task in the frame `request` is
    /// still running: the [`running_interval`] of the timeout it asks for.
    /// `None` if it is no task or `from` may not submit one, which is
    /// answered at once.
    pub(crate) fn interval_for(&self, from: &PeerId, request: &[u8]) -> Option<Duration> {
        // As in `respond`: nothing of a peer without permission is decoded.
        if !self.allowlist.is_authorized(from) {
            return None;
        }
        let timeout = Duration::from_millis(task_timeout_ms(request)?);
        Some(
            self.running_interval
                .unwrap_or_else(|| running_interval(timeout)),
        )
    }

    /// The policy hash of `caller`'s task `task_id`, if it is executing here
    /// right now.
    pub fn in_flight_policy(&self, caller: &PeerId, task_id: &TaskId) -> Option<PolicyHash> {
        self.in_flight
            .lock()
            .get(&(*caller, *task_id.as_bytes()))
            .map(|(hash, _)| *hash)
    }

    /// Number of tasks executing here right now, across all callers.
    pub fn in_flight_len(&self) -> usize {
        self.in_flight.lock().len()
    }

    /// Lower the timeout ceiling. Values above [`MAX_REMOTE_TASK_TIMEOUT_MS`]
    /// are clamped: a config cannot raise the ceiling, only lower it.
    #[must_use]
    pub fn with_max_timeout_ms(mut self, ms: u64) -> Self {
        self.max_timeout_ms = ms.min(MAX_REMOTE_TASK_TIMEOUT_MS);
        self
    }

    /// Lower the input/output size ceilings. Values above the spec defaults
    /// are clamped down for the same reason.
    #[must_use]
    pub fn with_max_bytes(mut self, input: u64, output: u64) -> Self {
        self.max_input_bytes = input.min(OneShotTask::DEFAULT_MAX_INPUT_BYTES);
        self.max_output_bytes = output.min(OneShotTask::DEFAULT_MAX_OUTPUT_BYTES);
        self
    }

    /// The timeout this node would actually apply to a peer that asked for
    /// `requested_ms`.
    ///
    /// This is the exact expression [`RemoteTaskServer::handle`] uses, exposed
    /// so the clamp can be asserted directly rather than inferred from timing.
    pub const fn effective_timeout_ms(&self, requested_ms: u64) -> u64 {
        if requested_ms < self.max_timeout_ms {
            requested_ms
        } else {
            self.max_timeout_ms
        }
    }

    /// The output ceiling this node would actually apply to a peer that
    /// declared `requested_max`.
    pub const fn effective_output_cap(&self, requested_max: u64) -> u64 {
        if requested_max < self.max_output_bytes {
            requested_max
        } else {
            self.max_output_bytes
        }
    }

    /// The input ceiling this node enforces, whatever a peer declares.
    pub const fn input_ceiling(&self) -> u64 {
        self.max_input_bytes
    }

    /// Handle one inbound frame from `from`, returning the frame to send back.
    ///
    /// Never panics and never returns `Err`: a caller waiting on a response
    /// must always get one, so every failure is encoded as a structured
    /// [`RemoteOutcome::Err`].
    ///
    /// The frame is taken to have arrived over `mesh.iroh`; see
    /// [`RemoteTaskServer::handle_via`].
    pub async fn handle(&self, from: PeerId, payload: Vec<u8>) -> Vec<u8> {
        self.handle_via(from, payload, TransportKind::Iroh).await
    }

    /// [`RemoteTaskServer::handle`] for a frame that arrived over
    /// `transport` (recorded in metrics and on the `remote.task.execute`
    /// span; it plays no part in authorization).
    pub async fn handle_via(
        &self,
        from: PeerId,
        payload: Vec<u8>,
        transport: TransportKind,
    ) -> Vec<u8> {
        // The transport drops this future once the submitter is gone, which
        // stops the task at its next await point.
        let mut abandoned = CountAbandoned {
            metrics: self.metrics.as_ref(),
            from,
            transport,
            answered: false,
        };
        let response = self.respond(from, payload, transport).await;
        abandoned.answered = true;
        if let Some(reg) = &self.metrics {
            let outcome = match &response.outcome {
                RemoteOutcome::Ok { .. } => "ok",
                RemoteOutcome::Ack { .. } => "ack",
                RemoteOutcome::Capabilities { .. } => "report",
                RemoteOutcome::Err { code, .. } => code.as_str(),
            };
            entangle_observability::catalog::remote_serve(reg, outcome, transport.as_str());
        }
        encode_response(&response).unwrap_or_else(|e| {
            // The only realistic cause is an output that fits the task's
            // limits but not a single frame. Answer with an error that does
            // fit, so the caller sees a typed failure instead of a dead
            // connection.
            tracing::warn!(peer = %from, error = %e, "scheduler: response did not fit a frame");
            encode_response(&RemoteTaskResponse::err(
                RemoteErrorCode::OutputTooLarge,
                "response too large to transmit as a single frame",
            ))
            .unwrap_or_default()
        })
    }

    /// The answer for a peer that may not submit work, for a transport that
    /// can ask before it reads a request (up to 16 MiB); `None` when the
    /// request is to be read and handed to [`RemoteTaskServer::handle_via`],
    /// which checks the peer again.
    pub fn refuse_unread(&self, from: PeerId, transport: TransportKind) -> Option<Vec<u8>> {
        let refusal = self.not_authorized(from, transport)?;
        if let Some(reg) = &self.metrics {
            let outcome = RemoteErrorCode::NotAuthorized.as_str();
            entangle_observability::catalog::remote_serve(reg, outcome, transport.as_str());
        }
        Some(encode_response(&refusal).unwrap_or_default())
    }

    /// The refusal of a peer that is not on the allowlist. `from` is the
    /// identity the transport authenticated during its handshake (QUIC, or
    /// the tailnet's signed key exchange).
    fn not_authorized(&self, from: PeerId, transport: TransportKind) -> Option<RemoteTaskResponse> {
        if self.allowlist.is_authorized(&from) {
            return None;
        }
        if let Some(refusals) = self.outsiders.due(from, "allowlist") {
            tracing::warn!(
                peer = %from,
                transport = transport.as_str(),
                refusals,
                "scheduler: refused task from a peer that is not in the trusted allowlist"
            );
        }
        Some(RemoteTaskResponse::err(
            RemoteErrorCode::NotAuthorized,
            "peer is not in this node's trusted peer allowlist",
        ))
    }

    /// The decision logic behind [`RemoteTaskServer::handle`].
    async fn respond(
        &self,
        from: PeerId,
        payload: Vec<u8>,
        transport: TransportKind,
    ) -> RemoteTaskResponse {
        // ── THE SECURITY GATE ────────────────────────────────────────────
        // Checked before decoding: an unauthorized peer must not even get
        // this node's parser as an attack surface, let alone its kernel.
        if let Some(refusal) = self.not_authorized(from, transport) {
            return refusal;
        }

        // What the transport received: the size the token's late-arrival
        // grace is measured on (never a length the frame declares).
        let received_frame_len = payload.len();
        let request = match decode_request(&payload) {
            Ok(req) => req,
            Err(e) => {
                let code = match e {
                    WireError::UnsupportedVersion { .. } => RemoteErrorCode::UnsupportedVersion,
                    WireError::InputTooLarge { .. } => RemoteErrorCode::InputTooLarge,
                    WireError::FrameTooLarge { .. } => RemoteErrorCode::InputTooLarge,
                    WireError::Malformed(_)
                    | WireError::OutputTooLarge { .. }
                    | WireError::PolicyTooLarge { .. } => RemoteErrorCode::MalformedRequest,
                };
                tracing::debug!(peer = %from, error = %e, "scheduler: rejected request envelope");
                return RemoteTaskResponse::err(code, e.to_string());
            }
        };

        match request.frame {
            RequestFrame::Task(task) => {
                // ── THE CAPABILITY GATE ──────────────────────────────────
                // After the allowlist and the decode, before any work: the
                // token must be this node's, issued to `from`, bound to this
                // request, fresh and unrevoked.
                let binding = task_binding(&task);
                if let Err(refusal) = self.gate.check(
                    from,
                    task.capability.as_deref(),
                    binding,
                    GatePath::Task {
                        requests_gpu: task.resources.requests_gpu(),
                    },
                    received_frame_len,
                ) {
                    let code = if refusal.is_missing() {
                        RemoteErrorCode::CapabilityRequired
                    } else {
                        RemoteErrorCode::CapabilityRejected
                    };
                    return RemoteTaskResponse::err(code, refusal.error.to_string());
                }
                self.run_task(from, task, transport).await
            }
            RequestFrame::Control(control) => self.control(from, control),
        }
    }

    /// Execute one task frame — exactly once — for `from`, inside a span that
    /// continues the submitter's trace when the frame carried a valid
    /// `traceparent`. The `traceparent` only picks the trace; it grants
    /// nothing (the allowlist check already ran, on the transport-authenticated
    /// identity).
    async fn run_task(
        &self,
        from: PeerId,
        request: RemoteTaskRequest,
        transport: TransportKind,
    ) -> RemoteTaskResponse {
        let span = tracing::info_span!(
            "remote.task.execute",
            otel.kind = "server",
            task_id = %uuid::Uuid::from_bytes(request.task_id),
            peer = %from,
            plugin = %request.plugin,
            transport = transport.as_str(),
            otel.status_code = tracing::field::Empty,
            otel.status_message = tracing::field::Empty,
        );
        if let Some(tp) = request.traceparent.as_deref() {
            entangle_observability::context::set_remote_parent(&span, tp);
        }
        let response = self
            .run_task_inner(from, request)
            .instrument(span.clone())
            .await;
        if let RemoteOutcome::Err { code, message } = &response.outcome {
            entangle_observability::context::record_error(&span, &format!("{code}: {message}"));
        }
        response
    }

    async fn run_task_inner(&self, from: PeerId, request: RemoteTaskRequest) -> RemoteTaskResponse {
        // The caller's own declared ceiling was already enforced by
        // `decode_request`; this is *this node's* ceiling, which the caller
        // cannot raise.
        let input_len = request.input.len() as u64;
        if input_len > self.max_input_bytes {
            return RemoteTaskResponse::err(
                RemoteErrorCode::InputTooLarge,
                format!(
                    "input of {input_len} bytes exceeds this node's {} byte limit",
                    self.max_input_bytes
                ),
            );
        }

        // INV-INT-1: verify the policy envelope before any work happens.
        let envelope = match PolicyEnvelope::open(request.policy, request.policy_hash) {
            Ok(env) => env,
            Err(e) => {
                if let Some(refusals) = self.refusals.due(from, "policy") {
                    tracing::warn!(peer = %from, error = %e, refusals, "scheduler: refused task with a bad policy envelope");
                }
                return RemoteTaskResponse::err(RemoteErrorCode::PolicyHashMismatch, e.to_string());
            }
        };

        // §7.5 Rule 2, the part a worker can check: a metric reference must
        // carry the key its plugin id names. (Whether that key is trusted is
        // the submitter's call; the worker never runs the metric.)
        if let IntegrityPolicy::SemanticEquivalent { metric, .. } = envelope.policy() {
            if !metric.is_self_consistent() {
                return RemoteTaskResponse::err(
                    RemoteErrorCode::MalformedRequest,
                    format!(
                        "metric reference {} carries a publisher key that does not match \
                         its plugin id",
                        metric.plugin
                    ),
                );
            }
        }
        if let Err(refusal) = self.offer.check_metric(envelope.policy()) {
            return RemoteTaskResponse::err(refusal.code(), refusal.to_string());
        }

        let plugin: PluginId = match request.plugin.parse() {
            Ok(id) => id,
            Err(e) => {
                return RemoteTaskResponse::err(
                    RemoteErrorCode::MalformedRequest,
                    format!("plugin id {:?}: {e}", request.plugin),
                )
            }
        };

        if let Some(capability) = crate::host_only::host_only_capability(&self.kernel, &plugin) {
            if let Some(refusals) = self.refusals.due(from, "host-only") {
                tracing::warn!(peer = %from, %plugin, refusals, "scheduler: refused a peer's task for a plugin that holds {capability}");
            }
            return RemoteTaskResponse::err(
                RemoteErrorCode::NotAuthorized,
                format!("plugin {plugin} holds `{capability}` and runs only for callers on its own node"),
            );
        }

        let resources = request.resources.to_spec();
        if let Err(refusal) = self.offer.check_resources(&resources) {
            if let Some(refusals) = self.refusals.due(from, "resources") {
                tracing::info!(peer = %from, plugin = %plugin, %refusal, refusals, "scheduler: refused task");
            }
            return RemoteTaskResponse::err(refusal.code(), refusal.to_string());
        }

        // §7.5, the executor's half: a `Deterministic` replica of a plugin
        // whose manifest here declares non-determinism, or whose component
        // imports it, is refused before it runs (the submitter may not have
        // the plugin to check). What was checked is the component that runs.
        let component = match crate::determinism::component_to_run(
            &self.kernel,
            &plugin,
            envelope.policy(),
            request.component,
            request.assume_deterministic,
        ) {
            Ok(component) => component,
            Err(refusal) => return RemoteTaskResponse::err(refusal.code(), refusal.to_string()),
        };

        // Register as in flight. One frame, one execution: a second frame
        // with the same id while this one runs is refused, not run twice.
        let key = (from, request.task_id);
        let cancel = Arc::new(tokio::sync::Notify::new());
        {
            let mut table = self.in_flight.lock();
            if table.contains_key(&key) {
                return RemoteTaskResponse::err(
                    RemoteErrorCode::DuplicateTask,
                    "a task with this id from this peer is already executing here",
                );
            }
            table.insert(key, (envelope.hash(), Arc::clone(&cancel)));
        }
        let _in_flight = InFlightGuard {
            table: Arc::clone(&self.in_flight),
            key,
        };

        // Clamp the peer-supplied timeout. Untrusted input: without this a
        // caller could pin a worker for as long as it liked.
        let timeout_ms = self.effective_timeout_ms(request.timeout_ms);
        let output_cap = self.effective_output_cap(request.max_output_bytes);

        let task = OneShotTask {
            id: uuid::Uuid::from_bytes(request.task_id),
            plugin,
            input: request.input,
            max_input_bytes: self.max_input_bytes,
            max_output_bytes: output_cap,
            resources,
            // Always exactly one execution. The caller's integrity policy is
            // *its* verification concern; honouring a peer-named policy here
            // would let one frame request N executions. The policy travelled
            // only to be verified (INV-INT-1) and audited. The one thing taken
            // from it is that a `Deterministic` run gets the hash seed that
            // every replica of the task gets.
            integrity: match envelope.policy() {
                IntegrityPolicy::Deterministic { .. } => {
                    IntegrityPolicy::Deterministic { replicas: 1 }
                }
                _ => IntegrityPolicy::None,
            },
            timeout_ms,
            // Retrying is the submitter's decision; one frame is one run.
            retry: entangle_types::task::RetryPolicy::never(),
            // Compared by the kernel with the artifact that runs.
            component,
            affinity: Default::default(),
            assume_deterministic: false,
            rerun_failed: false,
        };

        // Audit: which policy (and, for SemanticEquivalent, which metric) the
        // caller says it will verify this replica with. The metric is never
        // loaded here (§7.5 Rule 3).
        let metric = match envelope.policy() {
            IntegrityPolicy::SemanticEquivalent { metric, .. } => Some(metric.to_string()),
            _ => None,
        };
        tracing::info!(
            peer = %from,
            plugin = %task.plugin,
            input_bytes = input_len,
            timeout_ms,
            policy = %envelope.policy().kind(),
            policy_hash = %envelope.hash(),
            metric = metric.as_deref().unwrap_or("-"),
            "scheduler: executing task for remote peer"
        );

        // A `Cancel` control frame from the caller stops the run at its
        // next await point.
        let result = tokio::select! {
            result = self.kernel.invoke_with_integrity(&task, self.local_peer_id) => result,
            () = cancel.notified() => {
                tracing::info!(peer = %from, plugin = %task.plugin, "scheduler: task cancelled by the submitter");
                return RemoteTaskResponse::err(
                    RemoteErrorCode::Cancelled,
                    "the submitter cancelled the task",
                );
            }
        };

        // INV-INT-1, second check: re-hash the bytes we hold and compare
        // with what we registered before echoing it back.
        let observed = envelope.recompute_hash();
        let registered = self.in_flight.lock().get(&key).map(|(hash, _)| *hash);
        if registered != Some(observed) || observed != envelope.hash() {
            tracing::error!(peer = %from, "scheduler: policy envelope changed during execution");
            return RemoteTaskResponse::err(
                RemoteErrorCode::Internal,
                "policy envelope changed during execution",
            );
        }

        match result {
            Ok(out) => {
                let actual = out.output.len() as u64;
                if actual > output_cap {
                    return RemoteTaskResponse::err(
                        RemoteErrorCode::OutputTooLarge,
                        format!("output of {actual} bytes exceeds the {output_cap} byte limit"),
                    );
                }
                RemoteTaskResponse::ok(out.output, observed, out.component)
            }
            Err(RuntimeError::NotLoaded(id)) => RemoteTaskResponse::err(
                RemoteErrorCode::PluginNotLoaded,
                format!("plugin {id} is not loaded on this node"),
            ),
            Err(e @ RuntimeError::ComponentMismatch { .. }) => {
                RemoteTaskResponse::err(RemoteErrorCode::ComponentMismatch, e.to_string())
            }
            Err(e) => {
                tracing::warn!(peer = %from, error = %e, "scheduler: remote task failed");
                let code = if e.is_plugin_failure() {
                    RemoteErrorCode::PluginFailed
                } else {
                    RemoteErrorCode::Execution
                };
                RemoteTaskResponse::err(code, e.peer_text())
            }
        }
    }

    /// Answer a control frame from `from`. Never executes anything.
    fn control(&self, from: PeerId, frame: ControlFrame) -> RemoteTaskResponse {
        let (policy, policy_hash) = match frame.action {
            ControlAction::SetPolicy {
                policy,
                policy_hash,
            } => (policy, policy_hash),
            ControlAction::Capabilities => {
                let report = self.capabilities.as_ref().map(|c| c.report().encode());
                return match report {
                    Some(Ok(report)) => RemoteTaskResponse::capabilities(report),
                    Some(Err(e)) => {
                        tracing::error!(error = %e, "this node's own capability report is not valid");
                        RemoteTaskResponse::err(
                            RemoteErrorCode::Internal,
                            "the capability report of this node is not valid",
                        )
                    }
                    None => RemoteTaskResponse::err(
                        RemoteErrorCode::MalformedRequest,
                        "this node gives no capability reports",
                    ),
                };
            }
            ControlAction::Cancel => {
                let entry = self
                    .in_flight
                    .lock()
                    .get(&(from, frame.task_id))
                    .map(|(hash, cancel)| (*hash, Arc::clone(cancel)));
                return match entry {
                    Some((hash, cancel)) => {
                        // `notify_one` keeps the permit if the run has not
                        // reached its wait yet.
                        cancel.notify_one();
                        RemoteTaskResponse::ack(frame.task_id, hash)
                    }
                    None => RemoteTaskResponse::err(
                        RemoteErrorCode::UnknownTask,
                        "no task with this id from this peer is executing here",
                    ),
                };
            }
        };
        if hash_canonical(&policy) != policy_hash {
            return RemoteTaskResponse::err(
                RemoteErrorCode::MalformedRequest,
                "control frame's policy_hash is not SHA-256 of its policy bytes",
            );
        }
        let current = self
            .in_flight
            .lock()
            .get(&(from, frame.task_id))
            .map(|(hash, _)| *hash);
        match current {
            None => RemoteTaskResponse::err(
                RemoteErrorCode::UnknownTask,
                "no task with this id from this peer is executing here",
            ),
            Some(h) if h == policy_hash => RemoteTaskResponse::ack(frame.task_id, h),
            Some(h) => {
                tracing::warn!(
                    peer = %from,
                    task = %TaskId::from_bytes(frame.task_id),
                    in_flight_policy = %h,
                    proposed_policy = %policy_hash,
                    "scheduler: refused a mid-flight integrity-policy mutation (INV-INT-1)"
                );
                RemoteTaskResponse::err(
                    RemoteErrorCode::PolicyMutation,
                    format!(
                        "the integrity policy of an in-flight task is immutable \
                         (task runs under {h})"
                    ),
                )
            }
        }
    }
}

/// Serve scheduler task requests on `transport` until it is shut down.
///
/// `transport` must have been started with
/// [`ALPN_SCHEDULER`](entangle_mesh_iroh::ALPN_SCHEDULER); peers speaking any
/// other ALPN are refused by the transport before reaching this loop.
///
/// While a task runs its submitter is sent a [`running_frame`] every
/// [`running_interval`]; a task whose submitter has closed its connection, or
/// whose connection has timed out, is stopped. A request of a peer that may
/// not submit work is refused without being read.
///
/// Intended to be spawned:
///
/// ```no_run
/// # use std::sync::Arc;
/// # async fn demo(
/// #     transport: Arc<entangle_mesh_iroh::MeshIroh>,
/// #     server: Arc<entangle_scheduler::remote::RemoteTaskServer>,
/// # ) {
/// tokio::spawn(entangle_scheduler::remote::serve_tasks(transport, server));
/// # }
/// ```
pub async fn serve_tasks(transport: Arc<MeshIroh>, server: Arc<RemoteTaskServer>) {
    let intervals = Arc::clone(&server);
    let progress: ProgressFor = Arc::new(move |peer, request| {
        Some(Progress {
            every: intervals.interval_for(&peer, request)?,
            frame: running_frame(),
        })
    });
    let gate = Arc::clone(&server);
    let refuse: entangle_mesh_iroh::Refuse =
        Arc::new(move |peer| gate.refuse_unread(peer, TransportKind::Iroh));
    let handler = move |peer, bytes| {
        let server = Arc::clone(&server);
        async move { server.handle_via(peer, bytes, TransportKind::Iroh).await }
    };
    entangle_mesh_iroh::serve_with_progress(transport, Some(progress), Some(refuse), handler).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_mesh_iroh::{MeshConn, MeshIrohError, MeshTransport, MAX_FRAME_BYTES};
    use entangle_types::errors::EntangleError;

    fn peer(byte: u8) -> PeerId {
        PeerId::from_public_key_bytes(&[byte; 32])
    }

    type Answer = dyn Fn(&[u8]) -> Result<Vec<u8>, MeshIrohError> + Send + Sync;

    /// A transport whose every request gets `answer(request frame)`.
    struct Canned(Box<Answer>);

    impl std::fmt::Debug for Canned {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Canned")
        }
    }

    #[async_trait::async_trait]
    impl MeshTransport for Canned {
        fn local_peer_id(&self) -> PeerId {
            peer(0)
        }
        fn local_public_key(&self) -> [u8; 32] {
            [0; 32]
        }
        fn local_addrs(&self) -> Vec<std::net::SocketAddr> {
            Vec::new()
        }
        async fn connect(&self, _peer: &IrohPeer) -> Result<MeshConn, MeshIrohError> {
            Err(MeshIrohError::Stream(
                "canned transport does not dial".into(),
            ))
        }
        async fn request(
            &self,
            _peer: &IrohPeer,
            payload: &[u8],
        ) -> Result<Vec<u8>, MeshIrohError> {
            (self.0)(payload)
        }
        async fn accept(&self) -> Result<Option<MeshConn>, MeshIrohError> {
            Ok(None)
        }
        async fn shutdown(&self) {}
    }

    /// A client whose only peer answers with `answer`; returns that peer.
    fn canned_client(
        answer: impl Fn(&[u8]) -> Result<Vec<u8>, MeshIrohError> + Send + Sync + 'static,
    ) -> (RemoteDispatch, PeerId) {
        let target = IrohPeer::new([7u8; 32], "127.0.0.1:9".parse().expect("addr"));
        let directory = PeerDirectory::new();
        directory.insert(target.clone());
        let client = RemoteDispatch::new(Arc::new(Canned(Box::new(answer))), Arc::new(directory));
        (client, target.peer_id)
    }

    fn small_task() -> (OneShotTask, PolicyEnvelope) {
        let mut task = OneShotTask::with_defaults(
            "0123456789abcdef0123456789abcdef/demo@1.0.0"
                .parse()
                .expect("plugin id"),
            b"in".to_vec(),
        );
        task.max_output_bytes = 1024;
        let envelope = PolicyEnvelope::seal(&task.integrity).expect("seal");
        (task, envelope)
    }

    /// The interval and the silence limit that both sides compute from a
    /// timeout. Whatever the timeout, three frames may be lost.
    #[test]
    fn the_silence_limit_follows_the_timeout_of_the_task() {
        for (timeout_ms, interval_ms) in [
            (0, 1_500),
            (6_000, 1_500),
            (18_000, 1_500),
            (24_000, 2_000),
            (30_000, 2_500),
            (60_000, 5_000),
            (300_000, 5_000),
            (u64::MAX, 5_000),
        ] {
            let timeout = Duration::from_millis(timeout_ms);
            let interval = running_interval(timeout);
            assert_eq!(interval.as_millis(), interval_ms, "{timeout_ms} ms");
            assert_eq!(worker_silence(timeout), interval * 4, "{timeout_ms} ms");
        }
    }

    /// A worker takes the interval from the timeout in the request. A peer
    /// that may not submit gets none, and nothing of its frame is read.
    #[test]
    fn a_worker_computes_the_interval_from_the_request() {
        let kernel = Kernel::new(
            entangle_runtime::KernelConfig::default(),
            entangle_signing::Keyring::new(),
        );
        let key = entangle_signing::IdentityKeyPair::generate();
        let gate = Arc::new(CapabilityGate::for_identity(&key).expect("gate"));
        let allowlist = Arc::new(StaticAllowlist::new().allow(peer(1)));
        let server = RemoteTaskServer::new(Arc::new(kernel.expect("kernel")), allowlist, gate);
        let (mut task, _) = small_task();
        task.timeout_ms = 24_000;
        let request = encode_request(&RemoteRequest::for_task(&task).expect("seal")).expect("ok");
        assert_eq!(
            server.interval_for(&peer(1), &request),
            Some(Duration::from_secs(2))
        );
        assert_eq!(server.interval_for(&peer(2), &request), None);
        let cancel = RemoteRequest::control(ControlFrame::cancel(task.id));
        let cancel = encode_request(&cancel).expect("encode");
        assert_eq!(server.interval_for(&peer(1), &cancel), None);
    }

    /// Any number of peers that may not submit can ask. A refusal of a peer
    /// that may submit keeps its line.
    #[tokio::test]
    async fn a_crowd_of_strangers_does_not_hide_the_refusal_of_a_paired_peer() {
        use crate::refusals::tests::{peer, Lines, CROWD};
        let kernel = Kernel::new(
            entangle_runtime::KernelConfig::default(),
            entangle_signing::Keyring::new(),
        );
        let key = entangle_signing::IdentityKeyPair::generate();
        let gate = CapabilityGate::for_identity(&key).expect("gate");
        let reg = entangle_observability::Registry::new();
        let server = RemoteTaskServer::new(
            Arc::new(kernel.expect("kernel")),
            Arc::new(StaticAllowlist::new().allow(peer(0))),
            Arc::new(gate.require_tokens(false)),
        )
        .with_metrics(reg.clone());

        let (lines, _guard) = Lines::capture();
        for n in 1..=CROWD {
            server.handle(peer(n), Vec::new()).await;
        }
        let (task, _) = small_task();
        let mut request = RemoteRequest::for_task(&task).expect("seal");
        let RequestFrame::Task(frame) = &mut request.frame else {
            panic!("a task frame");
        };
        frame.policy_hash = PolicyHash([0; 32]);
        let request = encode_request(&request).expect("encode");
        server.handle(peer(0), request).await;

        let text = lines.text();
        assert_eq!(text.matches("bad policy envelope").count(), 1, "{text}");
        assert_eq!(text.matches("too many different peers").count(), 1);
        let refused = |outcome| {
            reg.value(
                entangle_observability::catalog::names::REMOTE_SERVE,
                &[("outcome", outcome), ("transport", "iroh")],
            )
        };
        assert_eq!(refused("not-authorized"), Some(f64::from(CROWD)));
        assert_eq!(refused("policy-hash-mismatch"), Some(1.0));
    }

    /// INV-INT-2 / ATC-INT-5: an answer whose frame header declares more
    /// than the transport cap is refused by the transport before its body is
    /// read — and is still an *oversized output* (E0300), so the acceptance
    /// pipeline warns and penalises, rather than an ordinary transport
    /// failure that would let the peer dodge both.
    #[tokio::test]
    async fn a_response_frame_over_the_transport_cap_is_an_oversized_output() {
        let declared = 20 * 1024 * 1024;
        let (client, target) = canned_client(move |_| {
            Err(MeshIrohError::FrameTooLarge {
                declared,
                max: MAX_FRAME_BYTES,
            })
        });
        let (task, env) = small_task();
        match client.dispatch_sealed(&task, target, &env).await {
            Err(DispatchError::OutputSizeExceeded(EntangleError::OutputSizeExceeded {
                declared: d,
                actual,
                peer: p,
            })) => {
                assert_eq!((d, actual), (1024, declared));
                assert_eq!(p, target.to_hex());
            }
            other => panic!("expected OutputSizeExceeded, got {other:?}"),
        }
    }

    /// An oversized `Ok` answer with one trailing byte appended is still an
    /// oversized output, not a malformed frame.
    #[tokio::test]
    async fn an_oversized_answer_with_a_trailing_byte_is_an_oversized_output() {
        let (client, target) = canned_client(|_| {
            let h = crate::work_unit::policy_hash(&IntegrityPolicy::None);
            let mut bytes =
                encode_response(&RemoteTaskResponse::ok(vec![b'A'; 2048], h, [0xCD; 32]))
                    .expect("encode");
            bytes.push(0);
            Ok(bytes)
        });
        let (task, env) = small_task();
        match client.dispatch_sealed(&task, target, &env).await {
            Err(DispatchError::OutputSizeExceeded(EntangleError::OutputSizeExceeded {
                declared,
                actual,
                ..
            })) => assert_eq!((declared, actual), (1024, 2048)),
            other => panic!("expected OutputSizeExceeded, got {other:?}"),
        }
    }

    /// A frame-cap refusal of *our own request* (the request frame is over
    /// the cap the error reports) says nothing about the peer's output and
    /// stays a transport failure.
    #[tokio::test]
    async fn our_own_oversized_request_is_not_blamed_on_the_peer() {
        let (client, target) = canned_client(|payload| {
            Err(MeshIrohError::FrameTooLarge {
                declared: payload.len() as u64,
                max: 1,
            })
        });
        let (task, env) = small_task();
        let err = client
            .dispatch_sealed(&task, target, &env)
            .await
            .expect_err("the transport refused the request");
        assert!(
            matches!(err, DispatchError::RemoteTransport { .. }),
            "{err:?}"
        );
    }

    /// A link that keeps every task frame unanswered and passes on the
    /// control frames it is given. With `connects` false its dial never ends
    /// and it asks for no frame.
    #[derive(Debug)]
    struct NeverAnswers {
        connects: bool,
        control: tokio::sync::mpsc::UnboundedSender<ControlFrame>,
    }

    #[async_trait::async_trait]
    impl Link for NeverAnswers {
        fn kind(&self) -> TransportKind {
            TransportKind::Iroh
        }
        fn target(&self, _peer: &PeerId) -> Option<DialTarget> {
            Some(target_for([7; 32]))
        }
        async fn request(
            &self,
            _target: &DialTarget,
            outbound: &Outbound<'_>,
        ) -> Result<Vec<u8>, LinkError> {
            if self.connects {
                match decode_request(&outbound.frame()).expect("request").frame {
                    RequestFrame::Task(_) => {}
                    RequestFrame::Control(control) => {
                        let _ = self.control.send(control);
                    }
                }
            }
            std::future::pending().await
        }
        async fn open_stream(
            &self,
            _target: &DialTarget,
        ) -> Result<crate::transport::StreamIo, LinkError> {
            Err(LinkError::Connect("no streams".into()))
        }
    }

    /// Dispatch one task over a [`NeverAnswers`] link until its deadline and
    /// return the control frames that followed within a few seconds.
    async fn control_frames_after_a_missed_deadline(connects: bool) -> (TaskId, Vec<ControlFrame>) {
        let (control, mut frames) = tokio::sync::mpsc::unbounded_channel();
        let router =
            TransportRouter::new(peer(0)).with_link(Arc::new(NeverAnswers { connects, control }));
        let client = RemoteDispatch::with_router(Arc::new(router));
        let (mut task, env) = small_task();
        task.timeout_ms = 5_000;
        let started = tokio::time::Instant::now();
        let attempt = client.dispatch_attempt(&task, peer(7), &env).await;
        assert_eq!(started.elapsed().as_secs(), 15, "timeout plus overhead");
        let error = attempt.result.expect_err("nobody answers").to_string();
        assert!(error.contains("ENTANGLE-E0331"), "{error}");
        assert_eq!(attempt.cause, None);
        let mut sent = Vec::new();
        while let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_secs(5), frames.recv()).await
        {
            sent.push(frame);
        }
        (TaskId::from_bytes(*task.id.as_bytes()), sent)
    }

    /// A task that misses its deadline is cancelled on its worker by a frame
    /// of its own: the link kept the first exchange open and saw nothing.
    #[tokio::test(start_paused = true)]
    async fn a_missed_deadline_sends_a_cancel_frame() {
        let (task, sent) = control_frames_after_a_missed_deadline(true).await;
        assert_eq!(sent, [ControlFrame::cancel(task)]);
    }

    /// Nothing is cancelled when the task never left this node.
    #[tokio::test(start_paused = true)]
    async fn a_task_that_was_never_sent_is_not_cancelled() {
        let (_, sent) = control_frames_after_a_missed_deadline(false).await;
        assert_eq!(sent, []);
    }

    /// Sends on its channel when dropped.
    struct SignalOnDrop(Option<tokio::sync::oneshot::Sender<()>>);

    impl Drop for SignalOnDrop {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    /// A transport whose requests never answer. It reports when a request
    /// starts and when that request's future is dropped (cancelled).
    struct Hanging {
        started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        dropped: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    }

    impl std::fmt::Debug for Hanging {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Hanging")
        }
    }

    #[async_trait::async_trait]
    impl MeshTransport for Hanging {
        fn local_peer_id(&self) -> PeerId {
            peer(0)
        }
        fn local_public_key(&self) -> [u8; 32] {
            [0; 32]
        }
        fn local_addrs(&self) -> Vec<std::net::SocketAddr> {
            Vec::new()
        }
        async fn connect(&self, _peer: &IrohPeer) -> Result<MeshConn, MeshIrohError> {
            Err(MeshIrohError::Stream(
                "hanging transport does not dial".into(),
            ))
        }
        async fn request(
            &self,
            _peer: &IrohPeer,
            _payload: &[u8],
        ) -> Result<Vec<u8>, MeshIrohError> {
            let _cancelled = SignalOnDrop(self.dropped.lock().take());
            if let Some(tx) = self.started.lock().take() {
                let _ = tx.send(());
            }
            std::future::pending().await
        }
        async fn accept(&self) -> Result<Option<MeshConn>, MeshIrohError> {
            Ok(None)
        }
        async fn shutdown(&self) {}
    }

    /// Dropping a dispatch (the RPC caller went away, an outer timeout
    /// fired) cancels its transport request, as awaiting the request inline
    /// did; it must not leave the request running detached until the peer
    /// answers.
    #[tokio::test]
    async fn dropping_a_dispatch_cancels_its_transport_request() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let transport = Hanging {
            started: Mutex::new(Some(started_tx)),
            dropped: Mutex::new(Some(dropped_tx)),
        };
        let target = IrohPeer::new([7u8; 32], "127.0.0.1:9".parse().expect("addr"));
        let directory = PeerDirectory::new();
        directory.insert(target.clone());
        let client = RemoteDispatch::new(Arc::new(transport), Arc::new(directory));
        let (task, env) = small_task();
        let mut dispatch =
            Box::pin(async move { client.dispatch_sealed(&task, target.peer_id, &env).await });
        tokio::select! {
            r = &mut dispatch => panic!("a hanging transport cannot answer: {r:?}"),
            r = started_rx => r.expect("the transport request started"),
        }
        drop(dispatch);
        tokio::time::timeout(Duration::from_secs(5), dropped_rx)
            .await
            .expect("dropping the dispatch must cancel its transport request")
            .expect("the request future signalled its drop");
    }

    #[test]
    fn empty_allowlist_authorizes_nobody() {
        let allow = StaticAllowlist::new();
        assert!(!allow.is_authorized(&peer(1)));
        assert!(!allow.is_authorized(&peer(2)));
    }

    #[test]
    fn allowlist_admits_only_named_peers() {
        let allow = StaticAllowlist::new().allow(peer(1));
        assert!(allow.is_authorized(&peer(1)));
        assert!(!allow.is_authorized(&peer(2)));
    }

    #[test]
    fn directory_round_trips_and_forgets() {
        let dir = PeerDirectory::new();
        assert!(dir.is_empty());
        assert_eq!(dir.lookup(&peer(3)), None);

        let entry = IrohPeer::new([3u8; 32], "127.0.0.1:9".parse().expect("addr"));
        dir.insert(entry.clone());
        assert_eq!(dir.len(), 1);
        assert_eq!(dir.lookup(&entry.peer_id), Some(entry.clone()));

        assert_eq!(dir.remove(&entry.peer_id), Some(entry.clone()));
        assert_eq!(dir.lookup(&entry.peer_id), None);
    }

    /// A directory keyed by a peer id must not answer for a *different* id
    /// that happens to share an address.
    #[test]
    fn directory_lookup_is_keyed_by_identity() {
        let dir = PeerDirectory::new();
        let addr = "127.0.0.1:9".parse().expect("addr");
        dir.insert(IrohPeer::new([4u8; 32], addr));
        assert!(dir.lookup(&peer(5)).is_none());
    }

    /// A config must never be able to raise the hard ceilings.
    #[test]
    fn ceilings_clamp_downward_only() {
        let kernel = Arc::new(
            Kernel::new(
                entangle_runtime::KernelConfig::default(),
                entangle_signing::Keyring::new(),
            )
            .expect("kernel"),
        );
        let gate = || {
            Arc::new(
                CapabilityGate::for_identity(&entangle_signing::IdentityKeyPair::generate())
                    .expect("gate"),
            )
        };
        let server = RemoteTaskServer::new(kernel, Arc::new(StaticAllowlist::new()), gate())
            .with_max_timeout_ms(u64::MAX)
            .with_max_bytes(u64::MAX, u64::MAX);
        assert_eq!(server.max_timeout_ms, MAX_REMOTE_TASK_TIMEOUT_MS);
        assert_eq!(server.max_input_bytes, OneShotTask::DEFAULT_MAX_INPUT_BYTES);
        assert_eq!(
            server.max_output_bytes,
            OneShotTask::DEFAULT_MAX_OUTPUT_BYTES
        );

        let lowered = RemoteTaskServer::new(
            Arc::new(
                Kernel::new(
                    entangle_runtime::KernelConfig::default(),
                    entangle_signing::Keyring::new(),
                )
                .expect("kernel"),
            ),
            Arc::new(StaticAllowlist::new()),
            gate(),
        )
        .with_max_timeout_ms(250)
        .with_max_bytes(64, 128);
        assert_eq!(lowered.max_timeout_ms, 250, "lowering must be honoured");
        assert_eq!(lowered.max_input_bytes, 64);
        assert_eq!(lowered.max_output_bytes, 128);
    }

    // ── capability tokens across transport fallback ─────────────────────

    use crate::capability::{test_clock, HeldToken, StaticTokens, REQUEST_TOKEN_TTL_SECS};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A dial target for `key`, as a link would hand the router.
    fn target_for(key: [u8; 32]) -> DialTarget {
        DialTarget::Iroh(IrohPeer::new(key, "127.0.0.1:9".parse().expect("addr")))
    }

    /// A link whose dial takes `takes_secs` of token-clock time and then
    /// fails to connect, as a stale LAN address does: nothing is sent.
    #[derive(Debug)]
    struct SlowDial {
        worker_key: [u8; 32],
        takes_secs: i64,
        dials: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl Link for SlowDial {
        fn kind(&self) -> TransportKind {
            TransportKind::Local
        }
        fn target(&self, _peer: &PeerId) -> Option<DialTarget> {
            Some(target_for(self.worker_key))
        }
        async fn request(
            &self,
            _target: &DialTarget,
            _outbound: &Outbound<'_>,
        ) -> Result<Vec<u8>, LinkError> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            test_clock::advance(self.takes_secs);
            Err(LinkError::Connect(format!(
                "dial timed out after {}s",
                self.takes_secs
            )))
        }
        async fn open_stream(
            &self,
            _target: &DialTarget,
        ) -> Result<crate::transport::StreamIo, LinkError> {
            Err(LinkError::Connect("no streams".into()))
        }
    }

    /// A link that connects at once and hands the frame to `server`, as the
    /// submitter `from` (what the transport would have authenticated).
    #[derive(Debug)]
    struct InProcess {
        worker_key: [u8; 32],
        from: PeerId,
        server: Arc<RemoteTaskServer>,
    }

    #[async_trait::async_trait]
    impl Link for InProcess {
        fn kind(&self) -> TransportKind {
            TransportKind::Iroh
        }
        fn target(&self, _peer: &PeerId) -> Option<DialTarget> {
            Some(target_for(self.worker_key))
        }
        async fn request(
            &self,
            _target: &DialTarget,
            outbound: &Outbound<'_>,
        ) -> Result<Vec<u8>, LinkError> {
            let frame = outbound.frame();
            Ok(self
                .server
                .handle_via(self.from, frame, TransportKind::Iroh)
                .await)
        }
        async fn open_stream(
            &self,
            _target: &DialTarget,
        ) -> Result<crate::transport::StreamIo, LinkError> {
            Err(LinkError::Connect("no streams".into()))
        }
    }

    /// Review finding L3, case 1: the router's fallback across transports
    /// must not consume the capability token's lifetime. The first
    /// candidate's dial takes longer than the token's 60 s before it fails;
    /// the frame then goes out on the second and must still verify — its
    /// token is attenuated for that attempt, once the link has connected,
    /// not once per dispatch before routing.
    ///
    /// (The task's plugin is not loaded on the worker: `PluginNotLoaded`
    /// is what a request the capability gate admitted gets.)
    #[tokio::test]
    async fn a_token_outlives_a_transport_fallback_longer_than_its_ttl() {
        let worker = entangle_signing::IdentityKeyPair::generate();
        let submitter = entangle_signing::IdentityKeyPair::generate();
        let worker_key = *worker.public().as_bytes();
        let worker_id = PeerId::from_public_key_bytes(&worker_key);
        let submitter_id = PeerId::from_public_key_bytes(submitter.public().as_bytes());

        let checks = entangle_observability::Registry::new();
        let gate = CapabilityGate::for_identity(&worker)
            .expect("gate")
            .with_metrics(checks.clone());
        let kernel = Arc::new(
            Kernel::new(
                entangle_runtime::KernelConfig::default(),
                entangle_signing::Keyring::new(),
            )
            .expect("kernel"),
        );
        let server = Arc::new(RemoteTaskServer::new(
            kernel,
            Arc::new(StaticAllowlist::new().allow(submitter_id)),
            Arc::new(gate),
        ));

        let slow = Arc::new(SlowDial {
            worker_key,
            takes_secs: REQUEST_TOKEN_TTL_SECS + 1,
            dials: AtomicUsize::new(0),
        });
        let tokens = StaticTokens::new();
        tokens.insert(
            worker_id,
            HeldToken::minted(&worker, submitter_id).expect("mint"),
        );
        let router = TransportRouter::new(submitter_id)
            .with_link(Arc::clone(&slow) as Arc<dyn Link>)
            .with_link(Arc::new(InProcess {
                worker_key,
                from: submitter_id,
                server,
            }))
            .with_capability_tokens(Arc::new(tokens));
        let client = RemoteDispatch::with_router(Arc::new(router));

        let (task, env) = small_task();
        let (result, kind) = client.dispatch_sealed_routed(&task, worker_id, &env).await;
        assert_eq!(
            slow.dials.load(Ordering::SeqCst),
            1,
            "local was tried first"
        );
        assert!(
            test_clock::offset() > REQUEST_TOKEN_TTL_SECS,
            "the failed dial outlasted a token's lifetime"
        );
        assert_eq!(kind, Some(TransportKind::Iroh));
        match result {
            Err(DispatchError::RemoteRejected {
                code: RemoteErrorCode::PluginNotLoaded,
                ..
            }) => {}
            other => panic!("the worker's capability gate must admit the frame, got {other:?}"),
        }
        assert_eq!(
            checks.value(
                entangle_observability::catalog::names::REMOTE_CAPABILITY,
                &[("path", "task"), ("outcome", "ok")]
            ),
            Some(1.0)
        );
    }
}
