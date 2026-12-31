//! Two devices pairing over the real QUIC transport, in one process.
//!
//! Every test here binds two genuine `entangle-mesh-iroh` endpoints on
//! `127.0.0.1:0` with relays disabled and moves real packets between them.
//! Nothing about the pairing exchange is mocked: if these pass, two machines
//! on a LAN can pair by typing a 6-digit code.
//!
//! mDNS is *not* exercised here — multicast is unreliable in sandboxes, and
//! discovery is only how the two ends find each other, not how they
//! authenticate. The one test that needs real multicast is `#[ignore]`d and
//! says so.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use entangle_pairing::mesh::{
    dial_and_pair, loopback_pairing_config, start_pairing_transport_with, IrohPeer,
    PairingListener, PairingMeshError,
};
use entangle_pairing::net::{
    Dialer, HostConfig, PairingNetError, PairingOffer, PairingWire, RejectReason, SessionEnd,
};
use entangle_pairing::{PairedPeer, PairingCode};
use entangle_peers::TrustedPeer;
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;

use entangle_mesh_iroh::{MeshIroh, MeshTransport};

/// Ceiling on any single await, so a regression that hangs fails with a
/// message instead of stalling CI.
const DEADLINE: Duration = Duration::from_secs(30);

async fn deadline<F: std::future::Future>(what: &str, fut: F) -> F::Output {
    match tokio::time::timeout(DEADLINE, fut).await {
        Ok(v) => v,
        Err(_) => panic!("{what} did not finish within {DEADLINE:?}"),
    }
}

async fn transport(identity: &IdentityKeyPair) -> Arc<MeshIroh> {
    start_pairing_transport_with(identity, loopback_pairing_config())
        .await
        .expect("loopback endpoint must bind")
}

/// A listener bound to a fresh loopback endpoint, with no mDNS beacon.
async fn listener(ttl: Duration, max_attempts: u32) -> PairingListener {
    let identity = IdentityKeyPair::generate();
    let transport = transport(&identity).await;
    PairingListener::with_transport(
        transport,
        identity,
        HostConfig {
            display_name: "studio".into(),
            ttl,
            max_attempts,
        },
        false,
    )
    .expect("listener must build")
}

/// The descriptor the other device would have learned from mDNS: the raw
/// public key plus a loopback address.
fn dialable(listener: &PairingListener) -> IrohPeer {
    let addr = listener
        .node_addrs()
        .into_iter()
        .find(|a| a.contains("127.0.0.1"))
        .expect("a loopback listener must advertise a loopback address");
    entangle_pairing::mesh::parse_node_addr(&addr).expect("advertised addr must parse")
}

fn other_code(than: PairingCode) -> PairingCode {
    loop {
        let c = PairingCode::generate();
        if c != than {
            return c;
        }
    }
}

/// Run one dial against a live listener, returning both sides' results.
async fn pair_once(
    listener: &PairingListener,
    dialer_identity: &IdentityKeyPair,
    code: PairingCode,
) -> Result<PairedPeer, PairingMeshError> {
    let peer = dialable(listener);
    let dialer = transport(dialer_identity).await;
    let result = deadline(
        "dial_and_pair",
        dial_and_pair(&dialer, &peer, dialer_identity, "laptop", code),
    )
    .await;
    dialer.shutdown().await;
    result
}

// ---------------------------------------------------------------------------
// 1. The happy path: a correct code pairs both devices.
// ---------------------------------------------------------------------------

/// The whole feature in one test: a device shows a code, another device types
/// it over the wire, and both end up holding the other as a trusted peer with
/// fingerprints that agree.
#[tokio::test]
async fn correct_code_pairs_both_devices_over_quic() {
    let host = listener(Duration::from_secs(30), 5).await;
    let code = host.code();
    let host_peer_id = host.session().local_peer_id();
    let host_fingerprint = host.local_fingerprint();

    let dialer_identity = IdentityKeyPair::generate();
    let dialer_key = *dialer_identity.public().as_bytes();
    let peer = dialable(&host);

    // The listener serves in the background, exactly as `entangle pair
    // --responder` does.
    let waiting = tokio::spawn(async move {
        let outcome = host.wait().await;
        (outcome, host)
    });

    let dialer_transport = transport(&dialer_identity).await;
    let dialer_view = deadline(
        "dial_and_pair",
        dial_and_pair(&dialer_transport, &peer, &dialer_identity, "laptop", code),
    )
    .await
    .expect("the correct code must pair");

    let (host_result, host) = deadline("listener", waiting)
        .await
        .expect("listener task must not panic");
    let host_view = host_result.expect("the listener must report the paired peer");

    // ── Each side recorded the *other* device ────────────────────────────
    assert_eq!(dialer_view.peer_id, host_peer_id);
    assert_eq!(
        host_view.peer_id,
        PeerId::from_public_key_bytes(&dialer_key)
    );
    assert_eq!(dialer_view.display_name, "studio");
    assert_eq!(host_view.display_name, "laptop");

    // ── The fingerprints shown on the two screens match ──────────────────
    assert_eq!(
        dialer_view.fingerprint, host_fingerprint,
        "the dialer must show the host's own fingerprint"
    );
    assert_eq!(
        host_view.fingerprint,
        entangle_pairing::ShortFingerprint::from_public_key(&dialer_key),
        "the host must show the dialer's own fingerprint"
    );
    assert_ne!(dialer_view.fingerprint, host_view.fingerprint);

    // ── Both records survive the validating peer-store constructor ───────
    // This is what `entangle pair` persists; `new_validated` re-derives the
    // peer id from the key, so it fails loudly if either side recorded a
    // key/id pair that does not correspond.
    let stored_by_dialer = TrustedPeer::new_validated(
        dialer_view.peer_id,
        dialer_view.pubkey_hex.clone(),
        dialer_view.display_name.clone(),
    )
    .expect("dialer's record must pass id/key validation");
    let stored_by_host = TrustedPeer::new_validated(
        host_view.peer_id,
        host_view.pubkey_hex.clone(),
        host_view.display_name.clone(),
    )
    .expect("host's record must pass id/key validation");

    // …and each stored key is the key the *other* endpoint authenticated with
    // at the QUIC layer.
    assert_eq!(
        stored_by_dialer.public_key_hex,
        hex::encode(peer.public_key)
    );
    assert_eq!(stored_by_host.public_key_hex, hex::encode(dialer_key));

    // ── Spec §6.3 step 4: each side holds a mesh.peer token from the other ─
    let host_key: [u8; 32] = hex::decode(&dialer_view.pubkey_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let dialer_id = PeerId::from_public_key_bytes(&dialer_key);
    let dialer_holds = dialer_view
        .capability_token
        .as_deref()
        .expect("the host sent the dialer a token");
    let host_holds = host_view
        .capability_token
        .as_deref()
        .expect("the dialer sent the host a token");
    let now = entangle_biscuits::templates::now_unix_secs();
    let dialer_grant = entangle_biscuits::templates::verify_mesh_peer_grant(
        dialer_holds,
        &host_key,
        dialer_id,
        now,
    )
    .expect("rooted at the host, issued to the dialer");
    let host_grant = entangle_biscuits::templates::verify_mesh_peer_grant(
        host_holds,
        &dialer_key,
        host_peer_id,
        now,
    )
    .expect("rooted at the dialer, issued to the host");
    // Each side knows the revocation ids of the token it handed out.
    assert_eq!(dialer_view.issued_revocation_ids, host_grant.revocation_ids);
    assert_eq!(host_view.issued_revocation_ids, dialer_grant.revocation_ids);
    // And a token is useless to anybody but its holder.
    assert!(entangle_biscuits::templates::verify_mesh_peer_grant(
        dialer_holds,
        &host_key,
        host_peer_id,
        now
    )
    .is_err());

    assert_eq!(host.session().ended(), Some(SessionEnd::Paired));
    assert_eq!(host.session().attempts(), 0);

    host.shutdown().await;
    dialer_transport.shutdown().await;
}

// ---------------------------------------------------------------------------
// 2. A wrong code is refused.
// ---------------------------------------------------------------------------

/// The out-of-band authenticator has to actually authenticate: a device that
/// guesses the code is refused, and nothing is recorded on either side.
#[tokio::test]
async fn wrong_code_is_refused_over_quic() {
    let host = listener(Duration::from_secs(30), 5).await;
    let wrong = other_code(host.code());

    let dialer_identity = IdentityKeyPair::generate();
    let err = pair_once(&host, &dialer_identity, wrong)
        .await
        .expect_err("a wrong code must not pair");

    match err {
        PairingMeshError::Net(PairingNetError::Rejected(RejectReason::BadCode)) => {}
        other => panic!("expected a BadCode rejection, got {other}"),
    }
    assert!(
        host.session().outcome().is_none(),
        "the host must not record a peer it never authenticated"
    );
    assert_eq!(host.session().attempts(), 1);
    assert_eq!(
        host.session().ended(),
        None,
        "one wrong guess must not destroy the session"
    );
    host.shutdown().await;
}

// ---------------------------------------------------------------------------
// 3. Attempts are capped.
// ---------------------------------------------------------------------------

/// The code space is only 900 000, so an uncapped listener is enumerable.
/// After the cap the session is destroyed — and stays destroyed even for the
/// correct code.
#[tokio::test]
async fn wrong_codes_are_capped_and_burn_the_session() {
    const CAP: u32 = 3;
    let host = listener(Duration::from_secs(30), CAP).await;
    let correct = host.code();
    let wrong = other_code(correct);

    for attempt in 1..CAP {
        let err = pair_once(&host, &IdentityKeyPair::generate(), wrong)
            .await
            .expect_err("wrong code must fail");
        assert!(
            matches!(
                err,
                PairingMeshError::Net(PairingNetError::Rejected(RejectReason::BadCode))
            ),
            "attempt {attempt}: got {err}"
        );
        assert_eq!(host.session().attempts(), attempt);
    }

    // The last permitted guess burns the session.
    let err = pair_once(&host, &IdentityKeyPair::generate(), wrong)
        .await
        .expect_err("the capped attempt must fail");
    assert!(
        matches!(
            err,
            PairingMeshError::Net(PairingNetError::Rejected(RejectReason::TooManyAttempts))
        ),
        "got {err}"
    );
    assert_eq!(host.session().ended(), Some(SessionEnd::AttemptsExhausted));

    // Even the right code cannot revive it.
    let err = pair_once(&host, &IdentityKeyPair::generate(), correct)
        .await
        .expect_err("a burned session must refuse the correct code too");
    assert!(
        matches!(
            err,
            PairingMeshError::Net(PairingNetError::Rejected(RejectReason::TooManyAttempts))
        ),
        "got {err}"
    );
    assert!(host.session().outcome().is_none());
    host.shutdown().await;
}

// ---------------------------------------------------------------------------
// 4. Sessions expire.
// ---------------------------------------------------------------------------

/// Codes are short-lived per spec §6.3. Past the TTL the listener refuses the
/// correct code, so a code left on a screen overnight is worthless.
#[tokio::test]
async fn expired_session_refuses_the_correct_code_over_quic() {
    let host = listener(Duration::from_millis(150), 5).await;
    let correct = host.code();

    tokio::time::sleep(Duration::from_millis(300)).await;

    let err = pair_once(&host, &IdentityKeyPair::generate(), correct)
        .await
        .expect_err("an expired session must refuse even the correct code");
    assert!(
        matches!(
            err,
            PairingMeshError::Net(PairingNetError::Rejected(RejectReason::Expired))
        ),
        "got {err}"
    );
    assert_eq!(host.session().ended(), Some(SessionEnd::Expired));
    assert!(host.session().outcome().is_none());
    host.shutdown().await;
}

/// A listener that nobody pairs with gives up on its own rather than waiting
/// forever, and reports the timeout.
#[tokio::test]
async fn listener_gives_up_when_the_session_expires() {
    let host = listener(Duration::from_millis(200), 5).await;
    let err = deadline("wait", host.wait())
        .await
        .expect_err("an unattended listener must time out");
    assert!(
        matches!(err, PairingMeshError::Timeout(_)),
        "expected a timeout, got {err}"
    );
    host.shutdown().await;
}

// ---------------------------------------------------------------------------
// 5. Codes are single-use.
// ---------------------------------------------------------------------------

/// One code pairs one device. A second dialer with the same (correct) code is
/// refused, so a shoulder-surfer cannot reuse a code they read off the screen.
#[tokio::test]
async fn a_code_pairs_only_one_device() {
    let host = listener(Duration::from_secs(30), 5).await;
    let code = host.code();

    pair_once(&host, &IdentityKeyPair::generate(), code)
        .await
        .expect("the first device pairs");
    let first = host.session().outcome().expect("host recorded the first");

    let err = pair_once(&host, &IdentityKeyPair::generate(), code)
        .await
        .expect_err("the same code must not pair a second device");
    assert!(
        matches!(
            err,
            PairingMeshError::Net(PairingNetError::Rejected(RejectReason::AlreadyPaired))
        ),
        "got {err}"
    );
    assert_eq!(
        host.session().outcome().map(|p| p.peer_id),
        Some(first.peer_id),
        "the recorded peer must not be overwritten"
    );
    host.shutdown().await;
}

// ---------------------------------------------------------------------------
// 6. Dialing the wrong device.
// ---------------------------------------------------------------------------

/// Dialing an endpoint that is not running a pairing listener fails as a
/// typed error rather than hanging or half-pairing.
#[tokio::test]
async fn dialing_a_non_listener_fails_cleanly() {
    let bystander_identity = IdentityKeyPair::generate();
    let bystander = transport(&bystander_identity).await;
    let addr = bystander
        .local_addrs()
        .into_iter()
        .find(|a| a.ip().is_loopback())
        .expect("bound socket");
    let peer = IrohPeer::new(bystander.local_public_key(), addr);

    let dialer_identity = IdentityKeyPair::generate();
    let dialer = transport(&dialer_identity).await;
    let err = deadline(
        "dial",
        dial_and_pair(
            &dialer,
            &peer,
            &dialer_identity,
            "laptop",
            PairingCode::generate(),
        ),
    )
    .await
    .expect_err("a device that is not pairing must not pair");
    // Either the connection is never answered or the frame never comes back;
    // both are typed failures, and neither yields a peer.
    assert!(
        matches!(
            err,
            PairingMeshError::Transport(_) | PairingMeshError::Net(_)
        ),
        "got {err}"
    );

    dialer.shutdown().await;
    bystander.shutdown().await;
}

// ---------------------------------------------------------------------------
// 7. The last frame survives a responder that leaves as soon as it is paired.
// ---------------------------------------------------------------------------

/// How long the slow dialer below sits on the host's last frame before reading
/// it: a loaded CPU or a slow link, compressed.
const SLOW_READ: Duration = Duration::from_millis(750);

/// The dialer side of the exchange driven by hand, so it can stall for
/// `stall` between sending its proof (`Accept`) and reading the host's
/// `Finalize`, the way a device does when it is slow to get to its last
/// message. Everything else is what [`dial_and_pair`] does.
///
/// `read_it` is set the moment the `Finalize` has been read, before the
/// connection is closed.
async fn dial_and_read_finalize_late(
    transport: &MeshIroh,
    peer: &IrohPeer,
    identity: &IdentityKeyPair,
    code: PairingCode,
    stall: Duration,
    read_it: &AtomicBool,
) -> Result<PairedPeer, String> {
    let dialer = Dialer::new(identity, "laptop", code);
    let conn = transport.connect(peer).await.map_err(|e| e.to_string())?;
    let remote = conn.remote_public_key();

    let hello = dialer.hello().encode().map_err(|e| e.to_string())?;
    let reply = conn.request(&hello).await.map_err(|e| e.to_string())?;
    let PairingWire::Offer(offer) = PairingWire::decode(&reply).map_err(|e| e.to_string())? else {
        return Err("expected an offer".into());
    };
    dialer
        .check_offer(remote, &offer)
        .map_err(|e| e.to_string())?;

    // A raw stream speaks the same framing as `MeshConn::request`, but lets the
    // read of the answer be delayed independently of the write.
    let accept = PairingWire::Accept(dialer.accept_for(&offer).map_err(|e| e.to_string())?)
        .encode()
        .map_err(|e| e.to_string())?;
    let mut io = conn.open_stream().await.map_err(|e| e.to_string())?;
    io.send(&accept).await.map_err(|e| e.to_string())?;
    io.finish().await.map_err(|e| e.to_string())?;

    tokio::time::sleep(stall).await;

    let reply = io
        .recv()
        .await
        .map_err(|e| format!("reading the finalize: {e}"))?
        .ok_or("the host ended the stream without a finalize")?;
    read_it.store(true, Ordering::SeqCst);
    let PairingWire::Finalize(finalize) = PairingWire::decode(&reply).map_err(|e| e.to_string())?
    else {
        return Err("expected a finalize".into());
    };
    let paired = dialer
        .finish(remote, &offer, &finalize)
        .map_err(|e| e.to_string())?;
    // Only now, having read the last frame, does the dialer let go.
    conn.close();
    Ok(paired)
}

/// `entangle pair --responder` returns from [`PairingListener::wait`] and
/// shuts its endpoint down straight away, and a QUIC close discards every
/// frame the peer has not yet received. So `wait` must not report success
/// until the dialer has taken the `Finalize` (it closes the connection once it
/// has): a dialer that is slow to get to it (a loaded machine, a slow link)
/// must still receive it, or the responder stores a peer that never learned
/// it was paired.
///
/// Regression test for the intermittent `connection lost` in
/// `entangle-cli`'s `pair_over_the_network_stores_both_peers` under load:
/// `wait` used to return as soon as the session recorded the peer — before
/// the `Finalize` was even written — and the shutdown that followed raced
/// its transmission.
#[tokio::test]
async fn a_responder_that_exits_on_success_still_delivers_the_finalize() {
    let host = listener(Duration::from_secs(30), 5).await;
    let code = host.code();
    let peer = dialable(&host);
    let dialer_read_finalize = Arc::new(AtomicBool::new(false));

    // Exactly the CLI's sequence: wait, then tear everything down at once.
    let read_flag = Arc::clone(&dialer_read_finalize);
    let responder = tokio::spawn(async move {
        let outcome = host.wait().await;
        let delivered_first = read_flag.load(Ordering::SeqCst);
        host.shutdown().await;
        (outcome, delivered_first)
    });

    let dialer_identity = IdentityKeyPair::generate();
    let dialer_transport = transport(&dialer_identity).await;
    let dialer_view = deadline(
        "slow dialer",
        dial_and_read_finalize_late(
            &dialer_transport,
            &peer,
            &dialer_identity,
            code,
            SLOW_READ,
            &dialer_read_finalize,
        ),
    )
    .await;
    let (host_view, delivered_first) = deadline("responder", responder)
        .await
        .expect("responder task must not panic");
    dialer_transport.shutdown().await;

    let host_view = host_view.expect("the responder paired");
    assert!(
        delivered_first,
        "wait() reported the pairing while the dialer had not yet read the finalize; \
         the shutdown that follows it can discard that frame"
    );
    let dialer_view = dialer_view.unwrap_or_else(|e| {
        panic!("the responder recorded the pairing but the dialer never got the finalize: {e}")
    });
    assert_eq!(dialer_view.peer_id, peer.peer_id);
    assert_eq!(
        host_view.peer_id,
        PeerId::from_public_key_bytes(dialer_identity.public().as_bytes())
    );
}

// ---------------------------------------------------------------------------
// 8. A dialer that never takes its answer cannot hold `wait` open.
// ---------------------------------------------------------------------------

/// A dialer that grants the listener no stream credit.
///
/// Built on a stock iroh endpoint — any device on the LAN can do this with the
/// key and port the mDNS beacon advertises. It connects on `ALPN_CONTROL`
/// with a per-stream receive window of zero, sends one frame and never reads,
/// so every byte the listener writes back on that stream blocks until the
/// connection goes away.
struct Stonewaller {
    transport: Arc<MeshIroh>,
    conn: iroh::endpoint::Connection,
    // Held, never read: reading is what would grant credit.
    _stream: (iroh::endpoint::SendStream, iroh::endpoint::RecvStream),
}

impl Stonewaller {
    async fn send(peer: &IrohPeer, frame: &[u8]) -> Self {
        use entangle_pairing::mesh::ALPN_CONTROL;
        use iroh::endpoint::{ConnectOptions, QuicTransportConfig, VarInt};

        let identity = IdentityKeyPair::generate();
        let transport = transport(&identity).await;
        let id = iroh::EndpointId::from_bytes(&peer.public_key).expect("listener key");
        let addr = peer.addrs().fold(
            iroh::EndpointAddr::new(id),
            iroh::EndpointAddr::with_ip_addr,
        );
        let no_credit = QuicTransportConfig::builder()
            .stream_receive_window(VarInt::from_u32(0))
            .build();
        let connecting = deadline(
            "stonewalling dial",
            transport.endpoint().connect_with_opts(
                addr,
                ALPN_CONTROL,
                ConnectOptions::new().with_transport_config(no_credit),
            ),
        )
        .await
        .expect("dial");
        let conn = deadline("stonewalling handshake", connecting)
            .await
            .expect("handshake");
        let (mut send, recv) = deadline("open stream", conn.open_bi())
            .await
            .expect("open stream");
        // `entangle-mesh-iroh`'s request framing: a big-endian u32 length,
        // then the payload; one frame per stream, then FIN.
        let len = u32::try_from(frame.len()).expect("pairing frames are small");
        send.write_all(&len.to_be_bytes()).await.expect("header");
        send.write_all(frame).await.expect("body");
        send.finish().expect("finish");
        Self {
            transport,
            conn,
            _stream: (send, recv),
        }
    }

    async fn leave(self) {
        self.conn.close(0u32.into(), b"done");
        self.transport.shutdown().await;
    }
}

/// How far past the point `wait` should have returned it may run before the
/// test calls it hung: generous for a loaded machine, and well short of the
/// listener's 20 s delivery bound, which a frame that did not end the session
/// must not be made to wait out.
const WAIT_SLACK: Duration = Duration::from_secs(8);

/// A `Hello` that the dialer never lets the listener answer — it grants no
/// stream credit, so the `Offer` can never be written — must not keep `wait`
/// from reporting the expiry at the TTL. That frame did not end the session,
/// so nothing about its delivery can change the outcome; `wait` used to wait
/// for it regardless, and with no deadline, so `entangle pair --responder`
/// (and its beacon) stayed up past the expiry it had advertised until Ctrl-C.
#[tokio::test]
async fn wait_reports_the_expiry_while_a_dialer_withholds_stream_credit() {
    let ttl = Duration::from_secs(3);
    let host = listener(ttl, 5).await;
    let started = std::time::Instant::now();
    let peer = dialable(&host);
    let hello = Dialer::new(&IdentityKeyPair::generate(), "x", PairingCode::generate())
        .hello()
        .encode()
        .expect("encode hello");
    let attacker = Stonewaller::send(&peer, &hello).await;

    let outcome = tokio::time::timeout(ttl + WAIT_SLACK, host.wait())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "wait() did not return within {:?} of a {ttl:?} session while a \
                 dialer withheld stream credit",
                started.elapsed()
            )
        });
    assert!(
        matches!(outcome, Err(PairingMeshError::Timeout(t)) if t == ttl),
        "expected the session's timeout, got {outcome:?}"
    );
    assert_eq!(host.session().ended(), Some(SessionEnd::Expired));
    deadline("shutdown", host.shutdown()).await;
    attacker.leave().await;
}

/// The same stall on the frame that *does* end the session: a wrong proof
/// that burns the last attempt, from a dialer that grants no credit for the
/// refusal. `wait` holds back the end of a session until its last frame is
/// delivered, but that delivery has a bound; past it `wait` reports the end
/// anyway, instead of waiting forever.
#[tokio::test]
async fn wait_is_bounded_when_the_frame_that_ends_the_session_cannot_be_delivered() {
    // The listener's delivery bound (the dialer's own round-trip timeout).
    // The TTL is far beyond it, so the TTL cannot be what ends the wait.
    const DELIVERY_BOUND: Duration = Duration::from_secs(20);
    let host = listener(Duration::from_secs(300), 1).await;
    let peer = dialable(&host);

    // A well-formed `Accept` whose proof is over a made-up nonce and a random
    // code: one failed attempt, which at `max_attempts = 1` destroys the
    // session inside `handle`, before the refusal is written.
    let made_up_offer = PairingOffer {
        host_peer_id: peer.peer_id,
        host_pubkey_hex: hex::encode(peer.public_key),
        host_display_name: "studio".into(),
        nonce: [0; 32],
        created_at_secs: 0,
    };
    let accept = PairingWire::Accept(
        Dialer::new(&IdentityKeyPair::generate(), "x", PairingCode::generate())
            .accept_for(&made_up_offer)
            .expect("an accept can be built for any offer"),
    )
    .encode()
    .expect("encode accept");
    let attacker = Stonewaller::send(&peer, &accept).await;

    deadline("the session burns", async {
        while host.session().ended().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert_eq!(host.session().ended(), Some(SessionEnd::AttemptsExhausted));

    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(DELIVERY_BOUND + WAIT_SLACK, host.wait())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "wait() was still waiting {:?} after the session ended, for a refusal \
                 the dialer will never take",
                started.elapsed()
            )
        });
    assert!(
        matches!(
            outcome,
            Err(PairingMeshError::Net(PairingNetError::Rejected(
                RejectReason::TooManyAttempts
            )))
        ),
        "expected the burned session's error, got {outcome:?}"
    );
    deadline("shutdown", host.shutdown()).await;
    attacker.leave().await;
}

// ---------------------------------------------------------------------------
// 9. Needs real multicast.
// ---------------------------------------------------------------------------

/// mDNS discovery needs a live multicast-capable interface, which sandboxed CI
/// generally does not have — and when it does, other machines on the LAN can
/// pollute the result. Run manually on a real network with:
/// `cargo test -p entangle-pairing --test loopback_pairing -- --ignored`.
///
/// The pairing exchange itself is covered without multicast by the tests
/// above; this only checks that a beacon is visible and, crucially, that the
/// sighting carries enough to *dial* (a `peer_id` alone cannot be dialled).
#[tokio::test]
#[ignore = "requires real multicast mDNS on a live interface"]
async fn a_pairing_beacon_is_discoverable_and_dialable() {
    let identity = IdentityKeyPair::generate();
    let transport = transport(&identity).await;
    let host_key = transport.local_public_key();
    let host =
        PairingListener::with_transport(transport, identity, HostConfig::new("beacon-host"), true)
            .expect("listener must build");
    assert!(host.is_announcing(), "the beacon must have registered");

    let seeker = PeerId::from_public_key_bytes(&[0x5c; 32]);
    let found = entangle_pairing::mesh::discover_pairing_hosts(seeker, Duration::from_secs(4))
        .await
        .expect("browse must not error");

    let candidate = found
        .iter()
        .find(|c| c.public_key == host_key)
        .expect("the announcing host must be discovered");
    assert_eq!(candidate.display_name, "beacon-host");
    assert_eq!(candidate.fingerprint(), host.local_fingerprint());
    candidate
        .to_peer()
        .expect("a discovered candidate must be dialable");
    host.shutdown().await;
}

/// The endpoint of `entangle pair` uses both address families unless a
/// certain address is asked for, and leaves nothing behind on the router.
#[test]
fn the_pairing_endpoint_uses_both_families_and_no_router() {
    use entangle_pairing::mesh::{pairing_transport_config, DEFAULT_PAIRING_BIND};
    let config = |bind: &str| pairing_transport_config(bind.parse().unwrap());
    let default = config(DEFAULT_PAIRING_BIND);
    assert_eq!(default.also_bind, Some("[::]:0".parse().unwrap()));
    assert!(!default.port_mapping);
    assert_eq!(config("192.0.2.1:7").also_bind, None);
}
