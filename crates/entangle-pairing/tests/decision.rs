//! Both users decide, and only then tokens are sent: two devices over real
//! QUIC on loopback, or one device and a hand-driven other end that sees
//! every frame.

mod support;

use std::future::{pending, ready};
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{MeshConn, MeshIrohError, MeshTransport as _};
use entangle_pairing::confirm::CONFIRM_TIMEOUT;
use entangle_pairing::grant;
use entangle_pairing::mesh::{dial_and_pair, IrohPeer, PairingMeshError};
use entangle_pairing::net::{
    AbortReason, ConnectionKeys, Dialer, PairingNetError, PairingWire, PAIRING_PROTOCOL_VERSION,
};
use entangle_pairing::{ConfirmError, PairingCode, PairingError, PendingPairing};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;

use support::{
    accepted_pair, complete, confirm, deadline, dialable, listener, say_yes, transport,
    verified_pair, Side,
};

const TTL: Duration = Duration::from_secs(60);

/// One user says no while the other has not answered, and each device shuts
/// down as soon as its own call returns.
async fn one_side_rejects(no: Side<PendingPairing>, open: Side<PendingPairing>, name: &str) {
    let rejecting = async {
        let result = confirm(no.pairing, ready(false)).await;
        no.endpoint.shutdown().await;
        result
    };
    let waiting = async {
        let result = confirm(open.pairing, pending()).await;
        open.endpoint.shutdown().await;
        result
    };
    let (rejected, told) =
        deadline("the rejection", async { tokio::join!(rejecting, waiting) }).await;
    assert!(
        matches!(rejected, Err(ConfirmError::DeclinedHere)),
        "{rejected:?}"
    );
    assert!(
        matches!(&told, Err(ConfirmError::Rejected(who)) if who == name),
        "{told:?}"
    );
}

/// Repeated, because a rejection that is sent but lost when the endpoint
/// closes would only sometimes be missed.
#[tokio::test(flavor = "multi_thread")]
async fn the_host_can_reject() {
    for _ in 0..20 {
        let (host, dialer) = verified_pair().await;
        one_side_rejects(host, dialer, "studio").await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_dialer_can_reject() {
    for _ in 0..20 {
        let (host, dialer) = verified_pair().await;
        one_side_rejects(dialer, host, "laptop").await;
    }
}

/// A no counts after a yes of the other side too.
#[tokio::test]
async fn a_yes_does_not_override_the_other_sides_no() {
    let (host, dialer) = verified_pair().await;
    let late_no = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        false
    };
    let (h, d) = deadline("both answers", async {
        tokio::join!(say_yes(host.pairing), confirm(dialer.pairing, late_no))
    })
    .await;
    assert!(matches!(h, Err(ConfirmError::Rejected(_))), "{h:?}");
    assert!(matches!(d, Err(ConfirmError::DeclinedHere)), "{d:?}");
}

/// Hold a frame against the rule that nothing derived from a token travels
/// before both users agreed.
fn without_token(frame: &[u8]) -> PairingWire {
    let text = String::from_utf8_lossy(frame);
    assert!(!text.contains("token"), "{text}");
    PairingWire::decode(frame).unwrap()
}

/// Prove the code to `peer` by hand, as `dial_and_pair` does, looking at
/// every frame of the host.
async fn dial_by_hand(conn: &MeshConn, identity: &IdentityKeyPair, code: PairingCode) {
    let dialer = Dialer::new(identity, "laptop", code);
    let hello = dialer.hello().encode().unwrap();
    let PairingWire::Offer(offer) = without_token(&conn.request(&hello).await.unwrap()) else {
        panic!("expected an offer");
    };
    let keys = ConnectionKeys {
        host: conn.remote_public_key(),
        dialer: *identity.public().as_bytes(),
    };
    let accept = PairingWire::Accept(dialer.accept_for(&keys, &offer).unwrap());
    let sent = accept.encode().unwrap();
    without_token(&sent);
    let answer = without_token(&conn.request(&sent).await.unwrap());
    assert!(matches!(answer, PairingWire::Finalize(_)), "{answer:?}");
}

#[tokio::test]
async fn no_frame_carries_a_token_before_both_accepted() {
    let host = listener(TTL, 5).await;
    let id = IdentityKeyPair::generate();
    let own_id = PeerId::from_public_key_bytes(id.public().as_bytes());
    let endpoint = transport(&id).await;
    let conn = deadline("connect", endpoint.connect(&dialable(&host)))
        .await
        .unwrap();
    let host_key = conn.remote_public_key();
    deadline("the proof", dial_by_hand(&conn, &id, host.code())).await;
    let mut stream = conn.open_stream().await.unwrap();
    stream
        .send(&PairingWire::Verified.encode().unwrap())
        .await
        .unwrap();

    let pairing = deadline("wait", host.wait()).await.unwrap();
    let agreed = tokio::spawn(say_yes(pairing));
    let frame = deadline("the host's answer", stream.recv())
        .await
        .unwrap()
        .unwrap();
    let decision = without_token(&frame);
    assert!(
        matches!(decision, PairingWire::Decision { accept: true }),
        "{decision:?}"
    );
    // The host said yes, this side did not: nothing more may come.
    let more = tokio::time::timeout(Duration::from_secs(1), stream.recv()).await;
    assert!(more.is_err(), "{more:?}");

    let yes = PairingWire::Decision { accept: true }.encode().unwrap();
    stream.send(&yes).await.unwrap();
    let mut accepted = deadline("two answers", agreed).await.unwrap().unwrap();
    // The host's token comes from its caller, which makes it now.
    let token = b"not checked by the sender";
    let exchange = tokio::spawn(async move { accepted.exchange(token, None).await });
    let frame = deadline("the grant", stream.recv()).await.unwrap().unwrap();
    let grant = PairingWire::decode(&frame).unwrap();
    assert!(
        matches!(&grant, PairingWire::Grant { capability_token_hex, address: None }
            if *capability_token_hex == hex::encode(token)),
        "{grant:?}"
    );
    // A token that the host's identity did not get from this device.
    let foreign = grant::issue(&IdentityKeyPair::generate(), own_id).unwrap();
    let bad = PairingWire::Grant {
        capability_token_hex: grant::to_hex(&foreign),
        address: None,
    };
    stream.send(&bad.encode().unwrap()).await.unwrap();
    let refused = deadline("the check", exchange).await.unwrap();
    assert!(matches!(refused, Err(ConfirmError::Lost(_))), "{refused:?}");
    assert_ne!(host_key, *id.public().as_bytes());
    host.shutdown().await;
}

#[tokio::test]
async fn a_grant_for_another_device_is_refused() {
    let (mut host, mut dialer) = accepted_pair().await;
    let third = PeerId::from_public_key_bytes(IdentityKeyPair::generate().public().as_bytes());
    let for_another = grant::issue(&host.identity, third).unwrap();
    let good = grant::issue(&dialer.identity, dialer.pairing.peer().peer_id).unwrap();
    let (h, d) = deadline("the exchange", async {
        tokio::join!(
            host.pairing.exchange(&for_another.bytes, None),
            dialer.pairing.exchange(&good.bytes, None)
        )
    })
    .await;
    assert_eq!(h.expect("the good token").token, good.bytes);
    let err = d.expect_err("a token for another device").to_string();
    assert!(
        err.contains("ENTANGLE-E0710") && err.contains("token"),
        "{err}"
    );
}

/// Each device learns where the other can be reached, if that is an address
/// of the other's own key.
#[tokio::test]
async fn an_address_with_a_relay_reaches_the_other_device() {
    let (mut host, mut dialer) = accepted_pair().await;
    let address = |side: &IdentityKeyPair| {
        format!(
            "{}@192.0.2.1:41641?relay=https://relay.example/",
            hex::encode(side.public().as_bytes())
        )
    };
    let own = address(&host.identity);
    let of_another = address(&IdentityKeyPair::generate());
    let from_host = grant::issue(&host.identity, host.pairing.peer().peer_id).unwrap();
    let from_dialer = grant::issue(&dialer.identity, dialer.pairing.peer().peer_id).unwrap();
    let (h, d) = deadline("the exchange", async {
        tokio::join!(
            host.pairing.exchange(&from_host.bytes, Some(own.clone())),
            dialer
                .pairing
                .exchange(&from_dialer.bytes, Some(of_another))
        )
    })
    .await;
    assert_eq!(d.unwrap().address, Some(own));
    assert_eq!(h.unwrap().address, None, "not the dialer's key");
}

// ── Versions ─────────────────────────────────────────────────────────────

/// A dialer of version 1, frame by frame as it was. The host names its own
/// version, counts no attempt and keeps waiting.
#[tokio::test]
async fn a_version_1_dialer_is_refused_with_the_version() {
    let host = listener(TTL, 5).await;
    let id = IdentityKeyPair::generate();
    let old = transport(&id).await;
    let conn = old.connect(&dialable(&host)).await.unwrap();
    let hello = br#"{"msg":"hello","version":1}"#;
    let reply = deadline("the refusal", conn.request(hello)).await.unwrap();
    let reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(
        reply,
        serde_json::json!({
            "msg": "rejected",
            "reason": "malformed",
            "version": PAIRING_PROTOCOL_VERSION,
        })
    );
    conn.close();
    assert_eq!(host.session().attempts(), 0);

    let new_id = IdentityKeyPair::generate();
    let new = transport(&new_id).await;
    let paired = deadline(
        "a dialer of this version",
        dial_and_pair(&new, &dialable(&host), &new_id, "laptop", host.code()),
    )
    .await;
    assert!(paired.is_ok(), "{paired:?}");
    host.shutdown().await;
}

/// A host of version 1 does not name its version. One of a later version
/// does.
#[tokio::test]
async fn a_host_of_another_version_gives_e0707() {
    for (reply, shown) in [
        (r#"{"msg":"rejected","reason":"malformed"}"#, "an older one"),
        (
            r#"{"msg":"rejected","reason":"malformed","version":9}"#,
            "9;",
        ),
    ] {
        let server = transport(&IdentityKeyPair::generate()).await;
        tokio::spawn(entangle_mesh_iroh::serve(
            Arc::clone(&server),
            move |_peer, _request| async move { reply.as_bytes().to_vec() },
        ));
        let peer = IrohPeer::new(server.local_public_key(), server.local_addrs()[0]);
        let id = IdentityKeyPair::generate();
        let dialer = transport(&id).await;
        let err = deadline(
            "the dial",
            dial_and_pair(&dialer, &peer, &id, "laptop", PairingCode::generate()),
        )
        .await
        .expect_err("another version");
        assert!(
            matches!(err, PairingMeshError::Confirm(ConfirmError::Version { .. })),
            "{err:?}"
        );
        let text = err.to_string();
        assert!(
            text.contains("ENTANGLE-E0707") && text.contains(shown),
            "{text}"
        );
    }
}

// ── Failures ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn losing_the_connection_while_confirming_gives_e0710() {
    let (host, dialer) = verified_pair().await;
    let gone = async {
        drop(dialer.pairing);
        dialer.endpoint.shutdown().await;
    };
    let (result, ()) = deadline("the loss", async {
        tokio::join!(confirm(host.pairing, pending()), gone)
    })
    .await;
    let err = result.expect_err("the other device is gone").to_string();
    assert!(err.contains("ENTANGLE-E0710"), "{err}");
}

/// Whichever device runs out of time first, both say the same.
#[tokio::test]
async fn no_answer_gives_e0709_on_both_devices() {
    let short = Duration::from_secs(1);
    for host_is_first in [true, false] {
        let (host, dialer) = verified_pair().await;
        let (h, d) = if host_is_first {
            (short, CONFIRM_TIMEOUT)
        } else {
            (CONFIRM_TIMEOUT, short)
        };
        // The host's user said yes, the dialer's never answers.
        let (h, d) = deadline("the time limit", async {
            tokio::join!(
                host.pairing.confirm(ready(true), pending(), h),
                dialer.pairing.confirm(pending(), pending(), d)
            )
        })
        .await;
        assert!(matches!(h, Err(ConfirmError::TimedOut)), "{h:?}");
        assert!(matches!(d, Err(ConfirmError::TimedOut)), "{d:?}");
    }
}

#[tokio::test]
async fn stopping_one_device_ends_the_question_on_the_other() {
    let (host, dialer) = verified_pair().await;
    let (h, d) = deadline("the stop", async {
        tokio::join!(
            confirm(host.pairing, pending()),
            dialer
                .pairing
                .confirm(ready(true), ready(()), CONFIRM_TIMEOUT)
        )
    })
    .await;
    assert!(matches!(d, Err(ConfirmError::CancelledHere)), "{d:?}");
    let err = h.expect_err("stopped there").to_string();
    assert!(
        err.contains("ENTANGLE-E0710") && err.contains("stopped"),
        "{err}"
    );
}

/// The host stores first, so when it cannot, the dialer has not stored yet.
#[tokio::test]
async fn a_host_that_cannot_store_leaves_the_dialer_empty() {
    let (mut host, dialer) = accepted_pair().await;
    let token = grant::issue(&host.identity, host.pairing.peer().peer_id).unwrap();
    let failing = async {
        host.pairing.exchange(&token.bytes, None).await.unwrap();
        host.pairing.before_store().await.unwrap();
        host.pairing.give_up(AbortReason::Failed).await;
    };
    let ((), d) = deadline("the failure", async {
        tokio::join!(failing, complete(dialer))
    })
    .await;
    // `complete` stores after `before_store`, which fails here.
    assert!(matches!(d, Err(ConfirmError::Lost(_))), "{d:?}");
}

#[tokio::test]
async fn a_dialer_that_cannot_store_gives_e0712_on_the_host() {
    let (host, mut dialer) = accepted_pair().await;
    let token = grant::issue(&dialer.identity, dialer.pairing.peer().peer_id).unwrap();
    let failing = async {
        dialer.pairing.exchange(&token.bytes, None).await.unwrap();
        dialer.pairing.before_store().await.unwrap();
        dialer.pairing.give_up(AbortReason::Failed).await;
    };
    let (h, ()) = deadline("the failure", async {
        tokio::join!(complete(host), failing)
    })
    .await;
    let err = h.expect_err("not stored there").to_string();
    assert!(
        err.contains("ENTANGLE-E0712") && err.contains("entangle peers remove"),
        "{err}"
    );
}

/// A frame that does not belong where it comes ends the pairing.
#[tokio::test]
async fn a_frame_out_of_place_ends_the_pairing() {
    let host = listener(TTL, 5).await;
    let id = IdentityKeyPair::generate();
    let endpoint = transport(&id).await;
    let conn = endpoint.connect(&dialable(&host)).await.unwrap();
    deadline("the proof", dial_by_hand(&conn, &id, host.code())).await;
    let mut stream = conn.open_stream().await.unwrap();
    for wire in [PairingWire::Verified, PairingWire::Stored] {
        stream.send(&wire.encode().unwrap()).await.unwrap();
    }
    let pairing = deadline("wait", host.wait()).await.unwrap();
    let (result, answer) = deadline("the end", async {
        tokio::join!(say_yes(pairing), async {
            let frame = stream.recv().await;
            conn.close();
            frame
        })
    })
    .await;
    let err = result.expect_err("'stored' is no answer").to_string();
    assert!(
        err.contains("ENTANGLE-E0710") && err.contains("'stored'"),
        "{err}"
    );
    let told = PairingWire::decode(&answer.unwrap().unwrap()).unwrap();
    assert!(
        matches!(
            told,
            PairingWire::Abort {
                reason: AbortReason::Failed
            }
        ),
        "{told:?}"
    );
    host.shutdown().await;
}

// ── Text of the other device ─────────────────────────────────────────────

/// A message whose name clears the screen and writes to the clipboard of a
/// terminal that prints it.
const HOSTILE_FRAME: &[u8] =
    br#"{"msg":"\u001b[2J\u001b[H\u001b]52;c;ZXZpbA==\u0007 added to peers.toml"}"#;

/// Nothing of the frame is in `error`, which its device prints to a terminal.
fn assert_harmless(error: impl std::fmt::Display) {
    let text = error.to_string();
    assert!(text.contains("does not understand"), "{text:?}");
    assert!(!text.contains(char::is_control), "{text:?}");
    assert!(!text.contains("added to"), "{text:?}");
}

/// A frame that cannot be decoded, while the user of the other device is being
/// asked about the fingerprints.
#[tokio::test]
async fn an_unknown_message_is_not_repeated_while_the_user_is_asked() {
    let host = listener(TTL, 5).await;
    let id = IdentityKeyPair::generate();
    let endpoint = transport(&id).await;
    let conn = endpoint.connect(&dialable(&host)).await.unwrap();
    deadline("the proof", dial_by_hand(&conn, &id, host.code())).await;
    let mut stream = conn.open_stream().await.unwrap();
    let verified = PairingWire::Verified.encode().unwrap();
    for frame in [&verified, HOSTILE_FRAME] {
        stream.send(frame).await.unwrap();
    }
    let pairing = deadline("wait", host.wait()).await.unwrap();
    let ended = deadline("the end", confirm(pairing, pending())).await;
    assert_harmless(ended.expect_err("no answer"));
    host.shutdown().await;
}

/// The same for the device that enters the code, before anything is proved.
#[tokio::test]
async fn an_unknown_answer_is_not_repeated_to_the_dialer() {
    let server = transport(&IdentityKeyPair::generate()).await;
    tokio::spawn(entangle_mesh_iroh::serve(
        Arc::clone(&server),
        |_peer, _request| async { HOSTILE_FRAME.to_vec() },
    ));
    let peer = IrohPeer::new(server.local_public_key(), server.local_addrs()[0]);
    let id = IdentityKeyPair::generate();
    let dialer = transport(&id).await;
    let code = PairingCode::generate();
    let dial = dial_and_pair(&dialer, &peer, &id, "laptop", code);
    let refused = deadline("the dial", dial).await;
    assert_harmless(refused.expect_err("no offer"));
}

/// Text of the other device inside an error is shown without control
/// characters and not at any length, wherever it came from.
#[test]
fn errors_show_foreign_text_cleaned_and_cut() {
    let foreign = || format!("bye\u{1b}[2J\u{202e}\n{}", "x".repeat(5000));
    let errors = [
        ConfirmError::Lost(foreign()).to_string(),
        PairingNetError::Protocol(foreign()).to_string(),
        PairingNetError::Identity(foreign()).to_string(),
        PairingError::Grant(foreign()).to_string(),
        PairingMeshError::from(MeshIrohError::Stream(foreign())).to_string(),
    ];
    for text in errors {
        assert!(text.contains("bye[2Jx"), "{text:?}");
        assert!(!text.contains(char::is_control), "{text:?}");
        assert!(text.chars().count() < 1000, "{}", text.len());
    }
}
