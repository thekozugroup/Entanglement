//! The receiving end of a relay: origin, bridge, destination, revocation, and
//! the byte limits per token (spec §6.4).

use std::sync::Arc;
use std::time::{Duration, Instant};

use biscuit_auth::PublicKey;
use entangle_biscuits::{
    attenuate_biscuit, make_bridge_attenuation, mint,
    templates::{root_keypair, root_public_key, RevocationList, StaticRevocations},
    BridgeError, BridgeMeter, BridgeReceiver, ClaimSet, RelaySession, MESH_RELAY,
};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
use proptest::prelude::*;

const NOW: i64 = 1_735_689_600;

fn key(id: &IdentityKeyPair) -> [u8; 32] {
    *id.public().as_bytes()
}

fn peer(id: &IdentityKeyPair) -> PeerId {
    PeerId::from_public_key_bytes(&key(id))
}

/// Endpoint A (origin), the bridge, and endpoint B (this node).
struct Net {
    a: IdentityKeyPair,
    bridge: IdentityKeyPair,
    b: IdentityKeyPair,
    revocations: StaticRevocations,
    receiver: BridgeReceiver,
}

impl Net {
    fn new() -> Self {
        let b = IdentityKeyPair::generate();
        let revocations = StaticRevocations::new();
        Self {
            a: IdentityKeyPair::generate(),
            bridge: IdentityKeyPair::generate(),
            receiver: BridgeReceiver::new(&key(&b), Arc::new(revocations.clone())),
            b,
            revocations,
        }
    }

    fn root(&self) -> PublicKey {
        root_public_key(&key(&self.a)).unwrap()
    }

    /// A cap from A to the bridge for `dest`.
    fn cap(&self, dest: PeerId, rate: u64, total: u64, expires: i64) -> Vec<u8> {
        let grant = ClaimSet::new()
            .issued_to(peer(&self.bridge))
            .capability(MESH_RELAY);
        let base = mint(&root_keypair(&self.a).unwrap(), &grant).unwrap();
        let five = make_bridge_attenuation(dest, rate, total, expires);
        attenuate_biscuit(&base, &self.root(), &five).unwrap()
    }

    /// A second receiver on B with other limits.
    fn limited(&self, max_caps: usize, per_origin: usize) -> BridgeReceiver {
        BridgeReceiver::new(&key(&self.b), Arc::new(self.revocations.clone()))
            .with_limits(max_caps, per_origin)
    }

    fn verify(&self, token: &[u8]) -> Result<RelaySession, BridgeError> {
        self.receiver.verify_at(
            token,
            &key(&self.a),
            peer(&self.bridge),
            NOW,
            Instant::now(),
        )
    }
}

#[test]
fn receiver_checks_origin_bridge_and_destination() {
    let net = Net::new();
    let token = net.cap(peer(&net.b), 1_000, 10_000, NOW + 600);
    let session = net.verify(&token).expect("the right three parties");
    assert_eq!(session.facts().dest_pin, peer(&net.b));
    assert_eq!(session.facts().bridge, peer(&net.bridge));

    // Another origin: the signature does not verify under its key.
    let other = IdentityKeyPair::generate();
    let err = net
        .receiver
        .verify_at(&token, &key(&other), peer(&net.bridge), NOW, Instant::now())
        .unwrap_err();
    assert!(err.to_string().contains("ENTANGLE-E0410"), "{err}");

    // Another bridge carries the token.
    let err = net
        .receiver
        .verify_at(&token, &key(&net.a), peer(&other), NOW, Instant::now())
        .unwrap_err();
    assert!(matches!(err, BridgeError::WrongBridge { .. }), "{err}");

    // Pinned to another node than this one.
    let err = net
        .verify(&net.cap(peer(&other), 1_000, 10_000, NOW + 600))
        .unwrap_err();
    assert!(matches!(err, BridgeError::DestPinMismatch { .. }), "{err}");
}

/// A bridge cap for something else than `mesh.relay` does not allow a relay.
#[test]
fn receiver_requires_the_relay_capability() {
    let net = Net::new();
    let grant = ClaimSet::new()
        .issued_to(peer(&net.bridge))
        .capability("compute.gpu");
    let base = mint(&root_keypair(&net.a).unwrap(), &grant).unwrap();
    let five = make_bridge_attenuation(peer(&net.b), 1, 1, NOW + 60);
    let token = attenuate_biscuit(&base, &net.root(), &five).unwrap();
    let err = net.verify(&token).unwrap_err();
    assert!(err.to_string().contains("ENTANGLE-E0412"), "{err}");
}

#[test]
fn revoked_cap_is_refused() {
    let net = Net::new();
    let token = net.cap(peer(&net.b), 1_000, 10_000, NOW + 600);
    let ids = net.verify(&token).unwrap().facts().revocation_ids.clone();
    assert_eq!(ids.len(), 2);
    // Revoking the authority block revokes every attenuation of it.
    net.revocations.revoke([ids[0].clone()]);
    let err = net.verify(&token).unwrap_err();
    assert!(matches!(err, BridgeError::Revoked), "{err}");
    assert!(err.to_string().starts_with("ENTANGLE-E0134"), "{err}");
}

#[test]
fn unreadable_revocation_set_refuses_every_cap() {
    #[derive(Debug)]
    struct Broken;
    impl RevocationList for Broken {
        fn any_revoked(&self, _: &[Vec<u8>]) -> Result<bool, String> {
            Err("disk error".into())
        }
    }
    let net = Net::new();
    let receiver = BridgeReceiver::new(&key(&net.b), Arc::new(Broken));
    let token = net.cap(peer(&net.b), 1_000, 10_000, NOW + 600);
    let err = receiver
        .verify_at(&token, &key(&net.a), peer(&net.bridge), NOW, Instant::now())
        .unwrap_err();
    assert!(err.to_string().starts_with("ENTANGLE-E0135"), "{err}");
}

/// The lifetime cap belongs to the token: a second session, and a copy that
/// the bridge attenuated with an earlier expiry, continue the same count, also
/// after the copy has expired.
#[test]
fn bytes_are_counted_per_token() {
    let net = Net::new();
    let at = Instant::now();
    let token = net.cap(peer(&net.b), 1_000, 1_000, NOW + 600);
    let shorter =
        attenuate_biscuit(&token, &net.root(), &ClaimSet::new().expires(NOW + 5)).unwrap();

    let first = net.verify(&shorter).unwrap();
    assert_eq!(first.facts().expires, NOW + 5);
    first.accept_frame_at(600, NOW, at).unwrap();
    let second = net.verify(&token).unwrap();
    let later = at + Duration::from_secs(10);
    let err = second.accept_frame_at(401, NOW, later).unwrap_err();
    assert!(
        matches!(
            err,
            BridgeError::BridgeBudgetExhausted {
                cap: 1_000,
                used: 600,
                requested: 401
            }
        ),
        "{err}"
    );

    // Another token of the same endpoint has its own count, and taking it up
    // at NOW + 6 does not make the receiver forget the first one.
    let other = net.cap(peer(&net.b), 1_000, 1_000, NOW + 600);
    let verify_later = |t: &[u8]| {
        net.receiver
            .verify_at(t, &key(&net.a), peer(&net.bridge), NOW + 6, later)
    };
    verify_later(&other)
        .unwrap()
        .accept_frame_at(1_000, NOW + 6, later)
        .unwrap();
    let third = verify_later(&token).unwrap();
    assert_eq!(third.meter().budget().used(), 600);
    third.accept_frame_at(400, NOW + 6, later).unwrap();
    let much_later = later + Duration::from_secs(10);
    let err = third.accept_frame_at(1, NOW + 6, much_later).unwrap_err();
    assert!(err.to_string().starts_with("ENTANGLE-E0425"), "{err}");
}

#[test]
fn frames_over_the_rate_limit_are_refused() {
    let net = Net::new();
    let session = net
        .verify(&net.cap(peer(&net.b), 1_000, 100_000, NOW + 600))
        .unwrap();
    let at = Instant::now();
    session.accept_frame_at(1_000, NOW, at).unwrap();
    let err = session
        .accept_frame_at(1, NOW, at + Duration::from_millis(999))
        .unwrap_err();
    assert!(
        matches!(
            err,
            BridgeError::RateExceeded {
                limit: 1_000,
                recent: 1_000,
                requested: 1
            }
        ),
        "{err}"
    );
    assert!(err.to_string().starts_with("ENTANGLE-E0133"), "{err}");
    assert_eq!(session.meter().budget().used(), 1_000, "nothing consumed");

    // Within 1.02 s the first frame has left the window.
    let next = at + Duration::from_millis(1_020);
    session.accept_frame_at(1_000, NOW, next).unwrap();
    // A frame above the limit never passes.
    let quiet = at + Duration::from_secs(60);
    assert!(session.accept_frame_at(1_001, NOW, quiet).is_err());
}

#[test]
fn a_session_ends_with_its_token() {
    let net = Net::new();
    let at = Instant::now();
    let session = net
        .verify(&net.cap(peer(&net.b), 1_000, 1_000, NOW + 600))
        .unwrap();
    session.accept_frame_at(1, NOW + 599, at).unwrap();
    let err = session.accept_frame_at(1, NOW + 600, at).unwrap_err();
    assert!(err.to_string().contains("ENTANGLE-E0412"), "{err}");
}

/// A cap that cannot be counted is refused; an expired one makes room.
#[test]
fn table_of_counted_caps_is_bounded() {
    let net = Net::new();
    let at = Instant::now();
    for (max, per_origin) in [(1, 10), (10, 1)] {
        let r = net.limited(max, per_origin);
        let verify = |t: &[u8], secs: u32| {
            let at = at + Duration::from_secs(secs.into());
            let now = NOW + i64::from(secs);
            r.verify_at(t, &key(&net.a), peer(&net.bridge), now, at)
        };
        let first = net.cap(peer(&net.b), 1, 1, NOW + 60);
        let second = net.cap(peer(&net.b), 1, 1, NOW + 600);
        verify(&first, 0).unwrap();
        verify(&first, 0).expect("the same cap needs no second entry");
        let err = verify(&second, 0).unwrap_err();
        assert!(err.to_string().starts_with("ENTANGLE-E0136"), "{err}");
        verify(&second, 60).expect("the first cap has expired");
    }
}

/// One endpoint that has used up its places does not take those of another.
#[test]
fn places_are_limited_per_origin() {
    let mut net = Net::new();
    let r = net.limited(10, 1);
    let verify = |token: &[u8], origin: &[u8; 32], bridge| {
        r.verify_at(token, origin, bridge, NOW, Instant::now())
    };
    let (b, bridge) = (peer(&net.b), peer(&net.bridge));
    let a_key = key(&net.a);
    verify(&net.cap(b, 1, 1, NOW + 60), &a_key, bridge).unwrap();
    let over = net.cap(b, 1, 1, NOW + 60);
    let err = verify(&over, &a_key, bridge).unwrap_err();
    assert!(err.to_string().starts_with("ENTANGLE-E0136"), "{err}");

    net.a = IdentityKeyPair::generate();
    let other = net.cap(b, 1, 1, NOW + 60);
    verify(&other, &key(&net.a), bridge).expect("another origin has its own place");
    verify(&over, &a_key, bridge).expect_err("the first origin is still at its limit");
}

/// The wall clock jumps two hours ahead, another cap is verified meanwhile,
/// and the clock is corrected: the bytes counted before still count.
#[test]
fn a_wall_clock_jump_does_not_reset_a_byte_count() {
    let net = Net::new();
    let at = Instant::now();
    let verify = |t: &[u8], now, at| {
        net.receiver
            .verify_at(t, &key(&net.a), peer(&net.bridge), now, at)
    };
    let token = net.cap(peer(&net.b), 1_000, 1_000, NOW + 600);
    verify(&token, NOW, at)
        .unwrap()
        .accept_frame_at(700, NOW, at)
        .unwrap();

    let ahead = NOW + 7_200;
    let other = net.cap(peer(&net.b), 1_000, 1_000, ahead + 600);
    verify(&token, ahead, at).expect_err("expired by the wrong clock");
    verify(&other, ahead, at).unwrap();

    let later = at + Duration::from_secs(5);
    let session = verify(&token, NOW + 5, later).unwrap();
    assert_eq!(session.meter().budget().used(), 700);
}

/// A cap first seen while the wall clock was ahead lives longer than it seemed.
/// Verifying it with the corrected clock keeps its count for that long.
#[test]
fn a_byte_count_is_kept_for_the_corrected_lifetime() {
    let net = Net::new();
    let at = Instant::now();
    let verify = |t: &[u8], now, at| {
        net.receiver
            .verify_at(t, &key(&net.a), peer(&net.bridge), now, at)
    };
    let token = net.cap(peer(&net.b), 1_000, 1_000, NOW + 600);
    verify(&token, NOW + 590, at)
        .unwrap()
        .accept_frame_at(700, NOW + 590, at)
        .unwrap();
    verify(&token, NOW, at).unwrap();

    // 100 s later the clock jumps ahead once more.
    let at = at + Duration::from_secs(100);
    let ahead = NOW + 7_200;
    let other = net.cap(peer(&net.b), 1_000, 1_000, ahead + 600);
    verify(&other, ahead, at).unwrap();
    let session = verify(&token, NOW + 100, at).unwrap();
    assert_eq!(session.meter().budget().used(), 700);
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 2_000,
        // The failure-persistence file would be written next to the sources.
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    /// Whatever arrives when: no second holds more than the rate limit, the
    /// total never passes the lifetime cap, and only accepted bytes count.
    #[test]
    fn meter_never_exceeds_either_limit(
        rate in 1u64..500,
        total in 0u64..3_000,
        frames in prop::collection::vec((0u64..300, 0u64..700), 1..60),
    ) {
        let start = Instant::now();
        let meter = BridgeMeter::new(rate, total);
        let mut clock = 0;
        let mut accepted: Vec<(u64, u64)> = Vec::new();
        for (gap_ms, bytes) in frames {
            clock += gap_ms;
            if meter.try_relay(bytes, start + Duration::from_millis(clock)).is_ok() {
                accepted.push((clock, bytes));
            }
        }
        let sum: u64 = accepted.iter().map(|(_, b)| b).sum();
        prop_assert_eq!(sum, meter.budget().used());
        prop_assert!(sum <= total);
        for &(end, _) in &accepted {
            let window: u64 = accepted
                .iter()
                .filter(|(t, _)| *t <= end && end - t < 1_000)
                .map(|(_, b)| b)
                .sum();
            prop_assert!(window <= rate, "{window} bytes in the second up to {end} ms");
        }
    }
}
