//! Property test of the invariant in spec §6.4: a bridge cap is accepted
//! exactly when `|attenuation_facts ∩ {dest_pin, rate_limit, total_bytes_cap,
//! ttl_le_3600s, bridge_marker}| == 5`.

use std::sync::OnceLock;

use biscuit_auth::PrivateKey;
use entangle_biscuits::{
    attenuate_biscuit, mint, verify_bridge_cap, BridgeVerifyContext, Claim, ClaimSet,
    BRIDGE_RATE_LIMIT_MAX_BPS, BRIDGE_TOTAL_BYTES_MAX, BRIDGE_TTL_MAX_SECS,
};
use entangle_types::peer_id::PeerId;
use proptest::prelude::*;

const NOW: i64 = 1_735_689_600;
const CAP: &str = "mesh.relay";

fn peer(seed: u8) -> PeerId {
    PeerId::from_public_key_bytes(&[seed; 32])
}

fn root() -> &'static PrivateKey {
    static ROOT: OnceLock<PrivateKey> = OnceLock::new();
    ROOT.get_or_init(PrivateKey::new)
}

/// A number that is as often inside the limit as outside, with the values next
/// to the limit frequent.
fn around(max: u64) -> impl Strategy<Value = u64> {
    prop_oneof![0..=max, (max - 2)..=(max + 2), max..=(i64::MAX as u64)]
}

/// One of the five facts, and whether the invariant counts it.
fn fact(which: usize) -> BoxedStrategy<(Claim, bool)> {
    match which {
        0 => (0u8..4)
            .prop_map(|d| (Claim::DestPin { peer_id: peer(d) }, d == 1))
            .boxed(),
        1 => around(BRIDGE_RATE_LIMIT_MAX_BPS)
            .prop_map(|bps| {
                (
                    Claim::RateLimitBps { bps },
                    bps <= BRIDGE_RATE_LIMIT_MAX_BPS,
                )
            })
            .boxed(),
        2 => around(BRIDGE_TOTAL_BYTES_MAX)
            .prop_map(|bytes| {
                (
                    Claim::TotalBytesCap { bytes },
                    bytes <= BRIDGE_TOTAL_BYTES_MAX,
                )
            })
            .boxed(),
        3 => prop_oneof![
            1..=BRIDGE_TTL_MAX_SECS,
            -2..=2i64,
            (BRIDGE_TTL_MAX_SECS - 2)..=(BRIDGE_TTL_MAX_SECS + 2),
            any::<i64>().prop_map(|t| t.saturating_sub(NOW)),
        ]
        .prop_map(|ttl| {
            (
                Claim::Expires {
                    unix_secs: NOW + ttl,
                },
                (1..=BRIDGE_TTL_MAX_SECS).contains(&ttl),
            )
        })
        .boxed(),
        _ => Just((Claim::BridgeMarker, true)).boxed(),
    }
}

/// Where a fact stands: in the attenuation block (most often), nowhere, or in
/// the authority block, where it is not an attenuation.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Place {
    Attenuation,
    Nowhere,
    Authority,
}

fn place() -> impl Strategy<Value = Place> {
    prop_oneof![
        12 => Just(Place::Attenuation),
        1 => Just(Place::Nowhere),
        1 => Just(Place::Authority),
    ]
}

fn facts() -> impl Strategy<Value = Vec<(Claim, bool, Place)>> {
    let one = |i| (fact(i), place()).prop_map(|((c, ok), p)| (c, ok, p));
    (one(0), one(1), one(2), one(3), one(4)).prop_map(|(a, b, c, d, e)| vec![a, b, c, d, e])
}

fn accepted(facts: &[(Claim, bool, Place)]) -> bool {
    let at = |place| {
        facts
            .iter()
            .filter(move |(_, _, p)| *p == place)
            .map(|(c, _, _)| c.clone())
    };
    let base = mint(
        root(),
        &ClaimSet::new()
            .issued_to(peer(0xAA))
            .capability(CAP)
            .extend(at(Place::Authority)),
    )
    .unwrap();
    let block = ClaimSet::new().extend(at(Place::Attenuation));
    let token = attenuate_biscuit(&base, &root().public(), &block).unwrap();
    verify_bridge_cap(
        &token,
        &root().public(),
        &BridgeVerifyContext {
            now_unix_secs: NOW,
            bridge_peer_id: peer(0xAA),
            expected_destination: peer(1),
            require_capability: CAP.into(),
        },
    )
    .is_ok()
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 1_000,
        // The failure-persistence file would be written next to the sources.
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn accepted_exactly_when_all_five_attenuations_hold(facts in facts().prop_shuffle()) {
        let holding = facts
            .iter()
            .filter(|(_, ok, place)| *ok && *place == Place::Attenuation)
            .count();
        prop_assert_eq!(accepted(&facts), holding == 5, "{:?}", facts);
    }
}

/// Every one of the 32 subsets of five valid facts: only the full one passes.
#[test]
fn only_the_full_set_of_valid_facts_is_accepted() {
    let valid = [
        Claim::DestPin { peer_id: peer(1) },
        Claim::RateLimitBps { bps: 1 },
        Claim::TotalBytesCap { bytes: 1 },
        Claim::Expires { unix_secs: NOW + 1 },
        Claim::BridgeMarker,
    ];
    for subset in 0u32..32 {
        let facts: Vec<_> = valid
            .iter()
            .enumerate()
            .map(|(i, claim)| {
                let place = if subset & (1 << i) != 0 {
                    Place::Attenuation
                } else {
                    Place::Nowhere
                };
                (claim.clone(), true, place)
            })
            .collect();
        assert_eq!(accepted(&facts), subset == 31, "subset {subset:05b}");
    }
}
