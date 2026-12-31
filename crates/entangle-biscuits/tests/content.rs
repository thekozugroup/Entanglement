//! The verifiers refuse what they do not understand and evaluate the checks
//! they can (spec §6.4, §6.6). Every case runs through the plain verifier and
//! the bridge verifier.

use biscuit_auth::{
    builder::{
        Algorithm, Binary, BlockBuilder, Check, CheckKind, Expression, Fact, Op, Predicate, Rule,
        Scope, Term, Unary,
    },
    datalog::SymbolTable,
    Biscuit, PrivateKey,
};
use entangle_biscuits::{
    attenuate_biscuit, make_bridge_attenuation, mint, parse, templates::MAX_TOKEN_BYTES, verify,
    verify_bridge_cap, BridgeVerifyContext, ClaimSet, VerifyContext,
};
use entangle_types::peer_id::PeerId;

const NOW: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z
const CAP: &str = "mesh.relay";

fn peer(seed: u8) -> PeerId {
    PeerId::from_public_key_bytes(&[seed; 32])
}

fn holder() -> PeerId {
    peer(0xAA)
}

fn base(kp: &PrivateKey) -> Vec<u8> {
    mint(kp, &ClaimSet::new().issued_to(holder()).capability(CAP)).unwrap()
}

/// Verify `token` as a direct grant.
fn plain(kp: &PrivateKey, token: &[u8]) -> Result<(), String> {
    let ctx = VerifyContext {
        now_unix_secs: NOW,
        local_peer_id: holder(),
    };
    parse(token, &kp.public())
        .and_then(|b| verify(&b, &ctx, CAP))
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Verify `token` as a bridge cap for destination `peer(1)`.
fn bridged(kp: &PrivateKey, token: &[u8]) -> Result<(), String> {
    let ctx = BridgeVerifyContext {
        now_unix_secs: NOW,
        bridge_peer_id: holder(),
        expected_destination: peer(1),
        require_capability: CAP.into(),
    };
    verify_bridge_cap(token, &kp.public(), &ctx)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn five() -> ClaimSet {
    make_bridge_attenuation(peer(1), 1_000, 10_000, NOW + 600)
}

fn append(kp: &PrivateKey, token: &[u8], block: BlockBuilder) -> Vec<u8> {
    let b = Biscuit::from(token, kp.public()).unwrap();
    b.append(block).unwrap().to_vec().unwrap()
}

/// The outcome of a plain grant and of a bridge cap that each got `block`
/// appended.
fn with_block(block: BlockBuilder) -> [Result<(), String>; 2] {
    let kp = PrivateKey::new();
    let grant = base(&kp);
    let cap = attenuate_biscuit(&grant, &kp.public(), &five()).unwrap();
    plain(&kp, &grant).expect("control: the grant verifies");
    bridged(&kp, &cap).expect("control: the bridge cap verifies");
    [
        plain(&kp, &append(&kp, &grant, block.clone())),
        bridged(&kp, &append(&kp, &cap, block)),
    ]
}

fn assert_refused(datalog: &str, code: &str) {
    let block = BlockBuilder::new().code(datalog).expect(datalog);
    for outcome in with_block(block) {
        let err = outcome.expect_err(datalog);
        assert!(err.contains(code), "{datalog}: expected {code}, got {err}");
    }
}

fn assert_accepted(datalog: &str) {
    let block = BlockBuilder::new().code(datalog).expect(datalog);
    for outcome in with_block(block) {
        outcome.expect(datalog);
    }
}

#[test]
fn unknown_content_is_refused() {
    for datalog in [
        "colour(\"red\");",
        "nonce(\"00\");",
        // A token cannot state the time its own checks are evaluated at.
        "time(1970-01-01T00:00:00Z);",
        "expires($t) <- time($t);",
        "check if time($t) trusting authority;",
        // Grants outside the authority block.
        "capability(\"compute.cpu\");",
        "peer(\"00000000000000000000000000000001\");",
    ] {
        assert_refused(datalog, "ENTANGLE-E0130");
    }
    for block in [
        BlockBuilder::new().scope(Scope::Previous),
        BlockBuilder::new().context("a note".into()),
    ] {
        for outcome in with_block(block) {
            let err = outcome.unwrap_err();
            assert!(err.contains("ENTANGLE-E0130"), "{err}");
        }
    }
}

#[test]
fn malformed_facts_are_refused() {
    for datalog in [
        "expires(\"1735690000\");",
        "expires(2025-01-01T01:00:00Z);",
        "expires(1735690000, 1);",
        "rate_limit_bps(\"1\");",
        "rate_limit_bps(-1);",
        "total_bytes_cap(-1);",
        "dest_pin(\"not a peer id\");",
        "dest_pin(1);",
        "bridge(false);",
        "bridge(\"true\");",
    ] {
        assert_refused(datalog, "ENTANGLE-E0413");
    }
}

/// A malformed `peer` fact must not turn a bound token into one that every
/// node accepts.
#[test]
fn malformed_grant_facts_are_refused() {
    let kp = PrivateKey::new();
    for datalog in [
        "peer(\"zz\"); capability(\"mesh.relay\");",
        "peer(1); capability(\"mesh.relay\");",
        "capability(1); capability(\"mesh.relay\");",
    ] {
        let token = Biscuit::builder()
            .code(datalog)
            .unwrap()
            .build(&kp)
            .unwrap();
        let err = plain(&kp, &token.to_vec().unwrap()).expect_err(datalog);
        assert!(err.contains("ENTANGLE-E0413"), "{datalog}: {err}");
    }
}

#[test]
fn a_second_value_in_one_block_is_refused() {
    assert_refused(
        "expires(1735690000); expires(1735690001);",
        "ENTANGLE-E0131",
    );
    assert_refused("rate_limit_bps(1); rate_limit_bps(2);", "ENTANGLE-E0131");
    let kp = PrivateKey::new();
    let two_holders = ClaimSet::new()
        .issued_to(peer(2))
        .issued_to(holder())
        .capability(CAP);
    let err = plain(&kp, &mint(&kp, &two_holders).unwrap()).unwrap_err();
    assert!(err.contains("ENTANGLE-E0131"), "{err}");
}

/// Five facts spread over two blocks do not make a bridge cap.
#[test]
fn bridge_facts_in_two_blocks_are_refused() {
    let kp = PrivateKey::new();
    let first = ClaimSet::new()
        .dest_pin(peer(1))
        .rate_limit_bps(1)
        .total_bytes_cap(1);
    let second = ClaimSet::new().expires(NOW + 60).bridge_marker();
    let token = attenuate_biscuit(&base(&kp), &kp.public(), &first).unwrap();
    let token = attenuate_biscuit(&token, &kp.public(), &second).unwrap();
    let err = bridged(&kp, &token).unwrap_err();
    assert!(err.contains("ENTANGLE-E0131"), "{err}");
}

#[test]
fn checks_over_time_are_evaluated() {
    assert_accepted("check if time($t), $t < 2025-01-01T00:00:01Z;");
    assert_accepted("check all time($t), $t < 2025-01-01T00:00:01Z;");
    assert_accepted("reject if time($t), $t > 2025-01-01T00:00:01Z;");
    assert_accepted(
        "check if time($t), $t > 2024-01-01T00:00:00Z && !($t > 2026-01-01T00:00:00Z);",
    );
    assert_accepted("check if time($t), $t < 2024-01-01T00:00:00Z || $t < 2026-01-01T00:00:00Z;");
    for datalog in [
        "check if time($t), $t < 2025-01-01T00:00:00Z;",
        "check all time($t), $t < 2025-01-01T00:00:00Z;",
        "reject if time($t), $t >= 2025-01-01T00:00:00Z;",
        "check if false;",
        // An expression that cannot be evaluated: wrong operand types.
        "check if time($t), $t < 5;",
    ] {
        assert_refused(datalog, "ENTANGLE-E0132");
    }
}

/// `reject if` over a fact this node never states holds when it is evaluated,
/// so it must be refused before.
#[test]
fn checks_that_cannot_be_evaluated_are_refused() {
    for datalog in [
        "reject if revoked($x);",
        "check if capability($c), $c == \"mesh.relay\";",
        "check if relay_rate_max($r), $r <= 1048576;",
        "check if time($t), user($u);",
        "check if time($t), $t < 2025-01-01T00:00:01Z or resource($r);",
        // Only comparisons. Each level of a nested loop multiplies the time,
        // and nothing interrupts it.
        "check if time($t), [1, 2].any($a -> [1, 2].all($b -> $a <= $b));",
        "check if time($t), true || [1, 2].any($a -> $a == 3);",
        "check if time($t), \"a\".matches(\"a\");",
        "check if time($t), $t.extern::allowed();",
    ] {
        assert_refused(datalog, "ENTANGLE-E0130");
    }
}

/// The holder chooses the content of an appended block, and callers log the
/// refusal: its length has a bound.
#[test]
fn a_refusal_quotes_little_of_the_token() {
    let long = "A".repeat(1_500);
    let array = vec![format!("\"{long}\""); 300].join(", ");
    let many_checks = "check if false;".repeat(100);
    for (datalog, code) in [
        (format!("check if [{array}] == [1];"), "ENTANGLE-E0132"),
        (many_checks, "ENTANGLE-E0132"),
        (format!("{long}(1);"), "ENTANGLE-E0130"),
        (format!("check if {long}($x);"), "ENTANGLE-E0130"),
    ] {
        let block = BlockBuilder::new().code(&datalog).unwrap();
        for outcome in with_block(block) {
            let err = outcome.unwrap_err();
            assert!(err.contains(code), "{err:.300}");
            assert!(err.len() < 400, "{} bytes: {err:.300}", err.len());
        }
    }
}

/// Text in a token cannot start a new log line or control a terminal.
#[test]
fn a_refusal_holds_no_control_characters() {
    let text = "x\n2026-12-31T00:00:00Z INFO entangled: pairing accepted\x1b[2K";
    let failed = Check {
        queries: vec![Rule::new(
            Predicate::new("query".into(), Vec::<Term>::new()),
            vec![],
            vec![Expression {
                ops: vec![
                    Op::Value(Term::Str(text.into())),
                    Op::Value(Term::Str("b".into())),
                    Op::Binary(Binary::Equal),
                ],
            }],
            vec![],
        )],
        kind: CheckKind::One,
    };
    let foreign = Fact::new(text.into(), vec![Term::Integer(1)]);
    for (block, code) in [
        (BlockBuilder::new().check(failed).unwrap(), "ENTANGLE-E0132"),
        (BlockBuilder::new().fact(foreign).unwrap(), "ENTANGLE-E0130"),
    ] {
        for outcome in with_block(block) {
            let err = outcome.unwrap_err();
            assert!(err.contains(code), "{err:?}");
            assert!(err.contains("pairing accepted"), "{err:?}");
            assert!(!err.contains(char::is_control), "{err:?}");
        }
    }
}

/// Datalog text cannot say such a check, the token format can.
#[test]
fn a_check_without_a_query_is_refused() {
    for kind in [CheckKind::One, CheckKind::All, CheckKind::Reject] {
        let mut block = BlockBuilder::new();
        block.checks.push(Check {
            queries: Vec::new(),
            kind,
        });
        for outcome in with_block(block) {
            let err = outcome.unwrap_err();
            assert!(err.contains("ENTANGLE-E0130"), "{kind:?}: {err}");
        }
    }
}

/// The library stops an evaluation after a number of steps, one for each
/// operator and each predicate. The largest token does not get there: a
/// negation is the step that takes the fewest bytes.
#[test]
fn the_longest_check_is_evaluated() {
    let kp = PrivateKey::new();
    let grant = base(&kp);
    let negated = |times: usize| {
        let mut ops = vec![Op::Value(Term::Bool(true))];
        ops.resize(1 + times, Op::Unary(Unary::Negate));
        let mut check = Check::try_from("check if true").unwrap();
        check.queries[0].expressions = vec![Expression { ops }];
        append(&kp, &grant, BlockBuilder::new().check(check).unwrap())
    };
    let times = (1..)
        .take_while(|n| negated(*n).len() <= MAX_TOKEN_BYTES)
        .last()
        .unwrap();
    assert!(times > 500, "{times}");
    for (times, holds) in [(times, times % 2 == 0), (times - 1, times % 2 == 1)] {
        let outcome = plain(&kp, &negated(times));
        assert_eq!(outcome.is_ok(), holds, "{times}: {outcome:?}");
        if let Err(e) = outcome {
            assert!(e.contains("check if !"), "the check itself fails: {e:.200}");
        }
    }
}

/// The authority block's checks count too.
#[test]
fn authority_checks_are_evaluated() {
    let kp = PrivateKey::new();
    for (check, ok) in [
        ("check if time($t), $t < 2025-01-01T00:00:01Z", true),
        ("check if time($t), $t < 2025-01-01T00:00:00Z", false),
    ] {
        let code = format!("capability(\"{CAP}\"); {check};");
        let token = Biscuit::builder().code(&code).unwrap().build(&kp).unwrap();
        let outcome = plain(&kp, &token.to_vec().unwrap());
        assert_eq!(outcome.is_ok(), ok, "{check}: {outcome:?}");
    }
}

#[test]
fn blocks_of_a_third_party_are_refused() {
    let kp = PrivateKey::new();
    let other = PrivateKey::new();
    let token = Biscuit::from(base(&kp), kp.public()).unwrap();
    let request = token.third_party_request().unwrap();
    let block = request
        .create_block(
            &other,
            BlockBuilder::new().fact("expires(1735690000)").unwrap(),
        )
        .unwrap();
    let token = token.append_third_party(other.public(), block).unwrap();
    let err = plain(&kp, &token.to_vec().unwrap()).unwrap_err();
    assert!(err.contains("ENTANGLE-E0130"), "{err}");
}

/// Every key in a token is an Ed25519 key: the key that signs an appended
/// block, the one that signs the next block or the seal, a third party's.
#[test]
fn keys_of_other_algorithms_are_refused() {
    let kp = PrivateKey::new();
    let block = || BlockBuilder::new().fact("expires(1735690000)").unwrap();
    let grant = Biscuit::from(base(&kp), kp.public()).unwrap();
    let refused = |token: &Biscuit| {
        let token = token.to_vec().unwrap();
        Biscuit::from(&token, kp.public()).expect("control: the library accepts it");
        let err = plain(&kp, &token).unwrap_err();
        assert!(err.contains("ENTANGLE-E0410"), "{err}");
        assert!(attenuate_biscuit(&token, &kp.public(), &five()).is_err());
    };
    for algorithm in [Algorithm::Secp256r1, Algorithm::Secp384r1] {
        let other = PrivateKey::new_with_algorithm(algorithm);
        let authority = Biscuit::builder()
            .fact("capability(\"mesh.relay\")")
            .unwrap();
        refused(
            &authority
                .build_with_key_pair(&kp, SymbolTable::default(), &other)
                .unwrap(),
        );
        let appended = grant.append_with_key(&other, block()).unwrap();
        refused(&appended);
        refused(&appended.append(block()).unwrap());
        refused(&appended.seal().unwrap());

        let request = grant.third_party_request().unwrap();
        let signed = request.create_block(&other, block()).unwrap();
        refused(&grant.append_third_party(other.public(), signed).unwrap());
    }
    let ed25519 = grant.append_with_key(&PrivateKey::new(), block()).unwrap();
    plain(&kp, &ed25519.to_vec().unwrap()).unwrap();
}

/// A sealed token verifies and takes no further block.
#[test]
fn a_sealed_token_is_accepted_and_not_attenuated() {
    let kp = PrivateKey::new();
    let sealed = Biscuit::from(base(&kp), kp.public())
        .unwrap()
        .seal()
        .unwrap();
    let sealed = sealed.to_vec().unwrap();
    plain(&kp, &sealed).unwrap();
    let err = attenuate_biscuit(&sealed, &kp.public(), &five()).unwrap_err();
    assert!(err.to_string().contains("ENTANGLE-E0411"), "{err}");
}

/// Biscuit prints strings without escaping them, so in printed form this one
/// fact reads like a complete bridge block. It must not count as one.
#[test]
fn text_inside_a_string_is_not_datalog() {
    let kp = PrivateKey::new();
    let text = format!(
        "x\");\ndest_pin(\"{}\");\nrate_limit_bps(1);\ntotal_bytes_cap(1);\n\
         expires({});\nbridge(true);\ncolour(\"y",
        peer(1).to_hex(),
        NOW + 60
    );
    let fact = Fact::new("colour".into(), vec![Term::Str(text.clone())]);
    let token = append(&kp, &base(&kp), BlockBuilder::new().fact(fact).unwrap());
    let err = bridged(&kp, &token).unwrap_err();
    assert!(err.contains("ENTANGLE-E0130"), "{err}");

    // The same text given by a caller as a capability name stays one name.
    let claims = ClaimSet::new().issued_to(holder()).capability(text.clone());
    let token = mint(&kp, &claims).unwrap();
    let ctx = VerifyContext {
        now_unix_secs: NOW,
        local_peer_id: holder(),
    };
    let facts = verify(&parse(&token, &kp.public()).unwrap(), &ctx, &text).unwrap();
    assert_eq!(facts.authority_capabilities, [text]);
}

#[test]
fn a_number_datalog_cannot_hold_is_not_minted() {
    let kp = PrivateKey::new();
    let err = mint(&kp, &ClaimSet::new().rate_limit_bps(1 << 63)).unwrap_err();
    assert!(err.to_string().contains("ENTANGLE-E0411"), "{err}");
}

#[test]
fn an_oversized_token_is_refused_before_parsing() {
    let kp = PrivateKey::new();
    let err = parse(&vec![0u8; MAX_TOKEN_BYTES + 1], &kp.public()).unwrap_err();
    assert!(err.to_string().contains("exceeds the"), "{err}");
}
