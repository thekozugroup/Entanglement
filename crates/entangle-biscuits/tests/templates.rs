//! The curated templates (spec §6.6) and the per-request token protocol,
//! against real tokens minted with real identity keys.

use std::sync::Arc;

use biscuit_auth::builder::{Algorithm, BlockBuilder, Fact, Term};
use biscuit_auth::datalog::SymbolTable;
use biscuit_auth::{Biscuit, PrivateKey};
use entangle_biscuits::templates::{
    attenuate_agent_session, attenuate_for_request, attenuate_gpu_job, late_arrival_grace_secs,
    mint_mesh_peer, present_for_request, root_keypair, root_public_key, verify_agent_session,
    verify_gpu_job, verify_mesh_peer_grant, verify_request, Operation, ReplayCache, RequestCheck,
    RequestRestrictions, RequestVerifier, RevocationList, StaticRevocations, TokenError,
    MAX_CLOCK_SKEW_SECS, MAX_LATE_ARRIVAL_GRACE_SECS, MAX_TOKEN_BYTES, REPLAY_GRACE_SECS,
    REQUEST_TOKEN_TTL_SECS,
};
use entangle_biscuits::BiscuitError;
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;

const NOW: i64 = 1_735_689_600;
const BINDING: [u8; 32] = [7; 32];

struct Node {
    key: IdentityKeyPair,
}

impl Node {
    fn new() -> Self {
        Self {
            key: IdentityKeyPair::generate(),
        }
    }
    fn id(&self) -> PeerId {
        PeerId::from_public_key_bytes(self.key.public().as_bytes())
    }
    fn public(&self) -> [u8; 32] {
        *self.key.public().as_bytes()
    }
}

/// Worker `w` issued a mesh.peer token to `holder`.
fn grant(w: &Node, holder: &Node) -> Vec<u8> {
    mint_mesh_peer(&w.key, holder.id(), None).unwrap().bytes
}

fn request(token: &[u8], issuer: &Node, expires: i64, nonce: u8, binding: [u8; 32]) -> Vec<u8> {
    attenuate_for_request(
        token,
        &issuer.public(),
        &RequestRestrictions {
            expires,
            nonce: [nonce; 16],
            binding,
        },
    )
    .unwrap()
}

fn check<'a>(
    root: &'a biscuit_auth::PublicKey,
    presenter: PeerId,
    op: Operation<'a>,
) -> RequestCheck<'a> {
    RequestCheck {
        root,
        presenter,
        binding: BINDING,
        operation: op,
        now_unix_secs: NOW,
        received_frame_len: 0,
    }
}

const TASK: Operation<'static> = Operation::Task {
    requests_gpu: false,
};

/// Append a raw block (any Datalog) under the issuer's key.
fn append_raw(token: &[u8], issuer: &Node, facts: &[&str], checks: &[&str]) -> Vec<u8> {
    let b = Biscuit::from(token, root_public_key(&issuer.public()).unwrap()).unwrap();
    let mut block = BlockBuilder::new();
    for f in facts {
        block = block.fact(*f).unwrap();
    }
    for c in checks {
        block = block.check(*c).unwrap();
    }
    b.append(block).unwrap().to_vec().unwrap()
}

#[test]
fn a_token_minted_with_an_identity_verifies_under_its_public_key() {
    let (w, b) = (Node::new(), Node::new());
    let minted = mint_mesh_peer(&w.key, b.id(), None).unwrap();
    assert_eq!(minted.revocation_ids.len(), 1);
    let g = verify_mesh_peer_grant(&minted.bytes, &w.public(), b.id(), NOW).unwrap();
    assert_eq!(g.holder, b.id());
    assert_eq!(g.expires, None, "a pairing token is long-lived");
    assert_eq!(g.revocation_ids, minted.revocation_ids);
    // The root key pair is the identity key itself.
    assert_eq!(
        root_keypair(&w.key).unwrap().public(),
        root_public_key(&w.public()).unwrap()
    );
}

#[test]
fn a_grant_is_checked_for_holder_issuer_and_shape() {
    let (w, b, c) = (Node::new(), Node::new(), Node::new());
    let token = grant(&w, &b);
    assert!(matches!(
        verify_mesh_peer_grant(&token, &w.public(), c.id(), NOW),
        Err(TokenError::WrongHolder { .. })
    ));
    assert!(matches!(
        verify_mesh_peer_grant(&token, &c.public(), b.id(), NOW),
        Err(TokenError::BadSignature(_))
    ));
    let attenuated = request(&token, &w, NOW + 30, 1, BINDING);
    assert!(matches!(
        verify_mesh_peer_grant(&attenuated, &w.public(), b.id(), NOW),
        Err(TokenError::UnexpectedContent(_))
    ));
    let expiring = mint_mesh_peer(&w.key, b.id(), Some(NOW)).unwrap().bytes;
    assert!(matches!(
        verify_mesh_peer_grant(&expiring, &w.public(), b.id(), NOW),
        Err(TokenError::Expired { .. })
    ));
}

#[test]
fn a_presented_token_verifies() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let presented = present_for_request(&grant(&w, &b), &w.public(), BINDING, NOW).unwrap();
    let v = verify_request(&presented, &check(&root, b.id(), TASK)).unwrap();
    assert_eq!(v.expires, NOW + REQUEST_TOKEN_TTL_SECS);
    assert_eq!(v.revocation_ids.len(), 2);
    // Streams take the same token shape.
    verify_request(
        &presented,
        &check(
            &root,
            b.id(),
            Operation::Stream {
                requests_gpu: false,
            },
        ),
    )
    .unwrap();
}

#[test]
fn a_token_minted_by_another_node_is_refused() {
    let (w, other, b) = (Node::new(), Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let presented = request(&grant(&other, &b), &other, NOW + 30, 1, BINDING);
    let err = verify_request(&presented, &check(&root, b.id(), TASK)).unwrap_err();
    assert!(matches!(err, TokenError::BadSignature(_)), "{err}");
    assert!(err.to_string().starts_with("ENTANGLE-E0452"));
}

#[test]
fn a_token_issued_to_another_peer_is_refused() {
    let (w, b, c) = (Node::new(), Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let stolen = request(&grant(&w, &b), &w, NOW + 30, 1, BINDING);
    let err = verify_request(&stolen, &check(&root, c.id(), TASK)).unwrap_err();
    assert!(matches!(err, TokenError::WrongHolder { .. }), "{err}");
    assert!(err.to_string().starts_with("ENTANGLE-E0453"));
}

#[test]
fn malformed_and_oversized_bytes_are_refused() {
    let w = Node::new();
    let root = root_public_key(&w.public()).unwrap();
    let b = Node::new();
    for junk in [vec![], vec![1, 2, 3], vec![0u8; 5_000]] {
        let err = verify_request(&junk, &check(&root, b.id(), TASK)).unwrap_err();
        assert!(matches!(err, TokenError::Malformed(_)), "{err}");
    }
}

/// Every key in a token is an Ed25519 key, also on the paths of this module:
/// the key that the authority block names for the next block, the one that an
/// appended block names, a third party's.
#[test]
fn keys_of_other_algorithms_are_refused() {
    let (w, b) = (Node::new(), Node::new());
    let root_key = root_keypair(&w.key).unwrap();
    let root = root_key.public();
    let verifier = RequestVerifier::new(&w.public()).unwrap();
    let issuer = w.public();
    let block = |fact: &str| BlockBuilder::new().fact(fact).unwrap();
    let request_block = || {
        block(&format!("expires({})", NOW + 30))
            .fact(format!("nonce(\"{}\")", hex::encode([1; 16])).as_str())
            .unwrap()
            .fact(format!("request_binding(\"{}\")", hex::encode(BINDING)).as_str())
            .unwrap()
    };
    // The same grant as `mint_mesh_peer` makes, with a chosen next key.
    let grant_with = |next: &PrivateKey| {
        Biscuit::builder()
            .fact(format!("peer(\"{}\")", b.id().to_hex()).as_str())
            .unwrap()
            .fact("capability(\"mesh.peer\")")
            .unwrap()
            .build_with_key_pair(&root_key, SymbolTable::default(), next)
            .unwrap()
    };
    let malformed = |what: &str, outcome: Result<(), TokenError>| {
        let err = outcome.expect_err(what);
        assert!(matches!(err, TokenError::Malformed(_)), "{what}: {err}");
        assert!(err.to_string().starts_with("ENTANGLE-E0451"), "{err}");
    };
    let refused = |what: &str, token: &Biscuit| {
        let t = token.to_vec().unwrap();
        Biscuit::from(&t, root).expect("control: the library accepts it");
        let grant = verify_mesh_peer_grant(&t, &issuer, b.id(), NOW);
        malformed(what, grant.map(drop));
        let gpu = verify_gpu_job(&t, &root, b.id(), NOW, true);
        malformed(what, gpu.map(drop));
        let session = verify_agent_session(&t, &root, b.id(), "s", NOW);
        malformed(what, session.map(drop));
        let request = verifier.verify_at(&t, b.id(), BINDING, TASK, NOW);
        malformed(what, request.map(drop));
        malformed(what, attenuate_gpu_job(&t, &issuer, None).map(drop));
        let present = present_for_request(&t, &issuer, BINDING, NOW);
        malformed(what, present.map(drop));
    };

    let grant = grant_with(&PrivateKey::new());
    for algorithm in [Algorithm::Secp256r1, Algorithm::Secp384r1] {
        let other = PrivateKey::new_with_algorithm(algorithm);
        refused("authority block", &grant_with(&other));
        for restriction in [
            block("gpu_job(true)"),
            block("agent_session(\"s\")"),
            request_block(),
        ] {
            let appended = grant.append_with_key(&other, restriction).unwrap();
            refused("appended block", &appended);
        }
        let third = grant.third_party_request().unwrap();
        let signed = third.create_block(&other, request_block()).unwrap();
        let token = grant.append_third_party(other.public(), signed).unwrap();
        refused("third party", &token);
    }

    // Controls: the same tokens with Ed25519 keys.
    let t = grant.to_vec().unwrap();
    verify_mesh_peer_grant(&t, &issuer, b.id(), NOW).unwrap();
    let append = |facts| {
        let token = grant.append_with_key(&PrivateKey::new(), facts).unwrap();
        token.to_vec().unwrap()
    };
    let gpu = append(block("gpu_job(true)"));
    verify_gpu_job(&gpu, &root, b.id(), NOW, true).unwrap();
    let request = append(request_block());
    verifier
        .verify_at(&request, b.id(), BINDING, TASK, NOW)
        .unwrap();
}

/// A block that another key than the token's own chain signs is refused, also
/// if it only narrows the token.
#[test]
fn blocks_of_a_third_party_are_refused() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let verifier = RequestVerifier::new(&w.public()).unwrap();
    let other = PrivateKey::new();
    let expires = |t: i64| {
        BlockBuilder::new()
            .fact(format!("expires({t})").as_str())
            .unwrap()
    };
    let with_third_party = |token: &[u8]| {
        let token = Biscuit::from(token, root).unwrap();
        let request = token.third_party_request().unwrap();
        let block = request.create_block(&other, expires(NOW + 20)).unwrap();
        let token = token.append_third_party(other.public(), block).unwrap();
        token.to_vec().unwrap()
    };
    let refused = |outcome: Result<(), TokenError>| {
        let err = outcome.unwrap_err();
        assert!(matches!(err, TokenError::UnexpectedContent(_)), "{err}");
        assert!(err.to_string().contains("third party"), "{err}");
    };

    let token = grant(&w, &b);
    let foreign = with_third_party(&token);
    refused(verify_mesh_peer_grant(&foreign, &w.public(), b.id(), NOW).map(drop));
    let gpu = attenuate_gpu_job(&token, &w.public(), None).unwrap();
    let gpu = with_third_party(&gpu);
    refused(verify_gpu_job(&gpu, &root, b.id(), NOW, true).map(drop));
    let session = attenuate_agent_session(&token, &w.public(), "s", NOW + 30, NOW).unwrap();
    let session = with_third_party(&session);
    refused(verify_agent_session(&session, &root, b.id(), "s", NOW).map(drop));
    // The foreign block before the presenter's own block, and after it.
    let before = present_for_request(&foreign, &w.public(), BINDING, NOW).unwrap();
    let after = present_for_request(&token, &w.public(), BINDING, NOW).unwrap();
    for presented in [before, with_third_party(&after)] {
        refused(
            verifier
                .verify_at(&presented, b.id(), BINDING, TASK, NOW)
                .map(drop),
        );
    }

    // Control: the same block signed by the token's own chain.
    let own = append_raw(&after, &w, &[&format!("expires({})", NOW + 20)], &[]);
    verifier
        .verify_at(&own, b.id(), BINDING, TASK, NOW)
        .unwrap();
}

#[test]
fn every_presentation_has_its_own_nonce() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let token = grant(&w, &b);
    let nonce = || {
        let t = present_for_request(&token, &w.public(), BINDING, NOW).unwrap();
        verify_request(&t, &check(&root, b.id(), TASK))
            .unwrap()
            .nonce
    };
    let (first, second) = (nonce(), nonce());
    assert_ne!(first, second);
    assert!(first != [0; 16] && second != [0; 16]);
}

#[test]
fn a_token_without_the_capability_is_refused() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let claims = entangle_biscuits::ClaimSet::new()
        .issued_to(b.id())
        .capability("compute.cpu");
    let other_cap = entangle_biscuits::mint(&root_keypair(&w.key).unwrap(), &claims).unwrap();
    let presented = request(&other_cap, &w, NOW + 30, 1, BINDING);
    assert!(matches!(
        verify_request(&presented, &check(&root, b.id(), TASK)),
        Err(TokenError::CapabilityNotGranted(_))
    ));
}

#[test]
fn an_expired_token_is_refused_with_the_shared_e0412_message() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let presented = request(&grant(&w, &b), &w, NOW - 1, 1, BINDING);
    let err = verify_request(&presented, &check(&root, b.id(), TASK)).unwrap_err();
    assert_eq!(
        err,
        TokenError::Expired {
            expires: NOW - 1,
            now: NOW
        }
    );
    // Exactly the shared verifier's wording for an expired token.
    let shared = BiscuitError::Verify(format!("token expired at {} (now={NOW})", NOW - 1));
    assert_eq!(err.to_string(), shared.to_string());
}

#[test]
fn a_per_request_expiry_must_exist_and_be_near() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let token = grant(&w, &b);
    let far = request(
        &token,
        &w,
        NOW + REQUEST_TOKEN_TTL_SECS + MAX_CLOCK_SKEW_SECS + 1,
        1,
        BINDING,
    );
    assert!(matches!(
        verify_request(&far, &check(&root, b.id(), TASK)),
        Err(TokenError::ExpiryOutOfWindow { .. })
    ));
    let edge = request(
        &token,
        &w,
        NOW + REQUEST_TOKEN_TTL_SECS + MAX_CLOCK_SKEW_SECS,
        1,
        BINDING,
    );
    verify_request(&edge, &check(&root, b.id(), TASK)).unwrap();
    let none = append_raw(
        &token,
        &w,
        &[
            &format!("nonce(\"{}\")", hex::encode([1u8; 16])),
            &format!("request_binding(\"{}\")", hex::encode(BINDING)),
        ],
        &[],
    );
    assert!(matches!(
        verify_request(&none, &check(&root, b.id(), TASK)),
        Err(TokenError::ExpiryOutOfWindow { .. })
    ));
}

#[test]
fn a_token_bound_to_another_request_is_refused() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let token = grant(&w, &b);
    let for_x = request(&token, &w, NOW + 30, 1, [9; 32]);
    let err = verify_request(&for_x, &check(&root, b.id(), TASK)).unwrap_err();
    assert!(matches!(err, TokenError::BindingMismatch(_)), "{err}");
    // A second block cannot rebind it: every binding must match.
    let rebound = request(&for_x, &w, NOW + 30, 2, BINDING);
    assert!(matches!(
        verify_request(&rebound, &check(&root, b.id(), TASK)),
        Err(TokenError::BindingMismatch(_))
    ));
    let unbound = append_raw(
        &token,
        &w,
        &[
            &format!("expires({})", NOW + 30),
            &format!("nonce(\"{}\")", hex::encode([1u8; 16])),
        ],
        &[],
    );
    assert!(matches!(
        verify_request(&unbound, &check(&root, b.id(), TASK)),
        Err(TokenError::BindingMismatch(_))
    ));
}

#[test]
fn exactly_one_well_formed_nonce_is_required() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let token = grant(&w, &b);
    let once = request(&token, &w, NOW + 30, 1, BINDING);
    let twice = request(&once, &w, NOW + 30, 2, BINDING);
    assert!(matches!(
        verify_request(&twice, &check(&root, b.id(), TASK)),
        Err(TokenError::BadNonce(_))
    ));
    let short = append_raw(
        &token,
        &w,
        &[
            &format!("expires({})", NOW + 30),
            "nonce(\"abcd\")",
            &format!("request_binding(\"{}\")", hex::encode(BINDING)),
        ],
        &[],
    );
    assert!(matches!(
        verify_request(&short, &check(&root, b.id(), TASK)),
        Err(TokenError::BadNonce(_))
    ));
}

#[test]
fn rules_checks_unknown_facts_and_widening_are_refused() {
    let (w, b, c) = (Node::new(), Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let presented = request(&grant(&w, &b), &w, NOW + 30, 1, BINDING);
    for (facts, checks) in [
        (vec!["capability(\"mesh.admin\")"], vec![]),
        (vec![], vec!["check if time($t), $t < 2000-01-01T00:00:00Z"]),
        (vec!["colour(\"red\")"], vec![]),
    ] {
        let t = append_raw(&presented, &w, &facts, &checks);
        assert!(
            matches!(
                verify_request(&t, &check(&root, b.id(), TASK)),
                Err(TokenError::UnexpectedContent(_))
            ),
            "{facts:?} {checks:?}"
        );
    }
    let rebind = append_raw(
        &presented,
        &w,
        &[&format!("peer(\"{}\")", c.id().to_hex())],
        &[],
    );
    assert!(matches!(
        verify_request(&rebind, &check(&root, c.id(), TASK)),
        Err(TokenError::UnexpectedContent(_))
    ));
}

/// The holder chooses the content of an appended block, and the gate logs the
/// refusal and sends it back: its length has a bound.
#[test]
fn a_refusal_quotes_little_of_the_token() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let presented = request(&grant(&w, &b), &w, NOW + 30, 1, BINDING);
    let long = format!("\"{}\"", "A".repeat(1_500));
    let fact = format!("x([{}])", vec![long.as_str(); 350].join(", "));
    let token = append_raw(&presented, &w, &[&fact], &[]);
    assert!(token.len() <= MAX_TOKEN_BYTES, "{} bytes", token.len());
    let err = verify_request(&token, &check(&root, b.id(), TASK)).unwrap_err();
    assert!(matches!(err, TokenError::UnexpectedContent(_)));
    let text = err.to_string();
    assert!(text.contains("block 2: `x(["), "{text:.300}");
    assert!(text.len() < 400, "{} bytes: {text:.300}", text.len());
}

/// Text in a token cannot control a terminal that shows the refusal.
#[test]
fn a_refusal_holds_no_control_characters() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let text = "\x1b[2K\r".repeat(200);
    let unknown = Fact::new("x".into(), vec![Term::Str(text.clone())]);
    let nonce = Fact::new("nonce".into(), vec![Term::Str(text)]);
    let rest = format!(
        "expires({}); request_binding(\"{}\");",
        NOW + 30,
        hex::encode(BINDING)
    );
    for fact in [unknown, nonce] {
        let grant = Biscuit::from(grant(&w, &b), root).unwrap();
        let block = BlockBuilder::new().code(&rest).unwrap().fact(fact).unwrap();
        let token = grant.append(block).unwrap().to_vec().unwrap();
        let text = verify_request(&token, &check(&root, b.id(), TASK))
            .unwrap_err()
            .to_string();
        assert!(text.contains("[2K"), "{text:?}");
        assert!(!text.contains(char::is_control), "{text:?}");
        assert!(text.len() < 400, "{} bytes", text.len());
    }
}

#[test]
fn the_gpu_job_template_restricts_to_gpu_tasks() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let gpu = attenuate_gpu_job(&grant(&w, &b), &w.public(), Some(NOW + 600)).unwrap();
    verify_gpu_job(&gpu, &root, b.id(), NOW, true).unwrap();
    assert!(matches!(
        verify_gpu_job(&gpu, &root, b.id(), NOW, false),
        Err(TokenError::RestrictionNotMet(_))
    ));
    assert!(matches!(
        verify_gpu_job(&grant(&w, &b), &root, b.id(), NOW, true),
        Err(TokenError::CapabilityNotGranted(_))
    ));
    assert!(matches!(
        verify_gpu_job(&gpu, &root, b.id(), NOW + 600, true),
        Err(TokenError::Expired { .. })
    ));
    // Presented per request: a request for a GPU passes, any other does not,
    // and a request for a GPU without the restriction does not either.
    let presented = request(&gpu, &w, NOW + 30, 1, BINDING);
    let plain = request(&grant(&w, &b), &w, NOW + 30, 2, BINDING);
    for op in [
        Operation::Task { requests_gpu: true },
        Operation::Stream { requests_gpu: true },
    ] {
        verify_request(&presented, &check(&root, b.id(), op)).unwrap();
        assert!(matches!(
            verify_request(&plain, &check(&root, b.id(), op)),
            Err(TokenError::RestrictionNotMet(_))
        ));
    }
    for op in [
        TASK,
        Operation::Stream {
            requests_gpu: false,
        },
    ] {
        assert!(matches!(
            verify_request(&presented, &check(&root, b.id(), op)),
            Err(TokenError::RestrictionNotMet(_))
        ));
    }
}

#[test]
fn the_agent_session_template_binds_one_session_with_a_short_expiry() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let token = grant(&w, &b);
    let s = attenuate_agent_session(&token, &w.public(), "sess-1", NOW + 300, NOW).unwrap();
    verify_agent_session(&s, &root, b.id(), "sess-1", NOW).unwrap();
    assert!(matches!(
        verify_agent_session(&s, &root, b.id(), "sess-2", NOW),
        Err(TokenError::RestrictionNotMet(_))
    ));
    assert!(matches!(
        verify_agent_session(&token, &root, b.id(), "sess-1", NOW),
        Err(TokenError::CapabilityNotGranted(_))
    ));
    assert!(matches!(
        verify_agent_session(&s, &root, b.id(), "sess-1", NOW + 300),
        Err(TokenError::Expired { .. })
    ));
    for (id, exp) in [
        ("sess-1", NOW + 7_200),
        ("sess-1", NOW),
        ("bad id", NOW + 10),
        ("", NOW + 10),
    ] {
        assert!(matches!(
            attenuate_agent_session(&token, &w.public(), id, exp, NOW),
            Err(TokenError::Build(_))
        ));
    }
    let presented = request(&s, &w, NOW + 30, 1, BINDING);
    assert!(matches!(
        verify_request(&presented, &check(&root, b.id(), TASK)),
        Err(TokenError::RestrictionNotMet(_))
    ));
    verify_request(
        &presented,
        &check(&root, b.id(), Operation::AgentSession("sess-1")),
    )
    .unwrap();
}

/// The template promises a *short* expiry; a holder who bypasses the
/// builder (appending its own block) must not get a long-lived session.
#[test]
fn an_agent_session_expiry_beyond_the_template_cap_is_refused_by_the_verifier() {
    use entangle_biscuits::templates::AGENT_SESSION_MAX_TTL_SECS;
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let token = grant(&w, &b);
    let ten_years = format!("expires({})", NOW + 10 * 365 * 24 * 3_600);
    let long = append_raw(
        &token,
        &w,
        &["agent_session(\"s1\")", ten_years.as_str()],
        &[],
    );
    assert!(
        matches!(
            verify_agent_session(&long, &root, b.id(), "s1", NOW),
            Err(TokenError::RestrictionNotMet(_))
        ),
        "an agent.session expiry ten years out must be refused"
    );
    // At the cap (plus the clock-skew allowance) it is still accepted.
    let at_cap = format!(
        "expires({})",
        NOW + AGENT_SESSION_MAX_TTL_SECS + MAX_CLOCK_SKEW_SECS
    );
    let ok = append_raw(&token, &w, &["agent_session(\"s1\")", at_cap.as_str()], &[]);
    verify_agent_session(&ok, &root, b.id(), "s1", NOW).unwrap();
    let over = format!(
        "expires({})",
        NOW + AGENT_SESSION_MAX_TTL_SECS + MAX_CLOCK_SKEW_SECS + 1
    );
    let over = append_raw(&token, &w, &["agent_session(\"s1\")", over.as_str()], &[]);
    assert!(matches!(
        verify_agent_session(&over, &root, b.id(), "s1", NOW),
        Err(TokenError::RestrictionNotMet(_))
    ));
}

#[test]
fn the_verifier_refuses_a_replayed_nonce() {
    let (w, b) = (Node::new(), Node::new());
    let v = RequestVerifier::new(&w.public()).unwrap();
    let token = grant(&w, &b);
    let first = request(&token, &w, NOW + 30, 1, BINDING);
    v.verify_at(&first, b.id(), BINDING, TASK, NOW).unwrap();
    assert_eq!(
        v.verify_at(&first, b.id(), BINDING, TASK, NOW),
        Err(TokenError::Replayed)
    );
    // Same nonce in a freshly attenuated token: still a replay.
    let again = request(&token, &w, NOW + 40, 1, BINDING);
    assert_eq!(
        v.verify_at(&again, b.id(), BINDING, TASK, NOW + 1),
        Err(TokenError::Replayed)
    );
    // A fresh nonce passes.
    v.verify_at(
        &request(&token, &w, NOW + 30, 2, BINDING),
        b.id(),
        BINDING,
        TASK,
        NOW,
    )
    .unwrap();
}

#[test]
fn the_verifier_refuses_a_revoked_token_and_fails_closed() {
    let (w, b) = (Node::new(), Node::new());
    let revoked = StaticRevocations::new();
    let v = RequestVerifier::new(&w.public())
        .unwrap()
        .with_revocations(Arc::new(revoked.clone()));
    let minted = mint_mesh_peer(&w.key, b.id(), None).unwrap();
    v.verify_at(
        &request(&minted.bytes, &w, NOW + 30, 1, BINDING),
        b.id(),
        BINDING,
        TASK,
        NOW,
    )
    .unwrap();
    revoked.revoke(minted.revocation_ids.clone());
    assert_eq!(
        v.verify_at(
            &request(&minted.bytes, &w, NOW + 30, 2, BINDING),
            b.id(),
            BINDING,
            TASK,
            NOW
        ),
        Err(TokenError::Revoked)
    );

    #[derive(Debug)]
    struct Broken;
    impl RevocationList for Broken {
        fn any_revoked(&self, _: &[Vec<u8>]) -> Result<bool, String> {
            Err("unreadable".into())
        }
    }
    let v = RequestVerifier::new(&w.public())
        .unwrap()
        .with_revocations(Arc::new(Broken));
    assert!(matches!(
        v.verify_at(
            &request(&minted.bytes, &w, NOW + 30, 3, BINDING),
            b.id(),
            BINDING,
            TASK,
            NOW
        ),
        Err(TokenError::RevocationsUnavailable(_))
    ));
}

#[test]
fn a_refused_token_takes_no_replay_slot() {
    let (w, b) = (Node::new(), Node::new());
    let v = RequestVerifier::new(&w.public())
        .unwrap()
        .with_replay_cache(ReplayCache::new(1, 1));
    let token = grant(&w, &b);
    // Bound to another request: refused before the cache.
    let wrong = request(&token, &w, NOW + 30, 1, [1; 32]);
    assert!(v.verify_at(&wrong, b.id(), BINDING, TASK, NOW).is_err());
    v.verify_at(
        &request(&token, &w, NOW + 30, 2, BINDING),
        b.id(),
        BINDING,
        TASK,
        NOW,
    )
    .unwrap();
}

#[test]
fn the_replay_cache_is_bounded_fails_closed_and_forgets_expired_nonces() {
    let (a, b) = (
        PeerId::from_public_key_bytes(&[1; 32]),
        PeerId::from_public_key_bytes(&[2; 32]),
    );
    let mut cache = ReplayCache::new(3, 2);
    cache.check_and_record([1; 16], a, NOW + 10, NOW).unwrap();
    cache.check_and_record([2; 16], a, NOW + 20, NOW).unwrap();
    assert!(
        matches!(
            cache.check_and_record([3; 16], a, NOW + 20, NOW),
            Err(TokenError::ReplayCacheFull(_))
        ),
        "per-peer bound"
    );
    cache.check_and_record([3; 16], b, NOW + 20, NOW).unwrap();
    assert!(
        matches!(
            cache.check_and_record([4; 16], b, NOW + 20, NOW),
            Err(TokenError::ReplayCacheFull(_))
        ),
        "global bound"
    );
    assert_eq!(cache.len(), 3);
    // Still within the grace period after the first expiry: kept.
    let grace = entangle_biscuits::templates::REPLAY_GRACE_SECS;
    assert_eq!(
        cache.check_and_record([1; 16], a, NOW + 10, NOW + 10 + grace - 1),
        Err(TokenError::Replayed)
    );
    // Past it: forgotten, and the slot is free again.
    cache
        .check_and_record([4; 16], b, NOW + 50, NOW + 10 + grace)
        .unwrap();
    assert_eq!(cache.len(), 3);
}

#[test]
fn every_template_error_carries_a_stable_code() {
    let w = Node::new();
    let root = root_public_key(&w.public()).unwrap();
    let err = verify_request(&[1, 2], &check(&root, w.id(), TASK)).unwrap_err();
    assert!(err.to_string().starts_with("ENTANGLE-E0451"));
    assert!(TokenError::Missing.to_string().contains("entangle pair"));
    assert!(TokenError::Revoked
        .to_string()
        .starts_with("ENTANGLE-E0460"));
}

// ── late arrival (review finding L3) ────────────────────────────────────────

/// A frame of `secs` seconds' worth of grace (256 KiB each).
const fn frame_of(secs: usize) -> usize {
    secs * 256 * 1024
}

#[test]
fn the_late_arrival_grace_is_one_second_per_256_kib_received_capped() {
    assert_eq!(late_arrival_grace_secs(0), 0);
    assert_eq!(
        late_arrival_grace_secs(frame_of(1) - 1),
        0,
        "under 256 KiB: none"
    );
    assert_eq!(late_arrival_grace_secs(frame_of(1)), 1);
    assert_eq!(
        late_arrival_grace_secs(frame_of(2) - 1),
        1,
        "integer division"
    );
    // The largest task frame (16 MiB of input plus 64 KiB of envelope).
    assert_eq!(late_arrival_grace_secs(16 * 1024 * 1024 + 64 * 1024), 64);
    assert_eq!(MAX_LATE_ARRIVAL_GRACE_SECS, 600);
    assert_eq!(late_arrival_grace_secs(frame_of(600)), 600);
    assert_eq!(late_arrival_grace_secs(frame_of(601)), 600, "capped");
    assert_eq!(late_arrival_grace_secs(usize::MAX), 600);
}

#[test]
fn a_large_frame_is_expired_only_once_its_grace_has_passed_too() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    let presented = request(&grant(&w, &b), &w, NOW - 5, 1, BINDING);
    let late = |frame_len: usize, now: i64| {
        verify_request(
            &presented,
            &RequestCheck {
                received_frame_len: frame_len,
                now_unix_secs: now,
                ..check(&root, b.id(), TASK)
            },
        )
    };
    // Eight seconds of grace: five seconds late is inside it.
    let ok = late(frame_of(8), NOW).unwrap();
    assert_eq!((ok.expires, ok.late_grace_secs), (NOW - 5, 8));
    assert_eq!(ok.accepted_until(), NOW + 3);
    assert!(
        late(frame_of(8), NOW + 2).is_ok(),
        "the last second inside it"
    );
    // `now >= expires + grace`: expired, with the shared E0412 refusal.
    assert_eq!(
        late(frame_of(8), NOW + 3),
        Err(TokenError::Expired {
            expires: NOW - 5,
            now: NOW + 3
        })
    );
    assert!(late(frame_of(8), NOW + 3)
        .unwrap_err()
        .to_string()
        .starts_with("ENTANGLE-E0412"));
    // Under 256 KiB there is no grace: one byte short of a second's worth.
    assert!(matches!(
        late(frame_of(1) - 1, NOW - 5),
        Err(TokenError::Expired { .. })
    ));
    assert!(late(frame_of(1), NOW - 5).is_ok(), "one second of grace");
    // The grace stretches only the past: how far ahead a token may expire
    // is unchanged, however large its frame.
    let far = request(
        &grant(&w, &b),
        &w,
        NOW + REQUEST_TOKEN_TTL_SECS + MAX_CLOCK_SKEW_SECS + 1,
        2,
        BINDING,
    );
    assert!(matches!(
        verify_request(
            &far,
            &RequestCheck {
                received_frame_len: frame_of(600),
                ..check(&root, b.id(), TASK)
            },
        ),
        Err(TokenError::ExpiryOutOfWindow { .. })
    ));
    // The long-lived templates earn no grace.
    let expiring = mint_mesh_peer(&w.key, b.id(), Some(NOW - 1)).unwrap().bytes;
    assert!(matches!(
        verify_mesh_peer_grant(&expiring, &w.public(), b.id(), NOW),
        Err(TokenError::Expired { .. })
    ));
}

/// The grace undoes only the per-request block's own 60 s being used up in
/// transit. Every other expiry in the chain — the grant's, a delegated
/// attenuation's, any block the holder appended without a nonce — stays
/// strict, however large the frame the presenter sends.
#[test]
fn the_grace_stretches_only_the_per_request_expiry_never_a_grant_or_other_block() {
    let (w, b) = (Node::new(), Node::new());
    let root = root_public_key(&w.public()).unwrap();
    // The largest task frame: 64 s of grace.
    let big = 16 * 1024 * 1024 + 64 * 1024;
    assert_eq!(late_arrival_grace_secs(big), 64);
    let at = |presented: &[u8], now: i64| {
        verify_request(
            presented,
            &RequestCheck {
                received_frame_len: big,
                now_unix_secs: now,
                ..check(&root, b.id(), TASK)
            },
        )
    };

    // A grant that expired a second ago, presented with a fresh request
    // block in a 16 MiB frame: still expired, with the shared E0412.
    let lapsed = mint_mesh_peer(&w.key, b.id(), Some(NOW - 1)).unwrap().bytes;
    let presented = request(&lapsed, &w, NOW + 59, 1, BINDING);
    let err = at(&presented, NOW).unwrap_err();
    assert_eq!(
        err,
        TokenError::Expired {
            expires: NOW - 1,
            now: NOW
        }
    );
    assert!(err.to_string().starts_with("ENTANGLE-E0412"));

    // A grant expiring in ten seconds bounds the request at its own expiry,
    // and the replay cache need hold the nonce only until then.
    let short = mint_mesh_peer(&w.key, b.id(), Some(NOW + 10))
        .unwrap()
        .bytes;
    let presented = request(&short, &w, NOW + 59, 2, BINDING);
    let ok = at(&presented, NOW + 9).unwrap();
    assert_eq!(ok.accepted_until(), NOW + 10);
    assert_eq!(
        at(&presented, NOW + 10),
        Err(TokenError::Expired {
            expires: NOW + 10,
            now: NOW + 10
        })
    );

    // An attenuation block carrying its own expiry (here the gpu_job
    // template, minted with one) is strict too: refused as expired before
    // its restriction is even looked at.
    let gpu = attenuate_gpu_job(&grant(&w, &b), &w.public(), Some(NOW - 1)).unwrap();
    let presented = request(&gpu, &w, NOW + 59, 3, BINDING);
    assert_eq!(
        at(&presented, NOW),
        Err(TokenError::Expired {
            expires: NOW - 1,
            now: NOW
        })
    );

    // So is a block the holder appended without a nonce.
    let own = append_raw(&grant(&w, &b), &w, &[&format!("expires({})", NOW - 1)], &[]);
    let presented = request(&own, &w, NOW + 59, 4, BINDING);
    assert!(matches!(
        at(&presented, NOW),
        Err(TokenError::Expired { expires, .. }) if expires == NOW - 1
    ));

    // The per-request block's own expiry still earns the grace, under a
    // grant that has not expired too.
    let presented = request(&short, &w, NOW - 5, 5, BINDING);
    let ok = at(&presented, NOW).unwrap();
    assert_eq!((ok.expires, ok.late_grace_secs), (NOW - 5, 64));
    assert_eq!(ok.accepted_until(), NOW + 10, "the grant's expiry binds");
    let presented = request(&grant(&w, &b), &w, NOW - 5, 6, BINDING);
    assert_eq!(at(&presented, NOW).unwrap().accepted_until(), NOW + 59);
}

#[test]
fn a_replay_inside_the_grace_window_is_refused_as_a_replay() {
    let (w, b) = (Node::new(), Node::new());
    let v = RequestVerifier::new(&w.public()).unwrap();
    let token = grant(&w, &b);
    // The largest task frame: 64 s of grace, longer than the replay cache's
    // own margin, so remembering the nonce only until `expires +
    // REPLAY_GRACE_SECS` would let this replay through.
    let frame_len = 16 * 1024 * 1024 + 64 * 1024;
    let grace = late_arrival_grace_secs(frame_len);
    assert!(grace > REPLAY_GRACE_SECS + 10);
    let expires = NOW;
    let first = request(&token, &w, expires, 1, BINDING);
    let at = |now: i64| v.verify_received_at(&first, b.id(), BINDING, TASK, frame_len, now);
    at(expires + 10).unwrap();
    assert_eq!(at(expires + 10), Err(TokenError::Replayed));
    assert_eq!(
        at(expires + REPLAY_GRACE_SECS + 5),
        Err(TokenError::Replayed),
        "past expires + REPLAY_GRACE_SECS but inside the grace: still a replay"
    );
    assert_eq!(at(expires + grace - 1), Err(TokenError::Replayed));
    // Once the grace has passed the token is expired before the cache is
    // consulted.
    assert!(matches!(
        at(expires + grace),
        Err(TokenError::Expired { .. })
    ));
}

#[test]
fn the_replay_cache_holds_a_late_nonce_for_its_grace_and_still_fails_closed() {
    let a = PeerId::from_public_key_bytes(&[1; 32]);
    let mut cache = ReplayCache::new(1, 1);
    // Accepted until NOW + 64 (expiry NOW, 64 s of grace).
    cache
        .check_and_record([1; 16], a, NOW + 64, NOW + 10)
        .unwrap();
    // The cache is full for as long as that nonce is retained: a new token
    // is refused, never accepted unchecked.
    for now in [NOW + 11, NOW + 64, NOW + 64 + REPLAY_GRACE_SECS - 1] {
        assert!(
            matches!(
                cache.check_and_record([2; 16], a, now + 60, now),
                Err(TokenError::ReplayCacheFull(_))
            ),
            "at {now}"
        );
        assert_eq!(
            cache.check_and_record([1; 16], a, NOW + 64, now),
            Err(TokenError::Replayed)
        );
    }
    // Retention ends at accepted_until + REPLAY_GRACE_SECS.
    let after = NOW + 64 + REPLAY_GRACE_SECS;
    cache
        .check_and_record([2; 16], a, after + 60, after)
        .unwrap();
    assert_eq!(cache.len(), 1);
}
