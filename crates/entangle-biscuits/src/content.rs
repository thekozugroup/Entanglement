//! Strict reading of a token's blocks: typed facts, evaluated checks, and a
//! refusal for everything else.
//!
//! The blocks are read as biscuit's own typed terms, never as printed Datalog
//! text: biscuit prints a string term without escaping it, so in the text a
//! string can look like further facts.
//!
//! What a token may contain:
//!
//! | Fact | Where | How often |
//! |---|---|---|
//! | `capability("…")` | authority block | any number |
//! | `peer("<peer-id>")` | authority block | once |
//! | `expires(<unix seconds>)` | any block | once per block; the earliest one counts |
//! | `dest_pin("<peer-id>")`, `rate_limit_bps(N)`, `total_bytes_cap(N)`, `bridge(true)` | one appended block | once per token, all in the same block |
//!
//! A check is evaluated by biscuit's Datalog engine. The only fact the
//! verifier can state is `time(<now>)`, so a check may use only that
//! predicate. A check over any other predicate is refused rather than
//! evaluated: `reject if revoked($x)` would pass simply because this node
//! never states `revoked`.

use std::time::Duration;

use biscuit_auth::{
    builder::{Fact, Term},
    builder_ext::AuthorizerExt,
    datalog::SymbolTable,
    error::{FailedCheck, Logic, Token},
    format::schema::{
        op, op_binary, op_unary, term::Content, AuthorizerSnapshot, Check, Op, SnapshotBlock,
    },
    Authorizer, AuthorizerBuilder, AuthorizerLimits, Biscuit,
};
use entangle_types::peer_id::PeerId;
use prost::Message as _;

use crate::{errors::BiscuitError, quote::quoted};

/// Upper bound for evaluating the checks of one token. A token has no rules,
/// no loops ([`accepted_ops`]) and one `time` fact, so evaluation is linear in
/// its size. The library compares the time with this bound between
/// expressions, not inside one.
const CHECK_TIME_LIMIT: Duration = Duration::from_secs(1);

/// Why the content of a correctly signed token is refused.
#[derive(Debug, thiserror::Error)]
pub enum ContentError {
    /// ENTANGLE-E0130: the token holds something this verifier does not
    /// understand or does not accept at this place: an unknown fact, a rule, a
    /// check over facts the verifier cannot state, a third-party block, a
    /// grant fact outside the authority block.
    #[error("ENTANGLE-E0130: token content not accepted: {0}")]
    Unexpected(String),
    /// ENTANGLE-E0131: a fact that may be stated once is stated again.
    #[error("ENTANGLE-E0131: repeated fact in token: {0}")]
    Repeated(String),
    /// ENTANGLE-E0132: a check in the token does not hold, or could not be
    /// evaluated.
    #[error("ENTANGLE-E0132: token check failed: {0}")]
    CheckFailed(String),
}

/// The facts of the one appended block that makes a token a bridge token.
#[derive(Clone, Debug, Default)]
pub(crate) struct BridgeBlock {
    /// Position of the block in the token (never 0).
    pub index: usize,
    pub dest_pin: Option<PeerId>,
    pub rate_limit_bps: Option<u64>,
    pub total_bytes_cap: Option<u64>,
    pub marker: bool,
    /// The block's own `expires`.
    pub expires: Option<i64>,
    /// The earliest `expires` of the blocks up to and including this one. No
    /// holder of the bridge token can remove these blocks, so every token
    /// derived from it expires by then.
    pub chain_expires: Option<i64>,
}

/// Every fact of a token.
#[derive(Clone, Debug, Default)]
pub(crate) struct TokenFacts {
    pub capabilities: Vec<String>,
    pub issued_to: Option<PeerId>,
    /// The earliest `expires` of all blocks.
    pub expires: Option<i64>,
    pub bridge: Option<BridgeBlock>,
    /// A bridge fact found in the authority block. The caller reports it,
    /// because the refusal differs for bridge tokens and plain ones.
    pub bridge_fact_in_authority: Option<&'static str>,
}

/// Read every block of `biscuit`, then evaluate its checks at
/// `now_unix_secs`. Returns the facts only if the whole token is understood
/// and every check holds.
pub(crate) fn read(biscuit: &Biscuit, now_unix_secs: i64) -> Result<TokenFacts, BiscuitError> {
    let now = u64::try_from(now_unix_secs)
        .map_err(|_| BiscuitError::Verify(format!("clock before 1970: {now_unix_secs}")))?;
    let internal = |e: Token| BiscuitError::Verify(format!("datalog: {e}"));
    let mut authorizer = AuthorizerBuilder::new()
        .set_limits(AuthorizerLimits {
            max_time: CHECK_TIME_LIMIT,
            ..AuthorizerLimits::default()
        })
        .allow_all()
        .fact(Fact::new("time".into(), vec![Term::Date(now)]))
        .map_err(internal)?
        .build(biscuit)
        .map_err(|e| BiscuitError::Parse(e.to_string()))?;

    // The library hands out the typed blocks only in this encoded form.
    let snapshot = authorizer
        .to_raw_snapshot()
        .map_err(|e| BiscuitError::Parse(e.to_string()))?;
    let world = AuthorizerSnapshot::decode(snapshot.as_slice())
        .map_err(|e| BiscuitError::Parse(e.to_string()))?
        .world;
    let symbols =
        SymbolTable::from(world.symbols).map_err(|e| BiscuitError::Parse(e.to_string()))?;
    let mut facts = TokenFacts::default();
    for (index, block) in world.blocks.iter().enumerate() {
        read_block(index, block, &symbols, &mut facts)?;
    }
    if world.blocks.iter().any(|b| !b.checks.is_empty()) {
        evaluate_checks(&mut authorizer)?;
    }
    Ok(facts)
}

fn evaluate_checks(authorizer: &mut Authorizer) -> Result<(), ContentError> {
    match authorizer.authorize() {
        Ok(_) => Ok(()),
        Err(Token::FailedLogic(Logic::Unauthorized { checks, .. })) => {
            // One check is named, so that many failed ones do not make a long
            // message.
            let mut text = match checks.first() {
                Some(FailedCheck::Block(b)) => {
                    format!("block {}: `{}`", b.block_id, quoted(&b.rule))
                }
                Some(FailedCheck::Authorizer(a)) => format!("`{}`", quoted(&a.rule)),
                None => "no check named".to_owned(),
            };
            if checks.len() > 1 {
                text.push_str(&format!(" and {} more", checks.len() - 1));
            }
            Err(ContentError::CheckFailed(text))
        }
        Err(e) => Err(ContentError::CheckFailed(e.to_string())),
    }
}

fn read_block(
    index: usize,
    block: &SnapshotBlock,
    symbols: &SymbolTable,
    facts: &mut TokenFacts,
) -> Result<(), BiscuitError> {
    let unexpected = |what: String| ContentError::Unexpected(format!("block {index}: {what}"));
    if block.external_key.is_some() {
        return Err(unexpected("signed by a third party".into()).into());
    }
    if block.context.is_some() {
        return Err(unexpected("it carries a context".into()).into());
    }
    if !block.scope.is_empty() {
        return Err(unexpected("it carries a `trusting` scope".into()).into());
    }
    if !block.rules.is_empty() {
        return Err(unexpected("it carries a rule".into()).into());
    }
    for check in &block.checks {
        accept_check(check, symbols).map_err(unexpected)?;
    }

    let mut block_expires: Option<i64> = None;
    let mut bridge: Option<BridgeBlock> = None;
    for fact in &block.facts {
        let name = symbols
            .get_symbol(fact.predicate.name)
            .ok_or_else(|| unexpected("a fact without a name".into()))?;
        let malformed = || BiscuitError::MalformedClaim(format!("block {index}: `{name}`"));
        let repeated = || ContentError::Repeated(format!("block {index}: `{name}`"));
        let known = matches!(
            name,
            "peer"
                | "capability"
                | "expires"
                | "dest_pin"
                | "rate_limit_bps"
                | "total_bytes_cap"
                | "bridge"
        );
        if !known {
            return Err(unexpected(format!("unknown fact `{}`", quoted(name))).into());
        }
        if index != 0 && matches!(name, "peer" | "capability") {
            return Err(unexpected(format!(
                "`{name}` is accepted only in the authority block; an appended block cannot \
                 add a grant or change the holder"
            ))
            .into());
        }
        let [term] = fact.predicate.terms.as_slice() else {
            return Err(malformed());
        };
        let term = term.content.as_ref().ok_or_else(malformed)?;
        match name {
            "capability" => facts
                .capabilities
                .push(string(term, symbols).ok_or_else(malformed)?.to_owned()),
            "peer" => {
                let peer = peer_id(term, symbols).ok_or_else(malformed)?;
                if facts.issued_to.replace(peer).is_some() {
                    return Err(repeated().into());
                }
            }
            "expires" => {
                let Content::Integer(t) = term else {
                    return Err(malformed());
                };
                if block_expires.replace(*t).is_some() {
                    return Err(repeated().into());
                }
            }
            _ => {
                let b = bridge.get_or_insert_with(|| BridgeBlock {
                    index,
                    ..BridgeBlock::default()
                });
                let again = match name {
                    "dest_pin" => b
                        .dest_pin
                        .replace(peer_id(term, symbols).ok_or_else(malformed)?)
                        .is_some(),
                    "rate_limit_bps" => b
                        .rate_limit_bps
                        .replace(unsigned(term).ok_or_else(malformed)?)
                        .is_some(),
                    "total_bytes_cap" => b
                        .total_bytes_cap
                        .replace(unsigned(term).ok_or_else(malformed)?)
                        .is_some(),
                    _ => {
                        if *term != Content::Bool(true) {
                            return Err(malformed());
                        }
                        std::mem::replace(&mut b.marker, true)
                    }
                };
                if again {
                    return Err(repeated().into());
                }
                if index == 0 {
                    facts.bridge_fact_in_authority = Some(match name {
                        "dest_pin" => "dest_pin",
                        "rate_limit_bps" => "rate_limit_bps",
                        "total_bytes_cap" => "total_bytes_cap",
                        _ => "bridge",
                    });
                }
            }
        }
    }

    if let Some(t) = block_expires {
        facts.expires = Some(facts.expires.map_or(t, |prev| prev.min(t)));
    }
    if let Some(mut b) = bridge.filter(|_| index != 0) {
        if let Some(first) = &facts.bridge {
            return Err(ContentError::Repeated(format!(
                "block {index}: bridge facts already stand in block {}; they are accepted in one \
                 block only",
                first.index
            ))
            .into());
        }
        b.expires = block_expires;
        b.chain_expires = facts.expires;
        facts.bridge = Some(b);
    }
    Ok(())
}

/// Whether the verifier can evaluate `check`: every predicate in it is
/// `time(<one term>)`, it only compares, and it trusts no other block. `Err`
/// says what is not accepted.
fn accept_check(check: &Check, symbols: &SymbolTable) -> Result<(), String> {
    // Datalog text cannot say this, and a `reject if` without a query holds.
    if check.queries.is_empty() {
        return Err("a check without a query".into());
    }
    for query in &check.queries {
        if !query.scope.is_empty() {
            return Err("a check with a `trusting` scope".into());
        }
        for predicate in &query.body {
            let name = symbols.get_symbol(predicate.name).unwrap_or("?");
            if name != "time" || predicate.terms.len() != 1 {
                return Err(format!(
                    "a check over `{}`; only checks over `time` can be evaluated",
                    quoted(name)
                ));
            }
        }
        if !query.expressions.iter().all(|e| accepted_ops(&e.ops)) {
            return Err("a check with other operations than comparisons".into());
        }
    }
    Ok(())
}

/// Whether `ops` are what a check over `time` needs: values, comparisons and
/// boolean operators. Anything else is refused, because the library does not
/// look at [`CHECK_TIME_LIMIT`] inside an expression: nested `.any()` and
/// `.all()` in a small token could keep the verifier busy for days, a row of
/// `.matches()` for seconds.
fn accepted_ops(ops: &[Op]) -> bool {
    use op_binary::Kind as Binary;
    use op_unary::Kind as Unary;
    ops.iter().all(|op| match &op.content {
        Some(op::Content::Value(_)) => true,
        Some(op::Content::Unary(u)) => matches!(u.kind(), Unary::Negate | Unary::Parens),
        Some(op::Content::Binary(b)) => matches!(
            b.kind(),
            Binary::LessThan
                | Binary::GreaterThan
                | Binary::LessOrEqual
                | Binary::GreaterOrEqual
                | Binary::Equal
                | Binary::NotEqual
                | Binary::HeterogeneousEqual
                | Binary::HeterogeneousNotEqual
                | Binary::And
                | Binary::Or
                | Binary::LazyAnd
                | Binary::LazyOr
        ),
        // The right side of `&&` and `||`; one with a parameter is a loop.
        Some(op::Content::Closure(c)) => c.params.is_empty() && accepted_ops(&c.ops),
        None => false,
    })
}

fn string<'a>(term: &Content, symbols: &'a SymbolTable) -> Option<&'a str> {
    match term {
        Content::String(id) => symbols.get_symbol(*id),
        _ => None,
    }
}

fn peer_id(term: &Content, symbols: &SymbolTable) -> Option<PeerId> {
    PeerId::from_hex(string(term, symbols)?).ok()
}

fn unsigned(term: &Content) -> Option<u64> {
    match term {
        Content::Integer(n) => u64::try_from(*n).ok(),
        _ => None,
    }
}
