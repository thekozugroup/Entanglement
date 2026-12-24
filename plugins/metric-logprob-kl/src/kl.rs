//! Parsing and the divergence. See `README.md` for the definition.

use std::collections::btree_map::{BTreeMap, Entry};
use std::fmt;

use serde::de::{Deserialize, Deserializer, Error, MapAccess, Visitor};

/// Largest output that is read. A larger one could exhaust the metric's
/// memory once parsed.
pub const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;

/// Smallest probability of a bin, so that a token one side does not list gives
/// a large finite divergence.
pub const FLOOR: f64 = 1e-10;

/// How far above 1 the listed probabilities of a position may add up, to allow
/// for rounded logprobs.
const MASS_TOLERANCE: f64 = 1e-3;

/// The listed tokens of one position with their natural log probabilities.
#[derive(Debug)]
pub struct Position(BTreeMap<String, f64>);

impl<'de> Deserialize<'de> for Position {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Tokens;
        impl<'de> Visitor<'de> for Tokens {
            type Value = Position;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a non-empty object of token to logprob")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Position, M::Error> {
                let mut tokens = BTreeMap::new();
                let mut mass = 0.0;
                while let Some((token, logprob)) = map.next_entry::<String, f64>()? {
                    if !logprob.is_finite() || logprob > 0.0 {
                        return Err(M::Error::custom("a logprob is finite and at most 0"));
                    }
                    mass += libm::exp(logprob);
                    match tokens.entry(token) {
                        Entry::Vacant(slot) => slot.insert(logprob),
                        Entry::Occupied(_) => return Err(M::Error::custom("duplicate token")),
                    };
                }
                if tokens.is_empty() || mass > 1.0 + MASS_TOLERANCE {
                    return Err(M::Error::custom("not a distribution"));
                }
                Ok(Position(tokens))
            }
        }
        deserializer.deserialize_map(Tokens)
    }
}

/// Parse an output, or `None` if it is not in the input format.
pub fn parse(bytes: &[u8]) -> Option<Vec<Position>> {
    if bytes.len() > MAX_INPUT_BYTES {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

/// The probabilities of `side` over the tokens of `union`, then the mass it
/// does not list, each at least [`FLOOR`], scaled to add up to 1.
fn bins(side: &Position, union: &[&String]) -> Vec<f64> {
    let listed: f64 = side.0.values().map(|&l| libm::exp(l)).sum();
    let mut p: Vec<f64> = union
        .iter()
        .map(|&t| side.0.get(t).map_or(0.0, |&l| libm::exp(l)))
        .chain([1.0 - listed])
        .map(|v| v.max(FLOOR))
        .collect();
    let total: f64 = p.iter().sum();
    p.iter_mut().for_each(|v| *v /= total);
    p
}

/// `(KL(p||q) + KL(q||p)) / 2` of one position. Written as one sum so that it
/// is symmetric to the last bit and no term is negative.
fn divergence(a: &Position, b: &Position) -> f64 {
    let mut union: Vec<&String> = a.0.keys().chain(b.0.keys()).collect();
    union.sort_unstable();
    union.dedup();
    let sum: f64 = bins(a, &union)
        .iter()
        .zip(&bins(b, &union))
        .map(|(&p, &q)| (p - q) * (libm::log(p) - libm::log(q)))
        .sum();
    0.5 * sum
}

/// The mean divergence over positions, or `+inf` when an output does not parse
/// or the two have different numbers of positions.
pub fn distance(a: &[u8], b: &[u8]) -> f64 {
    let (Some(a), Some(b)) = (parse(a), parse(b)) else {
        return f64::INFINITY;
    };
    if a.len() != b.len() {
        return f64::INFINITY;
    }
    if a.is_empty() {
        return 0.0;
    }
    let sum: f64 = a.iter().zip(&b).map(|(x, y)| divergence(x, y)).sum();
    sum / a.len() as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = r#"[{"the": -0.1, "a": -2.5}]"#;

    fn check(a: &str, b: &str, expected: f64) {
        let d = distance(a.as_bytes(), b.as_bytes());
        assert!((d - expected).abs() < 1e-10, "{d} != {expected}");
        assert_eq!(d.to_bits(), distance(b.as_bytes(), a.as_bytes()).to_bits());
    }

    /// The expected values come from `testdata/reference.py` (scipy).
    #[test]
    fn matches_the_reference_implementation() {
        check(A, r#"[{"the": -0.2, "a": -2.0}]"#, 0.038_256_725_535_509);
        check(A, r#"[{"the": -0.1, "one": -3.0}]"#, 1.361_036_917_371_02);
        check(
            r#"[{"yes": -0.01}]"#,
            r#"[{"no": -0.01}]"#,
            22.786_839_382_202_91,
        );
        check(
            r#"[{"the": -0.1, "a": -2.5}, {"cat": -0.5, "dog": -1.2}]"#,
            r#"[{"the": -0.1, "a": -2.5}, {"cat": -1.2, "dog": -0.5}]"#,
            0.106_867_756_730_151,
        );
    }

    #[test]
    fn equal_distributions_are_at_distance_zero() {
        assert_eq!(distance(A.as_bytes(), A.as_bytes()), 0.0);
        let reordered = br#" [ {"a":-2.5,"the":-0.1} ] "#;
        assert_eq!(distance(A.as_bytes(), reordered), 0.0);
        assert_eq!(distance(b"[]", b"[]"), 0.0);
        assert_eq!(distance(br#"[{"x": 0}]"#, br#"[{"x": -0.0}]"#), 0.0);
    }

    #[test]
    fn different_lengths_are_incomparable() {
        let two = r#"[{"the": -0.1}, {"cat": -0.1}]"#;
        assert_eq!(distance(A.as_bytes(), two.as_bytes()), f64::INFINITY);
        assert_eq!(distance(b"[]", A.as_bytes()), f64::INFINITY);
    }

    #[test]
    fn invalid_outputs_are_incomparable_even_with_themselves() {
        for bad in [
            &b""[..],
            b"the cat",
            b"{}",
            b"[{}]",
            b"[-0.1]",
            br#"[{"x": 0.5}]"#,
            br#"[{"x": "-1"}]"#,
            br#"[{"x": -1e999}]"#,
            br#"[{"x": -1, "x": -2}]"#,
            br#"[{"x": -0.1, "y": -0.1}]"#,
            br#"[{"x": -1}] trailing"#,
            b"\xff",
        ] {
            assert_eq!(distance(bad, bad), f64::INFINITY, "{bad:?}");
        }
    }

    #[test]
    fn oversized_outputs_are_refused() {
        let mut big = A.as_bytes().to_vec();
        big.resize(MAX_INPUT_BYTES, b' ');
        assert!(parse(&big).is_some());
        big.push(b' ');
        assert!(parse(&big).is_none());
    }
}
