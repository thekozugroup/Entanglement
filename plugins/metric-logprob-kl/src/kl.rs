//! Parsing and the divergence. See `README.md` for the definition.

use std::fmt;

use serde::de::{Deserialize, Deserializer, Error, MapAccess, Visitor};

/// Largest output that is read. It bounds the memory the two parsed outputs
/// need to well under the host's 256 MiB.
pub const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;

/// Smallest probability of a bin, so that a token one side does not list gives
/// a large finite divergence.
pub const FLOOR: f64 = 1e-10;

/// How far above 1 the listed probabilities of a position may add up, to allow
/// for rounded logprobs.
const MASS_TOLERANCE: f64 = 1e-3;

/// The listed tokens of one position with their natural log probabilities,
/// sorted by token. A boxed slice and not a map: a map allocates a node of
/// several hundred bytes for every position, and an output can hold 600 000.
#[derive(Debug)]
pub struct Position(Box<[(String, f64)]>);

impl Position {
    fn logprob(&self, token: &str) -> Option<f64> {
        let i = self
            .0
            .binary_search_by(|(t, _)| t.as_str().cmp(token))
            .ok()?;
        Some(self.0[i].1)
    }

    /// The token of this position that `other` does not list, if there is
    /// exactly one.
    fn only_here(&self, other: &Position) -> Option<&(String, f64)> {
        let mut only = self.0.iter().filter(|(t, _)| other.logprob(t).is_none());
        let first = only.next()?;
        only.next().is_none().then_some(first)
    }
}

impl<'de> Deserialize<'de> for Position {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Tokens;
        impl<'de> Visitor<'de> for Tokens {
            type Value = Position;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a non-empty object of token to logprob")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Position, M::Error> {
                let mut tokens = Vec::new();
                let mut mass = 0.0;
                while let Some((token, logprob)) = map.next_entry::<String, f64>()? {
                    if !logprob.is_finite() || logprob > 0.0 {
                        return Err(M::Error::custom("a logprob is finite and at most 0"));
                    }
                    mass += libm::exp(logprob);
                    tokens.push((token, logprob));
                }
                if tokens.is_empty() || mass > 1.0 + MASS_TOLERANCE {
                    return Err(M::Error::custom("not a distribution"));
                }
                tokens.sort_unstable_by(|x, y| x.0.cmp(&y.0));
                if tokens.windows(2).any(|w| w[0].0 == w[1].0) {
                    return Err(M::Error::custom("duplicate token"));
                }
                Ok(Position(tokens.into_boxed_slice()))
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
///
/// `swapped_in` is the token the other side lists in place of one of `side`'s.
/// `side` may hold it just below the end of its list, so it gets the other
/// side's probability, but no more than the smallest probability `side` lists
/// and no more than `side` leaves unlisted.
fn bins(side: &Position, union: &[&String], swapped_in: Option<&(String, f64)>) -> Vec<f64> {
    let listed: f64 = side.0.iter().map(|&(_, l)| libm::exp(l)).sum();
    let mut rest = (1.0 - listed).max(0.0);
    let swapped_in = swapped_in.map(|(token, logprob)| {
        let smallest = side.0.iter().map(|&(_, l)| l).fold(*logprob, f64::min);
        let p = libm::exp(smallest).min(rest);
        rest -= p;
        (token, p)
    });
    let mut p: Vec<f64> = union
        .iter()
        .map(|&t| match swapped_in {
            Some((token, p)) if token == t => p,
            _ => side.logprob(t).map_or(0.0, libm::exp),
        })
        .chain([rest])
        .map(|v| v.max(FLOOR))
        .collect();
    let total: f64 = p.iter().sum();
    p.iter_mut().for_each(|v| *v /= total);
    p
}

/// `(KL(p||q) + KL(q||p)) / 2` of one position. Written as one sum so that it
/// is symmetric to the last bit and no term is negative.
fn divergence(a: &Position, b: &Position) -> f64 {
    let mut union: Vec<&String> = a.0.iter().chain(&b.0).map(|(t, _)| t).collect();
    union.sort_unstable();
    union.dedup();
    // Two lists of the same length, at least 2, that differ in one token: what
    // a near tie at the end of truncated lists gives.
    let (in_a, in_b) = if a.0.len() == b.0.len() && a.0.len() >= 2 {
        (a.only_here(b), b.only_here(a))
    } else {
        (None, None)
    };
    let sum: f64 = bins(a, &union, in_b)
        .iter()
        .zip(&bins(b, &union, in_a))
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
        check(A, r#"[{"the": -0.1, "one": -3.0}]"#, 0.035_418_015_560_124);
        check(
            A,
            r#"[{"the": -0.1, "one": -3.0, "two": -6.0}]"#,
            1.379_758_909_334_763,
        );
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

    /// One position as JSON, from probabilities.
    fn position(tokens: &[(&str, f64)]) -> String {
        let entries: Vec<String> = tokens
            .iter()
            .map(|(t, p)| format!("\"{t}\": {}", p.ln()))
            .collect();
        format!("{{{}}}", entries.join(", "))
    }

    fn output(positions: &[String]) -> String {
        format!("[{}]", positions.join(", "))
    }

    fn between(a: &[(&str, f64)], b: &[(&str, f64)]) -> f64 {
        let (a, b) = (output(&[position(a)]), output(&[position(b)]));
        let d = distance(a.as_bytes(), b.as_bytes());
        assert_eq!(d.to_bits(), distance(b.as_bytes(), a.as_bytes()).to_bits());
        d
    }

    #[test]
    fn a_near_tie_at_the_end_of_truncated_lists_is_a_small_difference() {
        let d = between(
            &[("a", 0.3), ("b", 0.2001)],
            &[("a", 0.30001), ("c", 0.2002)],
        );
        assert!((d - 0.000_000_045_331_752).abs() < 1e-10, "{d}");

        // Top-5 lists whose fifth entry differs, among 19 equal positions.
        let top5 = |fifth| {
            let head = [("a", 0.4), ("b", 0.2), ("c", 0.1), ("d", 0.05)];
            position(&[&head[..], &[(fifth, 0.02)]].concat())
        };
        let mut a = vec![top5("e"); 20];
        let b = output(&a);
        a[19] = top5("f");
        let d = distance(output(&a).as_bytes(), b.as_bytes());
        assert!(d < 1e-12, "{d}");
    }

    /// The other side's token is counted up to the end of the list only, so a
    /// token that is far above it still counts.
    #[test]
    fn a_swapped_token_far_above_the_end_of_the_other_list_counts() {
        let d = between(&[("the", 0.5), ("x", 0.1)], &[("the", 0.1), ("y", 0.5)]);
        assert!((d - 0.643_775_164_973_64).abs() < 1e-10, "{d}");
        let d = between(
            &[("the", 0.5), ("junk", 0.1)],
            &[("the", 0.5), ("cat", 0.45)],
        );
        assert!(d > 0.2, "{d}");
    }

    /// A token that a side does not list has probability 0 in every other case.
    #[test]
    fn other_differences_between_the_lists_are_not_excused() {
        for (a, b) in [
            // No shared token.
            (&[("yes", 0.4)][..], &[("no", 0.4)][..]),
            // Two tokens differ.
            (
                &[("a", 0.3), ("b", 0.2), ("c", 0.1)][..],
                &[("a", 0.3), ("d", 0.2), ("e", 0.1)][..],
            ),
            // Different lengths.
            (
                &[("a", 0.3), ("b", 0.2)][..],
                &[("a", 0.3), ("c", 0.2), ("d", 0.1)][..],
            ),
            (&[("a", 0.3), ("b", 0.2)][..], &[("a", 0.3)][..]),
            // Nothing is left unlisted.
            (&[("a", 0.6), ("b", 0.4)][..], &[("a", 0.6), ("c", 0.4)][..]),
        ] {
            let d = between(a, b);
            assert!(d > 1.0, "{a:?} {b:?}: {d}");
        }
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
