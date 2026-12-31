//! `cargo xtask acceptance`: which proposition of spec §16 passed on which
//! platform, read from the output of `cargo test` on each of them.
//!
//! `crates/entangle-atc-matrix` shows that each ID has a test. This shows that
//! the tests ran and passed. A test implements `ATC-<GROUP>-<N>` when its
//! function name starts with `atc_<group>_<n>`. A test that returns early
//! because the host lacks something counts as passed: the output does not say
//! more.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use anyhow::{bail, Result};

/// The output of `cargo test` on one platform.
pub struct Log {
    /// The runner, such as `ubuntu-24.04`.
    pub platform: String,
    /// `None` when the runner left no output.
    pub output: Option<String>,
}

/// The operating systems that a limit can name.
const FAMILIES: &[(&str, &str)] = &[("ubuntu", "linux"), ("macos", "macos")];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    NotRun,
    Ignored,
    Passed,
    Failed,
}

pub struct Report {
    /// The table, as Markdown.
    pub markdown: String,
    /// Why the propositions do not all pass. Empty when they do.
    pub problems: Vec<String>,
}

/// The `[limits]` table: an ID that is tested on one operating system only.
pub fn parse_limits(text: &str) -> Result<BTreeMap<String, String>> {
    let table: toml::Table = text.parse()?;
    let Some(limits) = table.get("limits").and_then(|l| l.as_table()) else {
        bail!("no [limits] table");
    };
    limits
        .iter()
        .map(|(id, family)| match family.as_str() {
            Some(family) if FAMILIES.iter().any(|(_, f)| *f == family) => {
                Ok((id.clone(), family.to_owned()))
            }
            _ => bail!("the limit of {id} is neither \"linux\" nor \"macos\": {family}"),
        })
        .collect()
}

/// The ID that a test path such as `tests::atc_max_2_force_unload` stands for.
fn id_of_test(path: &str) -> Option<String> {
    let name = path.rsplit("::").next()?;
    let parts: Vec<&str> = name.strip_prefix("atc_")?.split('_').collect();
    let number = parts
        .iter()
        .position(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))?;
    let group = &parts[..number];
    let words = !group.is_empty()
        && group
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase()));
    words.then(|| {
        let group = group.join("-").to_ascii_uppercase();
        format!("ATC-{group}-{}", parts[number])
    })
}

/// Without terminal color sequences.
fn plain(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // `ESC [ ... letter`
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The result of every ID that the output reports. A failure of one test of an
/// ID wins over a pass of another.
fn results(output: &str) -> BTreeMap<String, Outcome> {
    let mut found = BTreeMap::new();
    for line in output.lines() {
        let line = plain(line);
        let Some((_, rest)) = line.split_once("test ") else {
            continue;
        };
        let Some((path, rest)) = rest.split_once(' ') else {
            continue;
        };
        let Some(id) = id_of_test(path) else {
            continue;
        };
        let Some((_, result)) = rest.split_once("... ") else {
            continue;
        };
        let outcome = if result.starts_with("ok") {
            Outcome::Passed
        } else if result.starts_with("FAILED") {
            Outcome::Failed
        } else if result.starts_with("ignored") {
            Outcome::Ignored
        } else {
            continue;
        };
        let entry = found.entry(id).or_insert(outcome);
        *entry = (*entry).max(outcome);
    }
    found
}

fn family(platform: &str) -> Result<&'static str> {
    match FAMILIES
        .iter()
        .find(|(prefix, _)| platform.starts_with(prefix))
    {
        Some((_, family)) => Ok(family),
        None => bail!("cannot tell the operating system of the platform {platform:?}"),
    }
}

/// Every ID must pass on every platform, or on every platform of the operating
/// system that `limits` names for it.
pub fn report(
    ids: &BTreeSet<String>,
    limits: &BTreeMap<String, String>,
    logs: &[Log],
) -> Result<Report> {
    if ids.is_empty() {
        bail!("§16 of the spec defines no ID");
    }
    let mut problems: Vec<String> = limits
        .keys()
        .filter(|id| !ids.contains(*id))
        .map(|id| format!("{id} has a platform limit, but §16 does not define it"))
        .collect();
    let mut columns = Vec::new();
    for log in logs {
        if log.output.is_none() {
            problems.push(format!("no test output from {}", log.platform));
        }
        let found = results(log.output.as_deref().unwrap_or_default());
        columns.push((log.platform.as_str(), family(&log.platform)?, found));
    }

    let mut markdown = String::from("## Acceptance propositions (spec §16)\n\n| ID |");
    for (platform, ..) in &columns {
        let _ = write!(markdown, " {platform} |");
    }
    markdown.push_str("\n|---|");
    markdown.push_str(&"---|".repeat(columns.len()));
    markdown.push('\n');

    let mut passed = 0;
    for id in ids {
        let limit = limits.get(id).map(String::as_str);
        let before = problems.len();
        let mut passes = 0;
        let _ = write!(markdown, "| {id} |");
        for (platform, family, found) in &columns {
            let outcome = found.get(id).copied().unwrap_or(Outcome::NotRun);
            let expected = limit.is_none_or(|limit| limit == *family);
            let cell = match outcome {
                Outcome::Passed => "pass".to_owned(),
                Outcome::Failed => "FAIL".to_owned(),
                Outcome::Ignored => "ignored".to_owned(),
                Outcome::NotRun if expected => "not run".to_owned(),
                Outcome::NotRun => format!("{} only", limit.unwrap_or_default()),
            };
            let _ = write!(markdown, " {cell} |");
            if outcome == Outcome::Passed {
                passes += 1;
            }
            match (outcome, expected) {
                (Outcome::Failed, _) => problems.push(format!("{id} failed on {platform}")),
                (Outcome::Passed, false) => problems.push(format!(
                    "{id} passed on {platform}, but its limit says {} only",
                    limit.unwrap_or_default()
                )),
                (Outcome::Ignored | Outcome::NotRun, true) => {
                    problems.push(format!("{id} did not pass on {platform}: {cell}"))
                }
                _ => {}
            }
        }
        markdown.push('\n');
        if passes == 0 {
            problems.push(format!("{id} passed on no platform"));
        }
        if problems.len() == before {
            passed += 1;
        }
    }

    let _ = write!(
        markdown,
        "\n{passed} of {} propositions passed on every platform that they are tested on. \
         {} are limited to one operating system.\n\n\
         A pass means that `cargo test` reported the tests of the ID as passed on that runner. \
         The three-host build of ATC-PKG-2 runs in reproducibility.yml and the real cosign check \
         of ATC-REL-1 in release.yml; neither is part of this table.\n",
        ids.len(),
        limits.len(),
    );
    Ok(Report { markdown, problems })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_names_map_to_ids() {
        for (path, id) in [
            ("atc_man_1_tier_under_declared_rejected", Some("ATC-MAN-1")),
            ("a::b::atc_max_tier_2_pure_plugin", Some("ATC-MAX-TIER-2")),
            ("atc_rel_2", Some("ATC-REL-2")),
            ("atc_matrix_full_coverage", None),
            ("atc_1_no_group", None),
            ("wrp_1_not_a_proposition", None),
        ] {
            assert_eq!(id_of_test(path).as_deref(), id, "{path}");
        }
    }

    #[test]
    fn results_are_read_from_libtest_output() {
        let output = "\
running 4 tests
test atc_man_1_a ... ok
test tests::atc_man_2_b - should panic ... ok
test atc_man_3_c ... \x1b[31mFAILED\x1b[0m
test atc_man_3_d ... ok
test atc_man_4_e ... ignored, needs hardware
noise test atc_man_5_f ... ok
test atc_man_6_g ... 
test result: ok. 4 passed; 1 failed
";
        let found = results(output);
        let expected = [
            ("ATC-MAN-1", Outcome::Passed),
            ("ATC-MAN-2", Outcome::Passed),
            ("ATC-MAN-3", Outcome::Failed),
            ("ATC-MAN-4", Outcome::Ignored),
            ("ATC-MAN-5", Outcome::Passed),
        ];
        assert_eq!(
            found.into_iter().collect::<Vec<_>>(),
            expected.map(|(id, o)| (id.to_owned(), o))
        );
    }
}
