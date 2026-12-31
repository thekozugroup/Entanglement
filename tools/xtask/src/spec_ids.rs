//! The acceptance IDs of `docs/architecture.md` §16. Used by `cargo xtask
//! acceptance` and by `crates/entangle-atc-matrix`, which includes this file.

use std::collections::BTreeMap;

/// The IDs that §16 defines, each with the line where it is first defined.
/// Only the §16 block (from the first `### 16.` heading up to
/// `### Acceptance summary`) is read, and only lines that begin with an ID, so
/// that a mention elsewhere does not create a requirement.
pub fn spec_ids(spec: &str) -> BTreeMap<String, usize> {
    let mut in_block = false;
    let mut out = BTreeMap::new();
    for (i, line) in spec.lines().enumerate() {
        if line.starts_with("### 16.") {
            in_block = true;
        } else if line.starts_with("### Acceptance summary") {
            break;
        }
        if !in_block {
            continue;
        }
        if let Some(id) = leading_id(line.trim_start()) {
            out.entry(id).or_insert(i + 1);
        }
    }
    out
}

/// `ATC-<GROUP>-<N>` at the start of `line`, where a group has one or two words.
fn leading_id(line: &str) -> Option<String> {
    let id: String = line
        .chars()
        .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '-')
        .collect();
    let (group, number) = id.strip_prefix("ATC-")?.rsplit_once('-')?;
    let words: Vec<&str> = group.split('-').collect();
    let well_formed = !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && words.len() <= 2
        && words
            .iter()
            .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_uppercase()));
    well_formed.then_some(id)
}
