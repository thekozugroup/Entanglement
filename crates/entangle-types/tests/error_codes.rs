//! Contract test: stable `ENTANGLE-Exxxx` codes identify exactly one variant.
//!
//! The workspace publishes `ENTANGLE-Exxxx` codes as a caller-facing API:
//! operators grep logs for them and downstream tests assert on them. That only
//! works if a code is unambiguous — if two enums both emit `ENTANGLE-E0301`,
//! "the E0301 error" no longer names a single failure mode.
//!
//! This test parses the `#[error("ENTANGLE-Exxxx: …")]` declarations straight
//! out of the error-enum sources (via `std::fs` relative to
//! `CARGO_MANIFEST_DIR`) and fails if any code is claimed twice. Parsing the
//! text rather than the values means new variants are covered the moment they
//! are written, with no registry to keep in sync.
//!
//! Scope: the enums listed in [`ERROR_SOURCES`]. Other crates' error enums are
//! not yet collision-free (several deliberately mirror `EntangleError` codes),
//! so they are excluded until their ownership is settled — add each file here
//! as its domain is de-duplicated.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

/// Error-enum sources covered by this contract, relative to this crate's
/// `CARGO_MANIFEST_DIR` (`crates/entangle-types`).
const ERROR_SOURCES: &[&str] = &[
    "src/errors.rs",
    // Resources and preferred nodes of a task (E0218).
    "src/resource.rs",
    "../entangle-runtime/src/integrity.rs",
    // Reloads, drains and stopped calls (E0759, E0781-E0791, E0874).
    "../entangle-runtime/src/errors.rs",
    "../entangle-host/src/errors.rs",
    "../entangle-biscuits/src/bridge.rs",
    "../entangle-biscuits/src/content.rs",
    // Remote capability tokens (E0450–E0469). E0411/E0412 are shared on
    // purpose with `BiscuitError` (biscuits/src/errors.rs, not covered).
    "../entangle-biscuits/src/templates.rs",
    "../entangle-scheduler/src/stream/error.rs",
    "../entangle-scheduler/src/transport/error.rs",
    // Trust files (E0107, E0108).
    "../entangle-peers/src/errors.rs",
    // Remote one-shot tasks: another wire version (E0330), and a worker that
    // fell silent (E0328, E0329), next to each transport's own codes.
    "../entangle-scheduler/src/wire.rs",
    // What an executor does not take (E0216, E0217).
    "../entangle-scheduler/src/admission.rs",
    // Values of `[compute]` (E0223).
    "../entangle-bin/src/compute_config.rs",
    // Placement and capability reports (E0404, E0405, E0407, E0408).
    "../entangle-scheduler/src/placement.rs",
    "../entangle-scheduler/src/report.rs",
    "../entangle-mesh-iroh/src/error.rs",
    "../entangle-mesh-tailscale/src/error.rs",
    // Submit-time refusals and workload presets (E0470–E0473).
    "../entangle-scheduler/src/submit.rs",
    // Commands that print the headers of a remote MCP server (E0744-E0747).
    "../entangle-agent-host/src/headers_helper.rs",
    // Keyring files (E0436–E0439).
    "../entangle-signing/src/keyring.rs",
    // Revoked publisher keys (E0950-E0954, E0957).
    "../entangle-signing/src/revocation.rs",
    // Files of a package directory (E0440, E0441).
    "../entangle-signing/src/package_io.rs",
    "../entangle-oci/src/error.rs",
    // The cosign requirement for plugins (E0230-E0233).
    "../entangle-signing/src/cosign.rs",
    "../entangle-sandbox/src/error.rs",
    // The network scope of sandboxed processes (E0673-E0677; E0672 is in
    // error.rs).
    "../entangle-sandbox/src/egress.rs",
    // The agent-session sandbox (E0681, E0682).
    "../entangle-sandbox/src/agent.rs",
    "../entangle-runtime/src/native.rs",
    "../entangle-observability/src/error.rs",
    // Daemon ownership of its socket and state directory (E0868-E0871).
    "../entangle-bin/src/ownership.rs",
    // A task for a plugin that this node has not loaded (E0293).
    "../entangle-bin/src/methods.rs",
    // The reputation file (E0406, E0409).
    "../entangle-bin/src/reputation_file.rs",
    // `entangle image` (E0560–E0572).
    "../entangle-cli/src/cmd/image/error.rs",
    // `entangle trust` (E0955, E0956).
    "../entangle-cli/src/cmd/trust.rs",
    "../entangle-inference/src/error.rs",
    // Pairing, after both devices proved the code (E0707–E0712).
    "../entangle-pairing/src/confirm.rs",
    // The local RPC client (E0603–E0609).
    "../entangle-rpc/src/errors.rs",
    // The Docker plugin (E0250–E0259); its text reaches the caller unchanged.
    "../../plugins/docker/src/error.rs",
];

/// The `ENTANGLE-` prefix a stable code always carries.
const PREFIX: &str = "ENTANGLE-E";

/// One `#[error("ENTANGLE-Exxxx: …")]` declaration site.
#[derive(Debug)]
struct Site {
    /// Source file, as listed in [`ERROR_SOURCES`].
    file: &'static str,
    /// 1-based line of the `#[error(` attribute.
    line: usize,
    /// The enum variant the attribute is attached to.
    variant: String,
}

/// Read one covered source file, failing loudly if it has moved or is unreadable.
fn read_source(rel: &'static str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "error-code contract test could not read {} (from ERROR_SOURCES entry {rel:?}): {e}. \
             If the file moved, update ERROR_SOURCES — do not drop the coverage.",
            path.display()
        )
    })
}

/// Extract a 4-digit code from an attribute body, e.g. `"E0301"`.
///
/// Returns `None` when the text carries no `ENTANGLE-E` marker at all.
/// Panics when the marker is present but malformed, since a variant whose code
/// is not well-formed silently escapes every collision check.
fn extract_code(file: &str, line: usize, attr: &str) -> Option<String> {
    let start = attr.find(PREFIX)? + PREFIX.len();
    let digits: String = attr[start..].chars().take(4).collect();
    assert!(
        digits.len() == 4 && digits.chars().all(|c| c.is_ascii_digit()),
        "{file}:{line}: malformed error code — expected `{PREFIX}` followed by four digits, \
         found {PREFIX}{digits:?} in: {attr}"
    );
    Some(format!("E{digits}"))
}

/// Name of the variant an attribute is attached to: the first identifier on the
/// next line that is not blank, a comment, or another attribute.
fn variant_after(lines: &[&str], mut idx: usize) -> Option<String> {
    while idx < lines.len() {
        let line = lines[idx].trim();
        if line.is_empty() || line.starts_with("//") || line.starts_with("#[") {
            idx += 1;
            continue;
        }
        let name: String = line
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        return (!name.is_empty()).then_some(name);
    }
    None
}

/// Every `(code, site)` pair declared by `#[error(…)]` attributes in one file.
///
/// Only attributes count. Codes appearing in doc comments, prose, or test
/// assertions are ignored, so this reflects the real variant → code mapping.
fn declarations(file: &'static str, src: &str) -> Vec<(String, Site)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut found = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if !lines[i].trim_start().starts_with("#[error(") {
            i += 1;
            continue;
        }
        // `#[error(…)]` may wrap over several lines; join until it closes.
        let start = i;
        let mut attr = String::new();
        while i < lines.len() {
            attr.push_str(lines[i].trim());
            if lines[i].trim_end().ends_with(")]") {
                break;
            }
            i += 1;
        }
        assert!(
            i < lines.len(),
            "{file}:{}: unterminated `#[error(` attribute",
            start + 1
        );
        if let Some(code) = extract_code(file, start + 1, &attr) {
            let variant = variant_after(&lines, i + 1).unwrap_or_else(|| {
                panic!(
                    "{file}:{}: could not determine the variant carrying ENTANGLE-{code}",
                    start + 1
                )
            });
            found.push((
                code,
                Site {
                    file,
                    line: start + 1,
                    variant,
                },
            ));
        }
        i += 1;
    }
    found
}

/// Collect every declaration across [`ERROR_SOURCES`], keyed by code.
fn declarations_by_code() -> BTreeMap<String, Vec<Site>> {
    let mut by_code: BTreeMap<String, Vec<Site>> = BTreeMap::new();
    for rel in ERROR_SOURCES {
        let src = read_source(rel);
        let decls = declarations(rel, &src);
        assert!(
            !decls.is_empty(),
            "no ENTANGLE-Exxxx declarations parsed from {rel}: either the file no longer \
             declares error codes or the parser needs updating — a silently empty scan would \
             make this contract test vacuous"
        );
        for (code, site) in decls {
            by_code.entry(code).or_default().push(site);
        }
    }
    by_code
}

/// No stable code may be claimed by two different variants.
#[test]
fn error_codes_are_unique() {
    let by_code = declarations_by_code();

    // Guard against a parser that "passes" by finding almost nothing.
    assert!(
        by_code.len() >= 18,
        "expected at least 18 distinct error codes across {} files, found {}: {:?}",
        ERROR_SOURCES.len(),
        by_code.len(),
        by_code.keys().collect::<Vec<_>>()
    );

    let mut report = String::new();
    for (code, sites) in &by_code {
        if sites.len() > 1 {
            let _ = writeln!(
                report,
                "  ENTANGLE-{code} is claimed by {} variants:",
                sites.len()
            );
            for site in sites {
                let _ = writeln!(report, "    - {}:{} {}", site.file, site.line, site.variant);
            }
        }
    }
    assert!(
        report.is_empty(),
        "stable error-code collisions detected — one ENTANGLE-Exxxx code must name exactly one \
         failure mode. Move one side to a free code in its own domain range and update the range \
         table in crates/entangle-types/src/errors.rs:\n{report}"
    );
}

/// Where a variant's doc comment states a code, it must match the code the
/// variant actually emits — stale docs send callers grepping for the wrong string.
#[test]
fn doc_comments_match_emitted_codes() {
    for rel in ERROR_SOURCES {
        let src = read_source(rel);
        let lines: Vec<&str> = src.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if !line.trim_start().starts_with("#[error(") {
                continue;
            }
            let mut attr = String::new();
            let mut j = i;
            while j < lines.len() {
                attr.push_str(lines[j].trim());
                if lines[j].trim_end().ends_with(")]") {
                    break;
                }
                j += 1;
            }
            let Some(emitted) = extract_code(rel, i + 1, &attr) else {
                continue;
            };

            // Collect every code mentioned in the contiguous doc-comment block
            // directly above, then require the emitted code to be among them.
            //
            // We deliberately do NOT require the *nearest* mention to match:
            // the module doc asks maintainers to record superseded codes in
            // the variant's docs (e.g. "Previously ENTANGLE-E0500"), and a
            // nearest-wins rule would turn that good practice into a
            // confusing failure. Membership still catches the drift that
            // matters — a variant whose docs never mention the code it emits.
            let mut documented = Vec::new();
            let mut k = i;
            while k > 0 {
                let above = lines[k - 1].trim();
                if !above.starts_with("///") {
                    break;
                }
                k -= 1;
                if let Some(code) = extract_code(rel, k + 1, above) {
                    documented.push(code);
                }
            }
            if !documented.is_empty() {
                assert!(
                    documented.contains(&emitted),
                    "{rel}:{}: variant emits ENTANGLE-{emitted} but its doc comment only \
                     mentions {}",
                    i + 1,
                    documented
                        .iter()
                        .map(|c| format!("ENTANGLE-{c}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
    }
}

/// The ranges the table in `src/errors.rs` registers: its `//! | Exxxx | …`
/// and `//! | Exxxx–Eyyyy | …` rows.
fn registered_ranges() -> Vec<(u16, u16)> {
    let table = read_source("src/errors.rs");
    let mut ranges = Vec::new();
    for line in table.lines() {
        let Some(cell) = line.strip_prefix("//! | E") else {
            continue;
        };
        let Some(cell) = cell.split('|').next() else {
            continue;
        };
        let mut bounds = cell.trim().split("–E");
        let (Some(lo), hi) = (bounds.next(), bounds.next()) else {
            continue;
        };
        let (Ok(lo), Ok(hi)) = (
            lo.trim().parse::<u16>(),
            hi.unwrap_or(lo).trim().parse::<u16>(),
        ) else {
            continue;
        };
        ranges.push((lo, hi));
    }
    ranges
}

/// Every code a covered enum emits lies in a range registered in the table of
/// `src/errors.rs`: an operator who sees the code can find its domain, and a
/// new area cannot quietly squat on numbers nobody claimed.
#[test]
fn every_covered_code_is_in_a_registered_range() {
    let ranges = registered_ranges();
    assert!(
        ranges.len() >= 20,
        "parsed only {} range rows from src/errors.rs: {ranges:?}",
        ranges.len()
    );
    let mut report = String::new();
    for (code, sites) in declarations_by_code() {
        let n: u16 = code[1..].parse().expect("four digits");
        if ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&n)) {
            continue;
        }
        for site in sites {
            let _ = writeln!(
                report,
                "  ENTANGLE-{code}: {}:{} {}",
                site.file, site.line, site.variant
            );
        }
    }
    assert!(
        report.is_empty(),
        "error codes outside every range registered in crates/entangle-types/src/errors.rs \
         — add a row for the domain:\n{report}"
    );
}

/// Agent-session codes (range E0680–E0699) that are emitted as string
/// literals (`bail!`, JSON-RPC error text) rather than `#[error]`
/// attributes, so [`error_codes_are_unique`] cannot see them. Each code
/// names one failure; this registry is checked against the sources below in
/// both directions, so a new literal code in the range must be listed here
/// (and in docs/operations.md §6).
const AGENT_LITERAL_CODES: &[(&str, &str)] = &[
    // Same failure as `entangle_sandbox::AgentSandboxError::Path`, raised by
    // the CLI for a missing `--sandbox-read`/`--sandbox-write` path.
    ("E0682", "unusable agent sandbox path"),
    (
        "E0680",
        "--require-sandbox on a host that cannot engage every sandbox layer",
    ),
    (
        "E0683",
        "sandboxed session whose project directory would expose the home directory, credentials or Entanglement's state",
    ),
    (
        "E0684",
        "new or changed user-level MCP server without consent",
    ),
    (
        "E0685",
        "daemon unreachable for the built-in `entangle` server",
    ),
    ("E0686", "no such plugin tool, or bad tool arguments"),
    ("E0691", "audit file of an agent session not created"),
    (
        "E0687",
        "built-in server name already taken (see AGENT_SHARED_CODES)",
    ),
    (
        "E0688",
        "plugin invocation through the built-in server failed",
    ),
    ("E0689", "agent whose adapter is deferred"),
];

/// Codes deliberately declared by more than one enum: the same failure seen
/// at two layers. E0687 is raised by `AgentSession::add_builtin_server`
/// (`SessionError::BuiltinNameTaken`) when the session is prepared and by
/// `Gateway::start` (`GatewayError::BuiltinNameTaken`) for a gateway built
/// without a session; both mean "the name `entangle` is already a
/// configured server".
const AGENT_SHARED_CODES: &[&str] = &["E0687"];

/// Sources that emit agent-session codes, relative to this crate.
const AGENT_SOURCES: &[&str] = &[
    "../entangle-cli/src/cmd/agent.rs",
    "../entangle-cli/src/cmd/agent_sandbox.rs",
    "../entangle-cli/src/cmd/agent_consent.rs",
    "../entangle-cli/src/cmd/agent_tools.rs",
    "../entangle-agent-host/src/builtin.rs",
    "../entangle-agent-host/src/gateway.rs",
    "../entangle-agent-host/src/session.rs",
    "../entangle-agent-host/src/errors.rs",
];

/// Codes E0680–E0699 in non-comment lines before the `#[cfg(test)]` module.
fn agent_codes_in(file: &'static str) -> BTreeMap<String, usize> {
    let src = read_source(file);
    let mut out = BTreeMap::new();
    for line in src.lines() {
        let t = line.trim_start();
        if t.starts_with("#[cfg(test)]") {
            break;
        }
        if t.starts_with("//") {
            continue;
        }
        let mut rest = t;
        while let Some(i) = rest.find("ENTANGLE-E06") {
            let digits: String = rest[i + 10..].chars().take(4).collect();
            if let Ok(n) = digits.parse::<u16>() {
                if (680..=699).contains(&n) {
                    *out.entry(format!("E{digits}")).or_insert(0) += 1;
                }
            }
            rest = &rest[i + 12..];
        }
    }
    out
}

#[test]
fn agent_literal_codes_are_registered() {
    let mut found: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for file in AGENT_SOURCES {
        for code in agent_codes_in(file).into_keys() {
            found.entry(code).or_default().push(file);
        }
    }
    let registered: BTreeMap<&str, &str> = AGENT_LITERAL_CODES.iter().copied().collect();
    for (code, files) in &found {
        assert!(
            registered.contains_key(code.as_str()),
            "ENTANGLE-{code} is emitted in {files:?} but not listed in AGENT_LITERAL_CODES"
        );
    }
    for code in registered.keys() {
        assert!(
            found.contains_key(*code),
            "ENTANGLE-{code} is listed in AGENT_LITERAL_CODES but no agent source emits it"
        );
    }
    // A code emitted by two `#[error]` enums must be a declared shared one.
    let mut enum_sites: BTreeMap<String, usize> = BTreeMap::new();
    for file in [
        "../entangle-agent-host/src/gateway.rs",
        "../entangle-agent-host/src/errors.rs",
    ] {
        for (code, _) in declarations(file, &read_source(file)) {
            if code.as_str() >= "E0680" && code.as_str() <= "E0699" {
                *enum_sites.entry(code).or_insert(0) += 1;
            }
        }
    }
    for (code, n) in enum_sites {
        assert!(
            n == 1 || AGENT_SHARED_CODES.contains(&code.as_str()),
            "ENTANGLE-{code} is declared by {n} enums; list it in AGENT_SHARED_CODES with the reason"
        );
    }
}
