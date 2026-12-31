//! Governance checks: `cargo xtask bus-factor` (ATC-BUS-1),
//! `cargo xtask rotation-note-check` (ATC-BUS-2), and the two reports
//! `cargo xtask commit-share` and `cargo xtask maintainers-check`.
//!
//! These used to be inline Python in `.github/workflows/bus-factor.yml`, which
//! could not be tested. Everything here is a pure function over inputs
//! (a roles file, CODEOWNERS, `git log` output, a rotations file, a clock) so
//! the integration tests in `tests/governance.rs` can drive the commands
//! against fixture repositories and files.
//!
//! # Bus factor (spec 12.1, INV-BUS-1)
//! `docs/maintainers/roles.toml`:
//! ```toml
//! [role.release-lead]
//! holders = ["alice", "bob"]
//!
//! # optional: extra identities for a handle (git author name / e-mail)
//! [identity.alice]
//! emails = ["alice@corp.example"]
//! names  = ["Alice Example"]
//! ```
//! A holder is *active* for a role if, in the trailing window (60 days), they
//! authored a merge commit that changes a file in a crate the role owns:
//!
//! * Only merges on the first-parent history of `HEAD` count, so a merge on
//!   another branch, or a back-merge inside a branch, does not. The files of a
//!   merge are its difference to the first parent. Squash and rebase merges
//!   leave no merge commit and therefore never count.
//! * A crate is a directory under `crates/`. `.github/CODEOWNERS` says which
//!   roles own it ([`CodeOwners`]), and the holder must be an owner named by
//!   that rule.
//! * An author matches a handle when the author name equals the handle
//!   (case-insensitive), the e-mail local part equals the handle, the e-mail is
//!   a GitHub noreply address (`<id>+<handle>@users.noreply.github.com`) for
//!   the handle, or the name / e-mail is listed under `[identity.<handle>]`.
//!
//! Every role must have at least [`MIN_ACTIVE_HOLDERS`] active holders.
//! A shallow clone is refused, here and by `commit-share`.
//!
//! # Rotation note (spec 12.1)
//! `docs/governance/rotations.md` holds notes under `## YYYY-MM-DD ...`
//! headings. The newest must be at most 35 days old and must list at least
//! [`MIN_ACTIVE_HOLDERS`] holders for every role, one line per role:
//! `- <role>: @handle, @handle`. Only holders that the roles file declares for
//! the role count.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};

/// Minimum number of active holders per role (INV-BUS-1).
pub const MIN_ACTIVE_HOLDERS: usize = 2;
/// Trailing window for "active", in days.
pub const ACTIVE_WINDOW_DAYS: u32 = 60;
/// Maximum age of the newest rotation note, in days.
pub const ROTATION_MAX_AGE_DAYS: i64 = 35;

/// Roles that must exist in the roster, whatever the file says.
pub const REQUIRED_ROLES: &[&str] = &[
    "core-runtime-lead",
    "mesh-lead",
    "agent-lead",
    "security-lead",
    "release-lead",
];

// ---------------------------------------------------------------------------
// Roster
// ---------------------------------------------------------------------------

/// Parsed `roles.toml`.
#[derive(Debug, Default)]
pub struct Roster {
    /// Role name -> holder handles.
    pub roles: BTreeMap<String, Vec<String>>,
    /// Handle (lowercase) -> extra e-mails (lowercase).
    pub emails: BTreeMap<String, Vec<String>>,
    /// Handle (lowercase) -> extra names (lowercase).
    pub names: BTreeMap<String, Vec<String>>,
}

fn string_list(v: Option<&toml::Value>) -> Vec<String> {
    v.and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

impl Roster {
    /// Parse the roster from TOML text.
    pub fn parse(text: &str) -> Result<Self> {
        let doc: toml::Value = toml::from_str(text).context("parsing roles file")?;
        let mut r = Roster::default();
        if let Some(roles) = doc.get("role").and_then(|v| v.as_table()) {
            for (name, body) in roles {
                r.roles
                    .insert(name.clone(), string_list(body.get("holders")));
            }
        }
        if let Some(ids) = doc.get("identity").and_then(|v| v.as_table()) {
            for (handle, body) in ids {
                let h = handle.to_lowercase();
                r.emails.insert(
                    h.clone(),
                    string_list(body.get("emails"))
                        .iter()
                        .map(|s| s.to_lowercase())
                        .collect(),
                );
                r.names.insert(
                    h,
                    string_list(body.get("names"))
                        .iter()
                        .map(|s| s.to_lowercase())
                        .collect(),
                );
            }
        }
        Ok(r)
    }

    /// Does git author (`name`, `email`) correspond to `handle`?
    pub fn matches(&self, handle: &str, name: &str, email: &str) -> bool {
        let h = handle.to_lowercase();
        let (name, email) = (name.to_lowercase(), email.to_lowercase());
        if name == h {
            return true;
        }
        if let Some((local, domain)) = email.split_once('@') {
            if local == h {
                return true;
            }
            if domain == "users.noreply.github.com" {
                let user = local.rsplit_once('+').map_or(local, |(_, u)| u);
                if user == h {
                    return true;
                }
            }
        }
        self.emails.get(&h).is_some_and(|v| v.contains(&email))
            || self.names.get(&h).is_some_and(|v| v.contains(&name))
    }
}

// ---------------------------------------------------------------------------
// CODEOWNERS
// ---------------------------------------------------------------------------

/// One CODEOWNERS rule.
#[derive(Debug, Clone)]
pub struct OwnerRule {
    /// The path pattern as written.
    pub pattern: String,
    /// Owner handles, lowercase, without `@`.
    pub owners: BTreeSet<String>,
    /// Roles given to the rule by a `# role:` line above it.
    pub roles: BTreeSet<String>,
}

/// Parsed `.github/CODEOWNERS`.
///
/// A comment line `# role: <name> [<name>...]` gives the rules directly below
/// it, up to the next blank line or `# role:` line, to those roles. As on
/// GitHub, the last rule that matches a path decides, for owners and roles.
#[derive(Debug, Default)]
pub struct CodeOwners {
    rules: Vec<OwnerRule>,
}

impl CodeOwners {
    /// Parse the file. Unknown comment lines are ignored.
    pub fn parse(text: &str) -> Self {
        let mut rules = Vec::new();
        let mut roles = BTreeSet::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() {
                roles.clear();
            } else if let Some(comment) = line.strip_prefix('#') {
                if let Some(list) = comment.trim().strip_prefix("role:") {
                    roles = list.split_whitespace().map(str::to_owned).collect();
                }
            } else {
                let rule = line.split('#').next().unwrap_or_default();
                let mut fields = rule.split_whitespace();
                let Some(pattern) = fields.next() else {
                    continue;
                };
                rules.push(OwnerRule {
                    pattern: pattern.to_owned(),
                    owners: fields
                        .filter_map(|o| o.strip_prefix('@'))
                        .map(str::to_lowercase)
                        .collect(),
                    roles: roles.clone(),
                });
            }
        }
        CodeOwners { rules }
    }

    /// The rule that decides `path` (repository-relative, `/`-separated).
    pub fn rule_for(&self, path: &str) -> Option<&OwnerRule> {
        self.rules
            .iter()
            .rev()
            .find(|r| pattern_matches(&r.pattern, path))
    }
}

/// CODEOWNERS pattern matching for the forms GitHub documents: `*`, `?`,
/// `**`, a leading `/` and a trailing `/`.
fn pattern_matches(pattern: &str, path: &str) -> bool {
    let directory = pattern.ends_with('/');
    let trimmed = pattern.trim_end_matches('/');
    // A pattern without an inner or leading slash matches at any depth.
    let anchored = trimmed.contains('/');
    let pat: Vec<&str> = trimmed.trim_start_matches('/').split('/').collect();
    let segs: Vec<&str> = path.split('/').collect();
    let starts = if anchored { 1 } else { segs.len() };
    (0..starts).any(|from| segments_match(&pat, &segs[from..], directory))
}

fn segments_match(pat: &[&str], path: &[&str], directory: bool) -> bool {
    match pat.split_first() {
        // Everything below a matched directory matches too.
        None => !directory || !path.is_empty(),
        Some((&"**", rest)) => {
            (0..=path.len()).any(|skip| segments_match(rest, &path[skip..], directory))
        }
        // `dir/*` matches the files in `dir`, not those further down.
        Some((&"*", [])) if !directory => path.len() == 1,
        Some((first, rest)) => path.split_first().is_some_and(|(seg, tail)| {
            glob_segment(first.as_bytes(), seg.as_bytes()) && segments_match(rest, tail, directory)
        }),
    }
}

fn glob_segment(pat: &[u8], text: &[u8]) -> bool {
    match pat.split_first() {
        None => text.is_empty(),
        Some((b'*', rest)) => (0..=text.len()).any(|skip| glob_segment(rest, &text[skip..])),
        Some((&c, rest)) => text
            .split_first()
            .is_some_and(|(&t, tail)| (c == b'?' || c == t) && glob_segment(rest, tail)),
    }
}

/// The crate directory name of a path under `crates/`.
fn crate_of(path: &str) -> Option<&str> {
    let (name, _) = path.strip_prefix("crates/")?.split_once('/')?;
    Some(name)
}

// ---------------------------------------------------------------------------
// Bus factor
// ---------------------------------------------------------------------------

/// One commit's author and changed files.
#[derive(Debug, Clone)]
pub struct Commit {
    /// Author name.
    pub name: String,
    /// Author e-mail.
    pub email: String,
    /// Changed files, repository-relative.
    pub paths: Vec<String>,
}

/// Per-role outcome.
#[derive(Debug)]
pub struct RoleStatus {
    /// Role name.
    pub role: String,
    /// Declared holders.
    pub holders: Vec<String>,
    /// Declared holders with a merge into an owned crate in the window.
    pub active: Vec<String>,
    /// Whether CODEOWNERS gives the role any rule.
    pub owns_paths: bool,
}

/// Result of [`evaluate_bus_factor`].
#[derive(Debug)]
pub struct BusFactorReport {
    /// One entry per role (required roles first-class even when absent).
    pub roles: Vec<RoleStatus>,
}

impl BusFactorReport {
    /// Human-readable violations (empty = invariant holds).
    pub fn violations(&self) -> Vec<String> {
        self.roles
            .iter()
            .filter(|r| r.active.len() < MIN_ACTIVE_HOLDERS)
            .map(|r| {
                let unowned = if r.owns_paths {
                    ""
                } else {
                    "; CODEOWNERS gives this role no path"
                };
                format!(
                    "{}: {} active holder(s) of {} declared (need >= {}); active: [{}], declared: [{}]{unowned}",
                    r.role,
                    r.active.len(),
                    r.holders.len(),
                    MIN_ACTIVE_HOLDERS,
                    r.active.join(", "),
                    r.holders.join(", ")
                )
            })
            .collect()
    }

    /// Markdown body for the P0 issue.
    pub fn issue_body(&self) -> String {
        let mut s = String::from("## P0: Bus Factor Violation (INV-BUS-1)\n\n");
        s.push_str(&format!(
            "The following roles have fewer than {MIN_ACTIVE_HOLDERS} active holders \
             (active = at least one merge into a crate the role owns per \
             `.github/CODEOWNERS` in the trailing {ACTIVE_WINDOW_DAYS} days):\n\n"
        ));
        for v in self.violations() {
            s.push_str(&format!("- {v}\n"));
        }
        s.push_str(
            "\n**Required action**: seat additional active holders in \
             `docs/maintainers/roles.toml` and update `.github/CODEOWNERS`.\n\n\
             See spec section 12.1 (INV-BUS-1).\n",
        );
        s
    }
}

/// The roles the file declares plus the required ones.
fn all_roles(roster: &Roster) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = roster.roles.keys().cloned().collect();
    names.extend(REQUIRED_ROLES.iter().map(|s| (*s).to_owned()));
    names
}

/// Count active holders per role. Pure: `merges` are the merge commits already
/// restricted to the trailing window.
pub fn evaluate_bus_factor(
    roster: &Roster,
    owners: &CodeOwners,
    merges: &[Commit],
) -> BusFactorReport {
    let merged_into = |role: &str, handle: &str| {
        let handle_lc = handle.to_lowercase();
        merges
            .iter()
            .filter(|m| roster.matches(handle, &m.name, &m.email))
            .flat_map(|m| &m.paths)
            .filter(|p| crate_of(p).is_some())
            .filter_map(|p| owners.rule_for(p))
            .any(|r| r.roles.contains(role) && r.owners.contains(&handle_lc))
    };
    let roles = all_roles(roster)
        .into_iter()
        .map(|role| {
            let holders = roster.roles.get(&role).cloned().unwrap_or_default();
            let mut seen = BTreeSet::new();
            let active = holders
                .iter()
                .filter(|h| seen.insert(h.to_lowercase()))
                .filter(|h| merged_into(&role, h))
                .cloned()
                .collect();
            let owns_paths = owners.rules.iter().any(|r| r.roles.contains(&role));
            RoleStatus {
                role,
                holders,
                active,
                owns_paths,
            }
        })
        .collect();
    BusFactorReport { roles }
}

/// Refuse a shallow clone: git presents the oldest commit it has as one that
/// adds every file, under its author's name, and hides the commits before it.
fn require_full_history(repo: &Path) -> Result<()> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--is-shallow-repository"])
        .output()
        .context("running git — is it on PATH?")?;
    if !out.status.success() {
        bail!(
            "git rev-parse failed in {}: {}",
            repo.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    if String::from_utf8_lossy(&out.stdout).trim() != "false" {
        bail!(
            "{} is a shallow clone, so its history does not show who changed what; \
             run `git fetch --unshallow` there first",
            repo.display()
        );
    }
    Ok(())
}

/// The commits `git log <select> HEAD` yields that are dated inside the
/// trailing window, with the files each one changes.
fn git_log(repo: &Path, select: &[&str], now_unix: i64, window_days: u32) -> Result<Vec<Commit>> {
    require_full_history(repo)?;
    let since = now_unix - i64::from(window_days) * 86_400;
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "core.quotepath=false", "log"])
        .args(select)
        // No --since/--until: git stops walking at the first commit outside
        // the range, which hides in-window merges behind an older one when
        // dates are not monotonic along history. Filter ourselves instead.
        // A rename lists both paths, so moving a file out of a crate counts.
        .args(["--name-only", "--no-renames", "--no-relative"])
        .args(["--no-show-signature", "--format=%x1e%an%x1f%ae%x1f%at"])
        .args(["HEAD", "--"])
        .output()
        .context("running git — is it on PATH?")?;
    if !out.status.success() {
        bail!(
            "git log failed in {}: {}",
            repo.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .split('\u{1e}')
        .filter_map(|record| {
            let mut lines = record.lines();
            let mut it = lines.next()?.split('\u{1f}');
            let (n, e, t) = (it.next()?, it.next()?, it.next()?);
            let t: i64 = t.trim().parse().ok()?;
            (since <= t && t <= now_unix).then(|| Commit {
                name: n.to_owned(),
                email: e.to_owned(),
                paths: lines.filter(|l| !l.is_empty()).map(str::to_owned).collect(),
            })
        })
        .collect())
}

/// The merges on the first-parent history of `HEAD` in the trailing window.
pub fn git_merges(repo: &Path, now_unix: i64, window_days: u32) -> Result<Vec<Commit>> {
    let select = ["--first-parent", "--merges", "--diff-merges=first-parent"];
    git_log(repo, &select, now_unix, window_days)
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

/// Where CODEOWNERS lives, relative to the repository root.
pub const CODEOWNERS_PATH: &str = ".github/CODEOWNERS";

/// Options for [`bus_factor`].
pub struct BusFactorOptions<'a> {
    /// Roles file.
    pub roles_file: &'a Path,
    /// Git repository to read merges and CODEOWNERS from.
    pub repo: &'a Path,
    /// "Now" as a unix timestamp.
    pub now_unix: i64,
    /// Where to write the issue body when violations exist.
    pub report: Option<&'a Path>,
}

/// Run the bus-factor check. `Ok(violations)`; empty means the invariant holds.
pub fn bus_factor(opts: &BusFactorOptions<'_>) -> Result<Vec<String>> {
    let roster = Roster::parse(&read(opts.roles_file)?)?;
    let owners = CodeOwners::parse(&read(&opts.repo.join(CODEOWNERS_PATH))?);
    let merges = git_merges(opts.repo, opts.now_unix, ACTIVE_WINDOW_DAYS)?;
    let report = evaluate_bus_factor(&roster, &owners, &merges);
    for r in &report.roles {
        println!(
            "{:<20} {} active of {} declared ({})",
            r.role,
            r.active.len(),
            r.holders.len(),
            if r.active.len() >= MIN_ACTIVE_HOLDERS {
                "ok"
            } else {
                "VIOLATION"
            }
        );
    }
    let violations = report.violations();
    if let (Some(path), false) = (opts.report, violations.is_empty()) {
        std::fs::write(path, report.issue_body())
            .with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(violations)
}

// ---------------------------------------------------------------------------
// Rotation notes
// ---------------------------------------------------------------------------

/// Days since 1970-01-01 for a proleptic Gregorian civil date.
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse `YYYY-MM-DD` into days since the epoch, validating ranges.
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let (y, m, d) = (
        it.next()?.parse::<i64>().ok()?,
        it.next()?.parse::<i64>().ok()?,
        it.next()?.parse::<i64>().ok()?,
    );
    if it.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) || s.len() != 10 {
        return None;
    }
    let days = days_from_civil(y, m, d);
    // Reject 2026-02-31 style dates by round-tripping through the next day.
    let mdays = days_from_civil(
        if m == 12 { y + 1 } else { y },
        if m == 12 { 1 } else { m + 1 },
        1,
    ) - days_from_civil(y, m, 1);
    (d <= mdays).then_some(days)
}

/// Dates of all `## YYYY-MM-DD` note headings in `text`.
pub fn note_dates(text: &str) -> Vec<(String, i64)> {
    text.lines()
        .filter_map(|l| l.strip_prefix("## "))
        .filter_map(|rest| {
            let date: String = rest.chars().take(10).collect();
            parse_date(&date).map(|d| (date, d))
        })
        .collect()
}

/// How far ahead of the UTC date a note may be dated: a maintainer east of
/// UTC (up to UTC+14) who writes their local date can be one day ahead.
pub const MAX_FUTURE_SKEW_DAYS: i64 = 1;

/// The handles each role line of the note dated `date` lists, lowercase.
/// A role line is `- <role>: @handle, @handle`.
fn note_holders(text: &str, date: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut holders: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_note = false;
    for line in text.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            in_note = heading.starts_with(date);
        } else if line.starts_with("# ") {
            in_note = false;
        } else if in_note {
            let Some((role, list)) = line
                .trim()
                .strip_prefix("- ")
                .and_then(|l| l.split_once(':'))
            else {
                continue;
            };
            let handles = list
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '@'))
                .filter_map(|w| w.strip_prefix('@'))
                .map(str::to_lowercase);
            holders
                .entry(role.trim().to_owned())
                .or_default()
                .extend(handles);
        }
    }
    holders
}

/// Check the newest rotation note: its age, and the holders it lists for each
/// role. `today` is days since the epoch (UTC). `Ok(message)` when both hold;
/// `Err` with every reason when not. A note dated up to
/// [`MAX_FUTURE_SKEW_DAYS`] after `today` counts as today's.
pub fn rotation_note_check(
    text: &str,
    roster: &Roster,
    today: i64,
    max_age_days: i64,
) -> Result<String> {
    let notes = note_dates(text);
    let Some((date, days)) = notes.iter().max_by_key(|(_, d)| *d) else {
        bail!("no rotation notes found (expected headings like `## 2026-01-31 - title`)");
    };
    let age = today - days;
    if age < -MAX_FUTURE_SKEW_DAYS {
        bail!(
            "newest rotation note is dated {date}, in the future ({} day(s) ahead of the UTC \
             date; at most {MAX_FUTURE_SKEW_DAYS} is allowed for time zones ahead of UTC)",
            -age
        );
    }
    let age = age.max(0);
    let mut problems = Vec::new();
    if age > max_age_days {
        problems.push(format!(
            "newest rotation note is {date}, {age} days old; the limit is {max_age_days} days. \
             Add a dated note to docs/governance/rotations.md before releasing."
        ));
    }
    let listed = note_holders(text, date);
    for role in all_roles(roster) {
        let declared: BTreeSet<String> = roster
            .roles
            .get(&role)
            .into_iter()
            .flatten()
            .map(|h| h.to_lowercase())
            .collect();
        let shown = listed
            .get(&role)
            .map_or(0, |l| l.intersection(&declared).count());
        if shown < MIN_ACTIVE_HOLDERS {
            problems.push(format!(
                "note {date} lists {shown} holder(s) of the roles file for {role} \
                 (need >= {MIN_ACTIVE_HOLDERS}, as `- {role}: @handle, @handle`)"
            ));
        }
    }
    if !problems.is_empty() {
        bail!("{}", problems.join("\n"));
    }
    Ok(format!(
        "newest rotation note {date} is {age} day(s) old (limit {max_age_days}) and lists \
         >= {MIN_ACTIVE_HOLDERS} holders for every role"
    ))
}

// ---------------------------------------------------------------------------
// Commit share (input to the monthly review)
// ---------------------------------------------------------------------------

/// A crate is flagged when one author has more than this share of its recent
/// commits, in percent.
pub const MAX_COMMIT_SHARE_PERCENT: usize = 80;

/// The largest author of one crate's recent commits.
#[derive(Debug)]
pub struct CrateShare {
    /// Crate directory name.
    pub krate: String,
    /// Commits in the window that change the crate.
    pub commits: usize,
    /// Roster handle of the largest author, else their e-mail.
    pub top_author: String,
    /// How many of those commits are theirs.
    pub top_commits: usize,
}

impl CrateShare {
    /// Whether the largest author is over [`MAX_COMMIT_SHARE_PERCENT`].
    pub fn flagged(&self) -> bool {
        self.top_commits * 100 > self.commits * MAX_COMMIT_SHARE_PERCENT
    }
}

/// Per-crate share of the largest author over the non-merge commits reachable
/// from `HEAD` in the trailing [`ACTIVE_WINDOW_DAYS`].
pub fn commit_share(roles_file: &Path, repo: &Path, now_unix: i64) -> Result<Vec<CrateShare>> {
    let roster = Roster::parse(&read(roles_file)?)?;
    let commits = git_log(repo, &["--no-merges"], now_unix, ACTIVE_WINDOW_DAYS)?;
    let mut crates: BTreeMap<&str, BTreeMap<String, usize>> = BTreeMap::new();
    for c in &commits {
        let author = roster
            .roles
            .values()
            .flatten()
            .find(|h| roster.matches(h, &c.name, &c.email))
            .map_or_else(|| c.email.to_lowercase(), |h| h.to_lowercase());
        let touched: BTreeSet<&str> = c.paths.iter().filter_map(|p| crate_of(p)).collect();
        for krate in touched {
            *crates
                .entry(krate)
                .or_default()
                .entry(author.clone())
                .or_default() += 1;
        }
    }
    Ok(crates
        .into_iter()
        .filter_map(|(krate, authors)| {
            let commits = authors.values().sum();
            let (top_author, top_commits) = authors.into_iter().max_by_key(|(_, n)| *n)?;
            Some(CrateShare {
                krate: krate.to_owned(),
                commits,
                top_author,
                top_commits,
            })
        })
        .collect())
}

// ---------------------------------------------------------------------------
// Per-crate maintainers (spec 12.1)
// ---------------------------------------------------------------------------

/// Crates that need maintainers besides the trust footprint.
const BINARY_CRATES: &[&str] = &["crates/entangle-bin", "crates/entangle-cli"];

/// The handles of a `MAINTAINERS.md`: the lines `- @handle`.
fn listed_maintainers(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("- @"))
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_lowercase)
        .collect()
}

/// Every trust-footprint crate, `entangle-bin` and `entangle-cli` needs a
/// `MAINTAINERS.md` with at least [`MIN_ACTIVE_HOLDERS`] maintainers who hold
/// a role that CODEOWNERS gives the crate. Returns the shortfalls.
pub fn maintainers_check(root: &Path) -> Result<Vec<String>> {
    let roster = Roster::parse(&read(&root.join("docs/maintainers/roles.toml"))?)?;
    let owners = CodeOwners::parse(&read(&root.join(CODEOWNERS_PATH))?);
    let footprint =
        crate::loc::Config::parse(&read(&root.join("docs/trust-footprint.toml"))?)?.crates;
    let mut problems = Vec::new();
    for dir in footprint
        .iter()
        .map(String::as_str)
        .chain(BINARY_CRATES.iter().copied())
    {
        let roles = owners
            .rule_for(&format!("{dir}/Cargo.toml"))
            .map(|r| r.roles.clone())
            .unwrap_or_default();
        if roles.is_empty() {
            problems.push(format!("{dir}: CODEOWNERS gives it no role"));
            continue;
        }
        let pool: BTreeSet<String> = roles
            .iter()
            .filter_map(|r| roster.roles.get(r))
            .flatten()
            .map(|h| h.to_lowercase())
            .collect();
        let file = root.join(dir).join("MAINTAINERS.md");
        let listed = match std::fs::read_to_string(&file) {
            Ok(text) => listed_maintainers(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                problems.push(format!("{dir}: no MAINTAINERS.md"));
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", file.display())),
        };
        let n = listed.intersection(&pool).count();
        if n < MIN_ACTIVE_HOLDERS {
            let roles: Vec<&str> = roles.iter().map(String::as_str).collect();
            problems.push(format!(
                "{dir}: {n} maintainer(s) holding {} (need >= {MIN_ACTIVE_HOLDERS})",
                roles.join(" or ")
            ));
        }
    }
    Ok(problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2024-02-29"), Some(19_782));
        assert_eq!(parse_date("2025-02-29"), None);
        assert_eq!(parse_date("2025-13-01"), None);
        assert_eq!(parse_date("2025-1-01"), None);
    }

    #[test]
    fn codeowners_patterns() {
        for (pattern, path, matches) in [
            ("*", "a/b/c", true),
            ("/crates/a/", "crates/a/src/lib.rs", true),
            ("/crates/a/", "crates/ab/src/lib.rs", false),
            ("/crates/a/", "crates/a", false),
            ("/crates/mesh-*/", "crates/mesh-iroh/Cargo.toml", true),
            ("/crates/mesh-*/", "crates/peers/Cargo.toml", false),
            ("docs/*", "docs/x.md", true),
            ("docs/*", "docs/a/x.md", false),
            ("*.rs", "crates/a/src/lib.rs", true),
            ("src/", "crates/a/src/lib.rs", true),
            ("/src/", "crates/a/src/lib.rs", false),
            ("**/tests/", "crates/a/tests/t.rs", true),
            ("/a?c", "abc", true),
        ] {
            assert_eq!(pattern_matches(pattern, path), matches, "{pattern} {path}");
        }
    }

    #[test]
    fn codeowners_roles_end_at_a_blank_line_and_the_last_rule_wins() {
        let o = CodeOwners::parse(
            "* @a\n\n# role: x y\n/crates/one/ @a @B # note\n\n/crates/two/ @a\n\
             # role: z\n/crates/one/special/ @a\n",
        );
        let rule = o.rule_for("crates/one/src/lib.rs").unwrap();
        assert_eq!(rule.roles, BTreeSet::from(["x".into(), "y".into()]));
        assert_eq!(rule.owners, BTreeSet::from(["a".into(), "b".into()]));
        assert!(o.rule_for("crates/two/lib.rs").unwrap().roles.is_empty());
        let special = o.rule_for("crates/one/special/f").unwrap();
        assert_eq!(special.roles, BTreeSet::from(["z".into()]));
    }

    #[test]
    fn author_matching() {
        let r = Roster::parse(
            "[role.a]\nholders=[\"alice\"]\n[identity.alice]\nemails=[\"al@corp.example\"]\nnames=[\"Alice E\"]\n",
        )
        .unwrap();
        assert!(r.matches("alice", "Alice", "x@y"));
        assert!(r.matches("alice", "z", "alice@host"));
        assert!(r.matches("alice", "z", "123+alice@users.noreply.github.com"));
        assert!(r.matches("alice", "z", "AL@corp.example"));
        assert!(r.matches("alice", "alice e", "q@q"));
        assert!(!r.matches("alice", "mallory", "mallory@users.noreply.github.com"));
    }
}
