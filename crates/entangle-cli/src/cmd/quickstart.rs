//! `entangle quickstart` — zero to a working plugin in one command.
//!
//! Six steps, all of them things the user would otherwise have to know about:
//!
//! 1. **identity** — create `~/.entangle/` and an Ed25519 key if absent
//!    (delegated wholesale to [`crate::cmd::init::ensure_initialised`]; no
//!    identity-writing code lives here).
//! 2. **trust** — put the user's own publisher key in their keyring, without
//!    which nothing they sign themselves can load. Done before the slow build
//!    so a keyring problem surfaces in milliseconds.
//! 3. **catalog** — resolve a plugin catalog and pick a starter plugin.
//! 4. **build + sign** — compile the starter to wasm and sign it with that key
//!    ([`crate::cmd::catalog::prepare`], the same pipeline `plugins build` uses).
//! 5. **load** — into the daemon if one is running, otherwise into a temporary
//!    in-process kernel that lives for the rest of this command.
//! 6. **invoke** — with `--input` or the starter's sample, printing the real
//!    output. A failed invocation fails the command. A plugin with neither is
//!    not invoked.
//!
//! A plugin whose world has no `run` export is refused before the build.
//!
//! # Idempotency
//! Running it twice must be safe, so every mutating step is a no-op the second
//! time: `init` keeps existing files, `ensure_trusted` leaves an already-trusted
//! key alone, the build overwrites its own output directory, and a plugin that
//! is already loaded is reported rather than treated as a failure.

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use clap::Args;

use crate::cmd::catalog::{self, CatalogEntry, InstallOptions};
use crate::cmd::init::InitArgs;
use crate::cmd::plugins::{render_output, Session};
use crate::config;

/// Timeout for the demo invocation.
const INVOKE_TIMEOUT_MS: u64 = 30_000;

/// Starter plugins, best first, with an input that shows each one off.
///
/// Preference order only — the catalog is the authority on what exists, and a
/// catalog holding none of these still works (the first entry is used).
/// `image-resize` is deliberately absent: its input is a binary image, which
/// makes a poor one-line demo.
const STARTERS: &[(&str, &str)] = &[
    (
        "json-query",
        r#"{"query":"hello","data":{"hello":"entanglement"}}"#,
    ),
    ("markdown-html", "# Hello from Entanglement\n"),
    ("csv-stats", "name,score\nalice,10\nbob,32\n"),
    ("compress", "entanglement runs signed wasm plugins"),
    (
        "qr-encode",
        "https://github.com/entanglement-dev/entanglement",
    ),
];

// ---------------------------------------------------------------------------
// CLI args
// ---------------------------------------------------------------------------

#[derive(Args, Debug, Default)]
pub struct QuickstartArgs {
    /// Catalog directory to install from.
    ///
    /// Same resolution order as `plugins install`: --catalog, $ENTANGLE_CATALOG,
    /// ./plugins, ~/.entangle/catalog.
    #[arg(long)]
    pub catalog: Option<PathBuf>,

    /// Starter plugin to install. Defaults to the first recommended plugin
    /// present in the catalog.
    #[arg(long)]
    pub plugin: Option<String>,

    /// Input to invoke the plugin with. The recommended starters have a
    /// sample; any other plugin is loaded but not invoked without this.
    #[arg(long)]
    pub input: Option<String>,

    /// Target triple to compile for.
    #[arg(long, default_value = crate::cmd::package::DEFAULT_TARGET)]
    pub target: String,

    /// Identity key PEM to sign with. Defaults to `~/.entangle/identity.key`.
    #[arg(long)]
    pub key: Option<PathBuf>,
}

// ---------------------------------------------------------------------------
// Starter selection (pure)
// ---------------------------------------------------------------------------

/// The sample input for `name`, if we know one.
fn sample_input_for(name: &str) -> Option<&'static str> {
    STARTERS
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, input)| *input)
}

/// Why `entry` cannot be the demo, when its WIT world has no `run` export:
/// the sentence says what to do with it instead.
fn without_run_export(entry: &CatalogEntry) -> Option<String> {
    // `ns:pkg@1.0.0/world` or `ns:pkg/world@1.0.0`.
    let world = entry.wit_world.as_deref()?;
    let world = world.rsplit('/').next()?.split('@').next()?;
    let name = &entry.name;
    let instead = if entry.is_metric() {
        format!(
            "it is a metric component; `entangle plugins install {name}` builds it and says \
             how to use it"
        )
    } else if world.ends_with("stream-plugin") {
        format!(
            "it is a streaming plugin; install it with `entangle plugins install {name}` and \
             run it with `entangle compute stream`"
        )
    } else if world == "migrate-hook" {
        "it only migrates state".to_owned()
    } else {
        return None;
    };
    Some(instead)
}

/// Choose which catalog entry to demo.
///
/// Prefers [`STARTERS`] order, then any wasm plugin, then whatever is first —
/// the six bundled plugins are not assumed to exist. Plugins without a `run`
/// export are passed over.
pub fn pick_starter(entries: &[CatalogEntry]) -> Result<&CatalogEntry> {
    let runnable = || entries.iter().filter(|e| without_run_export(e).is_none());
    for (name, _) in STARTERS {
        if let Some(e) = runnable().find(|e| e.name.eq_ignore_ascii_case(name)) {
            return Ok(e);
        }
    }
    if let Some(e) = runnable().find(|e| e.runtime == "wasm") {
        return Ok(e);
    }
    runnable().next().ok_or_else(|| {
        anyhow::anyhow!(
            "the catalog contains no plugin projects, so there is nothing to demo.\n\n\
             A catalog is a directory whose subdirectories each hold an entangle.toml.\n\
             List what a catalog contains with:\n  entangle plugins available --catalog <DIR>"
        )
    })
}

// ---------------------------------------------------------------------------
// Run
// ---------------------------------------------------------------------------

pub async fn run(args: QuickstartArgs) -> Result<()> {
    println!("entangle quickstart — identity, one plugin, one invocation.");
    println!();

    // -- 1. identity ------------------------------------------------------
    println!("[1/6] identity");
    crate::cmd::init::ensure_initialised(
        InitArgs {
            non_interactive: true,
            ..InitArgs::default()
        },
        false,
    )
    .await?;

    // -- 2. trust our own key --------------------------------------------
    // Before the slow build, not after: this is the step that makes a
    // self-signed plugin loadable at all, and it costs milliseconds.
    println!();
    println!("[2/6] trust");
    let key_path = args.key.clone().unwrap_or_else(config::identity_path);
    let trust = catalog::trust_own_key(&key_path)?;
    catalog::print_trust(&trust);

    // -- 3. catalog + starter --------------------------------------------
    println!();
    println!("[3/6] catalog");
    let catalog = catalog::resolve(args.catalog.clone())?;
    println!(
        "      {} (from {})",
        catalog.dir.display(),
        catalog.source.origin()
    );
    let listing = catalog::scan(&catalog.dir)?;
    for (dir, why) in &listing.problems {
        eprintln!("warning: skipped {} — {}", dir.display(), why);
    }
    let entry = match &args.plugin {
        Some(name) => catalog::find_entry(&catalog, name)?,
        None => pick_starter(&listing.entries)?.clone(),
    };
    println!(
        "      starter: {} v{} (tier {}) — {}",
        entry.name,
        entry.version,
        entry.tier,
        if entry.description.is_empty() {
            "(no description)"
        } else {
            &entry.description
        }
    );
    if listing.entries.len() > 1 {
        println!(
            "      ({} plugins in this catalog — see `entangle plugins available`)",
            listing.entries.len()
        );
    }

    // Before the slow build: the last step calls `run`.
    if let Some(instead) = without_run_export(&entry) {
        bail!(
            "ENTANGLE-E0764: quickstart cannot invoke {}: {instead}. Nothing was built.",
            entry.name
        );
    }

    // -- 4. build + sign -------------------------------------------------
    println!();
    println!("[4/6] build and sign");
    let prepared = catalog::prepare(
        &entry,
        &InstallOptions {
            name: entry.name.clone(),
            catalog: args.catalog.clone(),
            key: Some(key_path.clone()),
            out: None,
            target: args.target.clone(),
            wasm: None,
            no_load: false,
        },
    )?;
    println!(
        "      signed package: {} (effective tier {})",
        prepared.outcome.dist.display(),
        prepared.outcome.effective_tier
    );

    // -- 5. load ----------------------------------------------------------
    println!();
    println!("[5/6] load");
    let session = Session::connect().await?;
    let report = session
        .load_package(&prepared.outcome.dist, &prepared.outcome.plugin_id)
        .await?;
    if report.already_loaded {
        println!("      {} was already loaded", report.id);
    } else {
        println!("      loaded {} into the {}", report.id, session.describe());
    }

    // -- 6. invoke --------------------------------------------------------
    let input = args
        .input
        .clone()
        .or_else(|| sample_input_for(&entry.name).map(|s| s.to_owned()));
    let next = NextSteps {
        args: &args,
        name: &entry.name,
        id: &report.id,
        dist: &prepared.outcome.dist,
        via_daemon: session.is_daemon(),
    };

    println!();
    println!("[6/6] invoke");
    let Some(input) = input else {
        println!(
            "      not invoked: there is no sample input for {}",
            entry.name
        );
        if let Ok(readme) = readme_hint(&entry) {
            println!("      Input format: {readme}");
        }
        print_summary(&prepared, &next, None);
        return Ok(());
    };
    println!("      {}", invoke_line(&report.id, &input));
    let output = match session
        .invoke_bytes(&report.id, input.as_bytes(), INVOKE_TIMEOUT_MS)
        .await
    {
        Ok(output) => output,
        Err(e) => {
            // The install succeeded: say so, and hand back a command to retry.
            eprintln!(
                "{} is built, signed, and trusted; only its invocation failed.",
                report.id
            );
            for line in next.retry() {
                eprintln!("{line}");
            }
            if let Ok(readme) = readme_hint(&entry) {
                eprintln!("Input format: {readme}");
            }
            return Err(e.context(format!("invoking {} failed", report.id)));
        }
    };
    println!();
    println!("{}", render_output(&output));
    print_summary(&prepared, &next, Some(&input));

    Ok(())
}

/// Stands for the input in a command the user has to complete.
const INPUT_PLACEHOLDER: &str = "<your input>";

/// `word` as one POSIX shell word, so that a printed command does what is shown
/// when it is pasted.
fn sh_quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// A path as a shell word, quoted only when it has to be.
fn sh_path(path: &Path) -> String {
    let text = path.display().to_string();
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        text
    } else {
        sh_quote(&text)
    }
}

fn invoke_line(id: &str, input: &str) -> String {
    format!("entangle plugins invoke {id} --input {}", sh_quote(input))
}

/// What the commands printed after the load depend on.
struct NextSteps<'a> {
    args: &'a QuickstartArgs,
    name: &'a str,
    id: &'a str,
    dist: &'a Path,
    via_daemon: bool,
}

impl NextSteps<'_> {
    /// The commands that invoke the plugin. Without a daemon the load of this
    /// command ends with it, so the daemon has to load the package first.
    fn invoke(&self) -> Vec<String> {
        let invoke = invoke_line(self.id, INPUT_PLACEHOLDER);
        if self.via_daemon {
            return vec![invoke];
        }
        vec![
            "entangled run                  # in another terminal".to_owned(),
            format!("entangle plugins load {}", sh_path(self.dist)),
            invoke,
        ]
    }

    /// `quickstart` again, with the user's own input.
    fn quickstart(&self) -> String {
        let mut cmd = format!(
            "entangle quickstart --plugin {} --input {}",
            self.name,
            sh_quote(INPUT_PLACEHOLDER)
        );
        for (flag, value) in [("--catalog", &self.args.catalog), ("--key", &self.args.key)] {
            if let Some(value) = value {
                cmd.push_str(&format!(" {flag} {}", sh_path(value)));
            }
        }
        cmd
    }

    /// What to print when the invocation failed.
    fn retry(&self) -> Vec<String> {
        let indented = |line: String| format!("  {line}");
        let mut lines = Vec::new();
        if self.via_daemon {
            lines.push("Try your own input:".to_owned());
        } else {
            lines.push(
                "No daemon is running, so the plugin was loaded for this command only.".to_owned(),
            );
            lines.push("Try your own input:".to_owned());
            lines.push(indented(self.quickstart()));
            lines.push("Or keep the plugin loaded in the daemon:".to_owned());
        }
        lines.extend(self.invoke().into_iter().map(indented));
        lines
    }
}

/// Point at the plugin's README for the expected input format, if it has one.
fn readme_hint(entry: &CatalogEntry) -> Result<String> {
    let readme = entry.dir.join("README.md");
    if readme.exists() {
        Ok(readme.display().to_string())
    } else {
        bail!("no README.md")
    }
}

/// The closing "what just happened" + "what next" banner.
fn print_summary(prepared: &catalog::Prepared, next: &NextSteps<'_>, input: Option<&str>) {
    let dir = config::entangle_dir();
    println!();
    println!("What just happened");
    println!(
        "  1. identity  {} — your Ed25519 key; its fingerprint {} is the",
        config::identity_path().display(),
        prepared.outcome.fingerprint
    );
    println!("               <publisher> segment of every plugin you sign.");
    println!(
        "  2. trusted   your own publisher key in {} — the kernel only loads",
        dir.join("keyring.toml").display()
    );
    println!("               plugins signed by a key in that keyring, including your own.");
    println!(
        "  3. built     {} → {} (compiled to wasm and signed with that key)",
        prepared.entry.dir.display(),
        prepared.outcome.dist.display()
    );
    println!("  4. loaded    {}", next.id);
    match input {
        Some(input) => println!(
            "  5. invoked   it with --input {} and printed the output above.",
            sh_quote(input)
        ),
        None => println!("  5. not invoked: it needs an input of yours."),
    }

    if !next.via_daemon {
        println!();
        println!("  No daemon was running, so steps 4-5 used a temporary in-process kernel that");
        println!("  ended with this command. Everything on disk (identity, keyring, the signed");
        println!("  package) persists. The daemon keeps plugins loaded between commands.");
    }

    println!();
    println!("What to try next");
    if input.is_none() && !next.via_daemon {
        println!("  {}", next.quickstart());
    }
    for line in next.invoke() {
        println!("  {line}");
    }
    println!("  entangle plugins available                     # every plugin in the catalog");
    println!("  entangle plugins install <NAME>                # install another one");
    println!("  entangle plugins list                          # what is loaded right now");
    println!("  entangle doctor                                # check identity, keyring, daemon");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, runtime: &str) -> CatalogEntry {
        CatalogEntry {
            name: name.to_owned(),
            dir: PathBuf::from("/catalog").join(name),
            version: "0.1.0".to_owned(),
            tier: 1,
            runtime: runtime.to_owned(),
            description: String::new(),
            wit_world: None,
        }
    }

    #[test]
    fn a_metric_component_is_never_the_starter() {
        let mut metric = entry("metric-bleu-4", "wasm");
        metric.wit_world = Some("entangle:integrity@0.1.0/metric-plugin".into());
        assert!(metric.is_metric());
        let entries = vec![metric.clone(), entry("some-plugin", "wasm")];
        assert_eq!(pick_starter(&entries).unwrap().name, "some-plugin");
        assert!(
            pick_starter(&[metric]).is_err(),
            "only metrics: nothing to demo"
        );
    }

    #[test]
    fn a_world_without_a_run_export_is_never_the_starter() {
        let in_world = |name: &str, world: &str| {
            let mut e = entry(name, "wasm");
            e.wit_world = Some(world.to_owned());
            e
        };
        let stream = in_world("compress", "entangle:plugin@0.1.0/stream-plugin");
        let hook = in_world("hook", "entangle:plugin/migrate-hook@0.1.0");
        let plain = in_world("zzz", "entangle:plugin@0.1.0/plugin");
        let entries = vec![stream.clone(), hook.clone(), plain.clone()];
        assert_eq!(pick_starter(&entries).unwrap().name, "zzz");
        assert!(pick_starter(&[stream, hook]).is_err());
        assert!(without_run_export(&plain).is_none());
        let migratable = in_world("m", "entangle:plugin@0.1.0/migratable-plugin");
        assert!(without_run_export(&migratable).is_none());
    }

    /// The command shown is the command that ran: a shell reads the printed
    /// word back as the input, byte for byte.
    #[cfg(unix)]
    #[test]
    fn a_printed_input_is_read_back_by_the_shell_as_it_is() {
        let awkward = "it's $HOME `id` \\n \"x\"\nsecond line\n";
        for input in STARTERS.iter().map(|(_, i)| *i).chain([awkward, ""]) {
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(format!("printf %s {}", sh_quote(input)))
                .output()
                .unwrap();
            assert_eq!(out.stdout, input.as_bytes(), "{input:?}");
        }
    }

    #[test]
    fn starter_preference_is_honoured() {
        let entries = vec![
            entry("zzz-last", "wasm"),
            entry("csv-stats", "wasm"),
            entry("json-query", "wasm"),
        ];
        assert_eq!(pick_starter(&entries).unwrap().name, "json-query");
    }

    /// The bundled six are a preference, not a requirement: an unrelated catalog
    /// still gets a starter.
    #[test]
    fn an_unknown_catalog_still_yields_a_starter() {
        let entries = vec![
            entry("native-thing", "native"),
            entry("some-plugin", "wasm"),
        ];
        assert_eq!(pick_starter(&entries).unwrap().name, "some-plugin");
    }

    #[test]
    fn an_empty_catalog_explains_itself() {
        let err = pick_starter(&[]).expect_err("nothing to demo");
        let msg = format!("{err:#}");
        assert!(msg.contains("no plugin projects"), "{msg}");
        assert!(msg.contains("entangle plugins available"), "{msg}");
    }

    #[test]
    fn every_starter_has_a_sample_input() {
        for (name, _) in STARTERS {
            assert!(
                sample_input_for(name).is_some(),
                "no sample input for {name}"
            );
        }
        assert!(sample_input_for("json-QUERY").is_some(), "case-insensitive");
        assert!(sample_input_for("unheard-of").is_none());
    }
}
