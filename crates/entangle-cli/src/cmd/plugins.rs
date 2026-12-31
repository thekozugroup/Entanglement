//! `entangle plugins` subcommands.
//!
//! Two groups live under this noun:
//!
//! * **authoring** — `new` (scaffold a project) and `build` (compile + sign an
//!   arbitrary plugin directory into `dist/`). These are pure local operations
//!   and never touch the daemon; see [`crate::cmd::scaffold`] and
//!   [`crate::cmd::package`].
//! * **runtime** — `list`, `load`, `unload`, `invoke`.
//!
//! Iter 4: attempt RPC to the running `entangled` daemon first.
//! Falls back to a local in-process kernel ONLY when:
//!   - The daemon is not running (`RpcError::DaemonNotRunning`), AND
//!   - The user passed `--allow-local` (or `ENTANGLE_ALLOW_LOCAL=1`).
//!
//! If the daemon is not running and `--allow-local` is absent, the command
//! prints a friendly error and exits non-zero.

use anyhow::Context as _;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use clap::{Args, Subcommand};
use entangle_rpc::{Client as RpcClient, RpcError};
use entangle_runtime::Kernel;
use entangle_signing::Keyring;
use entangle_types::plugin_id::PluginId;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::cmd::plugin_ref;
use crate::config;

// ---------------------------------------------------------------------------
// Clap types
// ---------------------------------------------------------------------------

#[derive(Args)]
pub struct PluginsArgs {
    #[command(subcommand)]
    pub cmd: PluginsCmd,
}

#[derive(Subcommand)]
pub enum PluginsCmd {
    /// Scaffold a new plugin project that builds and loads as-is.
    New {
        /// Plugin name — also the crate name (`^[a-z][a-z0-9-]{0,62}$`).
        name: String,
        /// Directory to create. Defaults to `./<name>`.
        #[arg(long)]
        path: Option<PathBuf>,
        /// Declared tier ceiling: 1..=3 for wasm plugins (default 1), 4..=5
        /// with --native (default 5).
        #[arg(long)]
        tier: Option<u8>,
        /// Scaffold a native (tier 4-5) plugin: a host executable run in an
        /// OS sandbox and spoken to over stdin/stdout frames.
        #[arg(long)]
        native: bool,
        /// Manifest description.
        #[arg(long)]
        description: Option<String>,
        /// Where to get `entangle-sdk` from:
        /// `auto`, `crates-io[:<req>]`, `git[:<url>[#<rev>]]`, or `path:<DIR>`.
        #[arg(long, default_value = "auto")]
        sdk: String,
        /// Overwrite files that already exist.
        #[arg(long)]
        force: bool,
        /// Skip `cargo generate-lockfile` (builds need a Cargo.lock; create one yourself).
        #[arg(long)]
        no_lockfile: bool,
    },
    /// Build and sign a plugin project into `<dir>/dist/`.
    ///
    /// Works on any plugin directory, not just the bundled examples.
    Build {
        /// Plugin project directory (contains Cargo.toml + entangle.toml).
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Identity key PEM. Defaults to `~/.entangle/identity.key`.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Output directory. Defaults to `<dir>/dist`.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Package this pre-built `.wasm` instead of invoking cargo.
        #[arg(long, conflicts_with = "bin")]
        wasm: Option<PathBuf>,
        /// Package this pre-built host executable instead of invoking cargo
        /// (native plugins).
        #[arg(long)]
        bin: Option<PathBuf>,
        /// Target triple to compile for (wasm plugins; native plugins are
        /// built for the host).
        #[arg(long, default_value = crate::cmd::package::DEFAULT_TARGET)]
        target: String,
        /// Compress the package archive with N threads (zstd level 19 either
        /// way). The default, 1, is the reproducible archive; with N > 1 the
        /// archive is NOT bit-stable across thread counts, so its sha256 and
        /// detached signature differ from the default's.
        #[arg(long, value_name = "N", default_value_t = 1,
              value_parser = clap::value_parser!(u32)
                  .range(1..=i64::from(crate::cmd::repro::MAX_THREADS)))]
        threads: u32,
        /// Also sign with cosign (keyless: it asks you to log in, or uses the
        /// CI job's identity) and put the bundle in the package. The package
        /// archive is then different for every signing, because the bundle
        /// holds a one-time certificate.
        #[arg(long)]
        cosign: bool,
        /// Time recorded in the signature and exported to the build as
        /// SOURCE_DATE_EPOCH, in seconds since 1970. Overrides the
        /// SOURCE_DATE_EPOCH variable; without either it is 2024-01-01.
        #[arg(long, value_name = "SECONDS")]
        source_date_epoch: Option<u64>,
    },
    /// Verify a built package: its publisher signature, and with `--rebuild`
    /// that it reproduces from source.
    ///
    /// `--rebuild` rebuilds the plugin from `--source` with the recorded
    /// toolchain and flags and compares: source digest, git commit, toolchain,
    /// flags, manifest, wasm, then checks the publisher signature against the
    /// keyring, the rest of the provenance and the archive's bytes. Prints `PASS` (exit 0) or `FAIL: <first difference>`
    /// (non-zero).
    Verify {
        /// A package archive (`*.tar.zst`) or a build output directory.
        package: PathBuf,
        /// Rebuild from source and compare (ATC-PKG-4).
        #[arg(long)]
        rebuild: bool,
        /// Plugin source directory for --rebuild. Defaults to the current directory.
        #[arg(long)]
        source: Option<PathBuf>,
        /// Rebuild from a fresh local clone of the git repository that holds
        /// --source, at the commit the package records, instead of from the
        /// files in --source.
        #[arg(long, requires = "rebuild")]
        clone: bool,
        /// Publisher keyring. Defaults to `~/.entangle/keyring.toml`.
        #[arg(long)]
        keyring: Option<PathBuf>,
        /// Target triple the package was built for.
        #[arg(long, default_value = crate::cmd::package::DEFAULT_TARGET)]
        target: String,
    },
    /// Build, sign, trust and load a catalog plugin by NAME — the one-command path.
    // `long_about` rather than a doc comment: clap reflows doc comments into
    // paragraphs, which turns the numbered resolution order into an unreadable
    // run-on line. The order is the thing users come to this help for.
    #[command(long_about = "\
Build, sign, trust and load a catalog plugin by NAME — the one-command path.

It compiles the named plugin from source, signs it with YOUR identity key, adds
your own publisher key to your keyring (without which a self-signed plugin will
not load), and loads the result. There is no plugin registry to download from.

Catalog resolution order, first hit wins:
  1. --catalog <DIR>
  2. $ENTANGLE_CATALOG
  3. ./plugins            (relative to the current directory)
  4. ~/.entangle/catalog

An explicitly named catalog (--catalog or $ENTANGLE_CATALOG) that does not exist
is an error; the last two are skipped when absent. If none is found, the error
lists every path tried and how to get a catalog.

The compile step runs `cargo build --release --target wasm32-wasip2` and takes
tens of seconds to minutes.

If the daemon is not running, the load is verified in a temporary in-process
kernel and the command says so — the signed package still persists on disk, so
`entangled run` followed by `entangle plugins load <DIR>` picks it up. Use
--no-load to skip loading entirely.")]
    Install {
        /// What to install: a plugin name as shown by `entangle plugins
        /// available`; an `oci://registry/repo:tag` reference; an
        /// `https://…/<name>.tar.zst` URL (its detached signature is fetched
        /// from the same URL plus `.sig`); a package archive on disk
        /// (`./<name>.tar.zst`); or an offline pack (`./<file>.entanglepack`).
        ///
        /// For everything but a catalog name the package is installed only if
        /// its signature verifies against YOUR keyring, its tier is within
        /// `max_tier_allowed` and it is not disabled; the build/catalog
        /// options below are refused.
        name: String,
        /// Catalog directory to install from (highest-priority source).
        #[arg(long)]
        catalog: Option<PathBuf>,
        /// Identity key PEM to sign with. Defaults to `~/.entangle/identity.key`.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Where to write the signed package. Defaults to `~/.entangle/plugins/<NAME>`.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Target triple to compile for.
        #[arg(long, default_value = crate::cmd::package::DEFAULT_TARGET)]
        target: String,
        /// Package this pre-built artifact instead of compiling (`.wasm`, or a host
        /// executable for a native plugin).
        #[arg(long)]
        wasm: Option<PathBuf>,
        /// Build, sign and trust, but do not load the result.
        #[arg(long)]
        no_load: bool,
        /// For `oci://` references only: allow plain HTTP to a registry that is not on
        /// loopback. Trust is unaffected: the publisher signature is still required.
        #[arg(long)]
        insecure_registry: bool,
        /// For `.entanglepack` files only: add these publisher keys from the
        /// pack to your keyring (comma-separated fingerprints). They must be
        /// exactly the pack's keys that your keyring does not hold (the
        /// refusal without this flag lists them). An added key is trusted
        /// for that publisher's plugins from every source, not only the pack.
        #[arg(long, value_name = "FP[,FP...]")]
        trust_pack_keys: Option<String>,
        /// For download URLs only: the `<publisher>/<name>@<version>` the
        /// package must be. Needed when the URL's file name is not
        /// `<name>-<version>.tar.zst`; otherwise the file name is the check.
        #[arg(long, value_name = "PUBLISHER/NAME@VERSION")]
        expect: Option<String>,
        /// For `oci://` references only: the publisher key fingerprint (32
        /// hex) the package must be signed by. The first install from a
        /// repository pins the publisher that signed it; this flag also
        /// re-pins a repository to a new publisher.
        #[arg(long, value_name = "FINGERPRINT")]
        publisher: Option<String>,
        /// Allow replacing an installed plugin of the same publisher with a
        /// LOWER version (refused by default with ENTANGLE-E0946: an old
        /// release is still validly signed, so a server could roll you back).
        #[arg(long)]
        allow_downgrade: bool,
    },
    /// Publish a signed plugin package (a build `dist/` directory or packed
    /// `.tar.zst`) to an OCI registry: `publish <PACKAGE> oci://host/repo:tag`.
    Publish {
        /// Build output directory (`plugin.wasm`, `entangle.toml`, `plugin.wasm.sig`)
        /// or a packed package file.
        package: PathBuf,
        /// Destination, `oci://registry[:port]/repo:tag`.
        reference: String,
        /// Allow plain HTTP to a registry that is not on loopback.
        #[arg(long)]
        insecure_registry: bool,
    },
    /// Show a repository's tags and whether its signed mirror listing verifies.
    Tags {
        /// `oci://registry[:port]/repo`.
        reference: String,
        /// Allow plain HTTP to a registry that is not on loopback.
        #[arg(long)]
        insecure_registry: bool,
        /// Mirror keys file (default `~/.entangle/mirror-keys.toml`).
        #[arg(long)]
        mirror_keys: Option<PathBuf>,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Exit non-zero unless the listing signature verified.
        #[arg(long)]
        require_verified: bool,
        /// Accept a correctly signed listing that is OLDER than the newest
        /// one this machine has seen for the repository, and make it the new
        /// baseline. Without it such a listing is refused as a rollback
        /// (ENTANGLE-E0820). Use it once, after confirming that the mirror
        /// was deliberately restored from an older snapshot.
        #[arg(long)]
        accept_older_listing: bool,
    },
    /// Sign and publish a mirror listing for a repository (mirror operators).
    MirrorSign {
        /// `oci://registry[:port]/repo`.
        reference: String,
        /// Mirror signing key PEM. Must not be a trusted publisher key.
        #[arg(long)]
        key: PathBuf,
        /// Listing lifetime in days.
        #[arg(long, default_value_t = 7)]
        ttl_days: u64,
        /// Allow plain HTTP to a registry that is not on loopback.
        #[arg(long)]
        insecure_registry: bool,
    },
    /// List the plugins in the resolved catalog (name, tier, description).
    #[command(
        visible_alias = "search",
        long_about = "\
List the plugins in the resolved catalog: name, declared tier, version, and
description, read from each plugin's entangle.toml.

The catalog is resolved exactly as `plugins install` resolves it:
  1. --catalog <DIR>
  2. $ENTANGLE_CATALOG
  3. ./plugins            (relative to the current directory)
  4. ~/.entangle/catalog"
    )]
    Available {
        /// Catalog directory to list. Same resolution order as `install`.
        #[arg(long)]
        catalog: Option<PathBuf>,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// List currently loaded plugins.
    List {
        /// Emit machine-readable JSON instead of a plain ID per line.
        #[arg(long)]
        json: bool,
    },
    /// Load a plugin package from a directory.
    Load {
        /// Path to the plugin directory.
        dir: String,
        /// When this is a new version of a loaded plugin (hot reload): accept
        /// that it declares capabilities the loaded version does not, or a
        /// higher tier. Without it such a reload is refused and the
        /// capability diff is printed.
        #[arg(long)]
        accept_new_capabilities: bool,
        /// When this is a lower version of a loaded plugin: accept the
        /// downgrade.
        #[arg(long)]
        allow_downgrade: bool,
    },
    /// Allow a disabled plugin to load again (removes it from `[plugins] disabled`).
    ///
    /// Refused when the plugin's tier is above the current `max_tier_allowed`.
    Enable {
        /// Plugin ID in `<publisher>/<name>@<version>` format.
        plugin_id: String,
    },
    /// Refuse to load a plugin: adds it to `[plugins] disabled` in config.toml.
    ///
    /// A copy that is already loaded keeps running until `plugins unload`.
    Disable {
        /// Plugin ID in `<publisher>/<name>@<version>` format.
        plugin_id: String,
    },
    /// Unload a plugin by its ID.
    ///
    /// New calls are refused at once. Calls and streams that already run may
    /// finish within the drain time; then they are stopped.
    Unload {
        /// Loaded plugin: `<publisher>/<name>@<version>`, or without the
        /// version (or the publisher) when one loaded plugin matches.
        plugin_id: String,
        /// Seconds that running calls and streams may take to finish before
        /// they are stopped (0 to 3600).
        #[arg(long, value_name = "SECS", default_value_t = 10, value_parser = clap::value_parser!(u64).range(0..=3600))]
        drain_timeout: u64,
    },
    /// Invoke a loaded plugin's `run` export.
    Invoke {
        /// Loaded plugin: `<publisher>/<name>@<version>`, or without the
        /// version (or the publisher) when one loaded plugin matches.
        plugin_id: String,
        /// Inline input string (UTF-8). Mutually exclusive with --input-file.
        #[arg(long, conflicts_with = "input_file")]
        input: Option<String>,
        /// Path to a file whose contents are used as input bytes.
        #[arg(long, conflicts_with = "input")]
        input_file: Option<String>,
        /// Timeout for the invocation in milliseconds (default: 30 000).
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
        /// Write the raw output bytes to this file instead of printing them.
        ///
        /// Required for plugins that return binary (compressed data, images):
        /// stdout rendering is lossy for non-UTF-8 output.
        #[arg(long, conflicts_with = "raw")]
        output_file: Option<String>,
        /// Write the raw output bytes to stdout with no prefix, for piping.
        #[arg(long, conflicts_with = "output_file")]
        raw: bool,
    },
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

pub async fn run(args: PluginsArgs) -> anyhow::Result<()> {
    match args.cmd {
        PluginsCmd::New {
            name,
            path,
            tier,
            native,
            description,
            sdk,
            force,
            no_lockfile,
        } => crate::cmd::scaffold::run(crate::cmd::scaffold::NewOptions {
            no_lockfile,
            name,
            path,
            tier: tier.unwrap_or(if native { 5 } else { 1 }),
            native,
            description,
            sdk,
            force,
        }),
        PluginsCmd::Enable { plugin_id } => enable_plugin(&plugin_id),
        PluginsCmd::Disable { plugin_id } => disable_plugin(&plugin_id).await,
        PluginsCmd::Build {
            dir,
            key,
            out,
            wasm,
            bin,
            target,
            threads,
            cosign,
            source_date_epoch,
        } => crate::cmd::package::run(crate::cmd::package::BuildOptions {
            dir,
            key,
            out,
            wasm,
            bin,
            target,
            threads,
            pin_policy: crate::cmd::repro::PinPolicy::Require,
            cosign,
            source_date_epoch,
        }),
        PluginsCmd::Verify {
            package,
            rebuild,
            source,
            clone,
            keyring,
            target,
        } => crate::cmd::package::run_verify(crate::cmd::package::VerifyOptions {
            package,
            rebuild,
            source,
            clone,
            keyring,
            target,
        }),
        PluginsCmd::Install {
            name,
            catalog,
            key,
            out,
            target,
            wasm,
            no_load,
            insecure_registry,
            trust_pack_keys,
            expect,
            publisher,
            allow_downgrade,
        } => {
            let source = InstallSource::classify(&name);
            if let Some(kind) = source.describe() {
                let mut ignored = Vec::new();
                if catalog.is_some() {
                    ignored.push("--catalog");
                }
                if key.is_some() {
                    ignored.push("--key");
                }
                if wasm.is_some() {
                    ignored.push("--wasm");
                }
                if target != crate::cmd::package::DEFAULT_TARGET {
                    ignored.push("--target");
                }
                if !ignored.is_empty() {
                    anyhow::bail!(
                        "{} only apply to catalog installs and would be ignored for {kind} \
                         (the signed package is installed as-is); remove them",
                        ignored.join(", ")
                    );
                }
            }
            if insecure_registry && source != InstallSource::Oci {
                anyhow::bail!(
                    "--insecure-registry only applies to oci:// references (a download URL \
                     must be https, or http on loopback)"
                );
            }
            if trust_pack_keys.is_some() && source != InstallSource::Pack {
                anyhow::bail!("--trust-pack-keys only applies to .entanglepack files");
            }
            if expect.is_some() && source != InstallSource::Url {
                anyhow::bail!("--expect only applies to download URLs");
            }
            if publisher.is_some() && source != InstallSource::Oci {
                anyhow::bail!("--publisher only applies to oci:// references");
            }
            if allow_downgrade && source == InstallSource::Catalog {
                anyhow::bail!(
                    "--allow-downgrade only applies to signed packages (URL, oci://, archive, \
                     pack), not to catalog builds"
                );
            }
            match source {
                InstallSource::Oci => {
                    crate::cmd::oci::install(crate::cmd::oci::InstallOptions {
                        reference: name,
                        insecure_registry,
                        out,
                        no_load,
                        publisher,
                        allow_downgrade,
                    })
                    .await
                }
                InstallSource::Url => {
                    crate::cmd::dist::install_url(crate::cmd::dist::UrlInstallOptions {
                        url: name,
                        out,
                        no_load,
                        expect,
                        allow_downgrade,
                    })
                    .await
                }
                InstallSource::Pack => {
                    crate::cmd::dist::install_pack(crate::cmd::dist::PackInstallOptions {
                        path: PathBuf::from(name),
                        out,
                        no_load,
                        trust_pack_keys,
                        allow_downgrade,
                    })
                    .await
                }
                InstallSource::ArchiveFile => {
                    crate::cmd::dist::install_archive_file(
                        Path::new(&name),
                        out,
                        no_load,
                        allow_downgrade,
                    )
                    .await
                }
                InstallSource::Catalog => {
                    crate::cmd::catalog::install(crate::cmd::catalog::InstallOptions {
                        name,
                        catalog,
                        key,
                        out,
                        target,
                        wasm,
                        no_load,
                    })
                    .await
                }
            }
        }
        PluginsCmd::Publish {
            package,
            reference,
            insecure_registry,
        } => crate::cmd::oci::publish(&package, &reference, insecure_registry).await,
        PluginsCmd::Tags {
            reference,
            insecure_registry,
            mirror_keys,
            json,
            require_verified,
            accept_older_listing,
        } => {
            crate::cmd::oci::tags(
                &reference,
                insecure_registry,
                mirror_keys,
                json,
                require_verified,
                accept_older_listing,
            )
            .await
        }
        PluginsCmd::MirrorSign {
            reference,
            key,
            ttl_days,
            insecure_registry,
        } => crate::cmd::oci::mirror_sign(&reference, &key, ttl_days, insecure_registry).await,
        PluginsCmd::Available { catalog, json } => crate::cmd::catalog::available(catalog, json),
        PluginsCmd::List { json } => list(json).await,
        PluginsCmd::Load {
            dir,
            accept_new_capabilities,
            allow_downgrade,
        } => {
            load(
                dir,
                entangle_runtime::LoadOptions {
                    accept_new_capabilities,
                    allow_downgrade,
                },
            )
            .await
        }
        PluginsCmd::Unload {
            plugin_id,
            drain_timeout,
        } => unload(plugin_id, drain_timeout).await,
        PluginsCmd::Invoke {
            plugin_id,
            input,
            input_file,
            timeout_ms,
            output_file,
            raw,
        } => {
            invoke(
                plugin_id,
                input,
                input_file,
                timeout_ms,
                OutputSink::from_flags(output_file, raw),
            )
            .await
        }
    }
}

/// What the argument of `plugins install` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InstallSource {
    /// `oci://registry/repo:tag`.
    Oci,
    /// `https://…` (or `http://` on loopback): archive plus `.sig`.
    Url,
    /// A `.entanglepack` file.
    Pack,
    /// A package archive on disk (`*.tar.zst`).
    ArchiveFile,
    /// A catalog plugin name, built from source and signed locally.
    Catalog,
}

impl InstallSource {
    /// Decide by the argument's shape alone. A URL scheme or a pack/archive
    /// file name is never a valid catalog name (those match
    /// `^[a-z][a-z0-9-]*$`), so nothing a catalog install accepts today is
    /// reinterpreted.
    pub(crate) fn classify(arg: &str) -> Self {
        let lower = arg.to_ascii_lowercase();
        if lower.starts_with("oci://") {
            Self::Oci
        } else if lower.starts_with("https://") || lower.starts_with("http://") {
            Self::Url
        } else if lower.ends_with(&format!(".{}", entangle_oci::PACK_EXTENSION)) {
            Self::Pack
        } else if lower.ends_with(".tar.zst") {
            Self::ArchiveFile
        } else {
            Self::Catalog
        }
    }

    /// How to name this source in a message; `None` for a catalog install.
    fn describe(self) -> Option<&'static str> {
        match self {
            Self::Oci => Some("an oci:// reference"),
            Self::Url => Some("a download URL"),
            Self::Pack => Some("an .entanglepack file"),
            Self::ArchiveFile => Some("a package archive"),
            Self::Catalog => None,
        }
    }
}

// ---------------------------------------------------------------------------
// RPC client helper
// ---------------------------------------------------------------------------

fn rpc_client() -> RpcClient {
    RpcClient::new(RpcClient::default_socket())
}

/// True when `--allow-local` was given (`main` sets the variable) or
/// `ENTANGLE_ALLOW_LOCAL` is `1`, `true`, `yes` or `on`. Any other value,
/// `0` and `false` included, leaves the local fallback off.
pub(crate) fn allow_local() -> bool {
    std::env::var("ENTANGLE_ALLOW_LOCAL").is_ok_and(|v| {
        ["1", "true", "yes", "on"]
            .iter()
            .any(|on| v.trim().eq_ignore_ascii_case(on))
    })
}

use crate::daemon_not_running_error;

// ---------------------------------------------------------------------------
// Local-kernel helpers (fallback path)
// ---------------------------------------------------------------------------

fn build_kernel() -> anyhow::Result<Kernel> {
    let kr_path = config::keyring_path();
    let keyring = Keyring::load(&kr_path)?;
    let kernel = Kernel::new(config::kernel_config()?, keyring)?;
    Ok(kernel)
}

fn loaded_ids(kernel: &Kernel) -> Vec<String> {
    kernel
        .list_plugins()
        .iter()
        .map(ToString::to_string)
        .collect()
}

// ---------------------------------------------------------------------------
// Session — one connection used for several operations in a row
// ---------------------------------------------------------------------------

/// A place to load and invoke plugins: the running daemon, or a short-lived
/// in-process kernel when no daemon is up.
///
/// `plugins install` and `quickstart` need to load *and then* invoke. Under the
/// local-kernel fallback each CLI process gets a fresh kernel, so a load in one
/// call and an invoke in the next would never see each other — the plugin would
/// vanish between steps. Holding the kernel for the duration of the command is
/// what makes "install then run it for you" honest without a daemon.
pub(crate) enum Session {
    /// The daemon is up; loads persist for other processes.
    Daemon(Box<RpcClient>),
    /// No daemon; state lives and dies with this process.
    Local(Box<Kernel>),
}

/// Result of [`Session::load_package`].
pub(crate) struct LoadReport {
    /// Fully-qualified id of the plugin that is now loaded.
    pub id: String,
    /// True when the plugin was already loaded and this call was a no-op.
    pub already_loaded: bool,
}

impl Session {
    /// Connect to the daemon, falling back to an in-process kernel.
    ///
    /// The keyring is read when the local kernel is built, so callers must
    /// trust the publisher key *before* calling this.
    pub(crate) async fn connect() -> anyhow::Result<Self> {
        let client = rpc_client();
        match client.plugins_list().await {
            Ok(_) => Ok(Session::Daemon(Box::new(client))),
            Err(RpcError::DaemonNotRunning(_)) => Ok(Session::Local(Box::new(build_kernel()?))),
            Err(e) => Err(e.into()),
        }
    }

    /// True when this session talks to a real daemon (loads persist).
    pub(crate) fn is_daemon(&self) -> bool {
        matches!(self, Session::Daemon(_))
    }

    /// Human-readable description for progress output.
    pub(crate) fn describe(&self) -> &'static str {
        match self {
            Session::Daemon(_) => "entangled daemon",
            Session::Local(_) => "temporary in-process kernel (no daemon running)",
        }
    }

    /// Load the signed package at `dir`.
    ///
    /// `expected_id` is the id the package was just built with; it is only used
    /// to report the already-loaded case, where the loader refuses (correctly)
    /// to replace a running plugin. Re-running an install must not be an error,
    /// so that refusal is reported rather than propagated.
    pub(crate) async fn load_package(
        &self,
        dir: &Path,
        expected_id: &str,
    ) -> anyhow::Result<LoadReport> {
        let res: anyhow::Result<String> = match self {
            Session::Daemon(c) => c
                .plugins_load(dir)
                .await
                .map(|r| r.plugin_id)
                .map_err(Into::into),
            Session::Local(k) => k
                .load_plugin_from_dir(dir)
                .await
                .map(|id| id.to_string())
                .map_err(Into::into),
        };
        match res {
            Ok(id) => Ok(LoadReport {
                id,
                already_loaded: false,
            }),
            Err(e) if is_already_loaded(&e) => Ok(LoadReport {
                id: expected_id.to_owned(),
                already_loaded: true,
            }),
            Err(e) => Err(e),
        }
    }

    /// Invoke a loaded plugin and return its raw output.
    pub(crate) async fn invoke_bytes(
        &self,
        plugin_id: &str,
        input: &[u8],
        timeout_ms: u64,
    ) -> anyhow::Result<Vec<u8>> {
        match self {
            Session::Daemon(c) => Ok(c
                .plugins_invoke(plugin_id, input.to_vec(), timeout_ms)
                .await?
                .output),
            Session::Local(k) => {
                let id = PluginId::from_str(plugin_id)
                    .map_err(|e| anyhow::anyhow!("invalid plugin id {plugin_id}: {e}"))?;
                Ok(k.invoke(&id, input, timeout_ms).await?)
            }
        }
    }
}

/// Is this error the loader's "plugin already loaded" refusal?
///
/// The local path yields a typed [`entangle_runtime::RuntimeError::AlreadyLoaded`];
/// over RPC the same condition arrives as a JSON-RPC error whose message is that
/// error's `Display`. Both are recognised so a repeated install is idempotent
/// with or without a daemon.
fn is_already_loaded(err: &anyhow::Error) -> bool {
    if let Some(entangle_runtime::RuntimeError::AlreadyLoaded(_)) =
        err.downcast_ref::<entangle_runtime::RuntimeError>()
    {
        return true;
    }
    err.chain()
        .any(|c| c.to_string().contains("already loaded"))
}

/// Print `output` the way `plugins invoke` does, for reuse by install/quickstart.
pub(crate) fn render_output(output: &[u8]) -> String {
    match std::str::from_utf8(output) {
        Ok(text) if !text.is_empty() => text.to_owned(),
        Ok(_) => "(empty output)".to_owned(),
        Err(_) => format!("(binary, base64) {}", BASE64.encode(output)),
    }
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

async fn list(json: bool) -> anyhow::Result<()> {
    let client = rpc_client();
    match client.plugins_list().await {
        Ok(r) => {
            if json {
                let body = serde_json::json!({ "plugins": r.plugins });
                println!("{}", serde_json::to_string(&body)?);
            } else if r.plugins.is_empty() {
                eprintln!("no plugins loaded — load one with `entangle plugins load <dir>`");
            } else {
                for p in &r.plugins {
                    println!("{p}");
                }
            }
            Ok(())
        }
        Err(RpcError::DaemonNotRunning(_)) => {
            if allow_local() {
                list_local(json).await
            } else {
                Err(daemon_not_running_error())
            }
        }
        Err(e) => Err(e.into()),
    }
}

async fn list_local(json: bool) -> anyhow::Result<()> {
    let kernel = build_kernel()?;
    let ids = kernel.list_plugins();
    let ids_str: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
    if json {
        let body = serde_json::json!({ "plugins": ids_str });
        println!("{}", serde_json::to_string(&body)?);
        return Ok(());
    }
    if ids.is_empty() {
        println!("no plugins loaded (local kernel — load via `entangle plugins load <dir>`)");
    } else {
        for id in &ids {
            println!("{id}");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// load
// ---------------------------------------------------------------------------

async fn load(dir: String, opts: entangle_runtime::LoadOptions) -> anyhow::Result<()> {
    let client = rpc_client();
    match client
        .plugins_load_with(&dir, opts.accept_new_capabilities, opts.allow_downgrade)
        .await
    {
        Ok(r) => {
            match &r.replaced {
                Some(old) => println!(
                    "reloaded {} (replaced {old}{}; it drains in the background)",
                    r.plugin_id,
                    if r.migrated { ", migrate hook ran" } else { "" }
                ),
                None => println!("loaded {}", r.plugin_id),
            }
            Ok(())
        }
        Err(RpcError::DaemonNotRunning(_)) => {
            if allow_local() {
                load_local(dir, opts).await
            } else {
                Err(daemon_not_running_error())
            }
        }
        Err(e) => Err(e.into()),
    }
}

// ---------------------------------------------------------------------------
// enable / disable (`[plugins] disabled` in config.toml)
// ---------------------------------------------------------------------------

fn parse_plugin_id(raw: &str) -> anyhow::Result<PluginId> {
    PluginId::from_str(raw).map_err(|e| {
        anyhow::anyhow!("invalid plugin id {raw:?} (expected <publisher>/<name>@<version>): {e}")
    })
}

async fn disable_plugin(raw: &str) -> anyhow::Result<()> {
    use crate::daemon::{find_daemon, Daemon};
    let id = parse_plugin_id(raw)?.to_string();
    // A running daemon reads the list before each load. One that is starting
    // has read it already and is loading the plugins of its last run.
    // Which answer it gives does not matter, so a busy one is good enough.
    let client = rpc_client();
    let listens = || async {
        match client.version().await {
            Err(e @ RpcError::DaemonNotRunning(_)) => Err(e),
            _ => Ok(()),
        }
    };
    let _no_daemon_starts = match find_daemon(listens).await? {
        Daemon::Running(()) => None,
        Daemon::Stopped(lock) => Some(lock),
    };
    let ((), changed) = crate::configedit::ConfigDoc::update(&config::config_path(), |doc| {
        doc.add_to_str_array("plugins", "disabled", &id)
    })?;
    if !changed {
        println!("{id} is already disabled");
        return Ok(());
    }
    println!(
        "disabled {id}: it will not load (ENTANGLE-E0759) until `entangle plugins enable {id}`.\n\
         A copy that is already loaded keeps running until `entangle plugins unload {id}`."
    );
    Ok(())
}

/// The tier of `id` from what is on disk: an installed package manifest under
/// `~/.entangle/plugins`, else the tier recorded in the audit line written
/// when a ceiling lowering disabled it.
fn known_tier(id: &PluginId) -> Option<u8> {
    let root = config::entangle_dir().join("plugins");
    for entry in std::fs::read_dir(&root).into_iter().flatten().flatten() {
        for manifest in [
            entry.path().join("entangle.toml"),
            entry.path().join("dist").join("entangle.toml"),
        ] {
            if let Ok(vm) = entangle_manifest::load_manifest(&manifest) {
                if vm.plugin_id.to_string() == id.to_string() {
                    return Some(u8::from(vm.effective_tier));
                }
            }
        }
    }
    let log = std::fs::read_to_string(config::entangle_dir().join("audit.log")).ok()?;
    log.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["code"] == "ENTANGLE-W0214" && v["plugin"] == id.to_string().as_str())
        .filter_map(|v| v["tier"].as_u64())
        .next_back()
        .and_then(|t| u8::try_from(t).ok())
}

fn enable_plugin(raw: &str) -> anyhow::Result<()> {
    let pid = parse_plugin_id(raw)?;
    let id = pid.to_string();
    let ceiling = u8::from(config::max_tier_allowed()?);
    if let Some(tier) = known_tier(&pid) {
        if tier > ceiling {
            anyhow::bail!(
                "ENTANGLE-E0760: not enabling {id}: it needs tier {tier} but \
                 [security] max_tier_allowed is {ceiling}. Raise the ceiling first \
                 (`entangle security set-max-tier {tier}`), then enable it."
            );
        }
    }
    let (listed, _) = crate::configedit::ConfigDoc::update(&config::config_path(), |doc| {
        doc.remove_from_str_array("plugins", "disabled", &id)
    })?;
    if !listed {
        println!("{id} is not disabled");
        return Ok(());
    }
    println!("enabled {id}; load it with `entangle plugins load <dir>`");
    Ok(())
}

async fn load_local(dir: String, opts: entangle_runtime::LoadOptions) -> anyhow::Result<()> {
    let kernel = build_kernel()?;
    let id = kernel.load_plugin(Path::new(&dir), opts).await?.plugin_id;
    println!("loaded {id}");
    Ok(())
}

// ---------------------------------------------------------------------------
// unload
// ---------------------------------------------------------------------------

async fn unload(plugin_id: String, drain_secs: u64) -> anyhow::Result<()> {
    let client = rpc_client();
    let plugin_id = plugin_ref::resolve_on_daemon(&client, &plugin_id).await?;
    let drain_ms = drain_secs.saturating_mul(1000);
    match client
        .plugins_unload_within(&plugin_id, Some(drain_ms))
        .await
    {
        Ok(drain) => {
            crate::cmd::security::report_drains(drain.as_slice());
            println!("unloaded {plugin_id}");
            Ok(())
        }
        Err(RpcError::DaemonNotRunning(_)) => {
            if allow_local() {
                unload_local(plugin_id).await
            } else {
                Err(no_daemon_error(
                    "Plugins stay loaded in the daemon, so without one there is nothing to unload.",
                ))
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// Like [`daemon_not_running_error`], for the commands that need a loaded
/// plugin. The kernel of `--allow-local` starts with none, so that flag is not
/// suggested.
fn no_daemon_error(what_to_do: &str) -> anyhow::Error {
    anyhow::anyhow!("daemon not running at ~/.entangle/sock.\n{what_to_do}")
}

async fn unload_local(plugin_id: String) -> anyhow::Result<()> {
    let kernel = build_kernel()?;
    let plugin_id = plugin_ref::resolve(&plugin_id, &loaded_ids(&kernel))?;
    let id =
        PluginId::from_str(&plugin_id).map_err(|e| anyhow::anyhow!("invalid plugin id: {e}"))?;
    kernel.unload(&id).await?;
    println!("unloaded {plugin_id}");
    Ok(())
}

// ---------------------------------------------------------------------------
// invoke
// ---------------------------------------------------------------------------

async fn invoke(
    plugin_id: String,
    input: Option<String>,
    input_file: Option<String>,
    timeout_ms: u64,
    sink: OutputSink,
) -> anyhow::Result<()> {
    sink.check()?;
    let input_bytes: Vec<u8> = match (input.as_deref(), input_file.as_deref()) {
        (Some(s), _) => s.as_bytes().to_vec(),
        (_, Some(path)) => tokio::fs::read(path)
            .await
            .map_err(|e| anyhow::anyhow!("reading --input-file {path}: {e}"))?,
        (None, None) => Vec::new(),
    };

    let client = rpc_client();
    let plugin_id = plugin_ref::resolve_on_daemon(&client, &plugin_id).await?;
    match client
        .plugins_invoke(&plugin_id, input_bytes.clone(), timeout_ms)
        .await
    {
        Ok(r) => sink.write(&r.output),
        Err(RpcError::DaemonNotRunning(_)) => {
            if allow_local() {
                invoke_local(plugin_id, input_bytes, timeout_ms, sink).await
            } else {
                Err(no_daemon_error(
                    "Plugins stay loaded in the daemon: start it with 'entangled run', load the \
                     plugin, then invoke it.\n\
                     To run a signed package once without a daemon:\n  \
                     entangle --allow-local compute dispatch <plugin> --plugin-dir <DIR> \
                     --input <INPUT>",
                ))
            }
        }
        Err(e) => Err(super::logs::task_error(e)),
    }
}

async fn invoke_local(
    plugin_id: String,
    input_bytes: Vec<u8>,
    timeout_ms: u64,
    sink: OutputSink,
) -> anyhow::Result<()> {
    let kernel = build_kernel()?;
    let plugin_id = plugin_ref::resolve(&plugin_id, &loaded_ids(&kernel))?;
    let id =
        PluginId::from_str(&plugin_id).map_err(|e| anyhow::anyhow!("invalid plugin id: {e}"))?;
    let output = kernel
        .invoke(&id, &input_bytes, timeout_ms)
        .await
        .map_err(|e| anyhow::anyhow!("{}", super::logs::escape_controls(&e.to_string())))?;
    sink.write(&output)
}

/// Where an invocation's output bytes should go.
///
/// A plugin returns arbitrary bytes, and the default human rendering is lossy
/// for anything that is not UTF-8 (it falls back to base64). Plugins that
/// return binary — compressed data, an encoded image — are unusable without a
/// byte-faithful path, so `--output-file` and `--raw` provide one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OutputSink {
    /// For reading, on stdout: the text itself, or base64 as a fallback.
    Pretty,
    /// Raw bytes to stdout, no prefix and no trailing newline — for pipelines.
    RawStdout,
    /// Raw bytes to this path.
    File(String),
}

impl OutputSink {
    /// Resolve the mutually-exclusive `--output-file` / `--raw` flags.
    pub(crate) fn from_flags(output_file: Option<String>, raw: bool) -> Self {
        match (output_file, raw) {
            (Some(path), _) => Self::File(path),
            (None, true) => Self::RawStdout,
            (None, false) => Self::Pretty,
        }
    }

    /// Refuse an output file that cannot be written before the work is done,
    /// whose result would be lost with it. Nothing is changed.
    pub(crate) fn check(&self) -> anyhow::Result<()> {
        match self {
            Self::File(path) => check_writable(Path::new(path))
                .with_context(|| format!("cannot write --output-file {path}; nothing was run")),
            Self::Pretty | Self::RawStdout => Ok(()),
        }
    }

    /// Deliver `output`, reporting where it went when that is not obvious.
    pub(crate) fn write(&self, output: &[u8]) -> anyhow::Result<()> {
        match self {
            Self::Pretty => write_readable(
                output,
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            )
            .context("writing output to stdout"),
            Self::RawStdout => {
                use std::io::Write as _;
                let mut out = std::io::stdout().lock();
                out.write_all(output).context("writing output to stdout")?;
                out.flush().context("flushing stdout")?;
                Ok(())
            }
            Self::File(path) => {
                std::fs::write(path, output)
                    .with_context(|| format!("writing {} output bytes to {path}", output.len()))?;
                eprintln!("wrote {} bytes to {path}", output.len());
                Ok(())
            }
        }
    }
}

fn check_writable(path: &Path) -> std::io::Result<()> {
    use std::fs::OpenOptions;
    use std::io::ErrorKind;

    match std::fs::metadata(path) {
        // Opening a pipe waits for its reader: pipes and devices are left to
        // the write itself.
        Ok(m) if !m.is_file() && !m.is_dir() => Ok(()),
        // Without truncating, so that a failed task leaves the file as it was.
        // A directory is refused here.
        Ok(_) => OpenOptions::new().write(true).open(path).map(drop),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(_) => std::fs::remove_file(path),
                // A link to a file that does not exist yet: the write makes it.
                Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

/// Text as it is, ending in a newline; anything else in base64. Nothing else
/// goes to `out`, so it can be piped; what needs saying goes to `notes`.
fn write_readable(
    output: &[u8],
    out: &mut dyn std::io::Write,
    notes: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    match std::str::from_utf8(output) {
        Ok("") => writeln!(notes, "note: the output is empty")?,
        Ok(text) => {
            out.write_all(text.as_bytes())?;
            if !text.ends_with('\n') {
                out.write_all(b"\n")?;
            }
        }
        Err(_) => {
            writeln!(out, "{}", BASE64.encode(output))?;
            writeln!(
                notes,
                "note: {} bytes of binary output, printed in base64; use --output-file <PATH> \
                 or --raw to get the exact bytes",
                output.len()
            )?;
        }
    }
    out.flush()
}

#[cfg(test)]
mod output_tests {
    use super::write_readable;

    fn render(output: &[u8]) -> (String, String) {
        let (mut out, mut notes) = (Vec::new(), Vec::new());
        write_readable(output, &mut out, &mut notes).unwrap();
        (
            String::from_utf8(out).unwrap(),
            String::from_utf8(notes).unwrap(),
        )
    }

    #[test]
    fn text_is_printed_as_it_is_with_one_final_newline() {
        assert_eq!(render(b"Hello"), ("Hello\n".into(), String::new()));
        assert_eq!(render(b"<svg/>\n"), ("<svg/>\n".into(), String::new()));
    }

    #[test]
    fn binary_is_bare_base64_and_empty_is_nothing() {
        let (out, notes) = render(&[0xff, 0x00]);
        assert_eq!(out, "/wA=\n");
        assert!(notes.contains("2 bytes"), "{notes}");
        let (out, notes) = render(b"");
        assert_eq!(out, "");
        assert!(notes.contains("empty"), "{notes}");
    }
}

#[cfg(test)]
mod install_source_tests {
    use super::InstallSource;

    #[test]
    fn install_arguments_are_classified_by_shape() {
        for (arg, want) in [
            ("oci://ghcr.io/acme/tool:1.0.0", InstallSource::Oci),
            (
                "https://example.org/dl/tool-0.1.0.tar.zst",
                InstallSource::Url,
            ),
            ("http://127.0.0.1:8080/tool.tar.zst", InstallSource::Url),
            ("HTTPS://EXAMPLE.ORG/x.tar.zst", InstallSource::Url),
            ("./plugins.entanglepack", InstallSource::Pack),
            ("/media/usb/site.ENTANGLEPACK", InstallSource::Pack),
            ("./dist/tool-0.1.0.tar.zst", InstallSource::ArchiveFile),
            ("hello-world", InstallSource::Catalog),
            ("compress", InstallSource::Catalog),
        ] {
            assert_eq!(InstallSource::classify(arg), want, "{arg}");
        }
    }
}
