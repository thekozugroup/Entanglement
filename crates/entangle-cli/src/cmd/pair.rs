//! `entangle pair` — device pairing.
//!
//! Two channels, one protocol (`entangle-pairing`):
//!
//! * **Over the network (default).** One device runs `entangle pair`: it binds
//!   its own QUIC endpoint, announces itself over mDNS (and to the tailnet, if
//!   `mesh.tailscale` is enabled) and shows a 6-digit code. The other runs `entangle pair <code>` and picks the device from a
//!   list (or is given `--peer <long-address>`). Then both users compare the
//!   fingerprints and confirm. No daemon is required on either side.
//! * **Copy-paste (`--manual`).** The original flow: four text blobs —
//!   `ENT-REQ-` / `ENT-ACC-` / `ENT-FIN-` / `ENT-GRANT-` — carried between the
//!   machines by hand. It needs no connectivity at all, which is why it is kept: air-gapped
//!   hosts, and networks where neither mDNS nor QUIC can cross.
//!
//! Both channels end the same way: each side stores the other's public key via
//! [`TrustedPeer::new_validated`], which re-derives the peer id from the key
//! and refuses a record where the two do not correspond.
//!
//! Both channels also exchange `mesh.peer` capability tokens (spec §6.3 step
//! 4, [`entangle_pairing::grant`]): each side mints one rooted at its own
//! identity key for the other, sends it, checks the one it receives, and
//! stores it with the peer record (`peers.toml`, mode 0600) next to the
//! revocation ids of the one it issued. Remote tasks and streams to that peer
//! carry an attenuation of the stored token. That happens after both users
//! have agreed, and the ids are on record before the token is sent
//! (`cmd::pairfinish`); a token of a pairing that is not finished is revoked.
//!
//! # Blob format (manual channel)
//! `ENT-{REQ,ACC,FIN,GRANT}-<base64url>`, where the payload is the JSON
//! serialisation of the envelope struct. JSON keeps the blobs inspectable.

use std::io::{self, BufRead, IsTerminal, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use clap::Args;
use entangle_mesh_iroh::MeshIroh;
use entangle_pairing::confirm::CONFIRM_TIMEOUT;
use entangle_pairing::grant;
use entangle_pairing::mesh::{
    dial_and_pair, discover_pairing_hosts, format_node_addr, parse_node_addr,
    start_pairing_transport, PairingCandidate, PairingListener, PairingMeshError, PairingTarget,
    PairingTransportExt as _, DEFAULT_PAIRING_BIND, RELAY_WAIT,
};
use entangle_pairing::net::{
    sanitize_display_name, AbortReason, HostConfig, PairingNetError, RejectReason,
};
use entangle_pairing::tailnet::merge_candidates;
use entangle_pairing::{
    fingerprint_from_hex, make_code_commit, signing_payload, PairingAccept, PairingFinalize,
    PairingGrant, PairingRequest,
};
use entangle_pairing::{
    ConfirmError, PairedPeer, PairingCode, PendingPairing, ShortFingerprint, DEFAULT_MAX_ATTEMPTS,
};
use entangle_peers::TrustedPeer;
use entangle_signing::{IdentityKeyPair, IdentityPublicKey, Signature};
use entangle_types::peer_id::PeerId;
use entangle_types::text::clean_line;
use tokio::time::Instant;

use crate::cmd::pairfinish::{self, TrustFiles};
use crate::cmd::pairlog::Tried;
use crate::cmd::pairnet::{PairNetwork, UDP_BLOCKED_HINT};
use crate::config::entangle_dir;
use crate::identity::ensure_identity;

// ── Expiry ────────────────────────────────────────────────────────────────────

const EXPIRY_SECS: u64 = 5 * 60; // 5 minutes

/// How long the device that showed a code still answers after it expired, to
/// say so to a device that enters it late.
const EXPIRED_GRACE: Duration = Duration::from_secs(60);

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ── CLI args ──────────────────────────────────────────────────────────────────

/// Pair this device with another using a short-code + fingerprint exchange.
///
/// Run `entangle pair` on one device. It shows a 6-digit code. Then run
/// `entangle pair <code>` on the other one. With `--peer` and no code this
/// device asks for the code.
#[derive(Args, Debug)]
pub struct PairArgs {
    /// Show a pairing code and wait for the other device, which is also what
    /// happens without a code and without `--peer`. With `--manual`: enter the
    /// code that the other device shows.
    #[arg(long)]
    pub responder: bool,

    /// Show a pairing code on this device and wait for the other device to
    /// type it (`entangle pair <code>` there). Over the network only: on the
    /// copy-paste channel the device that runs `entangle pair --manual`
    /// without --responder shows the code.
    #[arg(
        long,
        conflicts_with_all = [
            "responder",
            "manual",
            "emit_request_file",
            "consume_accept_file",
            "emit_finalize_file",
            "request_file",
            "emit_accept_file",
            "consume_finalize_file",
            "emit_grant_file",
            "consume_grant_file",
        ]
    )]
    pub print_code: bool,

    /// Human-readable display name for this device (default: hostname).
    #[arg(long)]
    pub display_name: Option<String>,

    /// Use the copy-paste blob channel instead of the network.
    ///
    /// For air-gapped machines, or networks where mDNS/QUIC cannot cross.
    /// Implied by any of the `--*-file` blob options.
    #[arg(long)]
    pub manual: bool,

    /// (Initiator) Pair with this device instead of browsing: either a
    /// `<pubkey-hex>@<host>:<port>` long address, or a peer id / name prefix
    /// matching one discovered device.
    #[arg(long, value_name = "PEER")]
    pub peer: Option<String>,

    /// The 6-digit code shown on the other device (skips the prompt).
    ///
    /// Spec §6.3 spells the initiator's invocation `entangle pair 734-291`, so
    /// the code is also accepted as a positional argument.
    #[arg(long, value_name = "CODE")]
    pub code: Option<String>,

    /// The 6-digit code, positionally: `entangle pair 734-291`.
    #[arg(value_name = "CODE")]
    pub code_arg: Option<String>,

    /// Do not ask for confirmation before storing the peer.
    #[arg(long, short = 'y')]
    pub yes: bool,

    /// (Responder) Seconds to wait for a device before giving up.
    #[arg(long, value_name = "SECS", default_value_t = 300)]
    pub timeout: u64,

    /// (Responder) Wrong codes tolerated before the session is destroyed.
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_ATTEMPTS)]
    pub max_attempts: u32,

    /// (Initiator) Seconds to browse for devices in pairing mode.
    #[arg(long, value_name = "SECS", default_value_t = 4)]
    pub discover_secs: u64,

    /// (Initiator) Write the REQUEST blob to this file instead of stdout.
    #[arg(long, value_name = "PATH")]
    pub emit_request_file: Option<PathBuf>,

    /// (Initiator) Read the ACCEPT blob from this file instead of stdin.
    #[arg(long, value_name = "PATH")]
    pub consume_accept_file: Option<PathBuf>,

    /// (Initiator) Write the FINALIZE blob to this file instead of stdout.
    #[arg(long, value_name = "PATH")]
    pub emit_finalize_file: Option<PathBuf>,

    /// (Responder) Read the REQUEST blob from this file instead of stdin.
    #[arg(long, value_name = "PATH")]
    pub request_file: Option<PathBuf>,

    /// (Responder) Write the ACCEPT blob to this file instead of stdout.
    #[arg(long, value_name = "PATH")]
    pub emit_accept_file: Option<PathBuf>,

    /// (Responder) Read the FINALIZE blob from this file instead of stdin.
    #[arg(long, value_name = "PATH")]
    pub consume_finalize_file: Option<PathBuf>,

    /// (Responder) Write the GRANT blob to this file instead of stdout.
    #[arg(long, value_name = "PATH")]
    pub emit_grant_file: Option<PathBuf>,

    /// (Initiator) Read the GRANT blob from this file instead of stdin.
    #[arg(long, value_name = "PATH")]
    pub consume_grant_file: Option<PathBuf>,

    /// Override the peers.toml path (useful in tests).
    #[arg(long, value_name = "PATH", hide = true)]
    pub peers_file: Option<PathBuf>,

    /// Override the identity.key path (useful in tests).
    #[arg(long, value_name = "PATH", hide = true)]
    pub identity_file: Option<PathBuf>,

    /// Bind the pairing endpoint here (default 0.0.0.0:0, a random UDP
    /// port). Fix the port to allow it through a firewall.
    #[arg(long, value_name = "ADDR")]
    pub bind: Option<String>,

    /// Skip mDNS (useful in tests and on locked-down networks). A tailnet is
    /// still used if `mesh.tailscale` is enabled.
    #[arg(long, hide = true)]
    pub no_mdns: bool,

    /// Do not draw the QR code next to the pairing code.
    #[arg(long)]
    pub no_qr: bool,
}

/// What this device does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// Network: show a code and wait.
    ShowCode,
    /// Network: find the other device and enter its code.
    EnterCode,
    /// Copy-paste: show the code and write the first blob.
    ManualInitiator,
    /// Copy-paste: enter the code.
    ManualResponder,
}

impl PairArgs {
    /// True when any copy-paste blob option was given: those only make sense
    /// on the manual channel, so they select it without a redundant `--manual`
    /// (and keep existing scripts working).
    fn uses_blob_files(&self) -> bool {
        self.emit_request_file.is_some()
            || self.consume_accept_file.is_some()
            || self.emit_finalize_file.is_some()
            || self.request_file.is_some()
            || self.emit_accept_file.is_some()
            || self.consume_finalize_file.is_some()
            || self.emit_grant_file.is_some()
            || self.consume_grant_file.is_some()
    }

    fn is_manual(&self) -> bool {
        self.manual || self.uses_blob_files()
    }

    fn role(&self) -> Role {
        if self.is_manual() {
            return if self.responder {
                Role::ManualResponder
            } else {
                Role::ManualInitiator
            };
        }
        let enters = self.supplied_code().is_some() || self.peer.is_some();
        if self.responder || self.print_code || !enters {
            Role::ShowCode
        } else {
            Role::EnterCode
        }
    }

    /// The code the user supplied, from either spelling.
    fn supplied_code(&self) -> Option<&str> {
        self.code.as_deref().or(self.code_arg.as_deref())
    }

    fn bind_addr(&self) -> anyhow::Result<SocketAddr> {
        let raw = self.bind.as_deref().unwrap_or(DEFAULT_PAIRING_BIND);
        raw.parse()
            .with_context(|| format!("--bind must be host:port, got {raw}"))
    }
}

// ── Blob encoding/decoding ────────────────────────────────────────────────────

const PREFIX_REQ: &str = "ENT-REQ-";
const PREFIX_ACC: &str = "ENT-ACC-";
const PREFIX_FIN: &str = "ENT-FIN-";
const PREFIX_GRANT: &str = "ENT-GRANT-";

fn encode_blob<T: serde::Serialize>(prefix: &str, value: &T) -> anyhow::Result<String> {
    let json = serde_json::to_vec(value).context("serialise blob")?;
    Ok(format!("{}{}", prefix, URL_SAFE_NO_PAD.encode(&json)))
}

fn decode_blob<T: serde::de::DeserializeOwned>(prefix: &str, blob: &str) -> anyhow::Result<T> {
    let blob = blob.trim();
    let rest = blob
        .strip_prefix(prefix)
        .with_context(|| format!("blob must start with `{prefix}`"))?;
    let json = URL_SAFE_NO_PAD
        .decode(rest.as_bytes())
        .context("base64 decode failed — is the blob intact?")?;
    // The decoder repeats parts of the blob, which another device made.
    serde_json::from_slice(&json)
        .map_err(|e| anyhow::anyhow!(clean_line(&e.to_string(), 200)).context("JSON decode failed"))
}

// ── I/O helpers ───────────────────────────────────────────────────────────────

/// Read a single non-empty line from either a file or stdin.
fn read_blob_line(file: Option<&Path>, prompt: &str) -> anyhow::Result<String> {
    if let Some(path) = file {
        let s = std::fs::read_to_string(path)
            .with_context(|| format!("read blob file {}", path.display()))?;
        return Ok(s.trim().to_string());
    }
    // Interactive stdin.
    print!("{}", prompt);
    io::stdout().flush()?;
    let stdin = io::stdin();
    // Read lines until we get one that starts with ENT- (skip blank lines)
    for line in stdin.lock().lines() {
        let line = line.context("stdin read")?;
        let trimmed = line.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    bail!("EOF reached without receiving a blob")
}

/// Write a blob to a file, or print it to stdout.
fn write_blob(file: Option<&Path>, blob: &str) -> anyhow::Result<()> {
    if let Some(path) = file {
        std::fs::write(path, blob).with_context(|| format!("write blob to {}", path.display()))?;
    } else {
        println!("{}", blob);
    }
    Ok(())
}

/// Prompt on stderr and read one trimmed line from stdin.
fn prompt_line(prompt: &str) -> anyhow::Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    let read = io::stdin().lock().read_line(&mut line)?;
    if read == 0 {
        bail!("stdin closed before an answer was given");
    }
    Ok(line.trim().to_string())
}

// ── Peer-store path ───────────────────────────────────────────────────────────

fn peers_path(args: &PairArgs) -> PathBuf {
    args.peers_file
        .clone()
        .unwrap_or_else(|| entangle_dir().join("peers.toml"))
}

fn identity_path(args: &PairArgs) -> PathBuf {
    args.identity_file
        .clone()
        .unwrap_or_else(|| entangle_dir().join("identity.key"))
}

// ── Display name ──────────────────────────────────────────────────────────────

/// `--display-name`, else `[node] label` from config.toml, else the host
/// name: the human-readable label the other device shows next to this one's
/// fingerprint (spec §6.3 step 2).
fn resolve_display_name(args: &PairArgs) -> String {
    args.display_name
        .clone()
        .unwrap_or_else(crate::config::device_label)
}

// ── Public entry point ────────────────────────────────────────────────────────

/// `entangle init`'s "pair now": show a code on this device and wait for the
/// other one (`entangle pair <code>` there), exactly as `entangle pair
/// --print-code` does, with `label` as this device's name.
pub async fn pair_from_wizard(label: &str) -> anyhow::Result<()> {
    run(PairArgs {
        responder: true,
        print_code: false,
        display_name: Some(label.to_owned()),
        manual: false,
        peer: None,
        code: None,
        code_arg: None,
        yes: false,
        timeout: 300,
        max_attempts: DEFAULT_MAX_ATTEMPTS,
        discover_secs: 4,
        emit_request_file: None,
        consume_accept_file: None,
        emit_finalize_file: None,
        request_file: None,
        emit_accept_file: None,
        consume_finalize_file: None,
        emit_grant_file: None,
        consume_grant_file: None,
        peers_file: None,
        identity_file: None,
        bind: None,
        no_mdns: false,
        no_qr: false,
    })
    .await
}

pub async fn run(args: PairArgs) -> anyhow::Result<()> {
    // Before anything is shown, sent or written. The device that enters the
    // code on the copy-paste channel agrees by entering it.
    if args.role() != Role::ManualResponder && !args.yes && !io::stdin().is_terminal() {
        bail!(
            "no terminal to confirm the fingerprints on — run it on one, or with --yes if you \
             have already compared them. Nothing was sent or stored"
        );
    }
    match args.role() {
        Role::ShowCode => run_responder(args).await,
        Role::EnterCode => run_initiator(args).await,
        Role::ManualInitiator => run_manual_initiator(args).await,
        Role::ManualResponder => run_manual_responder(args).await,
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// NETWORK RESPONDER — shows the code, waits for a dial
// ═════════════════════════════════════════════════════════════════════════════

/// Where the spec §6.3 "what this means" page for a fingerprint mismatch is.
pub const FINGERPRINT_MISMATCH_DOCS: &str =
    "https://github.com/thekozugroup/Entanglement/blob/main/docs/operations.md#fingerprint-mismatch \
     (docs/operations.md, \"Fingerprint mismatch\")";

/// `SHA256:<hex>` of a raw public key: the full fingerprint shown next to
/// the short one and the QR code (spec §6.3, §9.4.2).
pub fn sha256_fingerprint(public_key: &[u8; 32]) -> String {
    use sha2::Digest as _;
    format!("SHA256:{}", hex::encode(sha2::Sha256::digest(public_key)))
}

/// The text the pairing QR code carries: the code and the full fingerprint.
pub fn qr_payload(code: PairingCode, public_key: &[u8; 32]) -> String {
    let sha = sha256_fingerprint(public_key);
    let hex = sha.trim_start_matches("SHA256:");
    format!(
        "entangle:pair?code={}&sha256={hex}",
        code.display_grouped().replace('-', "")
    )
}

/// The QR code as lines (empty with `--no-qr` or on `TERM=dumb`).
fn qr_lines(args: &PairArgs, payload: &str) -> Vec<String> {
    if args.no_qr || !crate::cmd::ui::unicode_graphics_allowed() {
        return Vec::new();
    }
    crate::cmd::qr::QrCode::encode(payload.as_bytes())
        .map(|q| q.to_half_blocks())
        .unwrap_or_default()
}

fn attempts_path(args: &PairArgs) -> PathBuf {
    crate::cmd::pairlog::path_next_to(&peers_path(args))
}

fn record_attempt(
    args: &PairArgs,
    role: &str,
    outcome: &str,
    peer: Option<String>,
    error: Option<String>,
    tried: Vec<Tried>,
) {
    crate::cmd::pairlog::record(
        &attempts_path(args),
        crate::cmd::pairlog::Attempt {
            at_unix: crate::cmd::pairlog::now(),
            role: role.into(),
            outcome: outcome.into(),
            peer,
            error,
            tried,
        },
    );
}

async fn run_responder(args: PairArgs) -> anyhow::Result<()> {
    let files = TrustFiles::open(&peers_path(&args))?;
    let kp = ensure_identity(&identity_path(&args))?;
    let public_key = *kp.public().as_bytes();
    let display_name = resolve_display_name(&args);
    let ttl = Duration::from_secs(args.timeout.clamp(10, 3600));
    let mdns = !args.no_mdns;
    let network = PairNetwork::load().await;

    let listener = PairingListener::start(
        kp.clone(),
        HostConfig {
            display_name: display_name.clone(),
            ttl,
            max_attempts: args.max_attempts.max(1),
        },
        args.bind_addr()?,
        &network.relays,
        network.relay_key,
        mdns,
    )
    .await;
    let listener = match listener {
        Ok(l) => l,
        Err(e) => {
            let tried = vec![Tried::new(
                "mesh.iroh (QUIC)",
                format!("bind {}", args.bind_addr()?),
                format!("failed: {e}"),
            )];
            record_attempt(
                &args,
                "show-code",
                "failed",
                None,
                Some(e.to_string()),
                tried,
            );
            return Err(anyhow::anyhow!(e)).context(
                "could not start the pairing listener (run `entangle diag pair` to see what \
                 pairing can use on this host)",
            );
        }
    };

    let announced = match (&network.tailnet, listener.local_addr()) {
        (Some(tailnet), Some(quic)) => Some(tailnet.announce(&kp, &display_name, quic).await),
        _ => None,
    };

    let code = listener.code();
    eprintln!("Waiting for another device to pair.\n");
    eprintln!(
        "  Pairing code:  {}   (expires in {}s)",
        code.display_grouped(),
        ttl.as_secs()
    );
    eprintln!("  Fingerprint:   {}", listener.local_fingerprint());
    eprintln!("  SHA-256:       {}", sha256_fingerprint(&public_key));
    eprintln!("  This device:   {display_name}");
    let payload = qr_payload(code, &public_key);
    let qr = qr_lines(&args, &payload);
    if !qr.is_empty() {
        eprintln!(
            "\n  Scan (the 6-digit code above is canonical; the QR carries it and the SHA-256):"
        );
        for line in &qr {
            eprintln!("  {line}");
        }
    }
    if listener.is_announcing() {
        eprintln!(
            "\nOn the other device run:  entangle pair {}",
            code.display_grouped()
        );
    } else {
        eprintln!("\n(no mDNS beacon — on the LAN the other device needs --peer)");
    }
    let on_tailnet: Vec<String> = match &announced {
        Some(Ok(a)) => a
            .addresses
            .iter()
            .map(|ip| format_node_addr(&public_key, *ip))
            .collect(),
        _ => Vec::new(),
    };
    for line in direct_addresses(listener.node_addrs(), &on_tailnet) {
        eprintln!("  Direct address: entangle pair --peer {line}");
    }
    if let Some(addr) = listener.temporary_addr() {
        eprintln!(
            "  Over a relay:   entangle pair --peer {addr}   (from any network; valid for this \
             code only)"
        );
    }
    // The beacon answers until the pairing is decided, or the time is up.
    let (beacon, tailnet_result) = match announced {
        Some(Ok(announced)) => match announced.beacon {
            Ok(beacon) => (Some(beacon), "answering".to_owned()),
            Err(e) => (None, format!("cannot be found by searching: {e}")),
        },
        Some(Err(e)) => (None, format!("not used: {e}")),
        None => (None, "off (mesh.tailscale is not enabled)".to_owned()),
    };
    if network.tailnet.is_some() && beacon.is_none() {
        eprintln!("  warning: tailnet: {tailnet_result}");
    }
    eprintln!("  Relays: {}", network.describe_relays());
    if network.relays.is_on() && listener.relay_url().is_none() {
        eprintln!("  (no relay answered, so the addresses above are direct ones only)");
    }
    eprintln!();

    let mut tried = vec![
        Tried::new(
            "mesh.iroh (QUIC)",
            listener
                .node_addrs()
                .into_iter()
                .chain(listener.temporary_addr())
                .collect::<Vec<_>>()
                .join(", "),
            "listening",
        ),
        Tried::new(
            "mesh.local (mDNS)",
            "pairing beacon",
            if listener.is_announcing() {
                "announcing"
            } else if mdns {
                "could not announce"
            } else {
                "off (--no-mdns)"
            },
        ),
        Tried::new(TAILNET, "pairing beacon", tailnet_result),
    ];
    let result = listener.wait().await;
    let expired = matches!(result, Err(PairingMeshError::Timeout(_)));
    if let (false, Some(beacon)) = (expired, &beacon) {
        // Nobody else can use this code.
        beacon.stop().await;
    }
    let pending = match result {
        Ok(p) => p,
        Err(e) => {
            let err = match &e {
                PairingMeshError::Timeout(after) => anyhow::anyhow!(
                    "ENTANGLE-E0886: code expired: no device paired within {}s. Run `entangle \
                     pair --print-code` again for a new code (and `entangle pair <code>` on the \
                     other device); `entangle diag pair` shows what pairing can use here.",
                    after.as_secs()
                ),
                PairingMeshError::Net(PairingNetError::Identity(why)) => fingerprint_mismatch(why),
                _ => anyhow::anyhow!(e.to_string()).context("pairing did not complete"),
            };
            tried.push(Tried::new("wait", "other device", format!("{err:#}")));
            record_attempt(
                &args,
                "show-code",
                "failed",
                None,
                Some(format!("{err:#}")),
                tried,
            );
            if expired {
                let grace = ttl.min(EXPIRED_GRACE);
                eprintln!(
                    "The code expired. For the next {}s a device that enters it is told so \
                     (Ctrl-C ends this command).",
                    grace.as_secs()
                );
                listener.linger(grace).await;
            }
            listener.shutdown().await;
            return Err(err);
        }
    };

    let end = Ending {
        args: &args,
        identity: &kp,
        files: &files,
        role: "show-code",
        network: &network,
        endpoint: listener.transport(),
        // It has waited for a relay already.
        relay_by: Instant::now(),
        tried,
    };
    let result = decide_and_store(end, pending).await;
    listener.shutdown().await;
    result
}

/// What the end of a pairing needs, on either device.
struct Ending<'a> {
    args: &'a PairArgs,
    identity: &'a IdentityKeyPair,
    files: &'a TrustFiles,
    /// For the log of attempts.
    role: &'static str,
    network: &'a PairNetwork,
    /// The pairing endpoint. Where it can be reached is read after both
    /// answers, when it has found its relay.
    endpoint: &'a MeshIroh,
    /// Until when to wait for that relay.
    relay_by: Instant,
    tried: Vec<Tried>,
}

/// Both devices proved that they know the code: let the two users decide,
/// and store the other device if both agree. The endpoint of `pending` must
/// stay open until this returns.
async fn decide_and_store(end: Ending<'_>, pending: PendingPairing) -> anyhow::Result<()> {
    let paired = pending.peer().clone();
    let interrupt = Interrupt::install().await;
    let result = decide(&end, &paired, pending, &interrupt).await;
    interrupt.pairing_ended();

    let (outcome, error) = match &result {
        Ok(()) => ("paired", None),
        Err((outcome, e)) => (*outcome, Some(format!("{e:#}"))),
    };
    let peer = format!("{} ({})", paired.display_name, paired.peer_id.to_hex());
    record_attempt(end.args, end.role, outcome, Some(peer), error, end.tried);
    result.map_err(|(_, e)| e)
}

/// The steps of [`decide_and_store`]. An error comes with its outcome for the
/// log of attempts.
async fn decide(
    end: &Ending<'_>,
    paired: &PairedPeer,
    pending: PendingPairing,
    interrupt: &Interrupt,
) -> Result<(), (&'static str, anyhow::Error)> {
    // "Their SHA-256" is the other device's key, as the exchange
    // authenticated it — never this device's own.
    let their_key = match their_key(paired) {
        Ok(key) => key,
        Err(e) => {
            pending.give_up(AbortReason::Failed).await;
            return Err(("failed", e));
        }
    };
    let own = ShortFingerprint::from_public_key(end.identity.public().as_bytes());
    report_pairing(paired, own, &their_key);

    let mut refusal = None;
    let answer = async {
        match ask_user(end.args).await {
            Ok(()) => {
                eprintln!("Waiting for the other device to confirm...");
                true
            }
            Err(e) => {
                refusal = Some(e);
                false
            }
        }
    };
    let agreed = pending
        .confirm(answer, interrupt.pressed(), CONFIRM_TIMEOUT)
        .await;
    let accepted = match agreed {
        Ok(accepted) => accepted,
        Err(ConfirmError::DeclinedHere) => {
            let why = refusal.unwrap_or_else(|| ConfirmError::DeclinedHere.into());
            return Err(("not-confirmed", why));
        }
        Err(e) => {
            // The question may still be open on its line.
            eprintln!();
            return Err((outcome_of(&e), e.into()));
        }
    };

    let record = peer_record(paired).map_err(|e| ("failed", e))?;
    pairfinish::complete(
        end.files,
        end.identity,
        accepted,
        record,
        end.network.address_for_later(end.endpoint, end.relay_by),
        |address| end.network.accept_address(address),
        interrupt.pressed(),
    )
    .await
    .map_err(|e| (outcome_of(&e), e.into()))?;
    eprintln!("✓ added to {}", end.files.path().display());
    eprintln!("✓ capability tokens exchanged (remote tasks and streams to it are authorised)");
    Ok(())
}

/// How the log of attempts names an end that is not a success.
fn outcome_of(e: &ConfirmError) -> &'static str {
    match e {
        ConfirmError::Rejected(_) => "rejected",
        ConfirmError::TimedOut => "timed-out",
        ConfirmError::DeclinedHere => "not-confirmed",
        ConfirmError::Version { .. }
        | ConfirmError::Lost(_)
        | ConfirmError::NotStored(_)
        | ConfirmError::NotConfirmed { .. }
        | ConfirmError::CancelledHere => "not-finished",
    }
}

/// The record of a device whose key and id belong together.
fn peer_record(paired: &PairedPeer) -> anyhow::Result<TrustedPeer> {
    TrustedPeer::new_validated(
        paired.peer_id,
        paired.pubkey_hex.clone(),
        paired.display_name.clone(),
    )
    .context("refusing to store a peer whose id does not match its public key")
}

/// Ctrl-C from the moment the user is asked, or on the copy-paste channel
/// from the moment a token exists. Before that it ends the program at once;
/// from here on the other device is told if it is connected, and a token that
/// was sent is revoked.
struct Interrupt {
    pressed: tokio::sync::watch::Receiver<bool>,
    ended: Arc<AtomicBool>,
}

impl Interrupt {
    async fn install() -> Self {
        let (tx, pressed) = tokio::sync::watch::channel(false);
        let ended = Arc::new(AtomicBool::new(false));
        let over = Arc::clone(&ended);
        // The first poll replaces the default action, for the rest of the
        // process. It happens here, so that it is in effect on return.
        let mut signal = Box::pin(tokio::signal::ctrl_c());
        let early = tokio::select! {
            biased;
            pressed = &mut signal => Some(pressed),
            () = std::future::ready(()) => None,
        };
        // The task keeps the effect of Ctrl-C alive after the pairing:
        // `entangle init` goes on with other questions.
        tokio::spawn(async move {
            let mut received = match early {
                Some(received) => received,
                None => signal.await,
            };
            while received.is_ok() {
                if over.load(Ordering::SeqCst) {
                    std::process::exit(130);
                }
                tx.send_replace(true);
                received = tokio::signal::ctrl_c().await;
            }
        });
        Self { pressed, ended }
    }

    /// Resolves at the first Ctrl-C.
    async fn pressed(&self) {
        let mut pressed = self.pressed.clone();
        if pressed.wait_for(|p| *p).await.is_err() {
            // No signal can be received here.
            std::future::pending::<()>().await;
        }
    }

    /// Run `work`, which may block on a terminal or a file, on a thread of its
    /// own, and give up at Ctrl-C. The thread is then left behind: the command
    /// ends next.
    async fn or_stopped<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
    ) -> anyhow::Result<T> {
        let (tx, done) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        tokio::select! {
            biased;
            done = done => done.context("the step did not finish")?,
            () = self.pressed() => {
                eprintln!();
                bail!("stopped. The pairing was not finished, and nothing of it was stored")
            }
        }
    }

    /// From now on Ctrl-C ends the program.
    fn pairing_ended(&self) {
        self.ended.store(true, Ordering::SeqCst);
    }
}

/// Spec §6.3: a hard error, with a link to what it means.
fn fingerprint_mismatch(detail: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "ENTANGLE-E0887: fingerprint mismatch: {detail}. Nothing was stored. This can mean \
         someone on the network is impersonating the other device (a man-in-the-middle on the \
         rendezvous); do not retry blindly. What it means and what to do: {FINGERPRINT_MISMATCH_DOCS}"
    )
}

// ═════════════════════════════════════════════════════════════════════════════
// NETWORK INITIATOR — finds the device, types the code
// ═════════════════════════════════════════════════════════════════════════════

/// How the tailnet is named in the list of what was tried.
const TAILNET: &str = "mesh.tailscale (tailnet)";

/// Spec §6.3 "No reachability": which transports were tried and why each
/// failed, what was not tried, and `entangle diag pair`.
fn unreachable(tried: &[Tried], why: &str, network: &PairNetwork) -> anyhow::Error {
    let mut msg = format!("ENTANGLE-E0888: {why}\nTransports tried:\n");
    for t in tried {
        msg.push_str(&format!(
            "  - {}: {} -> {}\n",
            t.transport, t.target, t.result
        ));
    }
    if network.tailnet.is_none() {
        msg.push_str(&format!(
            "Not searched:\n  - mesh.tailscale: it is not enabled here. If both devices are on a \
             tailnet, enable it on both, or pass a tailnet address of the other device to \
             --peer; {UDP_BLOCKED_HINT}\n"
        ));
    }
    if let Some(remedy) = network.relay_remedy() {
        msg.push_str(&format!(
            "Relays: {}. Devices on different networks without a tailnet usually need one: \
             {remedy}\n",
            network.describe_relays()
        ));
    }
    msg.push_str("Run `entangle diag pair` on both devices to see what pairing can use on each.");
    anyhow::anyhow!(msg)
}

async fn run_initiator(args: PairArgs) -> anyhow::Result<()> {
    let files = TrustFiles::open(&peers_path(&args))?;
    let kp = ensure_identity(&identity_path(&args))?;
    let display_name = resolve_display_name(&args);
    let local_peer_id = PeerId::from_public_key_bytes(kp.public().as_bytes());

    let network = PairNetwork::load().await;
    let mut tried = Vec::new();
    let resolved = resolve_target(&args, &network, local_peer_id, &mut tried).await;
    let (mut target, target_name) = match resolved {
        Ok(t) => t,
        Err(e) => {
            record_attempt(
                &args,
                "enter-code",
                "failed",
                None,
                Some(format!("{e:#}")),
                tried,
            );
            return Err(e);
        }
    };
    let code = read_code(&args, &target_name)?;

    network.restrict(&mut target.peer);
    let (endpoint_key, relays, relays_text) = network.dialing(&kp, &target.peer);
    eprintln!("\nPairing with {target_name}…");
    eprintln!("Relays: {relays_text}");
    let bind = args.bind_addr()?;
    let transport = match start_pairing_transport(&endpoint_key, bind, &relays).await {
        Ok(t) => t,
        Err(e) => {
            tried.push(Tried::new(
                "mesh.iroh (QUIC)",
                format!("bind {bind}"),
                format!("failed: {e}"),
            ));
            let why = "could not bind a local QUIC endpoint for pairing.";
            let err = unreachable(&tried, why, &network);
            record_attempt(
                &args,
                "enter-code",
                "failed",
                Some(target_name),
                Some(format!("{err:#}")),
                tried,
            );
            return Err(err);
        }
    };
    let relay_by = Instant::now() + RELAY_WAIT;
    let pending = dial_and_pair(&transport, target.clone(), &kp, &display_name, code).await;
    let dial_target = format!(
        "{} ({})",
        target
            .peer
            .addrs()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        match &target.peer.relay {
            Some(url) => format!("direct UDP, and the relay {url}"),
            None => "direct UDP only".to_owned(),
        }
    );
    let pending = match pending {
        Ok(p) => {
            tried.push(Tried::new("mesh.iroh (QUIC)", dial_target, "ok"));
            p
        }
        Err(e) => {
            transport.shutdown().await;
            let err = dial_error(&e, &target_name, dial_target, &network, &mut tried);
            record_attempt(
                &args,
                "enter-code",
                "failed",
                Some(target_name),
                Some(format!("{err:#}")),
                tried,
            );
            return Err(err);
        }
    };

    let end = Ending {
        args: &args,
        identity: &kp,
        files: &files,
        role: "enter-code",
        network: &network,
        endpoint: &transport,
        relay_by,
        tried,
    };
    let result = decide_and_store(end, pending).await;
    transport.shutdown().await;
    result
}

/// What a failed dial means for the user (spec §6.3 failure modes), with
/// the step recorded in `tried`.
fn dial_error(
    e: &PairingMeshError,
    target_name: &str,
    dial_target: String,
    network: &PairNetwork,
    tried: &mut Vec<Tried>,
) -> anyhow::Error {
    const QUIC: &str = "mesh.iroh (QUIC)";
    match e {
        PairingMeshError::Transport(t) => {
            tried.push(Tried::new(QUIC, dial_target, format!("failed: {t}")));
            let why = format!(
                "could not reach {target_name}. Its code may have expired: a device stops \
                 answering soon after that. If it still shows one, the network is in the way."
            );
            unreachable(tried, &why, network)
        }
        PairingMeshError::Net(PairingNetError::Rejected(RejectReason::Expired)) => {
            tried.push(Tried::new(QUIC, dial_target, "reached; code expired"));
            anyhow::anyhow!(
                "ENTANGLE-E0886: code expired; ask {target_name} to run `entangle pair \
                 --print-code` again, then enter the new code"
            )
        }
        PairingMeshError::Net(PairingNetError::Identity(why)) => {
            tried.push(Tried::new(QUIC, dial_target, "reached; identity mismatch"));
            fingerprint_mismatch(why)
        }
        PairingMeshError::Confirm(e) => {
            tried.push(Tried::new(QUIC, dial_target, format!("reached; {e}")));
            anyhow::anyhow!(e.to_string())
        }
        other => {
            tried.push(Tried::new(QUIC, dial_target, format!("reached; {other}")));
            anyhow::anyhow!(other.to_string()).context(
                "pairing failed — check the code, and that the other device is still showing it",
            )
        }
    }
}

fn decode_pubkey(hex_key: &str) -> Option<[u8; 32]> {
    hex::decode(hex_key).ok()?.try_into().ok()
}

/// The other device's raw public key from a completed exchange. An
/// undecodable key is an error, never a placeholder: the SHA-256 shown from
/// it is what the user compares (spec §6.3).
fn their_key(paired: &PairedPeer) -> anyhow::Result<[u8; 32]> {
    decode_pubkey(&paired.pubkey_hex).ok_or_else(|| {
        anyhow::anyhow!(
            "the other device's public key is not 32 bytes of hex ({:?}); nothing was stored",
            paired.pubkey_hex
        )
    })
}

/// Print both fingerprints. The user compares them against the other screen —
/// this is the step that catches a device that learned the code some other way.
fn report_pairing(paired: &PairedPeer, local: ShortFingerprint, their_key: &[u8; 32]) {
    eprintln!(
        "\n✓ The codes match. The other device is '{}'",
        paired.display_name
    );
    eprintln!("  Their fingerprint: {}", paired.fingerprint);
    eprintln!("  Their SHA-256:     {}", sha256_fingerprint(their_key));
    eprintln!("  Your fingerprint:  {local}");
    eprintln!("  Verify BOTH lines appear, swapped, on the other device.");
}

/// Mutual TOFU means *both* sides confirm before storing anything (spec §6.3).
///
/// Without a terminal there is nobody to ask; [`run`] has refused that case.
/// A "no" is a fingerprint mismatch: a hard error that links to what it means.
async fn ask_user(args: &PairArgs) -> anyhow::Result<()> {
    if args.yes {
        return Ok(());
    }
    let (tx, answer) = tokio::sync::oneshot::channel();
    // Its own thread, not one of the runtime: it stays blocked in the read if
    // the other device ends the pairing first, and must not hold up the exit.
    // Nothing else may read from the terminal after such an end.
    std::thread::spawn(move || {
        let question = "Do both fingerprints match the other device's screen? [y/N] ";
        let _ = tx.send(prompt_line(question));
    });
    let answer = answer.await.context("no answer was read")??;
    if matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes") {
        return Ok(());
    }
    Err(fingerprint_mismatch(
        "the fingerprints shown here do not match the other device's screen",
    ))
}

/// Work out which device to dial: an explicit `--peer`, or a chooser over what
/// the searches found. Each search is added to `tried`. The code has no part
/// in it (see `entangle_pairing::tailnet`).
async fn resolve_target(
    args: &PairArgs,
    network: &PairNetwork,
    local_peer_id: PeerId,
    tried: &mut Vec<Tried>,
) -> anyhow::Result<(PairingTarget, String)> {
    if let Some(spec) = args.peer.as_deref() {
        if spec.contains('@') {
            let peer = parse_node_addr(spec)
                .map_err(|e| anyhow::anyhow!("invalid --peer address: {e}"))?;
            let target = PairingTarget::from(peer);
            let name = match target.node_key {
                Some(_) => format!("{} ({})", target.peer.addr, target.peer.peer_id.to_hex()),
                // The key may be a temporary one, whose id means nothing.
                None => target.peer.addr.to_string(),
            };
            return Ok((target, name));
        }
        if args.no_mdns && network.tailnet.is_none() {
            bail!("--peer must be a <pubkey-hex>@<host>:<port> long address when mDNS is off");
        }
        let candidates = browse(args, network, local_peer_id, tried).await?;
        let matched: Vec<&PairingCandidate> = candidates
            .iter()
            .filter(|c| {
                // Any node of a tailnet can take any name (see `usable`).
                let by_name = !(args.yes && c.tailnet_only);
                c.peer_id.to_hex().starts_with(spec)
                    || by_name
                        && (c.display_name.eq_ignore_ascii_case(spec)
                            || c.display_name.starts_with(spec))
            })
            .collect();
        return match matched.as_slice() {
            [one] => Ok((one.to_peer()?.into(), describe(one))),
            [] => Err(unreachable(
                tried,
                &format!("no device in pairing mode matches '{spec}'."),
                network,
            )),
            many => bail!(
                "'{spec}' matches {} devices — use the full peer id or a long address",
                many.len()
            ),
        };
    }

    if args.no_mdns && network.tailnet.is_none() {
        bail!("mDNS is disabled: pass --peer <pubkey-hex>@<host>:<port>");
    }

    let candidates = usable(browse(args, network, local_peer_id, tried).await?, args.yes)?;
    match candidates.len() {
        0 => Err(unreachable(
            tried,
            "no devices are waiting to pair. Run `entangle pair --print-code` on the other \
             device, or pass its `--peer <pubkey-hex>@<host>:<port>` address if it is on \
             another network.",
            network,
        )),
        1 => {
            let only = &candidates[0];
            eprintln!("Found one device: {}", describe(only));
            Ok((only.to_peer()?.into(), describe(only)))
        }
        _ => {
            eprintln!("Devices waiting to pair:");
            for (i, c) in candidates.iter().enumerate() {
                eprintln!("  {}) {}", i + 1, describe(c));
            }
            let pick = prompt_line(&format!("Select device [1-{}]: ", candidates.len()))?;
            let index: usize = pick
                .parse()
                .ok()
                .filter(|n| (1..=candidates.len()).contains(n))
                .with_context(|| format!("'{pick}' is not one of the listed devices"))?;
            let chosen = &candidates[index - 1];
            Ok((chosen.to_peer()?.into(), describe(chosen)))
        }
    }
}

/// With `--yes` nobody compares the fingerprints, and a tailnet may be shared
/// with people who are not in the room. A device that was found only there is
/// then used only if `--peer` names it.
fn usable(found: Vec<PairingCandidate>, yes: bool) -> anyhow::Result<Vec<PairingCandidate>> {
    if !yes {
        return Ok(found);
    }
    let (far, near): (Vec<_>, Vec<_>) = found.into_iter().partition(|c| c.tailnet_only);
    if near.is_empty() && !far.is_empty() {
        let mut msg = String::from(
            "--yes does not use a device that was found only on the tailnet, because nobody \
             compares the fingerprints. Leave --yes out, or name the device:",
        );
        for c in &far {
            for addr in &c.addrs {
                let addr = format_node_addr(&c.public_key, *addr);
                msg.push_str(&format!("\n  --peer {addr}   ({})", c.display_name));
            }
        }
        bail!(msg);
    }
    Ok(near)
}

/// Search the LAN and, if it is on, the tailnet, at the same time.
async fn browse(
    args: &PairArgs,
    network: &PairNetwork,
    local_peer_id: PeerId,
    tried: &mut Vec<Tried>,
) -> anyhow::Result<Vec<PairingCandidate>> {
    let window = Duration::from_secs(args.discover_secs.clamp(1, 60));
    let secs = window.as_secs();
    eprintln!("Searching for devices in pairing mode ({secs}s)…");
    let lan = async {
        if args.no_mdns {
            return None;
        }
        let found = discover_pairing_hosts(local_peer_id, window).await;
        Some(found.map_err(|e| e.to_string()))
    };
    let tailnet = async {
        match &network.tailnet {
            Some(tailnet) => Some(tailnet.search(local_peer_id, window).await),
            None => None,
        }
    };
    let (lan, tailnet) = tokio::join!(lan, tailnet);
    combine(lan, tailnet, secs, network, tried)
}

/// What the searches that ran gave, noted in `tried`. An error only if none
/// of them worked.
fn combine(
    lan: Option<Result<Vec<PairingCandidate>, String>>,
    tailnet: Option<Result<Vec<PairingCandidate>, String>>,
    secs: u64,
    network: &PairNetwork,
    tried: &mut Vec<Tried>,
) -> anyhow::Result<Vec<PairingCandidate>> {
    let mut worked = false;
    let mut note = |transport: &str, place: &str, result: Option<Result<Vec<_>, String>>| {
        let result = result?;
        let text = match &result {
            Ok(found) if found.is_empty() => "none answered".to_owned(),
            Ok(found) => format!("found {}", found.len()),
            Err(e) => format!("failed: {e}"),
        };
        let target = format!("devices in pairing mode on the {place} ({secs}s)");
        tried.push(Tried::new(transport, target, text));
        worked |= result.is_ok();
        result.ok()
    };
    let lan = note("mesh.local (mDNS)", "LAN", lan).unwrap_or_default();
    let tailnet = note(TAILNET, "tailnet", tailnet).unwrap_or_default();
    if !worked {
        let why = "no search for the other device worked.";
        return Err(unreachable(tried, why, network));
    }
    Ok(merge_candidates(lan, tailnet))
}

/// One chooser line. The fingerprint is shown *before* dialing so the user can
/// already tell the devices apart.
fn describe(c: &PairingCandidate) -> String {
    let name = if c.display_name.is_empty() {
        "(unnamed)"
    } else {
        &c.display_name
    };
    let addr = c
        .addrs
        .first()
        .map(|a| a.to_string())
        .unwrap_or_else(|| "?".into());
    let place = if c.tailnet_only { "  (tailnet)" } else { "" };
    format!("{name}  {}  {addr}{place}", c.fingerprint())
}

/// Read the 6-digit code from the command line or the terminal.
fn read_code(args: &PairArgs, target_name: &str) -> anyhow::Result<PairingCode> {
    let raw = match args.supplied_code() {
        Some(c) => c.to_string(),
        None => {
            if !io::stdin().is_terminal() {
                bail!("no terminal to prompt on — pass --code <6-digit code>");
            }
            prompt_line(&format!("Enter the 6-digit code shown on {target_name}: "))?
        }
    };
    raw.parse()
        .map_err(|_| anyhow::anyhow!("could not parse code '{raw}' as 6 digits"))
}

// ═════════════════════════════════════════════════════════════════════════════
// MANUAL INITIATOR (copy-paste channel)
// ═════════════════════════════════════════════════════════════════════════════

async fn run_manual_initiator(args: PairArgs) -> anyhow::Result<()> {
    let files = TrustFiles::open(&peers_path(&args))?;
    let id_path = identity_path(&args);
    let kp = ensure_identity(&id_path)?;
    let pubkey_bytes = *kp.public().as_bytes();
    let peer_id = PeerId::from_public_key_bytes(&pubkey_bytes);
    let fp = ShortFingerprint::from_public_key(&pubkey_bytes);
    let display_name = resolve_display_name(&args);

    // Generate pairing material.
    let code = PairingCode::generate();
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).expect("the operating system supplies random bytes");
    let code_commit = make_code_commit(code, &pubkey_bytes);

    eprintln!("Generating pairing material...");
    eprintln!(
        "Code:         {}  (read aloud — expires in 5 minutes)",
        code.display_grouped()
    );
    eprintln!("Fingerprint:  {}", fp);
    eprintln!("Display name: {}", display_name);

    // Build and emit REQUEST blob.
    let request = PairingRequest {
        initiator_peer_id: peer_id,
        initiator_pubkey_hex: hex::encode(pubkey_bytes),
        initiator_display_name: display_name.clone(),
        code_commit,
        nonce,
        created_at_secs: now_secs(),
    };
    let req_blob = encode_blob(PREFIX_REQ, &request)?;

    if args.emit_request_file.is_none() {
        eprintln!("\nPaste this REQUEST blob to the other device's `entangle pair --responder --manual`:\n");
    }
    write_blob(args.emit_request_file.as_deref(), &req_blob)?;

    // Read ACCEPT blob.
    let acc_raw = if args.consume_accept_file.is_some() {
        read_blob_line(args.consume_accept_file.as_deref(), "")?
    } else {
        eprintln!("\nWaiting for ACCEPT blob (paste below, then press Enter):");
        read_blob_line(None, "> ")?
    };

    let accept: PairingAccept =
        decode_blob(PREFIX_ACC, &acc_raw).context("failed to decode ACCEPT blob")?;

    // Verify their signature over signing_payload(code, nonce).
    let their_pubkey_bytes =
        hex::decode(&accept.responder_pubkey_hex).context("responder pubkey_hex not valid hex")?;
    if their_pubkey_bytes.len() != 32 {
        bail!("responder pubkey must be 32 bytes");
    }
    let their_pubkey_arr: [u8; 32] = their_pubkey_bytes.try_into().unwrap();
    let their_pubkey = IdentityPublicKey::from_bytes(&their_pubkey_arr)
        .map_err(|e| anyhow::anyhow!("invalid responder pubkey: {e}"))?;

    let payload = signing_payload(code, &nonce);
    let sig = Signature::from_hex(&accept.signature_hex)
        .map_err(|_| anyhow::anyhow!("signature mismatch: malformed hex in ACCEPT"))?;
    their_pubkey
        .verify(&payload, &sig)
        .map_err(|_| anyhow::anyhow!("signature verification failed — pairing aborted"))?;

    // A device of the previous version sends its token here, and no GRANT.
    let early = grant::check_optional(
        accept.capability_token_hex.as_deref(),
        &their_pubkey_arr,
        peer_id,
    )
    .map_err(|e| anyhow::anyhow!("pairing aborted: {e}"))?;

    // The other user agreed by entering the code. Now this one decides.
    let paired = paired_peer(&their_pubkey_arr, &accept.responder_display_name);
    report_pairing(&paired, fp, &their_pubkey_arr);
    ask_user(&args).await?;
    // From here until the end Ctrl-C revokes the token.
    let interrupt = Interrupt::install().await;
    let issued = files.begin(&kp, peer_record(&paired)?)?;

    // Build and emit FINALIZE blob (initiator signs too).
    let my_sig = kp.sign(&payload);
    let finalize = PairingFinalize {
        signature_hex: my_sig.to_hex(),
        created_at_secs: now_secs(),
        capability_token_hex: Some(grant::to_hex(issued.token())),
    };
    let fin_blob = encode_blob(PREFIX_FIN, &finalize)?;

    if args.emit_finalize_file.is_none() {
        eprintln!("\nPaste this FINALIZE blob to the other device:\n");
    }
    let to = args.emit_finalize_file.clone();
    interrupt
        .or_stopped(move || write_blob(to.as_deref(), &fin_blob))
        .await?;

    let received = match early {
        Some(token) => token,
        None => read_grant(&args, &their_pubkey_arr, peer_id, &interrupt).await?,
    };
    issued.store(Some(&received), None)?;
    eprintln!("✓ added to {}", files.path().display());
    Ok(())
}

/// Read and check the GRANT blob: the responder's capability token for this
/// device.
async fn read_grant(
    args: &PairArgs,
    issuer: &[u8; 32],
    own_id: PeerId,
    interrupt: &Interrupt,
) -> anyhow::Result<Vec<u8>> {
    let from = args.consume_grant_file.clone();
    let prompt = if from.is_some() {
        ""
    } else {
        eprintln!("\nWaiting for GRANT blob (the other device prints it after the FINALIZE blob):");
        "> "
    };
    let raw = interrupt
        .or_stopped(move || {
            read_blob_line(from.as_deref(), prompt)
                .context("no GRANT blob; the pairing was not finished and nothing was stored")
        })
        .await?;
    let message: PairingGrant =
        decode_blob(PREFIX_GRANT, &raw).context("failed to decode GRANT blob")?;
    grant::check(&message.capability_token_hex, issuer, own_id)
        .map_err(|e| anyhow::anyhow!("pairing aborted: {e}"))
}

/// The other device of the copy-paste channel, whose signature over the code
/// was checked with `key`.
fn paired_peer(key: &[u8; 32], name: &str) -> PairedPeer {
    PairedPeer {
        peer_id: PeerId::from_public_key_bytes(key),
        pubkey_hex: hex::encode(key),
        display_name: sanitize_display_name(name),
        fingerprint: ShortFingerprint::from_public_key(key),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// MANUAL RESPONDER (copy-paste channel)
// ═════════════════════════════════════════════════════════════════════════════

async fn run_manual_responder(args: PairArgs) -> anyhow::Result<()> {
    let files = TrustFiles::open(&peers_path(&args))?;
    let id_path = identity_path(&args);
    let kp = ensure_identity(&id_path)?;
    let pubkey_bytes = *kp.public().as_bytes();
    let my_fp = ShortFingerprint::from_public_key(&pubkey_bytes);
    let display_name = resolve_display_name(&args);

    // Read REQUEST blob.
    let req_raw = if args.request_file.is_some() {
        read_blob_line(args.request_file.as_deref(), "")?
    } else {
        eprintln!("Paste REQUEST blob (then press Enter):");
        read_blob_line(None, "> ")?
    };

    let request: PairingRequest = decode_blob(PREFIX_REQ, &req_raw)
        .context("failed to decode REQUEST blob — is the blob intact?")?;

    // Check expiry.
    if now_secs().saturating_sub(request.created_at_secs) > EXPIRY_SECS {
        bail!(
            "ENTANGLE-E0886: code expired (the REQUEST blob is over 5 minutes old); ask the \
             device that showed the code to run `entangle pair --manual` again"
        );
    }

    // Show identities.
    let their_fp = fingerprint_from_hex(&request.initiator_pubkey_hex)
        .map_err(|e| anyhow::anyhow!("bad initiator pubkey: {e}"))?;
    let their_name = sanitize_display_name(&request.initiator_display_name);
    eprintln!("\nInitiator:             '{their_name}'");
    eprintln!("Initiator fingerprint: {}", their_fp);
    eprintln!("Your fingerprint:      {}", my_fp);
    eprintln!("\nVerify with the other device that BOTH fingerprints match what it shows.");

    // Read the 6-digit code.
    let code_str = if let Some(c) = args.supplied_code() {
        c.to_string()
    } else {
        print!("Then enter the 6-digit code displayed on the initiator: ");
        io::stdout().flush()?;
        let stdin = io::stdin();
        let mut line = String::new();
        stdin.lock().read_line(&mut line)?;
        line.trim().to_string()
    };

    let code: PairingCode = code_str
        .parse()
        .map_err(|_| anyhow::anyhow!("could not parse code '{}' as 6 digits", code_str))?;

    // Verify the code matches the commitment.
    let their_pubkey_bytes =
        hex::decode(&request.initiator_pubkey_hex).context("initiator pubkey_hex not valid hex")?;
    if their_pubkey_bytes.len() != 32 {
        bail!("initiator pubkey must be 32 bytes");
    }
    let their_pubkey_arr: [u8; 32] = their_pubkey_bytes.try_into().unwrap();
    let expected_commit = make_code_commit(code, &their_pubkey_arr);
    if expected_commit != request.code_commit {
        bail!("code does not match — pairing aborted (no peer added)");
    }
    eprintln!("✓ Code matches");

    // Sign the payload and emit ACCEPT blob. It carries no capability token:
    // the user of the initiator has not agreed yet.
    let payload = signing_payload(code, &request.nonce);
    let sig = kp.sign(&payload);
    let peer_id = PeerId::from_public_key_bytes(&pubkey_bytes);
    let accept = PairingAccept {
        responder_peer_id: peer_id,
        responder_pubkey_hex: hex::encode(pubkey_bytes),
        responder_display_name: display_name.clone(),
        signature_hex: sig.to_hex(),
        created_at_secs: now_secs(),
        capability_token_hex: None,
    };
    let acc_blob = encode_blob(PREFIX_ACC, &accept)?;

    if args.emit_accept_file.is_none() {
        eprintln!("\nPaste this ACCEPT blob to the initiator:\n");
    }
    write_blob(args.emit_accept_file.as_deref(), &acc_blob)?;

    let received = finish_manual_responder(&payload, &their_pubkey_arr, peer_id, &args)?;

    // Both users agreed: this one by entering the code, the other one by
    // sending FINALIZE.
    let paired = paired_peer(&their_pubkey_arr, &their_name);
    // From here until the end Ctrl-C revokes the token.
    let interrupt = Interrupt::install().await;
    let issued = files.begin(&kp, peer_record(&paired)?)?;
    let message = PairingGrant {
        capability_token_hex: grant::to_hex(issued.token()),
    };
    let grant_blob = encode_blob(PREFIX_GRANT, &message)?;
    if args.emit_grant_file.is_none() {
        eprintln!("\nPaste this GRANT blob to the initiator:\n");
    }
    let to = args.emit_grant_file.clone();
    interrupt
        .or_stopped(move || write_blob(to.as_deref(), &grant_blob))
        .await?;
    issued.store(received.as_deref(), None)?;
    eprintln!("\n✓ Paired with '{their_name}' ({their_fp})");
    eprintln!("✓ added to {}", files.path().display());
    eprintln!(
        "If the other device did not ask for the GRANT blob, it runs an older version and holds \
         no capability token of this one: upgrade it and pair again."
    );
    if received.is_none() {
        eprintln!(
            "warning: the other device sent no capability token (it runs an older version). \
             It is paired, but this device's remote requests carry no token there; re-pair \
             after upgrading it."
        );
    }
    Ok(())
}

/// Read and verify the FINALIZE blob: the initiator's signature over
/// `payload`, and its capability token for this device (`own_id`), if any.
fn finish_manual_responder(
    payload: &[u8; 64],
    their_pubkey_arr: &[u8; 32],
    own_id: PeerId,
    args: &PairArgs,
) -> anyhow::Result<Option<Vec<u8>>> {
    let fin_raw = if args.consume_finalize_file.is_some() {
        read_blob_line(args.consume_finalize_file.as_deref(), "")?
    } else {
        eprintln!("\nWaiting for FINALIZE blob:");
        read_blob_line(None, "> ")?
    };

    let finalize: PairingFinalize =
        decode_blob(PREFIX_FIN, &fin_raw).context("failed to decode FINALIZE blob")?;

    // Verify initiator's signature over the same payload.
    let their_pubkey = IdentityPublicKey::from_bytes(their_pubkey_arr)
        .map_err(|e| anyhow::anyhow!("invalid initiator pubkey: {e}"))?;
    let fin_sig = Signature::from_hex(&finalize.signature_hex)
        .map_err(|_| anyhow::anyhow!("signature mismatch: malformed FINALIZE signature"))?;
    their_pubkey
        .verify(payload, &fin_sig)
        .map_err(|_| anyhow::anyhow!("signature verification failed — pairing aborted"))?;

    grant::check_optional(
        finalize.capability_token_hex.as_deref(),
        their_pubkey_arr,
        own_id,
    )
    .map_err(|e| anyhow::anyhow!("pairing aborted: {e}"))
}

/// The addresses of the code screen, each once, with a mark on those of the
/// tailnet. `on_tailnet` has them without a relay. The interfaces show them too,
/// unless `tailscaled` runs without one.
fn direct_addresses(own: Vec<String>, on_tailnet: &[String]) -> Vec<String> {
    let bare = |addr: &str| addr.split('?').next().unwrap_or_default().to_owned();
    let hidden: Vec<String> = on_tailnet
        .iter()
        .filter(|t| !own.iter().any(|addr| bare(addr) == **t))
        .cloned()
        .collect();
    own.into_iter()
        .chain(hidden)
        .map(|addr| {
            if on_tailnet.contains(&bare(&addr)) {
                format!("{addr}   (tailnet)")
            } else {
                addr
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(toml: &str) -> PairNetwork {
        PairNetwork::from_config(&toml::from_str(toml).unwrap())
    }

    #[derive(clap::Parser)]
    struct Line {
        #[command(flatten)]
        args: PairArgs,
    }

    #[test]
    fn a_tailnet_address_is_shown_once_and_marked() {
        let own = [
            "k@192.168.1.5:7?relay=https://r/",
            "k@100.64.0.9:7?relay=https://r/",
        ];
        let own = || own.iter().map(ToString::to_string).collect::<Vec<_>>();
        let tailnet = ["k@100.64.0.9:7".to_owned()];
        assert_eq!(
            direct_addresses(own(), &tailnet),
            [
                "k@192.168.1.5:7?relay=https://r/",
                "k@100.64.0.9:7?relay=https://r/   (tailnet)"
            ]
        );
        // `tailscaled` without an interface.
        assert_eq!(
            direct_addresses(own()[..1].to_vec(), &tailnet),
            [
                "k@192.168.1.5:7?relay=https://r/",
                "k@100.64.0.9:7   (tailnet)"
            ]
        );
        assert_eq!(direct_addresses(own(), &[]), own());
    }

    #[test]
    fn a_code_or_peer_makes_this_the_entering_side() {
        use clap::Parser as _;
        for (line, role) in [
            ("", Role::ShowCode),
            ("--no-mdns --yes", Role::ShowCode),
            ("--print-code", Role::ShowCode),
            ("--responder", Role::ShowCode),
            ("734-291", Role::EnterCode),
            ("--code 734-291", Role::EnterCode),
            ("--peer studio", Role::EnterCode),
            ("--peer studio 734-291", Role::EnterCode),
            ("--manual", Role::ManualInitiator),
            ("--manual --responder", Role::ManualResponder),
            ("--manual --responder --code 734-291", Role::ManualResponder),
            ("--consume-grant-file x", Role::ManualInitiator),
            ("--responder --emit-grant-file x", Role::ManualResponder),
        ] {
            let words = std::iter::once("pair").chain(line.split_whitespace());
            let args = Line::try_parse_from(words).expect(line).args;
            assert_eq!(args.role(), role, "entangle pair {line}");
        }
    }

    #[test]
    fn dial_failures_say_what_happened_and_what_to_do() {
        let mut tried = vec![Tried::new("mesh.local (mDNS)", "LAN", "found 1")];
        let expired = dial_error(
            &PairingMeshError::Net(PairingNetError::Rejected(RejectReason::Expired)),
            "studio",
            "10.0.0.2:5000".into(),
            &network(""),
            &mut tried,
        )
        .to_string();
        assert!(
            expired.starts_with("ENTANGLE-E0886: code expired; ask studio"),
            "{expired}"
        );
        assert!(expired.contains("entangle pair --print-code"), "{expired}");

        let mismatch = format!(
            "{:#}",
            dial_error(
                &PairingMeshError::Net(PairingNetError::Identity("host key differs".into())),
                "studio",
                "10.0.0.2:5000".into(),
                &network(""),
                &mut tried,
            )
        );
        assert!(
            mismatch.starts_with("ENTANGLE-E0887: fingerprint mismatch"),
            "{mismatch}"
        );
        assert!(
            mismatch.contains("docs/operations.md#fingerprint-mismatch"),
            "{mismatch}"
        );

        let unreachable = format!(
            "{:#}",
            dial_error(
                &PairingMeshError::Timeout(Duration::from_secs(10)),
                "studio",
                "10.0.0.2:5000".into(),
                &network(""),
                &mut tried,
            )
        );
        assert!(unreachable.contains("pairing failed"), "{unreachable}");
        assert_eq!(tried.len(), 4, "every step is recorded: {tried:?}");
    }

    #[test]
    fn unreachable_lists_every_transport_and_points_at_diag_pair() {
        let tried = vec![
            Tried::new(
                "mesh.local (mDNS)",
                "devices in pairing mode",
                "none answered",
            ),
            Tried::new("mesh.iroh (QUIC)", "10.0.0.2:5000", "failed: timed out"),
        ];
        let text = unreachable(&tried, "could not reach studio.", &network("")).to_string();
        for needle in [
            "ENTANGLE-E0888",
            "mesh.local (mDNS): devices in pairing mode -> none answered",
            "mesh.iroh (QUIC): 10.0.0.2:5000 -> failed: timed out",
            "mesh.tailscale",
            "https://tailscale.com/download",
            "entangle config set mesh.iroh.enabled true",
            "entangle diag pair",
        ] {
            assert!(text.contains(needle), "missing {needle:?}:\n{text}");
        }
        let everything = network(
            "[mesh]\ntransports = [\"tailscale\", \"iroh\"]\n[mesh.tailscale]\nenabled = true\n",
        );
        let text = unreachable(&tried, "nobody there.", &everything).to_string();
        for needle in ["Not searched", "tailscale.com", "mesh.iroh.enabled"] {
            assert!(!text.contains(needle), "{needle:?} in:\n{text}");
        }
    }

    fn seen(key: u8, name: &str, addr: &str, tailnet_only: bool) -> PairingCandidate {
        PairingCandidate {
            peer_id: PeerId::from_public_key_bytes(&[key; 32]),
            display_name: name.into(),
            public_key: [key; 32],
            addrs: vec![addr.parse().unwrap()],
            version: String::new(),
            tailnet_only,
        }
    }

    #[test]
    fn a_failed_search_does_not_hide_what_the_other_one_found() {
        let studio = || vec![seen(1, "studio", "100.64.0.1:5000", true)];
        let failed = || Some(Err("no multicast".to_owned()));
        let mut tried = Vec::new();
        let found = combine(failed(), Some(Ok(studio())), 4, &network(""), &mut tried).unwrap();
        assert_eq!(found, studio());
        assert_eq!(tried.len(), 2);
        assert!(tried[0].result.contains("no multicast"));
        assert_eq!(tried[1].result, "found 1");

        let err = combine(failed(), None, 4, &network(""), &mut Vec::new()).unwrap_err();
        let err = err.to_string();
        assert!(
            err.contains("ENTANGLE-E0888") && err.contains("no multicast"),
            "{err}"
        );
        assert!(combine(
            Some(Ok(Vec::new())),
            failed(),
            4,
            &network(""),
            &mut Vec::new()
        )
        .unwrap()
        .is_empty());
    }

    #[test]
    fn yes_does_not_pick_a_tailnet_device() {
        let near = seen(1, "studio", "192.168.1.2:5000", false);
        let far = seen(2, "attic", "100.64.0.2:6000", true);
        let both = vec![near.clone(), far.clone()];
        assert_eq!(usable(both.clone(), false).unwrap(), both);
        assert_eq!(usable(both, true).unwrap(), [near]);
        assert_eq!(usable(vec![far.clone()], false).unwrap().len(), 1);
        let err = usable(vec![far.clone()], true).unwrap_err().to_string();
        let address = format_node_addr(&far.public_key, far.addrs[0]);
        assert!(err.contains(&format!("--peer {address}")), "{err}");
        assert!(usable(Vec::new(), true).unwrap().is_empty());
    }

    /// Known answers computed outside the implementation: SHA-256 of 32
    /// zero bytes and of the bytes 0..32.
    #[test]
    fn sha256_fingerprint_matches_known_vectors() {
        assert_eq!(
            sha256_fingerprint(&[0u8; 32]),
            "SHA256:66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
        );
        let mut seq = [0u8; 32];
        for (i, b) in seq.iter_mut().enumerate() {
            *b = i as u8;
        }
        let want = "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd";
        assert_eq!(sha256_fingerprint(&seq), format!("SHA256:{want}"));
        assert_eq!(
            qr_payload("734-291".parse().unwrap(), &seq),
            format!("entangle:pair?code=734291&sha256={want}")
        );
    }

    #[test]
    fn the_qr_payload_carries_the_code_and_the_full_fingerprint() {
        let key = [7u8; 32];
        let code: PairingCode = "734-291".parse().unwrap();
        let sha = sha256_fingerprint(&key);
        assert_eq!(sha.len(), "SHA256:".len() + 64);
        let payload = qr_payload(code, &key);
        assert_eq!(
            payload,
            format!(
                "entangle:pair?code=734291&sha256={}",
                &sha["SHA256:".len()..]
            )
        );
        assert!(crate::cmd::qr::QrCode::encode(payload.as_bytes()).is_some());
    }

    /// The key behind "Their SHA-256" is the other device's, decoded from
    /// the exchange; an undecodable one is an error, not a zero key.
    #[test]
    fn their_key_is_the_paired_devices_key_or_an_error() {
        let key = [9u8; 32];
        let mut paired = PairedPeer {
            peer_id: PeerId::from_public_key_bytes(&key),
            pubkey_hex: hex::encode(key),
            display_name: "laptop".into(),
            fingerprint: ShortFingerprint::from_public_key(&key),
        };
        assert_eq!(their_key(&paired).unwrap(), key);
        paired.pubkey_hex = "zz".into();
        let err = their_key(&paired).unwrap_err().to_string();
        assert!(err.contains("nothing was stored"), "{err}");
    }
}
