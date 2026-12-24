//! Cross-node scheduler wiring for the daemon.
//!
//! Two halves, both **off unless `[mesh] transports` contains `"iroh"`**:
//!
//! * **server** — [`spawn_task_server`] serves
//!   [`ALPN_SCHEDULER`] so trusted peers
//!   can run work on this node's kernel, and [`spawn_stream_server`] serves
//!   streaming tasks ([`ALPN_STREAM`], spec §7.1) on the **same endpoint and
//!   port**, behind the same allowlist;
//! * **client** — [`directory_from_config`] turns configured peer addresses
//!   into an address book so this node can send work out.
//!
//! The daemon itself builds one task server and one stream server and
//! serves them on every running transport, iroh and tailscale alike, and
//! routes outbound work per peer across them: see [`crate::mesh`]. The
//! helpers here are the iroh-only building blocks.
//!
//! # The authorization gate
//!
//! [`PeerStoreAllowlist`] is the only thing standing between the network and
//! this machine's plugin runtime, so it is deliberately tiny and fails closed.
//! A peer may submit work **only** if:
//!
//! 1. the mesh transport authenticated its `PeerId` — iroh derives it from the
//!    Ed25519 key the peer proved possession of during the QUIC handshake, so
//!    it is not a claim the peer makes in its payload; **and**
//! 2. that exact `PeerId` is present in the persisted `PeerStore` (the
//!    `entangle mesh trust` allowlist); **and**
//! 3. its trust level admits work: only
//!    [`TrustLevel::Trusted`](entangle_peers::TrustLevel::Trusted) does
//!    ([`PeerStore::may_execute`]).
//!
//! Anything else — unknown peer, observer, revoked peer, empty or unusable
//! store — is refused before the request payload is even parsed. A node that
//! has paired with nobody executes work for nobody. The store follows
//! `peers.toml`, so pairing and revoking a peer count from the next request
//! on, without a restart.
//!
//! The same allowlist filters the worker pool and the outbound router, so
//! this node also gives work only to trusted peers.
//!
//! # The capability gate
//!
//! An allowlisted peer's request must then carry a capability token
//! ([`entangle_scheduler::capability`]): the `mesh.peer` biscuit this node
//! minted for it while pairing, attenuated per request. [`capability_gate`]
//! builds the daemon's verifier — rooted at the daemon identity, consulting
//! the revocation set in `~/.entangle/revoked-tokens.toml`
//! ([`StoreRevocations`]) — and [`PeerStoreTokens`] is where outbound
//! requests find the token to present to each peer (the one it minted for
//! this node, stored in `peers.toml`).

use std::net::SocketAddr;
use std::sync::Arc;

use entangle_biscuits::templates::RevocationList;
use entangle_mesh_iroh::{
    parse_node_addr, IrohPeer, MeshIroh, MeshIrohConfig, MeshTransport, ALPN_SCHEDULER, ALPN_STREAM,
};
use entangle_peers::{PeerStore, RevocationStore};
use entangle_runtime::Kernel;
use entangle_scheduler::capability::{CapabilityGate, CapabilityTokens, HeldToken};
use entangle_scheduler::{PeerAllowlist, PeerDirectory, RemoteTaskServer, StreamServer};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;

use crate::config::SchedulerConfig;

/// `true` when the daemon should run the `mesh.iroh` scheduler transport.
///
/// Mirrors how the `"local"` (mDNS) transport is selected: a transport is on
/// only when it is named in `[mesh] transports`. Absent that, this whole
/// module does nothing and the daemon behaves exactly as a single-machine
/// node.
pub fn scheduler_transport_enabled(transports: &[String]) -> bool {
    transports.iter().any(|t| t == "iroh")
}

/// The daemon's [`PeerAllowlist`]: the persisted, operator-curated peer store.
///
/// See the module docs — this is the authorization gate for remote execution.
#[derive(Clone)]
pub struct PeerStoreAllowlist {
    store: PeerStore,
}

impl PeerStoreAllowlist {
    /// Gate remote execution on `store`.
    pub fn new(store: PeerStore) -> Self {
        Self { store }
    }
}

impl std::fmt::Debug for PeerStoreAllowlist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerStoreAllowlist")
            .field("trusted_peers", &self.store.trusted_count())
            .finish()
    }
}

impl PeerAllowlist for PeerStoreAllowlist {
    fn is_authorized(&self, peer: &PeerId) -> bool {
        self.store.may_execute(peer)
    }
}

/// The peers this node may contact at all: trusted ones and observers
/// ([`PeerStore::may_connect`]). For address books, which diagnostics also
/// read; it admits nobody to run work.
#[derive(Clone)]
pub struct PeerStoreContacts {
    store: PeerStore,
}

impl std::fmt::Debug for PeerStoreContacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerStoreContacts").finish_non_exhaustive()
    }
}

impl PeerAllowlist for PeerStoreContacts {
    fn is_authorized(&self, peer: &PeerId) -> bool {
        self.store.may_connect(peer)
    }
}

/// Outbound tokens from the peer store: for each peer, the `mesh.peer`
/// token it minted for this node while pairing (`capability_token` in
/// `peers.toml`). A peer that may not run work, or one paired before tokens
/// existed, has none.
#[derive(Clone)]
pub struct PeerStoreTokens {
    store: PeerStore,
}

impl PeerStoreTokens {
    /// Present tokens from `store`.
    pub fn new(store: PeerStore) -> Self {
        Self { store }
    }
}

impl std::fmt::Debug for PeerStoreTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerStoreTokens")
            .field("peers", &self.store.len())
            .finish()
    }
}

impl CapabilityTokens for PeerStoreTokens {
    fn token_for(&self, peer: &PeerId) -> Option<HeldToken> {
        let (token, issuer_public_key) = self.store.get(peer)?.presentable_token()?;
        Some(HeldToken {
            token,
            issuer_public_key,
        })
    }
}

/// The persisted revocation set as the gate's [`RevocationList`]: re-read
/// when the file changes (so `entangle peers remove` takes effect without a
/// restart); an unreadable file refuses every token.
#[derive(Debug, Clone)]
pub struct StoreRevocations(pub Arc<RevocationStore>);

impl RevocationList for StoreRevocations {
    fn any_revoked(&self, ids: &[Vec<u8>]) -> Result<bool, String> {
        self.0.any_revoked(ids).map_err(|e| e.to_string())
    }
}

/// The daemon's capability gate: tokens rooted at `identity`, checked
/// against `revocations`, required unless `require_tokens` is `false`
/// (`[trust] require_capability_tokens`), counted into `metrics`.
///
/// With `require_tokens = false` this logs the startup warning, naming the
/// trusted peers this node holds no token for.
pub fn capability_gate(
    identity: &IdentityKeyPair,
    require_tokens: bool,
    revocations: Arc<RevocationStore>,
    store: &PeerStore,
    metrics: Option<entangle_observability::Registry>,
) -> anyhow::Result<Arc<CapabilityGate>> {
    if let Err(e) = revocations.len() {
        tracing::error!(
            error = %e,
            path = ?revocations.path(),
            "the capability-token revocation set cannot be read: every remote request will be \
             refused (ENTANGLE-E0463) until it is fixed"
        );
    }
    if !require_tokens {
        let tokenless: Vec<String> = store
            .list()
            .into_iter()
            .filter(|p| p.trust.may_execute() && !p.has_capability_token())
            .map(|p| p.peer_id.to_hex())
            .collect();
        tracing::warn!(
            tokenless_peers = ?tokenless,
            "[trust] require_capability_tokens = false: remote tasks and streams from allowlisted \
             peers are accepted WITHOUT a capability token (each one is counted). Re-pair every \
             peer with `entangle pair`, then remove this setting"
        );
    }
    let mut gate = CapabilityGate::for_identity(identity)
        .map_err(|e| anyhow::anyhow!("building the capability gate: {e}"))?
        .require_tokens(require_tokens)
        .with_revocations(Arc::new(StoreRevocations(revocations)));
    if let Some(registry) = metrics {
        gate = gate.with_metrics(registry);
    }
    Ok(Arc::new(gate))
}

/// Start the QUIC endpoint that carries scheduler traffic.
///
/// Bound to `cfg.bind` and speaking [`ALPN_SCHEDULER`], plus
/// [`ALPN_STREAM`] for streaming tasks on the same socket — never
/// `ALPN_CONTROL`, so scheduler traffic cannot arrive on, or be confused
/// with, the membership protocol. One port and one long address serve both.
pub async fn start_scheduler_transport(
    cfg: &SchedulerConfig,
    identity: &IdentityKeyPair,
) -> anyhow::Result<Arc<MeshIroh>> {
    let bind: SocketAddr = cfg
        .bind
        .parse()
        .map_err(|e| anyhow::anyhow!("[scheduler] bind = {:?} is not host:port: {e}", cfg.bind))?;

    let transport = MeshIroh::start(
        MeshIrohConfig {
            bind,
            allow_derp_relay: cfg.relay,
            alpn: ALPN_SCHEDULER.to_vec(),
            extra_alpns: vec![ALPN_STREAM.to_vec()],
            ..MeshIrohConfig::default()
        },
        identity,
    )
    .await?;

    tracing::info!(
        peer_id = %transport.local_peer_id(),
        addrs = ?transport.local_addrs(),
        relay = cfg.relay,
        "mesh.iroh scheduler transport listening",
    );
    Ok(Arc::new(transport))
}

/// Serve scheduler work on `transport` for peers `store` authorizes and
/// whose capability tokens `gate` accepts.
///
/// Returns the join handle of the accept loop. The loop exits when the
/// transport is shut down.
pub fn spawn_task_server(
    transport: Arc<MeshIroh>,
    kernel: Arc<Kernel>,
    store: PeerStore,
    gate: Arc<CapabilityGate>,
) -> tokio::task::JoinHandle<()> {
    spawn_task_server_with_metrics(transport, kernel, store, gate, None)
}

/// [`spawn_task_server`] that also counts every answered frame into
/// `metrics` (`entangle_remote_serve_total`).
pub fn spawn_task_server_with_metrics(
    transport: Arc<MeshIroh>,
    kernel: Arc<Kernel>,
    store: PeerStore,
    gate: Arc<CapabilityGate>,
    metrics: Option<entangle_observability::Registry>,
) -> tokio::task::JoinHandle<()> {
    let allowlist = Arc::new(PeerStoreAllowlist::new(store));
    tracing::info!(
        trusted_peers = ?allowlist,
        "serving scheduler tasks for trusted peers",
    );
    let mut server = RemoteTaskServer::new(kernel, allowlist, gate);
    if let Some(registry) = metrics {
        server = server.with_metrics(registry);
    }
    let server = Arc::new(server);
    tokio::spawn(entangle_scheduler::serve_tasks(transport, server))
}

/// Serve streaming tasks (`entangle/stream/1`) on `transport` for peers
/// `store` authorizes.
///
/// The same [`PeerStoreAllowlist`] gate as [`spawn_task_server`], checked
/// before any byte of a stream is decoded. Chunks are signed with
/// `identity` — the daemon identity, which is also the transport's — so a
/// submitter verifies them against the key the QUIC handshake proved.
pub fn spawn_stream_server(
    transport: Arc<MeshIroh>,
    kernel: Arc<Kernel>,
    store: PeerStore,
    identity: IdentityKeyPair,
    gate: Arc<CapabilityGate>,
) -> tokio::task::JoinHandle<()> {
    let allowlist = Arc::new(PeerStoreAllowlist::new(store));
    tracing::info!(
        trusted_peers = ?allowlist,
        "serving streaming tasks for trusted peers",
    );
    let server =
        Arc::new(StreamServer::new(kernel, allowlist, identity).with_capability_gate(gate));
    tokio::spawn(entangle_scheduler::serve_streams(transport, server))
}

/// Build the outbound address book from `[scheduler] peers`.
///
/// Each entry is a `<pubkey-hex>@host:port` long address, the same form
/// `entangle mesh peers` prints. Several entries with the same key give one
/// peer several addresses, dialled together with the first as the primary.
///
/// The book shows an entry only while the peer it names is on the allowlist
/// (checked at every lookup): this node dispatches work only to machines the
/// operator has paired with, so a stale or hostile config line cannot by
/// itself redirect work to a stranger. An entry of a peer that is not paired
/// yet is logged, and used once the peer is paired.
///
/// Unparseable entries are logged and skipped rather than failing startup —
/// one bad line should not take the daemon down.
pub fn directory_from_config(
    cfg: &SchedulerConfig,
    store: &PeerStore,
    local_peer_id: PeerId,
) -> PeerDirectory {
    let mut peers: Vec<IrohPeer> = Vec::new();
    for entry in &cfg.peers {
        let peer = match parse_node_addr(entry) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(entry = %entry, error = %e, "[scheduler] peers: skipping unparseable address");
                continue;
            }
        };
        if peer.peer_id == local_peer_id {
            tracing::debug!(entry = %entry, "[scheduler] peers: skipping our own address");
            continue;
        }
        match peers.iter_mut().find(|p| p.peer_id == peer.peer_id) {
            Some(known) => *known = known.clone().with_addr(peer.addr),
            None => peers.push(peer),
        }
    }
    let directory = PeerDirectory::new().with_allowlist(Arc::new(PeerStoreContacts {
        store: store.clone(),
    }));
    for peer in peers {
        if store.may_connect(&peer.peer_id) {
            tracing::info!(peer_id = %peer.peer_id, addr = %peer.addr, more = ?peer.extra_addrs, "scheduler peer address loaded");
        } else {
            tracing::warn!(
                peer_id = %peer.peer_id,
                "[scheduler] peers: this peer is not paired, so its address is not used until it \
                 is (`entangle pair`, `entangle mesh trust`)"
            );
        }
        directory.insert(peer);
    }
    directory
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_peers::{TrustLevel, TrustedPeer};
    use entangle_scheduler::PeerAddressBook;

    fn peer_id(byte: u8) -> PeerId {
        PeerId::from_public_key_bytes(&[byte; 32])
    }

    fn trusted(store: &PeerStore, id: PeerId) {
        store
            .add(TrustedPeer::new(id, hex::encode([0u8; 32]), "node".into()))
            .expect("in-memory add");
    }

    #[test]
    fn transport_is_off_unless_explicitly_named() {
        assert!(!scheduler_transport_enabled(&[]));
        assert!(!scheduler_transport_enabled(&["local".to_owned()]));
        assert!(scheduler_transport_enabled(&[
            "local".to_owned(),
            "iroh".to_owned()
        ]));
    }

    /// An empty store authorizes nobody. This is the state a freshly
    /// installed daemon is in, and it must not execute work for anyone.
    #[test]
    fn an_empty_peer_store_authorizes_nobody() {
        let allow = PeerStoreAllowlist::new(PeerStore::new());
        assert!(!allow.is_authorized(&peer_id(1)));
    }

    #[test]
    fn a_trusted_peer_is_authorized() {
        let store = PeerStore::new();
        trusted(&store, peer_id(1));
        let allow = PeerStoreAllowlist::new(store);
        assert!(allow.is_authorized(&peer_id(1)));
        assert!(
            !allow.is_authorized(&peer_id(2)),
            "trusting one peer must not trust another"
        );
    }

    /// Revocation must take effect for remote execution, not just for display.
    #[test]
    fn a_revoked_peer_is_refused() {
        let store = PeerStore::new();
        trusted(&store, peer_id(3));
        let allow = PeerStoreAllowlist::new(store.clone());
        assert!(allow.is_authorized(&peer_id(3)));

        store.revoke(&peer_id(3)).expect("revoke");
        assert!(
            !allow.is_authorized(&peer_id(3)),
            "a revoked peer must immediately lose the right to submit work"
        );
    }

    #[test]
    fn directory_admits_only_trusted_configured_peers() {
        let store = PeerStore::new();
        let trusted_key = [0xaa; 32];
        let trusted_id = PeerId::from_public_key_bytes(&trusted_key);
        trusted(&store, trusted_id);

        let stranger_key = [0xbb; 32];

        let cfg = SchedulerConfig {
            peers: vec![
                format!("{}@127.0.0.1:4001", hex::encode(trusted_key)),
                // A syntactically fine address for a peer we never paired with.
                format!("{}@127.0.0.1:4002", hex::encode(stranger_key)),
                "not-an-address".to_owned(),
            ],
            ..SchedulerConfig::default()
        };

        let dir = directory_from_config(&cfg, &store, peer_id(9));
        assert_eq!(
            dir.len(),
            1,
            "only the trusted, parseable peer may be dispatched to"
        );
        assert!(dir.lookup(&trusted_id).is_some());
        assert!(
            dir.lookup(&PeerId::from_public_key_bytes(&stranger_key))
                .is_none(),
            "an untrusted peer must not become a dispatch target via config alone"
        );
    }

    #[test]
    fn an_observer_is_not_authorized_to_run_work() {
        let store = PeerStore::new();
        let mut observer =
            TrustedPeer::new(peer_id(4), hex::encode([4u8; 32]), "watcher".to_owned());
        observer.trust = TrustLevel::Observer;
        observer.capability_token = Some("aa".into());
        store.add(observer).unwrap();
        assert!(!PeerStoreAllowlist::new(store.clone()).is_authorized(&peer_id(4)));
        assert!(PeerStoreTokens::new(store).token_for(&peer_id(4)).is_none());
    }

    /// The daemon's gates share its `PeerStore` with nobody: the CLI writes
    /// the file from another process.
    #[test]
    fn the_gates_follow_peers_toml_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let daemon = PeerStore::open(&path).unwrap();
        let allow = PeerStoreAllowlist::new(daemon.clone());
        let tokens = PeerStoreTokens::new(daemon.clone());
        let key = [0xab; 32];
        let id = PeerId::from_public_key_bytes(&key);
        let cfg = SchedulerConfig {
            peers: vec![format!("{}@127.0.0.1:4001", hex::encode(key))],
            ..SchedulerConfig::default()
        };
        let directory = directory_from_config(&cfg, &daemon, peer_id(9));
        assert!(!allow.is_authorized(&id) && directory.lookup(&id).is_none());

        let cli = PeerStore::open(&path).unwrap();
        let paired = |token: &[u8]| {
            TrustedPeer::new(id, hex::encode(key), "node".into()).with_tokens(Some(token), &[])
        };
        cli.add(paired(b"first")).unwrap();
        assert!(allow.is_authorized(&id));
        assert_eq!(tokens.token_for(&id).unwrap().token, b"first");
        assert!(
            directory.lookup(&id).is_some(),
            "a configured address is used once the peer is paired"
        );

        cli.add(paired(b"second")).unwrap();
        assert_eq!(
            tokens.token_for(&id).unwrap().token,
            b"second",
            "re-pairing replaces the token that is presented"
        );

        cli.revoke(&id).unwrap();
        assert!(!allow.is_authorized(&id));
        assert!(tokens.token_for(&id).is_none());
        assert!(directory.lookup(&id).is_none() && directory.is_empty());
    }

    #[test]
    fn several_entries_of_one_peer_give_it_several_addresses() {
        let store = PeerStore::new();
        let key = [0xad; 32];
        let id = PeerId::from_public_key_bytes(&key);
        trusted(&store, id);
        let entry = |addr: &str| format!("{}@{addr}", hex::encode(key));
        let cfg = SchedulerConfig {
            peers: vec![
                entry("127.0.0.1:4001"),
                entry("127.0.0.2:4001"),
                entry("127.0.0.1:4001"),
            ],
            ..SchedulerConfig::default()
        };
        let route = directory_from_config(&cfg, &store, peer_id(9))
            .lookup(&id)
            .unwrap();
        assert_eq!(route.addr.to_string(), "127.0.0.1:4001");
        assert_eq!(route.extra_addrs, ["127.0.0.2:4001".parse().unwrap()]);
    }

    #[test]
    fn directory_skips_our_own_address() {
        let store = PeerStore::new();
        let key = [0xcc; 32];
        let me = PeerId::from_public_key_bytes(&key);
        trusted(&store, me);

        let cfg = SchedulerConfig {
            peers: vec![format!("{}@127.0.0.1:4003", hex::encode(key))],
            ..SchedulerConfig::default()
        };
        assert!(directory_from_config(&cfg, &store, me).is_empty());
    }
}
