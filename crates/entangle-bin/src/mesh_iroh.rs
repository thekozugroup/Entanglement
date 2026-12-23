//! The daemon's iroh endpoint: starting it and deciding who may connect.

use std::net::SocketAddr;
use std::sync::Arc;

use entangle_mesh_iroh::{
    MeshIroh, MeshIrohConfig, MeshTransport, PeerAdmission, ALPN_SCHEDULER, ALPN_STREAM,
};
use entangle_scheduler::PeerAllowlist;
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;

use crate::config::SchedulerConfig;
use crate::remote::PeerStoreAllowlist;

/// The peers of the store that are not revoked may connect; everybody else
/// is closed right after the handshake. The servers behind the endpoint
/// still check each request.
impl PeerAdmission for PeerStoreAllowlist {
    fn may_connect(&self, peer: &PeerId) -> bool {
        self.is_authorized(peer)
    }
}

/// Start the QUIC endpoint that carries scheduler traffic, for the peers
/// `admission` lets connect.
///
/// Bound to `cfg.bind` and speaking [`ALPN_SCHEDULER`], plus
/// [`ALPN_STREAM`] for streaming tasks on the same socket, but never
/// `ALPN_CONTROL`, so scheduler traffic cannot arrive on, or be confused
/// with, the membership protocol. One port and one long address serve both.
pub async fn start_endpoint(
    cfg: &SchedulerConfig,
    identity: &IdentityKeyPair,
    admission: Option<Arc<dyn PeerAdmission>>,
    relay: bool,
) -> anyhow::Result<Arc<MeshIroh>> {
    let bind: SocketAddr = cfg
        .bind
        .parse()
        .map_err(|e| anyhow::anyhow!("[scheduler] bind = {:?} is not host:port: {e}", cfg.bind))?;

    let transport = MeshIroh::start(
        MeshIrohConfig {
            bind,
            allow_derp_relay: relay,
            alpn: ALPN_SCHEDULER.to_vec(),
            extra_alpns: vec![ALPN_STREAM.to_vec()],
            admission,
            ..MeshIrohConfig::default()
        },
        identity,
    )
    .await?;

    tracing::info!(
        peer_id = %transport.local_peer_id(),
        addrs = ?transport.local_addrs(),
        relay,
        "mesh.iroh scheduler transport listening",
    );
    Ok(Arc::new(transport))
}
