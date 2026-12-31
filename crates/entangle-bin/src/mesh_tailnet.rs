//! Starting `mesh.tailscale` until it runs.
//!
//! [`crate::tailscale::start`] fails while the tailnet address does not
//! exist yet (the machine booted before Tailscale came up), when the port is
//! taken, or when the `tailscale` binary is missing. The daemon works
//! without the transport meanwhile, and tries again with a growing pause.

use std::sync::Arc;

use entangle_peers::PeerStore;
use entangle_scheduler::transport::TailscaleLink;
use entangle_scheduler::{TransportKind, TransportRouter};
use entangle_signing::IdentityKeyPair;

use crate::config::MeshConfig;
use crate::mesh::SchedulerServers;
use crate::mesh_iroh::{Backoff, Slot};
use crate::state::TailscaleDiag;
use crate::tailscale::TailscaleRuntime;
use crate::worker_feed::WorkerFeed;

/// What the transport is started with.
#[derive(Clone)]
pub struct TailnetSetup {
    /// `[mesh]`.
    pub mesh: MeshConfig,
    /// The daemon identity.
    pub identity: IdentityKeyPair,
    /// Who may connect.
    pub store: PeerStore,
    /// What the listener serves.
    pub servers: SchedulerServers,
    /// Told about the peers found on the tailnet.
    pub workers: Arc<WorkerFeed>,
    /// Where the `tailscale` link goes once the transport runs.
    pub router: Arc<TransportRouter>,
    /// Where the tailnet state is published.
    pub metrics: entangle_observability::Registry,
}

/// The transport, once it runs.
#[derive(Clone, Default)]
pub struct TailnetSlots {
    /// For `diag/mesh`.
    pub diag: Slot<TailscaleDiag>,
    runtime: Slot<Arc<TailscaleRuntime>>,
}

impl TailnetSlots {
    /// Resolves when one of the loops of the transport has ended, which is a
    /// fault while the daemon runs. Waits for the transport to start first.
    pub fn ended(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut runtime = self.runtime.subscribe();
        async move {
            let ended = match runtime.wait_for(Option::is_some).await {
                Ok(running) => running.as_ref().map(|r| r.ended()),
                // Nobody can start it any more.
                Err(_) => None,
            };
            match ended {
                Some(ended) => ended.await,
                None => std::future::pending().await,
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn set_runtime(&self, runtime: Arc<TailscaleRuntime>) {
        self.runtime.set(Some(runtime));
    }

    /// Stop the transport if it runs.
    pub async fn shutdown(&self) {
        if let Some(runtime) = self.runtime.get() {
            runtime.shutdown().await;
        }
    }
}

/// Start the transport. If that fails, go on trying in the background.
pub async fn start(setup: TailnetSetup) -> TailnetSlots {
    let slots = TailnetSlots::default();
    let mut backoff = Backoff::default();
    if let Err(pause) = attempt(&setup, &slots, &mut backoff).await {
        let slots = slots.clone();
        tokio::spawn(async move {
            let mut pause = pause;
            loop {
                tokio::time::sleep(pause).await;
                match attempt(&setup, &slots, &mut backoff).await {
                    Ok(()) => return,
                    Err(next) => pause = next,
                }
            }
        });
    }
    slots
}

/// One attempt; the pause before the next one if it failed.
async fn attempt(
    setup: &TailnetSetup,
    slots: &TailnetSlots,
    backoff: &mut Backoff,
) -> Result<(), std::time::Duration> {
    let started = crate::tailscale::start(
        &setup.mesh,
        &setup.identity,
        setup.store.clone(),
        Some(Arc::clone(&setup.servers.tasks)),
        Some(Arc::clone(&setup.servers.streams)),
        Some(Arc::clone(&setup.workers)),
    )
    .await;
    match started {
        Ok(runtime) => {
            let (transport, liveness) = (runtime.transport.clone(), runtime.liveness.state());
            // The state gauge exists only while the transport does.
            crate::tailscale::spawn_state_metrics(setup.metrics.clone(), liveness.clone());
            setup.router.add_link(Arc::new(TailscaleLink::new(
                transport.clone(),
                liveness.clone(),
            )));
            slots.diag.set(Some(TailscaleDiag {
                transport,
                liveness,
            }));
            slots.runtime.set(Some(Arc::new(runtime)));
            Ok(())
        }
        Err(e) => {
            let pause = backoff.failed();
            tracing::error!(
                error = %e,
                retry_in_s = pause.as_secs(),
                "mesh.tailscale failed to start; no work goes over it until it does"
            );
            setup.router.remove_link(
                TransportKind::Tailscale,
                format!("the transport failed to start: {e}"),
            );
            Err(pause)
        }
    }
}
