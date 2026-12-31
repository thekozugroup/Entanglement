//! Keeps `last_seen_at` in `peers.toml`: when a request to a paired peer was
//! last answered. The router's own record of that is lost at a restart.
//! Requests that a peer sends to this node are not counted.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use entangle_peers::{PeerStore, PeerStoreError};
use entangle_scheduler::TransportRouter;
use entangle_types::peer_id::PeerId;

/// The time between two looks at the router's records.
const EVERY: Duration = Duration::from_secs(60);

/// Store the contacts that `last_contact` knows of, and return how many
/// entries changed.
fn record(
    store: &PeerStore,
    last_contact: impl Fn(&PeerId) -> Option<SystemTime>,
) -> Result<usize, PeerStoreError> {
    let seen: Vec<(PeerId, u64)> = store
        .list()
        .into_iter()
        .filter_map(|p| {
            let at = last_contact(&p.peer_id)?;
            let at = at.duration_since(SystemTime::UNIX_EPOCH).ok()?;
            Some((p.peer_id, at.as_secs()))
        })
        .collect();
    store.record_last_seen(&seen)
}

/// [`record`] what `router` knows, until the task is dropped.
pub async fn run(router: Arc<TransportRouter>, store: PeerStore) {
    let mut tick = tokio::time::interval(EVERY);
    loop {
        tick.tick().await;
        let (router, store) = (Arc::clone(&router), store.clone());
        // Waiting for the file lock blocks.
        let written = tokio::task::spawn_blocking(move || {
            record(&store, |peer| router.last_route(peer).map(|r| r.at))
        })
        .await;
        if let Ok(Err(e)) = written {
            tracing::warn!(error = %e, "could not record when peers were last seen");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_peers::TrustedPeer;

    #[test]
    fn only_peers_with_a_contact_get_a_time() {
        let store = PeerStore::new();
        let [a, b] = [1u8, 2].map(|seed| {
            let key = [seed; 32];
            let id = PeerId::from_public_key_bytes(&key);
            store
                .add(TrustedPeer::new(id, hex::encode(key), "p".to_owned()))
                .unwrap();
            id
        });
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(5_000);
        assert_eq!(record(&store, |p| (*p == a).then_some(at)).unwrap(), 1);
        assert_eq!(store.get(&a).unwrap().last_seen_at, Some(5_000));
        assert_eq!(store.get(&b).unwrap().last_seen_at, None);
    }
}
