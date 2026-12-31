//! Keeps when a request to a paired peer was last answered in
//! `last-seen.toml` ([`PeerStore::record_last_seen`]). The router's own record
//! of that is lost at a restart. Requests that a peer sends to this node are
//! not counted.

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

/// The message to log for `written`: each failure once, and again when it
/// changes or after a write that succeeded. `logged` holds the last one.
fn news(logged: &mut Option<String>, written: &Result<usize, PeerStoreError>) -> Option<String> {
    match written {
        // Nothing was due, which says nothing about whether a write works.
        Ok(0) => None,
        Ok(_) => {
            *logged = None;
            None
        }
        Err(e) => {
            let text = e.to_string();
            (logged.replace(text.clone()).as_ref() != Some(&text)).then_some(text)
        }
    }
}

/// Store what `router` knows, once a minute, until the task is dropped.
pub async fn run(router: Arc<TransportRouter>, store: PeerStore) {
    let mut tick = tokio::time::interval(EVERY);
    let mut logged = None;
    loop {
        tick.tick().await;
        let (router, store) = (Arc::clone(&router), store.clone());
        // Waiting for the file lock blocks.
        let written = tokio::task::spawn_blocking(move || {
            record(&store, |peer| router.last_route(peer).map(|r| r.at))
        })
        .await;
        if let Ok(written) = written {
            if let Some(error) = news(&mut logged, &written) {
                tracing::warn!(%error, "could not record when peers were last seen");
            }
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
        let seen = store.last_seen(10_000);
        assert_eq!(seen.get(&a), Some(&5_000));
        assert_eq!(seen.get(&b), None);
    }

    #[test]
    fn a_write_that_keeps_failing_is_logged_once() {
        let dir = tempfile::tempdir().unwrap();
        // A directory in the place of the file: it cannot be written.
        std::fs::create_dir(dir.path().join(entangle_peers::LAST_SEEN_FILE)).unwrap();
        let store = PeerStore::open(dir.path().join("peers.toml")).unwrap();
        let key = [1u8; 32];
        let id = PeerId::from_public_key_bytes(&key);
        store
            .add(TrustedPeer::new(id, hex::encode(key), "p".to_owned()))
            .unwrap();
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(5_000);
        let mut logged = None;
        let failed = record(&store, |_| Some(at));
        assert!(failed.is_err(), "{failed:?}");
        assert!(news(&mut logged, &failed).is_some());
        assert_eq!(news(&mut logged, &record(&store, |_| Some(at))), None);
        assert_eq!(news(&mut logged, &Ok(0)), None);
        assert_eq!(news(&mut logged, &record(&store, |_| Some(at))), None);
        // After a write that worked, the same failure is news again.
        assert_eq!(news(&mut logged, &Ok(1)), None);
        assert!(news(&mut logged, &record(&store, |_| Some(at))).is_some());
    }
}
