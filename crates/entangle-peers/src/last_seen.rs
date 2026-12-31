//! When each paired peer last answered a request of this node, kept in
//! `last-seen.toml` next to `peers.toml`.
//!
//! The times are in a file of their own because the daemon writes them without
//! being asked, and `peers.toml` is the operator's trust file: it may be a
//! link, hold comments, or be open in an editor. The file grants nothing. One
//! that is missing or cannot be used means that no time is known, and the next
//! write replaces it. `last_seen_at` in `peers.toml` is read too.

use crate::{errors::PeerStoreError, store::PeerStore};
use entangle_fsutil::{read_state_file, write_private_atomically, FileLock};
use entangle_types::peer_id::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::SystemTime;

/// The file name, in the directory of `peers.toml`.
pub const LAST_SEEN_FILE: &str = "last-seen.toml";

/// The smallest step by which [`PeerStore::record_last_seen`] moves a time.
pub const LAST_SEEN_STEP_SECS: u64 = 300;

/// How far ahead of the clock a stored time may be. A later one was written
/// while the clock was wrong.
const AHEAD_SECS: u64 = 60;

/// The largest file that is read.
const MAX_SEEN_BYTES: u64 = 1 << 20;

/// Unix seconds for each peer.
pub(crate) type Times = HashMap<PeerId, u64>;

#[derive(Default, Serialize, Deserialize)]
struct SeenFile {
    #[serde(default)]
    peers: BTreeMap<String, u64>,
}

/// The times in the file at `path`; none when it is missing or unusable.
fn read(path: &Path) -> Times {
    let contents = match read_state_file(path, MAX_SEEN_BYTES) {
        Ok(Some(contents)) => contents,
        Ok(None) => return Times::new(),
        Err(e) => {
            tracing::debug!(path = %path.display(), error = %e, "cannot read the last-seen times");
            return Times::new();
        }
    };
    let parsed = std::str::from_utf8(&contents.bytes)
        .ok()
        .and_then(|text| toml::from_str::<SeenFile>(text).ok());
    parsed
        .unwrap_or_default()
        .peers
        .into_iter()
        .filter_map(|(id, at)| Some((PeerId::from_hex(&id).ok()?, at)))
        .collect()
}

fn write(path: &Path, times: &Times) -> Result<(), PeerStoreError> {
    let file = SeenFile {
        peers: times.iter().map(|(id, at)| (id.to_hex(), *at)).collect(),
    };
    write_private_atomically(path, toml::to_string(&file)?.as_bytes())?;
    Ok(())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl PeerStore {
    /// When each peer on the list last answered, in Unix seconds, as of `now`.
    /// Peers without a known time are left out, and so is a time that is ahead
    /// of `now` by more than a minute.
    pub fn last_seen(&self, now: u64) -> HashMap<PeerId, u64> {
        let kept = match self.last_seen_path() {
            Some(path) => read(&path),
            None => self.memory_times().map_or_else(Times::new, |t| t.clone()),
        };
        let latest = now.saturating_add(AHEAD_SECS);
        self.list()
            .into_iter()
            .filter_map(|p| {
                let at = [p.last_seen_at, kept.get(&p.peer_id).copied()]
                    .into_iter()
                    .flatten()
                    .filter(|at| *at <= latest)
                    .max()?;
                Some((p.peer_id, at))
            })
            .collect()
    }

    /// Record that `peer_id` answered now.
    ///
    /// No-ops (without error) if the peer is not in the store, or if the time
    /// already recorded is less than [`LAST_SEEN_STEP_SECS`] old.
    pub fn touch_last_seen(&self, peer_id: &PeerId) -> Result<(), PeerStoreError> {
        self.record_last_seen(&[(*peer_id, now_secs())]).map(drop)
    }

    /// Move the recorded time forward for each `(peer, Unix seconds)` given,
    /// and return how many entries changed. An entry moves only by at least
    /// [`LAST_SEEN_STEP_SECS`], so that a peer in constant contact does not
    /// have the file rewritten all the time; an entry that is ahead of the
    /// clock is replaced. Peers that are not in the store are left out, and
    /// nothing is written while the store is unusable. `peers.toml` is never
    /// written.
    pub fn record_last_seen(&self, seen: &[(PeerId, u64)]) -> Result<usize, PeerStoreError> {
        // The cache logs why a store is unusable.
        let Ok(list) = self.current() else {
            return Ok(0);
        };
        let latest = now_secs().saturating_add(AHEAD_SECS);
        let apply = |times: &mut Times| {
            let mut changed = 0;
            for (peer_id, at) in seen {
                if !list.peers.contains_key(peer_id) {
                    continue;
                }
                let due = times.get(peer_id).is_none_or(|old| {
                    *old > latest || *at >= old.saturating_add(LAST_SEEN_STEP_SECS)
                });
                if due {
                    times.insert(*peer_id, *at);
                    changed += 1;
                }
            }
            changed
        };
        let Some(path) = self.last_seen_path() else {
            return Ok(self.memory_times().map_or(0, |mut times| apply(&mut times)));
        };
        // Without the lock first: most calls change nothing.
        if apply(&mut read(&path)) == 0 {
            return Ok(0);
        }
        let _lock = FileLock::acquire(&path)?;
        let mut times = read(&path);
        let changed = apply(&mut times);
        if changed > 0 {
            times.retain(|peer_id, _| list.peers.contains_key(peer_id));
            write(&path, &times)?;
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::TrustedPeer;

    fn peer(seed: u8) -> TrustedPeer {
        let key = [seed; 32];
        let id = PeerId::from_public_key_bytes(&key);
        TrustedPeer::new(id, hex::encode(key), "p".into())
    }

    #[test]
    fn times_move_in_steps_and_the_trust_file_is_never_written() {
        let dir = tempfile::tempdir().unwrap();
        // The trust file is a link into a managed directory, with a comment.
        let managed = dir.path().join("managed.toml");
        let path = dir.path().join("peers.toml");
        PeerStore::open(&managed).unwrap().add(peer(1)).unwrap();
        let text = format!("# mine\n{}", std::fs::read_to_string(&managed).unwrap());
        std::fs::write(&managed, &text).unwrap();
        std::os::unix::fs::symlink(&managed, &path).unwrap();

        let store = PeerStore::open(&path).unwrap();
        let id = peer(1).peer_id;
        let stranger = peer(2).peer_id;
        let at = |store: &PeerStore| store.last_seen(now_secs()).get(&id).copied();
        assert_eq!(at(&store), None);
        assert_eq!(
            store
                .record_last_seen(&[(id, 10_000), (stranger, 10_000)])
                .unwrap(),
            1
        );
        for too_soon in [9_000, 10_000 + LAST_SEEN_STEP_SECS - 1] {
            assert_eq!(store.record_last_seen(&[(id, too_soon)]).unwrap(), 0);
        }
        assert_eq!(at(&PeerStore::open(&path).unwrap()), Some(10_000));
        let next = 10_000 + LAST_SEEN_STEP_SECS;
        assert_eq!(store.record_last_seen(&[(id, next)]).unwrap(), 1);
        assert_eq!(at(&store), Some(next));

        assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!(std::fs::read_to_string(&managed).unwrap(), text);

        // A change in the linked file still counts.
        PeerStore::open(&managed).unwrap().revoke(&id).unwrap();
        assert!(!store.may_execute(&id));
    }

    #[test]
    fn a_time_ahead_of_the_clock_is_ignored_and_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let store = PeerStore::open(&path).unwrap();
        let mut stored = peer(1);
        let id = stored.peer_id;
        let now = now_secs();
        stored.last_seen_at = Some(now - 1_000);
        store.add(stored).unwrap();
        let future = now + 30 * 86_400;
        assert_eq!(store.record_last_seen(&[(id, future)]).unwrap(), 1);
        // The wrong time does not hide the other one.
        assert_eq!(store.last_seen(now).get(&id), Some(&(now - 1_000)));
        assert_eq!(store.record_last_seen(&[(id, now)]).unwrap(), 1);
        assert_eq!(store.last_seen(now).get(&id), Some(&now));
    }

    #[test]
    fn a_damaged_file_is_replaced_and_an_unusable_list_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let file = dir.path().join(LAST_SEEN_FILE);
        let store = PeerStore::open(&path).unwrap();
        let id = peer(1).peer_id;
        store.add(peer(1)).unwrap();
        std::fs::write(&file, "not toml [").unwrap();
        assert!(store.last_seen(now_secs()).is_empty());
        assert_eq!(store.record_last_seen(&[(id, 10_000)]).unwrap(), 1);
        assert_eq!(store.last_seen(now_secs()).get(&id), Some(&10_000));

        let before = std::fs::read(&file).unwrap();
        std::fs::write(&path, "not toml [").unwrap();
        assert_eq!(store.record_last_seen(&[(id, 20_000)]).unwrap(), 0);
        assert_eq!(std::fs::read(&file).unwrap(), before);
    }

    #[test]
    fn a_store_without_a_file_keeps_the_times_too() {
        let store = PeerStore::new();
        let id = peer(1).peer_id;
        store.add(peer(1)).unwrap();
        store.touch_last_seen(&id).unwrap();
        assert!(store.last_seen(now_secs()).contains_key(&id));
    }
}
