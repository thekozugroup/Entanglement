//! How often a refused request is written to the log.
//!
//! A peer can send refused requests as fast as the network carries them. The
//! log gets one line for each peer and reason at the first refusal, then one
//! a minute at most, which says how many it stands for. The metrics count
//! every refusal.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use entangle_types::peer_id::PeerId;
use parking_lot::Mutex;

/// The least time between two lines for the same peer and reason.
const INTERVAL: Duration = Duration::from_secs(60);

/// How many pairs of peer and reason are remembered. While all of them are
/// younger than [`INTERVAL`], a new one is not written to the log.
const MAX_REMEMBERED: usize = 1024;

/// Decides which refusals are logged. Clones share the counts.
#[derive(Clone, Debug, Default)]
pub(crate) struct RefusalLog(Arc<Mutex<HashMap<(PeerId, &'static str), Refused>>>);

#[derive(Debug)]
struct Refused {
    logged: Instant,
    /// Refusals since then.
    since: u64,
}

impl RefusalLog {
    /// Count a refusal of `peer` for `reason`. `Some` when it is to be logged:
    /// the number of refusals the line stands for.
    pub(crate) fn due(&self, peer: PeerId, reason: &'static str) -> Option<u64> {
        self.due_at(peer, reason, Instant::now())
    }

    fn due_at(&self, peer: PeerId, reason: &'static str, now: Instant) -> Option<u64> {
        let recent = |r: &Refused| now.saturating_duration_since(r.logged) < INTERVAL;
        let mut refused = self.0.lock();
        if let Some(known) = refused.get_mut(&(peer, reason)) {
            known.since += 1;
            if recent(known) {
                return None;
            }
            known.logged = now;
            return Some(std::mem::take(&mut known.since));
        }
        if refused.len() >= MAX_REMEMBERED {
            refused.retain(|_, r| recent(r));
            if refused.len() >= MAX_REMEMBERED {
                return None;
            }
        }
        let first = Refused {
            logged: now,
            since: 0,
        };
        refused.insert((peer, reason), first);
        Some(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(n: u16) -> PeerId {
        let mut key = [0; 32];
        key[..2].copy_from_slice(&n.to_le_bytes());
        PeerId::from_public_key_bytes(&key)
    }

    #[test]
    fn one_line_for_each_peer_and_reason_then_a_count_every_minute() {
        let log = RefusalLog::default();
        let start = Instant::now();
        assert_eq!(log.due_at(peer(1), "missing", start), Some(1));
        for _ in 0..5 {
            assert_eq!(log.clone().due_at(peer(1), "missing", start), None);
        }
        assert_eq!(log.due_at(peer(1), "expired", start), Some(1));
        assert_eq!(log.due_at(peer(2), "missing", start), Some(1));
        let later = start + INTERVAL;
        assert_eq!(log.due_at(peer(1), "missing", later), Some(6));
        assert_eq!(log.due_at(peer(1), "missing", later), None);
    }

    #[test]
    fn the_memory_for_peers_is_bounded() {
        let log = RefusalLog::default();
        let start = Instant::now();
        let many = MAX_REMEMBERED as u16;
        for n in 0..many {
            assert_eq!(log.due_at(peer(n), "missing", start), Some(1));
        }
        assert_eq!(log.due_at(peer(many), "missing", start), None);
        assert_eq!(log.0.lock().len(), MAX_REMEMBERED);
        let later = start + INTERVAL;
        assert_eq!(log.due_at(peer(many), "missing", later), Some(1));
        assert_eq!(log.0.lock().len(), 1);
    }
}
