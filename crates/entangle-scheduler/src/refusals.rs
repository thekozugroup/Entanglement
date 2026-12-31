//! How often a refused request is written to the log.
//!
//! A peer can send refused requests as fast as the network carries them. The
//! log gets one line for each peer and reason at the first refusal, then one
//! a minute at most, which says how many it stands for. The metrics count
//! every refusal.
//!
//! Only so many pairs of peer and reason are followed. A refusal beyond that
//! has no line of its own: one line a minute at most says how many there
//! were. A server keeps the refusals of peers that may not submit work in a
//! [`RefusalLog`] of their own, because there can be any number of them, and
//! the refusals of the others must keep their lines.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use entangle_types::peer_id::PeerId;
use parking_lot::Mutex;

/// The least time between two lines for the same peer and reason.
const INTERVAL: Duration = Duration::from_secs(60);

/// How many pairs of peer and reason are remembered. While all of them are
/// younger than [`INTERVAL`], a new one gets no line of its own.
const MAX_REMEMBERED: usize = 1024;

/// Decides which refusals are logged. Clones share the counts.
#[derive(Clone, Debug, Default)]
pub(crate) struct RefusalLog(Arc<Mutex<Table>>);

#[derive(Debug, Default)]
struct Table {
    refused: HashMap<(PeerId, &'static str), Refused>,
    /// Refusals that no line of a peer stands for, since `others_logged`.
    others: u64,
    others_logged: Option<Instant>,
}

#[derive(Debug)]
struct Refused {
    logged: Instant,
    /// Refusals since then.
    since: u64,
}

impl RefusalLog {
    /// Count a refusal of `peer` for `reason`. `Some` when it is to be logged:
    /// the number of refusals the line stands for. The line for the refusals
    /// that have none of their own is written here.
    pub(crate) fn due(&self, peer: PeerId, reason: &'static str) -> Option<u64> {
        let now = Instant::now();
        let (own, others) = {
            let mut table = self.0.lock();
            (table.due(peer, reason, now), table.others_due(now))
        };
        if let Some(refusals) = others {
            tracing::warn!(
                refusals,
                "refused requests of too many different peers to log each of them; the metrics count all"
            );
        }
        own
    }
}

impl Table {
    fn due(&mut self, peer: PeerId, reason: &'static str, now: Instant) -> Option<u64> {
        let recent = |r: &Refused| now.saturating_duration_since(r.logged) < INTERVAL;
        let refused = &mut self.refused;
        if let Some(known) = refused.get_mut(&(peer, reason)) {
            known.since += 1;
            if recent(known) {
                return None;
            }
            known.logged = now;
            return Some(std::mem::take(&mut known.since));
        }
        if refused.len() >= MAX_REMEMBERED {
            refused.retain(|_, r| {
                let keep = recent(r);
                if !keep {
                    self.others += r.since;
                }
                keep
            });
            if refused.len() >= MAX_REMEMBERED {
                self.others += 1;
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

    /// `Some` when the line for `others` is to be written: their number.
    fn others_due(&mut self, now: Instant) -> Option<u64> {
        let recent = |at| now.saturating_duration_since(at) < INTERVAL;
        if self.others == 0 || self.others_logged.is_some_and(recent) {
            return None;
        }
        self.others_logged = Some(now);
        Some(std::mem::take(&mut self.others))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// More peers than one [`RefusalLog`] follows.
    pub(crate) const CROWD: u16 = MAX_REMEMBERED as u16 + 3;

    /// Collects the log of this thread.
    #[derive(Clone, Default)]
    pub(crate) struct Lines(Arc<Mutex<Vec<u8>>>);

    impl Lines {
        /// Until the guard is dropped.
        pub(crate) fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
            let lines = Self::default();
            let writer = lines.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            (lines, tracing::subscriber::set_default(subscriber))
        }

        pub(crate) fn text(&self) -> String {
            String::from_utf8(self.0.lock().clone()).unwrap()
        }
    }

    impl std::io::Write for Lines {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    pub(crate) fn peer(n: u16) -> PeerId {
        let mut key = [0; 32];
        key[..2].copy_from_slice(&n.to_le_bytes());
        PeerId::from_public_key_bytes(&key)
    }

    #[test]
    fn one_line_for_each_peer_and_reason_then_a_count_every_minute() {
        let mut log = Table::default();
        let start = Instant::now();
        assert_eq!(log.due(peer(1), "missing", start), Some(1));
        for _ in 0..5 {
            assert_eq!(log.due(peer(1), "missing", start), None);
        }
        assert_eq!(log.due(peer(1), "expired", start), Some(1));
        assert_eq!(log.due(peer(2), "missing", start), Some(1));
        let later = start + INTERVAL;
        assert_eq!(log.due(peer(1), "missing", later), Some(6));
        assert_eq!(log.due(peer(1), "missing", later), None);
    }

    #[test]
    fn the_memory_for_peers_is_bounded_and_the_rest_is_counted() {
        let mut log = Table::default();
        let start = Instant::now();
        let many = MAX_REMEMBERED as u16;
        for n in 0..many {
            assert_eq!(log.due(peer(n), "missing", start), Some(1));
        }
        assert_eq!(log.others_due(start), None);
        assert_eq!(log.due(peer(many), "missing", start), None);
        assert_eq!(log.others_due(start), Some(1));
        for n in 0..5 {
            assert_eq!(log.due(peer(many + n), "missing", start), None);
            assert_eq!(log.others_due(start), None);
        }
        // Two that wait for the next line of peer 0.
        for _ in 0..2 {
            assert_eq!(log.due(peer(0), "missing", start), None);
        }
        assert_eq!(log.refused.len(), MAX_REMEMBERED);
        let later = start + INTERVAL;
        assert_eq!(log.due(peer(many), "missing", later), Some(1));
        assert_eq!(log.refused.len(), 1);
        assert_eq!(log.others_due(later), Some(7));
        assert_eq!(log.others_due(later + INTERVAL), None);
    }
}
