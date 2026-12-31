//! Trust checks for a stream that is already running.
//!
//! A stream is admitted once, when it opens, and may then run for up to an
//! hour. [`StreamTrust`] asks the same questions again while it runs: is the
//! peer still allowed to run work, and is the token it presented still
//! unrevoked? The drivers ask at every heartbeat, and at least every
//! [`TRUST_CHECK_INTERVAL`], because the submitter chooses the heartbeat.
//!
//! The answer comes from the live allowlist and revocation list. If one of
//! them cannot be read, the stream ends: both answer "no" then, as they do
//! when a stream opens.
//!
//! The expiry of a token is not checked again. It limits when a stream may
//! start, not how long it may run.

use std::sync::Arc;
use std::time::{Duration, Instant};

use entangle_types::peer_id::PeerId;

use super::error::StreamError;
use crate::capability::CapabilityGate;
use crate::remote::PeerAllowlist;

/// The longest time between two trust checks of a running stream.
pub const TRUST_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// The shortest time between two trust checks of a running stream.
const MIN_TRUST_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// What a running stream's peer has to go on satisfying. See the module docs.
#[derive(Clone, Debug)]
pub struct StreamTrust {
    peer: PeerId,
    allowlist: Arc<dyn PeerAllowlist>,
    token: Option<(Arc<CapabilityGate>, Vec<Vec<u8>>)>,
    fixed_interval: Option<Duration>,
}

impl StreamTrust {
    /// `peer` has to stay on `allowlist`.
    pub fn new(peer: PeerId, allowlist: Arc<dyn PeerAllowlist>) -> Self {
        Self {
            peer,
            allowlist,
            token: None,
            fixed_interval: None,
        }
    }

    /// None of `revocation_ids`, the ids of the token the stream was admitted
    /// with, may be revoked at `gate` either.
    #[must_use]
    pub fn with_token(mut self, gate: Arc<CapabilityGate>, revocation_ids: Vec<Vec<u8>>) -> Self {
        self.token = Some((gate, revocation_ids));
        self
    }

    /// Check every `interval`, whatever the heartbeat (for tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_interval(mut self, interval: Duration) -> Self {
        self.fixed_interval = Some(interval);
        self
    }

    /// Ask again. `Err` is always [`StreamError::TrustEnded`].
    pub fn check(&self) -> Result<(), StreamError> {
        let ended = |detail| StreamError::TrustEnded {
            peer: self.peer,
            detail,
        };
        if !self.allowlist.is_authorized(&self.peer) {
            return Err(ended("it is not in the trusted peer allowlist".to_owned()));
        }
        if let Some((gate, ids)) = &self.token {
            gate.still_valid(ids).map_err(|e| ended(e.to_string()))?;
        }
        Ok(())
    }

    /// The time between two checks for a stream with this heartbeat: the
    /// heartbeat itself, but at least 1 s and at most
    /// [`TRUST_CHECK_INTERVAL`].
    pub fn interval(&self, heartbeat: Duration) -> Duration {
        self.fixed_interval
            .unwrap_or_else(|| heartbeat.clamp(MIN_TRUST_CHECK_INTERVAL, TRUST_CHECK_INTERVAL))
    }
}

/// Runs the checks of one stream when they are due. Without a
/// [`StreamTrust`] it checks nothing.
#[derive(Debug)]
pub(super) struct TrustTimer {
    watch: Option<Watch>,
}

#[derive(Debug)]
struct Watch {
    trust: StreamTrust,
    every: Duration,
    next: Instant,
}

impl TrustTimer {
    /// The first check is due one interval after `now`: the stream has just
    /// been admitted.
    pub(super) fn new(trust: Option<StreamTrust>, heartbeat: Duration, now: Instant) -> Self {
        Self {
            watch: trust.map(|trust| {
                let every = trust.interval(heartbeat);
                Watch {
                    trust,
                    every,
                    next: now + every,
                }
            }),
        }
    }

    /// When the next check is due.
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.watch.as_ref().map(|w| w.next)
    }

    /// Check if one is due at `now`. `Some` when trust ended.
    pub(super) fn due(&mut self, now: Instant) -> Option<StreamError> {
        let watch = self.watch.as_mut().filter(|w| w.next <= now)?;
        watch.next = now + watch.every;
        watch.trust.check().err()
    }

    /// Check now. `Some` when trust ended.
    pub(super) fn check(&self) -> Option<StreamError> {
        self.watch.as_ref()?.trust.check().err()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_peer_does_not_choose_how_often_it_is_checked() {
        let peer = PeerId::from_public_key_bytes(&[1; 32]);
        let nobody: crate::StaticAllowlist = std::iter::empty().collect();
        let trust = StreamTrust::new(peer, Arc::new(nobody));
        let secs = Duration::from_secs;
        assert_eq!(trust.interval(secs(60)), secs(5));
        assert_eq!(trust.interval(secs(2)), secs(2));
        assert_eq!(trust.interval(Duration::from_millis(1)), secs(1));
    }
}
