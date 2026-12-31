//! What this end has written and the other end has not confirmed yet.
//!
//! A write is complete when the transport has taken the frame, not when the
//! frame has arrived: a transport may buffer a megabyte or more for a slow
//! link. This end's own `Ping`, and its answers to the other end, then wait
//! behind that data, and credit returns only after half a window was
//! consumed. [`InTransit`] tells such a link from a peer whose pongs are
//! lost: it knows how much unconfirmed data there is, and allows it the time
//! that a link of [`MIN_LINK_RATE`] needs.
//!
//! Two things confirm data: credit, for as many frames as it grants, and a
//! `Pong`, for every frame written before its `Ping`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::frame::Frame;

/// The slowest link, in bytes per second, that data in transit is given time
/// for. A small amount of data therefore explains hardly any silence, and a
/// peer that stops answering is still given up after three heartbeats.
pub(super) const MIN_LINK_RATE: u64 = 8 * 1024;

/// The data frames of one direction that are not confirmed yet.
#[derive(Debug, Default)]
pub(super) struct InTransit {
    /// Sizes of the unconfirmed frames, oldest first. At most one credit
    /// window of chunks and the frames that end a stream.
    sizes: VecDeque<usize>,
    /// Data frames confirmed so far.
    confirmed: u64,
    /// Data frames granted back so far.
    credited: u64,
    /// Unanswered pings, `(sequence number, data frames written before it)`.
    /// Only a ping with more data before it than the previous one is kept.
    pings: VecDeque<(u64, u64)>,
    /// When the oldest unconfirmed frame was handed to the writer, or when
    /// data was last confirmed, whichever is later.
    since: Option<Instant>,
}

impl InTransit {
    /// A data frame of `size` bytes went to the writer.
    pub(super) fn handed(&mut self, size: usize, now: Instant) {
        if self.sizes.is_empty() {
            self.since = Some(now);
        }
        self.sizes.push_back(size);
    }

    /// `Ping` number `seq` is about to be sent, after `written` data frames.
    pub(super) fn ping(&mut self, seq: u64, written: u64) {
        let known = self.pings.back().map_or(self.confirmed, |p| p.1);
        if written > known {
            self.pings.push_back((seq, written));
        }
    }

    /// Take the confirmation out of a frame of the other end, if it has one.
    pub(super) fn heard(&mut self, frame: &Frame, now: Instant) {
        match frame {
            Frame::Credit { n } => {
                self.credited = self.credited.saturating_add(u64::from(*n));
                self.confirm(self.credited, now);
            }
            Frame::Pong { seq, .. } => {
                let mut written = 0;
                while let Some((_, before)) = self.pings.front().filter(|p| p.0 <= *seq) {
                    written = *before;
                    self.pings.pop_front();
                }
                self.confirm(written, now);
            }
            _ => {}
        }
    }

    /// The first `frames` data frames of the stream have arrived.
    fn confirm(&mut self, frames: u64, now: Instant) {
        while self.confirmed < frames && self.sizes.pop_front().is_some() {
            self.confirmed += 1;
            self.since = Some(now);
        }
    }

    /// `true` while the unconfirmed frames can still be on their way over a
    /// link of [`MIN_LINK_RATE`].
    pub(super) fn may_be_moving(&self, now: Instant) -> bool {
        let bytes = self.sizes.iter().fold(0u64, |sum, size| {
            sum.saturating_add(u64::try_from(*size).unwrap_or(u64::MAX))
        });
        let needs = Duration::from_millis(bytes.saturating_mul(1000) / MIN_LINK_RATE);
        self.since
            .is_some_and(|since| now.saturating_duration_since(since) < needs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: Duration = Duration::from_secs(1);
    /// What a link of the lowest rate carries in ten seconds.
    const TEN_SECONDS: usize = 10 * MIN_LINK_RATE as usize;

    fn pong(seq: u64) -> Frame {
        Frame::Pong { seq, ts_ms: 0 }
    }

    #[test]
    fn data_in_transit_has_the_time_that_the_slowest_link_needs() {
        let t0 = Instant::now();
        let mut data = InTransit::default();
        assert!(!data.may_be_moving(t0), "nothing was sent");
        data.handed(TEN_SECONDS, t0);
        data.handed(TEN_SECONDS, t0 + SEC);
        assert!(data.may_be_moving(t0 + 19 * SEC));
        assert!(!data.may_be_moving(t0 + 20 * SEC));

        // A chunk of a few bytes explains no silence.
        let mut data = InTransit::default();
        data.handed(100, t0);
        assert!(!data.may_be_moving(t0 + SEC));
    }

    #[test]
    fn credit_confirms_as_many_frames_as_it_grants() {
        let t0 = Instant::now();
        let mut data = InTransit::default();
        for _ in 0..3 {
            data.handed(TEN_SECONDS, t0);
        }
        data.heard(&Frame::Credit { n: 0 }, t0 + 5 * SEC);
        assert!(!data.may_be_moving(t0 + 30 * SEC), "a grant of nothing");
        data.heard(&Frame::Credit { n: 2 }, t0 + 5 * SEC);
        assert!(data.may_be_moving(t0 + 14 * SEC));
        assert!(!data.may_be_moving(t0 + 15 * SEC));
        data.heard(&Frame::Credit { n: 1 }, t0 + 6 * SEC);
        assert!(!data.may_be_moving(t0 + 6 * SEC));
        // More than was sent changes nothing.
        data.heard(&Frame::Credit { n: u32::MAX }, t0 + 6 * SEC);
        data.handed(TEN_SECONDS, t0 + 7 * SEC);
        assert!(data.may_be_moving(t0 + 8 * SEC));
    }

    #[test]
    fn a_pong_confirms_what_was_written_before_its_ping() {
        let t0 = Instant::now();
        let mut data = InTransit::default();
        data.ping(0, 0);
        data.handed(TEN_SECONDS, t0);
        data.ping(1, 1);
        data.handed(TEN_SECONDS, t0);
        // Queued, but not written when the ping left.
        data.ping(2, 1);
        data.heard(&pong(0), t0 + SEC);
        assert!(data.may_be_moving(t0 + 19 * SEC), "nothing was confirmed");
        data.heard(&pong(2), t0 + SEC);
        assert!(data.may_be_moving(t0 + 10 * SEC));
        assert!(!data.may_be_moving(t0 + 11 * SEC), "one frame is left");
        // Credit for the same frame confirms it only once.
        data.heard(&Frame::Credit { n: 1 }, t0 + 5 * SEC);
        assert!(!data.may_be_moving(t0 + 11 * SEC));
    }
}
