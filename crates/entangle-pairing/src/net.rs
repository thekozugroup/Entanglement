//! Transport-independent state machines for **pairing over a network link**.
//!
//! [`session`](crate::session) drives the copy-paste flow, where a human moves
//! three blobs between two machines. This module drives the same cryptography
//! over a live connection, where the two sides can talk to each other but the
//! only authenticated channel between them is the 6-digit code a human reads
//! off one screen and types into the other.
//!
//! Nothing here knows about QUIC: a *host* turns request frames into response
//! frames ([`HostSession::handle`]) and a *dialer* produces the frames to send
//! ([`Dialer`]). [`crate::mesh`] wires both onto `entangle-mesh-iroh`.
//!
//! # Roles
//!
//! ```text
//!   host  (entangle pair)                    dialer (entangle pair <code>)
//!   ── displays the code ──                  ── types the code ──
//!
//!        <───────────────  Hello { version }
//!   Offer { identity, nonce }  ───────────>
//!        <───────────────  Accept { identity, Sign_d(proof) }
//!                                            (host verifies with ITS code)
//!   Finalize { Sign_h(proof) }  ───────────>
//!                                            (dialer verifies with the
//!                                             code the user typed)
//!        <───────────────  Verified
//!   ── both users compare the fingerprints ──
//!   Decision  <────────────────────────────>  Decision
//!   Grant     <────────────────────────────>  Grant
//!   Stored    ─────────────────────────────>
//!        <───────────────  Stored
//! ```
//!
//! The first four frames are two request/response exchanges, and this module
//! decides them. The rest goes over one stream of the same connection and is
//! [`crate::confirm`]. No capability token ([`crate::grant`], spec §6.3 step
//! 4) is minted or sent before both users have said yes, so an `Accept` or a
//! `Finalize` that carries one is refused.
//!
//! # Two keys for each device
//!
//! The *node key* is the identity that is paired: its fingerprint is compared,
//! and it signs the capability tokens. The *connection key* is the one the
//! QUIC handshake authenticated ([`ConnectionKeys`]). They are the same key,
//! except where a relay is used beside a running daemon: a relay keeps one
//! connection for a key, and the daemon has it ([`crate::mesh::RelayKey`]).
//!
//! What a device signs with its node key therefore names everything the two
//! must agree on: which side it is, the protocol version, the code, the
//! nonce, both connection keys and both node keys. The device at the other
//! end of this connection, and no other, holds the node key that made the
//! signature. One that passes messages on between two honest devices has
//! other connection keys on each side, and neither signature fits there.
//!
//! # Why the code commitment is not on the wire
//!
//! In the copy-paste flow the initiator's blob carries
//! `code_commit = BLAKE3(code ‖ pubkey)` so the other side can check a typed
//! code before signing. That blob only ever travels through a human.
//!
//! A network listener is different: *anyone on the LAN can dial it*. Handing an
//! unauthenticated caller a commitment to a 6-digit code would let them recover
//! the code offline — 900 000 BLAKE3 evaluations, well under a second — and
//! then complete the pairing without ever having seen the screen. That would
//! silently reduce the out-of-band authenticator to nothing.
//!
//! So the order is inverted here: **the dialer proves knowledge of the code
//! first**, with a signature the host verifies against the code it generated,
//! and the host only reveals its own proof afterwards. A caller that does not
//! know the code learns nothing but the host's public identity (which mDNS
//! already broadcasts) and a random nonce, and every wrong guess is counted
//! against [`HostConfig::max_attempts`] and expires with the session.
//!
//! # Residual weakness (unchanged from the copy-paste flow)
//!
//! A 6-digit code is 20 bits: an attacker who receives a *valid proof* can
//! brute-force it offline. Here that means an impostor host — one the user
//! actively chose to dial — can recover the code from the dialer's `Accept`.
//! It cannot reuse the signature against the real host, because that names the
//! two keys of its own connection (see [`HostSession::handle`]), but it does
//! mean the code alone is not a defence
//! against a device the user deliberately connected to. That is what the
//! mandatory fingerprint comparison is for, and only a PAKE (e.g. SPAKE2)
//! would remove it. Documented in `docs/architecture.md` §11.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use entangle_signing::{IdentityKeyPair, IdentityPublicKey, Signature};
use entangle_types::peer_id::PeerId;

use crate::envelope::{PairingAccept, PairingFinalize};
use crate::errors::shown;
use crate::{PairedPeer, PairingCode, ShortFingerprint};

/// Wire-protocol version. Bumped when the frame grammar changes; a mismatch is
/// refused rather than guessed at.
///
/// Version 2: both users decide before any capability token is sent, and the
/// signatures cover the keys of the connection.
pub const PAIRING_PROTOCOL_VERSION: u16 = 2;

/// Hard cap on one pairing frame. The largest legal frame is an `Accept`
/// (two hex keys, a hex signature, a display name) — a few hundred bytes — so
/// 8 KiB is generous. Enforced before deserialisation, and also handed to the
/// transport as its frame cap.
pub const MAX_PAIRING_FRAME_BYTES: usize = 8 * 1024;

/// How long a pairing session stays open. Spec §6.3: codes are short-lived.
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(300);

/// How many failed code attempts a session tolerates before it is destroyed.
///
/// The code space is 900 000. Five guesses is a 1-in-180 000 chance of a blind
/// hit; without a cap an attacker on the LAN would simply enumerate.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 5;

/// Bound on a display name accepted from the far side, in bytes.
const MAX_DISPLAY_NAME_LEN: usize = 64;

// ── Wire ─────────────────────────────────────────────────────────────────────

/// The host's answer to `Hello`: who it is, and the nonce to sign.
///
/// Deliberately contains **no** function of the pairing code — see the module
/// docs. Everything in it is public information.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairingOffer {
    /// Stable identifier of the host (the device showing the code).
    pub host_peer_id: PeerId,
    /// The host's node key (Ed25519), 64 hex chars.
    pub host_pubkey_hex: String,
    /// Human-readable name of the host device.
    pub host_display_name: String,
    /// 32-byte random challenge; both sides sign over it.
    pub nonce: [u8; 32],
    /// Unix seconds when the session was created. Advisory only — it is not
    /// covered by any signature, so expiry is enforced by the host's own
    /// monotonic clock, not by this field.
    pub created_at_secs: u64,
}

/// One frame of the pairing protocol.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum PairingWire {
    /// Dialer → host: open a session.
    Hello {
        /// Protocol version the dialer speaks.
        version: u16,
    },
    /// Host → dialer: identity + challenge.
    Offer(PairingOffer),
    /// Dialer → host: identity + proof of knowledge of the code.
    Accept(PairingAccept),
    /// Host → dialer: its own proof.
    Finalize(PairingFinalize),
    /// Host → dialer: refusal, with a machine-readable reason.
    Rejected {
        /// Why the frame was refused.
        reason: RejectReason,
        /// The protocol version of the host, if the dialer's is another one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<u16>,
    },
    /// Dialer → host: the `Finalize` arrived and its proof is valid.
    Verified,
    /// Both ways, once: what the user answered.
    Decision {
        /// The user confirmed the fingerprints.
        accept: bool,
    },
    /// Both ways, once, after two yes answers.
    Grant {
        /// Hex of the sender's `mesh.peer` token for the receiver.
        capability_token_hex: String,
        /// Where the sender can be reached later, if it is connected to a
        /// relay: a long address with that relay (`<key>@<host>:<port>?relay=<url>`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<String>,
    },
    /// Host → dialer, then dialer → host: the sender stored the receiver.
    Stored,
    /// Both ways, at any time after `Verified`: the sender gives up.
    Abort {
        /// Why.
        reason: AbortReason,
    },
}

/// Why a device gave up a pairing that both had agreed to discuss.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbortReason {
    /// Nobody answered in time.
    TimedOut,
    /// The user stopped the command.
    Cancelled,
    /// Something went wrong on that device. Also what a reason reads as that
    /// this version does not know.
    #[serde(other)]
    Failed,
}

/// What the user learns about a frame that cannot be decoded.
pub(crate) const NOT_UNDERSTOOD: &str =
    "the other device sent a message that this version does not understand";

impl PairingWire {
    /// Encode to a frame.
    pub fn encode(&self) -> Result<Vec<u8>, PairingNetError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| PairingNetError::Protocol(format!("encode: {e}")))?;
        if bytes.len() > MAX_PAIRING_FRAME_BYTES {
            return Err(PairingNetError::Protocol("frame too large".into()));
        }
        Ok(bytes)
    }

    /// The name of this frame on the wire, for error messages.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Hello { .. } => "hello",
            Self::Offer(_) => "offer",
            Self::Accept(_) => "accept",
            Self::Finalize(_) => "finalize",
            Self::Rejected { .. } => "rejected",
            Self::Verified => "verified",
            Self::Decision { .. } => "decision",
            Self::Grant { .. } => "grant",
            Self::Stored => "stored",
            Self::Abort { .. } => "abort",
        }
    }

    /// Decode a frame, refusing anything over [`MAX_PAIRING_FRAME_BYTES`]
    /// before it is parsed.
    pub fn decode(frame: &[u8]) -> Result<Self, PairingNetError> {
        if frame.len() > MAX_PAIRING_FRAME_BYTES {
            return Err(PairingNetError::Protocol(format!(
                "frame of {} bytes exceeds the {MAX_PAIRING_FRAME_BYTES}-byte cap",
                frame.len()
            )));
        }
        serde_json::from_slice(frame).map_err(|e| {
            // The decoder repeats parts of the frame. They are for the log,
            // escaped, and not for the user of this device.
            tracing::debug!(error = ?e.to_string(), "pairing: a frame cannot be decoded");
            PairingNetError::Protocol(NOT_UNDERSTOOD.into())
        })
    }
}

/// Why a host refused a frame. Sent on the wire, so it must stay coarse: it is
/// told to an unauthenticated caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// The proof did not verify against the code this host is displaying.
    BadCode,
    /// The session's time window has passed.
    Expired,
    /// Too many failed attempts; the session is destroyed.
    TooManyAttempts,
    /// This session already paired. Codes are single-use.
    AlreadyPaired,
    /// Frame was unparseable, out of sequence, or the wrong protocol version.
    Malformed,
}

impl std::fmt::Display for RejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::BadCode => "the code did not match the one displayed on the other device",
            Self::Expired => "the code expired",
            Self::TooManyAttempts => "too many wrong codes; the session was destroyed",
            Self::AlreadyPaired => "that session has already paired (codes are single-use)",
            Self::Malformed => "the other device rejected the message as malformed",
        };
        f.write_str(s)
    }
}

// ── What is signed ───────────────────────────────────────────────────────────

/// The keys at the two ends of a connection, as its QUIC handshake
/// authenticated them. See the module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionKeys {
    /// Of the device that shows the code.
    pub host: [u8; 32],
    /// Of the device that enters it.
    pub dialer: [u8; 32],
}

/// Which side signs.
#[derive(Clone, Copy)]
enum Signer {
    Host,
    Dialer,
}

/// What a device signs with its node key: that it knows `code`, on this
/// connection, with this other device. Every part after the label has a fixed
/// length, so no two inputs give the same bytes.
fn proof(
    signer: Signer,
    code: PairingCode,
    nonce: &[u8; 32],
    keys: &ConnectionKeys,
    host_node: &[u8; 32],
    dialer_node: &[u8; 32],
) -> Vec<u8> {
    let label: &[u8] = match signer {
        Signer::Host => b"entangle pairing proof: host\0",
        Signer::Dialer => b"entangle pairing proof: dialer\0",
    };
    [
        label,
        &PAIRING_PROTOCOL_VERSION.to_le_bytes(),
        &code.as_u32().to_le_bytes(),
        nonce,
        &keys.host,
        &keys.dialer,
        host_node,
        dialer_node,
    ]
    .concat()
}

// ── Errors ───────────────────────────────────────────────────────────────────

/// Failures of a networked pairing exchange.
#[derive(Debug, thiserror::Error)]
pub enum PairingNetError {
    /// The peer refused, with its stated reason.
    #[error("peer refused: {0}")]
    Rejected(RejectReason),
    /// Framing/encoding problem or an out-of-sequence message.
    #[error("protocol: {}", shown(.0))]
    Protocol(String),
    /// The other device has another identity than the one that was dialled, or
    /// states one that contradicts itself.
    #[error("identity: {}", shown(.0))]
    Identity(String),
    /// A signature did not verify. On the dialer this means the host does not
    /// know the code that was typed — i.e. the wrong device, or the wrong code.
    #[error("verification failed: the other device could not prove it knows this code")]
    VerifyFailed,
    /// `ENTANGLE-E0886` — the local session ran out of time: the code
    /// expired.
    #[error(
        "ENTANGLE-E0886: the pairing session expired; run `entangle pair` again for a new code"
    )]
    Expired,
    /// The host stopped listening without pairing.
    #[error("no device completed pairing")]
    NoPeer,
    /// Wraps the crypto-layer errors.
    #[error(transparent)]
    Pairing(#[from] crate::PairingError),
}

// ── Host ─────────────────────────────────────────────────────────────────────

/// Tuning for a [`HostSession`].
#[derive(Clone, Debug)]
pub struct HostConfig {
    /// Name shown to the dialer and stored in its peer list.
    pub display_name: String,
    /// Lifetime of the session and of the code it displays.
    pub ttl: Duration,
    /// Failed code attempts tolerated before the session self-destructs.
    pub max_attempts: u32,
}

impl HostConfig {
    /// Config with the spec defaults ([`DEFAULT_SESSION_TTL`],
    /// [`DEFAULT_MAX_ATTEMPTS`]).
    pub fn new(display_name: impl Into<String>) -> Self {
        Self {
            display_name: display_name.into(),
            ttl: DEFAULT_SESSION_TTL,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
        }
    }
}

/// How a session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionEnd {
    /// A peer proved knowledge of the code and both sides signed.
    Paired,
    /// The TTL elapsed.
    Expired,
    /// The attempt cap was reached.
    AttemptsExhausted,
}

/// What [`HostSession::handle`] did with one frame.
#[derive(Clone, Debug)]
pub struct Handled {
    /// The frame to send back.
    pub reply: Vec<u8>,
    /// Set if this frame, and not an earlier one, ended the session. With
    /// several connections open, only the one that sent it has to report the
    /// end.
    pub ended: Option<SessionEnd>,
    /// Why the frame was refused, if it was.
    pub refused: Option<RejectReason>,
}

/// A refusal on its way into a `Rejected` frame.
struct Refusal {
    reason: RejectReason,
    version: Option<u16>,
    ended: Option<SessionEnd>,
}

impl From<RejectReason> for Refusal {
    fn from(reason: RejectReason) -> Self {
        Self {
            reason,
            version: None,
            ended: None,
        }
    }
}

/// The waiting side of a networked pairing: it generates the code, shows it to
/// a human, and answers frames until someone proves they can read that screen.
///
/// Thread-safe and shareable: [`HostSession::handle`] takes `&self` so one
/// session can be driven from an accept loop. Checking a proof, counting a
/// failure and ending the session are one step under the session's lock, so
/// frames that arrive at the same time cannot exceed the attempt limit.
pub struct HostSession {
    keypair: IdentityKeyPair,
    display_name: String,
    code: PairingCode,
    nonce: [u8; 32],
    created_at_secs: u64,
    /// Monotonic start, so expiry cannot be moved by a wall-clock change.
    started: Instant,
    ttl: Duration,
    max_attempts: u32,
    state: Mutex<HostState>,
    /// The warning about a device with another protocol version was given.
    warned_version: AtomicBool,
}

#[derive(Default)]
struct HostState {
    attempts: u32,
    outcome: Option<PairedPeer>,
    ended: Option<SessionEnd>,
}

impl std::fmt::Debug for HostSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the code: `PairingCode`'s own Debug redacts it, and this type
        // must not become the place it leaks into a log.
        f.debug_struct("HostSession")
            .field("display_name", &self.display_name)
            .field("ttl", &self.ttl)
            .field("max_attempts", &self.max_attempts)
            .field("ended", &self.ended())
            .finish_non_exhaustive()
    }
}

impl HostSession {
    /// Start a session: generate a fresh code and challenge nonce.
    pub fn new(keypair: IdentityKeyPair, config: HostConfig) -> Self {
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).expect("the operating system supplies random bytes");
        Self {
            keypair,
            display_name: sanitize_display_name(&config.display_name),
            code: PairingCode::generate(),
            nonce,
            created_at_secs: now_secs(),
            started: Instant::now(),
            ttl: config.ttl,
            max_attempts: config.max_attempts.max(1),
            state: Mutex::new(HostState::default()),
            warned_version: AtomicBool::new(false),
        }
    }

    /// The code to display out-of-band. Never sent on the wire.
    pub fn code(&self) -> PairingCode {
        self.code
    }

    /// This device's fingerprint, for the user to compare.
    pub fn local_fingerprint(&self) -> ShortFingerprint {
        ShortFingerprint::from_public_key(self.keypair.public().as_bytes())
    }

    /// The (sanitized) name this device announces.
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// This device's peer id.
    pub fn local_peer_id(&self) -> PeerId {
        PeerId::from_public_key_bytes(self.keypair.public().as_bytes())
    }

    /// This device's raw public key.
    pub fn local_public_key(&self) -> [u8; 32] {
        *self.keypair.public().as_bytes()
    }

    /// Session lifetime.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Time left before the session expires; zero once it has.
    pub fn time_remaining(&self) -> Duration {
        self.ttl.saturating_sub(self.started.elapsed())
    }

    /// The peer this session paired with, once it has.
    pub fn outcome(&self) -> Option<PairedPeer> {
        self.lock().outcome.clone()
    }

    /// How the session ended, or `None` while it is still live.
    pub fn ended(&self) -> Option<SessionEnd> {
        self.lock().ended
    }

    /// Failed code attempts so far.
    pub fn attempts(&self) -> u32 {
        self.lock().attempts
    }

    /// True once no further frames will be usefully processed.
    pub fn is_finished(&self) -> bool {
        self.ended().is_some() || self.expire_if_due()
    }

    /// End the session as expired, unless it has ended already. Returns how
    /// it ended.
    pub fn expire(&self) -> SessionEnd {
        *self.lock().ended.get_or_insert(SessionEnd::Expired)
    }

    /// Process one inbound frame and produce the frame to send back.
    ///
    /// `keys` are those the connection was authenticated with. A proof must
    /// name them, so one that was made for another connection does not count.
    ///
    /// Always returns a frame; refusals are [`PairingWire::Rejected`].
    pub fn handle(&self, keys: &ConnectionKeys, frame: &[u8]) -> Handled {
        let (wire, ended, refused) = match self.handle_inner(keys, frame) {
            Ok(wire) => {
                let paired = matches!(wire, PairingWire::Finalize(_));
                (wire, paired.then_some(SessionEnd::Paired), None)
            }
            Err(r) => {
                let wire = PairingWire::Rejected {
                    reason: r.reason,
                    version: r.version,
                };
                (wire, r.ended, Some(r.reason))
            }
        };
        let reply = wire.encode().unwrap_or_else(|_| {
            // Encoding a `Rejected` cannot overflow the cap; this is belt and
            // braces so the accept loop always has something to send.
            br#"{"msg":"rejected","reason":"malformed"}"#.to_vec()
        });
        Handled {
            reply,
            ended,
            refused,
        }
    }

    fn handle_inner(&self, keys: &ConnectionKeys, frame: &[u8]) -> Result<PairingWire, Refusal> {
        let mut state = self.lock();
        if state.ended.is_none() && self.started.elapsed() > self.ttl {
            state.ended = Some(SessionEnd::Expired);
        }
        if let Some(end) = state.ended {
            return Err(Refusal::from(match end {
                SessionEnd::Paired => RejectReason::AlreadyPaired,
                SessionEnd::Expired => RejectReason::Expired,
                SessionEnd::AttemptsExhausted => RejectReason::TooManyAttempts,
            }));
        }

        let wire = PairingWire::decode(frame).map_err(|_| RejectReason::Malformed)?;
        match wire {
            PairingWire::Hello { version } if version != PAIRING_PROTOCOL_VERSION => {
                self.warn_about_version(version);
                Err(Refusal {
                    version: Some(PAIRING_PROTOCOL_VERSION),
                    ..RejectReason::Malformed.into()
                })
            }
            PairingWire::Hello { .. } => Ok(PairingWire::Offer(self.offer())),
            PairingWire::Accept(accept) => match self.verify_accept(keys, &accept) {
                Ok((paired, finalize)) => {
                    state.outcome = Some(paired);
                    state.ended = Some(SessionEnd::Paired);
                    Ok(PairingWire::Finalize(finalize))
                }
                Err(reason) => {
                    state.attempts = state.attempts.saturating_add(1);
                    if state.attempts < self.max_attempts {
                        return Err(reason.into());
                    }
                    state.ended = Some(SessionEnd::AttemptsExhausted);
                    Err(Refusal {
                        ended: state.ended,
                        ..RejectReason::TooManyAttempts.into()
                    })
                }
            },
            // A dialer has no business sending any other frame here.
            _ => Err(RejectReason::Malformed.into()),
        }
    }

    /// Tell the user once: the other device cannot, and any device may send
    /// as many of these frames as it likes.
    fn warn_about_version(&self, theirs: u16) {
        if !self.warned_version.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                theirs,
                ours = PAIRING_PROTOCOL_VERSION,
                "ENTANGLE-E0707: a device with another version of Entanglement tried to pair; \
                 install the same version on both"
            );
        }
    }

    fn offer(&self) -> PairingOffer {
        PairingOffer {
            host_peer_id: self.local_peer_id(),
            host_pubkey_hex: hex::encode(self.keypair.public().as_bytes()),
            host_display_name: self.display_name.clone(),
            nonce: self.nonce,
            created_at_secs: self.created_at_secs,
        }
    }

    /// The whole security decision of the host side. The caller holds the
    /// session's lock and records the result.
    fn verify_accept(
        &self,
        keys: &ConnectionKeys,
        accept: &PairingAccept,
    ) -> Result<(PairedPeer, PairingFinalize), RejectReason> {
        // 1. The peer id must be the fingerprint of the claimed node key.
        let claimed = decode_key(&accept.responder_pubkey_hex).ok_or(RejectReason::BadCode)?;
        if accept.responder_peer_id != PeerId::from_public_key_bytes(&claimed) {
            return Err(RejectReason::BadCode);
        }

        // 2. The proof, made with that key: only a device that was shown the
        //    code can produce it, and only for this connection. This is the
        //    rate-limited, online-only code check. Strict, because the key
        //    comes with the signature: with a key of small order one signature
        //    would be valid for every code.
        let own_key = self.local_public_key();
        let their_key =
            IdentityPublicKey::from_bytes(&claimed).map_err(|_| RejectReason::BadCode)?;
        let sig = decode_signature(&accept.signature_hex).ok_or(RejectReason::BadCode)?;
        let payload = |signer| proof(signer, self.code, &self.nonce, keys, &own_key, &claimed);
        their_key
            .verify_strict(&payload(Signer::Dialer), &sig)
            .map_err(|_| RejectReason::BadCode)?;

        // 3. A device cannot be its own peer.
        if claimed == own_key {
            return Err(RejectReason::Malformed);
        }

        // 4. No token travels before both users agreed.
        if accept.capability_token_hex.is_some() {
            return Err(RejectReason::Malformed);
        }

        // 5. Proven. Counter-sign so the dialer can verify that *we* know the
        //    code too (mutual proof, mutual TOFU).
        let paired = PairedPeer {
            peer_id: accept.responder_peer_id,
            pubkey_hex: hex::encode(claimed),
            display_name: sanitize_display_name(&accept.responder_display_name),
            fingerprint: ShortFingerprint::from_public_key(&claimed),
        };
        let our_sig = self.keypair.sign(&payload(Signer::Host));
        let finalize = PairingFinalize {
            signature_hex: hex::encode(our_sig.as_bytes()),
            created_at_secs: now_secs(),
            capability_token_hex: None,
        };
        Ok((paired, finalize))
    }

    /// Mark the session expired if its TTL has elapsed. Returns whether it is
    /// expired (including from an earlier call).
    fn expire_if_due(&self) -> bool {
        if self.started.elapsed() <= self.ttl {
            return false;
        }
        let mut state = self.lock();
        if state.ended.is_none() {
            state.ended = Some(SessionEnd::Expired);
        }
        matches!(state.ended, Some(SessionEnd::Expired))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HostState> {
        // A panic inside a handler must not wedge the listener; the state is
        // plain data with no invariant a panic could have broken.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

// ── Dialer ───────────────────────────────────────────────────────────────────

/// The side that types the code: it builds the proof and checks the host's.
pub struct Dialer<'a> {
    keypair: &'a IdentityKeyPair,
    display_name: String,
    code: PairingCode,
}

impl std::fmt::Debug for Dialer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dialer")
            .field("display_name", &self.display_name)
            .finish_non_exhaustive()
    }
}

impl<'a> Dialer<'a> {
    /// Build a dialer for one attempt with one code.
    pub fn new(
        keypair: &'a IdentityKeyPair,
        display_name: impl Into<String>,
        code: PairingCode,
    ) -> Self {
        Self {
            keypair,
            display_name: sanitize_display_name(&display_name.into()),
            code,
        }
    }

    /// The opening frame.
    pub fn hello(&self) -> PairingWire {
        PairingWire::Hello {
            version: PAIRING_PROTOCOL_VERSION,
        }
    }

    /// This device's fingerprint, for the user to read out.
    pub fn local_fingerprint(&self) -> ShortFingerprint {
        ShortFingerprint::from_public_key(self.keypair.public().as_bytes())
    }

    /// Check who `offer` says the host is. Its [`Dialer::finish`] proves it.
    ///
    /// `expected` is the node key, if the user named the host by it. Without
    /// one, the comparison of the fingerprints decides who it is, as always.
    pub fn check_offer(
        &self,
        expected: Option<&[u8; 32]>,
        offer: &PairingOffer,
    ) -> Result<(), PairingNetError> {
        let claimed = Self::host_key(offer)?;
        if expected.is_some_and(|key| *key != claimed) {
            return Err(PairingNetError::Identity(
                "the device that answered has another identity key than the one that was dialled"
                    .into(),
            ));
        }
        if offer.host_peer_id != PeerId::from_public_key_bytes(&claimed) {
            return Err(PairingNetError::Identity(
                "host peer id is not the fingerprint of its public key".into(),
            ));
        }
        if claimed == *self.keypair.public().as_bytes() {
            return Err(PairingNetError::Protocol(
                "that is this device itself; enter the code on the other one".into(),
            ));
        }
        Ok(())
    }

    fn host_key(offer: &PairingOffer) -> Result<[u8; 32], PairingNetError> {
        decode_key(&offer.host_pubkey_hex).ok_or_else(|| {
            PairingNetError::Identity("host public key is not 32 hex-encoded bytes".into())
        })
    }

    fn proof(
        &self,
        signer: Signer,
        keys: &ConnectionKeys,
        host: &[u8; 32],
        offer: &PairingOffer,
    ) -> Vec<u8> {
        let own = self.keypair.public();
        proof(signer, self.code, &offer.nonce, keys, host, own.as_bytes())
    }

    /// Build the proof-of-code frame for `offer`, which came over the
    /// connection with `keys`. Call it only for an offer
    /// [`Dialer::check_offer`] accepted.
    pub fn accept_for(
        &self,
        keys: &ConnectionKeys,
        offer: &PairingOffer,
    ) -> Result<PairingAccept, PairingNetError> {
        let host = Self::host_key(offer)?;
        let sig = self
            .keypair
            .sign(&self.proof(Signer::Dialer, keys, &host, offer));
        Ok(PairingAccept {
            responder_peer_id: PeerId::from_public_key_bytes(self.keypair.public().as_bytes()),
            responder_pubkey_hex: hex::encode(self.keypair.public().as_bytes()),
            responder_display_name: self.display_name.clone(),
            signature_hex: hex::encode(sig.as_bytes()),
            created_at_secs: now_secs(),
            capability_token_hex: None,
        })
    }

    /// Verify the host's counter-signature and produce the peer record.
    ///
    /// Failure here means the host could not prove it knows the code that was
    /// typed: either the code is wrong or the device is not the one that
    /// displayed it.
    pub fn finish(
        &self,
        keys: &ConnectionKeys,
        offer: &PairingOffer,
        finalize: &PairingFinalize,
    ) -> Result<PairedPeer, PairingNetError> {
        self.check_offer(None, offer)?;
        let host = Self::host_key(offer)?;
        let host_key = IdentityPublicKey::from_bytes(&host)
            .map_err(|e| PairingNetError::Identity(format!("host key: {e}")))?;
        let sig = decode_signature(&finalize.signature_hex)
            .ok_or_else(|| PairingNetError::Protocol("malformed host signature".into()))?;
        // Strict, because the key comes from the same device as the signature.
        host_key
            .verify_strict(&self.proof(Signer::Host, keys, &host, offer), &sig)
            .map_err(|_| PairingNetError::VerifyFailed)?;

        if finalize.capability_token_hex.is_some() {
            return Err(PairingNetError::Protocol(
                "the other device sent a capability token before both users agreed".into(),
            ));
        }
        Ok(PairedPeer {
            peer_id: offer.host_peer_id,
            pubkey_hex: hex::encode(host),
            display_name: sanitize_display_name(&offer.host_display_name),
            fingerprint: ShortFingerprint::from_public_key(&host),
        })
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Strip control characters and bound the length of a name supplied by the far
/// side. It is printed to a terminal and written into `peers.toml`, so it is
/// treated exactly like the mDNS TXT labels: untrusted.
pub fn sanitize_display_name(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_DISPLAY_NAME_LEN));
    for c in input.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > MAX_DISPLAY_NAME_LEN {
            break;
        }
        out.push(c);
    }
    out
}

pub(crate) fn decode_key(hex_str: &str) -> Option<[u8; 32]> {
    if hex_str.len() != 64 {
        return None;
    }
    hex::decode(hex_str).ok()?.try_into().ok()
}

fn decode_signature(hex_str: &str) -> Option<Signature> {
    if hex_str.len() != 128 {
        return None;
    }
    let bytes: [u8; 64] = hex::decode(hex_str).ok()?.try_into().ok()?;
    Signature::from_bytes(&bytes).ok()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn host(ttl: Duration, max_attempts: u32) -> HostSession {
        HostSession::new(
            IdentityKeyPair::generate(),
            HostConfig {
                display_name: "studio".into(),
                ttl,
                max_attempts,
            },
        )
    }

    /// The keys of a connection between endpoints that have the node keys.
    fn keys(host: &HostSession, dialer: &IdentityKeyPair) -> ConnectionKeys {
        ConnectionKeys {
            host: host.local_public_key(),
            dialer: *dialer.public().as_bytes(),
        }
    }

    fn random_key() -> [u8; 32] {
        *IdentityKeyPair::generate().public().as_bytes()
    }

    /// Drive one full exchange in-process and return both sides' records.
    fn exchange(
        host: &HostSession,
        dialer_kp: &IdentityKeyPair,
        code: PairingCode,
    ) -> Result<PairedPeer, PairingNetError> {
        let keys = keys(host, dialer_kp);
        exchange_over(host, &keys, dialer_kp, &keys, code)
    }

    /// The same with the connection as each side sees it.
    fn exchange_over(
        host: &HostSession,
        host_sees: &ConnectionKeys,
        dialer_kp: &IdentityKeyPair,
        dialer_sees: &ConnectionKeys,
        code: PairingCode,
    ) -> Result<PairedPeer, PairingNetError> {
        let dialer = Dialer::new(dialer_kp, "laptop", code);
        let reply = host.handle(host_sees, &dialer.hello().encode().unwrap());
        let offer = match PairingWire::decode(&reply.reply)? {
            PairingWire::Offer(o) => o,
            PairingWire::Rejected { reason, .. } => return Err(PairingNetError::Rejected(reason)),
            other => return Err(PairingNetError::Protocol(format!("{other:?}"))),
        };
        dialer.check_offer(None, &offer)?;

        let accept = PairingWire::Accept(dialer.accept_for(dialer_sees, &offer)?);
        let reply = host.handle(host_sees, &accept.encode().unwrap());
        let finalize = match PairingWire::decode(&reply.reply)? {
            PairingWire::Finalize(f) => f,
            PairingWire::Rejected { reason, .. } => return Err(PairingNetError::Rejected(reason)),
            other => return Err(PairingNetError::Protocol(format!("{other:?}"))),
        };
        dialer.finish(dialer_sees, &offer, &finalize)
    }

    fn other_code(than: PairingCode) -> PairingCode {
        loop {
            let c = PairingCode::generate();
            if c != than {
                return c;
            }
        }
    }

    /// Both proofs of a session sign the host's nonce, so a proof counts in
    /// one session only.
    #[test]
    fn every_host_session_offers_its_own_nonce() {
        let kp = IdentityKeyPair::generate();
        let nonce = || {
            let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
            let hello = Dialer::new(&kp, "laptop", h.code()).hello();
            let reply = h.handle(&keys(&h, &kp), &hello.encode().unwrap()).reply;
            match PairingWire::decode(&reply).unwrap() {
                PairingWire::Offer(o) => o.nonce,
                other => panic!("expected an offer, got {other:?}"),
            }
        };
        let (a, b) = (nonce(), nonce());
        assert_ne!(a, b);
        assert!(a != [0; 32] && b != [0; 32]);
    }

    #[test]
    fn correct_code_pairs_both_sides_mutually() {
        let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
        let dialer_kp = IdentityKeyPair::generate();

        let dialer_view = exchange(&h, &dialer_kp, h.code()).expect("correct code must pair");
        let host_view = h.outcome().expect("host must record the peer");

        // Each side stored the *other* device.
        assert_eq!(dialer_view.peer_id, h.local_peer_id());
        assert_eq!(
            host_view.peer_id,
            PeerId::from_public_key_bytes(dialer_kp.public().as_bytes())
        );
        // …and the fingerprints they will show the user agree with what the
        // other device shows for itself.
        assert_eq!(dialer_view.fingerprint, h.local_fingerprint());
        assert_eq!(
            host_view.fingerprint,
            ShortFingerprint::from_public_key(dialer_kp.public().as_bytes())
        );
        assert_eq!(h.ended(), Some(SessionEnd::Paired));
    }

    #[test]
    fn wrong_code_is_refused_by_the_host() {
        let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
        let err = exchange(&h, &IdentityKeyPair::generate(), other_code(h.code()))
            .expect_err("wrong code must not pair");
        assert!(matches!(
            err,
            PairingNetError::Rejected(RejectReason::BadCode)
        ));
        assert!(h.outcome().is_none(), "nothing may be recorded");
        assert_eq!(h.attempts(), 1);
        assert_eq!(h.ended(), None, "one wrong guess must not end the session");
    }

    #[test]
    fn attempts_are_capped_and_the_session_dies() {
        let h = host(DEFAULT_SESSION_TTL, 3);
        let wrong = other_code(h.code());
        for _ in 0..2 {
            assert!(exchange(&h, &IdentityKeyPair::generate(), wrong).is_err());
        }
        assert_eq!(h.ended(), None);

        let err = exchange(&h, &IdentityKeyPair::generate(), wrong).unwrap_err();
        assert!(matches!(
            err,
            PairingNetError::Rejected(RejectReason::TooManyAttempts)
        ));
        assert_eq!(h.ended(), Some(SessionEnd::AttemptsExhausted));

        // And the door stays shut even for the right code.
        let err = exchange(&h, &IdentityKeyPair::generate(), h.code()).unwrap_err();
        assert!(matches!(
            err,
            PairingNetError::Rejected(RejectReason::TooManyAttempts)
        ));
        assert!(h.outcome().is_none());
    }

    #[test]
    fn expired_session_refuses_even_the_correct_code() {
        let h = host(Duration::from_millis(30), DEFAULT_MAX_ATTEMPTS);
        std::thread::sleep(Duration::from_millis(60));
        let err = exchange(&h, &IdentityKeyPair::generate(), h.code()).unwrap_err();
        assert!(matches!(
            err,
            PairingNetError::Rejected(RejectReason::Expired)
        ));
        assert_eq!(h.ended(), Some(SessionEnd::Expired));
        assert!(h.outcome().is_none());
    }

    #[test]
    fn code_is_single_use() {
        let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
        exchange(&h, &IdentityKeyPair::generate(), h.code()).expect("first pairing succeeds");
        let err = exchange(&h, &IdentityKeyPair::generate(), h.code())
            .expect_err("a used session must not pair twice");
        assert!(matches!(
            err,
            PairingNetError::Rejected(RejectReason::AlreadyPaired)
        ));
    }

    /// Endpoints with temporary keys pair the node keys.
    #[test]
    fn connection_keys_other_than_the_node_keys_pair_the_node_keys() {
        let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
        let laptop = IdentityKeyPair::generate();
        let keys = ConnectionKeys {
            host: random_key(),
            dialer: random_key(),
        };
        let seen = exchange_over(&h, &keys, &laptop, &keys, h.code()).expect("paired");
        assert_eq!(seen.peer_id, h.local_peer_id());
        assert_eq!(seen.fingerprint, h.local_fingerprint());
        let stored = h.outcome().unwrap();
        assert_eq!(
            stored.pubkey_hex,
            hex::encode(laptop.public().as_bytes()),
            "the node key, not that of the connection"
        );
    }

    /// Somebody who passes the messages of two honest devices on has a
    /// connection of its own to each. Neither device accepts the other's
    /// proof then, whichever end differs.
    #[test]
    fn a_proof_made_for_another_connection_is_refused() {
        let laptop = IdentityKeyPair::generate();
        for end in ["host", "dialer", "both"] {
            let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
            let host_sees = ConnectionKeys {
                host: random_key(),
                dialer: random_key(),
            };
            let mut dialer_sees = host_sees;
            if end != "dialer" {
                dialer_sees.host = random_key();
            }
            if end != "host" {
                dialer_sees.dialer = random_key();
            }
            let err = exchange_over(&h, &host_sees, &laptop, &dialer_sees, h.code())
                .expect_err("not the same connection");
            assert!(
                matches!(err, PairingNetError::Rejected(RejectReason::BadCode)),
                "{end}: {err}"
            );
            assert!(h.outcome().is_none(), "{end}");
        }
    }

    /// The dialer checks the same things: a proof of the host for another
    /// connection, another nonce, another dialer, or the dialer's own
    /// signature sent back.
    #[test]
    fn the_dialer_refuses_a_host_proof_that_is_not_for_it() {
        let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
        let laptop = IdentityKeyPair::generate();
        let dialer = Dialer::new(&laptop, "laptop", h.code());
        let keys = keys(&h, &laptop);
        let offer = h.offer();
        let (own, theirs) = (h.local_public_key(), *laptop.public().as_bytes());
        let signed = |payload: Vec<u8>| PairingFinalize {
            signature_hex: hex::encode(h.keypair.sign(&payload).as_bytes()),
            created_at_secs: 0,
            capability_token_hex: None,
        };
        let good = proof(Signer::Host, h.code(), &h.nonce, &keys, &own, &theirs);
        assert!(dialer.finish(&keys, &offer, &signed(good)).is_ok());

        let elsewhere = ConnectionKeys {
            host: random_key(),
            ..keys
        };
        let bad = [
            proof(Signer::Dialer, h.code(), &h.nonce, &keys, &own, &theirs),
            proof(Signer::Host, h.code(), &[7; 32], &keys, &own, &theirs),
            proof(Signer::Host, h.code(), &h.nonce, &elsewhere, &own, &theirs),
            proof(Signer::Host, h.code(), &h.nonce, &keys, &own, &random_key()),
            proof(
                Signer::Host,
                other_code(h.code()),
                &h.nonce,
                &keys,
                &own,
                &theirs,
            ),
        ];
        for (i, payload) in bad.into_iter().enumerate() {
            let refused = dialer.finish(&keys, &offer, &signed(payload)).unwrap_err();
            assert!(
                matches!(refused, PairingNetError::VerifyFailed),
                "{i}: {refused}"
            );
        }
        let mut echoed = signed(Vec::new());
        echoed.signature_hex = dialer.accept_for(&keys, &offer).unwrap().signature_hex;
        assert!(dialer.finish(&keys, &offer, &echoed).is_err());
    }

    /// Under a public key of small order one signature is valid for every
    /// message, so also for every code. Neither side takes such a key.
    #[test]
    fn a_node_key_of_small_order_proves_nothing() {
        let mut neutral = [0u8; 32];
        neutral[0] = 1;
        // R = the neutral element, s = 0.
        let forged = format!("{}{}", hex::encode(neutral), "00".repeat(32));

        let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
        let laptop = IdentityKeyPair::generate();
        let dialer = Dialer::new(&laptop, "laptop", h.code());
        let keys = keys(&h, &laptop);
        let mut accept = dialer.accept_for(&keys, &h.offer()).unwrap();
        accept.responder_pubkey_hex = hex::encode(neutral);
        accept.responder_peer_id = PeerId::from_public_key_bytes(&neutral);
        accept.signature_hex = forged.clone();
        let handled = h.handle(&keys, &PairingWire::Accept(accept).encode().unwrap());
        assert_eq!(handled.refused, Some(RejectReason::BadCode));
        assert_eq!(h.attempts(), 1);

        let mut offer = h.offer();
        offer.host_pubkey_hex = hex::encode(neutral);
        offer.host_peer_id = PeerId::from_public_key_bytes(&neutral);
        let finalize = PairingFinalize {
            signature_hex: forged,
            created_at_secs: 0,
            capability_token_hex: None,
        };
        assert!(matches!(
            dialer.finish(&keys, &offer, &finalize),
            Err(PairingNetError::VerifyFailed)
        ));
    }

    /// Who the host says it is: the expected node, with an id that fits its
    /// key, and not the dialer.
    #[test]
    fn dialer_rejects_an_offer_of_another_identity() {
        let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
        let kp = IdentityKeyPair::generate();
        let dialer = Dialer::new(&kp, "laptop", h.code());
        let offer = h.offer();
        dialer.check_offer(None, &offer).unwrap();
        dialer
            .check_offer(Some(&h.local_public_key()), &offer)
            .unwrap();
        assert!(matches!(
            dialer.check_offer(Some(&random_key()), &offer),
            Err(PairingNetError::Identity(_))
        ));
        let mut wrong_id = offer.clone();
        wrong_id.host_peer_id = PeerId::from_public_key_bytes(&random_key());
        assert!(matches!(
            dialer.check_offer(None, &wrong_id),
            Err(PairingNetError::Identity(_))
        ));
        let itself = Dialer::new(&h.keypair, "studio", h.code());
        assert!(itself.check_offer(None, &offer).is_err());
        let keys = keys(&h, &h.keypair);
        let accept = itself.accept_for(&keys, &offer).unwrap();
        let handled = h.handle(&keys, &PairingWire::Accept(accept).encode().unwrap());
        assert_eq!(handled.refused, Some(RejectReason::Malformed));
        assert!(h.outcome().is_none());
    }

    /// The reason the commitment is not on the wire: an unauthenticated caller
    /// must not be able to take anything code-derived away from a `Hello`.
    #[test]
    fn offer_carries_nothing_derived_from_the_code() {
        let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
        let reply = h.handle(
            &keys(&h, &IdentityKeyPair::generate()),
            &PairingWire::Hello {
                version: PAIRING_PROTOCOL_VERSION,
            }
            .encode()
            .unwrap(),
        );
        let json: serde_json::Value = serde_json::from_slice(&reply.reply).unwrap();
        let obj = json.as_object().expect("offer is a JSON object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "created_at_secs",
                "host_display_name",
                "host_peer_id",
                "host_pubkey_hex",
                "msg",
                "nonce"
            ],
            "an offer must expose only public identity + a nonce — adding any \
             code-derived field here makes the 6-digit code brute-forceable \
             offline by anyone who can dial this listener"
        );

        // Belt and braces: the digits themselves never appear either.
        let text = String::from_utf8_lossy(&reply.reply);
        assert!(!text.contains(&h.code().as_u32().to_string()));
    }

    #[test]
    fn oversize_and_malformed_frames_are_refused_not_parsed() {
        let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
        let any = keys(&h, &IdentityKeyPair::generate());
        let huge = vec![b'x'; MAX_PAIRING_FRAME_BYTES + 1];
        assert!(PairingWire::decode(&huge).is_err());
        let reply = h.handle(&any, &huge);
        assert!(matches!(
            PairingWire::decode(&reply.reply).unwrap(),
            PairingWire::Rejected {
                reason: RejectReason::Malformed,
                ..
            }
        ));

        let reply = h.handle(&any, b"{not json");
        assert!(matches!(
            PairingWire::decode(&reply.reply).unwrap(),
            PairingWire::Rejected {
                reason: RejectReason::Malformed,
                ..
            }
        ));
        assert_eq!(h.attempts(), 0, "malformed frames are not code guesses");
    }

    #[test]
    fn wrong_protocol_version_is_refused() {
        let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
        let any = keys(&h, &IdentityKeyPair::generate());
        let frame = PairingWire::Hello {
            version: PAIRING_PROTOCOL_VERSION + 1,
        }
        .encode()
        .unwrap();
        assert!(matches!(
            PairingWire::decode(&h.handle(&any, &frame).reply).unwrap(),
            PairingWire::Rejected {
                reason: RejectReason::Malformed,
                ..
            }
        ));
    }

    #[test]
    fn display_names_from_the_wire_are_sanitized() {
        assert_eq!(sanitize_display_name("lap\u{1b}[31mtop\n"), "lap[31mtop");
        assert!(sanitize_display_name(&"x".repeat(1000)).len() <= MAX_DISPLAY_NAME_LEN);
        assert!(sanitize_display_name(&"é".repeat(1000)).len() <= MAX_DISPLAY_NAME_LEN);

        let h = HostSession::new(
            IdentityKeyPair::generate(),
            HostConfig::new("host\u{0}name"),
        );
        assert_eq!(h.offer().host_display_name, "hostname");
    }

    #[test]
    fn debug_never_leaks_the_code() {
        let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
        let text = format!("{h:?}");
        assert!(!text.contains(&h.code().as_u32().to_string()));
    }

    /// Frames that arrive at the same time, each a wrong guess: the session
    /// still ends at the limit, and every guess up to it was counted.
    #[test]
    fn parallel_wrong_codes_cannot_pass_the_attempt_limit() {
        const LIMIT: u32 = 5;
        for _ in 0..20 {
            let h = host(DEFAULT_SESSION_TTL, LIMIT);
            let wrong = other_code(h.code());
            let offer = h.offer();
            let start = std::sync::Barrier::new(16);
            let refusals: Vec<Handled> = std::thread::scope(|scope| {
                let guesses: Vec<_> = (0..16)
                    .map(|_| {
                        scope.spawn(|| {
                            let kp = IdentityKeyPair::generate();
                            let keys = keys(&h, &kp);
                            let accept = Dialer::new(&kp, "x", wrong).accept_for(&keys, &offer);
                            let accept = accept.unwrap();
                            let frame = PairingWire::Accept(accept).encode().unwrap();
                            start.wait();
                            h.handle(&keys, &frame)
                        })
                    })
                    .collect();
                guesses.into_iter().map(|g| g.join().unwrap()).collect()
            });
            assert_eq!(h.attempts(), LIMIT);
            let count = |r: RejectReason| refusals.iter().filter(|h| h.refused == Some(r)).count();
            assert_eq!(count(RejectReason::BadCode), LIMIT as usize - 1);
            assert_eq!(count(RejectReason::TooManyAttempts), 16 - 4);
            // One connection reports the end.
            assert_eq!(refusals.iter().filter(|h| h.ended.is_some()).count(), 1);
        }
    }

    /// Tokens belong after the decisions of both users.
    #[test]
    fn a_token_in_the_exchange_is_refused_on_both_sides() {
        let h = host(DEFAULT_SESSION_TTL, DEFAULT_MAX_ATTEMPTS);
        let kp = IdentityKeyPair::generate();
        let keys = keys(&h, &kp);
        let dialer = Dialer::new(&kp, "laptop", h.code());
        let offer = h.offer();

        let mut accept = dialer.accept_for(&keys, &offer).unwrap();
        assert!(accept.capability_token_hex.is_none());
        accept.capability_token_hex = Some("00".into());
        let early = PairingWire::Accept(accept).encode().unwrap();
        let handled = h.handle(&keys, &early);
        assert_eq!(handled.refused, Some(RejectReason::Malformed));
        assert!(h.outcome().is_none());

        let good = PairingWire::Accept(dialer.accept_for(&keys, &offer).unwrap())
            .encode()
            .unwrap();
        let reply = PairingWire::decode(&h.handle(&keys, &good).reply).unwrap();
        let PairingWire::Finalize(mut finalize) = reply else {
            panic!("expected a finalize, got {reply:?}");
        };
        assert!(finalize.capability_token_hex.is_none());
        finalize.capability_token_hex = Some("00".into());
        assert!(dialer.finish(&keys, &offer, &finalize).is_err());
    }

    /// A reason this version does not know reads as `failed`.
    #[test]
    fn an_unknown_abort_reason_is_a_failure() {
        let wire = PairingWire::decode(br#"{"msg":"abort","reason":"bored"}"#).unwrap();
        let expected = AbortReason::Failed;
        assert!(matches!(wire, PairingWire::Abort { reason } if reason == expected));
    }
}
