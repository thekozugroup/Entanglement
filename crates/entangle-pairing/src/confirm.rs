//! What happens after both devices proved that they know the code: the two
//! users decide, and only then capability tokens are made, sent and stored.
//!
//! ```text
//!   PendingPairing::confirm      Decision  <──>  Decision      (else E0708, E0709, E0710)
//!   caller: mint a token and record its revocation ids
//!   AcceptedPairing::exchange    Grant     <──>  Grant
//!   AcceptedPairing::before_store                (dialer: waits for the host's Stored)
//!   caller: store the other device
//!   AcceptedPairing::finish      Stored    ───>  Stored        (host first, then dialer)
//! ```
//!
//! The host stores first. If it cannot, neither device keeps the other. If
//! the dialer cannot, the host has stored it already and is told so
//! ([`ConfirmError::NotConfirmed`]).
//!
//! All frames use one stream of the connection on which the code was proved,
//! so both ends are the devices whose fingerprints the users compared: the
//! proofs name the keys of the connection ([`crate::net`]). Each
//! frame may come once and in its place; anything else ends the pairing.
//!
//! **Who closes.** Closing a QUIC connection discards what the other end has
//! not read yet. The side that sends the last frame therefore waits (for at
//! most [`CLOSE_GRACE`]) until the side that reads it closes. The caller must
//! shut the endpoint down only after the pairing ended.

use std::future::Future;
use std::time::Duration;

use entangle_mesh_iroh::{parse_node_addr, FramedSend, FramedStream, HostAddr, MeshConn};
use entangle_types::peer_id::PeerId;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::errors::shown;
use crate::grant;
use crate::net::{decode_key, AbortReason, PairingWire, NOT_UNDERSTOOD, PAIRING_PROTOCOL_VERSION};
use crate::PairedPeer;

/// How long both users together have for the answer to "do the fingerprints
/// match".
pub const CONFIRM_TIMEOUT: Duration = Duration::from_secs(300);

/// How long the other device may take for each step after both agreed.
pub const GRANT_TIMEOUT: Duration = Duration::from_secs(20);

/// How long the sender of a last frame waits for the other device to have
/// read it.
pub const CLOSE_GRACE: Duration = Duration::from_secs(2);

/// Longest address accepted from the other device, in bytes.
const MAX_ADDRESS_LEN: usize = 512;

/// Why a pairing ended after both devices had proved that they know the code.
#[derive(Debug, thiserror::Error)]
pub enum ConfirmError {
    /// `ENTANGLE-E0707` — the two devices speak different versions of the
    /// pairing protocol. Nothing was sent or stored.
    #[error(
        "ENTANGLE-E0707: the other device speaks another version of the pairing protocol ({}; \
         this device speaks {PAIRING_PROTOCOL_VERSION}). Nothing was stored. Install the same \
         version of Entanglement on both and pair again",
        theirs.map_or_else(|| "an older one".to_owned(), |v| v.to_string())
    )]
    Version {
        /// The version the other device named.
        theirs: Option<u16>,
    },
    /// `ENTANGLE-E0708` — the user of the other device said no.
    #[error("ENTANGLE-E0708: '{0}' rejected the pairing. Nothing was stored")]
    Rejected(String),
    /// `ENTANGLE-E0709` — not both users answered in time.
    #[error(
        "ENTANGLE-E0709: the pairing was not confirmed on both devices within {}s. Nothing was \
         stored; run `entangle pair` again",
        CONFIRM_TIMEOUT.as_secs()
    )]
    TimedOut,
    /// `ENTANGLE-E0710` — the other device went away, gave up, or sent
    /// something that does not belong there.
    #[error(
        "ENTANGLE-E0710: the pairing was not finished: {}. This device stored nothing; run \
         `entangle pair` again",
        shown(.0)
    )]
    Lost(String),
    /// `ENTANGLE-E0711` — this device could not write its trust files.
    #[error(
        "ENTANGLE-E0711: this device could not store the pairing: {0}. The other device was not \
         added, and no token of this device is valid there"
    )]
    NotStored(String),
    /// `ENTANGLE-E0712` — this device stored the other one, which did not
    /// confirm that it stored this one.
    #[error(
        "ENTANGLE-E0712: this device stored '{name}', but '{name}' did not confirm that it \
         stored this device. Pair the two again: until then each may refuse the requests of the \
         other, also if they were paired before and `entangle peers list` shows them on both. \
         To give up instead, run `entangle peers remove {peer}` here"
    )]
    NotConfirmed {
        /// The other device's name.
        name: String,
        /// Its peer id, in hex.
        peer: String,
    },
    /// The user of this device said no. The caller knows why and reports it.
    #[error("the pairing was rejected on this device")]
    DeclinedHere,
    /// The user of this device stopped the command.
    #[error("stopped. Nothing was stored; the other device was told")]
    CancelledHere,
}

/// Which side of the connection this device is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// It showed the code.
    Host,
    /// It entered the code.
    Dialer,
}

/// The connection and its stream. Dropping it closes both.
struct Link {
    conn: MeshConn,
    send: FramedSend,
    /// Filled by a task of `reader`, because a read that is dropped halfway
    /// loses the bytes it had.
    frames: mpsc::Receiver<Result<PairingWire, String>>,
    _reader: JoinSet<()>,
    role: Role,
    peer: PairedPeer,
    own_id: PeerId,
}

impl Link {
    fn new(
        conn: MeshConn,
        stream: FramedStream,
        role: Role,
        peer: PairedPeer,
        own_id: PeerId,
    ) -> Self {
        let (send, mut recv) = stream.split();
        let (tx, frames) = mpsc::channel(2);
        let mut reader = JoinSet::new();
        reader.spawn(async move {
            loop {
                let next = match recv.recv().await {
                    Ok(Some(frame)) => {
                        PairingWire::decode(&frame).map_err(|_| NOT_UNDERSTOOD.into())
                    }
                    Ok(None) => Err("the other device ended the exchange".to_owned()),
                    Err(e) => Err(format!("the connection was lost ({e})")),
                };
                let last = next.is_err();
                if tx.send(next).await.is_err() || last {
                    return;
                }
            }
        });
        Self {
            conn,
            send,
            frames,
            _reader: reader,
            role,
            peer,
            own_id,
        }
    }

    /// The next frame. An `Abort`, a lost connection and an unreadable frame
    /// are errors, after which nothing more is read: the connection is closed,
    /// so that the other device does not wait for this one.
    async fn next(&mut self) -> Result<PairingWire, ConfirmError> {
        let lost = |why: &str| ConfirmError::Lost(why.to_owned());
        let error = match self.frames.recv().await {
            Some(Ok(PairingWire::Abort { reason })) => match reason {
                AbortReason::TimedOut => ConfirmError::TimedOut,
                AbortReason::Cancelled => lost("it was stopped on the other device"),
                AbortReason::Failed => lost("the other device gave up"),
            },
            Some(Ok(wire)) => return Ok(wire),
            Some(Err(why)) => ConfirmError::Lost(why),
            None => lost("the connection was closed"),
        };
        self.conn.close();
        Err(error)
    }

    async fn next_within(&mut self, limit: Duration) -> Result<PairingWire, ConfirmError> {
        match tokio::time::timeout(limit, self.next()).await {
            Ok(next) => next,
            Err(_) => Err(ConfirmError::Lost(format!(
                "the other device did not answer within {}s",
                limit.as_secs()
            ))),
        }
    }

    async fn send(&mut self, wire: &PairingWire) -> Result<(), ConfirmError> {
        let lost = |e: String| ConfirmError::Lost(format!("the connection was lost ({e})"));
        let frame = wire.encode().map_err(|e| lost(e.to_string()))?;
        match tokio::time::timeout(GRANT_TIMEOUT, self.send.send(&frame)).await {
            Ok(sent) => sent.map_err(|e| lost(e.to_string())),
            Err(_) => Err(lost("the other device takes no data".into())),
        }
    }

    /// Send the last frame of the exchange, and close once it was read.
    async fn send_last(mut self, wire: &PairingWire) {
        let deliver = async {
            if self.send(wire).await.is_ok() && self.send.finish().await.is_ok() {
                self.conn.close_when_peer_done(CLOSE_GRACE).await;
            }
        };
        // The frame may not fit into the window of a peer that reads nothing.
        let _ = tokio::time::timeout(2 * CLOSE_GRACE, deliver).await;
        self.conn.close();
    }

    async fn abort(self, reason: AbortReason) {
        self.send_last(&PairingWire::Abort { reason }).await;
    }
}

fn unexpected(wire: &PairingWire, wanted: &str) -> ConfirmError {
    ConfirmError::Lost(format!(
        "the other device sent '{}' where {wanted} belongs",
        wire.name()
    ))
}

/// Two devices that proved to each other that they know the code. Nothing is
/// stored or granted yet: the two users decide next.
///
/// Dropping it closes the connection, which the other device reports as an
/// unfinished pairing.
pub struct PendingPairing(Link);

impl std::fmt::Debug for PendingPairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PendingPairing").field(&self.0.peer).finish()
    }
}

impl PendingPairing {
    pub(crate) fn host(
        conn: MeshConn,
        stream: FramedStream,
        peer: PairedPeer,
        own_id: PeerId,
    ) -> Self {
        Self(Link::new(conn, stream, Role::Host, peer, own_id))
    }

    /// Opens the stream and tells the host that its proof was valid.
    pub(crate) async fn dialer(
        conn: MeshConn,
        peer: PairedPeer,
        own_id: PeerId,
    ) -> Result<Self, ConfirmError> {
        let stream = conn
            .open_stream()
            .await
            .map_err(|e| ConfirmError::Lost(e.to_string()))?;
        let mut link = Link::new(conn, stream, Role::Dialer, peer, own_id);
        link.send(&PairingWire::Verified).await?;
        Ok(Self(link))
    }

    /// The other device, as its proof authenticated it.
    pub fn peer(&self) -> &PairedPeer {
        &self.0.peer
    }

    /// Exchange the decisions of the two users.
    ///
    /// `local` resolves to the answer given on this device. A no from the
    /// other device ends this at once, also while `local` is still open.
    /// `cancel` resolves when the user stops the command. Without two
    /// answers after `limit` both devices report [`ConfirmError::TimedOut`].
    ///
    /// # Errors
    /// In every case the other device was told, as far as it can be reached.
    pub async fn confirm(
        self,
        local: impl Future<Output = bool>,
        cancel: impl Future<Output = ()>,
        limit: Duration,
    ) -> Result<AcceptedPairing, ConfirmError> {
        enum Event {
            Theirs(Result<PairingWire, ConfirmError>),
            Ours(bool),
            Cancelled,
            Late,
        }
        let mut link = self.0;
        let deadline = Instant::now() + limit;
        tokio::pin!(local, cancel);
        let (mut ours, mut theirs) = (false, false);
        while !(ours && theirs) {
            let event = tokio::select! {
                biased;
                frame = link.next() => Event::Theirs(frame),
                () = &mut cancel => Event::Cancelled,
                yes = &mut local, if !ours => Event::Ours(yes),
                () = tokio::time::sleep_until(deadline) => Event::Late,
            };
            match event {
                Event::Theirs(Ok(PairingWire::Decision { accept: true })) if !theirs => {
                    theirs = true;
                }
                Event::Theirs(Ok(PairingWire::Decision { accept: false })) if !theirs => {
                    link.conn.close();
                    return Err(ConfirmError::Rejected(link.peer.display_name.clone()));
                }
                Event::Theirs(Ok(other)) => {
                    let error = unexpected(&other, "the answer of its user");
                    link.abort(AbortReason::Failed).await;
                    return Err(error);
                }
                Event::Theirs(Err(e)) => return Err(e),
                Event::Ours(true) => {
                    ours = true;
                    // If this fails, the next read says why: the other
                    // device may have answered no and left.
                    let _ = link.send(&PairingWire::Decision { accept: true }).await;
                }
                Event::Ours(false) => {
                    let no = PairingWire::Decision { accept: false };
                    link.send_last(&no).await;
                    return Err(ConfirmError::DeclinedHere);
                }
                Event::Cancelled => {
                    link.abort(AbortReason::Cancelled).await;
                    return Err(ConfirmError::CancelledHere);
                }
                Event::Late => {
                    link.abort(AbortReason::TimedOut).await;
                    return Err(ConfirmError::TimedOut);
                }
            }
        }
        Ok(AcceptedPairing(link))
    }

    /// Tell the other device that this one gives up. Best effort.
    pub async fn give_up(self, reason: AbortReason) {
        self.0.abort(reason).await;
    }
}

/// What the other device sent after both users agreed.
#[derive(Clone, PartialEq, Eq)]
pub struct Granted {
    /// Its `mesh.peer` token for this device, checked by [`grant::check`].
    pub token: Vec<u8>,
    /// Where it can be reached later: a long address of its key that names a
    /// relay. The other device chose it, so the caller decides whether that
    /// relay may be used.
    pub address: Option<String>,
}

impl std::fmt::Debug for Granted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token is a credential: never print it.
        f.debug_struct("Granted")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

/// A pairing both users agreed to. See the module docs for the order of the
/// calls. After an error, call [`AcceptedPairing::give_up`].
pub struct AcceptedPairing(Link);

impl std::fmt::Debug for AcceptedPairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("AcceptedPairing")
            .field(&self.0.peer)
            .finish()
    }
}

impl AcceptedPairing {
    /// The other device.
    pub fn peer(&self) -> &PairedPeer {
        &self.0.peer
    }

    /// Send `token`, this device's `mesh.peer` token for the other one, and
    /// return the other device's. Its revocation ids must be recorded before
    /// this is called. `address` is where this device can be reached later.
    pub async fn exchange(
        &mut self,
        token: &[u8],
        address: Option<String>,
    ) -> Result<Granted, ConfirmError> {
        let link = &mut self.0;
        let sent = link
            .send(&PairingWire::Grant {
                capability_token_hex: hex::encode(token),
                address,
            })
            .await;
        // Read even if that failed: the other device may have said why.
        let answer = link.next_within(GRANT_TIMEOUT).await?;
        sent?;
        let (token, address) = match answer {
            PairingWire::Grant {
                capability_token_hex,
                address,
            } => (capability_token_hex, address),
            other => return Err(unexpected(&other, "its token")),
        };
        // Its node key. That of the connection may be a temporary one.
        let key = decode_key(&link.peer.pubkey_hex)
            .ok_or_else(|| ConfirmError::Lost("its public key is not usable".into()))?;
        let token = grant::check(&token, &key, link.own_id)
            .map_err(|e| ConfirmError::Lost(e.to_string()))?;
        let address = address.filter(|a| {
            let good = is_address_of(a, &key);
            if !good {
                tracing::warn!("pairing: the address the other device sent is not usable");
            }
            good
        });
        Ok(Granted { token, address })
    }

    /// Wait until this device may store the other one: the device that
    /// showed the code stores first.
    pub async fn before_store(&mut self) -> Result<(), ConfirmError> {
        if self.0.role == Role::Host {
            return Ok(());
        }
        match self.0.next_within(GRANT_TIMEOUT).await? {
            PairingWire::Stored => Ok(()),
            other => Err(unexpected(
                &other,
                "the confirmation that it stored this one",
            )),
        }
    }

    /// Tell the other device that this one stored it. The device that showed
    /// the code then waits for the same message.
    ///
    /// # Errors
    /// [`ConfirmError::NotConfirmed`] if that message does not come.
    pub async fn finish(mut self) -> Result<(), ConfirmError> {
        if self.0.role == Role::Dialer {
            self.0.send_last(&PairingWire::Stored).await;
            return Ok(());
        }
        let sent = self.0.send(&PairingWire::Stored).await;
        let answer = match sent {
            Ok(()) => self.0.next_within(GRANT_TIMEOUT).await,
            Err(e) => Err(e),
        };
        self.0.conn.close();
        match answer {
            Ok(PairingWire::Stored) => Ok(()),
            _ => Err(self.not_confirmed()),
        }
    }

    /// What to report if this device stored the other one and the exchange
    /// ended before the other one confirmed the same.
    pub fn not_confirmed(&self) -> ConfirmError {
        ConfirmError::NotConfirmed {
            name: self.0.peer.display_name.clone(),
            peer: self.0.peer.peer_id.to_hex(),
        }
    }

    /// Whether this device showed the code.
    pub fn is_host(&self) -> bool {
        self.0.role == Role::Host
    }

    /// Tell the other device that this one gives up. Best effort.
    pub async fn give_up(self, reason: AbortReason) {
        self.0.abort(reason).await;
    }
}

/// Whether `address` is a long address with `key` that names a relay and an
/// IP address. A host name would make this node look it up.
fn is_address_of(address: &str, key: &[u8; 32]) -> bool {
    address.len() <= MAX_ADDRESS_LEN
        && parse_node_addr(address).is_ok_and(|p| {
            p.public_key == *key && p.relay.is_some() && matches!(p.addr, HostAddr::Ip(_))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_must_be_of_the_sender_and_name_a_relay() {
        let key = [7u8; 32];
        let good = format!(
            "{}@192.0.2.1:41641?relay=https://relay.example/",
            hex::encode(key)
        );
        assert!(is_address_of(&good, &key));
        assert!(!is_address_of(&good, &[8u8; 32]), "another key");
        let direct = good.split('?').next().unwrap();
        assert!(!is_address_of(direct, &key), "no relay");
        let long = format!("{good}{}", "x".repeat(MAX_ADDRESS_LEN));
        assert!(!is_address_of(&long, &key), "too long");
        assert!(!is_address_of("nonsense", &key));
        let named = good.replace("192.0.2.1", "host.example");
        assert!(!is_address_of(&named, &key), "a host name");
    }

    #[test]
    fn every_failure_has_its_own_code() {
        let all = [
            (ConfirmError::Version { theirs: None }, "E0707"),
            (ConfirmError::Rejected("studio".into()), "E0708"),
            (ConfirmError::TimedOut, "E0709"),
            (ConfirmError::Lost("x".into()), "E0710"),
            (ConfirmError::NotStored("x".into()), "E0711"),
            (
                ConfirmError::NotConfirmed {
                    name: "studio".into(),
                    peer: "ab".into(),
                },
                "E0712",
            ),
        ];
        for (error, code) in all {
            let text = error.to_string();
            assert!(text.starts_with(&format!("ENTANGLE-{code}: ")), "{text}");
        }
    }

    /// Two devices that were paired before still list each other, so the list
    /// does not tell whether they work: the remedy is the same in every case.
    #[test]
    fn e0712_says_to_pair_again_in_every_case() {
        let text = ConfirmError::NotConfirmed {
            name: "studio".into(),
            peer: "ab".into(),
        }
        .to_string();
        assert!(text.contains("Pair the two again"), "{text}");
        assert!(!text.contains("missing"), "{text}");
        assert!(text.contains("entangle peers remove ab"), "{text}");
    }
}
