//! The end of a pairing: from two yes answers to two stored peers, in an
//! order that leaves no unrecorded capability token behind.
//!
//! [`TrustFiles::begin`] makes this device's token and records its revocation
//! ids in `peers.toml` before anything is sent. The [`Issued`] it returns
//! revokes the token when it is dropped, unless [`Issued::store`] stored the
//! peer. So every early return, failure and Ctrl-C revokes it. If the process
//! is killed, the ids are still on record (see `entangle_peers::pairing`).

use std::future::Future;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use entangle_pairing::grant::{self, MintedToken};
use entangle_pairing::net::AbortReason;
use entangle_pairing::{AcceptedPairing, ConfirmError, Granted};
use entangle_peers::{PeerStore, RevocationStore, TrustedPeer, REVOCATIONS_FILE};
use entangle_signing::IdentityKeyPair;

/// `peers.toml` and `revoked-tokens.toml` of this device.
pub struct TrustFiles {
    peers: PeerStore,
    revocations: RevocationStore,
    path: PathBuf,
}

impl TrustFiles {
    /// Open both. Called before a code is shown or asked for, so that a
    /// damaged file ends the pairing before two people have worked on it.
    pub fn open(peers: &Path) -> anyhow::Result<Self> {
        let fix = "cannot be used, so no device can be paired; fix it or move it aside first";
        Ok(Self {
            peers: PeerStore::open(peers).with_context(|| format!("{} {fix}", peers.display()))?,
            revocations: crate::cmd::peers::revocations_at(
                &peers.with_file_name(REVOCATIONS_FILE),
            )?,
            path: peers.to_owned(),
        })
    }

    /// The peer list.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Make this device's token for `peer` and record it. Send it only if
    /// this succeeds.
    pub fn begin(
        &self,
        identity: &IdentityKeyPair,
        peer: TrustedPeer,
    ) -> Result<Issued<'_>, ConfirmError> {
        let token = grant::issue(identity, peer.peer_id)
            .map_err(|e| ConfirmError::NotStored(e.to_string()))?;
        self.peers
            .begin_pairing(&peer, &token.revocation_ids)
            .map_err(|e| ConfirmError::NotStored(e.to_string()))?;
        Ok(Issued {
            files: self,
            peer,
            token,
            stored: false,
        })
    }
}

/// This device's token for a peer that is not stored yet.
pub struct Issued<'a> {
    files: &'a TrustFiles,
    peer: TrustedPeer,
    token: MintedToken,
    stored: bool,
}

impl Issued<'_> {
    /// The token to send.
    pub fn token(&self) -> &MintedToken {
        &self.token
    }

    /// Store the peer with `received`, the token it sent, and `address`, where
    /// it can be reached later.
    pub fn store(
        mut self,
        received: Option<&[u8]>,
        address: Option<String>,
    ) -> Result<(), ConfirmError> {
        let ids = &self.token.revocation_ids;
        let revoked = self.files.revocations.any_revoked(ids);
        if revoked.map_err(|e| ConfirmError::NotStored(e.to_string()))? {
            return Err(ConfirmError::NotStored(
                "its token was revoked meanwhile (by `entangle peers remove`, or by another \
                 pairing with the same device)"
                    .into(),
            ));
        }
        let mut peer = self.peer.clone().with_tokens(received, ids);
        peer.address = address;
        self.files
            .peers
            .add_paired(peer, &self.files.revocations)
            .map_err(|e| ConfirmError::NotStored(e.to_string()))?;
        self.stored = true;
        Ok(())
    }
}

impl Drop for Issued<'_> {
    fn drop(&mut self) {
        if self.stored {
            return;
        }
        let (peers, revocations) = (&self.files.peers, &self.files.revocations);
        let id = self.peer.peer_id;
        if let Err(e) = peers.abort_pairing(&id, &self.token.revocation_ids, revocations) {
            eprintln!(
                "warning: could not clean up after this pairing ({e}); once {} is fixed, run \
                 `entangle peers remove {}`",
                self.files.path.display(),
                id.to_hex()
            );
        }
    }
}

/// Exchange tokens with the other device and store it. `address` resolves to
/// where this device can be reached later, and `usable` decides about the
/// address that the other one sends. `cancel` resolves when the user stops the command.
///
/// # Errors
/// After every error but [`ConfirmError::NotConfirmed`] this device has not
/// stored the other one, its token is revoked, and the other device was told.
pub async fn complete(
    files: &TrustFiles,
    identity: &IdentityKeyPair,
    mut accepted: AcceptedPairing,
    peer: TrustedPeer,
    address: impl Future<Output = Option<String>>,
    usable: impl FnOnce(String) -> Option<String>,
    cancel: impl Future<Output = ()>,
) -> Result<(), ConfirmError> {
    tokio::pin!(cancel);
    let issued = match files.begin(identity, peer) {
        Ok(issued) => issued,
        Err(e) => {
            accepted.give_up(AbortReason::Failed).await;
            return Err(e);
        }
    };
    let exchange = async {
        let token = &issued.token().bytes;
        let granted = accepted.exchange(token, address.await).await?;
        accepted.before_store().await?;
        Ok::<Granted, ConfirmError>(granted)
    };
    let stored = tokio::select! {
        biased;
        granted = exchange => granted.and_then(|g| {
            issued.store(Some(&g.token), g.address.and_then(usable))
        }),
        () = &mut cancel => {
            drop(issued);
            Err(ConfirmError::CancelledHere)
        }
    };
    if let Err(e) = stored {
        let reason = match e {
            ConfirmError::CancelledHere => AbortReason::Cancelled,
            _ => AbortReason::Failed,
        };
        accepted.give_up(reason).await;
        return Err(e);
    }
    let (is_host, not_confirmed) = (accepted.is_host(), accepted.not_confirmed());
    tokio::select! {
        biased;
        done = accepted.finish() => done,
        // The device that entered the code stored last: nothing is open.
        () = &mut cancel => if is_host { Err(not_confirmed) } else { Ok(()) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};
    use std::sync::Arc;
    use std::time::Duration;

    use entangle_mesh_iroh::MeshIroh;
    use entangle_pairing::confirm::CONFIRM_TIMEOUT;
    use entangle_pairing::mesh::{
        dial_and_pair, loopback_pairing_config, parse_node_addr, start_pairing_transport_with,
        PairingListener,
    };
    use entangle_pairing::net::HostConfig;
    use entangle_types::peer_id::PeerId;

    /// The device under test and the hand-driven other one, which showed the
    /// code. Both users said yes.
    struct Two {
        home: tempfile::TempDir,
        files: TrustFiles,
        ours: AcceptedPairing,
        our_id: IdentityKeyPair,
        theirs: AcceptedPairing,
        their_id: IdentityKeyPair,
        _endpoints: (PairingListener, Arc<MeshIroh>),
    }

    fn record(p: &AcceptedPairing) -> TrustedPeer {
        let p = p.peer();
        TrustedPeer::new_validated(p.peer_id, p.pubkey_hex.clone(), p.display_name.clone()).unwrap()
    }

    /// `we_show`: the device under test is the one that shows the code.
    async fn two(we_show: bool) -> Two {
        let (host_id, dialer_id) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
        let start = |id| start_pairing_transport_with(id, loopback_pairing_config());
        let host = PairingListener::with_transport(
            start(&host_id).await.unwrap(),
            host_id.clone(),
            HostConfig::new("studio"),
            false,
        )
        .unwrap();
        let dialer = start(&dialer_id).await.unwrap();
        let peer = parse_node_addr(&host.node_addrs()[0]).unwrap();
        let (h, d) = tokio::join!(
            host.wait(),
            dial_and_pair(&dialer, &peer, &dialer_id, "laptop", host.code())
        );
        let (h, d) = tokio::join!(
            h.unwrap().confirm(ready(true), pending(), CONFIRM_TIMEOUT),
            d.unwrap().confirm(ready(true), pending(), CONFIRM_TIMEOUT)
        );
        let (h, d) = (h.unwrap(), d.unwrap());
        let home = tempfile::tempdir().unwrap();
        let files = TrustFiles::open(&home.path().join("peers.toml")).unwrap();
        let ((ours, our_id), (theirs, their_id)) = if we_show {
            ((h, host_id), (d, dialer_id))
        } else {
            ((d, dialer_id), (h, host_id))
        };
        Two {
            home,
            files,
            ours,
            our_id,
            theirs,
            their_id,
            _endpoints: (host, dialer),
        }
    }

    /// Once our token is on record in `peers`, `meanwhile` runs with its
    /// revocation ids. Only then does the other device send its token, without
    /// which we store nothing. Returns the ids.
    async fn other_side(
        mut theirs: AcceptedPairing,
        their_id: IdentityKeyPair,
        peers: &Path,
        meanwhile: impl FnOnce(&[Vec<u8>]),
    ) -> (Vec<Vec<u8>>, AcceptedPairing) {
        let id = PeerId::from_public_key_bytes(their_id.public().as_bytes());
        let recorded = loop {
            let record = PeerStore::open(peers).unwrap().get(&id);
            match record.map(|p| p.issued_revocation_ids()) {
                Some(ids) if !ids.is_empty() => break ids,
                _ => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        };
        meanwhile(&recorded);
        let own = grant::issue(&their_id, theirs.peer().peer_id).unwrap();
        let granted = theirs.exchange(&own.bytes, None).await.unwrap();
        let ids = entangle_biscuits::templates::verify_mesh_peer_grant(
            &granted.token,
            &hex_key(&theirs.peer().pubkey_hex),
            id,
            entangle_biscuits::templates::now_unix_secs(),
        )
        .unwrap()
        .revocation_ids;
        assert_eq!(ids, recorded);
        (ids, theirs)
    }

    fn hex_key(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    async fn in_time<F: Future>(f: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(30), f)
            .await
            .expect("in time")
    }

    /// Both roles store the peer, its token and the ids of the own token.
    #[tokio::test]
    async fn two_yes_answers_end_in_two_stored_peers() {
        let t = two(true).await;
        let other_home = tempfile::tempdir().unwrap();
        let other = TrustFiles::open(&other_home.path().join("peers.toml")).unwrap();
        let (our_record, their_record) = (record(&t.ours), record(&t.theirs));
        let (us, them) = (their_record.peer_id, our_record.peer_id);
        let key = hex::encode(t.our_id.public().as_bytes());
        let sent = format!("{key}@192.0.2.1:41641?relay=https://relay.example/");
        let (a, b) = in_time(async {
            tokio::join!(
                complete(
                    &t.files,
                    &t.our_id,
                    t.ours,
                    our_record,
                    ready(Some(sent.clone())),
                    Some,
                    pending()
                ),
                complete(
                    &other,
                    &t.their_id,
                    t.theirs,
                    their_record,
                    ready(None),
                    Some,
                    pending()
                )
            )
        })
        .await;
        a.unwrap();
        b.unwrap();
        for (files, peer) in [(&t.files, them), (&other, us)] {
            let stored = files.peers.get(&peer).expect("stored");
            assert!(files.peers.may_execute(&peer));
            assert!(stored.has_capability_token());
            assert!(!stored.issued_token_revocation_ids.is_empty());
            assert!(files.revocations.is_empty().unwrap());
        }
        // The device that has a relay can be found over it later.
        assert_eq!(other.peers.get(&us).unwrap().address, Some(sent));
        assert_eq!(t.files.peers.get(&them).unwrap().address, None);
    }

    /// The token went out, and `peers.toml` cannot be written any more.
    #[tokio::test]
    async fn a_failed_store_leaves_no_valid_unrecorded_token() {
        for we_show in [true, false] {
            let t = two(we_show).await;
            let peers = t.home.path().join("peers.toml");
            let peer = record(&t.ours);
            let (result, (ids, _)) = in_time(async {
                tokio::join!(
                    complete(
                        &t.files,
                        &t.our_id,
                        t.ours,
                        peer,
                        ready(None),
                        Some,
                        pending()
                    ),
                    async {
                        let damage = |_: &[Vec<u8>]| std::fs::write(&peers, "[[peer]").unwrap();
                        let (ids, theirs) = other_side(t.theirs, t.their_id, &peers, damage).await;
                        // We store last if we entered the code, so the other
                        // device reports its store first.
                        if !we_show {
                            let _ = theirs.finish().await;
                            return (ids, None);
                        }
                        (ids, Some(theirs))
                    }
                )
            })
            .await;
            let err = result.expect_err("nothing was stored").to_string();
            assert!(err.contains("ENTANGLE-E0711"), "{err}");
            assert!(!ids.is_empty());
            for id in ids {
                assert!(t.files.revocations.any_revoked(&[id]).unwrap());
            }
        }
    }

    #[tokio::test]
    async fn an_id_revoked_meanwhile_is_not_stored() {
        let t = two(true).await;
        let peer = record(&t.ours);
        let id = peer.peer_id;
        let revocations = RevocationStore::open(t.home.path().join(REVOCATIONS_FILE)).unwrap();
        let peers = t.home.path().join("peers.toml");
        let revoke = |ids: &[Vec<u8>]| {
            revocations.revoke(ids, &id, "test").unwrap();
        };
        let (result, _) = in_time(async {
            tokio::join!(
                complete(
                    &t.files,
                    &t.our_id,
                    t.ours,
                    peer,
                    ready(None),
                    Some,
                    pending()
                ),
                other_side(t.theirs, t.their_id, &peers, revoke)
            )
        })
        .await;
        let err = result.expect_err("a dead token").to_string();
        assert!(
            err.contains("ENTANGLE-E0711") && err.contains("revoked"),
            "{err}"
        );
        assert!(t.files.peers.get(&id).is_none());
    }

    #[tokio::test]
    async fn nothing_is_sent_when_the_ids_cannot_be_recorded() {
        let t = two(true).await;
        std::fs::write(t.home.path().join("peers.toml"), "[[peer]").unwrap();
        let peer = record(&t.ours);
        let mut theirs = t.theirs;
        let own = grant::issue(&t.their_id, theirs.peer().peer_id).unwrap();
        let (result, got) = in_time(async {
            tokio::join!(
                complete(
                    &t.files,
                    &t.our_id,
                    t.ours,
                    peer,
                    ready(None),
                    Some,
                    pending()
                ),
                theirs.exchange(&own.bytes, None)
            )
        })
        .await;
        let err = result.expect_err("no record, no pairing").to_string();
        assert!(err.contains("ENTANGLE-E0711"), "{err}");
        // An abort arrived, not a token.
        let err = got.expect_err("no token").to_string();
        assert!(err.contains("gave up"), "{err}");
    }

    /// Ctrl-C while the other device has our token and is silent.
    #[tokio::test]
    async fn stopping_during_the_token_exchange_revokes_the_token() {
        let t = two(true).await;
        let peer = record(&t.ours);
        let id = peer.peer_id;
        let result = in_time(complete(
            &t.files,
            &t.our_id,
            t.ours,
            peer,
            ready(None),
            Some,
            tokio::time::sleep(Duration::from_millis(300)),
        ))
        .await;
        assert!(
            matches!(result, Err(ConfirmError::CancelledHere)),
            "{result:?}"
        );
        assert!(t.files.peers.get(&id).is_none());
        let revoked = t.files.revocations.list().unwrap();
        assert!(!revoked.is_empty() && revoked.iter().all(|r| r.peer_id == id.to_hex()));
        drop(t.theirs);
    }
}
