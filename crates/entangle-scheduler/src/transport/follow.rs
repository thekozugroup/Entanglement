//! Dialling a peer whose address changes meanwhile.
//!
//! The daemon of a peer listens on another port after a restart, or the peer
//! gets another IP address. A dial that began before this node learned the new
//! address gets no answer until its transport gives up, which takes 15 s over
//! iroh. So while an attempt connects, its target is looked up again, and a
//! target with an address that is not dialled yet replaces it.

use std::future::Future;
use std::time::Duration;

use entangle_mesh_iroh::{HostAddr, IrohPeer};

use super::{DialTarget, Link, LinkError, Outbound, StreamIo};

/// How often the target is looked up while an attempt connects. A peer on the
/// LAN connects sooner than this.
const LOOKUP_INTERVAL: Duration = Duration::from_millis(250);

/// How often one attempt starts again. mDNS is not authenticated: a host that
/// keeps announcing other addresses must not keep the dial from finishing.
const MAX_REDIALS: usize = 3;

/// [`Link::request`] to `target`, which becomes the target that was dialled
/// last. Once the link has asked for the frame the attempt is not replaced.
pub(super) async fn request(
    link: &dyn Link,
    target: &mut DialTarget,
    outbound: &Outbound<'_>,
) -> Result<Vec<u8>, LinkError> {
    for _ in 0..MAX_REDIALS {
        let connected = || outbound.is_connected();
        match unless_moved(link, target, link.request(target, outbound), connected).await {
            Ok(result) => return result,
            Err(moved) => *target = moved,
        }
    }
    link.request(target, outbound).await
}

/// [`Link::open_stream`] to `target`, which becomes the target that was
/// dialled last. Nothing is sent on the stream before this returns.
pub(super) async fn open_stream(
    link: &dyn Link,
    target: &mut DialTarget,
) -> Result<StreamIo, LinkError> {
    for _ in 0..MAX_REDIALS {
        match unless_moved(link, target, link.open_stream(target), || false).await {
            Ok(result) => return result,
            Err(moved) => *target = moved,
        }
    }
    link.open_stream(target).await
}

/// Run `attempt`. If the peer of `target` gets another address before the
/// attempt is `connected`, drop it and return the new target.
async fn unless_moved<T>(
    link: &dyn Link,
    target: &DialTarget,
    attempt: impl Future<Output = T>,
    connected: impl Fn() -> bool,
) -> Result<T, DialTarget> {
    let moved = async {
        loop {
            tokio::time::sleep(LOOKUP_INTERVAL).await;
            if connected() {
                std::future::pending::<()>().await;
            }
            // A peer that is not known any more may still answer.
            if let Some(now) = link.target(&target.peer_id()) {
                if has_another_address(&now, target) {
                    return now;
                }
            }
        }
    };
    tokio::select! {
        // The attempt first: if it connects in this very moment, `moved` sees
        // that, and a request that may have been sent is not dropped.
        biased;
        result = attempt => Ok(result),
        now = moved => {
            tracing::debug!(
                peer = %target.peer_id(),
                transport = link.kind().as_str(),
                old = %target.address(),
                new = %now.address(),
                "mesh: the peer has another address, dialling it there"
            );
            Err(now)
        }
    }
}

/// Whether `now` has an address or a relay that `dialled` does not have.
fn has_another_address(now: &DialTarget, dialled: &DialTarget) -> bool {
    fn addrs(peer: &IrohPeer) -> impl Iterator<Item = &HostAddr> {
        std::iter::once(&peer.addr).chain(&peer.extra_addrs)
    }
    match (now, dialled) {
        (DialTarget::Iroh(now), DialTarget::Iroh(old)) => {
            addrs(now).any(|a| addrs(old).all(|b| a != b))
                || (now.relay.is_some() && now.relay != old.relay)
        }
        (DialTarget::Tailscale(now), DialTarget::Tailscale(old)) => now.addr != old.addr,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::TransportKind;
    use entangle_mesh_iroh::parse_node_addr;
    use entangle_mesh_tailscale::TailscalePeer;
    use entangle_types::peer_id::PeerId;
    use parking_lot::Mutex;

    const KEY: [u8; 32] = [7; 32];

    fn at(addrs: &[&str]) -> DialTarget {
        let mut addrs = addrs.iter().map(|a| a.parse().unwrap());
        let first = IrohPeer::new(KEY, addrs.next().unwrap());
        DialTarget::Iroh(addrs.fold(first, |p, a: std::net::SocketAddr| p.with_addr(a)))
    }

    /// A link whose peer answers only at `listens`, after `runs_for`.
    #[derive(Debug)]
    struct Moving {
        listens: &'static str,
        runs_for: Duration,
        known: Mutex<Option<DialTarget>>,
        dialled: Mutex<Vec<String>>,
        /// The address this link reports changes with every lookup.
        restless: bool,
    }

    impl Moving {
        fn new(known: &str) -> Self {
            Self {
                listens: "10.0.0.2:2",
                runs_for: Duration::ZERO,
                known: Mutex::new(Some(at(&[known]))),
                dialled: Mutex::default(),
                restless: false,
            }
        }

        async fn dial(&self, target: &DialTarget) {
            self.dialled.lock().push(target.address());
            if target.address() != self.listens {
                std::future::pending::<()>().await;
            }
        }
    }

    #[async_trait::async_trait]
    impl Link for Moving {
        fn kind(&self) -> TransportKind {
            TransportKind::Local
        }
        fn target(&self, peer: &PeerId) -> Option<DialTarget> {
            assert_eq!(*peer, PeerId::from_public_key_bytes(&KEY));
            if self.restless {
                let port = self.dialled.lock().len() + 100;
                return Some(at(&[&format!("10.0.0.9:{port}")]));
            }
            self.known.lock().clone()
        }
        async fn request(
            &self,
            target: &DialTarget,
            outbound: &Outbound<'_>,
        ) -> Result<Vec<u8>, LinkError> {
            self.dial(target).await;
            let frame = outbound.frame();
            tokio::time::sleep(self.runs_for).await;
            Ok(frame)
        }
        async fn open_stream(&self, target: &DialTarget) -> Result<StreamIo, LinkError> {
            self.dial(target).await;
            Err(LinkError::Connect("connected".into()))
        }
    }

    async fn after<T>(wait: Duration, then: impl FnOnce(), work: impl Future<Output = T>) -> T {
        let change = async {
            tokio::time::sleep(wait).await;
            then();
        };
        tokio::join!(work, change).0
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_follows_the_peer_to_its_new_address() {
        let link = Moving::new("10.0.0.2:1");
        let started = tokio::time::Instant::now();
        let mut target = at(&["10.0.0.2:1"]);
        let frame = || b"x".to_vec();
        let outbound = Outbound::new(&frame);
        let sent = request(&link, &mut target, &outbound);
        // The peer disappears first, as it does when its daemon stops.
        let changes = async {
            *link.known.lock() = None;
            tokio::time::sleep(Duration::from_secs(1)).await;
            *link.known.lock() = Some(at(&["10.0.0.2:2"]));
        };
        let (answer, ()) = tokio::join!(sent, changes);
        assert_eq!(answer, Ok(b"x".to_vec()));
        assert_eq!(target.address(), "10.0.0.2:2");
        assert_eq!(*link.dialled.lock(), ["10.0.0.2:1", "10.0.0.2:2"]);
        assert!(started.elapsed() < Duration::from_secs(2));

        let link = Moving::new("10.0.0.2:1");
        let mut target = at(&["10.0.0.2:1"]);
        let opened = after(
            Duration::from_secs(1),
            || *link.known.lock() = Some(at(&["10.0.0.2:2"])),
            open_stream(&link, &mut target),
        )
        .await;
        assert_eq!(opened.err(), Some(LinkError::Connect("connected".into())));
        assert_eq!(*link.dialled.lock(), ["10.0.0.2:1", "10.0.0.2:2"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_was_sent_is_not_sent_again() {
        let link = Moving {
            runs_for: Duration::from_secs(20),
            ..Moving::new("10.0.0.2:2")
        };
        let mut target = at(&["10.0.0.2:2"]);
        let frame = || b"x".to_vec();
        let outbound = Outbound::new(&frame);
        let answer = after(
            Duration::from_secs(1),
            || *link.known.lock() = Some(at(&["10.0.0.2:3"])),
            request(&link, &mut target, &outbound),
        )
        .await;
        assert_eq!(answer, Ok(b"x".to_vec()));
        assert_eq!(*link.dialled.lock(), ["10.0.0.2:2"]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_that_keeps_changing_does_not_restart_the_dial_for_ever() {
        let link = Moving {
            restless: true,
            ..Moving::new("10.0.0.2:1")
        };
        let mut target = at(&["10.0.0.2:1"]);
        let frame = || b"x".to_vec();
        let outbound = Outbound::new(&frame);
        let sent = request(&link, &mut target, &outbound);
        assert!(tokio::time::timeout(Duration::from_secs(60), sent)
            .await
            .is_err());
        assert_eq!(link.dialled.lock().len(), 1 + MAX_REDIALS);
    }

    #[test]
    fn only_an_address_that_is_not_dialled_yet_counts() {
        let both = at(&["10.0.0.2:1", "10.0.0.3:1"]);
        assert!(!has_another_address(&at(&["10.0.0.3:1"]), &both));
        assert!(!has_another_address(
            &at(&["10.0.0.3:1", "10.0.0.2:1"]),
            &both
        ));
        assert!(has_another_address(&both, &at(&["10.0.0.2:1"])));

        let relayed = |relay: &str| {
            let addr = format!("{}@10.0.0.2:1?relay={relay}", hex::encode(KEY));
            DialTarget::Iroh(parse_node_addr(&addr).unwrap())
        };
        let (a, b) = (relayed("https://a.test/"), relayed("https://b.test/"));
        assert!(has_another_address(&a, &at(&["10.0.0.2:1"])));
        assert!(has_another_address(&a, &b));
        assert!(!has_another_address(&at(&["10.0.0.2:1"]), &a));

        let tailnet = |a: &str| DialTarget::Tailscale(TailscalePeer::new(KEY, a.parse().unwrap()));
        assert!(has_another_address(
            &tailnet("100.64.0.1:2"),
            &tailnet("100.64.0.1:1")
        ));
        assert!(!has_another_address(
            &tailnet("100.64.0.1:1"),
            &tailnet("100.64.0.1:1")
        ));
    }
}
