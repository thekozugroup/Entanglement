//! How long a connection may go without a sign of life from the other host.
//!
//! When the network silently drops everything, a TCP connection reports no
//! error until the operating system gives up sending again, which can take
//! many minutes. A worker would compute that long for a submitter that is
//! gone.

use std::time::Duration;

use socket2::SockRef;
use tokio::net::TcpStream;

/// How long data may stay unacknowledged before the connection is ended.
/// Equal to the idle timeout of a connection over `mesh.iroh`.
pub(crate) const UNACKNOWLEDGED: Duration = Duration::from_secs(30);

/// Set the options of a connection that was dialled or accepted.
///
/// Best effort: a connection without them still works.
pub(crate) fn prepare(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    if let Err(e) = limit_silence(stream, UNACKNOWLEDGED) {
        tracing::debug!(error = %e, "mesh.tailscale: no limit for a silent network on this connection");
    }
}

/// End the connection when sent data is not acknowledged within `limit`.
///
/// The other *kernel* acknowledges data, so this measures the network and
/// the host, not the program there. A connection on which nothing was sent
/// is not affected: a worker that computes for minutes keeps it, and the
/// frame it sends every few seconds meanwhile is what makes this limit find
/// a submitter that is gone.
///
/// Linux also applies the limit when the other side leaves its receive
/// buffer full for that long. Nothing here does: a request or an answer is
/// read as it arrives, and a stream is read all the time, with credit for
/// the chunks it may hold.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn limit_silence(stream: &TcpStream, limit: Duration) -> std::io::Result<()> {
    SockRef::from(stream).set_tcp_user_timeout(Some(limit))
}

/// macOS has no such option that can be set without `unsafe`. Keep-alive
/// probes are the closest: they end a connection when nothing at all comes
/// back for about `limit`. How this works together with data that is being
/// sent again was not measured.
#[cfg(target_os = "macos")]
fn limit_silence(stream: &TcpStream, limit: Duration) -> std::io::Result<()> {
    let sixth = limit / 6;
    SockRef::from(stream).set_tcp_keepalive(
        &socket2::TcpKeepalive::new()
            .with_time(sixth * 2)
            .with_interval(sixth)
            .with_retries(4),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn limit_silence(_: &TcpStream, _: Duration) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{AclMode, AddressPolicy, MeshTailscale, MeshTailscaleConfig, TailscalePeer};
    use entangle_signing::IdentityKeyPair;
    use std::process::{Command, Stdio};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn dialled_and_accepted_connections_have_the_limit() {
        let node = || async {
            let config = MeshTailscaleConfig {
                acl_mode: AclMode::TrustTailnet,
                port: 0,
                bind_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                address_policy: AddressPolicy::Any,
                ..MeshTailscaleConfig::default()
            };
            let id = IdentityKeyPair::generate();
            MeshTailscale::start(&id, config).await.unwrap()
        };
        let (a, b) = (node().await, node().await);
        let peer = TailscalePeer::new(b.local_public_key(), b.local_addr());
        let (dialled, accepted) = tokio::join!(a.connect(&peer), b.accept());
        for conn in [dialled.unwrap(), accepted.unwrap()] {
            let (send, _recv) = conn.into_stream().unwrap().split();
            let tcp: &TcpStream = send.write.as_ref();
            assert_eq!(
                SockRef::from(tcp).tcp_user_timeout().unwrap(),
                Some(UNACKNOWLEDGED)
            );
            assert!(tcp.nodelay().unwrap());
        }
    }

    /// Set in the copy of this test program that runs in its own network.
    const INSIDE: &str = "ENTANGLE_TEST_IN_NETNS";
    /// Set to fail instead of passing over a test that needs its own network.
    const REQUIRE: &str = "ENTANGLE_REQUIRE_NETNS_TESTS";
    const DROP_ALL: &str = "iptables -I INPUT -j DROP 2>/dev/null || nft 'add table inet t; \
                            add chain inet t in { type filter hook input priority 0; policy drop; }'";

    /// The kernel's behaviour that [`limit_silence`] relies on, in a network
    /// namespace whose packet filter then drops everything.
    #[test]
    fn a_silent_network_ends_only_a_connection_with_unacknowledged_data() {
        if std::env::var_os(INSIDE).is_some() {
            return tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(in_a_network_that_goes_silent());
        }
        let in_namespace = |script: &str| {
            let mut c = Command::new("unshare");
            c.args(["-rn", "sh", "-c", script, "sh"]);
            c.arg(std::env::current_exe().unwrap());
            c.args([
                "--exact",
                "socket::tests::a_silent_network_ends_only_a_connection_with_unacknowledged_data",
                "--nocapture",
            ]);
            c.env(INSIDE, "1").stdin(Stdio::null());
            c
        };
        let available = in_namespace(&format!("ip link set lo up && {{ {DROP_ALL}; }}"))
            .output()
            .is_ok_and(|o| o.status.success());
        if !available {
            assert!(
                std::env::var_os(REQUIRE).is_none(),
                "{REQUIRE} is set, but unshare, ip, or iptables and nft cannot be used here"
            );
            eprintln!(
                "skipped: no network namespace with a packet filter ({REQUIRE}=1 to require)"
            );
            return;
        }
        let out = in_namespace("ip link set lo up && exec \"$@\"")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("1 passed"),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    async fn in_a_network_that_goes_silent() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let limit = Duration::from_secs(2);
        let mut kept = Vec::new();
        let mut open = Vec::new();
        for limited in [true, true, false] {
            let s = TcpStream::connect(addr).await.unwrap();
            kept.push(listener.accept().await.unwrap().0);
            if limited {
                limit_silence(&s, limit).unwrap();
            }
            open.push(s);
        }
        let dropped = Command::new("sh").args(["-c", DROP_ALL]).status().unwrap();
        assert!(dropped.success());
        let [mut busy, idle, mut unlimited] = <[TcpStream; 3]>::try_from(open).unwrap();
        busy.write_all(b"still running").await.unwrap();
        unlimited.write_all(b"still running").await.unwrap();

        // Without the option the kernel tries for about 15 minutes.
        let read = tokio::time::timeout(Duration::from_secs(60), busy.read_u8()).await;
        let error = read.expect("the connection must end").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        for (what, s) in [("idle", idle), ("without a limit", unlimited)] {
            let e = s.try_read(&mut [0]).unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "{what}: {e}");
        }
    }
}
