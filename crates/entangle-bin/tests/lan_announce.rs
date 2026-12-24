//! What the daemon announces on the LAN.
//!
//! Needs real multicast mDNS, so the test is ignored by default:
//!
//! ```text
//! cargo test -p entangle-bin --test lan_announce -- --ignored
//! ```

#![cfg(unix)]

use entangle_mesh_local::{Discovery, DiscoveryConfig, DiscoveryEvent};
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::sync::broadcast::Receiver;

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The first event `pick` accepts.
async fn next<T>(
    events: &mut Receiver<DiscoveryEvent>,
    what: &str,
    mut pick: impl FnMut(DiscoveryEvent) -> Option<T>,
) -> T {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(found) = pick(events.recv().await.expect("discovery events")) {
                return found;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {what} within 20 s"))
}

/// The daemon announces the address and port its scheduler endpoint is bound
/// to, and withdraws the record when it is stopped.
#[tokio::test]
#[ignore = "requires real multicast mDNS on a live interface"]
async fn the_daemon_announces_its_bound_endpoint_and_says_goodbye() {
    let home = tempfile::tempdir().expect("tempdir");
    let config_dir = home.path().join(".entangle");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    let label = format!("lan-announce-{}", std::process::id());
    std::fs::write(
        config_dir.join("config.toml"),
        format!(
            "[node]\nlabel = \"{label}\"\n\
             [mesh]\ntransports = [\"local\", \"iroh\"]\n\
             [scheduler]\nbind = \"127.0.0.1:0\"\n"
        ),
    )
    .expect("config");

    let observer = Discovery::new(DiscoveryConfig::default()).expect("observer");
    let mut events = observer.subscribe();
    observer.spawn_browser().expect("browser");

    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_entangled"))
            .args(["run", "--socket"])
            .arg(home.path().join("s.sock"))
            .env("HOME", home.path())
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("RUST_LOG")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start entangled"),
    );

    let seen = next(&mut events, "sighting", |event| match event {
        DiscoveryEvent::PeerAppeared(p) if p.display_name == label => Some(p),
        _ => None,
    })
    .await;
    assert_eq!(seen.addresses, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    assert!(seen.is_dialable());
    assert_eq!(seen.mesh_port, Some(seen.port), "one port, the bound one");

    let term = Command::new("kill")
        .args(["-TERM", &daemon.0.id().to_string()])
        .status()
        .expect("kill");
    assert!(term.success());
    next(&mut events, "goodbye", |event| match event {
        DiscoveryEvent::PeerDisappeared { peer_id, .. } if peer_id == seen.peer_id => Some(()),
        _ => None,
    })
    .await;
    assert!(daemon.0.wait().expect("daemon exit").success());
    observer.shutdown().ok();
}
