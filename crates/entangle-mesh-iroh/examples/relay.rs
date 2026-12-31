//! A relay server without TLS for `scripts/acceptance/lan.py`, which runs it in
//! a network namespace. It is not meant for real networks: use the `iroh-relay`
//! program there.
//!
//! ```bash
//! cargo run -p entangle-mesh-iroh --example relay -- 127.0.0.1:3340
//! ```

use std::net::SocketAddr;

use iroh_relay::server::{RelayConfig, Server, ServerConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listen: SocketAddr = std::env::args()
        .nth(1)
        .ok_or("usage: relay <address>:<port>")?
        .parse()?;
    let mut config = ServerConfig::default();
    config.relay = Some(RelayConfig::new(listen));
    let server = Server::spawn(config).await?;
    let addr = server.http_addr().ok_or("the relay has no listener")?;
    println!("http://{addr}");
    // The server runs until the process is killed.
    std::future::pending().await
}
