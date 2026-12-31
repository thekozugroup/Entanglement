//! The SOCKS5 side of the proxy (RFC 1928, RFC 1929): `CONNECT` only.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tokio::io::AsyncWriteExt as _;

use super::http::Buffered;
use super::proxy::Login;
use super::scope::Destination;

pub(super) const VERSION: u8 = 5;
const NO_LOGIN: u8 = 0;
const PASSWORD: u8 = 2;
const NO_METHOD: u8 = 0xff;

/// Reply codes.
pub(super) const OK: u8 = 0;
pub(super) const REFUSED: u8 = 2;
pub(super) const UNREACHABLE: u8 = 4;
const BAD_COMMAND: u8 = 7;
const BAD_ADDRESS: u8 = 8;

/// A reply with an unspecified bound address, which clients do not use.
pub(super) fn reply(code: u8) -> [u8; 10] {
    [VERSION, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// Read the greeting, the login and the request. `Ok(None)`: the client was
/// answered and the connection is to be closed. The inner `None` is a
/// malformed destination.
pub(super) async fn negotiate(
    client: &mut Buffered,
    login: Option<&Login>,
) -> io::Result<Option<Option<Destination>>> {
    let greeting = client.take(2).await?;
    let methods = client.take(usize::from(greeting[1])).await?;
    let wanted = if login.is_some() { PASSWORD } else { NO_LOGIN };
    if !methods.contains(&wanted) {
        client.stream.write_all(&[VERSION, NO_METHOD]).await?;
        return Ok(None);
    }
    client.stream.write_all(&[VERSION, wanted]).await?;
    if let Some(login) = login {
        let version = client.take(1).await?[0];
        let user = take_text(client).await?;
        let password = take_text(client).await?;
        let ok = version == 1 && login.accepts(&user, &password);
        client.stream.write_all(&[1, u8::from(!ok)]).await?;
        if !ok {
            return Ok(None);
        }
    }

    let request = client.take(4).await?;
    let host = match request[3] {
        1 => {
            let b = client.take(4).await?;
            Host::Ip(Ipv4Addr::new(b[0], b[1], b[2], b[3]).into())
        }
        4 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&client.take(16).await?);
            Host::Ip(Ipv6Addr::from(b).into())
        }
        3 => Host::Name(take_text(client).await?),
        _ => {
            client.stream.write_all(&reply(BAD_ADDRESS)).await?;
            return Ok(None);
        }
    };
    let port = client.take(2).await?;
    let port = u16::from_be_bytes([port[0], port[1]]);
    if request[0] != VERSION || request[1] != 1 {
        client.stream.write_all(&reply(BAD_COMMAND)).await?;
        return Ok(None);
    }
    Ok(Some(match host {
        Host::Ip(ip) => Destination::from_ip(ip, port),
        // An IPv6 address may come without brackets here, because the port is
        // a field of its own.
        Host::Name(name) => {
            std::str::from_utf8(&name)
                .ok()
                .and_then(|name| match name.parse::<Ipv6Addr>() {
                    Ok(ip) => Destination::from_ip(ip.into(), port),
                    Err(_) => Destination::parse(&format!("{name}:{port}"), None),
                })
        }
    }))
}

enum Host {
    Ip(IpAddr),
    Name(Vec<u8>),
}

/// A field with a length byte in front.
async fn take_text(client: &mut Buffered) -> io::Result<Vec<u8>> {
    let len = client.take(1).await?[0];
    client.take(usize::from(len)).await
}
