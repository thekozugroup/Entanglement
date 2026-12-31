//! Who runs the server at the other end of a loopback connection (Linux).
//!
//! A loopback address alone does not say whose server answers. The kernel lists the user
//! id of each TCP socket in `/proc/net/tcp` and `/proc/net/tcp6`.

use std::io::BufRead as _;
use std::net::{IpAddr, SocketAddr};

/// Check that the sockets behind `server` belong to one of the user ids
/// `allowed`. `client` is this end of an established connection to it. The
/// error is a reason for the operator.
///
/// Reads the tables of all TCP connections of the machine, so it blocks.
pub(crate) fn check(server: SocketAddr, client: SocketAddr, allowed: &[u32]) -> Result<(), String> {
    let mut seen = Sockets::default();
    for table in ["/proc/self/net/tcp", "/proc/self/net/tcp6"] {
        let unreadable = |e| format!("the owner of the inference port is unknown: {table}: {e}");
        let file = match std::fs::File::open(table) {
            Ok(file) => file,
            // No IPv6. If it held the server's socket, `verdict` misses it.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(unreadable(e)),
        };
        for line in std::io::BufReader::new(file).lines() {
            seen.add(&line.map_err(unreadable)?, server, client);
        }
    }
    seen.verdict(allowed)
}

/// The user ids of the sockets that belong to the server's address.
#[derive(Default)]
struct Sockets {
    /// The server's end of the connection.
    connection: Option<u32>,
    /// Sockets that listen on exactly this address.
    exact: Vec<u32>,
    /// Sockets that listen on this port of every address.
    wildcard: Vec<u32>,
}

impl Sockets {
    fn add(&mut self, line: &str, server: SocketAddr, client: SocketAddr) {
        const LISTEN: &str = "0A";
        let fields: Vec<&str> = line.split_whitespace().take(8).collect();
        let [_, local, remote, state, _, _, _, uid] = fields[..] else {
            return;
        };
        // The heading of the table does not parse.
        let (Some(local), Some(remote), Ok(uid)) = (address(local), address(remote), uid.parse())
        else {
            return;
        };
        if state == LISTEN {
            if local == server {
                self.exact.push(uid);
            } else if local.port() == server.port() && local.ip().is_unspecified() {
                self.wildcard.push(uid);
            }
        } else if local == server && remote == client {
            self.connection = Some(uid);
        }
    }

    /// Both the connection and the listening socket have to be right. Until
    /// the server has accepted the connection, some kernels list it with user
    /// id 0. Once it is accepted, the server can close the listening socket.
    fn verdict(&self, allowed: &[u32]) -> Result<(), String> {
        // The kernel prefers a socket that listens on the exact address.
        let listening = if self.exact.is_empty() {
            &self.wildcard
        } else {
            &self.exact
        };
        let (Some(connection), false) = (self.connection, listening.is_empty()) else {
            return Err(
                "the owner of the inference port is unknown: the kernel lists no socket of the \
                 server"
                    .into(),
            );
        };
        match std::iter::once(&connection)
            .chain(listening)
            .find(|uid| !allowed.contains(uid))
        {
            None => Ok(()),
            Some(uid) => Err(format!(
                "the inference port belongs to user id {uid}, which is neither the user of the \
                 daemon nor root nor `server_uid` in [runtime.inference]"
            )),
        }
    }
}

/// An address of the tables, such as `0100007F:1F90`: 32-bit words in the byte
/// order of the machine, then the port. A mapped IPv4 address is returned as
/// IPv4, because a server that listens on `::` can have such connections.
fn address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut bytes = [0; 16];
    let used = bytes.get_mut(..ip.len() / 2)?;
    for (i, word) in used.chunks_mut(4).enumerate() {
        let word_text = ip.get(i * 8..(i + 1) * 8)?;
        let value = u32::from_str_radix(word_text, 16).ok()?;
        word.copy_from_slice(&value.to_ne_bytes());
    }
    let ip: IpAddr = match ip.len() {
        8 => IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]]),
        32 => IpAddr::from(bytes).to_canonical(),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    fn hex(addr: &str) -> String {
        let addr: SocketAddr = addr.parse().unwrap();
        let bytes = match addr.ip() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        let words: String = bytes
            .chunks(4)
            .map(|w| format!("{:08X}", u32::from_ne_bytes(w.try_into().unwrap())))
            .collect();
        format!("{words}:{:04X}", addr.port())
    }

    /// The verdict for sockets given as local address, remote address, state
    /// and user id, when user ids 0 and 1000 are allowed.
    fn verdict(server: &str, rows: &[(&str, &str, &str, u32)]) -> Result<(), String> {
        let mut seen = Sockets::default();
        let server: SocketAddr = server.parse().unwrap();
        let client = SocketAddr::new(server.ip(), 50000);
        seen.add(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            server,
            client,
        );
        for (local, remote, state, uid) in rows {
            let line = format!(
                "   0: {} {} {state} 00000000:00000000 00:00000000 00000000 {uid:5}        0 1155 2 0",
                hex(local),
                hex(remote)
            );
            seen.add(&line, server, client);
        }
        seen.verdict(&[0, 1000])
    }

    #[test]
    fn both_the_connection_and_the_listening_socket_count() {
        const S: &str = "127.0.0.1:8080";
        const C: &str = "127.0.0.1:50000";
        const ANY: &str = "0.0.0.0:0";
        let ours = (S, ANY, "0A", 1000);
        for rows in [
            vec![ours, (S, C, "01", 1000)],
            vec![ours, (S, C, "01", 0)],
            vec![("0.0.0.0:8080", ANY, "0A", 0), (S, C, "01", 0)],
            // A server for IPv4 and IPv6.
            vec![
                ("[::]:8080", "[::]:0", "0A", 1000),
                (
                    "[::ffff:127.0.0.1]:8080",
                    "[::ffff:127.0.0.1]:50000",
                    "01",
                    1000,
                ),
            ],
            // Sockets of another user that have nothing to do with it.
            vec![
                ours,
                (S, C, "01", 1000),
                ("[::]:8080", "[::]:0", "0A", 1001),
                ("127.0.0.2:8080", ANY, "0A", 1001),
                ("127.0.0.1:8081", ANY, "0A", 1001),
                (C, S, "01", 1001),
                (S, "127.0.0.1:50001", "01", 1001),
            ],
        ] {
            assert_eq!(verdict(S, &rows), Ok(()), "{rows:?}");
        }
        for (rows, reason) in [
            (
                vec![(S, ANY, "0A", 1001), (S, C, "01", 1001)],
                "user id 1001",
            ),
            // Not accepted yet.
            (vec![(S, ANY, "0A", 1001), (S, C, "01", 0)], "user id 1001"),
            (
                vec![("0.0.0.0:8080", ANY, "0A", 1001), (S, C, "01", 0)],
                "user id 1001",
            ),
            // Accepted, then another server took over the port.
            (vec![ours, (S, C, "01", 1001)], "user id 1001"),
            (vec![(S, C, "01", 1000)], "unknown"),
            (vec![ours], "unknown"),
            (vec![], "unknown"),
        ] {
            let err = verdict(S, &rows).unwrap_err();
            assert!(err.contains(reason), "{rows:?}: {err}");
        }
        assert!(verdict(
            "[::1]:8080",
            &[
                ("[::1]:8080", "[::]:0", "0A", 1000),
                ("[::1]:8080", "[::1]:50000", "01", 1000),
            ]
        )
        .is_ok());
    }

    /// Against the tables of the running kernel.
    #[test]
    fn a_real_connection_belongs_to_this_user() {
        let uid = rustix::process::geteuid().as_raw();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let stream = TcpStream::connect(server).unwrap();
        let client = stream.local_addr().unwrap();
        let _accepted = listener.accept().unwrap();
        assert_eq!(check(server, client, &[uid]), Ok(()));
        let err = check(server, client, &[uid + 1]).unwrap_err();
        assert!(err.contains(&format!("user id {uid},")), "{err}");
    }
}
