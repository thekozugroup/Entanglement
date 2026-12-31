//! The listeners of the egress proxy in the network namespace of a child.
//!
//! The parent makes a socket pair ([`channel`]). The forked child, after it
//! entered its namespace, brings the loopback interface up, opens the
//! listeners and sends them through the pair. The message waits in the socket
//! buffer, so the child never waits for the parent. The parent takes the
//! listeners out ([`receive`]) and accepts connections that programs in the
//! namespace make: a socket belongs to the namespace it was created in,
//! whoever holds its descriptor.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd as _, OwnedFd, RawFd};

/// The proxy and the gateway.
const MAX_LISTENERS: usize = 2;
/// Connections that wait to be accepted.
const BACKLOG: libc::c_int = 128;

/// Room for a control message with a few descriptors more than expected, so
/// that a longer message is seen as wrong and not cut.
#[repr(C)]
union Control {
    _align: libc::cmsghdr,
    bytes: [u8; 64],
}

/// The ends of a new socket pair: for the parent and for the child. Both are
/// close-on-exec; the parent's end does not block.
pub(crate) fn channel() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds: [RawFd; 2] = [-1; 2];
    // SAFETY: `fds` is a valid out-array of two descriptors.
    let r = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call above returned both descriptors to us; nothing else
    // owns them.
    let (parent, child) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // SAFETY: integer-only call on a descriptor we own. The only status flag
    // of a new socket is its access mode, which F_SETFL ignores.
    if unsafe { libc::fcntl(parent.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((parent, child))
}

/// What the child needs to open and send the listeners, prepared before the
/// fork.
pub(crate) struct Listeners {
    channel: OwnedFd,
    addresses: Vec<libc::sockaddr_in>,
}

impl Listeners {
    /// Listeners on `127.0.0.1` at `ports`, sent through `channel` in this
    /// order.
    pub(crate) fn new(channel: OwnedFd, ports: &[u16]) -> Self {
        debug_assert!(ports.len() <= MAX_LISTENERS);
        let address = |port: &u16| libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(std::net::Ipv4Addr::LOCALHOST).to_be(),
            },
            sin_zero: [0; 8],
        };
        Self {
            channel,
            addresses: ports.iter().take(MAX_LISTENERS).map(address).collect(),
        }
    }

    /// Bring the loopback interface up, open the listeners and send them.
    ///
    /// # Safety
    /// Must be called in a forked child before `exec`, inside a network
    /// namespace that it has just entered.
    pub(crate) unsafe fn open(&self) -> io::Result<()> {
        // SAFETY: the contract of this function.
        unsafe {
            raise_loopback()?;
            self.open_and_send()
        }
    }

    /// Open the listeners and send them to the parent.
    ///
    /// Async-signal-safe: raw syscalls on data prepared before the fork and on
    /// the stack; no allocation, no locks. A descriptor that is open when a
    /// step fails is closed by the exit of the child.
    ///
    /// # Safety
    /// Must be called in a forked child before `exec`, inside its own network
    /// namespace with a loopback interface that is up.
    unsafe fn open_and_send(&self) -> io::Result<()> {
        let mut fds: [RawFd; MAX_LISTENERS] = [-1; MAX_LISTENERS];
        for (fd, address) in fds.iter_mut().zip(&self.addresses) {
            // SAFETY: integer-only syscall.
            *fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            if *fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `address` is a live `sockaddr_in` of the length given.
            let bound = unsafe {
                libc::bind(
                    *fd,
                    std::ptr::from_ref(address).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            // SAFETY: integer-only syscall on the descriptor opened above.
            if bound != 0 || unsafe { libc::listen(*fd, BACKLOG) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }

        let count = self.addresses.len();
        let payload = std::mem::size_of::<RawFd>() * count;
        let mut byte = 0u8;
        let mut iov = libc::iovec {
            iov_base: std::ptr::from_mut(&mut byte).cast(),
            iov_len: 1,
        };
        let mut control = Control { bytes: [0; 64] };
        // SAFETY: an all-zero `msghdr` is valid. `control` is aligned for a
        // `cmsghdr` and larger than CMSG_SPACE of `MAX_LISTENERS` descriptors,
        // so CMSG_FIRSTHDR and CMSG_DATA point into it, with room for
        // `payload` bytes. All buffers live until `sendmsg` returns, and
        // `fds[..count]` are open.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = std::ptr::from_mut(&mut control).cast();
            msg.msg_controllen = libc::CMSG_SPACE(payload as libc::c_uint) as _;
            let header = libc::CMSG_FIRSTHDR(&msg);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(payload as libc::c_uint) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(header),
                payload,
            );
            if libc::sendmsg(self.channel.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) != 1 {
                return Err(io::Error::last_os_error());
            }
        }
        // The program must not find them, however it is started.
        for fd in &fds[..count] {
            // SAFETY: descriptors opened above, not used after this.
            unsafe { libc::close(*fd) };
        }
        Ok(())
    }
}

/// Bring the loopback interface of the current network namespace up, which
/// gives it `127.0.0.1` and `::1`.
///
/// Async-signal-safe: raw syscalls on stack data.
///
/// # Safety
/// Must be called in a forked child that has just entered a network namespace
/// of its own: it changes that namespace.
pub(crate) unsafe fn raise_loopback() -> io::Result<()> {
    // SAFETY: integer-only syscall.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: an all-zero `ifreq` is valid.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    request.ifr_name[0] = b'l' as libc::c_char;
    request.ifr_name[1] = b'o' as libc::c_char;
    // SAFETY: `fd` is open and `request` a live `ifreq` with a terminated
    // name; both requests read or write its flags, which SIOCGIFFLAGS set
    // before they are read here.
    let r = unsafe {
        let r = libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut request);
        if r == 0 {
            request.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &request)
        } else {
            r
        }
    };
    let result = if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    // SAFETY: closing the descriptor opened above.
    unsafe { libc::close(fd) };
    result
}

/// Take the listeners from the parent's end of a [`channel`]. `Ok(None)`: the
/// child is gone without sending them. Descriptors of a message that is not
/// the expected one are closed.
pub(crate) fn receive(channel: &impl AsRawFd, expected: usize) -> io::Result<Option<Vec<OwnedFd>>> {
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: std::ptr::from_mut(&mut byte).cast(),
        iov_len: 1,
    };
    let mut control = Control { bytes: [0; 64] };
    let mut fds: Vec<OwnedFd> = Vec::new();
    // SAFETY: an all-zero `msghdr` is valid; the buffers it names live until
    // the end of this block. The control buffer is aligned for a `cmsghdr`,
    // and the kernel sets `msg_controllen` to what it wrote, which bounds the
    // CMSG_* walk. Every descriptor in an SCM_RIGHTS message was just
    // installed for this process and is owned by nobody else; they are read
    // unaligned.
    let (received, flags) = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = std::ptr::from_mut(&mut control).cast();
        msg.msg_controllen = std::mem::size_of::<Control>() as _;
        let received = libc::recvmsg(channel.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC);
        if received < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut header = libc::CMSG_FIRSTHDR(&msg);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let bytes = (*header).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let data = libc::CMSG_DATA(header).cast::<RawFd>();
                for i in 0..bytes / std::mem::size_of::<RawFd>() {
                    fds.push(OwnedFd::from_raw_fd(data.add(i).read_unaligned()));
                }
            }
            header = libc::CMSG_NXTHDR(&msg, header);
        }
        (received, msg.msg_flags)
    };
    if received == 0 {
        return Ok(None);
    }
    if flags & libc::MSG_CTRUNC != 0 || fds.len() != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected message from the sandboxed child",
        ));
    }
    Ok(Some(fds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_child_that_is_gone_is_not_waited_for() {
        let (parent, child) = channel().unwrap();
        let err = receive(&parent, 1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        drop(Listeners::new(child, &[1]));
        assert!(receive(&parent, 1).unwrap().is_none());
    }

    #[test]
    fn listeners_arrive_in_order_and_only_in_the_expected_number() {
        // Any free ports; the listeners are opened in this namespace.
        let free = || {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let ports = [free(), free()];
        let (parent, child) = channel().unwrap();
        let listeners = Listeners::new(child, &ports);
        // SAFETY: nothing here depends on being in a forked child; the
        // function only opens, sends and closes descriptors.
        unsafe { listeners.open_and_send().unwrap() };
        let fds = receive(&parent, 2).unwrap().unwrap();
        for (fd, port) in fds.into_iter().zip(ports) {
            let listener = std::net::TcpListener::from(fd);
            assert_eq!(listener.local_addr().unwrap().port(), port);
            std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            listener.accept().unwrap();
        }
        // SAFETY: as above; the ports are free again.
        unsafe { listeners.open_and_send().unwrap() };
        assert!(receive(&parent, 1).is_err());
    }
}
