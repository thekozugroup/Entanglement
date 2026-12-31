//! Test helper for `entangle-sandbox`'s integration tests — not shipped.
//!
//! Speaks the native-plugin frame protocol. The request is a command:
//!
//! | request              | behaviour                                              |
//! |----------------------|--------------------------------------------------------|
//! | `echo:<text>`        | ok(text)                                               |
//! | `read:<path>`        | ok(contents) or err("errno=N ...")                     |
//! | `write:<path>=<data>`| create/truncate + write; ok("written") or err(errno)   |
//! | `connect:<addr>`     | TCP connect; ok("connected") or err(errno)             |
//! | `udp:<addr>`         | UDP socket + send_to; ok("sent") or err(errno)         |
//! | `proxy:<host:port>`  | `CONNECT` through `$HTTPS_PROXY` to an echo server; ok("echoed") or err(status and body) |
//! | `bind:<addr>`        | TCP listen; ok("listening") or err(errno)              |
//! | `local-server`       | listen on 127.0.0.1 and connect to it; ok("served")    |
//! | `mptcp`              | `socket(AF_INET, SOCK_STREAM, IPPROTO_MPTCP)`          |
//! | `fastopen:<addr>`    | `sendto(addr, MSG_FASTOPEN)` on a TCP socket; ok("sent") or err(errno) |
//! | `fds`                | ok(numbers of the open descriptors above stderr)       |
//! | `nofile`             | ok(soft limit of open descriptors)                     |
//! | `pty`                | open a pseudo terminal pair; ok("pty") or err(errno)   |
//! | `socketpair:<n>`     | `socketpair(AF_UNIX, n)`; ok("pair") or err(errno)     |
//! | `abstract:<name>`    | connect to an abstract Unix socket                     |
//! | `unix:<path>`        | Unix-socket connect; ok("connected") or err(errno)     |
//! | `unix-dgram:<path>`  | `socketpair(AF_UNIX, SOCK_DGRAM)` + `sendto(path)`     |
//! | `unshare`            | `unshare(CLONE_NEWUSER\|CLONE_NEWNET)`; ok or err(errno) |
//! | `prlimit:<pid>`      | set `pid`'s RLIMIT_NOFILE soft limit to 123            |
//! | `renice:<pid>`       | `setpriority(PRIO_PROCESS, pid, 19)`: allowed for the process itself, whatever its value is |
//! | `keyring:<desc>`     | search the session keyring for user key `desc`, read it |
//! | `caps`               | ok("eff=.. prm=.. inh=.. bnd=N amb=N") (sets in hex, counts) |
//! | `raw`                | `socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)`              |
//! | `setsid`             | fork; the grandchild calls `setsid()`; ok("escaped") or err(errno) |
//! | `ioctl:<path>`        | open read-write, `ioctl(TCGETS)`; err(errno) (ENOTTY = allowed, not a tty) |
//! | `thread`             | spawn and join a thread; ok("joined")                  |
//! | `sleep:<ms>`         | sleep, then ok("slept")                                |
//! | `big:<n>`            | announce an ok frame of n bytes, then stream zeros     |
//! | `fail:<msg>`         | err(msg)                                               |
//! | `exit:<code>`        | log "exiting with <code>" to stderr, exit, no response |
//! | `stderr:<text>`      | write text to stderr, then ok("logged")                |
//! | `env:<NAME>`         | ok(value) or err("unset")                              |
//! | `linger`             | ok("lingering"), then ignore EOF and sleep forever     |
//! | `getrlimit:<name>`   | ok("<soft> <hard>")                                    |
//! | `threads:<n>`        | start up to n threads that stay; ok(number started)    |
//! | `meet:<dir>:<k>:<n>` | the same, once k processes wait in dir                 |
//! | `procs:<n>`          | the same with child processes                          |
//! | `fill:<path>:<n>`    | write a file of n bytes; ok("filled") or err(errno)    |
//! | `memory:<n>:<mib>`   | fill so much memory in each of n processes, then wait   |
//! | `spin:<n>`           | compute without end in n processes                     |
//! | `half:<request>`     | announce an ok frame of 64 bytes, write some of it, then do that request; `half:exit:3` ends |
//!
//! Started as `testchild drive <processes> <request>...` it is not the child
//! but the supervisor: it runs one invocation for each request, all at the
//! same time, with that process limit, and prints one line for each. The tests
//! start it as another user, because the kernel does not limit root.
//!
//! Errors carry the raw OS errno (`errno=13 ...`) so tests can assert on the
//! exact denial (EACCES, ENETUNREACH, ...).

use std::io::{self, Read, Write};
use std::time::Duration;

fn errno_msg(e: &io::Error) -> String {
    format!("errno={} {e}", e.raw_os_error().unwrap_or(-1))
}

fn handle(req: &str) -> Result<Vec<u8>, String> {
    let (cmd, arg) = req.split_once(':').unwrap_or((req, ""));
    match cmd {
        "echo" => Ok(arg.as_bytes().to_vec()),
        "read" => std::fs::read(arg).map_err(|e| errno_msg(&e)),
        "write" => {
            let (path, data) = arg.split_once('=').unwrap_or((arg, ""));
            std::fs::write(path, data)
                .map(|()| b"written".to_vec())
                .map_err(|e| errno_msg(&e))
        }
        "connect" => {
            let addr = arg.parse().map_err(|e| format!("bad addr: {e}"))?;
            std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))
                .map(|_| b"connected".to_vec())
                .map_err(|e| errno_msg(&e))
        }
        "udp" => {
            let sock = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| errno_msg(&e))?;
            sock.send_to(b"ping", arg)
                .map(|_| b"sent".to_vec())
                .map_err(|e| errno_msg(&e))
        }
        "unix" => {
            #[cfg(unix)]
            {
                std::os::unix::net::UnixStream::connect(arg)
                    .map(|_| b"connected".to_vec())
                    .map_err(|e| errno_msg(&e))
            }
            #[cfg(not(unix))]
            {
                Err("unsupported".into())
            }
        }
        "proxy" => through_proxy(arg),
        "bind" => std::net::TcpListener::bind(arg)
            .map(|_| b"listening".to_vec())
            .map_err(|e| errno_msg(&e)),
        "local-server" => {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| errno_msg(&e))?;
            let addr = listener.local_addr().map_err(|e| errno_msg(&e))?;
            let _client = std::net::TcpStream::connect(addr).map_err(|e| errno_msg(&e))?;
            listener.accept().map_err(|e| errno_msg(&e))?;
            Ok(b"served".to_vec())
        }
        "mptcp" => open_socket(libc::AF_INET, libc::SOCK_STREAM, 262),
        "fastopen" => fast_open(arg),
        "fds" => {
            let open: Vec<String> = (3..1024)
                // SAFETY: fcntl on any integer; EBADF for a closed one.
                .filter(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
                .map(|fd| fd.to_string())
                .collect();
            Ok(open.join(",").into_bytes())
        }
        "nofile" => {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: valid out-pointer.
            if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
                return Err(errno_msg(&io::Error::last_os_error()));
            }
            Ok(limit.rlim_cur.to_string().into_bytes())
        }
        "pty" => pty(),
        "socketpair" => {
            let ty: libc::c_int = arg.parse().map_err(|e| format!("bad type: {e}"))?;
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: `fds` is a valid out-array of two descriptors.
            if unsafe { libc::socketpair(libc::AF_UNIX, ty, 0, fds.as_mut_ptr()) } != 0 {
                return Err(errno_msg(&io::Error::last_os_error()));
            }
            Ok(b"pair".to_vec())
        }
        "abstract" => abstract_connect(arg),
        "unix-dgram" => unix_dgram(arg),
        "unshare" => {
            #[cfg(target_os = "linux")]
            {
                // SAFETY: integer-only syscall; this helper is single-threaded.
                if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } == 0 {
                    Ok(b"unshared".to_vec())
                } else {
                    Err(errno_msg(&io::Error::last_os_error()))
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err("unsupported".into())
            }
        }
        "prlimit" => {
            #[cfg(target_os = "linux")]
            {
                let pid: libc::pid_t = arg.parse().map_err(|e| format!("bad pid: {e}"))?;
                let mut old = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: NULL new limit; `old` is a valid out-pointer.
                if unsafe { libc::prlimit(pid, libc::RLIMIT_NOFILE, std::ptr::null(), &mut old) }
                    != 0
                {
                    return Err(errno_msg(&io::Error::last_os_error()));
                }
                let new = libc::rlimit {
                    rlim_cur: 123.min(old.rlim_max),
                    rlim_max: old.rlim_max,
                };
                // SAFETY: valid in-pointer; NULL old limit.
                if unsafe { libc::prlimit(pid, libc::RLIMIT_NOFILE, &new, std::ptr::null_mut()) }
                    != 0
                {
                    return Err(errno_msg(&io::Error::last_os_error()));
                }
                Ok(b"set".to_vec())
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err("unsupported".into())
            }
        }
        "renice" => {
            let pid: libc::id_t = arg.parse().map_err(|e| format!("bad pid: {e}"))?;
            // SAFETY: integer-only libc call.
            if unsafe { libc::setpriority(libc::PRIO_PROCESS, pid, 19) } != 0 {
                return Err(errno_msg(&io::Error::last_os_error()));
            }
            Ok(b"reniced".to_vec())
        }
        "keyring" => keyring_read(arg),
        "caps" => caps(),
        "ioctl" => ioctl_tcgets(arg),
        "tiocsti" => ioctl_tiocsti(arg),
        "setsid" => {
            // SAFETY: this helper is single-threaded, so the child may run
            // arbitrary code; it only calls setsid and _exit.
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                return Err(errno_msg(&io::Error::last_os_error()));
            }
            if pid == 0 {
                // SAFETY: plain syscalls in the forked child.
                unsafe {
                    let code = if libc::setsid() < 0 {
                        io::Error::last_os_error().raw_os_error().unwrap_or(1)
                    } else {
                        0
                    };
                    libc::_exit(code);
                }
            }
            let mut status = 0;
            // SAFETY: waiting for the child forked above.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            match libc::WEXITSTATUS(status) {
                0 => Ok(b"escaped".to_vec()),
                e => Err(format!("errno={e} setsid failed")),
            }
        }
        "raw" => {
            // SAFETY: integer-only libc call.
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
            if fd < 0 {
                return Err(errno_msg(&io::Error::last_os_error()));
            }
            // SAFETY: closing the descriptor just created.
            unsafe { libc::close(fd) };
            Ok(b"raw".to_vec())
        }
        "thread" => std::thread::Builder::new()
            .spawn(|| 42)
            .map_err(|e| errno_msg(&e))?
            .join()
            .map(|_| b"joined".to_vec())
            .map_err(|_| "thread panicked".to_owned()),
        "sleep" => {
            let ms: u64 = arg.parse().map_err(|e| format!("bad ms: {e}"))?;
            std::thread::sleep(Duration::from_millis(ms));
            Ok(b"slept".to_vec())
        }
        "getrlimit" => getrlimit(arg),
        "threads" => threads(arg),
        "meet" => {
            let mut parts = arg.splitn(3, ':');
            let (Some(dir), Some(k), Some(n)) = (parts.next(), parts.next(), parts.next()) else {
                return Err("usage: meet:<dir>:<k>:<n>".into());
            };
            let k: usize = k.parse().map_err(|e| format!("bad number: {e}"))?;
            meet(dir, "ready", k)?;
            let started = threads(n);
            // Nobody leaves before the others have counted.
            meet(dir, "done", k)?;
            started
        }
        "procs" => procs(arg),
        "fill" => {
            let (path, n) = arg.rsplit_once(':').ok_or("usage: fill:<path>:<n>")?;
            let n: u64 = n.parse().map_err(|e| format!("bad number: {e}"))?;
            let mut f = std::fs::File::create(path).map_err(|e| errno_msg(&e))?;
            io::copy(&mut io::repeat(7).take(n), &mut f)
                .map(|_| b"filled".to_vec())
                .map_err(|e| errno_msg(&e))
        }
        "memory" => {
            let (n, mib) = arg.split_once(':').ok_or("usage: memory:<n>:<mib>")?;
            let n: u32 = n.parse().map_err(|e| format!("bad number: {e}"))?;
            let mib: usize = mib.parse().map_err(|e| format!("bad number: {e}"))?;
            for _ in 1..n {
                // SAFETY: this helper is single-threaded here.
                if unsafe { libc::fork() } == 0 {
                    break;
                }
            }
            let filled = std::hint::black_box(vec![7u8; mib << 20]);
            std::thread::sleep(Duration::from_secs(20));
            Ok(filled.len().to_string().into_bytes())
        }
        "spin" => {
            let n: u32 = arg.parse().map_err(|e| format!("bad number: {e}"))?;
            for _ in 1..n {
                // SAFETY: this helper is single-threaded here; the child
                // computes until it is killed.
                if unsafe { libc::fork() } == 0 {
                    break;
                }
            }
            let mut x = 0u64;
            loop {
                x = std::hint::black_box(x.wrapping_add(1));
            }
        }
        "fail" => Err(arg.to_owned()),
        "stderr" => {
            eprintln!("{arg}");
            Ok(b"logged".to_vec())
        }
        "env" => std::env::var(arg)
            .map(String::into_bytes)
            .map_err(|_| "unset".to_owned()),
        other => Err(format!("unknown command {other:?}")),
    }
}

#[cfg(target_os = "linux")]
fn getrlimit(name: &str) -> Result<Vec<u8>, String> {
    let resource = match name {
        "core" => libc::RLIMIT_CORE,
        "as" => libc::RLIMIT_AS,
        "cpu" => libc::RLIMIT_CPU,
        "nofile" => libc::RLIMIT_NOFILE,
        "fsize" => libc::RLIMIT_FSIZE,
        "nproc" => libc::RLIMIT_NPROC,
        _ => return Err(format!("unknown limit {name:?}")),
    };
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid out-pointer.
    if unsafe { libc::getrlimit(resource, &mut l) } != 0 {
        return Err(errno_msg(&io::Error::last_os_error()));
    }
    Ok(format!("{} {}", l.rlim_cur, l.rlim_max).into_bytes())
}

#[cfg(not(target_os = "linux"))]
fn getrlimit(_name: &str) -> Result<Vec<u8>, String> {
    Err("unsupported".into())
}

/// Start up to `n` threads that stay until the process ends. Their stacks are
/// small, so that a limit on memory is not what stops them.
fn threads(n: &str) -> Result<Vec<u8>, String> {
    let n: usize = n.parse().map_err(|e| format!("bad number: {e}"))?;
    let started = (0..n)
        .take_while(|_| {
            std::thread::Builder::new()
                .stack_size(64 * 1024)
                .spawn(|| loop {
                    std::thread::park();
                })
                .is_ok()
        })
        .count();
    Ok(started.to_string().into_bytes())
}

/// Wait until `k` processes came to this point.
fn meet(dir: &str, point: &str, k: usize) -> Result<(), String> {
    let mine = format!("{dir}/{point}-{}", std::process::id());
    std::fs::write(mine, "").map_err(|e| errno_msg(&e))?;
    for _ in 0..3000 {
        let here = std::fs::read_dir(dir)
            .map_err(|e| errno_msg(&e))?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(point))
            .count();
        if here >= k {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(format!("nobody else came to {point:?}"))
}

/// Start up to `n` child processes, then end them.
#[cfg(unix)]
fn procs(n: &str) -> Result<Vec<u8>, String> {
    let n: usize = n.parse().map_err(|e| format!("bad number: {e}"))?;
    let mut children = Vec::new();
    for _ in 0..n {
        // SAFETY: this helper is single-threaded here; the child only waits
        // for its end.
        match unsafe { libc::fork() } {
            0 => loop {
                // SAFETY: no arguments.
                unsafe { libc::pause() };
            },
            pid if pid > 0 => children.push(pid),
            _ => break,
        }
    }
    for pid in &children {
        let mut status = 0;
        // SAFETY: our own child, which is not waited for yet.
        unsafe {
            libc::kill(*pid, libc::SIGKILL);
            libc::waitpid(*pid, &mut status, 0);
        }
    }
    Ok(children.len().to_string().into_bytes())
}

#[cfg(not(unix))]
fn procs(_n: &str) -> Result<Vec<u8>, String> {
    Err("unsupported".into())
}

/// Ask the proxy named in the environment for a tunnel to `target`, an echo
/// server, and use it. The error is the status code and the body.
fn through_proxy(target: &str) -> Result<Vec<u8>, String> {
    let url = std::env::var("HTTPS_PROXY").map_err(|_| "HTTPS_PROXY is not set".to_owned())?;
    let rest = url.strip_prefix("http://").ok_or("not an http proxy")?;
    let (login, address) = match rest.rsplit_once('@') {
        Some((login, address)) => (Some(login), address),
        None => (None, rest),
    };
    let mut s = std::net::TcpStream::connect(address).map_err(|e| errno_msg(&e))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
    let mut request = format!("CONNECT {target} HTTP/1.1\r\n");
    if let Some(login) = login {
        request.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64(login.as_bytes())
        ));
    }
    request.push_str("\r\n");
    s.write_all(request.as_bytes()).map_err(|e| errno_msg(&e))?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte).map_err(|e| errno_msg(&e))? == 0 {
            return Err("the proxy closed the connection".into());
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let status = head.split(' ').nth(1).unwrap_or_default().to_owned();
    if status != "200" {
        let mut body = String::new();
        let _ = s.read_to_string(&mut body);
        return Err(format!("status={status} {}", body.trim_end()));
    }
    s.write_all(b"ping").map_err(|e| errno_msg(&e))?;
    let mut echo = [0u8; 4];
    s.read_exact(&mut echo).map_err(|e| errno_msg(&e))?;
    if &echo != b"ping" {
        return Err("wrong echo".into());
    }
    Ok(b"echoed".to_vec())
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .chain([0u8; 2].iter())
            .take(3)
            .fold(0u32, |n, b| n << 8 | u32::from(*b));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(DIGITS[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn open_socket(
    family: libc::c_int,
    ty: libc::c_int,
    protocol: libc::c_int,
) -> Result<Vec<u8>, String> {
    // SAFETY: integer-only libc call.
    let fd = unsafe { libc::socket(family, ty, protocol) };
    if fd < 0 {
        return Err(errno_msg(&io::Error::last_os_error()));
    }
    // SAFETY: closing the descriptor just created.
    unsafe { libc::close(fd) };
    Ok(b"socket".to_vec())
}

/// Open a TCP connection to the IPv4 address `target` with the data of a
/// `sendto`, without `connect`.
#[cfg(target_os = "linux")]
fn fast_open(target: &str) -> Result<Vec<u8>, String> {
    let target: std::net::SocketAddrV4 = target.parse().map_err(|e| format!("bad addr: {e}"))?;
    // SAFETY: integer-only libc call.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(errno_msg(&io::Error::last_os_error()));
    }
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: target.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(*target.ip()).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: valid descriptor, buffer and address of the stated length.
    let n = unsafe {
        libc::sendto(
            fd,
            b"ping".as_ptr().cast(),
            4,
            libc::MSG_FASTOPEN | libc::MSG_NOSIGNAL,
            std::ptr::from_ref(&addr).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let result = if n < 0 {
        Err(errno_msg(&io::Error::last_os_error()))
    } else {
        Ok(b"sent".to_vec())
    };
    // SAFETY: closing the descriptor just created.
    unsafe { libc::close(fd) };
    result
}

#[cfg(not(target_os = "linux"))]
fn fast_open(_target: &str) -> Result<Vec<u8>, String> {
    Err("unsupported".into())
}

/// Open a pseudo terminal the way a shell or a test runner does.
fn pty() -> Result<Vec<u8>, String> {
    let (mut master, mut slave) = (0, 0);
    // SAFETY: valid out-pointers; name, attributes and size are optional.
    let r = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if r != 0 {
        return Err(errno_msg(&io::Error::last_os_error()));
    }
    Ok(b"pty".to_vec())
}

#[cfg(target_os = "linux")]
fn abstract_connect(name: &str) -> Result<Vec<u8>, String> {
    use std::os::linux::net::SocketAddrExt as _;
    let addr =
        std::os::unix::net::SocketAddr::from_abstract_name(name).map_err(|e| errno_msg(&e))?;
    std::os::unix::net::UnixStream::connect_addr(&addr)
        .map(|_| b"connected".to_vec())
        .map_err(|e| errno_msg(&e))
}

#[cfg(not(target_os = "linux"))]
fn abstract_connect(_name: &str) -> Result<Vec<u8>, String> {
    Err("unsupported".into())
}

/// `socketpair(AF_UNIX, SOCK_DGRAM)`, then send "escaped" from one end to the
/// path-named datagram socket at `path`.
#[cfg(target_os = "linux")]
fn unix_dgram(path: &str) -> Result<Vec<u8>, String> {
    use std::os::unix::ffi::OsStrExt;
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a valid out-array of two descriptors.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) } != 0 {
        return Err(errno_msg(&io::Error::last_os_error()));
    }
    // SAFETY: an all-zero sockaddr_un is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = std::ffi::OsStr::new(path).as_bytes();
    if bytes.len() >= addr.sun_path.len() {
        return Err("path too long".into());
    }
    for (d, s) in addr.sun_path.iter_mut().zip(bytes) {
        *d = *s as libc::c_char;
    }
    let msg = b"escaped";
    // SAFETY: valid descriptor, buffer and address of the stated length.
    let n = unsafe {
        libc::sendto(
            fds[0],
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&addr as *const libc::sockaddr_un).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if n < 0 {
        return Err(errno_msg(&io::Error::last_os_error()));
    }
    Ok(b"sent".to_vec())
}

#[cfg(not(target_os = "linux"))]
fn unix_dgram(_path: &str) -> Result<Vec<u8>, String> {
    Err("unsupported".into())
}

/// `keyctl(KEYCTL_SEARCH, KEY_SPEC_SESSION_KEYRING, "user", desc)` then
/// `KEYCTL_READ`: what a plugin would do to lift a secret from the
/// keyring it inherited.
#[cfg(target_os = "linux")]
fn keyring_read(desc: &str) -> Result<Vec<u8>, String> {
    const KEYCTL_SEARCH: libc::c_long = 10;
    const KEYCTL_READ: libc::c_long = 11;
    const KEY_SPEC_SESSION_KEYRING: libc::c_long = -3;
    let desc = std::ffi::CString::new(desc).map_err(|e| e.to_string())?;
    // SAFETY: NUL-terminated strings that outlive the call.
    let id = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_SEARCH,
            KEY_SPEC_SESSION_KEYRING,
            c"user".as_ptr(),
            desc.as_ptr(),
            0 as libc::c_long,
        )
    };
    if id < 0 {
        return Err(errno_msg(&io::Error::last_os_error()));
    }
    let mut buf = vec![0u8; 256];
    // SAFETY: `buf` is a live buffer of the stated length.
    let n = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_READ,
            id,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    if n < 0 {
        return Err(errno_msg(&io::Error::last_os_error()));
    }
    buf.truncate((n as usize).min(256));
    Ok(buf)
}

#[cfg(not(target_os = "linux"))]
fn keyring_read(_desc: &str) -> Result<Vec<u8>, String> {
    Err("unsupported".into())
}

/// The capability sets of this process: effective/permitted/inheritable (hex
/// bitmasks from `capget`), and how many capabilities remain in the bounding
/// and ambient sets.
#[cfg(target_os = "linux")]
fn caps() -> Result<Vec<u8>, String> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut hdr = Header {
        version: 0x2008_0522, // _LINUX_CAPABILITY_VERSION_3
        pid: 0,
    };
    let mut data = [Data::default(); 2];
    // SAFETY: valid header and a two-element data array (version 3).
    if unsafe { libc::syscall(libc::SYS_capget, &mut hdr, data.as_mut_ptr()) } != 0 {
        return Err(errno_msg(&io::Error::last_os_error()));
    }
    let wide = |f: fn(&Data) -> u32| (u64::from(f(&data[1])) << 32) | u64::from(f(&data[0]));
    let count = |op: libc::c_int, sub: libc::c_ulong| {
        (0..64u64)
            .filter(|c| {
                // SAFETY: integer-only prctl.
                let r = unsafe {
                    if op == libc::PR_CAPBSET_READ {
                        libc::prctl(op, *c as libc::c_ulong, 0, 0, 0)
                    } else {
                        libc::prctl(op, sub, *c as libc::c_ulong, 0, 0)
                    }
                };
                r == 1
            })
            .count()
    };
    Ok(format!(
        "eff={:x} prm={:x} inh={:x} bnd={} amb={}",
        wide(|d| d.effective),
        wide(|d| d.permitted),
        wide(|d| d.inheritable),
        count(libc::PR_CAPBSET_READ, 0),
        count(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_IS_SET as libc::c_ulong
        ),
    )
    .into_bytes())
}

#[cfg(not(target_os = "linux"))]
fn caps() -> Result<Vec<u8>, String> {
    Err("unsupported".into())
}

/// Open `path` read-write and issue `TCGETS` on it.
#[cfg(target_os = "linux")]
fn ioctl_tcgets(path: &str) -> Result<Vec<u8>, String> {
    use std::os::fd::AsRawFd;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| errno_msg(&e))?;
    // SAFETY: an all-zero termios is a valid out-buffer.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: valid descriptor and out-pointer for TCGETS.
    if unsafe { libc::ioctl(f.as_raw_fd(), libc::TCGETS, &mut t) } != 0 {
        return Err(errno_msg(&io::Error::last_os_error()));
    }
    Ok(b"tty".to_vec())
}

/// `ioctl(TIOCSTI)` on `path`, which need not be a terminal: on a
/// non-terminal the kernel answers ENOTTY, so EPERM shows a filter.
#[cfg(target_os = "linux")]
fn ioctl_tiocsti(path: &str) -> Result<Vec<u8>, String> {
    use std::os::fd::AsRawFd;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| errno_msg(&e))?;
    let c: libc::c_char = b'x' as libc::c_char;
    // SAFETY: valid descriptor and a pointer to one byte, as TIOCSTI takes.
    if unsafe { libc::ioctl(f.as_raw_fd(), libc::TIOCSTI, &c) } != 0 {
        return Err(errno_msg(&io::Error::last_os_error()));
    }
    Ok(b"injected".to_vec())
}

#[cfg(not(target_os = "linux"))]
fn ioctl_tiocsti(_path: &str) -> Result<Vec<u8>, String> {
    Err("unsupported".into())
}

#[cfg(not(target_os = "linux"))]
fn ioctl_tcgets(_path: &str) -> Result<Vec<u8>, String> {
    Err("unsupported".into())
}

/// See the module docs. A request that starts with `meet:` gets its directory
/// as a writable scope.
#[cfg(target_os = "linux")]
fn drive(processes: &str, requests: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use entangle_sandbox::{
        plan, probe, sandboxed_command, InvokeLimits, Policy, SandboxProfile, Supervisor,
    };
    println!("host: {}", probe().describe());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let mut running = Vec::new();
    for request in requests {
        let mut profile = SandboxProfile::new(std::env::current_exe()?);
        profile.limits.max_processes = Some(processes.parse()?);
        profile.limits.address_space_bytes = None;
        if let Some(dir) = request
            .strip_prefix("meet:")
            .and_then(|r| r.split(':').next())
        {
            profile = profile.read_write(dir);
        }
        let plan = plan(&profile, probe(), Policy::default())?;
        println!("nproc: {}", plan.nproc);
        let cmd = sandboxed_command(&profile, &plan)?;
        let input = request.clone().into_bytes();
        running.push(runtime.spawn(async move {
            Supervisor::new("driven", InvokeLimits::default())
                .invoke(cmd, &input)
                .await
        }));
    }
    for r in running {
        match runtime.block_on(r)? {
            Ok(out) => println!("ok: {}", String::from_utf8_lossy(&out)),
            Err(e) => println!("err: {e}"),
        }
    }
    Ok(())
}

fn main() {
    #[cfg(target_os = "linux")]
    {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if let [mode, processes, requests @ ..] = args.as_slice() {
            if mode == "drive" {
                if let Err(e) = drive(processes, requests) {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
                return;
            }
        }
    }
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    loop {
        let mut hdr = [0u8; 4];
        if input.read_exact(&mut hdr).is_err() {
            return; // EOF: done
        }
        let mut req = vec![0u8; u32::from_be_bytes(hdr) as usize];
        if input.read_exact(&mut req).is_err() {
            std::process::exit(3);
        }
        let mut req = String::from_utf8_lossy(&req).into_owned();

        if let Some(rest) = req.strip_prefix("half:") {
            let _ = out.write_all(&65u32.to_be_bytes());
            let _ = out.write_all(b"\0half");
            let _ = out.flush();
            req = rest.to_owned();
        }
        if let Some(code) = req.strip_prefix("exit:") {
            let code: i32 = code.parse().unwrap_or(1);
            eprintln!("exiting with {code}");
            std::process::exit(code);
        }
        if let Some(n) = req.strip_prefix("big:") {
            let n: u32 = n.parse().unwrap_or(u32::MAX - 1);
            let _ = out.write_all(&(n.saturating_add(1)).to_be_bytes());
            let _ = out.write_all(&[0u8]);
            let chunk = [0u8; 65536];
            let mut left = n as usize;
            while left > 0 {
                let k = left.min(chunk.len());
                if out.write_all(&chunk[..k]).is_err() {
                    std::process::exit(0);
                }
                left -= k;
            }
            let _ = out.flush();
            continue;
        }
        if req == "linger" {
            let _ = write_response(&mut out, Ok(b"lingering"));
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }

        let result = handle(&req);
        let r = match &result {
            Ok(b) => write_response(&mut out, Ok(b)),
            Err(m) => write_response(&mut out, Err(m)),
        };
        if r.is_err() {
            return;
        }
    }
}

fn write_response(out: &mut impl Write, r: Result<&[u8], &str>) -> io::Result<()> {
    let (tag, body) = match r {
        Ok(b) => (0u8, b),
        Err(m) => (1u8, m.as_bytes()),
    };
    out.write_all(&((body.len() + 1) as u32).to_be_bytes())?;
    out.write_all(&[tag])?;
    out.write_all(body)?;
    out.flush()
}
