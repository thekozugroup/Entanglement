//! A pseudo terminal for a test.

use std::ffi::{c_char, c_int, CStr};
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::sync::{Arc, Mutex};

const O_RDWR: c_int = 0o2;
const O_NOCTTY: c_int = 0o400;
const TCOON: c_int = 1;

extern "C" {
    fn posix_openpt(flags: c_int) -> c_int;
    fn grantpt(fd: c_int) -> c_int;
    fn unlockpt(fd: c_int) -> c_int;
    fn ptsname_r(fd: c_int, name: *mut c_char, len: usize) -> c_int;
    fn tcflow(fd: c_int, action: c_int) -> c_int;
}

pub struct Terminal {
    /// The side of the programs.
    side: File,
    /// The side of the user.
    keys: File,
    text: Arc<Mutex<Vec<u8>>>,
}

impl Terminal {
    /// Everything written to it is read at once.
    pub fn open() -> Self {
        let mut name: [c_char; 64] = [0; 64];
        // SAFETY: valid flags; the result is checked.
        let fd = unsafe { posix_openpt(O_RDWR | O_NOCTTY) };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: a new descriptor that nobody else has.
        let mut user = unsafe { File::from_raw_fd(fd) };
        // SAFETY: a live descriptor, and a buffer with its length.
        let named = unsafe {
            grantpt(fd) == 0
                && unlockpt(fd) == 0
                && ptsname_r(fd, name.as_mut_ptr(), name.len()) == 0
        };
        assert!(named, "{}", std::io::Error::last_os_error());
        // SAFETY: `ptsname_r` succeeded, so the name ends with a zero.
        let name = unsafe { CStr::from_ptr(name.as_ptr()) }.to_str().unwrap();
        // `std` does not set O_NOCTTY. A test process leads no session, so it
        // cannot get a controlling terminal.
        let side = OpenOptions::new()
            .read(true)
            .write(true)
            .open(name)
            .unwrap();
        let keys = user.try_clone().unwrap();
        let text = Arc::new(Mutex::new(Vec::new()));
        let read = text.clone();
        std::thread::spawn(move || {
            let mut buf = [0; 4096];
            while let Ok(n @ 1..) = user.read(&mut buf) {
                read.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
        Self { side, keys, text }
    }

    /// For the stdio of a program.
    pub fn side(&self) -> File {
        self.side.try_clone().unwrap()
    }

    /// Let output through again after `tcflow(TCOOFF)`.
    pub fn resume(&self) {
        // SAFETY: a live descriptor.
        assert_eq!(unsafe { tcflow(self.side.as_raw_fd(), TCOON) }, 0);
    }

    /// Press keys. The terminal turns some of them into signals.
    pub fn press(&self, keys: &str) {
        (&self.keys).write_all(keys.as_bytes()).unwrap();
    }

    /// What was written so far.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.text.lock().unwrap()).into_owned()
    }
}
