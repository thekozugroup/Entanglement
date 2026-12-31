//! Filesystem helpers for the state files that the daemon, the CLI and
//! several CLI processes at once read and write (`config.toml`,
//! `keyring.toml`, `peers.toml`, ...).
//!
//! | Need | Function |
//! |---|---|
//! | Replace a file so a crash leaves the old or the new content | [`atomic_write`], [`write_private_atomically`] |
//! | Create a private file that must not exist yet, complete or not at all | [`create_private_file`] |
//! | Change a file without losing another process's change | [`FileLock`] around read, change and write |
//! | Leave a file to the user it belongs to | [`check_owner`] before the lock |
//! | Notice that another process replaced a file | [`FileStamp`] |
//! | Read a file whose size and type are not trusted | [`read_regular`], [`read_state_file`], [`read_open_file`] |
//! | Find the state directory of this user | [`home_dir`], [`state_dir`] |
//!
//! The locks are advisory: they protect only against writers that take them
//! too.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, FileExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod home;
pub use home::{home_dir, state_dir};

// ── Atomic replacement ───────────────────────────────────────────────────────

/// Resolve `path` through a symlink, so an edit lands in the real file.
///
/// Dotfile managers commonly symlink `~/.bashrc`; renaming a temp file over
/// the link would replace the link with a regular file and silently detach
/// the user's dotfiles repo. A dangling or non-link path is returned as is.
pub fn resolve_symlink(path: &Path) -> PathBuf {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
        }
        _ => path.to_path_buf(),
    }
}

/// Atomically replace `path` with `bytes`, keeping its permissions.
///
/// Writes a sibling temp file (created owner-only), fsyncs it, gives it the
/// permissions of the existing file (`default_mode` for a new file) and
/// renames it into place, so a crash leaves either the old or the new
/// content, never a torn file. Parent directories are created. A symlink at
/// `path` is followed (see [`resolve_symlink`]).
pub fn atomic_write(path: &Path, bytes: &[u8], default_mode: u32) -> io::Result<()> {
    let target = resolve_symlink(path);
    let mode = match std::fs::metadata(&target) {
        Ok(m) => m.permissions(),
        Err(_) => std::fs::Permissions::from_mode(default_mode),
    };
    replace(&target, bytes, Some(mode))
}

/// Atomically replace `path` with `bytes`, the result always mode 0600
/// whatever the old file's mode was. For private state files. Missing parent
/// directories are created with mode 0700; a symlink at `path` is replaced, not
/// followed.
pub fn write_private_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    create_private_dir(parent_dir(path))?;
    replace(path, bytes, None)
}

/// Create `path` with `bytes` and mode 0600, or fail with
/// [`io::ErrorKind::AlreadyExists`] if anything is there, also a dangling
/// symlink. The file appears with its whole content: a crash or a full disk
/// leaves no empty or short file behind. Missing parent directories are created
/// with mode 0700. Needs a filesystem with hard links.
pub fn create_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    create_private_dir(parent_dir(path))?;
    place(path, bytes, None, |tmp, target| {
        std::fs::hard_link(tmp, target)?;
        // The content is in place; a second name of it is only litter.
        let _ = std::fs::remove_file(tmp);
        Ok(())
    })
}

/// Create `dir` and its missing parents with mode 0700. A directory that
/// exists keeps its mode.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// Refuse to change the state file at `path` if that would take it away from
/// its owner.
///
/// An atomic replacement belongs to whoever writes it, so a private file that
/// root replaces in the state directory of a service is one that the service
/// cannot read any more. Call this before [`FileLock::acquire`]: a lock file
/// created by the wrong user shuts the owner out as well.
///
/// Refused is an existing file (a symlink is followed) of another user, and,
/// for root, a new file in another user's directory. The owner is not kept
/// with `chown` instead: in a directory that another user controls, root could
/// be led to give away a file somewhere else.
pub fn check_owner(path: &Path) -> io::Result<()> {
    check_owner_as(path, rustix::process::geteuid().as_raw())
}

fn check_owner_as(path: &Path, user: u32) -> io::Result<()> {
    let owner = match std::fs::metadata(path) {
        Ok(file) => file.uid(),
        Err(e) if e.kind() == io::ErrorKind::NotFound && user == 0 => {
            match std::fs::metadata(parent_dir(path)) {
                Ok(dir) => dir.uid(),
                // The directory is created too.
                Err(_) => return Ok(()),
            }
        }
        // Whoever reads or creates the file gets this error.
        Err(_) => return Ok(()),
    };
    if owner == user {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "it belongs to user id {owner}, who could not read it after a change by user id \
             {user}; run the command as its owner, for example with `sudo -u '#{owner}'`"
        ),
    ))
}

fn replace(target: &Path, bytes: &[u8], mode: Option<std::fs::Permissions>) -> io::Result<()> {
    std::fs::create_dir_all(parent_dir(target))?;
    place(target, bytes, mode, |tmp, target| {
        std::fs::rename(tmp, target)
    })
}

/// Write a sibling temp file and let `put` give it its final name.
fn place(
    target: &Path,
    bytes: &[u8],
    mode: Option<std::fs::Permissions>,
    put: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    let parent = parent_dir(target);
    let tmp = temp_path(target);
    let result = (|| {
        let mut f = create_private(&tmp)?;
        f.write_all(bytes)?;
        if let Some(mode) = mode {
            f.set_permissions(mode)?;
        }
        f.sync_all()?;
        drop(f);
        put(&tmp, target)
    })();
    match result {
        Ok(()) => {
            // Makes the new name itself durable. Best effort: the content is
            // already in place, and some filesystems refuse to sync a directory.
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Create the temp file owner-only from the start: it holds a copy of the
/// target, which may be private, and another local user could otherwise open
/// it before the final mode is set and keep the descriptor.
fn create_private(tmp: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp)
}

/// A sibling temp name that no other writer uses: process id, time and a
/// counter. The process id alone is not enough, because containers that share
/// a volume can have the same one.
fn temp_path(target: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    parent_dir(target).join(format!(".{name}.entangle-tmp-{pid}-{nanos}-{seq}"))
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

// ── Advisory locks ───────────────────────────────────────────────────────────

/// An exclusive advisory lock that belongs to a state file.
///
/// The lock is on the sibling file `<path>.lock` (created 0600, a missing
/// directory 0700), so the state
/// file itself can be replaced by rename while the lock is held. It is
/// released when the value is dropped or the process ends, so a crash leaves
/// no stale lock; the lock file stays. Child processes do not inherit it.
///
/// The holder can leave a note in the lock file ([`FileLock::write_note`]) for
/// whoever finds the lock held ([`read_lock_note`]). The note stays when the
/// lock is released.
///
/// A lock file that root creates gets the owner of its directory: a command
/// that root runs on the state directory of another user must not leave a
/// lock file there that this user cannot open.
#[derive(Debug)]
pub struct FileLock {
    file: File,
}

impl FileLock {
    /// Take the lock of `path`, waiting while another holder has it.
    pub fn acquire(path: &Path) -> io::Result<Self> {
        let file = open_lock_file(path)?;
        file.lock()?;
        Ok(Self { file })
    }

    /// Take the lock of `path`, or return `None` at once if another holder
    /// has it.
    pub fn try_acquire(path: &Path) -> io::Result<Option<Self>> {
        let file = open_lock_file(path)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }

    /// Replace the content of the lock file with `note`.
    pub fn write_note(&self, note: &[u8]) -> io::Result<()> {
        if self.file.metadata()?.len() > 0 {
            self.file.set_len(0)?;
        }
        self.file.write_all_at(note, 0)
    }
}

/// The note in the lock file of `path`, at most `max_len` bytes; empty if
/// there is none or no lock file.
pub fn read_lock_note(path: &Path, max_len: u64) -> io::Result<Vec<u8>> {
    Ok(read_state_file(&lock_path(path), max_len)?
        .map(|contents| contents.bytes)
        .unwrap_or_default())
}

/// The lock file that belongs to `path`: `<path>.lock`.
pub fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn open_lock_file(path: &Path) -> io::Result<File> {
    let dir = parent_dir(path);
    create_private_dir(dir)?;
    let lock = lock_path(path);
    let mut options = OpenOptions::new();
    options.read(true).write(true).truncate(false).mode(0o600);
    match options.open(&lock) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        opened => return opened,
    }
    // `create_new` follows no symlink, so only a file that this call created
    // can change its owner.
    match options.clone().create_new(true).open(&lock) {
        Ok(file) => {
            if let Ok(owner) = std::fs::metadata(dir) {
                // Refused to anybody but root when the owner differs. The
                // file then stays the caller's.
                let _ = std::os::unix::fs::fchown(&file, Some(owner.uid()), Some(owner.gid()));
            }
            Ok(file)
        }
        // Another process created it in between, or it is a dangling symlink.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => options.create(true).open(&lock),
        Err(e) => Err(e),
    }
}

// ── Change detection ─────────────────────────────────────────────────────────

/// What a file looked like at one moment: device, inode, length, modification
/// and status-change time. Two equal stamps mean the same content, with one
/// exception that [`FileStamp::is_settled`] describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileStamp {
    /// How old the last change must be before a stamp proves the content.
    /// Linux updates file times once per timer tick, up to 10 ms.
    const SETTLE_TIME: Duration = Duration::from_millis(100);

    /// The stamp of the file at `path` (symlinks are followed), `None` if
    /// there is no such file. A link whose target does not exist is an
    /// error, as for [`read_state_file`].
    pub fn of(path: &Path) -> io::Result<Option<Self>> {
        match std::fs::metadata(path) {
            Ok(meta) => Ok(Some(Self::from_metadata(&meta))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => no_such_file(path).map(|()| None),
            Err(e) => Err(e),
        }
    }

    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }

    /// Whether the last change is old enough that a later change is sure to
    /// give another stamp.
    ///
    /// File times have a coarse clock, and a freed inode number can be reused
    /// at once. A file that is read and replaced within the same clock tick
    /// can keep an equal stamp. A cache must therefore read the file again on
    /// the next query when the stamp was not settled at the time it was read.
    pub fn is_settled(&self) -> bool {
        let (secs, nanos) = self.changed;
        let (Ok(secs), Ok(nanos)) = (u64::try_from(secs), u32::try_from(nanos)) else {
            return false;
        };
        SystemTime::now()
            .duration_since(UNIX_EPOCH + Duration::new(secs, nanos))
            .is_ok_and(|age| age >= Self::SETTLE_TIME)
    }
}

// ── Bounded reads ────────────────────────────────────────────────────────────

/// The content of a file and the stamp of exactly that content.
#[derive(Debug)]
pub struct Contents {
    /// Everything in the file.
    pub bytes: Vec<u8>,
    /// Taken from the open file, so it belongs to `bytes` even if the path was
    /// replaced in the meantime.
    pub stamp: FileStamp,
}

/// Read a state file of at most `max_len` bytes, `None` if it does not exist.
///
/// A symlink is followed (users link their configuration), but the target
/// must be a regular file: a directory, device, socket or FIFO is refused and
/// never blocks the caller. A link whose target does not exist is an error and
/// not a missing file: the target can be on a volume that is not mounted. Only
/// `path` itself is examined, not a link in its parent directories.
pub fn read_state_file(path: &Path, max_len: u64) -> io::Result<Option<Contents>> {
    Ok(read_resolved(path, max_len)?.map(|(contents, _)| contents))
}

/// Like [`read_state_file`], and which file was read: the path without
/// symbolic links. On Linux it belongs to the open file, so it is right even
/// if a link was changed in the meantime.
pub fn read_resolved(path: &Path, max_len: u64) -> io::Result<Option<(Contents, PathBuf)>> {
    match read_limited(path, max_len, 0) {
        Ok(read) => Ok(Some(read)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => no_such_file(path).map(|()| None),
        Err(e) => Err(e),
    }
}

/// After `NotFound` for `path`: an error if there is a symbolic link at
/// `path`.
fn no_such_file(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(refused(
            path,
            "is a symbolic link to a file that does not exist",
        )),
        // Something else: another process created it just now.
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn real_path(file: &File, path: &Path) -> io::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        if let Ok(p) = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())) {
            return Ok(p);
        }
    }
    let _ = file;
    std::fs::canonicalize(path)
}

/// Read a file from a directory that somebody else wrote, such as a plugin
/// package: at most `max_len` bytes, and only a regular file. A symlink at
/// `path` itself is refused (its parent directories are not checked), and a
/// FIFO or device never blocks the caller.
pub fn read_regular(path: &Path, max_len: u64) -> io::Result<Vec<u8>> {
    match read_limited(path, max_len, libc::O_NOFOLLOW) {
        Ok((contents, _)) => Ok(contents.bytes),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(refused(path, "is a symbolic link")),
        Err(e) => Err(e),
    }
}

fn read_limited(path: &Path, max_len: u64, flags: libc::c_int) -> io::Result<(Contents, PathBuf)> {
    // O_NONBLOCK: opening a FIFO without a writer would wait for one. It has
    // no effect on a regular file.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags | libc::O_NONBLOCK)
        .open(path)?;
    read_open_file(file, path, max_len)
}

/// Read a file that the caller has opened, for example relative to a directory
/// handle: at most `max_len` bytes, and only a regular file. `path` is only
/// used in error messages. Open it with `O_NONBLOCK`, so that a FIFO does not
/// block the caller before this check.
pub fn read_open_file(mut file: File, path: &Path, max_len: u64) -> io::Result<Contents> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(refused(path, "is not a regular file"));
    }
    let too_large = || {
        refused(
            path,
            &format!("is larger than the limit of {max_len} bytes"),
        )
    };
    if meta.len() > max_len {
        return Err(too_large());
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    // One byte more than allowed, to notice a file that grew after the check.
    (&mut file)
        .take(max_len.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_len {
        return Err(too_large());
    }
    let contents = Contents {
        bytes,
        stamp: FileStamp::from_metadata(&meta),
    };
    let real = real_path(&file, path)?;
    Ok((contents, real))
}

fn refused(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{} {why}", path.display()),
    )
}

#[cfg(test)]
mod tests;
