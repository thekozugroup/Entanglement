//! Rotation of the daemon's own log file (spec §9.5).
//!
//! `entangled` writes its log to stderr. systemd and Docker rotate that
//! themselves; the launchd plist and the Homebrew service in `packaging/`
//! redirect it to a file that nothing else rotates. Only a file that is this
//! process's stdout or stderr is touched.
//!
//! The service manager holds the file open, so it cannot be renamed away:
//! it is compressed to `<name>.<unix_millis>.gz` beside it and truncated in
//! place. That needs a descriptor opened for appending (launchd and `brew
//! services` open it so). A line written between the end of the copy and the
//! truncation is lost.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Names the log file the service definition redirects the daemon's output
/// to, when it is not [`LAUNCHD_LOG`].
pub const LOG_FILE_ENV: &str = "ENTANGLED_LOG_FILE";
/// The file the shipped launchd plist writes, relative to `$HOME`.
pub const LAUNCHD_LOG: &str = "Library/Logs/entangled.log";
/// Archives kept per log file.
pub const KEEP_ARCHIVES: usize = 5;

/// The files that may be the daemon's log: `$ENTANGLED_LOG_FILE` and the
/// launchd plist's path.
pub fn candidates(home: Option<OsString>, named: Option<OsString>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = named
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .into_iter()
        .collect();
    if let Some(home) = home {
        let launchd = PathBuf::from(home).join(LAUNCHD_LOG);
        if !out.contains(&launchd) {
            out.push(launchd);
        }
    }
    out
}

#[cfg(unix)]
pub use unix::rotate;

/// There is no service definition to rotate for on other systems.
#[cfg(not(unix))]
pub fn rotate_own_output(_: &Path, _: u64, _: usize) -> std::io::Result<Option<PathBuf>> {
    Ok(None)
}

/// [`rotate`] against this process's stdout and stderr.
#[cfg(unix)]
pub fn rotate_own_output(
    log: &Path,
    threshold: u64,
    keep: usize,
) -> std::io::Result<Option<PathBuf>> {
    use std::os::fd::AsFd as _;
    rotate(
        log,
        threshold,
        keep,
        &[std::io::stdout().as_fd(), std::io::stderr().as_fd()],
    )
}

#[cfg(unix)]
mod unix {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use rustix::fs::{fcntl_getfl, fstat, OFlags};
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::fd::BorrowedFd;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Compress and truncate `log` if it holds at least `threshold` bytes
    /// and one of `outputs` is that file, then delete all but the newest
    /// `keep` archives. Returns the archive written.
    ///
    /// `Ok(None)` when there is nothing to do, including when `log` is not
    /// one of `outputs`. An error leaves `log` as it was.
    pub fn rotate(
        log: &Path,
        threshold: u64,
        keep: usize,
        outputs: &[BorrowedFd<'_>],
    ) -> io::Result<Option<PathBuf>> {
        match std::fs::symlink_metadata(log) {
            Ok(m) if m.is_file() && m.len() >= threshold => {}
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
        let mut source = OpenOptions::new().read(true).write(true).open(log)?;
        // Compared on the open file, so a path swapped since the check above
        // is not truncated.
        let meta = source.metadata()?;
        let mut ours = false;
        for fd in outputs {
            let stat = fstat(fd)?;
            // The widths of these fields differ between systems.
            #[allow(clippy::unnecessary_cast)]
            let same = stat.st_dev as u64 == meta.dev() && stat.st_ino as u64 == meta.ino();
            if !same {
                continue;
            }
            if !fcntl_getfl(fd)?.contains(OFlags::APPEND) {
                // Truncating would leave the writer at its old offset.
                return Err(io::Error::other(
                    "ENTANGLE-E0925: the log file is not open for appending; \
                     redirect with `>>`",
                ));
            }
            ours = true;
        }
        if !ours {
            return Ok(None);
        }

        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let mut name = log.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".{millis}.gz"));
        let archive = log.with_file_name(name);
        if let Err(e) = compress(&mut source, &archive) {
            let _ = std::fs::remove_file(&archive);
            return Err(e);
        }
        source.set_len(0)?;
        prune(log, keep)?;
        Ok(Some(archive))
    }

    fn compress(source: &mut File, archive: &Path) -> io::Result<()> {
        let out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(archive)?;
        let mut encoder = GzEncoder::new(out, Compression::default());
        io::copy(source, &mut encoder)?;
        // On disk before the original is truncated.
        encoder.finish()?.sync_all()
    }

    fn prune(log: &Path, keep: usize) -> io::Result<()> {
        let (Some(dir), Some(name)) = (log.parent(), log.file_name().and_then(|n| n.to_str()))
        else {
            return Ok(());
        };
        let prefix = format!("{name}.");
        let mut archives: Vec<(u128, PathBuf)> = std::fs::read_dir(dir)?
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let file = entry.file_name();
                let stamp = file.to_str()?.strip_prefix(&prefix)?.strip_suffix(".gz")?;
                Some((stamp.parse().ok()?, entry.path()))
            })
            .collect();
        archives.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
        for (_, old) in archives.into_iter().skip(keep) {
            std::fs::remove_file(old)?;
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::os::fd::AsFd as _;

    fn appending(path: &Path) -> std::fs::File {
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .unwrap()
    }

    fn gunzip(path: &Path) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    fn archives(dir: &Path) -> Vec<String> {
        let mut out: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".gz"))
            .collect();
        out.sort();
        out
    }

    #[test]
    fn the_output_file_is_archived_and_the_writer_keeps_working() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("entangled.log");
        let mut writer = appending(&log);
        writer.write_all(b"before rotation\n").unwrap();

        let archive = rotate(&log, 4, 5, &[writer.as_fd()]).unwrap().unwrap();
        assert_eq!(gunzip(&archive), b"before rotation\n");
        writer.write_all(b"after\n").unwrap();
        // Truncated in place: the same open descriptor writes from the start.
        assert_eq!(std::fs::read(&log).unwrap(), b"after\n");
    }

    #[test]
    fn a_small_file_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("entangled.log");
        let mut writer = appending(&log);
        writer.write_all(b"small").unwrap();
        assert_eq!(rotate(&log, 1024, 5, &[writer.as_fd()]).unwrap(), None);
        assert_eq!(std::fs::read(&log).unwrap(), b"small");
    }

    #[test]
    fn a_file_the_daemon_does_not_write_to_is_never_touched() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("entangled.log");
        std::fs::write(&log, b"somebody else's").unwrap();
        let other = appending(&tmp.path().join("other"));
        assert_eq!(rotate(&log, 1, 5, &[other.as_fd()]).unwrap(), None);
        assert_eq!(std::fs::read(&log).unwrap(), b"somebody else's");
        assert!(archives(tmp.path()).is_empty());
    }

    #[test]
    fn a_symlink_to_the_output_is_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        let mut writer = appending(&real);
        writer.write_all(b"kept").unwrap();
        let link = tmp.path().join("entangled.log");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(rotate(&link, 1, 5, &[writer.as_fd()]).unwrap(), None);
        assert_eq!(std::fs::read(&real).unwrap(), b"kept");
    }

    #[test]
    fn a_writer_not_in_append_mode_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("entangled.log");
        let mut writer = std::fs::File::create(&log).unwrap();
        writer.write_all(b"data").unwrap();
        let err = rotate(&log, 1, 5, &[writer.as_fd()]).unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0925"), "{err}");
        assert_eq!(std::fs::read(&log).unwrap(), b"data");
    }

    #[test]
    fn only_the_newest_archives_are_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("entangled.log");
        for old in ["1", "2", "3"] {
            std::fs::write(tmp.path().join(format!("entangled.log.{old}.gz")), b"").unwrap();
        }
        // Not one of the archives.
        std::fs::write(tmp.path().join("entangled.log.mine.gz"), b"").unwrap();
        let mut writer = appending(&log);
        writer.write_all(b"data").unwrap();
        let new = rotate(&log, 1, 2, &[writer.as_fd()]).unwrap().unwrap();
        let new = new.file_name().unwrap().to_str().unwrap().to_owned();
        let mut expected = vec![
            "entangled.log.3.gz".to_owned(),
            new,
            "entangled.log.mine.gz".to_owned(),
        ];
        expected.sort();
        assert_eq!(archives(tmp.path()), expected);
    }

    #[test]
    fn candidates_are_the_named_file_and_the_launchd_path() {
        let got = candidates(
            Some("/h".into()),
            Some("/brew/var/log/entangled.log".into()),
        );
        assert_eq!(
            got,
            [
                PathBuf::from("/brew/var/log/entangled.log"),
                PathBuf::from("/h/Library/Logs/entangled.log")
            ]
        );
        assert_eq!(
            candidates(Some("/h".into()), Some("".into())),
            [PathBuf::from("/h/Library/Logs/entangled.log")]
        );
        assert!(candidates(None, None).is_empty());
    }
}
