//! A parsed trust file that follows the file on disk.
//!
//! The CLI changes `peers.toml` and `revoked-tokens.toml` while the daemon
//! runs. [`FileCache`] compares the file's [`FileStamp`] on every query and
//! parses the file again only when it changed, so a change takes effect on
//! the next query and an unchanged file costs one `stat`.
//!
//! A missing file is empty. A file that exists but cannot be read or parsed
//! is [`PeerStoreError::Unusable`] on every query until it is fixed.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use entangle_fsutil::{read_state_file, FileStamp};
use parking_lot::RwLock;

use crate::errors::PeerStoreError;

/// The largest trust file that is read.
pub(crate) const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Builds the value from the file's content.
type Parse<T> = fn(&[u8]) -> Result<T, PeerStoreError>;

pub(crate) struct FileCache<T> {
    path: PathBuf,
    parse: Parse<T>,
    state: RwLock<State<T>>,
}

struct State<T> {
    /// The version of the file that `value` proves, `None` when the next
    /// query must read the file again: nothing was read yet, the stamp was
    /// not settled when the file was read, or reading failed (the cause may
    /// go away without a change to the file).
    version: Option<Option<FileStamp>>,
    value: Result<Arc<T>, String>,
    /// The failure that was logged last, so that it is logged once.
    logged: Option<(Option<FileStamp>, String)>,
}

impl<T: Default> FileCache<T> {
    /// A cache of the file at `path`. Nothing is read before the first query.
    pub(crate) fn new(path: &Path, parse: Parse<T>) -> Self {
        Self {
            path: path.to_path_buf(),
            parse,
            state: RwLock::new(State {
                version: None,
                value: Ok(Arc::default()),
                logged: None,
            }),
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The content of the file as it is now.
    pub(crate) fn current(&self) -> Result<Arc<T>, PeerStoreError> {
        if let Ok(on_disk) = FileStamp::of(&self.path) {
            let state = self.state.read();
            if state.version == Some(on_disk) {
                return self.answer(&state);
            }
        }
        let mut state = self.state.write();
        self.reload(&mut state);
        self.answer(&state)
    }

    fn answer(&self, state: &State<T>) -> Result<Arc<T>, PeerStoreError> {
        state
            .value
            .clone()
            .map_err(|reason| PeerStoreError::Unusable {
                path: self.path.clone(),
                reason,
            })
    }

    fn reload(&self, state: &mut State<T>) {
        // Whether the stamp is settled is decided before the read: a change
        // during or after the read then always gives another stamp.
        let before = FileStamp::of(&self.path).ok();
        let settled = matches!(before, Some(stamp) if stamp.is_none_or(|s| s.is_settled()));
        if settled && state.version == before {
            return;
        }
        state.version = None;
        let mut failed_version = None;
        let read = read_state_file(&self.path, MAX_FILE_BYTES).map_err(|e| e.to_string());
        state.value = read.and_then(|contents| {
            let stamp = contents.as_ref().map(|c| c.stamp);
            if settled && before == Some(stamp) {
                state.version = Some(stamp);
            }
            failed_version = stamp;
            match contents {
                Some(c) => (self.parse)(&c.bytes)
                    .map(Arc::new)
                    .map_err(|e| e.to_string()),
                None => Ok(Arc::default()),
            }
        });
        match &state.value {
            Ok(_) => {
                if state.logged.take().is_some() {
                    tracing::info!(path = %self.path.display(), "the trust file can be used again");
                }
            }
            Err(reason) => {
                let failure = (failed_version, reason.clone());
                if state.logged.as_ref() != Some(&failure) {
                    tracing::error!(
                        path = %self.path.display(),
                        error = %reason.trim_end(),
                        "ENTANGLE-E0107: the trust file cannot be used: everything it governs is \
                         refused until it is fixed"
                    );
                    state.logged = Some(failure);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// The file's text; "bad" does not parse.
    fn text(bytes: &[u8]) -> Result<String, PeerStoreError> {
        match std::str::from_utf8(bytes) {
            Ok("bad") => Err(PeerStoreError::Hex("bad content".into())),
            Ok(s) => Ok(s.to_owned()),
            Err(_) => Err(PeerStoreError::Hex("not text".into())),
        }
    }

    fn wait_until_settled(path: &Path) {
        let start = Instant::now();
        while !FileStamp::of(path).unwrap().unwrap().is_settled() {
            assert!(start.elapsed() < Duration::from_secs(10), "never settled");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn an_unchanged_file_is_parsed_once() {
        static PARSED: AtomicUsize = AtomicUsize::new(0);
        fn counted(bytes: &[u8]) -> Result<String, PeerStoreError> {
            PARSED.fetch_add(1, Ordering::SeqCst);
            text(bytes)
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, "one").unwrap();
        wait_until_settled(&path);
        let cache = FileCache::new(&path, counted);
        for _ in 0..5 {
            assert_eq!(*cache.current().unwrap(), "one");
        }
        assert_eq!(PARSED.load(Ordering::SeqCst), 1);
        std::fs::write(&path, "bad").unwrap();
        wait_until_settled(&path);
        for _ in 0..5 {
            assert!(cache.current().is_err());
        }
        assert_eq!(
            PARSED.load(Ordering::SeqCst),
            2,
            "a file that does not parse is not parsed on every query either"
        );
    }

    /// Such a file can change again and keep its stamp, so what was read from
    /// it does not count for the next query.
    #[test]
    fn a_file_that_just_changed_is_read_again_on_the_next_query() {
        static PARSED: AtomicUsize = AtomicUsize::new(0);
        fn counted(bytes: &[u8]) -> Result<String, PeerStoreError> {
            PARSED.fetch_add(1, Ordering::SeqCst);
            text(bytes)
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let cache = FileCache::new(&path, counted);
        let start = Instant::now();
        loop {
            std::fs::write(&path, "one").unwrap();
            let before = PARSED.load(Ordering::SeqCst);
            for _ in 0..2 {
                assert_eq!(*cache.current().unwrap(), "one");
            }
            // Not settled now, so it was not settled at either query.
            if !FileStamp::of(&path).unwrap().unwrap().is_settled() {
                assert_eq!(PARSED.load(Ordering::SeqCst) - before, 2);
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "too slow");
        }
    }

    /// In-place writes of the same length keep inode and size, and within one
    /// clock tick also the times: only re-reading an unsettled file sees them.
    #[test]
    fn quick_changes_of_the_same_size_are_seen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let cache = FileCache::new(&path, text);
        for i in 0..200 {
            let content = if i % 2 == 0 { "aaa" } else { "bbb" };
            std::fs::write(&path, content).unwrap();
            assert_eq!(*cache.current().unwrap(), content, "write {i}");
        }
    }

    #[test]
    fn only_a_missing_file_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let cache = FileCache::new(&path, text);
        assert_eq!(*cache.current().unwrap(), "");

        // Not a regular file.
        std::fs::create_dir(&path).unwrap();
        let e = cache.current().unwrap_err().to_string();
        assert!(
            e.contains("ENTANGLE-E0107") && e.contains(&path.display().to_string()),
            "{e}"
        );
        std::fs::remove_dir(&path).unwrap();
        assert_eq!(*cache.current().unwrap(), "", "gone again");

        // Over the size limit (a sparse file).
        let big = std::fs::File::create(&path).unwrap();
        big.set_len(MAX_FILE_BYTES + 1).unwrap();
        assert!(cache.current().is_err());
        std::fs::write(&path, "fine").unwrap();
        assert_eq!(*cache.current().unwrap(), "fine", "usable again");
    }

    #[test]
    fn a_failure_is_logged_once_per_change() {
        #[derive(Clone, Default)]
        struct Captured(Arc<Mutex<Vec<u8>>>);
        impl Write for Captured {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let errors = |captured: &Captured| {
            String::from_utf8(captured.0.lock().unwrap().clone())
                .unwrap()
                .matches("ENTANGLE-E0107")
                .count()
        };
        tracing::subscriber::with_default(subscriber, || {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("f");
            let cache = FileCache::new(&path, text);
            std::fs::write(&path, "bad").unwrap();
            for _ in 0..5 {
                assert!(cache.current().is_err());
            }
            assert_eq!(errors(&captured), 1);
            // Fixed, then broken again: a new failure.
            std::fs::write(&path, "good").unwrap();
            assert!(cache.current().is_ok());
            std::fs::write(&path, "bad").unwrap();
            for _ in 0..5 {
                assert!(cache.current().is_err());
            }
            assert_eq!(errors(&captured), 2);
        });
    }
}
