//! `~/.entangle/reputation.toml`: what this node observed about its peers
//! (spec §7.5, [`entangle_scheduler::reputation`]), kept over a restart.
//!
//! The file grants nothing. It only keeps an excluded peer excluded and a
//! proven one proven, so it is not a trust file: one that is missing means
//! that nothing was observed yet, and one that cannot be used
//! (`ENTANGLE-E0406`) is logged, treated the same, and replaced by the next
//! write. It is not part of a backup.
//!
//! [`ReputationFile::run`] writes [`WRITE_DELAY`] after the first change, so a
//! crash loses at most the observations of the last seconds. The daemon writes
//! once more when it stops.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use entangle_scheduler::reputation::{PeerRecord, MAX_RECORDS};
use entangle_scheduler::ReputationStore;
use entangle_types::peer_id::PeerId;
use entangle_types::task::PolicyKind;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// The file name in the state directory.
pub const FILE: &str = "reputation.toml";
/// How long changes are collected before they are written.
pub const WRITE_DELAY: Duration = Duration::from_secs(5);
/// The pause after a write that failed.
const RETRY_DELAY: Duration = Duration::from_secs(60);
/// The largest file that is read.
const MAX_FILE_BYTES: u64 = 1 << 20;
const FORMAT: u32 = 1;

/// Why the file was not read or written.
#[derive(Debug, thiserror::Error)]
pub enum ReputationFileError {
    /// It exists and cannot be used.
    #[error("ENTANGLE-E0406: {} cannot be used: {why}", path.display())]
    Unusable {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        why: String,
    },
    /// It cannot be written.
    #[error("ENTANGLE-E0409: {} cannot be written: {why}", path.display())]
    NotWritten {
        /// The file.
        path: PathBuf,
        /// The error.
        why: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    format: u32,
    #[serde(default)]
    peer: Vec<Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    policy: PolicyKind,
    score: f64,
    correct: u64,
    total: u64,
    /// Unix seconds.
    updated: u64,
}

/// The file and the store it belongs to.
#[derive(Debug)]
pub struct ReputationFile {
    path: PathBuf,
    store: Arc<ReputationStore>,
    /// Held while the records are copied and written. An older copy can
    /// therefore not replace a newer one, although a write goes on when the
    /// task that asked for it is aborted.
    writing: Mutex<()>,
}

impl ReputationFile {
    /// Read `path` into `store`. A file that cannot be used is logged, and
    /// the store stays as it is.
    pub fn open(path: PathBuf, store: Arc<ReputationStore>) -> Self {
        match read(&path) {
            Ok(records) => store.restore(records),
            Err(e) => tracing::warn!(
                error = %e,
                "starting without what was known about the reputation of peers"
            ),
        }
        Self {
            path,
            store,
            writing: Mutex::new(()),
        }
    }

    /// Write the records as they are now. Blocks.
    pub fn write(&self) -> Result<(), ReputationFileError> {
        let _writing = self.writing.lock();
        let contents = Contents {
            format: FORMAT,
            peer: self
                .store
                .snapshot()
                .into_iter()
                .map(|(id, policy, r)| Entry {
                    id: id.to_hex(),
                    policy,
                    score: r.score,
                    correct: r.correct,
                    total: r.total,
                    updated: r.updated,
                })
                .collect(),
        };
        let not_written = |why: String| ReputationFileError::NotWritten {
            path: self.path.clone(),
            why,
        };
        let text = toml::to_string(&contents).map_err(|e| not_written(e.to_string()))?;
        entangle_fsutil::write_private_atomically(&self.path, text.as_bytes())
            .map_err(|e| not_written(e.to_string()))
    }

    /// Write after every change, until the task is aborted.
    pub async fn run(self: Arc<Self>) {
        self.run_with(WRITE_DELAY, RETRY_DELAY).await;
    }

    async fn run_with(self: Arc<Self>, delay: Duration, retry: Duration) {
        loop {
            self.store.changed().await;
            tokio::time::sleep(delay).await;
            while let Err(e) = self.write_blocking().await {
                tracing::warn!(error = %e, retry_in_s = retry.as_secs(), "reputation not saved");
                tokio::time::sleep(retry).await;
            }
        }
    }

    /// [`ReputationFile::write`] on a thread that may block.
    pub async fn write_blocking(self: &Arc<Self>) -> Result<(), ReputationFileError> {
        let this = Arc::clone(self);
        match tokio::task::spawn_blocking(move || this.write()).await {
            Ok(result) => result,
            Err(e) => Err(ReputationFileError::NotWritten {
                path: self.path.clone(),
                why: e.to_string(),
            }),
        }
    }
}

type Record = (PeerId, PolicyKind, PeerRecord);

fn read(path: &Path) -> Result<Vec<Record>, ReputationFileError> {
    let unusable = |why: String| ReputationFileError::Unusable {
        path: path.to_owned(),
        why,
    };
    let Some(contents) = entangle_fsutil::read_state_file(path, MAX_FILE_BYTES)
        .map_err(|e| unusable(e.to_string()))?
    else {
        return Ok(Vec::new());
    };
    let text = std::str::from_utf8(&contents.bytes).map_err(|e| unusable(e.to_string()))?;
    let contents: Contents = toml::from_str(text).map_err(|e| unusable(e.to_string()))?;
    if contents.format != FORMAT {
        return Err(unusable(format!("format {}", contents.format)));
    }
    let mut seen = HashSet::new();
    let mut records = Vec::with_capacity(contents.peer.len().min(MAX_RECORDS));
    for e in contents.peer {
        let bad = |what: &str| unusable(format!("{what} in the entry of {}", e.id));
        let id = PeerId::from_hex(&e.id).map_err(|_| bad("no valid peer id"))?;
        if !(0.0..=1.0).contains(&e.score) {
            return Err(bad("score outside 0 to 1"));
        }
        if e.correct > e.total {
            return Err(bad("more correct results than results"));
        }
        if !seen.insert((id, e.policy)) {
            return Err(bad("a second record for the same policy"));
        }
        records.push((
            id,
            e.policy,
            PeerRecord {
                score: e.score,
                correct: e.correct,
                total: e.total,
                updated: e.updated,
            },
        ));
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_scheduler::ReputationReason;

    fn peer(b: u8) -> PeerId {
        PeerId::from_public_key_bytes(&[b; 32])
    }

    fn exclude(store: &ReputationStore, b: u8) {
        for _ in 0..3 {
            store.penalize(
                &peer(b),
                PolicyKind::Deterministic,
                ReputationReason::DisagreedWithQuorum,
            );
        }
    }

    fn open(path: &Path) -> Arc<ReputationFile> {
        let store = Arc::new(ReputationStore::new());
        Arc::new(ReputationFile::open(path.to_owned(), store))
    }

    #[test]
    fn the_records_come_back_and_the_file_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let file = open(&path);
        file.store.record_correct(&peer(1), PolicyKind::None);
        exclude(&file.store, 2);
        file.write().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let again = open(&path);
        assert_eq!(again.store.snapshot(), file.store.snapshot());
        assert!(!again.store.is_eligible(&peer(2), PolicyKind::Deterministic));
    }

    /// A file that cannot be used stops nothing, and the next write replaces
    /// it.
    #[test]
    fn a_damaged_file_starts_empty_and_is_replaced() {
        let id = peer(1).to_hex();
        let entry = |score: &str, correct: u64| {
            format!(
                "[[peer]]\nid = \"{id}\"\npolicy = \"none\"\nscore = {score}\n\
                 correct = {correct}\ntotal = 1\nupdated = 1\n"
            )
        };
        let good = entry("1.0", 1);
        assert!(read(&written(&format!("format = 1\n{good}")).1).is_ok());
        for (what, text) in [
            ("not TOML", "format = ".to_owned()),
            ("another format", format!("format = 2\n{good}")),
            ("no format", good.clone()),
            ("score", format!("format = 1\n{}", entry("7.0", 1))),
            ("NaN", format!("format = 1\n{}", entry("nan", 1))),
            ("counts", format!("format = 1\n{}", entry("1.0", 2))),
            ("duplicate", format!("format = 1\n{good}{good}")),
            (
                "peer id",
                format!("format = 1\n{good}").replace(&id, "../x"),
            ),
            (
                "policy",
                format!("format = 1\n{good}").replace("none", "all"),
            ),
            ("too large", format!("format = 1\n#{}", "x".repeat(1 << 20))),
        ] {
            let (_dir, path) = written(&text);
            let err = read(&path).expect_err(what).to_string();
            assert!(err.starts_with("ENTANGLE-E0406"), "{what}: {err}");
            let file = open(&path);
            assert!(file.store.snapshot().is_empty(), "{what}");
            exclude(&file.store, 2);
            file.write().unwrap();
            assert_eq!(read(&path).unwrap().len(), 1, "{what}");
        }
    }

    fn written(text: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        std::fs::write(&path, text).unwrap();
        (dir, path)
    }

    /// Observations are written on their own, also after a time in which the
    /// file could not be written.
    #[tokio::test]
    async fn a_failed_write_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file should be: no write can succeed.
        let path = dir.path().join(FILE);
        std::fs::create_dir(&path).unwrap();
        let file = open(&path);
        let err = file.write().unwrap_err().to_string();
        assert!(err.starts_with("ENTANGLE-E0409"), "{err}");

        let pause = Duration::from_millis(5);
        let run = tokio::spawn(file.clone().run_with(pause, pause));
        exclude(&file.store, 1);
        tokio::time::sleep(pause * 6).await;
        std::fs::remove_dir(&path).unwrap();
        let started = std::time::Instant::now();
        while read(&path).map_or(0, |r| r.len()) != 1 {
            assert!(started.elapsed() < Duration::from_secs(20));
            tokio::time::sleep(pause).await;
        }
        exclude(&file.store, 2);
        while read(&path).unwrap().len() != 2 {
            assert!(started.elapsed() < Duration::from_secs(20));
            tokio::time::sleep(pause).await;
        }
        run.abort();
    }

    /// A write that was held up copies the records when it goes on, so the
    /// last write to the file is never the older one.
    #[test]
    fn a_write_that_was_held_up_does_not_bring_back_old_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let file = open(&path);
        exclude(&file.store, 1);
        std::thread::scope(|scope| {
            let held = file.writing.lock();
            let writers: Vec<_> = (0..4).map(|_| scope.spawn(|| file.write())).collect();
            exclude(&file.store, 2);
            drop(held);
            for w in writers {
                w.join().unwrap().unwrap();
            }
        });
        assert_eq!(read(&path).unwrap().len(), 2);
    }
}
