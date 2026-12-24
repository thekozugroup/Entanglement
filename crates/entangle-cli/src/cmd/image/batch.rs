//! Which files a job reads and writes, and what it remembers about them.
//!
//! Results in `--output-dir` have a record in `.entangle-image/` there: the
//! hashes of the source and the result, and the plugin that was used. With it
//! `--resume` can tell a finished photo from one that is missing, changed at
//! the source, or edited since. A file without a record is never replaced.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::error::{ImageError, Result};
use super::raw;

/// Added to the name of the source file to name the result.
const SUFFIX: &str = ".dehazed.png";
/// Directory of the records, inside the output directory.
const RECORDS: &str = ".entangle-image";
const RECORD_VERSION: u32 = 1;
const MAX_RECORD: u64 = 1024 * 1024;
/// Largest source or result file.
pub(super) const MAX_FILE: u64 = 1024 * 1024 * 1024;
const MAX_DEPTH: usize = 128;

/// One photo of the job.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Item {
    pub(super) input: PathBuf,
    pub(super) output: PathBuf,
    /// The output relative to the output directory: the name of its record.
    relative: PathBuf,
}

/// The photos of a job.
#[derive(Debug)]
pub(super) struct Items {
    pub(super) items: Vec<Item>,
    /// Files in the directories that are not photos.
    pub(super) skipped: usize,
}

/// What is remembered about one result, and printed with `--json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Record {
    version: u32,
    pub(super) plugin: String,
    pub(super) input: String,
    pub(super) output: String,
    pub(super) input_blake3: String,
    pub(super) output_blake3: String,
    pub(super) width: u32,
    pub(super) height: u32,
    /// Tiles per machine (hex peer id).
    pub(super) workers: BTreeMap<String, usize>,
}

/// What to do with a photo whose result may be there already.
#[derive(Debug)]
pub(super) enum Existing {
    /// Nothing is there.
    Missing,
    /// This job would produce it again.
    UpToDate(Box<Record>),
    /// It came from an older source file or another plugin: replace it.
    Outdated,
}

fn is_photo(path: &Path) -> bool {
    raw::is_raw(path)
        || path.extension().is_some_and(|ext| {
            ["png", "jpg", "jpeg"]
                .iter()
                .any(|e| ext.eq_ignore_ascii_case(e))
        })
}

/// Find the photos for `inputs`, with results under `output_dir`.
///
/// A file named directly is taken whatever its name is. In a directory
/// (`recursive`) only files with the name of a photo are; symbolic links in
/// it are not followed.
pub(super) fn collect(inputs: &[PathBuf], recursive: bool, output_dir: &Path) -> Result<Items> {
    let mut found = Items {
        items: Vec::new(),
        skipped: 0,
    };
    let output_root = resolve(output_dir)?;
    for input in inputs {
        let meta = std::fs::metadata(input).map_err(ImageError::io(input))?;
        if !meta.is_dir() {
            let name = input.file_name().ok_or_else(|| {
                ImageError::Input(format!("{} has no file name", input.display()))
            })?;
            found.add(input.clone(), Path::new(name), output_dir);
            continue;
        }
        if !recursive {
            return Err(ImageError::Input(format!(
                "{} is a directory; add --recursive to process the photos in it",
                input.display()
            )));
        }
        let root = std::fs::canonicalize(input).map_err(ImageError::io(input))?;
        if output_root.starts_with(&root) {
            return Err(ImageError::Output(format!(
                "the output directory {} is inside the input directory {}: the next run would \
                 process the results of this one",
                output_dir.display(),
                input.display()
            )));
        }
        found.walk(input, Path::new(""), output_dir)?;
    }
    let mut names = BTreeSet::new();
    for item in &found.items {
        if !names.insert(&item.output) {
            return Err(ImageError::Output(format!(
                "two photos would both be written to {}; process them in separate runs",
                item.output.display()
            )));
        }
    }
    if found.items.is_empty() {
        return Err(ImageError::Input(
            "no photos found (PNG, JPEG or camera RAW, by file name)".into(),
        ));
    }
    Ok(found)
}

impl Items {
    /// A single photo with a result of its own name.
    pub(super) fn one(input: PathBuf, output: PathBuf) -> Self {
        Self {
            items: vec![Item {
                input,
                relative: output.clone(),
                output,
            }],
            skipped: 0,
        }
    }

    fn add(&mut self, input: PathBuf, relative: &Path, output_dir: &Path) {
        let mut name = relative.as_os_str().to_owned();
        name.push(SUFFIX);
        self.items.push(Item {
            input,
            output: output_dir.join(&name),
            relative: name.into(),
        });
    }

    fn walk(&mut self, root: &Path, below: &Path, output_dir: &Path) -> Result<()> {
        let dir = root.join(below);
        if below.components().count() > MAX_DEPTH {
            return Err(ImageError::Input(format!(
                "{} is more than {MAX_DEPTH} directories deep",
                dir.display()
            )));
        }
        let mut entries = std::fs::read_dir(&dir)
            .and_then(|entries| entries.collect::<std::io::Result<Vec<_>>>())
            .map_err(ImageError::io(&dir))?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let relative = below.join(entry.file_name());
            // Does not follow links.
            let kind = entry.file_type().map_err(ImageError::io(&entry.path()))?;
            if kind.is_dir() {
                self.walk(root, &relative, output_dir)?;
            } else if kind.is_file() && is_photo(&relative) {
                self.add(root.join(&relative), &relative, output_dir);
            } else {
                self.skipped += 1;
            }
        }
        Ok(())
    }
}

/// `path` without links, although its last parts may not exist yet.
fn resolve(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path).map_err(ImageError::io(path))?;
    let mut resolved = PathBuf::new();
    for part in absolute.components() {
        if part == Component::ParentDir {
            resolved.pop();
            continue;
        }
        resolved.push(part);
        if let Ok(real) = std::fs::canonicalize(&resolved) {
            resolved = real;
        }
    }
    Ok(resolved)
}

/// The records of one output directory. Held for the whole job, it keeps
/// other jobs out of the directory.
pub(super) struct Records {
    dir: PathBuf,
    _lock: entangle_fsutil::FileLock,
}

impl Records {
    /// Create the output directory if needed and take it.
    pub(super) fn open(output_dir: &Path) -> Result<Self> {
        let dir = output_dir.join(RECORDS);
        std::fs::create_dir_all(&dir).map_err(ImageError::io(&dir))?;
        let lock = entangle_fsutil::FileLock::try_acquire(&dir.join("job"))
            .map_err(ImageError::io(&dir))?
            .ok_or_else(|| ImageError::Busy(output_dir.to_owned()))?;
        Ok(Self { dir, _lock: lock })
    }

    /// Named after the hash of the path, which may be too long or not text.
    fn path(&self, item: &Item) -> PathBuf {
        let name = blake3::hash(item.relative.as_os_str().as_encoded_bytes());
        self.dir.join(format!("{name}.json"))
    }

    /// Compare what is there with what this job would write.
    pub(super) fn existing(
        &self,
        item: &Item,
        resume: bool,
        plugin: &str,
        input_blake3: &str,
    ) -> Result<Existing> {
        let in_the_way = |reason: &str| ImageError::OutputExists {
            path: item.output.clone(),
            reason: reason.into(),
        };
        if std::fs::symlink_metadata(&item.output).is_err() {
            return Ok(Existing::Missing);
        }
        if !resume {
            return Err(in_the_way(
                "already exists; use --resume to keep finished results and process the rest",
            ));
        }
        let path = self.path(item);
        let record = entangle_fsutil::read_state_file(&path, MAX_RECORD)
            .map_err(ImageError::io(&path))?
            .and_then(|c| serde_json::from_slice::<Record>(&c.bytes).ok())
            .filter(|r| r.version == RECORD_VERSION)
            .ok_or_else(|| in_the_way("was not written by this command, so it is not replaced"))?;
        let result = entangle_fsutil::read_regular(&item.output, MAX_FILE)
            .map_err(ImageError::io(&item.output))?;
        if blake3::hash(&result).to_hex().as_str() != record.output_blake3 {
            return Err(in_the_way(
                "was changed after this command wrote it, so it is not replaced",
            ));
        }
        if record.plugin == plugin && record.input_blake3 == input_blake3 {
            Ok(Existing::UpToDate(Box::new(record)))
        } else {
            Ok(Existing::Outdated)
        }
    }

    /// Write a result and its record.
    ///
    /// The record comes first: if the process stops in between, the result is
    /// missing and `--resume` makes it. The other order would leave a result
    /// that looks like somebody else's file.
    pub(super) fn store(&self, item: &Item, record: &Record, result: &[u8]) -> Result<()> {
        match std::fs::remove_file(&item.output) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(ImageError::io(&item.output)(e));
            }
            _ => {}
        }
        let path = self.path(item);
        serde_json::to_vec_pretty(record)
            .map_err(std::io::Error::from)
            .and_then(|json| entangle_fsutil::write_private_atomically(&path, &json))
            .map_err(ImageError::io(&path))?;
        write_result(&item.output, result)
    }
}

/// Write a finished image.
pub(super) fn write_result(path: &Path, result: &[u8]) -> Result<()> {
    entangle_fsutil::atomic_write(path, result, 0o644).map_err(ImageError::io(path))
}

impl Record {
    pub(super) fn new(
        plugin: String,
        input: &Path,
        output: &Path,
        input_blake3: String,
        result: &[u8],
        size: (u32, u32),
        workers: BTreeMap<String, usize>,
    ) -> Self {
        Self {
            version: RECORD_VERSION,
            plugin,
            input: input.to_string_lossy().into_owned(),
            output: output.to_string_lossy().into_owned(),
            input_blake3,
            output_blake3: blake3::hash(result).to_hex().to_string(),
            width: size.0,
            height: size.1,
            workers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn outputs(items: &Items, dir: &Path) -> Vec<String> {
        items
            .items
            .iter()
            .map(|i| {
                let relative = i.output.strip_prefix(dir).unwrap();
                relative.to_str().unwrap().to_owned()
            })
            .collect()
    }

    #[test]
    fn a_directory_is_searched_without_following_links() {
        let tmp = tempfile::tempdir().unwrap();
        let (photos, out) = (tmp.path().join("photos"), tmp.path().join("out"));
        fs::create_dir_all(photos.join("trip")).unwrap();
        for name in ["b.JPG", "a.png", "trip/1.NEF", "trip/notes.txt"] {
            fs::write(photos.join(name), b"x").unwrap();
        }
        fs::create_dir(tmp.path().join("private")).unwrap();
        fs::write(tmp.path().join("private/c.png"), b"x").unwrap();
        symlink(tmp.path().join("private"), photos.join("linked")).unwrap();
        symlink(tmp.path().join("private/c.png"), photos.join("c.png")).unwrap();

        let found = collect(std::slice::from_ref(&photos), true, &out).unwrap();
        assert_eq!(
            outputs(&found, &out),
            [
                "a.png.dehazed.png",
                "b.JPG.dehazed.png",
                "trip/1.NEF.dehazed.png"
            ]
        );
        assert_eq!(found.skipped, 3);

        let err = collect(&[photos], false, &out).unwrap_err().to_string();
        assert!(
            err.contains("E0560") && err.contains("--recursive"),
            "{err}"
        );
    }

    #[test]
    fn outputs_inside_the_input_or_with_the_same_name_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let photos = tmp.path().join("photos");
        fs::create_dir_all(photos.join("sub")).unwrap();
        fs::write(photos.join("a.png"), b"x").unwrap();
        fs::write(photos.join("sub/a.png"), b"x").unwrap();
        // Directly, through `..`, and through a link.
        symlink(&photos, tmp.path().join("alias")).unwrap();
        for out in ["photos/new/deep", "elsewhere/../photos/new", "alias/new"] {
            let err =
                collect(std::slice::from_ref(&photos), true, &tmp.path().join(out)).unwrap_err();
            assert!(err.to_string().contains("E0561"), "{out}: {err}");
        }
        let both = [photos.join("a.png"), photos.join("sub/a.png")];
        let err = collect(&both, false, &tmp.path().join("out")).unwrap_err();
        assert!(err.to_string().contains("E0561"), "{err}");
    }

    fn setup(tmp: &Path) -> (Records, Item) {
        let input = tmp.join("a.png");
        fs::write(&input, b"source").unwrap();
        let out = tmp.join("out");
        let item = collect(&[input], false, &out).unwrap().items.remove(0);
        (Records::open(&out).unwrap(), item)
    }

    fn record(item: &Item, result: &[u8]) -> Record {
        Record::new(
            "plugin".into(),
            &item.input,
            &item.output,
            "hash".into(),
            result,
            (1, 1),
            BTreeMap::new(),
        )
    }

    #[test]
    fn only_an_unchanged_result_of_this_command_is_kept_or_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let (records, item) = setup(tmp.path());
        let check = |resume, plugin, hash| records.existing(&item, resume, plugin, hash);
        assert!(matches!(
            check(true, "plugin", "hash"),
            Ok(Existing::Missing)
        ));

        // A file that somebody else put there.
        fs::write(&item.output, b"mine").unwrap();
        let err = check(true, "plugin", "hash").unwrap_err().to_string();
        assert!(
            err.contains("E0564") && err.contains("not written by"),
            "{err}"
        );

        records
            .store(&item, &record(&item, b"result"), b"result")
            .unwrap();
        let err = check(false, "plugin", "hash").unwrap_err().to_string();
        assert!(err.contains("--resume"), "{err}");
        assert!(matches!(
            check(true, "plugin", "hash"),
            Ok(Existing::UpToDate(_))
        ));
        assert!(matches!(
            check(true, "plugin", "other"),
            Ok(Existing::Outdated)
        ));
        assert!(matches!(
            check(true, "newer", "hash"),
            Ok(Existing::Outdated)
        ));

        fs::write(&item.output, b"edited").unwrap();
        let err = check(true, "plugin", "hash").unwrap_err().to_string();
        assert!(err.contains("changed after"), "{err}");

        fs::remove_file(&item.output).unwrap();
        assert!(matches!(
            check(true, "plugin", "hash"),
            Ok(Existing::Missing)
        ));
    }

    #[test]
    fn a_second_job_in_the_same_directory_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let first = Records::open(tmp.path()).unwrap();
        let err = Records::open(tmp.path()).err().unwrap().to_string();
        assert!(err.contains("E0570"), "{err}");
        drop(first);
        Records::open(tmp.path()).unwrap();
    }
}
