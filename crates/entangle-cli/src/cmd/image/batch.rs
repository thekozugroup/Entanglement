//! Which files a job reads and writes, and what it remembers about them.
//!
//! Results in `--output-dir` have a record in `.entangle-image/` there: the
//! hashes of the source and the result, and the plugin that was used. With it
//! `--resume` can tell a finished photo from one that is missing, changed at
//! the source, or edited since. A file without a record is never replaced, and
//! neither is the result of another photo.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Permissions};
use std::io::Write as _;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{openat, Mode, OFlags, CWD};
use rustix::io::Errno;
use tempfile::NamedTempFile;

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
const MAX_FILE: u64 = 1024 * 1024 * 1024;
const MAX_DEPTH: usize = 128;

/// One photo of the job.
#[derive(Debug)]
pub(super) struct Item {
    pub(super) input: PathBuf,
    pub(super) output: PathBuf,
    /// For a photo that was found in a directory: that directory, opened when
    /// it was searched, and the path of the photo below it.
    found: Option<(Arc<OwnedFd>, PathBuf)>,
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
    /// The source file without links, from the root directory. Empty in
    /// records that were written before this was noted.
    #[serde(default)]
    source: String,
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
    /// It came from an older source file or another plugin: replace it. The
    /// record says what is there now.
    Outdated(Box<Record>),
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
    let mut roots = Vec::new();
    for input in inputs {
        let meta = std::fs::metadata(input).map_err(ImageError::io(input))?;
        if !meta.is_dir() {
            let name = input.file_name().ok_or_else(|| {
                ImageError::Input(format!("{} has no file name", input.display()))
            })?;
            found.add(input.clone(), None, Path::new(name), output_dir);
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
            return Err(inside(output_dir, input));
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let handle = openat(CWD, input, flags, Mode::empty())
            .map_err(|e| ImageError::io(input)(e.into()))?;
        found.walk(input, &Arc::new(handle), Path::new(""), output_dir)?;
        roots.push((root, input));
    }
    let mut names = BTreeSet::new();
    let mut directories = BTreeSet::new();
    for item in &found.items {
        if !names.insert(&item.output) {
            return Err(ImageError::Output(format!(
                "two photos would both be written to {}; process them with different output \
                 directories",
                item.output.display()
            )));
        }
        // A subdirectory of the results can be an input directory, although
        // the output directory itself is outside.
        let directory = parent(&item.output);
        if !roots.is_empty() && directories.insert(directory) {
            let resolved = resolve(directory)?;
            if let Some((_, input)) = roots.iter().find(|(root, _)| resolved.starts_with(root)) {
                return Err(inside(directory, input));
            }
        }
    }
    if found.items.is_empty() {
        return Err(ImageError::Input(
            "no photos found (PNG, JPEG or camera RAW, by file name)".into(),
        ));
    }
    Ok(found)
}

fn inside(output: &Path, input: &Path) -> ImageError {
    ImageError::Output(format!(
        "the output directory {} is inside the input directory {}: the next run would process \
         the results of this one",
        output.display(),
        input.display()
    ))
}

/// The directory of a file.
fn parent(file: &Path) -> &Path {
    file.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

impl Item {
    /// Read the photo: its bytes, and the permissions of the file.
    ///
    /// A photo that was found in a directory is opened below that directory,
    /// and no link is followed on the way. The directory may belong to
    /// somebody else, and hours can pass between the search and this. A photo
    /// that the user named may be a link.
    pub(super) fn read(&self) -> Result<(Vec<u8>, u32)> {
        self.open()
            .map(File::from)
            .map_err(|e| match e {
                Errno::LOOP | Errno::NOTDIR if self.found.is_some() => std::io::Error::other(
                    "it, or a directory above it, was replaced after the search for photos",
                ),
                e => e.into(),
            })
            .and_then(|file| {
                let mode = file.metadata()?.permissions().mode();
                let contents = entangle_fsutil::read_open_file(&file, &self.input, MAX_FILE)?;
                Ok((contents.bytes, mode))
            })
            .map_err(ImageError::io(&self.input))
    }

    fn open(&self) -> rustix::io::Result<OwnedFd> {
        // NONBLOCK: a FIFO is refused later, not waited for.
        let file = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let Some((root, below)) = &self.found else {
            return openat(CWD, &self.input, file, Mode::empty());
        };
        let directory = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut above: Option<OwnedFd> = None;
        for part in below.parent().into_iter().flat_map(Path::components) {
            let from = above.as_ref().map_or(root.as_fd(), |d| d.as_fd());
            above = Some(openat(from, part.as_os_str(), directory, Mode::empty())?);
        }
        let from = above.as_ref().map_or(root.as_fd(), |d| d.as_fd());
        let name = below.file_name().ok_or(Errno::INVAL)?;
        openat(from, name, file | OFlags::NOFOLLOW, Mode::empty())
    }

    /// The source file as records name it, so that two photos with the same
    /// relative name can be told apart.
    pub(super) fn source(&self) -> Result<String> {
        let path = std::fs::canonicalize(&self.input).map_err(ImageError::io(&self.input))?;
        Ok(match path.to_str() {
            Some(text) => text.to_owned(),
            // Replacing the bytes that are not text could make two names equal.
            None => path
                .as_os_str()
                .as_encoded_bytes()
                .escape_ascii()
                .to_string(),
        })
    }

    fn in_the_way(&self, reason: impl Into<String>) -> ImageError {
        ImageError::OutputExists {
            path: self.output.clone(),
            reason: reason.into(),
        }
    }
}

impl Items {
    /// A single photo with a result of its own name.
    pub(super) fn one(input: PathBuf, output: PathBuf) -> Self {
        Self {
            items: vec![Item {
                input,
                found: None,
                relative: output.clone(),
                output,
            }],
            skipped: 0,
        }
    }

    fn add(
        &mut self,
        input: PathBuf,
        root: Option<&Arc<OwnedFd>>,
        relative: &Path,
        output_dir: &Path,
    ) {
        let mut name = relative.as_os_str().to_owned();
        name.push(SUFFIX);
        self.items.push(Item {
            input,
            found: root.map(|root| (Arc::clone(root), relative.to_owned())),
            output: output_dir.join(&name),
            relative: name.into(),
        });
    }

    fn walk(
        &mut self,
        root: &Path,
        handle: &Arc<OwnedFd>,
        below: &Path,
        output_dir: &Path,
    ) -> Result<()> {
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
                self.walk(root, handle, &relative, output_dir)?;
            } else if kind.is_file() && is_photo(&relative) {
                self.add(root.join(&relative), Some(handle), &relative, output_dir);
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
        source: &str,
        input_blake3: &str,
    ) -> Result<Existing> {
        if std::fs::symlink_metadata(&item.output).is_err() {
            return Ok(Existing::Missing);
        }
        if !resume {
            return Err(item.in_the_way(
                "already exists; use --resume to keep finished results and process the rest",
            ));
        }
        let path = self.path(item);
        let record = entangle_fsutil::read_state_file(&path, MAX_RECORD)
            .map_err(ImageError::io(&path))?
            .and_then(|c| serde_json::from_slice::<Record>(&c.bytes).ok())
            .filter(|r| r.version == RECORD_VERSION)
            .ok_or_else(|| {
                item.in_the_way("was not written by this command, so it is not replaced")
            })?;
        let result = entangle_fsutil::read_regular(&item.output, MAX_FILE)
            .map_err(ImageError::io(&item.output))?;
        if blake3::hash(&result).to_hex().as_str() != record.output_blake3 {
            return Err(
                item.in_the_way("was changed after this command wrote it, so it is not replaced")
            );
        }
        if record.plugin == plugin && record.input_blake3 == input_blake3 {
            Ok(Existing::UpToDate(Box::new(record)))
        } else if record.input_blake3 == input_blake3 || record.source == source {
            Ok(Existing::Outdated(Box::new(record)))
        } else {
            let other = if record.source.is_empty() {
                &record.input
            } else {
                &record.source
            };
            Err(item.in_the_way(format!(
                "is the result of another photo, {other}, so it is not replaced; use another \
                 --output-dir, or delete it if it is not needed"
            )))
        }
    }

    /// Write a result and its record. `outdated` is the record of the result
    /// that this one replaces, if there is one.
    ///
    /// The record comes first: if the process stops in between, the result is
    /// missing and `--resume` makes it. The other order would leave a result
    /// that looks like somebody else's file.
    pub(super) fn store(
        &self,
        item: &Item,
        record: &Record,
        result: &[u8],
        mode: u32,
        outdated: Option<&Record>,
    ) -> Result<()> {
        let ready = prepare(&item.output, result, mode)?;
        if let Some(outdated) = outdated {
            // Minutes may have passed since it was compared with its record.
            let old = entangle_fsutil::read_regular(&item.output, MAX_FILE);
            match old {
                Ok(old) if blake3::hash(&old).to_hex().as_str() == outdated.output_blake3 => {
                    std::fs::remove_file(&item.output).map_err(ImageError::io(&item.output))?;
                }
                Ok(_) => {
                    return Err(item.in_the_way(
                        "was changed while the photo was processed, so it is not replaced",
                    ))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(ImageError::io(&item.output)(e)),
            }
        }
        let path = self.path(item);
        serde_json::to_vec_pretty(record)
            .map_err(std::io::Error::from)
            .and_then(|json| entangle_fsutil::write_private_atomically(&path, &json))
            .map_err(ImageError::io(&path))?;
        publish(ready, item, result, mode)
    }
}

/// Write the result of `--output`.
pub(super) fn write_result(item: &Item, result: &[u8], mode: u32) -> Result<()> {
    publish(prepare(&item.output, result, mode)?, item, result, mode)
}

/// The permissions of a result: whoever may read (or write) the source may do
/// the same with the result, less what the umask takes away. The owner may
/// always do both.
fn result_mode(source_mode: u32) -> u32 {
    0o600 | (source_mode & 0o066)
}

/// Write the result to a temporary file next to `path`.
fn prepare(path: &Path, result: &[u8], source_mode: u32) -> Result<NamedTempFile> {
    let directory = parent(path);
    std::fs::create_dir_all(directory)
        .and_then(|()| {
            let mut file = tempfile::Builder::new()
                .prefix(".entangle-image-")
                // The umask applies to them.
                .permissions(Permissions::from_mode(result_mode(source_mode)))
                .tempfile_in(directory)?;
            file.write_all(result)?;
            file.as_file().sync_all()?;
            Ok(file)
        })
        .map_err(ImageError::io(path))
}

/// Give the finished result its name. Whatever has that name by now, a link
/// included, stays as it is, and the result is not written.
fn publish(ready: NamedTempFile, item: &Item, result: &[u8], source_mode: u32) -> Result<()> {
    let path = &item.output;
    ready
        .persist_noclobber(path)
        .map(drop)
        .map_err(|e| e.error)
        .or_else(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => Err(e),
            _ => write_in_place(path, result, source_mode),
        })
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                item.in_the_way("appeared while the photo was processed, so it is not replaced")
            }
            _ => ImageError::io(path)(e),
        })?;
    // Makes the name durable. Some file systems refuse to sync a directory.
    if let Ok(directory) = File::open(parent(path)) {
        let _ = directory.sync_all();
    }
    Ok(())
}

/// For a file system that can neither rename without replacing nor make hard
/// links: create the file under its final name. If the process is stopped in
/// between, an incomplete file stays.
fn write_in_place(path: &Path, result: &[u8], source_mode: u32) -> std::io::Result<()> {
    // Fails if something is there, and does not follow a link.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(result_mode(source_mode))
        .open(path)?;
    file.write_all(result)
        .and_then(|()| file.sync_all())
        .inspect_err(|_| {
            let _ = std::fs::remove_file(path);
        })
}

impl Record {
    pub(super) fn new(
        plugin: String,
        item: &Item,
        source: String,
        input_blake3: String,
        result: &[u8],
        size: (u32, u32),
        workers: BTreeMap<String, usize>,
    ) -> Self {
        Self {
            version: RECORD_VERSION,
            plugin,
            input: item.input.to_string_lossy().into_owned(),
            source,
            output: item.output.to_string_lossy().into_owned(),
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

        // The output directory is outside, but `photos` in it is the input.
        fs::create_dir(photos.join("photos")).unwrap();
        fs::write(photos.join("photos/x.jpg"), b"x").unwrap();
        let err = collect(std::slice::from_ref(&photos), true, tmp.path()).unwrap_err();
        assert!(err.to_string().contains("E0561"), "{err}");
        // A photo that is named itself may have its result next to it.
        collect(&both[..1], false, &photos).unwrap();
    }

    /// The directory may belong to somebody else, who can replace what is in it
    /// after the search. No link in it leads the job to another file.
    #[test]
    fn a_photo_that_was_replaced_by_a_link_after_the_search_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let path = |name: &str| tmp.path().join(name);
        for dir in ["inbox/trip/day", "private/day"] {
            fs::create_dir_all(path(dir)).unwrap();
        }
        for name in ["inbox/a.png", "inbox/b.png", "inbox/trip/day/c.png"] {
            fs::write(path(name), b"photo").unwrap();
        }
        for name in ["private/a.png", "private/b.png", "private/day/c.png"] {
            fs::write(path(name), b"private").unwrap();
        }
        let found = collect(&[path("inbox")], true, &path("out")).unwrap();
        let read = |i: usize| found.items[i].read().map(|(bytes, _)| bytes);
        for i in 0..3 {
            assert_eq!(read(i).unwrap(), b"photo");
        }

        fs::remove_file(path("inbox/b.png")).unwrap();
        symlink(path("private/b.png"), path("inbox/b.png")).unwrap();
        fs::rename(path("inbox/trip"), path("inbox/old")).unwrap();
        symlink(path("private"), path("inbox/trip")).unwrap();
        for i in [1, 2] {
            let err = read(i).unwrap_err().to_string();
            assert!(
                err.contains("E0572") && err.contains("was replaced"),
                "{err}"
            );
        }
        // The whole directory: what is read is still the one searched.
        fs::rename(path("inbox"), path("moved")).unwrap();
        symlink(path("private"), path("inbox")).unwrap();
        assert_eq!(read(0).unwrap(), b"photo");

        // A link that the user names is followed.
        let named = collect(&[path("moved/b.png")], false, &path("out")).unwrap();
        assert_eq!(named.items[0].read().unwrap().0, b"private");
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
            item,
            "/photos/a.png".into(),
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
        let check =
            |resume, plugin, hash| records.existing(&item, resume, plugin, "/photos/a.png", hash);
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
        fs::remove_file(&item.output).unwrap();

        let first = record(&item, b"result");
        records
            .store(&item, &first, b"result", 0o644, None)
            .unwrap();
        let err = check(false, "plugin", "hash").unwrap_err().to_string();
        assert!(err.contains("--resume"), "{err}");
        assert!(matches!(
            check(true, "plugin", "hash"),
            Ok(Existing::UpToDate(_))
        ));
        assert!(matches!(
            check(true, "plugin", "other"),
            Ok(Existing::Outdated(_))
        ));
        assert!(matches!(
            check(true, "newer", "hash"),
            Ok(Existing::Outdated(_))
        ));
        let second = record(&item, b"second");
        records
            .store(&item, &second, b"second", 0o644, Some(&first))
            .unwrap();
        assert_eq!(fs::read(&item.output).unwrap(), b"second");

        fs::write(&item.output, b"edited").unwrap();
        let err = check(true, "plugin", "hash").unwrap_err().to_string();
        assert!(err.contains("changed after"), "{err}");

        fs::remove_file(&item.output).unwrap();
        assert!(matches!(
            check(true, "plugin", "hash"),
            Ok(Existing::Missing)
        ));
    }

    /// Cameras use the same names again and again.
    #[test]
    fn the_result_of_another_photo_with_the_same_name_is_not_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let photo = |trip: &str| {
            let dir = tmp.path().join(trip);
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("IMG_0001.jpg"), trip).unwrap();
            collect(&[dir], true, &out).unwrap().items.remove(0)
        };
        let (one, two) = (photo("trip1"), photo("trip2"));
        let records = Records::open(&out).unwrap();
        let mut record = record(&one, b"result");
        record.source = one.source().unwrap();
        records
            .store(&one, &record, b"result", 0o644, None)
            .unwrap();
        let check = |item: &Item, plugin: &str, hash: &str| {
            records.existing(item, true, plugin, &item.source().unwrap(), hash)
        };
        let err = check(&two, "plugin", "other").unwrap_err().to_string();
        assert!(
            err.contains("E0564") && err.contains("trip1/IMG_0001.jpg"),
            "{err}"
        );
        assert!(matches!(
            check(&one, "plugin", "other"),
            Ok(Existing::Outdated(_))
        ));
        // The same photo in another place, with a newer plugin.
        assert!(matches!(
            check(&two, "newer", "hash"),
            Ok(Existing::Outdated(_))
        ));

        // A record that does not name its source: it is readable, and nothing
        // is replaced that may belong to another photo.
        let path = records.path(&one);
        let mut old: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        old.as_object_mut().unwrap().remove("source").unwrap();
        fs::write(&path, old.to_string()).unwrap();
        assert!(matches!(
            check(&one, "plugin", "hash"),
            Ok(Existing::UpToDate(_))
        ));
        assert!(check(&one, "plugin", "other").is_err());
    }

    /// Processing takes time. What appears under the name of the result in
    /// the meantime is not replaced, and a link there is not followed.
    #[test]
    fn a_file_that_appears_during_the_work_is_not_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let (records, item) = setup(tmp.path());
        let first = record(&item, b"result");
        let victim = tmp.path().join("victim");
        fs::write(&victim, b"private").unwrap();
        let plants: [&dyn Fn(); 3] = [
            &|| fs::write(&item.output, b"mine").unwrap(),
            &|| symlink(&victim, &item.output).unwrap(),
            &|| symlink(tmp.path().join("nothing"), &item.output).unwrap(),
        ];
        for plant in plants {
            plant();
            let writes = [
                records.store(&item, &first, b"result", 0o644, None),
                write_result(&item, b"result", 0o644),
            ];
            for written in writes {
                let err = written.unwrap_err().to_string();
                assert!(err.contains("E0564") && err.contains("appeared"), "{err}");
            }
            assert!(write_in_place(&item.output, b"result", 0o644).is_err());
            assert_eq!(fs::read(&victim).unwrap(), b"private");
            assert!(!tmp.path().join("nothing").exists());
            fs::remove_file(&item.output).unwrap();
        }

        // The same for an outdated result.
        records
            .store(&item, &first, b"result", 0o644, None)
            .unwrap();
        fs::write(&item.output, b"edited").unwrap();
        let second = record(&item, b"second");
        let err = records
            .store(&item, &second, b"second", 0o644, Some(&first))
            .unwrap_err()
            .to_string();
        assert!(err.contains("E0564") && err.contains("changed"), "{err}");
        assert_eq!(fs::read(&item.output).unwrap(), b"edited");

        // No temporary file stays behind.
        let mut names: Vec<_> = fs::read_dir(tmp.path().join("out"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, [RECORDS, "a.png.dehazed.png"]);
    }

    #[test]
    fn a_result_has_the_permissions_of_its_source() {
        let tmp = tempfile::tempdir().unwrap();
        let (_records, item) = setup(tmp.path());
        let mode = || fs::metadata(&item.output).unwrap().permissions().mode() & 0o777;
        for (source, most) in [(0o600, 0o600), (0o400, 0o600), (0o755, 0o644)] {
            fs::set_permissions(&item.input, Permissions::from_mode(source)).unwrap();
            let (_, read) = item.read().unwrap();
            write_result(&item, b"result", read).unwrap();
            // The umask of the test run may take more away.
            assert_eq!(mode() & !most, 0, "{:o} from {source:o}", mode());
            assert_eq!(mode() & 0o600, 0o600);
            fs::remove_file(&item.output).unwrap();
            write_in_place(&item.output, b"result", read).unwrap();
            assert_eq!(mode() & !most, 0, "{:o} from {source:o}", mode());
            assert_eq!(fs::read(&item.output).unwrap(), b"result");
            fs::remove_file(&item.output).unwrap();
        }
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
