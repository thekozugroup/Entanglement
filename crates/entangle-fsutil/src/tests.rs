use super::*;
use std::os::unix::fs::symlink;

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

// ── Atomic replacement ───────────────────────────────────────────────────────

#[test]
fn atomic_write_keeps_permissions_and_follows_symlinks() {
    let d = tempfile::tempdir().unwrap();
    let (real, link) = (d.path().join("real"), d.path().join("link"));
    std::fs::write(&real, "old").unwrap();
    set_mode(&real, 0o640);
    symlink(&real, &link).unwrap();

    atomic_write(&link, b"new", 0o644).unwrap();

    let meta = std::fs::symlink_metadata(&link).unwrap();
    assert!(meta.file_type().is_symlink(), "the link was replaced");
    assert_eq!(std::fs::read(&real).unwrap(), b"new");
    assert_eq!(mode_of(&real), 0o640);
}

#[test]
fn only_a_link_at_the_path_itself_is_resolved() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("dir");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("file"), "").unwrap();
    // A path through a linked directory that names no link stays as it is.
    symlink(&dir, d.path().join("via")).unwrap();
    let through = d.path().join("via/file");
    assert_eq!(resolve_symlink(&through), through);
    let link = d.path().join("link");
    symlink(&through, &link).unwrap();
    assert_eq!(
        resolve_symlink(&link),
        std::fs::canonicalize(dir.join("file")).unwrap()
    );
}

#[test]
fn atomic_write_creates_parents_and_uses_the_default_mode_for_a_new_file() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("a/b/c");
    atomic_write(&p, b"x", 0o640).unwrap();
    assert_eq!(mode_of(&p), 0o640);
    assert_eq!(file_names(p.parent().unwrap()), ["c"], "temp file left");
}

#[test]
fn private_write_is_always_0600_and_replaces_a_symlink() {
    let d = tempfile::tempdir().unwrap();
    let (real, link) = (d.path().join("real"), d.path().join("link"));
    std::fs::write(&real, "untouched").unwrap();
    symlink(&real, &link).unwrap();
    write_private_atomically(&link, b"secret").unwrap();
    assert!(std::fs::symlink_metadata(&link).unwrap().is_file());
    assert_eq!(mode_of(&link), 0o600);
    assert_eq!(std::fs::read(&real).unwrap(), b"untouched");

    set_mode(&link, 0o644);
    write_private_atomically(&link, b"secret 2").unwrap();
    assert_eq!(mode_of(&link), 0o600);
}

/// The temp copy of a private file (for example a 0600 ~/.zshrc with an API
/// key) must never be readable by others, not even before its final mode is
/// set.
#[test]
fn the_temp_copy_is_private_from_the_start() {
    let d = tempfile::tempdir().unwrap();
    let tmp = temp_path(&d.path().join("x"));
    assert_eq!(
        tmp.parent(),
        Some(d.path()),
        "rename needs the same directory"
    );
    create_private(&tmp).unwrap();
    assert_eq!(mode_of(&tmp) & 0o077, 0);
    let again = create_private(&tmp).unwrap_err();
    assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
    assert_ne!(tmp, temp_path(&d.path().join("x")));
}

/// A key file must never be left empty or short: it would be taken for the key
/// at every later start.
#[test]
fn a_new_private_file_is_complete_and_never_replaces_another() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("new-dir/key");
    create_private_file(&path, b"one").unwrap();
    assert_eq!(
        (mode_of(&path), mode_of(path.parent().unwrap())),
        (0o600, 0o700)
    );
    let link = d.path().join("new-dir/link");
    symlink("missing", &link).unwrap();
    for existing in [&path, &link] {
        let err = create_private_file(existing, b"two").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    }
    assert_eq!(std::fs::read(&path).unwrap(), b"one");
    assert_eq!(file_names(path.parent().unwrap()), ["key", "link"]);

    // The content is written before the name exists.
    let other = d.path().join("other");
    place(&other, b"three", None, |tmp, target| {
        assert_eq!(std::fs::read(tmp).unwrap(), b"three");
        assert!(!target.exists());
        Err(io::ErrorKind::StorageFull.into())
    })
    .unwrap_err();
    assert_eq!(file_names(d.path()), ["new-dir"]);
}

#[test]
fn a_failed_replacement_keeps_the_target_and_leaves_no_temp_file() {
    let d = tempfile::tempdir().unwrap();
    // rename() refuses to replace a directory with a file.
    let target = d.path().join("target");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("keep"), "").unwrap();
    write_private_atomically(&target, b"x").unwrap_err();
    assert!(target.join("keep").exists());
    assert_eq!(file_names(d.path()), ["target"]);
}

/// The user ids are arguments here, so this needs no root.
#[test]
fn only_the_owner_may_change_a_state_file() {
    let d = tempfile::tempdir().unwrap();
    let (file, link) = (d.path().join("state"), d.path().join("link"));
    std::fs::write(&file, "").unwrap();
    symlink(&file, &link).unwrap();
    let owner = std::fs::metadata(&file).unwrap().uid();
    let other = owner + 1;
    for path in [&file, &link] {
        check_owner(path).unwrap();
        check_owner_as(path, owner).unwrap();
        let err = check_owner_as(path, other).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains(&format!("'#{owner}'")), "{err}");
    }

    // A new file: users may create one in a shared directory such as /tmp.
    let new = d.path().join("new");
    check_owner_as(&new, owner).unwrap();
    check_owner_as(&new, other).unwrap();
    // Root may not create one in the directory of somebody else.
    assert_eq!(check_owner_as(&new, 0).is_ok(), owner == 0);
    check_owner_as(&d.path().join("no-dir/new"), 0).unwrap();
}

// ── Advisory locks ───────────────────────────────────────────────────────────

#[test]
fn a_lock_excludes_every_other_holder_until_it_is_dropped() {
    let d = tempfile::tempdir().unwrap();
    let state = d.path().join("new-dir/state.toml");
    let held = FileLock::acquire(&state).unwrap();
    assert!(FileLock::try_acquire(&state).unwrap().is_none());
    assert_eq!(mode_of(&lock_path(&state)), 0o600);
    assert_eq!(mode_of(state.parent().unwrap()), 0o700);
    assert!(
        !state.exists(),
        "taking the lock must not create the state file"
    );

    // Replacing the state file does not release the lock.
    write_private_atomically(&state, b"1").unwrap();
    assert!(FileLock::try_acquire(&state).unwrap().is_none());

    drop(held);
    assert!(FileLock::try_acquire(&state).unwrap().is_some());
}

#[test]
fn the_holder_of_a_lock_can_leave_a_note() {
    let d = tempfile::tempdir().unwrap();
    let state = d.path().join("state");
    assert!(read_lock_note(&state, 10).unwrap().is_empty(), "no file");
    let held = FileLock::acquire(&state).unwrap();
    for note in [&b"a longer"[..], b"note", b""] {
        held.write_note(note).unwrap();
        assert_eq!(read_lock_note(&state, 10).unwrap(), note);
    }
}

/// Root works on the state directory of another user: that user can open the
/// lock file afterwards. A symbolic link there gives away no other file.
#[test]
fn a_lock_file_that_root_creates_belongs_to_the_owner_of_the_directory() {
    const OTHER: u32 = 65534;
    let d = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    if std::os::unix::fs::chown(d.path(), Some(OTHER), Some(OTHER)).is_err() {
        eprintln!("skipped: only root can give a directory to another user");
        return;
    }
    let owner = |path: &Path| std::fs::metadata(path).unwrap().uid();

    let state = d.path().join("state");
    drop(FileLock::try_acquire(&state).unwrap().unwrap());
    assert_eq!(owner(&lock_path(&state)), OTHER);
    assert_eq!(mode_of(&lock_path(&state)), 0o600);

    let existing = outside.path().join("existing");
    std::fs::write(&existing, "").unwrap();
    for target in [existing, outside.path().join("missing")] {
        let state = d.path().join(target.file_name().unwrap());
        symlink(&target, lock_path(&state)).unwrap();
        drop(FileLock::acquire(&state).unwrap());
        assert_eq!(owner(&target), 0, "{}", target.display());
    }
}

/// Without the lock, two writers read the same old value and one change is
/// lost.
#[test]
fn concurrent_changes_under_the_lock_are_all_kept() {
    let d = tempfile::tempdir().unwrap();
    let state = d.path().join("counter");
    write_private_atomically(&state, b"0").unwrap();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..25 {
                    let _lock = FileLock::acquire(&state).unwrap();
                    let n: u32 = std::fs::read_to_string(&state).unwrap().parse().unwrap();
                    write_private_atomically(&state, (n + 1).to_string().as_bytes()).unwrap();
                }
            });
        }
    });
    assert_eq!(std::fs::read_to_string(&state).unwrap(), "200");
}

/// The daemon holds a lock for its whole life. A program it starts must not
/// keep that lock after the daemon ended.
#[test]
fn a_child_process_does_not_inherit_the_lock() {
    let d = tempfile::tempdir().unwrap();
    let state = d.path().join("state");
    let held = FileLock::acquire(&state).unwrap();
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .unwrap();
    drop(held);
    let free = FileLock::try_acquire(&state).unwrap().is_some();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(free, "the child still holds the lock");
}

// ── Change detection ─────────────────────────────────────────────────────────

#[test]
fn a_stamp_changes_when_the_file_is_replaced_or_rewritten_in_place() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("f");
    assert_eq!(FileStamp::of(&p).unwrap(), None);

    write_private_atomically(&p, b"aaaa").unwrap();
    let first = FileStamp::of(&p).unwrap().unwrap();
    assert_eq!(FileStamp::of(&p).unwrap(), Some(first), "no change");

    settle(&p);
    write_private_atomically(&p, b"bbbb").unwrap();
    let second = FileStamp::of(&p).unwrap().unwrap();
    assert_ne!(first, second, "replaced by rename, same length");

    settle(&p);
    std::fs::write(&p, "cccc").unwrap();
    assert_ne!(
        FileStamp::of(&p).unwrap(),
        Some(second),
        "same inode and length"
    );
}

/// Wait until a further change of `p` is sure to give another stamp.
fn settle(p: &Path) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !FileStamp::of(p).unwrap().unwrap().is_settled() {
        assert!(std::time::Instant::now() < deadline, "never settled");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_stamp_is_not_settled_right_after_a_change() {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let stamp = |age: Duration| {
        let at = now - age;
        let time = (at.as_secs() as i64, i64::from(at.subsec_nanos()));
        FileStamp {
            dev: 1,
            ino: 1,
            len: 1,
            modified: time,
            changed: time,
        }
    };
    assert!(!stamp(Duration::ZERO).is_settled());
    assert!(stamp(Duration::from_secs(10)).is_settled());
    // A change that lies in the future (the clock was set back) proves nothing.
    let mut future = stamp(Duration::ZERO);
    future.changed.0 += 3600;
    assert!(!future.is_settled());
}

// ── Bounded reads ────────────────────────────────────────────────────────────

#[test]
fn reads_accept_the_limit_and_refuse_one_byte_more() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("f");
    std::fs::write(&p, "12345").unwrap();
    assert_eq!(read_regular(&p, 5).unwrap(), b"12345");
    assert_eq!(read_state_file(&p, 5).unwrap().unwrap().bytes, b"12345");
    for err in [
        read_regular(&p, 4).unwrap_err(),
        read_state_file(&p, 4).unwrap_err(),
    ] {
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("limit of 4 bytes"), "{err}");
    }
}

/// `/proc` files report length 0, so only counting the bytes that were read
/// can notice that they are too long.
#[cfg(target_os = "linux")]
#[test]
fn the_limit_counts_what_is_read_not_what_the_file_claims() {
    let p = Path::new("/proc/self/status");
    assert_eq!(std::fs::metadata(p).unwrap().len(), 0);
    assert!(read_regular(p, 8).is_err());
    assert!(!read_regular(p, 1 << 20).unwrap().is_empty());
}

#[test]
fn a_missing_file_is_none_for_a_state_file_and_an_error_for_a_package() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("missing");
    assert!(read_state_file(&p, 1).unwrap().is_none());
    let err = read_regular(&p, 1).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
}

#[test]
fn only_a_state_file_may_be_a_symlink() {
    let d = tempfile::tempdir().unwrap();
    let (real, link) = (d.path().join("real"), d.path().join("link"));
    std::fs::write(&real, "x").unwrap();
    symlink(&real, &link).unwrap();
    let contents = read_state_file(&link, 10).unwrap().unwrap();
    assert_eq!(contents.bytes, b"x");
    assert_eq!(Some(contents.stamp), FileStamp::of(&link).unwrap());
    let err = read_regular(&link, 10).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let expected = format!("{} is a symbolic link", link.display());
    assert_eq!(err.to_string(), expected);
}

/// A caller can tell which file it got when a link leads to it.
#[test]
fn a_resolved_read_names_the_file_behind_the_links() {
    let d = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(d.path()).unwrap();
    let real = base.join("dir/real");
    std::fs::create_dir(base.join("dir")).unwrap();
    std::fs::write(&real, "x").unwrap();
    std::os::unix::fs::symlink("dir", base.join("d")).unwrap();
    std::os::unix::fs::symlink("d/real", base.join("link")).unwrap();
    for path in [&real, &base.join("d/real"), &base.join("link")] {
        let (contents, target) = read_resolved(path, 10).unwrap().unwrap();
        assert_eq!((contents.bytes.as_slice(), &target), (&b"x"[..], &real));
    }
    assert!(read_resolved(&base.join("none"), 10).unwrap().is_none());
}

#[test]
fn a_link_without_a_target_is_not_a_missing_file() {
    let d = tempfile::tempdir().unwrap();
    let (real, link, chain, circle) = (
        d.path().join("real"),
        d.path().join("link"),
        d.path().join("chain"),
        d.path().join("circle"),
    );
    symlink(&real, &link).unwrap();
    symlink(&link, &chain).unwrap();
    symlink(&circle, &circle).unwrap();
    for p in [&link, &chain, &circle] {
        for err in [
            read_state_file(p, 10).unwrap_err(),
            FileStamp::of(p).unwrap_err(),
        ] {
            assert_ne!(err.kind(), io::ErrorKind::NotFound);
            assert!(err.to_string().contains("symbolic link"), "{err}");
        }
    }
    std::fs::write(&real, "x").unwrap();
    assert_eq!(read_state_file(&chain, 10).unwrap().unwrap().bytes, b"x");
    std::fs::remove_file(&link).unwrap();
    assert!(read_state_file(&link, 10).unwrap().is_none());
    assert!(FileStamp::of(&link).unwrap().is_none());
}

/// The target can be there: the error names the cause and does not say that
/// it is missing.
#[test]
fn a_link_whose_target_cannot_be_looked_up_gives_the_cause() {
    let d = tempfile::tempdir().unwrap();
    let (file, link) = (d.path().join("file"), d.path().join("link"));
    std::fs::write(&file, "").unwrap();
    symlink(file.join("below"), &link).unwrap();
    for err in [
        read_state_file(&link, 10).unwrap_err(),
        FileStamp::of(&link).unwrap_err(),
    ] {
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory, "{err}");
    }
}

#[test]
fn directories_devices_and_fifos_are_refused_without_blocking() {
    let d = tempfile::tempdir().unwrap();
    let fifo = d.path().join("fifo");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    assert!(made.unwrap().success());
    for p in [d.path(), Path::new("/dev/zero"), fifo.as_path()] {
        for err in [
            read_regular(p, 1 << 20).unwrap_err(),
            read_state_file(p, 1 << 20).unwrap_err(),
        ] {
            assert!(err.to_string().contains("not a regular file"), "{err}");
        }
    }
}
