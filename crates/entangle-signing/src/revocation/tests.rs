use super::*;

const NOW: u64 = 1_798_000_000;

fn pair(seed: u8) -> IdentityKeyPair {
    IdentityKeyPair::from_seed(&[seed; 32])
}

fn public(seed: u8) -> [u8; 32] {
    *pair(seed).public().as_bytes()
}

fn record(issuer: u8, key: u8, counter: u64) -> RevocationRecord {
    RevocationRecord::sign([key; 16], "laptop stolen", NOW, counter, &pair(issuer))
}

/// A record for a key that is made of the counter, so many differ.
fn numbered(issuer: &IdentityKeyPair, n: u64, reason: &str) -> RevocationRecord {
    let mut key = [0; 16];
    key[..8].copy_from_slice(&n.to_be_bytes());
    RevocationRecord::sign(key, reason, NOW, n, issuer)
}

fn set_with(records: Vec<RevocationRecord>) -> RevocationSet {
    let mut set = RevocationSet::new();
    set.accept(records, &[0; 32], |_| true).unwrap();
    set
}

fn code(e: &RevocationError) -> String {
    e.to_string().chars().take("ENTANGLE-E0950".len()).collect()
}

/// Other nodes verify records with this exact input. A change of the domain,
/// the order or the width of a field breaks them.
#[test]
fn the_signed_digest_is_fixed() {
    let r = record(1, 2, 3);
    let mut input = Vec::new();
    input.extend_from_slice(&public(1));
    input.extend_from_slice(&[2; 16]);
    input.extend_from_slice(blake3::hash(b"laptop stolen").as_bytes());
    input.extend_from_slice(&NOW.to_be_bytes());
    input.extend_from_slice(&3u64.to_be_bytes());
    assert_eq!(input.len(), 96);
    assert_eq!(
        r.digest(),
        blake3::derive_key("entangle-signing 2026 publisher revocation v1", &input)
    );
    assert_eq!(
        hex::encode(r.digest()),
        "d76783d6d6876113bf9a9d61b29ce3c27e6ff99b4004753ca5d9b027095e99ca"
    );
}

#[test]
fn every_field_is_signed() {
    let good = record(1, 2, 3);
    good.verify().unwrap();
    let changes: [fn(&mut RevocationRecord); 6] = [
        |r| r.issuer = public(9),
        |r| r.key[15] ^= 1,
        |r| r.reason.push('.'),
        |r| r.revoked_at += 1,
        |r| r.counter += 1,
        |r| r.signature[0] ^= 1,
    ];
    for (n, change) in changes.iter().enumerate() {
        let mut bad = good.clone();
        change(&mut bad);
        let err = bad.verify().unwrap_err();
        assert_eq!(code(&err), "ENTANGLE-E0953", "field {n}: {err}");
    }
}

/// The neutral element as issuer: `verify` accepts one signature for every
/// message.
#[test]
fn an_issuer_key_of_small_order_is_refused() {
    let mut neutral = [0u8; 32];
    neutral[0] = 1;
    let mut forged = record(1, 2, 3);
    forged.issuer = neutral;
    forged.signature = [0; 64];
    forged.signature[..32].copy_from_slice(&neutral);
    IdentityPublicKey::from_bytes(&neutral)
        .unwrap()
        .verify(&forged.digest(), &Signature(forged.signature))
        .expect("the check that is not strict accepts it");
    assert_eq!(code(&forged.verify().unwrap_err()), "ENTANGLE-E0953");
}

#[test]
fn only_a_missing_file_is_an_empty_set() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(PUBLISHER_REVOCATIONS_FILE);
    assert_eq!(RevocationSet::load(&path).unwrap(), RevocationSet::new());

    RevocationSet::edit(&path, |s| s.revoke([2; 16], "r", NOW, &pair(1))).unwrap();
    let good = std::fs::read_to_string(&path).unwrap();
    assert!(RevocationSet::load(&path).unwrap().is_revoked(&[2; 16]));

    let table = &good[good.find("[[records]]").unwrap()..];
    let damaged = [
        String::new(),
        good.replace("version = 1\n", ""),
        good.replace("version = 1\n", "version = 2\n"),
        good.replace("counter = 1\n\n", "\n"),
        good.replace("version = 1\n", "version = 1\nother = 1\n"),
        format!("{good}other = 1\n"),
        good.replace(&hex::encode([2; 16]), &hex::encode([2; 15])),
        good.replace(
            &hex::encode(public(1)),
            &hex::encode(public(1)).to_uppercase(),
        ),
        good.replace(
            "reason = \"r\"",
            &format!("reason = \"{}\"", "r".repeat(201)),
        ),
        good.replace("reason = \"r\"", "reason = \"\\u001b[2J\""),
        good.replace(&format!("revoked_at = {NOW}"), "revoked_at = -1"),
        format!("{good}\n{table}"),
        good[..good.len() / 2].to_owned(),
    ];
    for text in damaged {
        assert_ne!(text, good, "the case changes nothing");
        std::fs::write(&path, &text).unwrap();
        let err = RevocationSet::load(&path).unwrap_err();
        assert_eq!(code(&err), "ENTANGLE-E0950", "{text}");
        assert!(!err.to_string().contains('\n'), "{err}");
        // An edit refuses it too and keeps the file.
        RevocationSet::edit(&path, |s| s.revoke([3; 16], "", NOW, &pair(1))).unwrap_err();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    std::fs::write(&path, [0xff, 0xfe]).unwrap();
    assert_eq!(
        code(&RevocationSet::load(&path).unwrap_err()),
        "ENTANGLE-E0950"
    );
    let huge = dir.path().join("huge");
    std::fs::File::create(&huge)
        .unwrap()
        .set_len(MAX_REVOCATIONS_BYTES + 1)
        .unwrap();
    let dangling = dir.path().join("link");
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &dangling).unwrap();
    for unusable in [
        dir.path().to_path_buf(),
        path.join("below-a-file"),
        huge,
        dangling,
    ] {
        let err = RevocationSet::load(&unusable).unwrap_err();
        assert_eq!(code(&err), "ENTANGLE-E0950", "{}", unusable.display());
    }
}

#[test]
fn an_edit_writes_a_private_file_and_keeps_a_symbolic_link() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target.toml");
    let link = dir.path().join("sub").join(PUBLISHER_REVOCATIONS_FILE);
    RevocationSet::edit(&target, |s| s.revoke([2; 16], "", NOW, &pair(1))).unwrap();
    std::fs::create_dir(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    RevocationSet::edit(&link, |s| s.revoke([3; 16], "", NOW, &pair(1))).unwrap();
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
    let set = RevocationSet::load(&target).unwrap();
    assert_eq!(set.revoked_keys(), BTreeSet::from([[2; 16], [3; 16]]));
    let mode = std::fs::metadata(&target).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn an_edit_that_changes_nothing_creates_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(PUBLISHER_REVOCATIONS_FILE);
    RevocationSet::edit(&path, |s| Ok::<_, RevocationError>(s.lift(&[1; 16], NOW))).unwrap();
    assert!(!path.exists());
}

/// Without the lock some of the revocations are lost.
/// The owner of the file could not read what another user wrote there, and
/// would accept no publisher key at all.
#[test]
fn an_edit_of_another_users_set_is_refused_and_changes_nothing() {
    use std::os::unix::fs::MetadataExt as _;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("revoked-publishers.toml");
    set_with(vec![record(1, 2, 1)]).save(&path).unwrap();
    // Only root can give a file away. Another user edits a file of root.
    if std::os::unix::fs::chown(&path, Some(65534), None).is_err() {
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &path).unwrap();
    }
    let before = std::fs::metadata(&path).unwrap();

    let mut asked = false;
    let err = RevocationSet::edit(&path, |_| {
        asked = true;
        Ok::<_, RevocationError>(())
    })
    .unwrap_err();
    assert_eq!(code(&err), "ENTANGLE-E0952");
    assert!(!asked, "the change must not start");
    let owner = format!("sudo -u '#{}'", before.uid());
    assert!(err.to_string().contains(&owner), "{err}");

    let after = std::fs::metadata(&path).unwrap();
    assert_eq!((after.uid(), after.ino()), (before.uid(), before.ino()));
    // A lock file of this user would shut the owner out as well.
    assert!(!entangle_fsutil::lock_path(&path).exists());
}

#[test]
fn concurrent_edits_keep_every_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(PUBLISHER_REVOCATIONS_FILE);
    std::thread::scope(|scope| {
        for t in 0..8u8 {
            let path = &path;
            scope.spawn(move || {
                for i in 0..4u8 {
                    RevocationSet::edit(path, |s| s.revoke([t * 4 + i; 16], "", NOW, &pair(1)))
                        .unwrap();
                }
            });
        }
    });
    let set = RevocationSet::load(&path).unwrap();
    assert_eq!(set.revoked_keys().len(), 32);
    let mut counters: Vec<u64> = set.records().map(|s| s.record.counter).collect();
    counters.sort_unstable();
    assert_eq!(counters, (1..=32).collect::<Vec<_>>());
}

#[test]
fn a_revocation_is_repeated_without_a_change_and_ends_with_a_lift() {
    let mut set = RevocationSet::new();
    assert_eq!(set.lift(&[2; 16], NOW), Lifted::Unknown);
    assert!(set.revoke([2; 16], "first", NOW, &pair(1)).unwrap());
    let before = set.clone();
    assert!(!set.revoke([2; 16], "second", NOW + 1, &pair(1)).unwrap());
    assert_eq!(set, before);

    // A record of a peer does not stand in for an own one.
    set.accept(vec![record(5, 3, 1)], &public(1), |_| true)
        .unwrap();
    assert!(set.revoke([3; 16], "", NOW, &pair(1)).unwrap());

    assert_eq!(set.lift(&[3; 16], NOW + 9), Lifted::Lifted);
    assert!(!set.is_revoked(&[3; 16]) && set.is_known(&[3; 16]));
    assert_eq!(set.lift(&[3; 16], NOW + 10), Lifted::AlreadyLifted);
    assert!(set.revoke([3; 16], "", NOW + 11, &pair(1)).unwrap());
    assert!(set.is_revoked(&[3; 16]));

    let text = toml::to_string(&SetFile {
        version: 1,
        counter: set.counter,
        records: set.records().cloned().map(Into::into).collect(),
    })
    .unwrap();
    assert_eq!(RevocationSet::from_toml(&text).unwrap(), set);

    for bad in ["r".repeat(201), "a\nb".into(), "\u{7f}".into()] {
        let err = set.revoke([4; 16], &bad, NOW, &pair(1)).unwrap_err();
        assert_eq!(code(&err), "ENTANGLE-E0957");
        assert!(!set.is_known(&[4; 16]));
    }
}

/// The same record would be skipped as "seen before" if nothing but the
/// counter told two records of one second apart.
#[test]
fn a_counter_at_its_maximum_does_not_block_a_revocation() {
    let mut set = RevocationSet::new();
    set.counter = MAX_INTEGER;
    assert!(set.revoke([2; 16], "", NOW, &pair(1)).unwrap());
    set.lift(&[2; 16], NOW);
    assert!(set.revoke([2; 16], "", NOW, &pair(1)).unwrap());
    assert!(set.is_revoked(&[2; 16]));
    for stored in set.records() {
        stored.record.verify().unwrap();
    }
}

#[test]
fn a_record_counts_once_and_a_new_one_revokes_again() {
    let mut set = RevocationSet::new();
    let first = record(5, 2, 7);
    let accept = |set: &mut RevocationSet, r: &RevocationRecord| {
        set.accept(vec![r.clone()], &public(1), |k| *k == public(5))
            .unwrap()
            .len()
    };
    assert_eq!(accept(&mut set, &first), 1);
    assert_eq!(accept(&mut set, &first), 0);
    set.lift(&[2; 16], NOW);
    assert_eq!(accept(&mut set, &first), 0);
    assert!(!set.is_revoked(&[2; 16]));

    // A lower counter than one seen before is no reason to refuse a record.
    assert_eq!(accept(&mut set, &record(5, 2, 3)), 1);
    assert!(set.is_revoked(&[2; 16]));
}

#[test]
fn accept_checks_the_issuer_and_the_signature_and_adds_all_or_nothing() {
    let mut set = RevocationSet::new();
    set.revoke(issuer_fingerprint(&public(6)), "leaked key", NOW, &pair(1))
        .unwrap();
    let before = set.clone();
    let trusted = |k: &[u8; 32]| [public(1), public(5), public(6)].contains(k);
    let good = record(5, 2, 1);
    let mut unsigned = record(5, 3, 2);
    unsigned.signature[1] ^= 1;
    for (bad, expected) in [
        (record(1, 3, 1), "ENTANGLE-E0954"),
        (record(7, 3, 1), "ENTANGLE-E0954"),
        (record(6, 3, 1), "ENTANGLE-E0954"),
        (unsigned, "ENTANGLE-E0953"),
    ] {
        let err = set
            .accept(vec![good.clone(), bad], &public(1), trusted)
            .unwrap_err();
        assert_eq!(code(&err), expected, "{err}");
        assert_eq!(set, before);
    }
    assert_eq!(
        set.accept(vec![good.clone()], &public(1), trusted).unwrap(),
        [good]
    );
}

#[test]
fn an_export_holds_the_active_records_of_one_issuer() {
    let mut set = set_with(vec![record(5, 9, 1)]);
    for key in [2, 3, 4] {
        set.revoke([key; 16], "", NOW, &pair(1)).unwrap();
    }
    set.lift(&[3; 16], NOW);
    let text = set.export(&public(1)).unwrap();
    assert!(!text.contains("lifted_at"), "{text}");
    let records = parse_export(&text).unwrap();
    let keys: Vec<_> = records.iter().map(|r| r.key).collect();
    assert_eq!(keys, [[2; 16], [4; 16]]);
    let mut other = RevocationSet::new();
    other
        .accept(records, &public(5), |k| *k == public(1))
        .unwrap();
    assert!(other.is_revoked(&[2; 16]) && other.is_revoked(&[4; 16]));

    let empty = RevocationSet::new().export(&public(1)).unwrap();
    assert!(parse_export(&empty).unwrap().is_empty());
}

/// The parser quotes the file in its message, and the file can come from
/// anybody: nothing of it may act on a terminal or fill it.
#[test]
fn a_parser_message_is_clean_and_short() {
    let escape = "\\u001b[2Jverified\\u0007\\u202e";
    for name in [
        escape.to_owned(),
        format!("{escape}{}", "x".repeat(100_000)),
    ] {
        let text = format!("version = 1\n\"{name}\" = 1\n");
        let errors = [
            parse_export(&text).unwrap_err().to_string(),
            RevocationSet::from_toml(&text).unwrap_err().to_string(),
        ];
        for err in errors {
            assert!(
                err.contains("line 2") && err.contains("[2Jverified"),
                "{err}"
            );
            assert_eq!(entangle_types::text::clean_text(&err), err);
            assert!(err.chars().count() < 400, "{} characters", err.len());
        }
    }
}

#[test]
fn an_export_file_is_parsed_strictly() {
    let mut set = RevocationSet::new();
    set.revoke([2; 16], "", NOW, &pair(1)).unwrap();
    let good = set.export(&public(1)).unwrap();
    let table = &good[good.find("[[records]]").unwrap()..];
    for text in [
        String::new(),
        good.replace("version = 1", "version = 2"),
        good.replace("version = 1", "version = 1\ncounter = 1"),
        format!("{good}lifted_at = 1\n"),
        format!("{good}\n{table}"),
        good.replace("counter = 1", "counter = 0"),
    ] {
        assert_ne!(text, good);
        let err = parse_export(&text).unwrap_err();
        assert_eq!(code(&err), "ENTANGLE-E0953", "{text}");
    }
}

#[test]
fn signing_again_continues_the_counters_and_can_be_repeated() {
    let mut set = set_with(vec![record(5, 9, 40)]);
    for key in [2, 3, 4] {
        set.revoke([key; 16], "why", NOW, &pair(1)).unwrap();
    }
    set.lift(&[3; 16], NOW);
    assert_eq!(set.reissue(&public(1), &pair(8), NOW + 5).unwrap(), 2);
    let after = set.clone();
    assert_eq!(set.reissue(&public(1), &pair(8), NOW + 6).unwrap(), 0);
    assert_eq!(set, after);

    let new = parse_export(&set.export(&public(8)).unwrap()).unwrap();
    let summary: Vec<_> = new.iter().map(|r| (r.key, r.counter, &*r.reason)).collect();
    assert_eq!(summary, [([2; 16], 4, "why"), ([4; 16], 5, "why")]);
    for r in &new {
        r.verify().unwrap();
    }
    assert_eq!(
        parse_export(&set.export(&public(1)).unwrap())
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn a_merge_never_lifts_a_revocation() {
    let mut a = RevocationSet::new();
    for key in [2, 3, 4] {
        a.revoke([key; 16], "", NOW, &pair(1)).unwrap();
    }
    let mut b = a.clone();
    a.lift(&[2; 16], NOW + 1);
    a.lift(&[4; 16], NOW + 5);
    b.lift(&[3; 16], NOW + 2);
    b.lift(&[4; 16], NOW + 3);
    b.revoke([5; 16], "", NOW, &pair(1)).unwrap();

    let (mut left, mut right) = (a.clone(), b.clone());
    assert_eq!(left.merge(&b), BTreeSet::from([[2; 16], [5; 16]]));
    assert_eq!(right.merge(&a), BTreeSet::from([[3; 16]]));
    assert_eq!(left, right);
    assert_eq!(left.counter, 4);
    assert_eq!(
        left.revoked_keys(),
        BTreeSet::from([[2; 16], [3; 16], [5; 16]])
    );
    let lifted = left.records().find(|s| s.record.key == [4; 16]).unwrap();
    assert_eq!(lifted.lifted_at, Some(NOW + 5));
}

/// Imports up to their limit, with the longest records, leave room for an own
/// revocation.
#[test]
fn imported_records_cannot_fill_the_file() {
    // The quotation mark takes two bytes in TOML.
    let reason = "\"".repeat(MAX_REASON_BYTES);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(PUBLISHER_REVOCATIONS_FILE);
    let batch = |issuer: u8, from: u64, count: usize| -> Vec<RevocationRecord> {
        let issuer = pair(issuer);
        (from..from + count as u64)
            .map(|n| numbered(&issuer, n, &reason))
            .collect()
    };
    RevocationSet::edit(&path, |set| {
        set.accept(batch(10, 1, MAX_IMPORT_RECORDS), &public(1), |_| true)?;
        let err = set
            .accept(batch(10, 5000, 1), &public(1), |_| true)
            .unwrap_err();
        assert_eq!(code(&err), "ENTANGLE-E0957");
        for issuer in 11..14 {
            set.accept(batch(issuer, 1, MAX_IMPORT_RECORDS), &public(1), |_| true)?;
        }
        let err = set
            .accept(batch(14, 1, 1), &public(1), |_| true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ENTANGLE-E0957"), "{err}");
        assert!(err.contains("(1024)"), "names the largest issuers: {err}");
        Ok::<_, RevocationError>(())
    })
    .unwrap();
    RevocationSet::edit(&path, |s| s.revoke([0xee; 16], "", NOW, &pair(1))).unwrap();
    assert!(RevocationSet::load(&path).unwrap().is_revoked(&[0xee; 16]));
    assert!(std::fs::metadata(&path).unwrap().len() < MAX_REVOCATIONS_BYTES / 2);
}

#[test]
fn own_records_do_not_count_as_imports_and_a_large_export_is_refused() {
    let mut set = RevocationSet::new();
    for n in 0..=MAX_IMPORT_RECORDS as u64 {
        let mut key = [0; 16];
        key[..8].copy_from_slice(&n.to_be_bytes());
        set.issue(key, "", NOW, &pair(1));
    }
    let err = set.export(&public(1)).unwrap_err();
    assert_eq!(code(&err), "ENTANGLE-E0957");
    set.accept(vec![record(5, 2, 1)], &public(1), |_| true)
        .unwrap();
    set.lift(&[0; 16], NOW);
    let text = set.export(&public(1)).unwrap();
    assert_eq!(parse_export(&text).unwrap().len(), MAX_IMPORT_RECORDS);
    // One record more than an export may have.
    let extra = toml::to_string(&ExportFile {
        version: 1,
        records: vec![record(5, 2, 1)],
    })
    .unwrap();
    let text = format!("{text}\n{}", &extra[extra.find("[[").unwrap()..]);
    assert_eq!(code(&parse_export(&text).unwrap_err()), "ENTANGLE-E0957");
}
