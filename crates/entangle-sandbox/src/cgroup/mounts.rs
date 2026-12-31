//! Where the control group file systems are mounted, and which group of them
//! can be the parent of ours.

use std::os::unix::ffi::OsStringExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

/// One line of `/proc/self/mountinfo`.
#[derive(Debug)]
struct Mount {
    /// The directory of the file system that is mounted.
    root: String,
    at: PathBuf,
    read_only: bool,
    kind: String,
}

/// The kernel writes blanks and backslashes as three octal digits.
fn unescape(field: &str) -> PathBuf {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = (bytes[i] == b'\\')
            .then(|| field.get(i + 1..i + 4))
            .flatten()
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match octal {
            Some(b) => {
                out.push(b);
                i += 4;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// The mounts that can be seen: of several at the same place the last one,
/// which covers the others.
fn mounts(mountinfo: &str) -> Vec<Mount> {
    let mut out: Vec<Mount> = Vec::new();
    for line in mountinfo.lines() {
        // 36 35 98:0 /root /mounted/at rw,noatime master:1 - ext4 /dev/sda rw
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left: Vec<&str> = left.split(' ').collect();
        let (Some(root), Some(at), Some(options)) = (left.get(3), left.get(4), left.get(5)) else {
            continue;
        };
        let at = unescape(at);
        out.retain(|m| m.at != at);
        out.push(Mount {
            root: (*root).to_owned(),
            at,
            read_only: options.split(',').any(|o| o == "ro"),
            kind: right.split(' ').next().unwrap_or_default().to_owned(),
        });
    }
    out
}

/// The directory of the group that this process is in, from the text of
/// `/proc/self/mountinfo` and `/proc/self/cgroup`.
pub(super) fn own_group(mountinfo: &str, cgroup: &str) -> Result<PathBuf, String> {
    let mounts: Vec<Mount> = mounts(mountinfo)
        .into_iter()
        .filter(|m| m.kind == "cgroup2" && m.root == "/")
        .collect();
    let mount = mounts
        .iter()
        .find(|m| !m.read_only)
        .or(mounts.first())
        .ok_or("cgroup v2 is not mounted")?;
    if mount.read_only {
        return Err(format!(
            "{} is mounted read-only (in a systemd unit: ProtectControlGroups=)",
            mount.at.display()
        ));
    }
    let own = cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("this process is in no group of cgroup v2")?;
    let relative = Path::new(own.trim_start_matches('/'));
    if relative.as_os_str().is_empty() {
        return Err("this process runs in the root group".into());
    }
    // A group outside of this process's namespace shows as `/../...`.
    if !relative
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(format!("this process sees its own group as {own:?}"));
    }
    Ok(mount.at.join(relative))
}

/// The parent of `own`, if it can hold our groups. `marked` tells whether
/// systemd delegated a group.
pub(super) fn candidate(own: &Path, marked: impl Fn(&Path) -> bool) -> Result<PathBuf, String> {
    let unit = own
        .extension()
        .is_some_and(|e| e == "service" || e == "scope" || e == "slice");
    // The parent of a unit belongs to systemd, also where it carries the mark
    // (`user@1000.service` does).
    if unit {
        return Err(if marked(own) {
            "this unit has Delegate= but no DelegateSubgroup=, or systemd is older than 254 and \
             does not know that key"
        } else {
            "this service has no delegated cgroup (needs systemd 254, Delegate= and \
             DelegateSubgroup=)"
        }
        .into());
    }
    match own.parent() {
        Some(parent) if marked(parent) => Ok(parent.to_path_buf()),
        _ => Err("systemd did not delegate the cgroup above this process".into()),
    }
}

/// Whether `path` is, contains or lies in a mounted cgroup file system of
/// either version. Whoever can write there can lift the limits of a group,
/// or leave it. `path` must be resolved. The mounts are read once.
pub fn overlaps_mount(path: &Path) -> bool {
    static MOUNTS: OnceLock<Vec<PathBuf>> = OnceLock::new();
    let mounts = MOUNTS.get_or_init(|| {
        std::fs::read_to_string("/proc/self/mountinfo")
            .map(|text| cgroup_mounts(&text))
            .unwrap_or_default()
    });
    overlaps(mounts, path)
}

fn cgroup_mounts(mountinfo: &str) -> Vec<PathBuf> {
    mounts(mountinfo)
        .into_iter()
        .filter(|m| m.kind == "cgroup" || m.kind == "cgroup2")
        .map(|m| m.at)
        .collect()
}

fn overlaps(mounts: &[PathBuf], path: &Path) -> bool {
    mounts
        .iter()
        .any(|m| m.starts_with(path) || path.starts_with(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    const V2: &str = "30 23 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw\n";
    const HYBRID: &str = "\
41 23 0:29 / /sys/fs/cgroup rw,relatime - tmpfs tmpfs rw,mode=755
45 41 0:33 / /sys/fs/cgroup/memory rw,relatime - cgroup cgroup rw,memory
51 41 0:39 / /sys/fs/cgroup/unified rw,relatime - cgroup2 cgroup2 rw
";

    #[test]
    fn the_own_group_is_found_in_the_visible_mount() {
        let unit = "0::/system.slice/entangled.service/daemon\n";
        let ok = |mountinfo: &str, cgroup: &str| own_group(mountinfo, cgroup).unwrap();
        assert_eq!(
            ok(V2, unit),
            Path::new("/sys/fs/cgroup/system.slice/entangled.service/daemon")
        );
        assert_eq!(
            ok(HYBRID, &format!("4:memory:/other\n{unit}")),
            Path::new("/sys/fs/cgroup/unified/system.slice/entangled.service/daemon")
        );
        let read_only = V2.replace("rw,nosuid", "ro,nosuid");
        // The last mount at a place covers the ones before it.
        assert!(own_group(&format!("{read_only}{V2}"), unit).is_ok());
        for (mountinfo, cgroup, why) in [
            (format!("{V2}{read_only}"), unit, "read-only"),
            (read_only.clone(), unit, "read-only"),
            // The file system itself is writable, this view of it is not.
            (
                "30 23 0:26 / /sys/fs/cgroup ro - cgroup2 cgroup2 rw\n".into(),
                unit,
                "read-only",
            ),
            // Something else is mounted over it.
            (
                format!("{V2}31 30 0:9 / /sys/fs/cgroup rw - tmpfs tmpfs rw\n"),
                unit,
                "not mounted",
            ),
            // Only a part of it.
            (V2.replace("0:26 / ", "0:26 /part "), unit, "not mounted"),
            (V2.into(), "0::/\n", "root group"),
            (V2.into(), "0::/../other\n", "own group as"),
            (V2.into(), "1:cpu:/x\n", "no group"),
            (String::new(), unit, "not mounted"),
        ] {
            let err = own_group(&mountinfo, cgroup).unwrap_err();
            assert!(err.contains(why), "{mountinfo} {cgroup}: {err}");
        }
    }

    #[test]
    fn only_a_marked_parent_above_a_subgroup_is_used() {
        let user = "/sys/fs/cgroup/user.slice/user@1000.service";
        let unit = format!("{user}/app.slice/entangled.service");
        let marked =
            |names: &'static [&'static str]| move |p: &Path| names.iter().any(|n| p.ends_with(n));
        assert_eq!(
            candidate(
                &Path::new(&unit).join("daemon"),
                marked(&["entangled.service"])
            ),
            Ok(PathBuf::from(&unit))
        );
        // (own group, marked groups, reason)
        for (own, names, why) in [
            // Without a subgroup.
            (
                unit.as_str(),
                &["entangled.service"][..],
                "DelegateSubgroup=",
            ),
            (unit.as_str(), &[], "no delegated cgroup"),
            // Directly below the user's service manager, which has the mark:
            // its tree is not ours.
            (
                &format!("{user}/entangled.service"),
                &["user@1000.service"],
                "no delegated cgroup",
            ),
            (
                &format!("{user}/run-r1.scope"),
                &["user@1000.service"],
                "no delegated cgroup",
            ),
            (&format!("{unit}/daemon"), &[], "did not delegate"),
        ] {
            let err = candidate(Path::new(own), marked(names)).unwrap_err();
            assert!(err.contains(why), "{own}: {err}");
        }
    }

    #[test]
    fn paths_that_reach_a_cgroup_mount_are_told() {
        let mounts = cgroup_mounts(HYBRID);
        assert_eq!(
            mounts,
            [
                Path::new("/sys/fs/cgroup/memory"),
                Path::new("/sys/fs/cgroup/unified")
            ]
        );
        for (path, want) in [
            ("/", true),
            ("/sys", true),
            ("/sys/fs/cgroup", true),
            ("/sys/fs/cgroup/unified", true),
            ("/sys/fs/cgroup/unified/system.slice", true),
            ("/sys/fs/cgroup/memory/x", true),
            ("/sys/fs/cgroup/unified2", false),
            ("/sys/fs/bpf", false),
            ("/home", false),
        ] {
            assert_eq!(overlaps(&mounts, Path::new(path)), want, "{path}");
        }
        let blank = "1 1 0:1 / /mnt/my\\040groups rw - cgroup2 none rw\n";
        assert_eq!(cgroup_mounts(blank), [Path::new("/mnt/my groups")]);
    }
}
