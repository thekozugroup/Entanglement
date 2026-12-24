//! The memory limit of the cgroups this process runs in: a container limit, a
//! systemd `MemoryMax=`, and the like.

#![cfg_attr(target_os = "macos", allow(dead_code))]

use std::fs;
use std::path::{Component, Path, PathBuf};

/// The lowest memory limit of the cgroups that contain this process, in bytes,
/// reading `proc/self/cgroup`, `proc/self/mountinfo` and the cgroup mounts
/// under `root`. Handles cgroup v1 and v2.
///
/// `None` when no limit can be read. A cgroup v1 group without a limit reports
/// a number near 2^63, so the result is only meaningful as a minimum with the
/// host's total.
pub(crate) fn memory_limit(root: &Path) -> Option<u64> {
    let membership = fs::read_to_string(root.join("proc/self/cgroup")).ok()?;
    let mounts = fs::read_to_string(root.join("proc/self/mountinfo")).ok()?;
    membership
        .lines()
        .filter_map(|line| {
            // "<id>:<controllers>:<group>"; cgroup v2 lists no controllers.
            let mut fields = line.splitn(3, ':').skip(1);
            let controllers = fields.next()?;
            let group = Path::new(fields.next()?);
            let (filesystem, file) = if controllers.is_empty() {
                ("cgroup2", "memory.max")
            } else if controllers.split(',').any(|name| name == "memory") {
                ("cgroup", "memory.limit_in_bytes")
            } else {
                return None;
            };
            // A group outside this cgroup namespace cannot be found by path.
            if group.components().any(|part| part == Component::ParentDir) {
                return None;
            }
            mounts
                .lines()
                .filter_map(|mount| {
                    let (mounted, mount_point) = cgroup_mount(mount, filesystem)?;
                    let below = group.strip_prefix(mounted).ok()?;
                    let top = root.join(mount_point.strip_prefix("/").ok()?);
                    // Every enclosing group's limit applies too. "max", the v2
                    // value for no limit, does not parse and is passed over.
                    top.join(below)
                        .ancestors()
                        .take_while(|dir| dir.starts_with(&top))
                        .filter_map(|dir| read_number(&dir.join(file)))
                        .min()
                })
                .min()
        })
        .min()
}

/// The mounted subtree and the mount point of a `mountinfo` line that mounts
/// `filesystem`; for cgroup v1, only the hierarchy of the memory controller.
fn cgroup_mount(line: &str, filesystem: &str) -> Option<(PathBuf, PathBuf)> {
    let (before, after) = line.split_once(" - ")?;
    let mut after = after.split_whitespace();
    if after.next()? != filesystem {
        return None;
    }
    if filesystem == "cgroup" && !after.nth(1)?.split(',').any(|option| option == "memory") {
        return None;
    }
    let mut before = before.split_whitespace().skip(3);
    Some((unescape(before.next()?), unescape(before.next()?)))
}

/// Undo the octal escapes `mountinfo` uses in paths.
fn unescape(path: &str) -> PathBuf {
    path.replace(r"\040", " ")
        .replace(r"\011", "\t")
        .replace(r"\012", "\n")
        .replace(r"\134", "\\")
        .into()
}

fn read_number(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}
