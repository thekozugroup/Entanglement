//! `docker.toml`: what the operator allows.
//!
//! The file lives in the plugin's storage directory, which the sandbox
//! mounts read-only. A missing file means the defaults (no image may run). A
//! file that exists but cannot be used refuses every operation.

use std::io::{ErrorKind, Read as _};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::error::Error;

/// Name of the configuration file in the plugin's storage directory.
pub const FILE_NAME: &str = "docker.toml";

/// Where Docker listens by default, and the only socket the sandbox profile
/// names.
pub const DEFAULT_SOCKET: &str = "/var/run/docker.sock";

/// Largest configuration file read.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// The system-wide sockets that control containers. None of them, nor the
/// configured one, may be visible inside a container.
const CONTROL_SOCKETS: [&str; 4] = [
    DEFAULT_SOCKET,
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/run/podman/podman.sock",
];

/// Runtime directories of the users: rootless Docker and Podman have their
/// control sockets there, beside the sockets of other services.
const USER_RUNTIME_DIR: &str = "/run/user";

/// Kernel file systems: access to them is access to the host.
const KERNEL_DIRS: [&str; 3] = ["/proc", "/sys", "/dev"];

/// Whose logs may be read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogScope {
    /// Every container on this Docker host. Logs can contain secrets, so
    /// this has to be written out.
    All,
    /// Only the containers this plugin created.
    #[default]
    Own,
}

/// The network of the containers the plugin creates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// Loopback only.
    #[default]
    None,
    /// Docker's default bridge: outgoing connections, no published ports.
    Bridge,
}

impl Network {
    /// Docker's name for it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Bridge => "bridge",
        }
    }
}

/// A host directory that a container may see. A request names it; it cannot
/// choose the paths or make a read-only one writable.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    /// What a request calls it.
    pub name: String,
    /// Host directory.
    pub source: PathBuf,
    /// Where it appears in the container.
    pub target: PathBuf,
    /// Read-only unless set to `false`.
    #[serde(default = "yes")]
    pub read_only: bool,
}

fn yes() -> bool {
    true
}

/// The configuration.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Images that may run: exact references with a tag or digest.
    pub images: Vec<String>,
    /// The Docker socket.
    pub socket: PathBuf,
    /// Whose logs may be read.
    pub logs: LogScope,
    /// Network of created containers.
    pub network: Network,
    /// `uid:gid` that created containers run as; the image decides if unset.
    pub user: Option<String>,
    /// How many containers of this plugin may exist at a time.
    pub max_containers: usize,
    /// Memory limit per container (swap included).
    pub memory_mb: u32,
    /// CPU limit per container.
    pub cpus: f64,
    /// Process limit per container.
    pub pids: u32,
    /// Host directories a container may see.
    pub mounts: Vec<Mount>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            images: Vec::new(),
            socket: DEFAULT_SOCKET.into(),
            logs: LogScope::default(),
            network: Network::default(),
            user: None,
            max_containers: 8,
            memory_mb: 512,
            cpus: 1.0,
            pids: 256,
            mounts: Vec::new(),
        }
    }
}

impl Config {
    /// The memory limit in bytes, as Docker takes it.
    pub fn memory_bytes(&self) -> i64 {
        i64::from(self.memory_mb) * 1024 * 1024
    }

    /// The CPU limit in billionths of a CPU, as Docker takes it.
    pub fn nano_cpus(&self) -> i64 {
        // Bounded by `check`, so the conversion is exact enough.
        (self.cpus * 1e9) as i64
    }

    /// Read and check `<data_dir>/docker.toml`.
    pub fn load(data_dir: &Path) -> Result<Self, Error> {
        let path = data_dir.join(FILE_NAME);
        let fail = |reason: String| Error::Config {
            path: path.clone(),
            reason,
        };
        let mut text = String::new();
        match std::fs::File::open(&path) {
            Ok(f) => f
                .take(MAX_CONFIG_BYTES + 1)
                .read_to_string(&mut text)
                .map_err(|e| fail(e.to_string()))?,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(fail(e.to_string())),
        };
        if text.len() as u64 > MAX_CONFIG_BYTES {
            return Err(fail(format!("larger than {MAX_CONFIG_BYTES} bytes")));
        }
        let config: Self = toml::from_str(&text).map_err(|e| fail(e.to_string()))?;
        config.check().map_err(fail)?;
        Ok(config)
    }

    fn check(&self) -> Result<(), String> {
        for image in &self.images {
            check_image(image)?;
        }
        if !self.socket.is_absolute() {
            return Err("`socket` must be an absolute path".into());
        }
        if !(16..=1024 * 1024).contains(&self.memory_mb) {
            return Err("`memory_mb` must be between 16 and 1048576".into());
        }
        if !(0.01..=1024.0).contains(&self.cpus) {
            return Err("`cpus` must be between 0.01 and 1024".into());
        }
        if self.pids == 0 {
            return Err("`pids` must be at least 1".into());
        }
        let ids = match &self.user {
            None => None,
            Some(user) => Some(
                user.split_once(':')
                    .and_then(|(u, g)| Some((parse_id(u)?, parse_id(g)?)))
                    .ok_or("`user` must be two numbers, \"uid:gid\"")?,
            ),
        };
        for (i, m) in self.mounts.iter().enumerate() {
            let named = |why: &str| Err(format!("mount {:?}: {why}", m.name));
            if m.name.is_empty() || self.mounts[..i].iter().any(|o| o.name == m.name) {
                return named("every mount needs its own name");
            }
            if !is_plain(&m.source) || !is_plain(&m.target) {
                return named("`source` and `target` must be absolute, without `.` or `..`");
            }
            if m.target == Path::new("/") || under_kernel_dir(&m.target) {
                return named("`target` must not be `/` or inside /proc, /sys or /dev");
            }
            // Root in a container can leave set-user-ID programs and device
            // nodes in a writable host directory.
            if !m.read_only && !ids.is_some_and(|(u, g)| u != 0 && g != 0) {
                return named(
                    "a writable mount requires `user = \"uid:gid\"` with both numbers above 0",
                );
            }
        }
        Ok(())
    }

    /// Check that `mount.source` is safe to show to a container *now*.
    ///
    /// Docker resolves the path itself, as root, so it must be a real
    /// directory and no link on the way may lead elsewhere. It must also not
    /// contain a known socket that controls containers or this plugin's
    /// configuration (`data_dir`).
    pub fn check_source(&self, mount: &Mount, data_dir: &Path) -> Result<(), String> {
        let source = &mount.source;
        // Directories above it contain /run/docker.sock and are refused below.
        if source.starts_with(USER_RUNTIME_DIR) {
            return Err(format!(
                "{USER_RUNTIME_DIR} holds the control sockets of rootless Docker and Podman"
            ));
        }
        let real = source.canonicalize().map_err(|e| {
            let hint = match e.kind() {
                // Host directories do not exist in bubblewrap's namespace.
                ErrorKind::NotFound => {
                    "; if the directory exists, the sandbox hides it: mounts work with the \
                     Landlock sandbox and not with bubblewrap"
                }
                _ => "",
            };
            format!("cannot check {}: {e}{hint}", source.display())
        })?;
        if real != *source {
            return Err(format!(
                "{} leads through a symbolic link to {}; configure the real path",
                source.display(),
                real.display()
            ));
        }
        if !real.is_dir() {
            return Err(format!("{} is not a directory", real.display()));
        }
        if under_kernel_dir(&real) {
            return Err("a kernel file system must not be mounted".into());
        }
        let sockets = CONTROL_SOCKETS
            .iter()
            .map(Path::new)
            .chain([self.socket.as_path()]);
        for socket in sockets {
            // As written, and with its directory's links resolved
            // (/var/run is a link to /run).
            let resolved = socket
                .parent()
                .and_then(|d| d.canonicalize().ok())
                .zip(socket.file_name())
                .map(|(d, n)| d.join(n));
            let target = socket.canonicalize().ok();
            if [Some(socket.to_path_buf()), resolved, target]
                .iter()
                .flatten()
                .any(|s| s.starts_with(&real))
            {
                return Err(format!(
                    "{} contains the control socket {}",
                    real.display(),
                    socket.display()
                ));
            }
        }
        let data = data_dir
            .canonicalize()
            .unwrap_or_else(|_| data_dir.to_path_buf());
        if data.starts_with(&real) || real.starts_with(&data) {
            return Err(format!(
                "{} overlaps this plugin's configuration directory",
                real.display()
            ));
        }
        Ok(())
    }
}

/// An unsigned number without sign or spaces.
fn parse_id(s: &str) -> Option<u32> {
    s.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| s.parse().ok())
        .flatten()
}

/// `true` for an absolute path that is spelled without `.`, `..` or
/// repeated or trailing slashes.
fn is_plain(path: &Path) -> bool {
    let rebuilt: PathBuf = path
        .components()
        .filter(|c| !matches!(c, Component::ParentDir | Component::CurDir))
        .collect();
    path.is_absolute() && rebuilt.as_os_str() == path.as_os_str()
}

fn under_kernel_dir(path: &Path) -> bool {
    KERNEL_DIRS.iter().any(|d| path.starts_with(d))
}

/// Allowlist entries are compared exactly, so an entry must say which
/// version it means.
fn check_image(image: &str) -> Result<(), String> {
    let ok = image.len() <= 512
        && image.starts_with(|c: char| c.is_ascii_alphanumeric())
        && image
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/:@".contains(&b));
    if !ok {
        return Err(format!("{image:?} is not an image reference"));
    }
    let last = image.rsplit('/').next().unwrap_or_default();
    if !last.contains([':', '@']) {
        return Err(format!(
            "image {image:?} needs a tag (\"{image}:<tag>\") or a digest"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, String> {
        let c: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        c.check()?;
        Ok(c)
    }

    fn mount(source: &Path) -> Mount {
        Mount {
            name: "m".into(),
            source: source.into(),
            target: "/work".into(),
            read_only: true,
        }
    }

    #[test]
    fn defaults_allow_no_image_and_no_network() {
        let c = parse("").unwrap();
        assert_eq!(c, Config::default());
        assert!(c.images.is_empty() && c.mounts.is_empty());
        assert_eq!(c.network, Network::None);
        assert_eq!(c.logs, LogScope::Own);
    }

    #[test]
    fn the_example_in_the_readme_is_valid() {
        let readme = include_str!("../README.md");
        let example = readme
            .split("```toml\n")
            .nth(1)
            .and_then(|r| r.split("```").next())
            .expect("a toml example");
        let c = parse(example).unwrap();
        assert!(!c.images.is_empty() && !c.mounts.is_empty());
    }

    #[test]
    fn unsafe_or_ambiguous_settings_are_refused() {
        for (text, why) in [
            ("imagse = []", "unknown field"),
            ("privileged = true", "unknown field"),
            ("network = \"host\"", "unknown variant"),
            ("images = [\"alpine\"]", "needs a tag"),
            ("images = [\"localhost:5000/alpine\"]", "needs a tag"),
            ("images = [\"-v:1\"]", "not an image reference"),
            ("images = [\"a:1 b\"]", "not an image reference"),
            ("socket = \"docker.sock\"", "absolute"),
            ("memory_mb = 0", "memory_mb"),
            ("cpus = 0.0", "cpus"),
            ("cpus = nan", "cpus"),
            ("pids = 0", "pids"),
            ("user = \"root\"", "user"),
            ("user = \"+1:1\"", "user"),
        ] {
            let e = parse(text).unwrap_err();
            assert!(e.contains(why), "{text}: {e}");
        }
    }

    #[test]
    fn unsafe_mounts_are_refused() {
        let base = |s: &str| {
            format!("[[mounts]]\nname = \"a\"\nsource = \"/srv/a\"\ntarget = \"/a\"\n{s}")
        };
        parse(&base("")).unwrap();
        parse(&format!(
            "user = \"1000:1000\"\n{}",
            base("read_only = false")
        ))
        .unwrap();
        for (text, why) in [
            (base("read_only = false"), "writable mount requires"),
            (
                format!("user = \"0:1000\"\n{}", base("read_only = false")),
                "writable mount requires",
            ),
            (
                format!("user = \"1000:0\"\n{}", base("read_only = false")),
                "writable mount requires",
            ),
            (base("propagation = \"shared\""), "unknown field"),
            (format!("{0}\n{0}", base("")), "own name"),
            (base("").replace("/srv/a", "srv/a"), "absolute"),
            (base("").replace("/srv/a", "/srv/../etc"), "absolute"),
            (base("").replace("/srv/a", "/srv/a/"), "absolute"),
            (base("").replace("\"/a\"", "\"/\""), "target"),
            (base("").replace("\"/a\"", "\"/proc/sys\""), "target"),
        ] {
            let e = parse(&text).unwrap_err();
            assert!(e.contains(why), "{text}: {e}");
        }
    }

    #[test]
    fn sources_that_would_expose_the_host_are_refused() {
        let dir = std::env::temp_dir().join(format!("entangle-docker-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["ok", "sock", "data/docker/inner"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let dir = dir.canonicalize().unwrap();
        std::os::unix::fs::symlink("/", dir.join("link")).unwrap();
        std::fs::write(dir.join("file"), "").unwrap();
        let config = Config {
            socket: dir.join("sock/docker.sock"),
            ..Config::default()
        };
        let data = dir.join("data/docker");
        let check = |p: &Path| config.check_source(&mount(p), &data);
        check(&dir.join("ok")).unwrap();
        for (path, why) in [
            (dir.join("sock"), "control socket"),
            (dir.clone(), "control socket"),
            (PathBuf::from("/"), "control socket"),
            (dir.join("data"), "configuration directory"),
            (dir.join("data/docker/inner"), "configuration directory"),
            (dir.join("link"), "symbolic link"),
            (dir.join("link/etc"), "symbolic link"),
            (dir.join("file"), "not a directory"),
            (dir.join("missing"), "not with bubblewrap"),
            (PathBuf::from("/run/user"), "rootless"),
            (PathBuf::from("/run/user/1000"), "rootless"),
            (PathBuf::from("/run/user/1000/podman"), "rootless"),
            (PathBuf::from("/dev"), "kernel"),
        ] {
            let e = check(&path).unwrap_err();
            assert!(e.contains(why), "{}: {e}", path.display());
        }
        // The default sockets stay protected when another one is configured.
        for d in ["/run", "/var"] {
            if Path::new(d).canonicalize().is_ok_and(|r| r == Path::new(d)) {
                let e = check(Path::new(d)).unwrap_err();
                assert!(e.contains("control socket"), "{d}: {e}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_unusable_file_is_an_error_and_a_missing_one_is_not() {
        let dir = std::env::temp_dir().join(format!("entangle-docker-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(Config::load(&dir).unwrap(), Config::default());
        for text in [
            &b"images = ["[..],
            &b"\xff"[..],
            &b"images = [\"alpine\"]"[..],
        ] {
            std::fs::write(dir.join(FILE_NAME), text).unwrap();
            let e = Config::load(&dir).unwrap_err().to_string();
            assert!(e.starts_with("ENTANGLE-E0250"), "{e}");
            assert!(e.contains("docker.toml"), "{e}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
