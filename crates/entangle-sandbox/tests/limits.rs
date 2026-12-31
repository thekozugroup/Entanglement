//! The rlimits of a sandboxed child, as the kernel applies them.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};

use entangle_sandbox::{
    plan, probe, sandboxed_command, InvokeLimits, Policy, ResourceLimits, SandboxProfile,
    Supervisor, SupervisorError,
};

#[path = "../../../tests/support/fake_exe.rs"]
mod fake_exe;
use fake_exe::write_executable;

/// A user that has no other process on this machine, most likely.
const SOMEBODY: u32 = 65533;

fn testchild() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_entangle-sandbox-testchild"))
}

async fn call(profile: &SandboxProfile, req: &str) -> Result<Vec<u8>, SupervisorError> {
    let plan = plan(profile, probe(), Policy::default()).unwrap();
    let cmd = sandboxed_command(profile, &plan).unwrap();
    Supervisor::new("testchild", InvokeLimits::default())
        .invoke(cmd, req.as_bytes())
        .await
}

/// The child cannot raise a soft limit above the hard one, so the two are the
/// same; and the CPU limit ends the child, not a signal that it can handle.
#[tokio::test(flavor = "multi_thread")]
async fn every_soft_limit_equals_the_hard_limit() {
    let profile = SandboxProfile::new(testchild()).limits(ResourceLimits {
        address_space_bytes: Some(1 << 30),
        cpu_time_secs: Some(7),
        open_files: Some(100),
        max_processes: Some(33),
        max_file_bytes: Some(4096),
    });
    let nproc = plan(&profile, probe(), Policy::default()).unwrap().nproc;
    for (name, want) in [
        ("core", Some(0)),
        ("as", Some(1 << 30)),
        ("cpu", Some(7)),
        ("nofile", Some(100)),
        ("fsize", Some(4096)),
        // Not set where it would count other processes, or nothing.
        ("nproc", nproc.then_some(33u64)),
    ] {
        let out = call(&profile, &format!("getrlimit:{name}")).await.unwrap();
        let out = String::from_utf8(out).unwrap();
        let (soft, hard) = out.split_once(' ').unwrap();
        if let Some(want) = want {
            assert_eq!(soft, want.to_string(), "{name}");
            assert_eq!(soft, hard, "{name}");
        }
    }
}

/// `RLIMIT_FSIZE` limits one file. Two files of that size are possible, which
/// is what the documentation says.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_cannot_grow_beyond_its_limit() {
    const LIMIT: u64 = 64 * 1024;
    let scope = tempfile::tempdir().unwrap();
    let mut profile = SandboxProfile::new(testchild()).read_write(scope.path());
    profile.limits.max_file_bytes = Some(LIMIT);
    let fill = |name: &str, n: u64| format!("fill:{}:{n}", scope.path().join(name).display());
    for name in ["one", "two"] {
        assert_eq!(call(&profile, &fill(name, LIMIT)).await.unwrap(), b"filled");
    }
    let err = call(&profile, &fill("three", LIMIT + 1)).await.unwrap_err();
    assert!(
        matches!(&err, SupervisorError::NoResponse { status, .. } if status.contains("SIGXFSZ")),
        "{err}"
    );
    let written = std::fs::metadata(scope.path().join("three")).unwrap().len();
    assert_eq!(written, LIMIT);
}

/// Processor time ends a child that computes without end.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_child_is_killed_at_its_cpu_limit() {
    let mut profile = SandboxProfile::new(testchild());
    profile.limits.cpu_time_secs = Some(1);
    let err = call(&profile, "spin:1").await.unwrap_err();
    assert!(
        matches!(&err, SupervisorError::NoResponse { status, .. } if status.contains("SIGKILL")),
        "{err}"
    );
}

/// A place where the driver, started as another user, can run and write.
struct Stage {
    dir: tempfile::TempDir,
    program: PathBuf,
}

impl Stage {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let open = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        open(dir.path(), 0o755);
        let program = dir.path().join("testchild");
        write_executable(&program, std::fs::read(testchild()).unwrap());
        let meeting = dir.path().join("meeting");
        std::fs::create_dir(&meeting).unwrap();
        open(&meeting, 0o777);
        Self { dir, program }
    }

    fn meeting(&self) -> String {
        std::fs::canonicalize(self.dir.path().join("meeting"))
            .unwrap()
            .display()
            .to_string()
    }

    fn command(&self) -> std::process::Command {
        let mut cmd = std::process::Command::new(&self.program);
        cmd.current_dir("/");
        // SAFETY: cannot fail.
        if unsafe { libc::getuid() } == 0 {
            cmd.uid(SOMEBODY).gid(SOMEBODY);
        }
        cmd
    }

    /// The results of `requests`, run at the same time by a user other than
    /// root, or `None` where the kernel does not count per namespace. With
    /// `ENTANGLE_REQUIRE_NETNS_TESTS=1` that is a failure.
    fn drive(&self, processes: u32, requests: &[String]) -> Option<Vec<String>> {
        let out = self
            .command()
            .arg("drive")
            .arg(processes.to_string())
            .args(requests)
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            out.status.success(),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if text.contains("nproc: false") {
            assert!(
                std::env::var("ENTANGLE_REQUIRE_NETNS_TESTS").map_or(true, |v| v != "1"),
                "ENTANGLE_REQUIRE_NETNS_TESTS=1, but processes are not counted per namespace: {text}"
            );
            eprintln!("skipping: processes are not counted per namespace here: {text}");
            return None;
        }
        let results: Vec<String> = text
            .lines()
            .filter(|l| l.starts_with("ok:") || l.starts_with("err:"))
            .map(str::to_owned)
            .collect();
        assert_eq!(results.len(), requests.len(), "{text}");
        Some(results)
    }
}

/// Threads count as processes do, and the limit is what stops them: with a
/// higher one the same request succeeds.
#[test]
fn a_child_cannot_start_more_threads_or_processes_than_its_limit() {
    let stage = Stage::new();
    let run = |limit, request: &str| stage.drive(limit, &[request.to_owned()]);
    let Some(results) = run(512, "threads:600") else {
        return;
    };
    // The process itself is one of the 512.
    assert_eq!(results, ["ok: 511"]);
    assert_eq!(run(700, "threads:600").unwrap(), ["ok: 600"]);
    assert_eq!(run(20, "procs:40").unwrap(), ["ok: 19"]);
}

/// Each invocation has the full number, whatever else runs at the same time as
/// the same user.
#[test]
fn processes_outside_do_not_count() {
    let stage = Stage::new();
    let request = format!("meet:{}:2:60", stage.meeting());
    let Some(results) = ({
        // Processes of the same user, more than the limit.
        let mut outside: Vec<_> = (0..30)
            .map(|_| {
                stage
                    .command()
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                    .unwrap()
            })
            .collect();
        let results = stage.drive(25, &[request.clone(), request]);
        for child in &mut outside {
            child.kill().unwrap();
            child.wait().unwrap();
        }
        results
    }) else {
        return;
    };
    assert_eq!(results, ["ok: 24", "ok: 24"]);
}
