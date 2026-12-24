//! Camera RAW files, developed by LibRaw's `dcraw_emu` in the OS sandbox.
//!
//! This workspace has no RAW decoder of its own: the formats are many and
//! undocumented, and the parsers for them have a history of memory errors.
//! The converter is a program the user installed. It runs in the same
//! sandbox as a native plugin (`entangle_sandbox`): it can read the one photo
//! and the system libraries, write nothing, and use no network. On a host
//! without a sandbox it is not run at all.

use std::ffi::OsStr;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use entangle_sandbox::{plan, probe, sandboxed_command, Policy, ResourceLimits, SandboxProfile};

use super::error::{ImageError, Result};
use super::raster::Raster;

/// The program looked for on `PATH`.
const CONVERTER: &str = "dcraw_emu";

/// Linear 16-bit output, the white balance of the camera, sRGB primaries, to
/// standard output. Needs LibRaw 0.20 or later (`-Z`).
const ARGS: &[&str] = &["-4", "-w", "-o", "1", "-Z", "-"];

/// Time for one photo.
const DEADLINE: Duration = Duration::from_secs(120);

/// File names that are taken to be camera RAW files.
const EXTENSIONS: &[&str] = &[
    "3fr", "arw", "cr2", "cr3", "crw", "dcr", "dng", "erf", "kdc", "mef", "mos", "mrw", "nef",
    "nrw", "orf", "pef", "raf", "raw", "rw2", "sr2", "srf", "srw", "x3f",
];

/// Directories of package managers that hold programs and the libraries they
/// need, but no user files. A converter inside one may read all of it.
const PACKAGE_ROOTS: &[&str] = &[
    "/opt/homebrew",
    "/home/linuxbrew/.linuxbrew",
    "/usr/local",
    "/nix/store",
    "/gnu/store",
];

/// Whether the name of `path` is that of a camera RAW file.
pub(super) fn is_raw(path: &Path) -> bool {
    path.extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| EXTENSIONS.iter().any(|e| ext.eq_ignore_ascii_case(e)))
}

/// The converter to use: `chosen` (`--raw-converter`), else `dcraw_emu` on
/// `PATH`.
pub(super) fn find_converter(chosen: Option<&Path>) -> Result<PathBuf> {
    let path = match chosen {
        Some(path) => path.to_owned(),
        None => {
            entangle_sandbox::probe::find_in_path(CONVERTER).ok_or(ImageError::NoRawConverter)?
        }
    };
    // The sandbox wants an absolute path without links.
    std::fs::canonicalize(&path).map_err(ImageError::io(&path))
}

/// Develop `photo` with `converter`. Blocks until the program has ended.
pub(super) fn develop(converter: &Path, photo: &Path) -> Result<Raster> {
    develop_within(converter, photo, DEADLINE)
}

pub(super) fn develop_within(converter: &Path, photo: &Path, deadline: Duration) -> Result<Raster> {
    let failed = |reason: String| ImageError::RawConverter {
        converter: converter.to_owned(),
        reason,
    };
    let io = |e: std::io::Error| failed(e.to_string());
    let photo = std::fs::canonicalize(photo).map_err(ImageError::io(photo))?;

    let profile = profile(converter, &photo).map_err(io)?;
    let plan = plan(&profile, probe(), Policy::default())
        .map_err(|e| failed(format!("it only runs in a sandbox: {e}")))?;
    let mut command = sandboxed_command(&profile, &plan).map_err(|e| failed(e.to_string()))?;
    // A file, not a pipe: nobody has to read it while the program runs.
    let mut messages = tempfile::tempfile().map_err(io)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(messages.try_clone().map_err(io)?)
        .spawn()
        .map_err(|e| failed(format!("it could not be started in the sandbox: {e}")))?;

    let end = Instant::now() + deadline;
    let stdout = child.stdout.take();
    // The reader stops at the size that the header of the image gives, so
    // the program cannot fill the memory of this process.
    let reader = std::thread::spawn(move || stdout.map(Raster::read_ppm));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                kill_group(child.id());
                let _ = child.wait();
                break None;
            }
            Err(e) => {
                kill_group(child.id());
                let _ = child.wait();
                return Err(io(e));
            }
        }
    };
    let Some(status) = status else {
        return Err(failed(format!(
            "it did not finish within {} s",
            deadline.as_secs()
        )));
    };
    // Something the program started may still hold the pipe open. The sandbox
    // keeps it in the process group where it can.
    kill_group(child.id());
    let developed = match reader.join() {
        Ok(Some(developed)) => developed,
        Ok(None) | Err(_) => return Err(failed("its output could not be read".into())),
    };
    match developed {
        // The program was stopped by the closed pipe, so its status says
        // nothing.
        Err(e @ ImageError::TooLarge { .. }) => Err(e),
        _ if !status.success() => {
            let mut text = Vec::new();
            let _ = messages.seek(SeekFrom::Start(0));
            let _ = messages.take(500).read_to_end(&mut text);
            Err(failed(format!(
                "it failed ({status}): {}",
                String::from_utf8_lossy(&text).trim()
            )))
        }
        // `dcraw_emu` ends with success even for a file it does not know.
        Err(e) => Err(failed(format!(
            "it produced no usable image, so it probably does not support this file ({e})"
        ))),
        Ok(raster) => Ok(raster),
    }
}

/// What the converter may touch.
fn profile(converter: &Path, photo: &Path) -> std::io::Result<SandboxProfile> {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let mut profile = SandboxProfile::new(converter)
        .read_only(photo)
        .env("LC_ALL", "C")
        .env("OMP_NUM_THREADS", threads.to_string());
    for arg in ARGS {
        profile = profile.arg(*arg);
    }
    profile = profile.arg(photo);
    if let Some(root) = PACKAGE_ROOTS.iter().find(|r| converter.starts_with(r)) {
        profile = profile.read_exec(*root);
    }
    // Package managers wrap programs in scripts, and the kernel needs the
    // interpreter to start one.
    if let Some(interpreter) = interpreter(converter)? {
        profile = profile.read_exec(interpreter);
    }
    profile.limits = ResourceLimits {
        address_space_bytes: Some(4 << 30),
        cpu_time_secs: Some(4 * DEADLINE.as_secs()),
        ..ResourceLimits::default()
    };
    Ok(profile)
}

/// The program that runs `script`, if it is one.
fn interpreter(script: &Path) -> std::io::Result<Option<PathBuf>> {
    let mut head = Vec::new();
    std::fs::File::open(script)?
        .take(256)
        .read_to_end(&mut head)?;
    let Some(line) = head.strip_prefix(b"#!") else {
        return Ok(None);
    };
    let line = line.split(|&b| b == b'\n').next().unwrap_or_default();
    let Some(path) = std::str::from_utf8(line)
        .ok()
        .and_then(|l| l.split_whitespace().next())
    else {
        return Ok(None);
    };
    std::fs::canonicalize(path).map(Some)
}

/// `SIGKILL` for the process group of the converter (`sandboxed_command` gives
/// it one of its own).
fn kill_group(leader: u32) {
    use rustix::process::{kill_process_group, Pid, Signal};
    if let Some(pid) = i32::try_from(leader).ok().and_then(Pid::from_raw) {
        let _ = kill_process_group(pid, Signal::KILL);
    }
}
