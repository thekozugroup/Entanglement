//! Camera RAW files, developed by LibRaw's `dcraw_emu` in the OS sandbox.
//!
//! This workspace has no RAW decoder of its own: the formats are many and
//! undocumented, and the parsers for them have a history of memory errors.
//! The converter is a program the user installed. It runs in the same
//! sandbox as a native plugin (`entangle_sandbox`): it can read a copy of the
//! one photo and the programs and libraries it needs, write nothing, and use no
//! network. On a host without a sandbox it is not run at all.

use std::ffi::OsStr;
use std::io::{Read, Write as _};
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

/// Bytes of the converter's error output that are kept for the report.
const MESSAGE_LIMIT: u64 = 500;

/// Where package managers keep programs and the libraries they need: a
/// directory, and the parts of it that a converter inside it may read. No
/// parts means all of it. `var` and `etc` are left out: they hold databases
/// and configuration of the user.
const PACKAGE_ROOTS: &[(&str, &[&str])] = &[
    ("/opt/homebrew", HOMEBREW),
    ("/home/linuxbrew/.linuxbrew", HOMEBREW),
    // Also the place of Homebrew on Macs with an Intel processor.
    ("/usr/local", HOMEBREW),
    ("/nix/store", &[]),
    ("/gnu/store", &[]),
];
const HOMEBREW: &[&str] = &["bin", "lib", "opt", "Cellar"];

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

/// Develop a photo with `converter`. Blocks until the program has ended.
///
/// `source` is the content of the file `name`. The converter gets a private
/// copy of it, so it reads exactly these bytes, whatever happens to the file in
/// the meantime, and does not learn where the photo is.
pub(super) fn develop(converter: &Path, source: &[u8], name: &Path) -> Result<Raster> {
    develop_within(converter, source, name, DEADLINE)
}

pub(super) fn develop_within(
    converter: &Path,
    source: &[u8],
    name: &Path,
    deadline: Duration,
) -> Result<Raster> {
    let failed = |reason: String| ImageError::RawConverter {
        converter: converter.to_owned(),
        reason,
    };
    let io = |e: std::io::Error| failed(e.to_string());
    let mut suffix = std::ffi::OsString::from(".");
    suffix.push(name.extension().unwrap_or(OsStr::new("raw")));
    // Readable by its owner only, and removed at the end of this function.
    let mut copy = tempfile::Builder::new()
        .prefix("entangle-photo-")
        .suffix(&suffix)
        .tempfile()
        .map_err(io)?;
    copy.write_all(source).map_err(io)?;
    let photo = std::fs::canonicalize(copy.path()).map_err(io)?;

    let profile = profile(converter, &photo).map_err(io)?;
    let plan = plan(&profile, probe(), Policy::default())
        .map_err(|e| failed(format!("it only runs in a sandbox: {e}")))?;
    let mut command = sandboxed_command(&profile, &plan).map_err(|e| failed(e.to_string()))?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| failed(format!("it could not be started in the sandbox: {e}")))?;

    let end = Instant::now() + deadline;
    let stdout = child.stdout.take();
    // The reader stops at the size that the header of the image gives, so
    // the program cannot fill the memory of this process.
    let reader = std::thread::spawn(move || stdout.map(Raster::read_ppm));
    // The rest of the error output is read and dropped, so the program is not
    // held up, and cannot fill a disk or the memory either.
    let stderr = child.stderr.take();
    let messages = std::thread::spawn(move || {
        let mut text = Vec::new();
        if let Some(mut stderr) = stderr {
            let _ = (&mut stderr).take(MESSAGE_LIMIT).read_to_end(&mut text);
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        }
        text
    });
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
            let text = messages.join().unwrap_or_default();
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
    for directory in package_directories(converter, PACKAGE_ROOTS) {
        profile = profile.read_exec(directory);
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

/// The directories of the package manager that `converter` may read, if it
/// came from one. The sandbox refuses links and missing directories.
pub(super) fn package_directories(converter: &Path, roots: &[(&str, &[&str])]) -> Vec<PathBuf> {
    let Some((root, parts)) = roots.iter().find(|(root, _)| converter.starts_with(root)) else {
        return Vec::new();
    };
    if parts.is_empty() {
        return vec![PathBuf::from(root)];
    }
    parts
        .iter()
        .map(|part| Path::new(root).join(part))
        .filter(|path| std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()))
        .collect()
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
