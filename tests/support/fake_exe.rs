// Test code shared between crates: a test that writes an executable and then
// runs it includes this file with `#[path]`.

/// Write `contents` to `path` as an executable file (mode 0755).
///
/// A child process writes the file, so this process never holds a write
/// descriptor for it. A descriptor held here would be inherited by whatever
/// another thread is forking at that moment, and running the file while that
/// child still holds it fails with "Text file busy" (ETXTBSY). A lock around
/// "write, then spawn" does not prevent that: any thread may fork.
pub fn write_executable(path: impl AsRef<std::path::Path>, contents: impl AsRef<[u8]>) {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let path = path.as_ref();
    let mut writer = Command::new("/bin/sh")
        .args(["-c", r#"cat > "$1" && chmod 755 "$1""#, "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn /bin/sh");
    writer
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(contents.as_ref())
        .expect("send the file contents");
    let status = writer.wait().expect("wait for /bin/sh");
    assert!(status.success(), "writing {}: {status}", path.display());
}
