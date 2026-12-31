//! What happens when the reader of the output goes away, as in
//! `entangle ... | head -1`: the command ends without a message, with the
//! status that a shell reports for a program ended by SIGPIPE. `entangle logs`
//! ends with status 0 then, as with Ctrl-C (`cmd::logs`), and so do `--help`
//! and `--version`: clap prints them and ignores a failed write.
//!
//! SIGPIPE itself stays ignored (the default of Rust programs), because a
//! daemon that closes its socket would otherwise end the command too.

use std::any::Any;
use std::process::ExitCode;

/// The exit status when the output was closed: 128 + SIGPIPE.
pub(crate) const CLOSED: u8 = 141;

/// Run `command`. `println!` panics when it cannot write; that panic ends the
/// command as described above, and drops what it holds on the way. Every other
/// panic is reported as usual.
pub(crate) fn exit_quietly_when_closed(command: fn() -> ExitCode) -> ExitCode {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !is_failed_print(info.payload()) {
            report(info);
        }
    }));
    match std::panic::catch_unwind(command) {
        Ok(code) => code,
        Err(panic) if is_failed_print(&*panic) => CLOSED.into(),
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// The panic of `println!` or `eprintln!` for a closed pipe. The text is the
/// standard library's; a test runs into it.
fn is_failed_print(panic: &(dyn Any + Send)) -> bool {
    panic.downcast_ref::<String>().is_some_and(|text| {
        text.starts_with("failed printing to std") && text.contains("os error 32")
    })
}

/// The result of writing the output directly, not with `println!`. A closed
/// pipe stays without context, so that [`is_closed`] recognises it.
pub(crate) fn written(result: std::io::Result<()>) -> anyhow::Result<()> {
    result.map_err(|e| {
        let closed = e.kind() == std::io::ErrorKind::BrokenPipe;
        let error = anyhow::Error::new(e);
        if closed {
            error
        } else {
            error.context("writing to stdout")
        }
    })
}

/// Whether `error` comes from writing the output directly, not with
/// `println!`: a closed pipe, without the context that other operations add.
pub(crate) fn is_closed(error: &anyhow::Error) -> bool {
    error.chain().count() == 1
        && error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
}
