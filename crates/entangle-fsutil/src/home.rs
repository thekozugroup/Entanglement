//! Where a user's state directory is. The daemon, the CLI and the RPC client
//! use the same function, so they always look at the same place.

use std::ffi::OsStr;
use std::io;
use std::path::PathBuf;

/// The home directory: `$HOME`, or if it is unset or empty the home directory
/// of this user in the password database.
///
/// A `$HOME` that is not absolute is an error, and so is a user without an
/// entry. There is no other fallback: the state directory holds private keys,
/// and two programs that guess differently would not find each other.
pub fn home_dir() -> io::Result<PathBuf> {
    check(std::env::var_os("HOME").as_deref(), std::env::home_dir())
}

/// `~/.entangle`, the state directory of the daemon and the CLI.
pub fn state_dir() -> io::Result<PathBuf> {
    home_dir().map(|home| home.join(".entangle"))
}

/// `found` is what [`std::env::home_dir`] made of `variable`.
fn check(variable: Option<&OsStr>, found: Option<PathBuf>) -> io::Result<PathBuf> {
    let why = match (found, variable.filter(|v| !v.is_empty())) {
        (Some(home), _) if home.is_absolute() => return Ok(home),
        (_, Some(value)) => format!("HOME is {value:?}, which is not an absolute path"),
        _ => "HOME is not set, and the password database has no home directory for this user"
            .to_owned(),
    };
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("cannot resolve the home directory: {why}. Set HOME to an absolute path"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_absolute_path_is_a_home_directory() {
        let dir = |p: &str| Some(PathBuf::from(p));
        let (abs, rel) = (Some(OsStr::new("/h")), Some(OsStr::new("h")));
        assert_eq!(check(abs, dir("/h")).unwrap(), PathBuf::from("/h"));
        // The password database.
        assert_eq!(check(None, dir("/pw")).unwrap(), PathBuf::from("/pw"));
        let empty = Some(OsStr::new(""));
        assert_eq!(check(empty, dir("/pw")).unwrap(), PathBuf::from("/pw"));

        for (variable, found) in [
            (rel, dir("h")),
            (None, None),
            (None, dir("")),
            (empty, None),
        ] {
            let err = check(variable, found).unwrap_err().to_string();
            assert!(err.contains("Set HOME"), "{err}");
            assert_eq!(err.contains("not an absolute path"), variable == rel);
        }
    }
}
