//! The certificate files of an agent session.
//!
//! In a network whose proxy signs with its own authority, the environment
//! names a file with its certificate (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`).
//! That file is often in the home directory, which the sandbox keeps from the
//! agent, and without it no TLS connection works. So a file named by one of
//! these variables is readable in a session, if it holds certificates and
//! nothing secret. A directory is not granted, because it can hold anything.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use entangle_sandbox::agent::{link_in, AGENT_SYSTEM_READ_EXEC};

use super::agent_sandbox::holds_credentials;

/// Variables that name a file of trusted certificates.
const VARIABLES: &[&str] = &[
    "SSL_CERT_FILE",
    "NIX_SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "CODEX_CA_CERTIFICATE",
    "CARGO_HTTP_CAINFO",
    "PIP_CERT",
    "AWS_CA_BUNDLE",
    "DENO_CERT",
    "npm_config_cafile",
    "NPM_CONFIG_CAFILE",
];

/// Variables that name directories of them, separated by colons.
const DIRECTORY_VARIABLES: &[&str] = &["SSL_CERT_DIR", "GIT_SSL_CAPATH"];

/// Largest file that is looked at. The collections of the systems have less
/// than 1 MiB.
const MAX_FILE: u64 = 8 * 1024 * 1024;

/// The certificate files to make readable, as they are named, and a warning for each one that the
/// agent cannot read. `readable` is what the session grants already. A link in one
/// of `link_roots`, the directories that agents can write, is not followed.
pub(crate) fn grants(
    env: impl Fn(&str) -> Option<OsString>,
    readable: &[PathBuf],
    link_roots: &[PathBuf],
    home: Option<&Path>,
) -> (Vec<PathBuf>, Vec<String>) {
    let readable: Vec<PathBuf> = AGENT_SYSTEM_READ_EXEC
        .iter()
        .map(PathBuf::from)
        .chain(readable.iter().cloned())
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .collect();
    let files = VARIABLES
        .iter()
        .filter_map(|v| Some((*v, PathBuf::from(env(v)?))));
    let directories = DIRECTORY_VARIABLES.iter().flat_map(|v| {
        let dirs = env(v).unwrap_or_default();
        std::env::split_paths(&dirs)
            .map(|d| (*v, d))
            .collect::<Vec<_>>()
    });
    let mut granted = Vec::new();
    let mut warnings = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for (var, path) in files.chain(directories) {
        // A relative path means one in the project, which is readable.
        if !path.is_absolute() || seen.contains(&path) {
            continue;
        }
        let link = link_in(&path, link_roots);
        // The agent would not find a missing file outside the sandbox either.
        let Ok(real) = std::fs::canonicalize(&path) else {
            continue;
        };
        if readable.iter().any(|r| real.starts_with(r)) || seen.contains(&real) {
            continue;
        }
        seen.push(path.clone());
        let refused = match link {
            Some(link) => Some(format!(
                "{} is a symbolic link in a directory that agents can write",
                link.display()
            )),
            None => refusal(&real, home),
        };
        match refused {
            None => {
                seen.push(real);
                granted.push(path);
            }
            Some(why) => warnings.push(format!(
                "sandbox: the agent cannot read {} ({var}): {why}; use --sandbox-read to grant it \
                 explicitly",
                path.display()
            )),
        }
    }
    (granted, warnings)
}

/// Why `file` (without symbolic links) is not granted.
fn refusal(file: &Path, home: Option<&Path>) -> Option<String> {
    if file.is_dir() {
        return Some("it is a directory, which can hold more than certificates".to_owned());
    }
    if holds_credentials(file, home) {
        return Some("it is in a place where credentials are kept".to_owned());
    }
    let text = match entangle_fsutil::read_regular(file, MAX_FILE) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) => return Some(e.to_string()),
    };
    if ![
        "-----BEGIN CERTIFICATE-----",
        "-----BEGIN TRUSTED CERTIFICATE-----",
    ]
    .iter()
    .any(|begin| text.contains(begin))
    {
        return Some("it holds no certificate in PEM format".to_owned());
    }
    // `RSA PRIVATE KEY`, `ENCRYPTED PRIVATE KEY` and so on.
    text.contains("PRIVATE KEY-----")
        .then(|| "it holds a private key".to_owned())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    const CERT: &str = "# Corp\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

    #[test]
    fn a_certificate_file_is_granted_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let home = base.join("home");
        let project = home.join("project");
        // The project of another session.
        let other = home.join("other");
        for d in [&project, &other, &home.join(".aws"), &home.join("certs")] {
            std::fs::create_dir_all(d).unwrap();
        }
        let key = format!("{CERT}-----BEGIN RSA PRIVATE KEY-----\nBBBB\n");
        for (name, text) in [
            ("certs/ca.pem", CERT),
            ("notes.txt", "private notes"),
            ("both.pem", key.as_str()),
            (".aws/ca.pem", CERT),
            ("project/ca.pem", CERT),
            ("other/ca.pem", CERT),
        ] {
            std::fs::write(home.join(name), text).unwrap();
        }
        symlink("certs/ca.pem", home.join("own-link.pem")).unwrap();
        symlink(home.join("certs/ca.pem"), project.join("link.pem")).unwrap();
        let run = |var: &str, value: &Path| {
            grants(
                |v| (v == var).then(|| value.as_os_str().to_owned()),
                std::slice::from_ref(&project),
                &[project.clone(), other.clone()],
                Some(&home),
            )
        };
        let ca = home.join("certs/ca.pem");
        for var in VARIABLES {
            assert_eq!(run(var, &ca), (vec![ca.clone()], Vec::new()), "{var}");
        }
        // The user's own link leads to the file.
        let own = home.join("own-link.pem");
        assert_eq!(run("SSL_CERT_FILE", &own), (vec![own], Vec::new()));
        // Readable already, missing, or relative.
        for path in ["/etc/passwd", "/no/such/ca.pem", "certs/ca.pem"] {
            assert_eq!(run("SSL_CERT_FILE", Path::new(path)), Default::default());
        }
        let inside = run("SSL_CERT_FILE", &project.join("ca.pem"));
        assert_eq!(inside, Default::default());
        // The agent of this session cannot read it without the grant.
        let ca = other.join("ca.pem");
        assert_eq!(run("SSL_CERT_FILE", &ca), (vec![ca], Vec::new()));

        for (var, path, why) in [
            ("SSL_CERT_FILE", "notes.txt", "no certificate"),
            ("SSL_CERT_FILE", "both.pem", "private key"),
            ("SSL_CERT_FILE", ".aws/ca.pem", "credentials"),
            ("SSL_CERT_FILE", "project/link.pem", "symbolic link"),
            ("REQUESTS_CA_BUNDLE", "certs", "a directory"),
            ("SSL_CERT_DIR", "certs", "a directory"),
        ] {
            let (granted, warnings) = run(var, &home.join(path));
            assert!(granted.is_empty(), "{path}: {granted:?}");
            assert_eq!(warnings.len(), 1, "{path}");
            assert!(warnings[0].contains(why), "{}", warnings[0]);
            assert!(warnings[0].contains("--sandbox-read"), "{}", warnings[0]);
        }
    }

    #[test]
    fn a_file_is_granted_once_and_a_granted_directory_needs_no_warning() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let ca = base.join("ca.pem");
        std::fs::write(&ca, CERT).unwrap();
        let file = |v: &str| VARIABLES.contains(&v).then(|| ca.clone().into_os_string());
        assert_eq!(grants(file, &[], &[], None), (vec![ca.clone()], Vec::new()));
        let both =
            |v: &str| file(v).or_else(|| Some(format!("/etc/ssl/certs:{}", base.display()).into()));
        let read = [base.clone()];
        assert_eq!(grants(both, &read, &[], None), Default::default());
    }
}
