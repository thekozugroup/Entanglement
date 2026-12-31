//! Commands that print the request headers of a remote MCP server: Claude
//! Code's `headersHelper` and Codex's `http_headers_helper`.
//!
//! An agent runs such a command itself when it connects. In a session the
//! gateway connects instead, so it runs the command, outside the agent's
//! sandbox. The rules are those of the agents: Claude Code's documentation
//! ("Use dynamic headers for custom authentication") and Codex's source
//! (`codex-rs/http-headers-helper`, `codex-rs/rmcp-client/src/http_headers.rs`),
//! both read in December 2026.
//!
//! The output is a credential. It is never logged and no error quotes it,
//! nor what the command wrote to its standard error, which is discarded.
//! The agent sees the errors, so they do not show the command either, which
//! may contain a credential itself.
//! A command that fails stops the request: the server is not contacted
//! without the headers.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use camino::Utf8PathBuf;
use hyper::header::{HeaderName, HeaderValue};
use serde::de::{Deserializer as _, MapAccess, Visitor};
use tokio::io::AsyncReadExt as _;
use tokio::process::{Child, Command};

/// Request headers. The values are marked as sensitive.
pub(crate) type Headers = Vec<(HeaderName, HeaderValue)>;

/// How long a command may run. Both agents use this limit.
const LIMIT: Duration = Duration::from_secs(10);

/// Most a command may print.
const MAX_OUTPUT: usize = 64 * 1024;

/// What Codex passes to every command it starts for an MCP server, besides
/// [`CERTIFICATE_VARIABLES`] and the variables the configuration names.
const BASIC_VARIABLES: &[&str] = &[
    "HOME",
    "LOGNAME",
    "PATH",
    "SHELL",
    "USER",
    "__CF_USER_TEXT_ENCODING",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "TZ",
];

/// The files with certificates that a program is to trust, which Codex passes
/// on too (`CUSTOM_CA_ENV_KEYS` in `codex-rs/network-proxy/src/certs.rs`).
/// Behind a proxy with a certificate authority of its own, a command cannot
/// reach anything without them. As in Codex, an empty value is left out and a
/// relative path is made absolute.
const CERTIFICATE_VARIABLES: &[&str] = &[
    "CODEX_CA_CERTIFICATE",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "GIT_SSL_CAINFO",
    "CARGO_HTTP_CAINFO",
    "PIP_CERT",
    "BUNDLE_SSL_CA_CERT",
    "npm_config_cafile",
    "NPM_CONFIG_CAFILE",
];

/// The environment a command gets, besides [`HeadersHelper::variables`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperEnvironment {
    /// The environment of this process.
    Inherited,
    /// The same without the variables whose names suggest a credential.
    WithoutCredentials,
    /// A few basic variables (`PATH`, `HOME`, ...), those that name files with
    /// certificates (`SSL_CERT_FILE`, ...), and the ones named here.
    Basic(BTreeSet<String>),
}

/// A command that prints a JSON object with the request headers for one
/// remote MCP server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadersHelper {
    /// The command line for `/bin/sh -c`, or the path of a program when
    /// `direct` is set.
    pub command: String,
    /// `command` is an absolute path and is started without a shell.
    pub direct: bool,
    /// Working directory (default: that of this process).
    pub cwd: Option<Utf8PathBuf>,
    /// See [`HelperEnvironment`].
    pub environment: HelperEnvironment,
    /// Variables set for the command.
    pub variables: BTreeMap<String, String>,
    /// A configured `Authorization` header stays, also when the command
    /// prints one. Every other header it prints replaces the configured one.
    pub keep_authorization: bool,
    /// What happens when the server refuses the headers and the command
    /// prints others: the gateway opens a new session with them, as Claude
    /// Code does, or it sends them in the session that is open, as Codex
    /// does.
    pub new_session: bool,
}

/// Why a command gave no headers.
#[derive(Clone, Debug, thiserror::Error)]
pub(crate) enum HelperError {
    #[error("ENTANGLE-E0744: the headers helper could not be started: {0}")]
    NotStarted(String),
    #[error("ENTANGLE-E0745: the headers helper did not finish within {} s and was stopped", .0.as_secs())]
    TimedOut(Duration),
    #[error(
        "ENTANGLE-E0746: the headers helper failed ({0}); run its command by hand to see what it \
         reports"
    )]
    Failed(String),
    #[error("ENTANGLE-E0747: the output of the headers helper cannot be used: {0}")]
    Output(&'static str),
}

/// Whether the name of an environment variable suggests a credential. The
/// name patterns are those Claude Code documents, and a few more.
pub(crate) fn is_credential_name(name: &str) -> bool {
    const PARTS: &[&str] = &[
        "TOKEN",
        "SECRET",
        "PASSW",
        "PASSPHRASE",
        "CREDENTIAL",
        "KEY",
        "AUTH",
    ];
    let name = name.to_ascii_uppercase();
    // Git's `GIT_CONFIG_KEY_<n>` holds the name of a setting.
    !name.starts_with("GIT_CONFIG_KEY_")
        // `ANTHROPIC_CUSTOM_HEADERS`, `OTEL_EXPORTER_OTLP_HEADERS`.
        && (name.ends_with("_HEADERS") || PARTS.iter().any(|p| name.contains(p)))
}

/// Stops the command and everything in its process group unless it ended.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        // `id` is `None` once the command was waited for, so the number
        // cannot have been given to another process.
        #[cfg(unix)]
        crate::gateway::kill_process_group(self.0.id());
        let _ = self.0.start_kill();
    }
}

impl Running {
    /// What the command prints, once it ended with success.
    async fn output(&mut self) -> Result<Vec<u8>, HelperError> {
        let failed = |e: std::io::Error| HelperError::Failed(e.to_string());
        let mut output = Vec::new();
        if let Some(stdout) = self.0.stdout.take() {
            let mut stdout = stdout.take(MAX_OUTPUT as u64 + 1);
            stdout.read_to_end(&mut output).await.map_err(failed)?;
        }
        if output.len() > MAX_OUTPUT {
            return Err(HelperError::Output("it is longer than 64 KiB"));
        }
        let status = self.0.wait().await.map_err(failed)?;
        if status.success() {
            Ok(output)
        } else {
            Err(HelperError::Failed(status.to_string()))
        }
    }
}

impl HeadersHelper {
    /// The variables out of `all` that the command gets.
    fn inherited(
        &self,
        all: impl Iterator<Item = (OsString, OsString)>,
    ) -> Vec<(OsString, OsString)> {
        all.filter_map(|(name, value)| match &self.environment {
            HelperEnvironment::Inherited => Some((name, value)),
            // A name that is not UTF-8 cannot be judged.
            HelperEnvironment::WithoutCredentials => name
                .to_str()
                .is_some_and(|n| !is_credential_name(n))
                .then_some((name, value)),
            HelperEnvironment::Basic(more) => {
                let n = name.to_str()?;
                if CERTIFICATE_VARIABLES.contains(&n) {
                    // Fails for an empty value.
                    let path = std::path::absolute(&value).ok()?;
                    return Some((name, path.into()));
                }
                (BASIC_VARIABLES.contains(&n) || more.contains(n)).then_some((name, value))
            }
        })
        .collect()
    }

    /// Run the command and return the headers it prints.
    pub(crate) async fn run(&self) -> Result<Headers, HelperError> {
        self.run_within(LIMIT).await
    }

    async fn run_within(&self, limit: Duration) -> Result<Headers, HelperError> {
        let mut cmd = if self.direct {
            if !Path::new(&self.command).is_absolute() {
                return Err(HelperError::NotStarted(
                    "with http_headers_helper_env_vars it must be the absolute path of a program, \
                     without arguments or quotes"
                        .into(),
                ));
            }
            Command::new(&self.command)
        } else {
            if self.command.trim().is_empty() {
                return Err(HelperError::NotStarted(
                    "the configuration holds no command".into(),
                ));
            }
            let mut sh = Command::new("/bin/sh");
            sh.arg("-c").arg(&self.command);
            sh
        };
        cmd.env_clear()
            .envs(self.inherited(std::env::vars_os()))
            .envs(&self.variables)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        if let Some(dir) = &self.cwd {
            cmd.current_dir(dir);
        }
        #[cfg(unix)]
        cmd.process_group(0);
        let child = cmd.spawn().map_err(|e| {
            HelperError::NotStarted(match &self.cwd {
                Some(dir) => format!("{e} (directory {dir})"),
                None => e.to_string(),
            })
        })?;
        let mut child = Running(child);
        let output = tokio::time::timeout(limit, child.output())
            .await
            .map_err(|_| HelperError::TimedOut(limit))??;
        parse(&output).map_err(HelperError::Output)
    }
}

/// The members of a JSON object in order, so that a repeated name is seen.
struct Members;

impl<'de> Visitor<'de> for Members {
    type Value = Vec<(String, String)>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object of strings")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut members = Vec::new();
        while let Some(member) = map.next_entry()? {
            members.push(member);
        }
        Ok(members)
    }
}

/// The headers in `output`. The error never quotes it.
fn parse(output: &[u8]) -> Result<Headers, &'static str> {
    let mut json = serde_json::Deserializer::from_slice(output);
    let members = json
        .deserialize_map(Members)
        .and_then(|m| json.end().map(|()| m))
        .map_err(|_| "it must be one JSON object of header names and string values")?;
    let mut headers = Headers::new();
    for (name, value) in members {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| "it holds a name that is not a valid header name")?;
        if crate::http_downstream::is_reserved(&name) {
            return Err("it holds a header that the gateway sets itself or that no one may set");
        }
        if headers.iter().any(|(n, _)| *n == name) {
            return Err("it holds the same header twice");
        }
        let mut value = HeaderValue::from_str(&value)
            .map_err(|_| "it holds a value that is not a valid header value")?;
        value.set_sensitive(true);
        headers.push((name, value));
    }
    Ok(headers)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn helper(command: &str) -> HeadersHelper {
        HeadersHelper {
            command: command.into(),
            direct: false,
            cwd: None,
            environment: HelperEnvironment::Inherited,
            variables: BTreeMap::new(),
            keep_authorization: false,
            new_session: false,
        }
    }

    fn shown(headers: &Headers) -> Vec<(&str, &str)> {
        headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.to_str().unwrap()))
            .collect()
    }

    #[tokio::test]
    async fn a_shell_command_runs_in_its_directory_with_its_variables() {
        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        let mut h =
            helper(r#"printf '{"X-Dir": "%s", "Authorization": "Bearer %s"}\n' "$PWD" "$NAME""#);
        h.cwd = Some(Utf8PathBuf::from_path_buf(dir).unwrap());
        h.variables.insert("NAME".into(), "db".into());
        let headers = h.run().await.unwrap();
        assert_eq!(
            shown(&headers),
            [
                ("x-dir", h.cwd.as_ref().unwrap().as_str()),
                ("authorization", "Bearer db")
            ]
        );
        assert!(!format!("{headers:?}").contains("Bearer"));
    }

    #[tokio::test]
    async fn failures_have_codes_and_never_quote_the_output() {
        let big = r#"printf '{"a":"'; head -c 70000 /dev/zero | tr '\0' S; printf '"}'"#;
        for (command, code) in [
            (r#"echo '{"a":"S3CRET"}'; echo S3CRET >&2; exit 3"#, "E0746"),
            ("echo S3CRET", "E0747"),
            (r#"echo '["S3CRET"]'"#, "E0747"),
            (r#"echo '{"a":["S3CRET"]}'"#, "E0747"),
            (r#"echo '{"a":"S3CRET"} x'"#, "E0747"),
            (r#"echo '{"a b":"S3CRET"}'"#, "E0747"),
            (r#"echo '{"a":"S3CRET\nHost: x"}'"#, "E0747"),
            (r#"echo '{"a":"S3CRET","A":"x"}'"#, "E0747"),
            (r#"echo '{"Host":"S3CRET"}'"#, "E0747"),
            (r#"echo '{"Mcp-Session-Id":"S3CRET"}'"#, "E0747"),
            (big, "E0747"),
            ("true", "E0747"),
            (" ", "E0744"),
        ] {
            let e = helper(command).run().await.unwrap_err().to_string();
            assert!(e.starts_with(&format!("ENTANGLE-{code}")), "{command}: {e}");
            assert!(!e.contains("S3CRET"), "{e}");
        }
    }

    /// The limit also ends what the command started.
    #[tokio::test]
    async fn a_command_that_hangs_is_stopped_with_its_children() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("held");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        // Reading ends when no process holds the other end any more.
        let reader = {
            let fifo = fifo.clone();
            std::thread::spawn(move || std::fs::read(fifo).unwrap())
        };
        let h = helper(&format!("exec 3>{}; sleep 600 & wait", fifo.display()));
        let e = h.run_within(Duration::from_secs(1)).await.unwrap_err();
        assert!(e.to_string().starts_with("ENTANGLE-E0745"), "{e}");
        tokio::task::spawn_blocking(|| reader.join().unwrap())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_direct_command_is_an_absolute_path_and_no_shell_reads_it() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("a b; echo x");
        std::fs::write(&program, "#!/bin/sh\necho '{\"x\":\"1\"}'\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut h = helper(program.to_str().unwrap());
        h.direct = true;
        assert_eq!(shown(&h.run().await.unwrap()), [("x", "1")]);
        for command in ["echo", "./x", "/no/such/program", "\"/bin/echo\""] {
            let mut h = helper(command);
            h.direct = true;
            let e = h.run().await.unwrap_err().to_string();
            assert!(e.starts_with("ENTANGLE-E0744"), "{e}");
        }
        let mut h = helper("true");
        h.cwd = Some("/no/such/directory".into());
        let e = h.run().await.unwrap_err().to_string();
        assert!(
            e.contains("E0744") && e.contains("/no/such/directory"),
            "{e}"
        );
    }

    #[test]
    fn the_environment_follows_the_origin_of_the_command() {
        let all = [
            "PATH",
            "HOME",
            "EDITOR",
            "MY_REGISTRY_TOKEN",
            "ANTHROPIC_API_KEY",
            "db_password",
            "SSH_AUTH_SOCK",
            "ANTHROPIC_CUSTOM_HEADERS",
            "GIT_CONFIG_KEY_0",
        ];
        let names = |environment: HelperEnvironment| {
            let mut h = helper("true");
            h.environment = environment;
            let vars = all.iter().map(|n| (OsString::from(n), OsString::new()));
            h.inherited(vars)
                .into_iter()
                .map(|(n, _)| n.into_string().unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(HelperEnvironment::Inherited), all);
        assert_eq!(
            names(HelperEnvironment::WithoutCredentials),
            ["PATH", "HOME", "EDITOR", "GIT_CONFIG_KEY_0"]
        );
        assert_eq!(
            names(HelperEnvironment::Basic(["db_password".to_owned()].into())),
            ["PATH", "HOME", "db_password"]
        );
    }

    #[test]
    fn codex_helpers_get_the_certificate_files() {
        let mut h = helper("true");
        h.environment = HelperEnvironment::Basic(BTreeSet::new());
        let got = |name: &str, value: &str| {
            let mut vars = h.inherited(std::iter::once((name.into(), value.into())));
            vars.pop().map(|(_, v)| v)
        };
        for name in CERTIFICATE_VARIABLES {
            assert_eq!(got(name, "/etc/ca.pem"), Some("/etc/ca.pem".into()));
            assert_eq!(got(name, ""), None, "{name}");
            let absolute = std::env::current_dir().unwrap().join("ca.pem");
            assert_eq!(got(name, "ca.pem"), Some(absolute.into()), "{name}");
        }
        assert_eq!(got("SSL_CERT_KEY", "/etc/key.pem"), None);
    }
}
