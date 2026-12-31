//! The Seatbelt profile of an agent session on macOS.
//!
//! Unlike the profile of a native plugin it starts with `(allow default)`:
//! which system services an agent needs is not known, and a list that is too
//! short would stop it in ways that are hard to understand. It then takes
//! away writing outside the writable directories, reading the rest of the
//! home directory, and the network except the proxy and the gateway. Later
//! rules win over earlier ones.
//!
//! What stays open: signals to other processes, Mach services (the keychain
//! among them) and reading outside the home directory. A system service that
//! starts a program for the agent starts it without the sandbox. The profile
//! refuses the known ways to ask for that (LaunchServices, Apple events, jobs of
//! launchd), but with `(allow default)` that cannot be complete, so the plan
//! says that the agent can go around the limits.
//!
//! The text is generated and tested on every platform. That each agent works
//! under it has not been tried. macOS does not let a program under
//! `sandbox-exec` start `sandbox-exec` again, so an agent that runs commands
//! in a Seatbelt sandbox of its own needs that switched off.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{AgentAccess, AgentSandboxError};
use crate::profile::SandboxProfile;
use crate::seatbelt::quote;

/// Devices an agent may write, besides its terminal.
const DEVICES: &[&str] = &["/dev/null", "/dev/zero", "/dev/ptmx", "/dev/dtracehelper"];

/// The socket through which the C library resolves names.
const RESOLVER: &str = "/private/var/run/mDNSResponder";

/// Requests to system services to start or steer a program, which would run
/// outside the sandbox, and typing into the terminal of the user's shell
/// (`TIOCSTI`). Each is a name of the profile language with a rule that uses it.
/// The language is not documented: a name that this version of macOS does not
/// know is left out, because `sandbox-exec` would refuse the whole profile.
const ESCAPES: &[(&str, &str)] = &[
    ("lsopen", "(deny lsopen)"),
    ("appleevent-send", "(deny appleevent-send)"),
    ("job-creation", "(deny job-creation)"),
    (
        "mach-lookup",
        "(deny mach-lookup (global-name \"com.apple.coreservices.launchservicesd\") \
         (global-name \"com.apple.lsd.open\") \
         (global-name \"com.apple.coreservices.appleevents\"))",
    ),
    // `_IOW('t', 114, char)`.
    (
        "ioctl-command",
        "(deny file-ioctl (ioctl-command 2147578994))",
    ),
];

/// The SBPL program for an agent. `granted` holds canonical paths, `home` is
/// the canonical home directory, `ports` are those of the proxy and the
/// gateway on this host's loopback address.
pub(crate) fn profile(
    granted: &SandboxProfile,
    home: &Path,
    access: AgentAccess,
    ports: &[u16],
) -> Result<String, AgentSandboxError> {
    let quoted = |p: &Path| quote(p).map_err(|e| AgentSandboxError::Setup(e.to_string()));
    // `subpath` matches a file too.
    let subpaths = |paths: &[&PathBuf]| -> Result<String, AgentSandboxError> {
        let rules = paths
            .iter()
            .map(|p| Ok(format!("(subpath {})", quoted(p)?)))
            .collect::<Result<Vec<_>, AgentSandboxError>>()?;
        Ok(rules.join(" "))
    };
    let mut s = String::new();
    // Writing into a String cannot fail.
    let _ = writeln!(s, "(version 1)\n(allow default)");
    for (name, rule) in ESCAPES {
        let _ = writeln!(s, "(if (defined? '{name}) {rule})");
    }

    let writable: Vec<&PathBuf> = granted.read_write.iter().collect();
    let _ = writeln!(s, "(deny file-write*)");
    let _ = writeln!(s, "(allow file-write* {})", subpaths(&writable)?);
    let devices: Vec<String> = DEVICES
        .iter()
        .map(|d| format!("(literal \"{d}\")"))
        .collect();
    let _ = writeln!(
        s,
        "(allow file-write* {} (regex #\"^/dev/tty\") (regex #\"^/dev/fd/\"))",
        devices.join(" ")
    );

    let _ = writeln!(s, "(deny file-read* (subpath {}))", quoted(home)?);
    // Programs look up every directory on the way to a file.
    let _ = writeln!(s, "(allow file-read-metadata (subpath {}))", quoted(home)?);
    let mut readable: Vec<&PathBuf> = granted
        .read_exec
        .iter()
        .chain(&granted.read_write)
        .chain(std::iter::once(&granted.program))
        .filter(|p| p.starts_with(home))
        .collect();
    readable.sort();
    readable.dedup();
    if !readable.is_empty() {
        let _ = writeln!(s, "(allow file-read* {})", subpaths(&readable)?);
    }

    if access.open_network {
        if !access.unix_sockets {
            let _ = writeln!(s, "(deny network-outbound (remote unix-socket))");
            let _ = writeln!(s, "(allow network-outbound (literal \"{RESOLVER}\"))");
        }
    } else {
        let _ = writeln!(s, "(deny network*)");
        for port in ports {
            // SBPL accepts `localhost` or `*` as host of an address.
            let _ = writeln!(
                s,
                "(allow network-outbound (remote ip \"localhost:{port}\"))"
            );
        }
        if access.unix_sockets {
            let _ = writeln!(
                s,
                "(allow network* (remote unix-socket) (local unix-socket))"
            );
        }
    }
    Ok(s)
}

/// `cmd` started through `sandbox-exec` with the program `sbpl`: the same
/// arguments, changes to the environment and working directory. Stdio, which
/// cannot be read back from a command, has to be set afterwards.
pub(crate) fn wrap(cmd: &Command, sandbox_exec: &Path, sbpl: &str) -> Command {
    let mut wrapped = Command::new(sandbox_exec);
    wrapped.arg("-p").arg(sbpl).arg(cmd.get_program());
    wrapped.args(cmd.get_args());
    for (name, value) in cmd.get_envs() {
        match value {
            Some(value) => wrapped.env(name, value),
            None => wrapped.env_remove(name),
        };
    }
    if let Some(dir) = cmd.get_current_dir() {
        wrapped.current_dir(dir);
    }
    wrapped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn granted() -> SandboxProfile {
        SandboxProfile::new("/Users/a/.local/bin/agent")
            .read_write("/Users/a/work")
            .read_write("/private/tmp")
            .read_exec("/Users/a/work")
            .read_exec("/Users/a/.nvm")
            .read_exec("/usr")
    }

    fn lines(access: AgentAccess, ports: &[u16]) -> Vec<String> {
        let home = Path::new("/Users/a");
        profile(&granted(), home, access, ports)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Later rules win, so the order is part of the policy.
    #[test]
    fn files_are_denied_before_the_grants() {
        let l = lines(AgentAccess::default(), &[1]);
        assert_eq!(l[..2], ["(version 1)", "(allow default)"]);
        let at = |text: &str| {
            l.iter()
                .position(|x| x == text)
                .unwrap_or_else(|| panic!("{text}: {l:#?}"))
        };
        assert!(
            at("(deny file-write*)")
                < at("(allow file-write* (subpath \"/Users/a/work\") (subpath \"/private/tmp\"))")
        );
        let deny = at("(deny file-read* (subpath \"/Users/a\"))");
        assert!(deny < at("(allow file-read-metadata (subpath \"/Users/a\"))"));
        assert!(
            deny < at("(allow file-read* (subpath \"/Users/a/.local/bin/agent\") \
                 (subpath \"/Users/a/.nvm\") (subpath \"/Users/a/work\"))")
        );
    }

    /// Programs that a system service starts are not in the sandbox. No later
    /// rule may allow what these take away.
    #[test]
    fn asking_a_service_to_start_a_program_is_refused() {
        assert_eq!(
            0x8000_0000u32 | 1 << 16 | u32::from(b't') << 8 | 114,
            2_147_578_994
        );
        for open_network in [false, true] {
            let access = AgentAccess {
                open_network,
                unix_sockets: true,
            };
            let l = lines(access, &[]);
            for operation in ["lsopen", "appleevent-send", "job-creation"] {
                let rule = format!("(if (defined? '{operation}) (deny {operation}))");
                assert!(l.contains(&rule), "{l:#?}");
            }
            let has = |parts: &[&str]| l.iter().any(|x| parts.iter().all(|p| x.contains(p)));
            assert!(has(&[
                "(deny mach-lookup",
                "launchservicesd",
                "appleevents"
            ]));
            assert!(has(&["(deny file-ioctl (ioctl-command 2147578994))"]));
            for operation in ["lsopen", "appleevent", "job-", "mach-", "ioctl"] {
                let allowed = l
                    .iter()
                    .any(|x| x.contains("(allow") && x.contains(operation));
                assert!(!allowed, "{l:#?}");
            }
        }
    }

    #[test]
    fn the_network_is_the_proxy_and_the_gateway() {
        let network = |access, ports: &[u16]| -> Vec<String> {
            let mut l = lines(access, ports);
            l.retain(|x| x.contains("network"));
            l
        };
        let proxy = "(allow network-outbound (remote ip \"localhost:40001\"))";
        let gateway = "(allow network-outbound (remote ip \"localhost:40002\"))";
        assert_eq!(
            network(AgentAccess::default(), &[40001, 40002]),
            ["(deny network*)", proxy, gateway]
        );
        let unix = AgentAccess {
            unix_sockets: true,
            open_network: false,
        };
        assert_eq!(
            network(unix, &[40001]),
            [
                "(deny network*)",
                proxy,
                "(allow network* (remote unix-socket) (local unix-socket))"
            ]
        );
        let open = AgentAccess {
            unix_sockets: false,
            open_network: true,
        };
        assert_eq!(
            network(open, &[]),
            [
                "(deny network-outbound (remote unix-socket))",
                "(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))"
            ]
        );
        let both = AgentAccess {
            unix_sockets: true,
            open_network: true,
        };
        assert_eq!(network(both, &[]), Vec::<String>::new());
    }

    #[test]
    fn a_path_cannot_add_rules() {
        let granted =
            SandboxProfile::new("/a").read_write(r#"/w") (allow file-write* (subpath "/"#);
        let text = profile(&granted, Path::new("/h"), AgentAccess::default(), &[]).unwrap();
        assert!(
            text.contains(
                r#"(allow file-write* (subpath "/w\") (allow file-write* (subpath \"/"))"#
            ),
            "{text}"
        );
    }

    #[test]
    fn the_wrapped_command_keeps_everything_that_can_be_read_back() {
        let mut cmd = Command::new("/bin/agent");
        cmd.args(["--a", "b c"])
            .env("K", "v")
            .env_remove("GONE")
            .current_dir("/work");
        let w = wrap(&cmd, Path::new("/usr/bin/sandbox-exec"), "(version 1)");
        assert_eq!(w.get_program(), "/usr/bin/sandbox-exec");
        let args: Vec<_> = w.get_args().collect();
        assert_eq!(args, ["-p", "(version 1)", "/bin/agent", "--a", "b c"]);
        let mut envs: Vec<_> = w.get_envs().collect();
        envs.sort();
        assert_eq!(
            envs,
            [("GONE".as_ref(), None), ("K".as_ref(), Some("v".as_ref()))]
        );
        assert_eq!(w.get_current_dir(), Some(Path::new("/work")));
    }
}
