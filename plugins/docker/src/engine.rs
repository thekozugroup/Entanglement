//! The few Docker Engine API calls the plugin makes.
//!
//! Every path is built from a validated container reference or from an id
//! that Docker returned and that is checked before use.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::config::{Config, Mount};
use crate::error::Error;
use crate::http::{Client, Response};

/// Label with the plugin that created a container (`<publisher>/<name>`).
pub const PLUGIN_LABEL: &str = "dev.entanglement.plugin";

/// Label with the name the container was created under. An image can carry
/// labels too, and containers inherit them; an image cannot know the name of
/// the container, so [`is_own`] compares the two.
pub const NAME_LABEL: &str = "dev.entanglement.container";

/// Every container of this plugin has a name that starts with this.
pub const NAME_PREFIX: &str = "entangle-";

/// The Engine API versions the calls below were written for: Docker 20.10
/// and later. The daemon's own version is used within this range.
const API_MIN: (u32, u32) = (1, 41);
const API_MAX: (u32, u32) = (1, 51);

/// Largest JSON answer read.
const JSON_LIMIT: usize = 4 * 1024 * 1024;

/// Most log bytes read for one request.
pub const LOG_READ_LIMIT: usize = 16 * 1024 * 1024;

/// Longest message of Docker that is passed on.
const MESSAGE_LIMIT: usize = 1024;

/// Time for a request that changes nothing or only removes.
const SHORT: Duration = Duration::from_secs(20);

/// Time to create or start a container.
const LONG: Duration = Duration::from_secs(60);

/// A connection to one Docker daemon.
#[derive(Debug)]
pub struct Engine {
    client: Client,
    /// `/v<major>.<minor>`.
    prefix: String,
}

/// What `GET /containers/{id}/json` says, as far as it is needed.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Container {
    /// The full id.
    pub id: String,
    /// The name, without Docker's leading slash.
    pub name: String,
    pub config: ContainerConfig,
    pub host_config: HostConfig,
    pub state: State,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContainerConfig {
    pub image: String,
    #[serde(default)]
    pub labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub tty: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct HostConfig {
    #[serde(default)]
    pub binds: Option<Vec<String>>,
    #[serde(default)]
    pub mounts: Option<Vec<ContainerMount>>,
    pub network_mode: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContainerMount {
    #[serde(default)]
    pub source: PathBuf,
    pub target: PathBuf,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct State {
    pub status: String,
    #[serde(default)]
    pub exit_code: i64,
}

/// One entry of `GET /containers/json`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Listed {
    pub id: String,
    #[serde(default)]
    pub names: Vec<String>,
    pub image: String,
    pub state: String,
    pub status: String,
    pub created: i64,
    #[serde(default)]
    pub labels: Option<BTreeMap<String, String>>,
}

impl Listed {
    /// The container's name. With legacy links Docker also lists names such
    /// as `/other/alias`; those are not it.
    pub fn name(&self) -> &str {
        self.names
            .iter()
            .filter_map(|n| n.strip_prefix('/'))
            .find(|n| !n.contains('/'))
            .unwrap_or_default()
    }
}

/// `true` when `labels` show that plugin `owner` created the container
/// called `name`.
pub fn is_own(labels: Option<&BTreeMap<String, String>>, name: &str, owner: &str) -> bool {
    let label = |key: &str| labels.and_then(|l| l.get(key)).map(String::as_str);
    name.starts_with(NAME_PREFIX)
        && label(PLUGIN_LABEL) == Some(owner)
        && label(NAME_LABEL) == Some(name)
}

/// Docker's own rule for container names, which ids satisfy too. Nothing it
/// accepts changes the meaning of a URL path.
pub fn is_container_ref(s: &str) -> bool {
    s.len() <= 128
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Percent-encode everything that is not a letter or digit.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b if b.is_ascii_alphanumeric() => char::from(b).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

fn parse_version(s: &str) -> Option<(u32, u32)> {
    let (major, minor) = s.split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Docker's error text: its `message` field, else the raw body; shortened.
fn message(body: &[u8]) -> String {
    let text = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("message")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| String::from_utf8_lossy(body).into_owned());
    let mut out: String = text.trim().chars().take(MESSAGE_LIMIT).collect();
    if out.len() < text.trim().len() {
        out.push_str(" [shortened]");
    }
    out
}

fn from_json<'a, T: Deserialize<'a>>(what: &str, body: &'a [u8]) -> Result<T, Error> {
    serde_json::from_slice(body).map_err(|e| Error::BadResponse(format!("{what}: {e}")))
}

impl Engine {
    /// Find out which API version to speak with the daemon at
    /// `config.socket`.
    pub fn connect(config: &Config) -> Result<Self, Error> {
        let client = Client::new(config.socket.clone());
        let ping = client.request("GET", "/_ping", None, 1024, SHORT)?;
        if ping.status != 200 {
            return Err(refused("answer a ping", &ping));
        }
        let version = ping
            .header("api-version")
            .and_then(parse_version)
            .ok_or_else(|| Error::BadResponse("no valid Api-Version header".into()))?;
        if version < API_MIN {
            return Err(Error::BadResponse(format!(
                "Engine API {}.{} is too old: {}.{} (Docker 20.10) or later is required",
                version.0, version.1, API_MIN.0, API_MIN.1
            )));
        }
        let (major, minor) = version.min(API_MAX);
        Ok(Self {
            client,
            prefix: format!("/v{major}.{minor}"),
        })
    }

    /// Send a request. A status other than 2xx and `also_ok` is an error.
    #[allow(clippy::too_many_arguments)]
    fn call(
        &self,
        action: &str,
        method: &str,
        path: &str,
        body: Option<&Value>,
        limit: usize,
        timeout: Duration,
        also_ok: Option<u16>,
    ) -> Result<Response, Error> {
        let path = format!("{}{path}", self.prefix);
        let body = body.map(Value::to_string);
        let r = self.client.request(
            method,
            &path,
            body.as_deref().map(str::as_bytes),
            limit,
            timeout,
        )?;
        if (200..300).contains(&r.status) || also_ok == Some(r.status) {
            Ok(r)
        } else {
            Err(refused(action, &r))
        }
    }

    /// The containers, newest first; stopped ones too if `all`; only those
    /// with `owner`'s label when given.
    pub fn list(&self, all: bool, owner: Option<&str>) -> Result<Vec<Listed>, Error> {
        // No `limit` here: with one, Docker ignores `all=false`.
        let mut path = format!("/containers/json?all={all}");
        if let Some(owner) = owner {
            let filters = json!({"label": [format!("{PLUGIN_LABEL}={owner}")]});
            path.push_str(&format!("&filters={}", encode(&filters.to_string())));
        }
        let r = self.call(
            "list the containers",
            "GET",
            &path,
            None,
            JSON_LIMIT,
            SHORT,
            None,
        )?;
        from_json("container list", &r.body)
    }

    /// Look a container up by name or id.
    pub fn inspect(&self, container: &str) -> Result<Container, Error> {
        if !is_container_ref(container) {
            return Err(Error::BadRequest(format!(
                "{container:?} is not a container name or id"
            )));
        }
        let r = self.call(
            &format!("inspect container {container:?}"),
            "GET",
            &format!("/containers/{container}/json"),
            None,
            JSON_LIMIT,
            SHORT,
            None,
        )?;
        let mut c: Container = from_json("container details", &r.body)?;
        check_id(&c.id)?;
        if let Some(name) = c.name.strip_prefix('/') {
            c.name = name.to_owned();
        }
        Ok(c)
    }

    /// The raw log stream of a container: its last `tail` lines.
    pub fn logs(&self, c: &Container, tail: u32, timestamps: bool) -> Result<Vec<u8>, Error> {
        let path = format!(
            "/containers/{}/logs?stdout=true&stderr=true&timestamps={timestamps}&tail={tail}",
            c.id
        );
        self.call(
            &format!("read the logs of {:?}", c.name),
            "GET",
            &path,
            None,
            LOG_READ_LIMIT,
            SHORT,
            None,
        )
        .map(|r| r.body)
    }

    /// Create a container (not started). Returns its id and Docker's
    /// warnings.
    pub fn create(&self, name: &str, spec: &Value) -> Result<(String, Vec<String>), Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Created {
            id: String,
            #[serde(default)]
            warnings: Option<Vec<String>>,
        }
        let r = self
            .call(
                "create the container",
                "POST",
                &format!("/containers/create?name={name}"),
                Some(spec),
                JSON_LIMIT,
                LONG,
                None,
            )
            .map_err(|e| match e {
                Error::Docker {
                    action,
                    status: 404,
                    message,
                } => Error::Docker {
                    action,
                    status: 404,
                    message: format!(
                        "{message} (the plugin does not download images: run `docker pull` on \
                         the host first)"
                    ),
                },
                e => e,
            })?;
        let created: Created = from_json("created container", &r.body)?;
        check_id(&created.id)?;
        Ok((created.id, created.warnings.unwrap_or_default()))
    }

    /// Start a container; `false` if it was already running.
    pub fn start(&self, id: &str, name: &str) -> Result<bool, Error> {
        self.call(
            &format!("start {name:?}"),
            "POST",
            &format!("/containers/{id}/start"),
            None,
            JSON_LIMIT,
            LONG,
            Some(304),
        )
        .map(|r| r.status != 304)
    }

    /// Stop a container, killing it after `grace_secs`; `false` if it was
    /// not running.
    pub fn stop(&self, c: &Container, grace_secs: u32) -> Result<bool, Error> {
        self.call(
            &format!("stop {:?}", c.name),
            "POST",
            &format!("/containers/{}/stop?t={grace_secs}", c.id),
            None,
            JSON_LIMIT,
            SHORT + Duration::from_secs(grace_secs.into()),
            Some(304),
        )
        .map(|r| r.status != 304)
    }

    /// Remove a container and its anonymous volumes.
    pub fn remove(&self, id: &str, name: &str, force: bool) -> Result<(), Error> {
        self.call(
            &format!("remove {name:?}"),
            "DELETE",
            &format!("/containers/{id}?force={force}&v=true"),
            None,
            JSON_LIMIT,
            LONG,
            None,
        )
        .map(drop)
    }
}

/// An id that Docker sent becomes part of later paths.
fn check_id(id: &str) -> Result<(), Error> {
    if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(Error::BadResponse("an invalid container id".into()))
    }
}

fn refused(action: &str, r: &Response) -> Error {
    Error::Docker {
        action: action.to_owned(),
        status: r.status,
        message: message(&r.body),
    }
}

/// The body of a create request. Only `image`, `command`, `env` and the
/// choice of `mounts` come from the agent.
pub fn create_spec(
    config: &Config,
    owner: &str,
    name: &str,
    image: &str,
    command: &[String],
    env: &BTreeMap<String, String>,
    mounts: &[&Mount],
) -> Value {
    let memory = u64::from(config.memory_mb) * 1024 * 1024;
    let mut spec = json!({
        "Image": image,
        "Env": env.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>(),
        "Labels": { PLUGIN_LABEL: owner, NAME_LABEL: name },
        "Tty": false,
        "OpenStdin": false,
        "HostConfig": {
            "Privileged": false,
            "NetworkMode": config.network.as_str(),
            "IpcMode": "private",
            "PidMode": "",
            "UTSMode": "",
            "UsernsMode": "",
            "PublishAllPorts": false,
            "CapAdd": [],
            // Of Docker's default set: device nodes, raw sockets, and file
            // capabilities are not needed by ordinary programs.
            "CapDrop": ["MKNOD", "NET_RAW", "SETFCAP"],
            "Devices": [],
            "SecurityOpt": ["no-new-privileges"],
            "Mounts": mounts.iter().map(|m| json!({
                "Type": "bind",
                "Source": m.source,
                "Target": m.target,
                "ReadOnly": m.read_only,
                // File systems mounted below the source stay out: a
                // read-only bind would not make them read-only.
                "BindOptions": { "NonRecursive": true },
            })).collect::<Vec<_>>(),
            "Memory": memory,
            "MemorySwap": memory,
            // Bounded by `Config`, so the conversion is exact enough.
            "NanoCpus": (config.cpus * 1e9) as i64,
            "PidsLimit": config.pids,
            "RestartPolicy": { "Name": "no" },
            // Bounds what a container can write to the host's disk by
            // printing.
            "LogConfig": {
                "Type": "local",
                "Config": { "max-size": "10m", "max-file": "2" },
            },
        },
    });
    if !command.is_empty() {
        spec["Cmd"] = json!(command);
    }
    if let Some(user) = &config.user {
        spec["User"] = json!(user);
    }
    spec
}

/// The text of a log stream. Without a terminal Docker sends frames of
/// `stream (1 byte) | 0 0 0 | length (u32 big-endian) | data`.
pub fn log_text(raw: &[u8], tty: bool) -> Result<String, Error> {
    if tty {
        return Ok(String::from_utf8_lossy(raw).into_owned());
    }
    let mut data = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while !rest.is_empty() {
        let frame = rest.split_first_chunk::<8>().and_then(|(head, body)| {
            let [0..=2, 0, 0, 0, a, b, c, d] = *head else {
                return None;
            };
            body.split_at_checked(u32::from_be_bytes([a, b, c, d]) as usize)
        });
        let Some((chunk, next)) = frame else {
            return Err(Error::BadResponse("a malformed log stream".into()));
        };
        data.extend_from_slice(chunk);
        rest = next;
    }
    Ok(String::from_utf8_lossy(&data).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn ownership_needs_the_plugin_label_and_the_matching_name() {
        let l = labels(&[(PLUGIN_LABEL, "p/docker"), (NAME_LABEL, "entangle-1")]);
        assert!(is_own(Some(&l), "entangle-1", "p/docker"));
        assert!(!is_own(Some(&l), "entangle-2", "p/docker"));
        assert!(!is_own(Some(&l), "entangle-1", "other/docker"));
        assert!(!is_own(None, "entangle-1", "p/docker"));
        // Labels baked into an image, on a container the user named.
        let l = labels(&[(PLUGIN_LABEL, "p/docker"), (NAME_LABEL, "db")]);
        assert!(!is_own(Some(&l), "db", "p/docker"));
        let l = labels(&[(PLUGIN_LABEL, "p/docker")]);
        assert!(!is_own(Some(&l), "entangle-1", "p/docker"));
    }

    #[test]
    fn container_references_cannot_change_a_path() {
        for ok in ["web", "a_b.c-1", &"f".repeat(64)] {
            assert!(is_container_ref(ok), "{ok}");
        }
        for no in [
            "",
            ".",
            "..",
            "a/b",
            "a?b",
            "a%2fb",
            "a b",
            "a\r\nb",
            "-a",
            "é",
            &"f".repeat(129),
        ] {
            assert!(!is_container_ref(no), "{no:?}");
        }
        assert_eq!(encode("{\"a=/é"), "%7B%22a%3D%2F%C3%A9");
    }

    #[test]
    fn log_frames_are_joined_and_malformed_streams_refused() {
        let raw = b"\x01\0\0\0\0\0\0\x03out\x02\0\0\0\0\0\0\x04err\xff";
        assert_eq!(log_text(raw, false).unwrap(), "outerr\u{fffd}");
        assert_eq!(log_text(b"plain", true).unwrap(), "plain");
        assert_eq!(log_text(b"", false).unwrap(), "");
        for bad in [
            &b"plain text"[..],
            b"\x01\0\0\0\0\0\0\x04out",
            b"\x01\0\0",
            b"\x07\0\0\0\0\0\0\x00",
        ] {
            assert!(log_text(bad, false).is_err(), "{bad:?}");
        }
    }
}
