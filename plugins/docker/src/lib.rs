//! The Docker plugin: a small fixed set of container operations behind a
//! tier-5 capability (spec §1, "AI sysadmin").
//!
//! An agent that can open the Docker socket is root on the host. This plugin
//! holds the socket instead and offers only [`Request`]: list containers and
//! read logs, and run, start, stop and remove containers of its own from
//! images the operator listed. What a container gets from the host is fixed
//! by [`config::Config`] and [`engine::create_spec`]; a request has no field
//! for a host path, a device, a capability, a network or a privilege.

#[cfg(not(unix))]
compile_error!("the Docker plugin speaks to a Unix socket");

pub mod config;
pub mod engine;
pub mod error;
pub mod http;

use std::collections::BTreeMap;
use std::hash::{BuildHasher as _, Hasher as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{json, Value};

use config::{Config, LogScope, Mount, Network, FILE_NAME};
use engine::{is_own, Container, Engine, Owner};
use error::Error;

/// Largest request accepted.
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;

/// Most containers returned by `list`.
const MAX_LISTED: usize = 200;

/// Log lines returned when the request names no number, and the most it may
/// ask for.
const DEFAULT_TAIL: u32 = 100;
const MAX_TAIL: u32 = 2000;

/// Most log text returned; the newest part is kept.
const MAX_LOG_BYTES: usize = 256 * 1024;

/// Seconds a container gets to stop before it is killed: when the request
/// names none, and the most it may ask for.
const DEFAULT_GRACE_SECS: u32 = 10;
const MAX_GRACE_SECS: u32 = 60;

/// What an agent can ask for.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    /// Describe the operations and what the configuration allows.
    Help {},
    /// List the containers of this Docker host.
    List {
        /// Include stopped containers.
        #[serde(default = "yes")]
        all: bool,
    },
    /// Read the newest log lines of a container.
    Logs {
        /// Name or id.
        container: String,
        /// Number of lines.
        #[serde(default)]
        tail: Option<u32>,
        /// Prefix each line with its time.
        #[serde(default)]
        timestamps: bool,
    },
    /// Create and start a container from an allowed image.
    Run {
        /// Exactly as written in the allowlist.
        image: String,
        /// Arguments that replace the image's default command.
        #[serde(default)]
        command: Vec<String>,
        /// Environment variables.
        #[serde(default)]
        env: BTreeMap<String, String>,
        /// Names of configured mounts.
        #[serde(default)]
        mounts: Vec<String>,
    },
    /// Start a stopped container of this plugin.
    Start {
        /// Name or id.
        container: String,
    },
    /// Stop a container of this plugin.
    Stop {
        /// Name or id.
        container: String,
        /// Seconds before it is killed.
        #[serde(default)]
        grace_secs: Option<u32>,
    },
    /// Remove a container of this plugin, with its anonymous volumes.
    Remove {
        /// Name or id.
        container: String,
        /// Kill it first if it is running.
        #[serde(default)]
        force: bool,
    },
}

fn yes() -> bool {
    true
}

/// Who the plugin is and where its configuration lives.
#[derive(Debug, Clone)]
pub struct Context {
    /// The plugin's storage directory (`$ENTANGLE_DATA_DIR`).
    pub data_dir: PathBuf,
    /// `<publisher>/<name>`: the owner recorded on created containers. The
    /// version is left out so that an upgrade keeps them.
    pub owner: String,
}

impl Context {
    /// From the environment the host sets for a native plugin.
    pub fn from_env() -> Result<Self, Error> {
        let missing = |name: &str| Error::Config {
            path: FILE_NAME.into(),
            reason: format!("{name} is not set; the plugin must be started by Entanglement"),
        };
        let id = std::env::var("ENTANGLE_PLUGIN_ID").map_err(|_| missing("ENTANGLE_PLUGIN_ID"))?;
        Ok(Self {
            data_dir: std::env::var_os("ENTANGLE_DATA_DIR")
                .map(PathBuf::from)
                .ok_or_else(|| missing("ENTANGLE_DATA_DIR"))?,
            owner: id.split('@').next().unwrap_or_default().to_owned(),
        })
    }

    /// What the labels of created containers say. The user and the storage
    /// directory tell two installations of the same package apart.
    fn owner(&self) -> Result<Owner, Error> {
        let describe = || -> std::io::Result<String> {
            let dir = self.data_dir.canonicalize()?;
            Ok(format!("{}:{}", dir.metadata()?.uid(), dir.display()))
        };
        Ok(Owner {
            plugin: self.owner.clone(),
            installation: describe().map_err(|e| Error::Config {
                path: self.config_path(),
                reason: format!("its directory cannot be read: {e}"),
            })?,
        })
    }

    fn config_path(&self) -> PathBuf {
        self.data_dir.join(FILE_NAME)
    }
}

/// Answer one request: JSON in, JSON out. Empty input means `help`.
pub fn handle(cx: &Context, input: &[u8]) -> Result<Vec<u8>, Error> {
    if input.len() > MAX_REQUEST_BYTES {
        return Err(Error::BadRequest(format!(
            "longer than {MAX_REQUEST_BYTES} bytes"
        )));
    }
    let request = if input.trim_ascii().is_empty() {
        Request::Help {}
    } else {
        serde_json::from_slice(input).map_err(|e| Error::invalid_json(&e))?
    };
    // Read for every request, so a change applies to the next one.
    let config = Config::load(&cx.data_dir)?;
    let answer = match request {
        Request::Help {} => help(cx, &config),
        Request::List { all } => list(cx, &config, all)?,
        Request::Logs {
            container,
            tail,
            timestamps,
        } => logs(cx, &config, &container, tail, timestamps)?,
        Request::Run {
            image,
            command,
            env,
            mounts,
        } => run(cx, &config, &image, &command, &env, &mounts)?,
        Request::Start { container } => {
            let engine = Engine::connect(&config)?;
            let c = own(cx, &engine, &container)?;
            still_allowed(cx, &config, &c)?;
            let started = engine.start(&c.id, &c.name)?;
            json!({"container": c.name, "started": started})
        }
        Request::Stop {
            container,
            grace_secs,
        } => {
            let grace = grace_secs.unwrap_or(DEFAULT_GRACE_SECS);
            if grace > MAX_GRACE_SECS {
                return Err(Error::BadRequest(format!(
                    "`grace_secs` is at most {MAX_GRACE_SECS}"
                )));
            }
            let engine = Engine::connect(&config)?;
            let c = own(cx, &engine, &container)?;
            let stopped = engine.stop(&c, grace)?;
            json!({"container": c.name, "stopped": stopped})
        }
        Request::Remove { container, force } => {
            let engine = Engine::connect(&config)?;
            let c = own(cx, &engine, &container)?;
            engine.remove(&c.id, &c.name, force)?;
            json!({"container": c.name, "removed": true})
        }
    };
    Ok(answer.to_string().into_bytes())
}

fn help(cx: &Context, config: &Config) -> Value {
    json!({
        "input": "one JSON object with \"op\" and that operation's fields",
        "operations": {
            "list": {"all": "include stopped containers (default true)"},
            "logs": {
                "container": "name or id",
                "tail": format!("lines from the end (default {DEFAULT_TAIL}, at most {MAX_TAIL})"),
                "timestamps": "default false",
            },
            "run": {
                "image": "one of allowed.images, exactly as written there",
                "command": "optional list of arguments",
                "env": "optional object of variables",
                "mounts": "optional list of names from allowed.mounts",
            },
            "start": {"container": "name or id; only containers this plugin created"},
            "stop": {
                "container": "name or id; only containers this plugin created",
                "grace_secs": format!(
                    "seconds before it is killed (default {DEFAULT_GRACE_SECS}, at most \
                     {MAX_GRACE_SECS})"
                ),
            },
            "remove": {
                "container": "name or id; only containers this plugin created",
                "force": "also when running (default false)",
            },
        },
        "example": "{\"op\":\"logs\",\"container\":\"web\",\"tail\":50}",
        "allowed": {
            "images": config.images,
            "mounts": config.mounts.iter().map(|m| json!({
                "name": m.name,
                "target": m.target,
                "read_only": m.read_only,
            })).collect::<Vec<_>>(),
            "network": config.network.as_str(),
            "logs": match config.logs {
                LogScope::All => "all containers",
                LogScope::Own => "only containers this plugin created",
            },
            "max_containers": config.max_containers,
            "memory_mb": config.memory_mb,
            "cpus": config.cpus,
            "pids": config.pids,
            "user": config.user.as_deref().unwrap_or("set by the image"),
            "set_by": cx.config_path(),
        },
    })
}

fn list(cx: &Context, config: &Config, all: bool) -> Result<Value, Error> {
    let owner = cx.owner()?;
    let mut found = Engine::connect(config)?.list(all, None)?;
    let total = found.len();
    found.truncate(MAX_LISTED);
    let containers: Vec<Value> = found
        .iter()
        .map(|c| {
            json!({
                "id": c.id.get(..12).unwrap_or(&c.id),
                "name": c.name(),
                "image": c.image,
                "state": c.state,
                "status": c.status,
                "created": c.created,
                "own": is_own(c.labels.as_ref(), c.name(), &owner),
            })
        })
        .collect();
    Ok(json!({"containers": containers, "total": total}))
}

fn logs(
    cx: &Context,
    config: &Config,
    container: &str,
    tail: Option<u32>,
    timestamps: bool,
) -> Result<Value, Error> {
    let tail = tail.unwrap_or(DEFAULT_TAIL);
    if !(1..=MAX_TAIL).contains(&tail) {
        return Err(Error::BadRequest(format!(
            "`tail` must be between 1 and {MAX_TAIL}"
        )));
    }
    let engine = Engine::connect(config)?;
    let c = engine.inspect(container)?;
    if config.logs == LogScope::Own && !is_own_container(cx, &c)? {
        return Err(Error::Policy(format!(
            "logs = \"own\", and container {container:?} was not created by this plugin"
        )));
    }
    let raw = engine.logs(&c, tail, timestamps).map_err(|e| match e {
        Error::BadResponse(why) => Error::BadResponse(format!("{why}; ask for a smaller `tail`")),
        e => e,
    })?;
    let engine::LogText { mut text, error } = engine::log_text(&raw, c.config.tty)?;
    let cut = text.len().saturating_sub(MAX_LOG_BYTES);
    if cut > 0 {
        let start = (cut..=text.len())
            .find(|&i| text.is_char_boundary(i))
            .unwrap_or(text.len());
        text.drain(..start);
    }
    let mut answer = json!({
        "container": c.name,
        "state": c.state.status,
        "exit_code": c.state.exit_code,
        "logs": text,
        "truncated": cut > 0,
    });
    if let Some(error) = error {
        answer["error"] = error.into();
    }
    Ok(answer)
}

fn run(
    cx: &Context,
    config: &Config,
    image: &str,
    command: &[String],
    env: &BTreeMap<String, String>,
    mounts: &[String],
) -> Result<Value, Error> {
    check_image(cx, config, image)?;
    for (name, value) in env {
        let plain = !name.is_empty() && !name.contains(['=', '\0']) && !value.contains('\0');
        if !plain {
            // Without what follows a `=`, which is meant to be a value.
            let name = name.split('=').next().unwrap_or_default();
            return Err(Error::BadRequest(format!(
                "invalid environment variable {name:?}: a name is not empty and has no `=`, \
                 and neither name nor value has a NUL character"
            )));
        }
    }
    if command.iter().any(|a| a.contains('\0')) {
        return Err(Error::BadRequest("a NUL character in `command`".into()));
    }
    let mut chosen: Vec<&Mount> = Vec::new();
    for name in mounts {
        let refuse = |reason: String| Error::Mount {
            name: name.clone(),
            reason,
        };
        if chosen.iter().any(|m| m.name == *name) {
            return Err(refuse("named twice".into()));
        }
        let mount = config
            .mounts
            .iter()
            .find(|m| m.name == *name)
            .ok_or_else(|| {
                refuse(format!(
                    "no [[mounts]] entry of {} has this name",
                    cx.config_path().display()
                ))
            })?;
        config.check_source(mount, &cx.data_dir).map_err(refuse)?;
        chosen.push(mount);
    }

    let owner = cx.owner()?;
    let engine = Engine::connect(config)?;
    // Two requests at the same moment can both pass this check; the limit
    // is for housekeeping, not for security.
    let count = engine
        .list(true, Some(&owner))?
        .iter()
        .filter(|c| is_own(c.labels.as_ref(), c.name(), &owner))
        .count();
    if count >= config.max_containers {
        return Err(Error::TooMany {
            count,
            max: config.max_containers,
        });
    }
    let name = new_name();
    let spec = engine::create_spec(config, &owner, &name, image, command, env, &chosen);
    let (id, warnings) = engine.create(&name, &spec)?;
    if let Err(e) = engine.start(&id, &name) {
        // A container that never ran is of no use to the caller.
        if let Err(cleanup) = engine.remove(&id, &name, true) {
            eprintln!("docker: cannot remove {name} after a failed start: {cleanup}");
        }
        return Err(e);
    }
    Ok(json!({
        "container": name,
        "id": id.get(..12).unwrap_or(&id),
        "image": image,
        "warnings": warnings,
    }))
}

fn check_image(cx: &Context, config: &Config, image: &str) -> Result<(), Error> {
    if config.images.iter().any(|i| i == image) {
        return Ok(());
    }
    Err(Error::ImageNotAllowed {
        image: image.to_owned(),
        config: cx.config_path(),
    })
}

/// A name no other container has. It is not a secret; the standard library's
/// per-process random hash keys are enough.
fn new_name() -> String {
    let random = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    format!("{}{random:016x}", engine::NAME_PREFIX)
}

fn is_own_container(cx: &Context, c: &Container) -> Result<bool, Error> {
    Ok(is_own(c.config.labels.as_ref(), &c.name, &cx.owner()?))
}

/// Look up a container that this plugin created. Later calls use its id, so
/// a name that moves to another container meanwhile has no effect.
fn own(cx: &Context, engine: &Engine, container: &str) -> Result<Container, Error> {
    let c = engine.inspect(container)?;
    if is_own_container(cx, &c)? {
        Ok(c)
    } else {
        Err(Error::NotOwned(container.to_owned()))
    }
}

/// Refuse to start a container that the configuration would not allow any
/// more. Docker resolves the mount sources again at each start, so they are
/// checked again too.
fn still_allowed(cx: &Context, config: &Config, c: &Container) -> Result<(), Error> {
    check_image(cx, config, &c.config.image)?;
    let host = &c.host_config;
    if config.network == Network::None && host.network_mode != Network::None.as_str() {
        return Err(Error::Policy(format!(
            "container {:?} has network {:?}, and network = \"none\" is configured",
            c.name, host.network_mode
        )));
    }
    // Without `user` the image decides, so any user may be there.
    if let Some(user) = config.user.as_ref().filter(|u| **u != c.config.user) {
        return Err(Error::Policy(format!(
            "container {:?} has user {:?}, and user = {user:?} is configured",
            c.name, c.config.user
        )));
    }
    // This plugin always asks for limits. A 0 means that Docker cannot
    // enforce that limit on this host; a new container would not have it
    // either.
    let pids = host.pids_limit.unwrap_or(0);
    for (setting, limit, max) in [
        ("memory_mb", host.memory, config.memory_bytes()),
        ("cpus", host.nano_cpus, config.nano_cpus()),
        ("pids", pids, i64::from(config.pids)),
    ] {
        if limit < 0 || limit > max {
            return Err(Error::Policy(format!(
                "container {:?} was created with a higher `{setting}` than is configured now",
                c.name
            )));
        }
    }
    if host.binds.as_ref().is_some_and(|b| !b.is_empty()) {
        return Err(Error::Policy(format!(
            "container {:?} has a bind that this plugin did not make",
            c.name
        )));
    }
    for m in host.mounts.iter().flatten() {
        let refuse = |reason: String| Error::Mount {
            name: m.source.display().to_string(),
            reason,
        };
        let allowed = config
            .mounts
            .iter()
            .find(|a| a.source == m.source && a.target == m.target && a.read_only == m.read_only);
        let allowed = allowed.ok_or_else(|| {
            refuse(format!(
                "no [[mounts]] entry of {} matches it any more",
                cx.config_path().display()
            ))
        })?;
        config.check_source(allowed, &cx.data_dir).map_err(refuse)?;
    }
    Ok(())
}
