# docker

Lets an AI agent manage Docker containers through a small fixed set of
operations instead of the Docker socket. Whoever can use the Docker socket
without restrictions is root on the host; this plugin holds the socket and
offers only what is listed below.

* **Tier 5**, `runtime = "native"`. Capabilities: `host.docker-socket`, and
  read-only access to its own storage directory, where its configuration is.
* Speaks to the Docker Engine API directly (1.41 and later: Docker 20.10 and
  later) with bounded answers and deadlines. It does not run the `docker`
  program.

## Install and configure

```sh
entangle plugins install docker --catalog plugins   # build, sign, trust, load
$EDITOR ~/.entangle/data/plugins/<YOUR_FINGERPRINT>/docker/docker.toml
entangle agent run claude-code --entangle-tools     # the agent sees the tool `docker`
```

Loading the plugin creates the directory. The file is read for every request,
so a change needs no reload. Without the file the plugin can list containers,
but no image may run and it reads no logs of other containers. A file that
exists and cannot be read or has a mistake in it refuses every operation
(`ENTANGLE-E0250`).

```toml
# Images that may run. A request must name one exactly as it is written here.
# A tag can be moved to another image; a digest cannot.
images = ["alpine:3.20", "nginx:1.27"]

# "none" (default): loopback only. "bridge": Docker's default bridge.
network = "none"

# Whose logs may be read: only of containers this plugin created ("own", the
# default), or of "all" containers of the host. Logs can contain secrets.
logs = "own"

# uid:gid of the processes in the containers. Without it the image decides,
# and for most images that is root.
user = "1000:1000"

# Limits. These are the defaults.
max_containers = 8
memory_mb = 512
cpus = 1.0
pids = 256

# Host directories that a container may see. A request can only name one.
[[mounts]]
name = "work"
source = "/srv/agent-work"
target = "/work"
read_only = false          # default true; false requires `user` without 0
```

Another socket, such as the one of a rootless daemon, is set with
`socket = "/run/user/1000/docker.sock"`. This works with the Linux Landlock
sandbox. The bubblewrap and macOS sandboxes grant only the socket that
`/var/run/docker.sock` leads to.

Mounts do not work in the bubblewrap sandbox, which is used on Linux hosts
without Landlock: the plugin must check a source directory before Docker mounts
it, and that sandbox does not show it the directories of the host. A `run` or
`start` with a mount is refused there (`ENTANGLE-E0254`). `entangle doctor`
shows which sandbox the host has.

## Requests

The input is one JSON object; the output is JSON. Empty input means `help`.

| Request | Result |
|---|---|
| `{"op":"help"}` | The operations, and the images, mounts and limits that apply |
| `{"op":"list","all":true}` | Up to 200 containers of the host; `own` marks those of this plugin |
| `{"op":"logs","container":"web","tail":100,"timestamps":false}` | The last lines (at most 2000 lines and 256 KiB), the state and the exit code. `error` is there only when Docker could not read all of the logs, and says why |
| `{"op":"run","image":"alpine:3.20","command":["ls","/work"],"env":{"A":"1"},"mounts":["work"]}` | Creates and starts a container; returns its name |
| `{"op":"start","container":"entangle-…"}` | Starts a stopped container |
| `{"op":"stop","container":"entangle-…","grace_secs":10}` | Stops it; kills it after `grace_secs` (at most 60) |
| `{"op":"remove","container":"entangle-…","force":false}` | Removes it and its anonymous volumes |

`run` does not wait for the container to finish: read `state`, `exit_code` and
`logs` with a `logs` request. The plugin does not download images; run
`docker pull` on the host.

## What a request can never do

* Change, stop or remove a container that this plugin did not create. Created
  containers carry three labels: the plugin's publisher and name, the
  installation (the user id and the path of the plugin's storage directory), and
  the container's own name.
  All must match, so labels baked into an image do not count, and a renamed
  container is no longer changeable.
* Run an image that is not in `images`.
* Get a privileged container, added capabilities, a device, or the host's
  network, process, IPC or user namespace. A request has no field for these,
  and unknown fields are refused. Created containers have
  `no-new-privileges`, without `MKNOD`, `NET_RAW` and `SETFCAP`.
* Name a host path. `mounts` selects configured entries. Before each `run` and
  `start` the plugin checks that the source is a real directory reached
  without symbolic links, does not overlap the plugin's configuration, is not
  in `/run/user`, and does not contain the configured `socket`,
  `/var/run/docker.sock`, `/run/docker.sock`,
  `/run/containerd/containerd.sock` or `/run/podman/podman.sock`. File systems
  mounted below the source are not included.
* Publish a port.

`start` applies the present image list, mounts, network setting, `user` and
memory, CPU and process limits to an older container and refuses it if they no
longer allow it. Without `user` in the file any user is accepted. Containers
that are already running are not touched by a configuration change.

Only callers on this machine can use the plugin. The daemon refuses a task of
another node for any plugin that holds `host.docker-socket`, also when that node
is a trusted peer.

## What is not covered

* **An agent without the sandbox can open the Docker socket itself** if your user
  can: on macOS, and with `--no-sandbox` or `--allow-unix-sockets`.
  `docs/agents.md` ("Managing Docker through a plugin") shows how to give the
  daemon access to the socket without giving it to your user.
* A control socket in another place than those listed above is not recognised,
  for example one in a home directory. Do not configure a source that contains
  one.
* Two daemons with the same user id and the same storage path, such as two
  containers that share the host's Docker socket, take each other's containers
  for their own when they load the same signed package.
* A container without the installation label, or one whose plugin directory was
  moved since, does not count as the plugin's own. Remove it with `docker rm`.
* Error answers do not repeat `command` or `env`, except when Docker's own message
  quotes them (`ENTANGLE-E0256`). The daemon's log gets only the error code.
  Exported traces contain the whole text.
* Docker resolves a mount's `source` after the plugin has checked it. Someone
  who can rename the directory or one of its parents can replace it with a
  link in between, so configure sources whose parent directories the agent
  cannot write.
* `network = "bridge"` gives containers outgoing network access, including to
  services of the host that listen on the bridge address.
* `max_containers` is checked before each `run`; requests at the same moment
  can exceed it by a few.
* Disk use of a container's own file system is not limited. Its logs are (20 MB).
* The gateway's policy sees one tool, `entangle/docker`. It cannot allow `list`
  and deny `run`; leave `images` empty for that.

## Errors

| Code | Meaning |
|---|---|
| `ENTANGLE-E0250` | `docker.toml` cannot be used |
| `ENTANGLE-E0251` | The request is malformed |
| `ENTANGLE-E0252` | The image is not in `images` |
| `ENTANGLE-E0253` | The container was not created by this plugin |
| `ENTANGLE-E0254` | The mount is unknown or its source is unsafe |
| `ENTANGLE-E0255` | The Docker socket cannot be reached, or Docker did not answer in time |
| `ENTANGLE-E0256` | Docker refused the request; its message is included |
| `ENTANGLE-E0257` | Docker's answer is malformed, too large, or from a version that is too old |
| `ENTANGLE-E0258` | `max_containers` is reached |
| `ENTANGLE-E0259` | `logs`, `network`, `user` or a limit in `docker.toml` does not allow it |

## Tested with

Docker 29.10.1 (Engine API 1.57) on Linux, as root and, through the daemon's
sandbox and the MCP gateway, as an ordinary user with the `docker` group:
every operation and the refusals of foreign containers and unsafe mounts. Not
tried: `network = "bridge"`, rootless Docker, older Docker versions, Podman,
and macOS.

## Development

```sh
cd plugins/docker
cargo test      # uses a fake Docker server on a Unix socket; no daemon needed
```

* `src/lib.rs`: requests and policy
* `src/config.rs`: `docker.toml` and its checks
* `src/engine.rs`: the Docker calls and the settings of created containers
* `src/http.rs`: HTTP/1.1 over a Unix socket
* `tests/support/mod.rs`: the fake server, also used by
  `crates/entangle-cli/tests/docker_plugin.rs`
