# Running AI coding agents behind the MCP gateway

`entangle agent run <agent>` launches an AI coding agent so that every MCP
tool call goes through a per-session gateway that authenticates, applies tool
policy, and writes an audit record (spec §8.3).

```bash
entangle agent list
entangle agent run claude-code -- --model opus
entangle agent run codex --deny 'shell/*'
entangle agent run claude-code --allow 'fs/*' --allow 'git/status'
entangle agent run claude-code --trust-project-servers   # see "Project MCP servers"
```

Arguments after `--` go to the agent unchanged. The exit code of the agent
is the exit code of `entangle agent run`.

On Linux the agent process runs inside an OS sandbox (see
[The OS sandbox](#the-os-sandbox)). Over the network it reaches the gateway,
the API hosts of the agent and the hosts you allow, see
[The network of a session](#the-network-of-a-session).

## What happens

1. Every file from which your agent takes MCP servers is read (never
   written), see [Which servers a session has](#which-servers-a-session-has).
2. A gateway starts in-process on `127.0.0.1:<ephemeral port>` with a fresh
   256-bit bearer token.
3. A rewritten config is written to a private session directory
   (`$ENTANGLE_SESSIONS_DIR`, else `$XDG_RUNTIME_DIR/entangle/sessions/<id>`,
   else `~/.entangle/sessions/<id>`). Each server entry becomes
   `http://127.0.0.1:<port>/mcp/<name>`. The token is **not** written to disk;
   the config references the `ENTANGLE_SESSION_TOKEN` environment variable.
4. The agent is started with `ENTANGLE_SESSION_ID` and `ENTANGLE_SESSION_TOKEN`
   set, pointed at the session config, inside the OS sandbox (Linux). One
   line on stderr reports which sandbox layers are engaged and what is
   writable.
5. On exit the gateway stops, downstream MCP server processes are killed,
   and the session directory is deleted. (A session that was killed leaves it
   behind; `entangle agent host cleanup` removes such directories.) If the
   original config changed
   meanwhile, a warning (`ENTANGLE-E0660`) is printed, also when the agent
   could not be launched. It names the copy of the original configuration
   that was made at the start:
   `~/.entangle/agent-host/<agent>/<session>/original-mcp-config.json` (mode
   0600; it can hold credentials). It lists each settings file with its text; of
   `~/.claude.json`, only the MCP sections. The copy is deleted at
   the end of a session that left the originals unchanged, and otherwise by
   the first session after 30 days.

Ctrl-C does not end the session. Interactive agents use it to interrupt
the current turn, so the agent decides what it means and the session lasts
until the agent exits. At a terminal the agent already receives Ctrl-C (the
terminal signals its whole foreground process group), so it is not sent
again; without a terminal the SIGINT reached `entangle agent run` alone and
is passed on. SIGTERM and SIGHUP (terminal closed) are passed on to the
agent, which then has 5 s to exit; `entangle agent run` exits with the
agent's status, and an agent still running after that is killed and the
exit status is 143 (SIGTERM) or 129 (SIGHUP). All three handlers are
installed before the gateway starts, and a signal that arrives before the
agent was started (Ctrl-C included) stops the session without starting it
(exit status 130 for SIGINT). Only the agent process
itself is signalled or killed, not processes it started: it stays in the
terminal's foreground process group so that it can read the terminal, and
signalling that group would signal the CLI too.

| Agent | Binary | Session config is passed via |
|---|---|---|
| `claude-code` | `claude` | `--mcp-config <file> --strict-mcp-config`; header `Authorization: Bearer ${ENTANGLE_SESSION_TOKEN}` |
| `codex` | `codex` | `CODEX_HOME=<session>/codex-home` (the other files next to the config that was read, `$CODEX_HOME`, `~/.codex` or the directory of `--config`, are symlinked in, e.g. `auth.json`; a failed link is an error; profiles, `*.config.toml`, are copied without their servers); `bearer_token_env_var`; one `-c mcp_servers={...}` argument for the servers of other files |
| `opencode` | `opencode` | `OPENCODE_CONFIG=<file>`, and its `mcp` section again in `OPENCODE_CONFIG_CONTENT`; header `Bearer {env:ENTANGLE_SESSION_TOKEN}` (see below) |

Use `--config <path>` for a session with the servers of one file only and
`--bin <path>` to launch a specific executable.

### Which servers a session has

Without `--config`, the gateway serves the servers of every file the agent
itself reads, with the agent's own precedence. The locations were checked
against Claude Code 2.1.357, Codex 0.180.0 and OpenCode 1.19.6.

| Agent | Your files | The project's files (consent needed) |
|---|---|---|
| Claude Code | `mcpServers` in `~/.claude.json` (or `$CLAUDE_CONFIG_DIR/.claude.json`), and the same key in the project's section there | `.mcp.json` in the current directory and each parent up to the repository root |
| Codex | `/etc/codex/config.toml`, `config.toml` in `$CODEX_HOME` (default `~/.codex`) | `.codex/config.toml` in the same directories, unless your config marks the project as untrusted |
| OpenCode | see [OpenCode](#opencode) | see [OpenCode](#opencode) |

* **Disabled servers stay disabled**: `enabled = false`, Claude Code's
  `disabledMcpServers`, `disabledMcpjsonServers` (for `.mcp.json` only) and
  `deniedMcpServers`. As in Claude Code, an entry that is left out for such a
  reason does not hide a server of the same name in a file of lower
  precedence.
* **Claude Code's `allowedMcpServers` is applied** by name, command and URL,
  from your, the project's and the administrator's settings (only the latter
  with `allowManagedMcpServersOnly`). Claude Code applies its lists a second
  time, to the address that a server has in a session
  (`http://127.0.0.1:<port>/mcp/<name>`). When it would block a server there,
  a note names it; `{"serverUrl": "http://127.0.0.1:*/*"}` in
  `allowedMcpServers` lets the gateway pass. With `--config`, Entanglement does
  not read these settings.
* **Tool restrictions and timeouts are kept.** Codex's `enabled_tools`,
  `disabled_tools`, approval modes and timeouts and Claude Code's `timeout`
  are copied to the session config. The gateway applies the tool lists as
  well (`ENTANGLE-E0661`), and it waits as long as the configured timeout of
  a tool call. A `cwd` is used when the server is started.
* **Every server that is left out is named** in a `note:` line with the
  reason: a disabled server, one without a command or URL, a `.mcp.json` above
  the repository, a file of an untrusted project.
* **A Codex server that a project file starts with a command gets another
  name** in the session, `<name>-project`. Codex merges that file over the
  session config and refuses an entry with both a command and a URL, so the
  original entry is turned off and the gateway's is added next to it. The
  same happens to a remote server with an `http_headers_helper` there, which
  Codex would otherwise run itself.
  `--allow` and `--deny` patterns with either name apply to it.
* **Files are read up to 64 MiB** and must be regular files (or links to one);
  the file of `--config` may be a pipe (`--config <(command)`, `/dev/stdin`).
  Anything else stops the session, except for a file above the project, which is
  only noted. See [below](#user-level-mcp-servers-need-consent-when-they-change)
  for a pipe in a directory that agents can write.
* **A linked git work tree** uses the servers that Claude Code keeps for its
  main repository, when the repository's `.git/worktrees` knows the work tree.

These servers do not go through the gateway:

* The MCP servers of Claude Code plugins and claude.ai connectors. They are
  turned off in a session (`--strict-mcp-config`), and a note names them.
* The MCP servers of **Codex plugins** and those in OpenCode's
  `/etc/opencode/opencode.json(c)`. The session cannot change them, so the
  agent starts them itself, without policy and audit. A note names them.
* A server that logs in with OAuth: the gateway serves it but does not log
  in, so the server may refuse the requests. A note says so. A token in a
  header or an environment variable works, and so does a command that prints
  the headers ([Headers from a command](#headers-from-a-command)).

With `--config`, the servers of the other files are turned off, and a warning
or note names those that Codex and OpenCode would have merged.

### Project MCP servers need consent

A project's config file ships with whatever repository you are in. In a
session the agent only sees gateway URLs, and it is the gateway that starts
the servers' commands and connects to the remote ones. So `entangle agent
run` first lists every stdio server that the project's files declare (name,
command, arguments, directory, and the *names* of its environment
variables, never their values) and every remote HTTP server, with or
without headers (name, URL without query or credentials, header *names*, the
command that prints its headers, with its directory, and the names of the
variables of your environment whose values the server gets in its URL or
headers). A URL whose host or path contains a reference such as
`${API_BASE_URL}` is shown as written, because the value decides where the
server is. Then it:

* starts the session if `--trust-project-servers` was given;
* otherwise, when stdin is a terminal, asks `Start these servers? [y/N]`
  (default No);
* otherwise refuses with an error naming `--trust-project-servers`.

A file named with `--config` is your own choice and is not prompted for
here; it is covered by the next section.

### User-level MCP servers need consent when they change

The sandboxed agent can write its own config (`~/.claude.json`,
`~/.codex/config.toml`): it keeps its state there. A stdio server it adds
there would be started by the gateway of your *next* session, outside the
sandbox. So `entangle agent run` keeps a record of the user-level servers you
have approved — one SHA-256 digest per server over its command, arguments,
directory and environment (values included) or its URL, header names and
headers helper, and its tool restrictions, per
agent and config file (for `~/.claude.json`, also per project section) — in
`~/.entangle/agent-host/approved-servers.json`, which the agent cannot reach.
`${VAR}` and `{env:VAR}` count as written, not with their value. The record
belongs to the path of the file: a symbolic link in its place does not start a
new record. A file `/dev/fd/N`, as `--config <(command)` gives, is recorded
under that name.
At session start, for each file that is not a project file:

* the first session of an agent lists the servers once (name and command or
  URL, and the headers helper) and records them. Later, a server in a file or
  project section that has no record yet counts as new, also in a file that you
  name with `--config` for the first time;
* afterwards an unchanged set (or one with servers or tools removed) starts
  without a prompt;
* a server that gets back a tool which its `enabled_tools` or
  `disabled_tools` withheld, and one that your configuration turned off in an
  earlier session, need consent like a changed one. The agent can write those
  settings too. This also applies when you made the change yourself, for
  example in Claude Code's `/mcp`. A server that your own or the
  administrator's `deniedMcpServers` or `allowedMcpServers` leaves out counts
  as turned off in every project. If the `allowedMcpServers` of one project
  adds it there, that project asks again after each session in a project
  where it is left out;
* a server that is new or whose definition changed is listed in full (as for
  project servers) and needs `--trust-new-servers` or a `y` at the terminal
  prompt; without a terminal the session is refused with `ENTANGLE-E0684`.
  Approving records the new set; refusing records nothing.

At the end of a session, if a file that decides what the agent does by itself
changed, the `ENTANGLE-E0660` warning names it and what changed: for settings the
top-level parts (MCP servers, hooks/notify, permissions and commands, other keys),
for other files that they are new, changed or deleted, and for all whether the
file or its directory has become a symbolic link. New files count as well. These
files are compared, in your directories and in those of the project:

| Agent | Files |
|---|---|
| Claude Code | `~/.claude.json` (servers, trusted projects, allowed tools), `.mcp.json`, `settings.json` and `settings.local.json`, the texts in `agents`, `commands` and `skills`, and the manifest, hooks and servers of installed plugins |
| Codex | `config.toml` and the profiles `*.config.toml` in `$CODEX_HOME`, `hooks.json`, `agents/*.toml`, `rules/*.rules` |
| OpenCode | every config of the list in [OpenCode](#opencode), the code in `plugin` and `tool`, the texts in `agent`, `command` and `mode` |

The lists for Codex and OpenCode were not checked against a running session. With
`$CLAUDE_CONFIG_DIR`, `~/.claude` is compared too, because a session can write it.

**Servers, hooks, `notify` commands, helpers and permissions that an agent writes
into these files apply when you later start that agent directly**, outside any
sandbox and without the gateway; review them when the warning names them. The
warning also appears when you changed a setting yourself in the session. Not
compared: the scripts and programs that such a file names, the other code of
plugins and skills, what a program that the agent left running writes after the
end of the session, and files that make other programs run something, such as git
hooks in the project.

**Symbolic links.** An agent can replace files in the directories it may write
by symbolic links, so links there are not followed on trust:

* A path that a session would grant (a `PATH` entry, the agent's state
  directory, `$TMPDIR`, a certificate file, your git settings) is left out, with a
  warning (`$TMPDIR` without one), when it leads through a link in a directory that
  an agent can write: the project, the temporary directories, a `--sandbox-write`
  directory, the state directories of all supported agents, and every
  directory that a sandboxed session could write before.
  `--sandbox-read` and `--sandbox-write` refuse such a path (`ENTANGLE-E0682`);
  give them the directory the link leads to.
* Those directories are recorded in `~/.entangle/agent-host/writable-dirs.json`
  when a session starts. Version managers such as nvm and mise keep links
  (`current`) in their directories: after a session with `--sandbox-write ~/.nvm`
  a `PATH` entry behind such a link is left out until you name it with
  `--sandbox-read`. To trust the links in a directory again, look at them and
  remove the directory from the file. A file that cannot be read stops the session
  (`ENTANGLE-E0681`). Sessions without the filesystem sandbox (`--no-sandbox`, macOS
  without `--require-sandbox`, no Landlock) could write everywhere, which the record
  does not show.
* An agent's executable is refused (`ENTANGLE-E0682`) when such a link leads to it
  from outside of the directory that has the link, because the directory of the
  executable is readable in the session. Links inside a project, as in
  `node_modules/.bin`, are fine.
* The session config takes over the settings of Codex's `config.toml`, of a file
  named with `--config`, and of `$OPENCODE_CONFIG`. If that file is such a link,
  the file it leads to is recorded in
  `~/.entangle/agent-host/config-files.json`; another target needs your consent
  like a new server (`ENTANGLE-E0684`, `--trust-new-servers`). The first session
  accepts a link that is there already, for example into your dotfiles, except
  one to a place where credentials are kept.
* A `--config` path that leads to a pipe, a device or anything else that is not
  a regular file is refused (`ENTANGLE-E0684`), also with `--no-sandbox` or
  `--trust-new-servers`, when it lies in a directory that an agent can write or
  leads through a link there. This includes the temporary directories, so a named
  pipe in `/tmp` cannot be used. `/dev/fd/N` (`--config <(command)`),
  `/dev/stdin` and `/dev/null` are accepted. Where the check found a regular
  file, the session reads nothing else.
* A Codex profile (`<name>.config.toml`) that is a symbolic link is not
  available in a session; a note names it.

**What the record does not cover.** It covers the definition of a server, not
the program: a script or package that the command names can change without a
prompt. This goes for a headers helper too, and for a relative path in it.
When that program is in a directory the agent can write (the project,
`~/.claude`, a package cache you granted), the agent can change what is
started outside the sandbox: in every later session, and in the running one too,
because the gateway starts a stdio server at its first request and again after it
ended, and runs a headers helper again when the server refuses its headers. Keep
the programs of your MCP servers outside such directories.

**The agent's executable.** `entangle agent run` records the SHA-256 of the
file it starts in `~/.entangle/agent-host/agent-binaries.json` and prints a
`note:` when it changed since the last session or is started from another
path. The session starts all the same, because agents update themselves. Only
that one file is compared: for an agent installed with npm it can be a small
script that starts the real program.

Note: the spec's example sets `CLAUDE_CONFIG_DIR` for the session. The
adapter uses `--mcp-config` instead, because `CLAUDE_CONFIG_DIR` would also
hide the user's login.

### OpenCode

OpenCode's MCP servers are `mcp.<name>` entries: `{"type": "local",
"command": ["bin", "arg"], "environment": {...}}` or `{"type": "remote",
"url": "...", "headers": {...}}`, each with an optional `"enabled"`;
`{env:VAR}` in a value is replaced by the variable. JSONC (comments,
trailing commas) is accepted, and so is the form with the servers in
`mcp.servers` and `disabled` in place of `enabled`.

OpenCode **deep-merges** every config file it finds instead of using one of
them. The gateway serves the merged result. Lowest precedence first:

1. `config.json`, `opencode.json` and `opencode.jsonc` in
   `$XDG_CONFIG_HOME/opencode` (default `~/.config/opencode`);
2. `$OPENCODE_CONFIG`;
3. the project's `opencode.json(c)`, from the repository root to the current
   directory (needs consent);
4. the project's `.opencode/opencode.json(c)`, from the current directory to
   the repository root (needs consent);
5. `~/.opencode/opencode.json(c)`;
6. `opencode.json(c)` in `$OPENCODE_CONFIG_DIR`;
7. `$OPENCODE_CONFIG_CONTENT`.

A server to which any project file contributes counts as the project's.
`OPENCODE_DISABLE_PROJECT_CONFIG=1` leaves out 3 and 4, as in OpenCode.

Because of the merge, the session config cannot simply leave the user's
servers out. For every server name in any of these files it carries an entry
with the **same name**, which overrides the user's entry:

```json
"<name>": {"type": "remote", "url": "http://127.0.0.1:<port>/mcp/<name>",
           "headers": {"Authorization": "Bearer {env:ENTANGLE_SESSION_TOKEN}"},
           "enabled": true}
```

With `type: "remote"` OpenCode connects to `url`. Fields the override does
not set survive the merge (a local entry's `command` and `environment`, a
remote entry's other `headers`); OpenCode does not use `command` or
`environment` for a remote server, and extra headers only reach the
gateway. `enabled` is `true` only for servers the gateway runs. A server
that you disabled, or one that is not in the file named with `--config`, gets
`"enabled": false`; `entangle agent run` prints a note or a warning that names
the file. A config file that exists but cannot be parsed stops the session
(`ENTANGLE-E0600`), so no server can stay outside the gateway unnoticed.

The overrides are passed twice: in the file `OPENCODE_CONFIG` names (with the
content of your own such file) and in `OPENCODE_CONFIG_CONTENT` (with the
content of your own variable). Only the second one is merged after the
project's files. An OpenCode that does not know that variable would let a
project entry that itself sets `type`, `command` and `"enabled": true` win
over the override.

## The OS sandbox

On Linux, `entangle agent run` confines the agent process (and everything it
starts: shells, compilers, test runs, MCP servers it launches itself) before
it executes. The status is printed at session start and by `entangle doctor`
("agent sandbox"):

```
sandbox: Landlock ABI 7 filesystem allowlist + user/net namespace + seccomp socket filter + no_new_privs; chmod, chown, timestamps and extended attributes NOT restricted by Landlock; network limited to the gateway and the allowed hosts; writable: /home/you/project, /tmp, /var/tmp, /home/you/.claude, /home/you/.claude.json
note: the sandbox is not a containment boundary. ...
network: the gateway and api.anthropic.com:443, claude.ai:443, platform.claude.com:443. --allow-host <host[:port]> adds a host ...
```

**Read this first: the sandbox is defence in depth, not a containment
boundary.** It restricts which files the agent can open, which hosts it can
reach and which sockets it can create. Programs that you run later can still use
what the agent wrote, and the agent has the environment variables it inherits:
see [What the sandbox does not contain](#what-the-sandbox-does-not-contain).
Run an agent you do not trust on a machine or account you do not mind it
controlling.

**Untested with real agent sessions.** The allowlist was exercised with test
programs and with `claude --version`; no full Claude Code, Codex or OpenCode
session has been run under it. Claude Code in particular rewrites
`~/.claude.json` through a temporary file in the home directory, which the
allowlist does not permit, so saving its settings may fail. When a sandboxed
agent exits with a non-zero status, `entangle agent run` prints a hint naming
`--sandbox-write <path>` and `--no-sandbox`.

What is enforced:

* **Filesystem allowlist (Landlock).** The agent can read, write and
  execute in:
  - the **project directory**: the git work tree that contains the current
    directory, else the current directory. `/`, the home directory or a
    directory above it is never taken as the project because of a `.git`
    there. A session is refused (`ENTANGLE-E0683`), before anything is
    started, when the project directory is `/`, is or contains the home
    directory or Entanglement's state directory, or is, contains or lies in
    a place where credentials are kept: `~/.entangle`, `~/.ssh`, `~/.gnupg`,
    `~/.aws`, `~/.azure`, `~/.kube`, `~/.docker`, `~/.netrc`, `~/.config/gh`,
    `~/.config/gcloud`, browser profiles and others (the list is
    `CREDENTIAL_PATHS` in `crates/entangle-cli/src/cmd/agent_sandbox.rs`; a
    place outside that list is not recognised). Symbolic links are resolved
    first. `cd` into a project somewhere else, or pass `--no-sandbox`. For a
    linked git work tree,
    the main repository's git directory is writable too (git keeps the work
    tree's objects and refs there), but only when the layout is the one
    `git worktree add` creates (the work tree's metadata points back to its
    `.git` file and lies under `<common>/worktrees/`, and the common
    directory holds `HEAD`, `objects/` and `refs/`) and the directory is not
    the home directory, `/` or one of the credential places above: the `.git` file is a project
    file an earlier agent could have rewritten;
  - the temporary directories `/tmp`, `/var/tmp` and `$TMPDIR`, and
    `/dev/shm`;
  - the agent's own state: `~/.claude` and `~/.claude.json`, and
    `$CLAUDE_CONFIG_DIR` (claude-code); `$CODEX_HOME` (default `~/.codex`)
    and the session directory, which holds its `CODEX_HOME`
    (codex); `~/.local/share/opencode`, `~/.cache/opencode` and
    `~/.local/state/opencode` (opencode — these three are OpenCode's
    documented defaults and were not checked against a live OpenCode);
  - anything you add with `--sandbox-write <path>` (repeatable).

  It can read and execute, but not write: the system directories (`/usr`,
  `/bin`, `/sbin`, `/lib*`, `/etc`, `/opt`, `/nix`, `/gnu`, `/snap`,
  `/run/current-system`, `/home/linuxbrew/.linuxbrew`, `/proc`,
  `/sys` without `/sys/fs`), the files for name resolution under `/run`,
  `/dev/zero`, `/dev/full`, `/dev/random` and `/dev/urandom` (`/dev/null` can
  also be written), every directory on your `PATH`, the directories the agent is
  installed in (the directory of its executable; for an npm-installed agent
  its package directory and the `bin` next to it; for a `<root>/bin/`
  executable also `<root>/lib` and `<root>/libexec`), `~/.gitconfig` and
  the `config`, `ignore` and `attributes` files in `~/.config/git`, the session config directory, OpenCode's config directories
  (`~/.config/opencode`, `~/.opencode`, `$OPENCODE_CONFIG_DIR`), and anything you add with `--sandbox-read <path>` (repeatable).
  The terminal devices (`/dev/tty`, `/dev/ptmx`, `/dev/pts`) are usable.
  A certificate file that the environment names (`SSL_CERT_FILE`,
  `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`,
  `GIT_SSL_CAINFO` and others, the list is `VARIABLES` in
  `crates/entangle-cli/src/cmd/agent_ca.rs`) is readable as well, if it holds PEM
  certificates and no private key and is not in one of the credential places. A
  directory (`SSL_CERT_DIR`) is not; a warning names what is left out.
  An implicit grant (a `PATH` entry, the agent's install tree, the agent's
  own state when `CODEX_HOME` or `CLAUDE_CONFIG_DIR` moves it) that is or
  contains `/`, the home directory or one of the credential places above is
  skipped with a warning; naming such a path with
  `--sandbox-read`/`--sandbox-write` is allowed but warned about. Home is
  compared after resolving symbolic links.

  **No other file can be opened**, for reading or writing: the rest of your
  home directory (`~/.ssh`, `~/.aws`, browser profiles, other projects).
  (Opening files is all this covers; see the next section for what is still
  reachable.) A tool the agent runs that needs more — a toolchain under
  `~/.cargo` or `~/.rustup`, a package cache such as `~/.npm` or
  `~/.cache/pip`, your SSH keys for `git push` — fails with "Permission
  denied" until you name the path with `--sandbox-read` or
  `--sandbox-write`. A named path must exist (`ENTANGLE-E0682`).
  On Landlock ABI 6 and later the agent also cannot signal processes outside
  the sandbox or connect to their abstract Unix sockets.
* **`no_new_privs`, no capabilities.** Setuid programs gain nothing, so
  `sudo` does not work inside a session; an agent started by root holds no
  capabilities.
* **Network namespace.** See [The network of a
  session](#the-network-of-a-session).
* **Syscall filter (seccomp).** The agent cannot create Unix sockets, except
  connected pairs (`socketpair`), so it cannot connect to D-Bus, Docker, the
  ssh-agent, tmux, X11, Wayland or the Entanglement daemon.
  `--allow-unix-sockets` opens those that have a path. Sockets can be created for
  IPv4, IPv6 and netlink with protocol `NETLINK_ROUTE` (name resolution,
  `ip`); raw and packet sockets, other netlink protocols (audit, uevent,
  netfilter, sock_diag, generic) and every other family (Bluetooth, CAN,
  `AF_ALG`, …) are refused. The `TIOCSTI` and `TIOCLINUX` terminal ioctls
  are refused, so the agent cannot push keystrokes into your shell through
  the terminal it shares with you. `io_uring` is
  refused (it can create sockets unfiltered) and so is creating or joining
  namespaces, so tools that build their own sandbox from user namespaces
  (bubblewrap, Chromium's sandbox, rootless containers) do not work inside a
  session. A process can change its own resource limits (`ulimit`), but not those
  of another one (`prlimit --pid`). In a session with a control group the same holds
  for its priority, scheduling and processor affinity, see [Limits of a
  session](#limits-of-a-session).
* **Resource limits.** Core dumps are disabled. `--sandbox-max-memory-mb`
  (address space; off by default because JavaScript runtimes reserve very
  large virtual regions), `--sandbox-max-open-files`, `--sandbox-max-cpu-secs`
  and `--sandbox-max-processes` are optional. See [Limits of a
  session](#limits-of-a-session).
* **No control groups.** `/sys/fs`, with the control groups in it, cannot be
  read, and a path that is, contains or lies in a cgroup file system (`/`, `/sys`)
  is refused by `--sandbox-read` and `--sandbox-write` (`ENTANGLE-E0682`): the agent
  could lift its limits there. A session is refused with the same code when a
  cgroup file system is mounted below a directory that every agent gets, such as
  `/tmp`, or when the list of mounts cannot be read. A `PATH` entry of that kind is
  skipped with a warning. A program that looks there for its share of the machine
  (Go, Node.js and Rust do) sees the whole machine instead.

### What the sandbox does not contain

Stated plainly:

* **With `--allow-unix-sockets` the agent can act outside the sandbox.**
  Landlock does not mediate `connect()` to a Unix socket that has a path, so
  anything your user can connect to is then reachable, for example: the D-Bus
  session bus (`systemd-run --user` starts an unconfined process, the Secret
  Service hands out stored passwords), tmux and screen sockets (send keys to
  another shell), the Docker socket (root on the host), the ssh-agent socket
  (signs with your keys). All of these lead around the list of hosts too.

  The Entanglement daemon requires a token on every connection before it
  dispatches any method. It writes a fresh random token at each start to
  `~/.entangle/sock.token` (mode `0600`, next to the socket); the CLI and the
  gateway's built-in `entangle` server read it, the sandboxed agent cannot
  (`~/.entangle` is never on its allowlist; tested by
  `sandboxed_agent_cannot_read_the_daemon_token`). Connections without the
  token are refused (`-32001 unauthorized`) and do not use up the places of
  connections that have it. This holds only while the token stays out of the
  allowlist: do not start a daemon with `--socket` in a directory the agent can
  read (the project, `/tmp`), and do not pass `--sandbox-read ~/.entangle`. An
  agent that escapes through one of the sockets above can read the token like
  any other file of yours.
* **Secrets in environment variables reach the agent.** The agent inherits
  your environment: `SSH_AUTH_SOCK`, `DBUS_SESSION_BUS_ADDRESS`, `AWS_*`,
  `GH_TOKEN`, `GITHUB_TOKEN`, API keys. Unset what it should not have before
  starting the session.
* **An agent that reaches the daemon's socket can hold up your commands.** It
  gets no request served without the token, but while it opens connections
  without pause, `entangle` commands can fail ([operations.md](operations.md) §3).
* **What Landlock never restricts:** changing permissions, owner,
  timestamps and extended attributes of files the agent can reach. Below
  ABI 3 it also does not restrict truncation (a readable file can be
  emptied), below ABI 5 device ioctls, below ABI 6 signals to your other
  processes and abstract Unix sockets; ABI 1 refuses renaming or linking
  files across directories altogether. The status line names the gaps of
  the running ABI, and below ABI 3 the sandbox counts as degraded.
* **Hooks an agent writes into its own config.** The agent's state
  directories are writable (below). Hooks, `notify` commands, permissions and
  MCP servers it adds there apply when you later start that agent *directly*,
  outside any sandbox. `entangle agent run` asks before using new or
  changed user-level MCP servers, and reports at the end of a session which parts
  of the configuration changed (see [User-level MCP servers need
  consent](#user-level-mcp-servers-need-consent-when-they-change)).
* **An allowed host can carry data out.** The proxy checks names and
  addresses, not what is sent: an agent can upload to its API host with another
  key. The proxy does not look into TLS, so a server behind a shared address can
  be asked for another name than the one that was checked.
* The agent's own state directories are writable, including the files that
  hold its credentials.
* **MCP servers run without a sandbox.** The gateway starts each stdio server
  as you, with your environment and full file access. A tool call that the
  policy allows can do whatever the server can do: a file server with your
  home directory as its root gives the agent your home directory. The agent
  can also change files that a server later runs, in the same session or a
  later one (see [User-level MCP servers
  need consent](#user-level-mcp-servers-need-consent-when-they-change)).
* macOS: no sandbox is engaged unless you pass `--require-sandbox` (see
  [below](#macos)). Otherwise, and on other platforms, only the proxy variables
  are set, which a program can ignore; the session start says so.

Flags:

| Flag | Effect |
|---|---|
| `--no-sandbox` | Start the agent without the sandbox, with the whole network. A warning is printed. Tool calls still go through the gateway. |
| `--require-sandbox` | Refuse to start (`ENTANGLE-E0680`) unless every layer is engaged — a Landlock allowlist at ABI 3 or later, the seccomp filter, `no_new_privs`, and a network namespace unless you passed `--net open` — instead of starting with a warning. It does not close the gaps listed above. On macOS it starts the agent under a Seatbelt profile, which an agent can go around, see [below](#macos). |
| `--allow-host <host[:port]>` | Let the agent reach this host too (repeatable). |
| `--net open` | The agent has the network of this machine, without a proxy. |
| `--allow-unix-sockets` | The agent can connect to Unix sockets that have a path. |
| `--sandbox-read <path>` / `--sandbox-write <path>` | Extend the allowlist (repeatable). |
| `--sandbox-max-memory-mb <n>` / `--sandbox-max-open-files <n>` | Optional rlimits, for each process. |
| `--sandbox-max-cpu-secs <n>` / `--sandbox-max-processes <n>` / `--sandbox-cgroup` | See [Limits of a session](#limits-of-a-session). |

### Limits of a session

All of these are off by default. An option wins over its key in your own
`~/.entangle/config.toml`. A file that cannot be read, or has a section or a key
that is not known, stops the session.

| Option | Key in `[agent]` | Limit |
|---|---|---|
| `--sandbox-max-cpu-secs <n>` | `max_cpu_time_secs` | CPU time in seconds, 1 to 31536000 |
| `--sandbox-max-processes <n>` | `max_processes` | processes and threads, 1 to 65536 |
| `--sandbox-max-memory-mb <n>` | | memory in MiB |
| `--sandbox-cgroup` | `cgroup = true` | none of its own; the three above hold for the whole session |

Without `--sandbox-cgroup` CPU time and memory are limited for each process: a
child starts again at zero, so an agent that starts many short commands can go
on for ever. The number of processes is limited only in a session with a network
namespace (not with `--net open`), started by a user other than root, on Linux
5.14 or later.

With `--sandbox-cgroup` the agent and everything it starts are in one control
group:

* their CPU time is added up. When it is used up the session ends with
  `ENTANGLE-E0993` and exit status 137;
* their memory is added up. At the limit the kernel ends one of the processes, not
  the session; the end of the session says how many it ended;
* every process ends with the session, also one that the agent left running in
  the background.

A separate process of `entangle` counts the CPU time and ends the group; the kernel
enforces the other two limits by itself. That process does not depend on the
terminal: suspended output, a stopped `entangle` (Ctrl-Z) or a closed terminal does
not stop the count. The group also ends if `entangle` itself is ended or killed.
If `entangle` is suspended in the moment in which the agent starts, programs that
the agent leaves in the background go on until `entangle` is continued or ends.

So that this process runs in time, an agent in a session with a control group can
change priority, scheduling and processor affinity only for itself, by the process
id 0 (`nice`, `taskset <mask> <command>`). A program that names a process id or a
thread id gets `EPERM`, also for its own one (`renice -p`, `taskset -p`,
`pthread_setaffinity_np`).

On a kernel with Landlock below ABI 6 (before Linux 6.12) nothing keeps the agent
from stopping or ending that process. The CPU time then holds only for each process,
and what runs in the background can go on after the session. A warning at the start
says so.

MCP servers are started by the gateway, outside the group, and are not counted.
Neither is a process that somebody else starts for the agent, which needs
`--allow-unix-sockets`: the Docker daemon, or `systemd-run --user`.

On a kernel without Landlock nothing limits the agent's access to files. It runs as
the user that owns the control group, so it can lift these limits and leave the
group. A warning at the start says so.

The control group has to come from systemd (254 or later), in a unit that
delegates one and runs the command in a group below it. For example (not tried
with a real agent yet):

```bash
systemd-run --user --pty --same-dir \
  -p Delegate="pids memory" -p DelegateSubgroup=cli \
  -E PATH="$PATH" -E TERM="$TERM" \
  entangle agent run claude-code --sandbox-cgroup --sandbox-max-cpu-secs 36000
```

The unit does not get the variables of your shell: name each one that the agent
needs with `-E`, such as its API key. `systemd-run --scope` does not work, because a
scope has no `DelegateSubgroup=`.

What cannot be enforced is named in a warning when the session starts, and
`--require-sandbox` refuses to start (`ENTANGLE-E0680`). With `--no-sandbox` none of
these options has an effect. They are for Linux only.

<a id="macos"></a>**macOS.** With `--require-sandbox` the agent runs under
`sandbox-exec`. The profile denies writing outside the writable directories,
reading the rest of your home directory, and the network except the proxy and
the gateway (`--net open` and `--allow-unix-sockets` work as on Linux). It does
not limit signals to other processes, Mach services (your keychain is one) or
reading outside your home directory, and the agent cannot start servers of its
own on this machine. **The agent can go around the limits on files and hosts**: a
program that a system service starts for it is not in the sandbox. The profile
refuses the known ways to ask for that (LaunchServices, Apple events, launchd
jobs), so `open` does not work in a session. That list cannot be complete, and it
was not tried on a Mac. `--require-sandbox` accepts this profile all the same,
because macOS has nothing stricter; the status line names it. It is not the
default because it was not tried with real agents yet. macOS does not start one `sandbox-exec` inside another, so an agent
that runs commands in a Seatbelt sandbox of its own needs that switched off in
its settings.

**Degraded mode.** On a kernel without Landlock (older than 5.13, or
Landlock not enabled at boot) there is no filesystem allowlist. The agent
is still started, with `no_new_privs`, the capability drop, the network
limit, the socket filter and the rlimits, and a warning says that its filesystem access is
not confined and why; `--require-sandbox` turns that into a refusal (as it
does for Landlock below ABI 3, a host without seccomp and one without network
namespaces, see [below](#hosts-without-network-namespaces)). Landlock below
ABI 6 (no signal scoping) or below ABI 3, or a host without seccomp, is
reported as "reduced isolation". `entangle doctor` shows the same status
without starting anything. (In debug builds only,
`ENTANGLE_AGENT_SANDBOX_PROBE=no-landlock` or `=no-netns` makes a session or
`doctor` behave as on a host without Landlock or without network namespaces, to
try the degraded paths; release builds ignore it.)

A failure to build the sandbox (`ENTANGLE-E0681`) stops the session before
the agent starts: the agent never runs half-confined.

## The network of a session

On Linux the agent runs in a network namespace of its own. Outside connections
go through a proxy that `entangle agent run` runs outside the sandbox. It lets the
agent reach

* the gateway, at the address in the session's configuration;
* the API hosts of the agent:

  | Agent | Hosts (port 443) |
  |---|---|
  | `claude-code` | `api.anthropic.com`, `claude.ai`, `platform.claude.com` |
  | `codex` | `api.openai.com`, `auth.openai.com`, `chatgpt.com` |
  | `opencode` | `opencode.ai`, `models.dev`, `api.anthropic.com`, `api.openai.com` |

  Telemetry and update servers are not in the list, nor is
  `mcp-proxy.anthropic.com`, whose connectors would not go through the gateway.
  The lists for Codex and OpenCode were not checked against a running session;
* the hosts you allow: `--allow-host <host[:port]>` for one session, or for all
  of them

  ```bash
  entangle config set agent.allow_hosts registry.npmjs.org:443,github.com:443
  ```

  Only your own `~/.entangle/config.toml` is read, never a file of the project.
  Without a port every port is allowed. `*.example.com` stands for the
  subdomains, not for the name itself. `localhost`, loopback, link-local and
  metadata addresses are refused (`ENTANGLE-E0674`), and so is `*`: use
  `--net open`. A private address, or a name that has one, is allowed when you
  write it out, but not through a `*.` entry.

Everything else is refused with `ENTANGLE-E0676` before the name is looked up.
The refused destinations are shown when the session ends:

```
network: 2 destinations were refused in this session
  registry.npmjs.org:443  (4 times)  allow with: --allow-host registry.npmjs.org:443
  127.0.0.1:5432  (1 time)  a loopback address
```

The agent finds the proxy in `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (and
their lower-case forms). It accepts HTTP `CONNECT`, plain HTTP requests and
SOCKS5. A program that does not use these variables has no network.

**If you use a proxy yourself** (`https_proxy`, `all_proxy` or `http_proxy`, the
first that is set; lower case first), allowed destinations go through it, except
those in your `no_proxy`. Its password is not passed to the agent. Names are
checked here, and that proxy chooses their addresses. Only `http://` proxies are
supported; with another one the session is refused with `ENTANGLE-E0675` unless
you pass `--net open`.

**What does not work in this mode:**

* Services on this machine: a database, a local model server, a browser that
  opens a page of a server started by the agent. The agent can start servers
  and connect to them itself.
* Sign-in in a browser that sends the result to a local address. Sign in before
  the session.
* UDP to the outside, so also DNS queries of a program itself.
* `git` over ssh: it needs `--net open`, and with keys in the ssh-agent also
  `--allow-unix-sockets`. `git` over https works when its host is allowed.
* Programs that talk to each other over a Unix socket with a path, for example
  gpg-agent for signed commits, or Python 3.14 `multiprocessing` with its default
  start method. `--allow-unix-sockets` opens these sockets.

`--net open` gives the agent the network of this machine. Unix sockets stay
closed.

### Hosts without network namespaces

Ubuntu 23.10 and later do not let programs create user namespaces, unless
AppArmor allows it for them. Without a namespace, Landlock (ABI 4 or later)
limits the port numbers the agent can connect to, and the session starts with a
warning that names what is not enforced: the rules name ports, not hosts, so a
server anywhere that listens on the port number of the proxy or the gateway is
reachable directly; a program can still listen on a random port of all
interfaces; and servers that the agent starts cannot listen on a chosen port. On
an older kernel nothing keeps a program that ignores the proxy variables from
the network. `--require-sandbox` refuses to start on such hosts. See
[operations.md](operations.md#12-native-tier-45-plugins-and-the-os-sandbox) for an
AppArmor profile. For agents write the same profile with `entangle` and
`/usr/local/bin/entangle` in place of `entangled` and `/usr/local/bin/entangled`;
with it `--require-sandbox` starts on Ubuntu 24.04.

## Entanglement plugins as tools (`--entangle-tools`)

Off by default. With `entangle agent run <agent> --entangle-tools` the
session gets one more MCP server, named `entangle`, that the gateway
implements itself: its tools are the plugins loaded in the local daemon.

* `tools/list` returns one tool per loaded plugin. The tool name is the
  plugin's name (characters outside `[A-Za-z0-9_-]` become `_`, at most 64
  characters; a second plugin with the same name gets `_2`, in plugin-id
  order). Names are fixed for the session: a plugin loaded later gets a
  name never used before in the session, and a name never moves to another
  plugin, so an `--allow entangle/<tool>` pattern keeps meaning the plugin
  it meant (the name of an unloaded plugin stays reserved). The description
  carries the full plugin id and its tier. Plugin
  manifests declare no input schema, so every tool has the same generic
  one: `input` (UTF-8 text) or `input_base64` (binary), both optional.
* `tools/call` runs the plugin through the daemon's `plugins/invoke` RPC on
  this machine and returns its output: as text when it is UTF-8, otherwise
  as a base64 `resource` blob. A plugin failure is a tool error
  (`isError: true`, `ENTANGLE-E0688` followed by the daemon's error).
  Dispatch to other nodes is not offered through this server.
* It is a gateway route like any other: the bearer token, `--allow` /
  `--deny` (patterns `entangle/<tool>`, `entangle/*`), the audit log, the
  4 MiB request cap, the 120 s timeout (also passed to the daemon as the
  invocation timeout) and the 64 MiB reply cap all apply. The daemon's
  response is read under the same 64 MiB cap and refused while it is read,
  so plugin output is never held in memory beyond it (the RPC encodes
  output as a JSON array of numbers, so the largest usable output is
  roughly a quarter of that).
* The daemon decides what exists. A plugin over `[security]
  max_tier_allowed`, or listed in `[plugins] disabled`, is not loaded, so it
  is neither listed nor callable; a plugin unloaded during the session stops
  being callable at once (`ENTANGLE-E0686`). Capabilities are whatever the
  daemon granted the plugin; the agent gets none of its own.
* The daemon must be running when the session starts (`ENTANGLE-E0685`
  otherwise), and your agent config must not already have a server called
  `entangle` (`ENTANGLE-E0687`).

There is no config key for this yet: it is per session, by flag.

### Managing Docker through a plugin

The Docker socket gives root on the host to whoever can use it freely. The
plugin [`plugins/docker`](../plugins/docker/README.md) (tier 5) holds the
socket and gives the agent a fixed set of operations: list containers, read
bounded logs, and run, start, stop and remove containers of its own.

```sh
entangle plugins install docker --catalog plugins   # from a checkout of the repository
$EDITOR ~/.entangle/data/plugins/<YOUR_FINGERPRINT>/docker/docker.toml
entangle agent run claude-code --entangle-tools
```

The agent sees one tool, `docker` on the server `entangle`. Its `input` is a
JSON object such as `{"op":"list"}`; `{"op":"help"}` or an empty input
describes the operations and what the configuration allows. Your
`docker.toml` decides which images run, which host directories a container
may see, whether containers have a network, and whether the agent may read the
logs of all containers or only of its own (the default). Without the file no
image runs. The
sandboxed agent cannot write the file: it is in `~/.entangle`.

There is no operation for a privileged container, the host's network or
processes, added capabilities, devices, published ports or a path the agent
chooses. The plugin refuses to mount a directory that contains the configured
Docker socket or one of the system-wide Docker, containerd and Podman sockets,
and everything in `/run/user`. The README of the plugin lists what is not
covered.

Other nodes cannot use the plugin. The daemon refuses a task of a peer, trusted
or not, for any plugin that holds `host.docker-socket`.

The agent itself cannot open the Docker socket: the sandbox refuses Unix
sockets, unless you pass `--allow-unix-sockets` or `--no-sandbox`. On macOS this
holds only with `--require-sandbox`. To keep the socket from the agent there, or in sessions with
one of these flags, keep your user out of the `docker` group and give that group
to the daemon alone, for example with `User=<you>` and
`SupplementaryGroups=docker` in a systemd system unit for `entangled`.

`--allow` and `--deny` see the tool as a whole (`entangle/docker`). To let an
agent look but not run anything, leave `images` empty.

## Agents that are not supported yet

The spec (§8.3.1) also lists Aider, Cline and Continue. No adapter ships for
them: an adapter has to know exactly how the agent declares MCP servers and
how to hand it a session-scoped config, and for these three that could not
be confirmed from material available offline when the adapters were
written. A guessed format would leave tool calls outside the gateway without
anyone noticing, so `entangle agent run aider` (or `cline`, `continue`)
stops with `ENTANGLE-E0689` and the reason, `entangle agent list` shows them
as "not supported yet", and the shell wrapper installs no shim for them.

## Gateway behaviour

* `POST /mcp/<server>` with MCP JSON-RPC 2.0 (single message or batch),
  `Authorization: Bearer <token>` required (compared in constant time).
  Replies are `application/json`; notifications get `202`. Only
  `notifications/*` methods are forwarded without an id; a `tools/call`
  without an id is audited as denied (`tools/call sent as notification`) and
  dropped, and any other id-less method is dropped. A message that is not
  valid JSON-RPC 2.0 (`jsonrpc` not `"2.0"`, non-string `method`, an `id`
  that is not a string/number/null, scalar `params`, a "response" without
  exactly one of `result`/`error`) gets error `-32600` (`ENTANGLE-E0666`).
* Downstream **stdio** servers are started lazily from the original
  command/args/env, one process per server per session. `initialize` is passed
  through and cached; request ids are remapped internally, and an agent's
  `notifications/cancelled` is translated to the downstream id of the
  request it names (dropped when nothing in flight matches). A request that
  times out is cancelled downstream with `notifications/cancelled`. Server-initiated
  requests cannot be relayed to the agent: the gateway answers them itself
  (`ping` with an empty result, anything else with JSON-RPC `-32601`) so the
  server does not hang, and drops server notifications. The agent's `roots`,
  `sampling` and `elicitation` capabilities are removed from the
  `initialize` sent downstream for the same reason.
* Each stdio server runs in its own process group (unix); stopping it kills
  the whole group, so the real server behind a wrapper such as `npx` or
  `uvx` is stopped too.
* Downstream **HTTP** (`url`) servers are proxied over MCP Streamable HTTP:
  - each message is `POST`ed to the server's URL with the headers from your own
    agent config (Claude Code `headers`, Codex `http_headers` /
    `env_http_headers` / `bearer_token_env_var`, OpenCode `headers`; `${VAR}`,
    `${VAR:-default}` and `{env:VAR}` references are expanded from your
    environment). The gateway's bearer token is never sent downstream, and the
    headers never reach the agent: the rewritten session config only holds the
    gateway URL and token. `Host`, `Accept`, any `Content-*` or `Mcp-*`
    name and the hop-by-hop names (`Connection`, `Keep-Alive`,
    `Proxy-Connection`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`,
    `Trailer`, `Transfer-Encoding`, `Upgrade`) cannot be configured
    (`ENTANGLE-E0664`); a configured `User-Agent` replaces the gateway's;
  - a server can also have a command that prints its headers, see
    [Headers from a command](#headers-from-a-command);
  - replies may be `application/json` (an object or a batch) or
    `text/event-stream`: events are read until the response to the request id
    arrives, other server notifications are dropped, and a server `ping`
    request is answered (anything else with `-32601`) by a separate `POST`;
  - the gateway handshakes once per route (the agent's `initialize` is cached,
    the gateway sends its own `notifications/initialized`, and handshakes
    itself if the agent skipped `initialize`), keeps the `Mcp-Session-Id` the
    server assigns and sends it, with `MCP-Protocol-Version`, on every later
    request; the id is also returned in the `Mcp-Session-Id` header of the
    gateway's replies. If the server forgets the session (404) that request
    fails (`ENTANGLE-E0671`) and the next one starts a fresh session; at
    shutdown the gateway sends `DELETE` to end it. Every client of a route
    shares that one session, so, as for stdio, request ids are remapped to
    gateway-unique ones (the agent gets its own id back) and an agent's
    `notifications/cancelled` is translated to the downstream id (dropped
    when no single in-flight request matches). A request that times out is
    cancelled downstream with `notifications/cancelled`, since a closed
    connection is not a cancellation in Streamable HTTP;
  - policy, `after_tool` and audit hooks are the same as for stdio; the
    request timeout (E0663) covers connecting, the TLS handshake, sending and
    reading the whole reply, and a JSON body or SSE event over the downstream
    message cap (64 MiB by default) fails with E0663;
  - only `https://` URLs, except loopback hosts (`http://127.0.0.1:…`,
    `http://localhost:…`, `http://[::1]:…`, re-checked against the connected
    address); a URL with embedded credentials or any other scheme is refused
    with `ENTANGLE-E0664` without being contacted (`entangle agent run` warns
    about it at start). So is a Claude Code `"type": "sse"` server: the
    deprecated HTTP+SSE transport is not proxied, point the entry at the
    server's Streamable HTTP endpoint (`"type": "http"`). Redirects are never followed, so configured headers
    cannot be handed to another host; a non-2xx status, an unexpected
    content-type or invalid JSON is `ENTANGLE-E0671`. Each request opens its own
    connection (`Connection: close`);
  - for a **project** file (not `--config`), every HTTP server is listed in
    the consent prompt too (URL without query, header *names*, names of the
    environment variables it gets): it is a host chosen by the repository,
    whose tool descriptions and results reach the agent, and the environment
    references in its URL and headers send your variables there.
* <a id="headers-from-a-command"></a>**Headers from a command** (Claude Code
  `headersHelper`, Codex `http_headers_helper`; OpenCode has no such setting).
  The gateway runs the command itself, as you and outside the agent's sandbox,
  when it opens the session with the server, and sends the headers with every
  request of that session:
  - the command must print one JSON object of header names and string values
    (at most 64 KiB) and exit with status 0 within 10 s. At the limit it is
    killed together with the processes it started. The headers that cannot be
    configured (above) cannot be printed either, `Proxy-Authorization`
    included;
  - when the server answers a request of an open session with 401 or 403, the
    command runs once more. If it prints other headers, the request is sent
    again with them, once; if it prints the same, the refusal is the answer.
    For Claude Code the gateway first opens a new session with the new
    headers. For Codex it keeps the session; if the server refuses the
    repeated request too, that request fails and the next one opens a new
    session;
  - requests that are refused at the same time share one run of the command
    and its outcome, and other requests go on meanwhile. The time the command
    takes is not part of the request timeout;
  - **the command can therefore run several times in a session, each time
    outside the sandbox.** A script in the project or in `~/.claude` is one
    that the agent of this session can change before the next run, without
    another prompt. Keep the script, and what it reads, where the agent
    cannot write;
  - if the command fails, the request fails (`ENTANGLE-E0744` to `E0747`).
    The server is not contacted without the headers. No error or log line
    holds the output or the command; what the command writes to its standard
    error is discarded;
  - the consent prompt shows the command, and a changed one needs consent
    again;
  - Claude Code: a printed header replaces a configured one of the same name.
    The command runs in the directory of the `.mcp.json`, in the project of a
    server added with the local scope, in `~/.claude` (or
    `$CLAUDE_CONFIG_DIR`) for a user server, and in the current directory with
    `--config`. `CLAUDE_CODE_MCP_SERVER_NAME` and `CLAUDE_CODE_MCP_SERVER_URL`
    are set. For a `.mcp.json` server, variables whose names suggest a
    credential (`TOKEN`, `SECRET`, `KEY`, `AUTH`, `PASSWORD` and similar) are
    not passed on, and read as `REDACTED` in that URL. The filter looks at
    names only;
  - Codex: a configured `Authorization` header or bearer token stays; any
    other printed header replaces a configured one. The command runs in the
    current directory with `PATH`, `HOME` and a few more variables, and those
    that name a file of trusted certificates, when they are set:
    `CODEX_CA_CERTIFICATE`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
    `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`,
    `CARGO_HTTP_CAINFO`, `PIP_CERT`, `BUNDLE_SSL_CA_CERT` and
    `npm_config_cafile` (also in capitals). With
    `http_headers_helper_env_vars` it must be the absolute path of a program,
    which gets the variables named there, but only when one entry of your own
    configuration holds the URL, the path and the names together; a note says
    when it does not get them.
* Connections: at most 128 open at once (further ones wait unaccepted);
  a connection that has not sent a complete request head after 30 s, or
  has been idle that long between keep-alive requests, is closed.
* Limits: 16 requests in flight (excess get `503`, `ENTANGLE-E0665`), 4 MiB
  body (`413`, E0667), 120 s downstream timeout (E0663, covering both
  writing the request to the server's stdin and waiting for its reply; for a
  tool call, the timeout configured for the server applies instead),
  unknown server `404` (E0668), bad token `401` (E0670). A request for a
  server that is not in the session config — for example one added by hand
  to the session's temporary config — is refused, and the error names the
  durable file to edit instead (`~/.claude.json` or the project's
  `.mcp.json` for claude-code, Codex's `config.toml`, OpenCode's
  `opencode.json`, or the `--config` file) and says to start a new session. A server whose stdin write
  is cut short (it stopped reading) is killed and restarted on the next
  request, and so is one that writes a single message over 64 MiB (its
  in-flight calls fail with E0663).
* Policy: `--deny` wins over `--allow`; patterns are `server/tool`,
  `server/*`, `*`, compared with the whole `server/tool` text (so a server
  named `gh/admin` is covered by `gh/admin/*`). There are no other
  wildcards: a pattern such as `*/delete_file` or `fs` is refused at start
  (`ENTANGLE-E0625`) instead of silently matching nothing, and a pattern
  that names no configured server is logged as a warning. Denied calls
  return JSON-RPC error `ENTANGLE-E0661` and never reach the downstream
  server.
* A request that has been accepted is processed to the end even if the
  agent closes the connection: the downstream call still completes, counts
  against the in-flight limit until it does, and is audited.
* Audit: every `tools/call` and every refused request emits a structured
  `tracing` event on target `entangle::audit` (enable with
  `RUST_LOG=entangle::audit=info`) and goes to the session's audit file, see
  [Audit](#audit). Tool names over 256 bytes and reason texts over 1 KiB are
  cut with a marker giving the original length.

## Audit

Each session writes `~/.entangle/agent-host/audit/<session>.jsonl` (mode
0600, directory 0700), one JSON object per line, appended as things happen.
Every line has `seq`, `unix_ms`, `session`, `agent` and `event`:

| `event` | Fields |
|---|---|
| `session_started` | `pid`, `gateway` (URL), `servers` (names) |
| `tool_call` | `server`, `tool`, `decision` (`allow`/`deny`), `result` (`ok`, `tool_error`, `rpc_error`, `denied`, `transport_error`), `code` of an `rpc_error`, `reason` (the gateway's, for a denied or failed call), `duration_ms`, `request_bytes`, `reply_bytes` |
| `request_refused` | `server` when the path names one, `status`, `code` (`ENTANGLE-E0670` bad token, `E0668` unknown server, `E0665` busy, `E0666` wrong method or not JSON-RPC, `E0667` too large), `reason` |
| `limit_reached` | `max_bytes` |
| `session_ended` | `tool_calls`, `denied`, `refused`, `not_written`. Missing when the session was killed |

**Tool arguments and results are not written**, nor is the text of a server's
error, also when the server refuses to start a session with the gateway.
`--audit-payloads` adds arguments and results as `arguments` and `reply` for
that session, each cut at 64 KiB, until the file is half full; they can hold
file contents and secrets, and are written unredacted.

Read it with `entangle logs gateway` (`--follow`, `--filter`, `--level`,
`--since`, `--tail`, `--json`), during the session or later; no daemon is
needed. Denied calls and refused requests are `WARN`, a call that could not
be completed is `ERROR`.

Limits: 32 MiB per session. When the file is full (`limit_reached`), the calls
that are running are still written, and **the gateway denies every further tool
call** (`ENTANGLE-E0661`) until you start a new session, so that no tool runs
without a record. What can be caused without running a tool has a smaller
share and is only counted after it: 1000 refused requests, which any local
process can cause, and denied calls up to a quarter of the file. The end of the
session prints a warning when events were only counted. At the start of
a session, files not written for 30 days are deleted, then the oldest ones
until the rest is at most 256 MiB; the file of a running session is kept.

A session whose audit file cannot be created is refused (`ENTANGLE-E0691`).
If a later write fails (a full disk), the session goes on and a warning is
printed when it ends.

What the audit does not show: what the agent does without an MCP server (its
own file edits and commands), and anything an MCP server does on its own. The
sandboxed agent cannot open the files; an agent run with `--no-sandbox`, and
every stdio MCP server, runs as you and can change them.

## Error codes

`E0620` (former "not implemented" gateway stub) is retired and no longer
emitted. In use: E0621 bind, E0622 non-loopback refused, E0623 empty token,
E0624 zero `max_in_flight`, E0625 invalid policy pattern, E0660 original
config modified, E0661-E0668
JSON-RPC/HTTP failures (E0662: a stdio server did not start or refused
`initialize`; the others are listed above), E0669 session not activated, E0670 auth,
E0671 HTTP downstream status/protocol failure. E0664 now means an HTTP
downstream URL or header was refused (it used to mean "HTTP unsupported").

[Headers from a command](#headers-from-a-command): E0744 the command could
not be started (or there is none, or it must be an absolute path and is not),
E0745 it did not finish within 10 s, E0746 it exited with an error, E0747 its
output is not a JSON object of valid headers, is too long, or holds a header
that cannot be set.

Network of a session: E0673 the proxy of the sandbox could not be set up, E0674
an entry of `--allow-host` or `[agent] allow_hosts` cannot be used, E0675 your own
proxy cannot be used, E0676 a destination is not allowed, E0677 a destination is
allowed but cannot be reached.

Sandbox, built-in server and adapters: E0680 `--require-sandbox` on a host
that cannot engage every layer, E0681 the sandbox could not be prepared,
E0682 an unusable sandbox path (also one that reaches the control groups), E0683 a sandboxed session whose project
directory would expose the home directory, credentials or Entanglement's
state, E0684 a new or changed user-level MCP
server without consent, or a `--config` path that is not a regular file where
an agent could have put it, E0685 the daemon cannot be reached for
`--entangle-tools`, E0686 a plugin tool that does not exist (or bad tool
arguments), E0687 the name `entangle` is already taken by a configured
server, E0688 a plugin invocation failed, E0689 an agent whose adapter is
deferred, E0691 the audit file of the session cannot be created. Limits: E0990 a
value in `[agent]` that is out of range, E0993 the CPU time of the session is used
up.

Running the agent directly (without `entangle agent run`) bypasses all of this
by design.
