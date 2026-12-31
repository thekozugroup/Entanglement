"""Shared parts of the acceptance scripts.

Processes, time limits and clean-up come from `smoke_harness`. This module adds
what the scripts for real networks need: programs that run inside a network
namespace, containers, plugin packages, tasks that must run on one named peer,
measured recovery times, and a report in JSON.
"""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import time
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from smoke_harness import (  # noqa: E402
    CheckFailed,
    CommandFailed,
    Interrupted,
    Node,
    REPO,
    Report,
    Sandbox,
    binaries,
    cargo_target_dir,
    clean_env,
    expect,
)

STRESS = REPO / "crates/entangle-host/tests/fixtures/stress.wasm"
STREAM_LINES = REPO / "crates/entangle-scheduler/tests/fixtures/stream-lines.wasm"
STREAM_WORLD = "entangle:plugin@0.1.0/stream-plugin"
# Every container, network and namespace of a run has a name with this prefix.
PREFIX = "ent-acc"
# What `docker` and `ip` say about an object that does not exist.
ABSENT = r"No such (container|image|network|file or directory)|network \S+ not found"
# The task of `kill_during_task`. A submitter takes a worker for lost after
# four twelfths of the task's timeout without a frame (`worker_silence` in
# crates/entangle-scheduler/src/remote.rs).
KILLED_TASK_MS = 25000
LOST_AFTER = 4 * KILLED_TASK_MS / 12 / 1000
LOST = (13, f"{LOST_AFTER:.1f} s of silence from the worker, a third of the task's timeout, and "
            "5 s for a busy machine")
LOG_LINES = 25
LOG_WIDTH = 400


def wait_until(what, probe, seconds, interval=0.25, clock=time.monotonic, pause=time.sleep):
    """Call `probe` until it returns something true, and return that value.

    A probe that raises CheckFailed is not ready yet: its message is shown if the
    time runs out. The probe runs at least once, also with a limit of 0.
    """
    end = clock() + seconds
    reason = ""
    while True:
        try:
            value = probe()
            if value:
                return value
            reason = ""
        except CheckFailed as error:
            reason = f"\nlast answer: {error}"
        left = end - clock()
        if left <= 0:
            raise CheckFailed(f"{what}: not within {seconds:g} s{reason}")
        pause(min(interval, left))


class AcceptanceReport(Report):
    """The checks, the measured times and facts about the machine."""

    def __init__(self, script, progress=None):
        super().__init__(progress)
        self.script = script
        self.started = time.time()
        self.times = []
        self.facts = {}

    def measured(self, what, seconds, limit, reason):
        """Record a time and fail if it is above `limit`. `reason` says where
        the limit comes from."""
        self.times.append({
            "what": what, "seconds": round(seconds, 2), "limit": limit, "reason": reason,
        })
        expect(seconds <= limit, f"{what} took {seconds:.1f} s, more than {limit:g} s: {reason}")
        return f"{seconds:.1f} s (limit {limit:g} s)"

    def fact(self, name, value):
        """Something the run found out that is neither right nor wrong."""
        self.facts[name] = value
        print(f"NOTE  {name}: {value}", file=self.progress, flush=True)

    def times_table(self):
        if not self.times:
            return ""
        width = max(len(row["what"]) for row in self.times)
        lines = [f"{'SECONDS':>7}  {'LIMIT':>5}  {'MEASURED':<{width}}  REASON FOR THE LIMIT"]
        lines += [
            f"{row['seconds']:7.1f}  {row['limit']:5g}  {row['what']:<{width}}  {row['reason']}"
            for row in self.times
        ]
        return "\n".join(lines)

    def document(self):
        return {
            "script": self.script,
            "ok": self.ok(),
            "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.started)),
            "seconds": round(time.time() - self.started, 1),
            "system": f"{platform.system()} {platform.release()} {platform.machine()}",
            "checks": [
                {"name": name, "status": status, "seconds": round(seconds, 2), "detail": detail}
                for name, status, seconds, detail in self.rows
            ],
            "times": self.times,
            "facts": self.facts,
        }

    def show(self):
        parts = [self.table(), self.times_table()]
        print("\n\n".join(part for part in parts if part), flush=True)


class NamespaceNode(Node):
    """A node whose programs run in the network of `enter`, a command prefix
    such as `ip netns exec <name>`. The prefix must execute the program in
    place, so that a signal to the process reaches it."""

    def __init__(self, sandbox, name, bins, env, enter):
        self.enter = [str(part) for part in enter]
        wrappers = sandbox.dir / f"{name}-bin"
        wrappers.mkdir()
        wrapped = []
        for program in bins:
            path = wrappers / Path(program).name
            path.write_text(f"#!/bin/sh\nexec {shlex.join([*self.enter, str(program)])} \"$@\"\n")
            path.chmod(0o755)
            wrapped.append(path)
        path = f"{wrappers}{os.pathsep}{env.get('PATH', os.defpath)}"
        super().__init__(sandbox, name, wrapped, {**env, "PATH": path})
        self.wrappers = wrappers
        self.peer = None
        self.key = None

    def init(self, *options):
        self.cli("init", "--headless", "--label", self.name, *options)
        text = self.cli("keys", "gen", "--label", "acceptance", "--trust").decode()
        self.key = first(r"\b([0-9a-f]{64})\b", text, "public key")

    def json(self, *args, timeout=60):
        return json.loads(self.cli(*args, "--json", timeout=timeout))

    def crash_daemon(self):
        """Kill the daemon without giving it a chance to clean up."""
        self.daemon.kill()
        self.daemon.wait()
        self.sandbox.forget(self.daemon)

    def restart_daemon(self):
        """Stop and start the daemon. Returns the moment of the start."""
        self.stop_daemon()
        started = time.monotonic()
        self.start_daemon()
        return started

    def execute(self, *argv, timeout=60):
        """Run a tool of the machine in this node's network."""
        return self.sandbox.run([*self.enter, *argv], timeout=timeout)[0].decode()


def first(pattern, text, what):
    match = re.search(pattern, text, re.MULTILINE)
    expect(match, f"no {what} in:\n{text}")
    return match[1]


def package(node, name, wasm, world=None):
    """Sign a prebuilt component as plugin `name` with the node's publisher key.
    Returns the package directory and the plugin id."""
    project = node.home / "projects" / name
    project.mkdir(parents=True)
    build = f'\n[build]\nwit_world = "{world}"\ntarget = "wasm32-wasip2"\n' if world else ""
    (project / "entangle.toml").write_text(
        f'[plugin]\nid = "PUBLISHER_PLACEHOLDER/{name}@0.1.0"\nversion = "0.1.0"\ntier = 1\n'
        f'runtime = "wasm"\ndescription = "acceptance test"\n{build}'
    )
    out = project / "dist"
    node.cli(
        "plugins", "build", project, "--wasm", wasm, "--out", out,
        "--key", node.state / "publishers/acceptance.key",
    )
    plugin = first(r'^id = "([0-9a-f]{32}/[^"]+)"', (out / "entangle.toml").read_text(), "plugin id")
    return out, plugin


def plugin_project(source, plugin_binary, scratch):
    """The project directory for `plugins build` or `install`, and the options
    for it. For a built program that is a copy in `scratch` with the manifest
    alone: beside a Cargo.toml the command would run cargo."""
    if not plugin_binary:
        return source, []
    project = scratch / source.name
    project.mkdir(parents=True)
    shutil.copy(source / "entangle.toml", project)
    return project, ["--wasm", plugin_binary.resolve()]


def install_plugins(submitter, worker):
    """Load the plugins of the tests into running daemons: `stress` echoes its
    input or computes for `spin:<ms>`, `stream-lines` streams it line by line. The
    worker signs them; the submitter needs `stress` too, because a daemon
    dispatches only plugins that it has loaded itself."""
    stress, stress_id = package(worker, "stress", STRESS)
    lines, lines_id = package(worker, "stream-lines", STREAM_LINES, STREAM_WORLD)
    submitter.cli("keyring", "add", worker.key, "--name", worker.name)
    submitter.cli("plugins", "load", stress)
    worker.cli("plugins", "load", stress)
    worker.cli("plugins", "load", lines)
    return stress_id, lines_id


def pair_over_network(shower, typer, bind=None, address=None, timeout=60):
    """Pair two nodes as docs/operations.md §28 describes: `shower` prints a
    code, `typer` enters it. Without `address`, `typer` finds the other device
    with mDNS. `address` makes a `--peer` value of the printed key and port."""
    sandbox = shower.sandbox
    log = sandbox.dir / f"pairing-{secrets.token_hex(4)}.log"
    options = ["--bind", bind] if bind else []
    with log.open("wb") as out:
        waiting = sandbox.spawn(
            [shower.entangle, "pair", "--print-code", "--yes", "--no-qr", "--timeout", timeout,
             *options],
            env=shower.env, cwd=shower.home, stdin=subprocess.DEVNULL, stdout=out, stderr=out,
        )

    def shown():
        text = log.read_text(errors="replace")
        expect(waiting.poll() is None, f"`entangle pair --print-code` ended:\n{text}")
        code = re.search(r"Pairing code:\s+(\d{3}-\d{3})", text)
        direct = re.findall(r"Direct address: entangle pair --peer (\S+)", text)
        return code and direct and (code[1], direct)

    code, direct = wait_until("the pairing code", shown, 30)
    arguments = [code, "--yes"]
    if address:
        arguments += ["--peer", address(direct)]
    try:
        typer.cli("pair", *arguments, timeout=timeout)
        waiting.wait(timeout=timeout)
    except (CommandFailed, subprocess.TimeoutExpired) as error:
        text = log.read_text(errors="replace")
        raise CheckFailed(f"{error}\nthe device with the code says:\n{text}") from None
    finally:
        if waiting.poll() is None:
            sandbox.kill(waiting)
        sandbox.forget(waiting)
    text = log.read_text(errors="replace")
    expect(waiting.returncode == 0, f"the device with the code failed:\n{text}")
    return direct


def set_peer_ids(*nodes):
    """Fill in `peer`, the id by which other nodes know this one."""
    for node in nodes:
        node.peer = first(r"^local_peer_id:\s+([0-9a-f]{32})$", node.cli("mesh", "status").decode(),
                          "peer id")


def public_key(node, holder):
    """The key of `node`, from the peers of a device that is paired with it."""
    peers = tomllib.loads((holder.state / "peers.toml").read_text())["peer"]
    return next(p["public_key_hex"] for p in peers if bytes(p["peer_id"]).hex() == node.peer)


def dispatch(submitter, plugin, worker, text="ping", timeout_ms=5000, attempts=1, timeout=90):
    """Run a task that only `worker` may execute, and check that it did."""
    result = submitter.json(
        "compute", "dispatch", plugin, "--input", text, "--timeout-ms", timeout_ms,
        "--max-attempts", attempts, "--integrity", "trusted-executor", "--allow", worker.peer,
        timeout=timeout,
    )
    expect(result["chosen_peer"] == worker.peer and result["replicas"][0]["remote"],
           f"the task did not run on {worker.name}: {result}")
    expect(text.startswith("spin:") or result["output"] == text, f"wrong output: {result}")
    return result


def stream(submitter, plugin, worker, lines=("one", "two", "three"), timeout=90):
    """Run a stream on `worker` and return the transport that carried it."""
    out = submitter.cli(
        "compute", "stream", plugin, "--input", "".join(f"{line}\n" for line in lines),
        "--peer", worker.peer, "--integrity", "trusted-executor", "--allow", worker.peer,
        "--timeout-ms", timeout * 1000, "--json", timeout=timeout,
    )
    *chunks, status = [json.loads(line) for line in out.splitlines()]
    text = "".join(chunk["text"] for chunk in chunks)
    expect(text.split() == list(lines), f"wrong chunks: {chunks}")
    expect(status.get("transport"), f"no transport in the final status: {status}")
    return status["transport"]


def refused(action, *fragments):
    """`action` must fail, and its message must contain every fragment."""
    try:
        result = action()
    except CommandFailed as error:
        text = error.stdout + error.stderr
        missing = [part for part in fragments if part not in text]
        expect(not missing, f"refused, but without {missing}:\n{text}")
        return text
    raise CheckFailed(f"not refused: {result}")


class Recovery:
    """Measures how long it takes until tasks succeed again after a fault."""

    def __init__(self, report, attempt):
        self.report = report
        self.attempt = attempt

    def after(self, what, since, limit, reason):
        """Repeat the task until it succeeds. `since` is the moment at which the
        fault ended. Returns a line for the table."""
        tries = 0

        def one():
            nonlocal tries
            tries += 1
            self.attempt()
            return True

        # Twice the limit: a late success is reported with its time.
        wait_until(f"a task after: {what}", one, limit * 2)
        line = self.report.measured(what, time.monotonic() - since, limit, reason)
        return f"{line}, {tries} attempt{'s' if tries > 1 else ''}"


def cpu_seconds(pid):
    """Processor time that a process has used."""
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def kill_during_task(report, submitter, plugin, worker):
    """Kill the worker's daemon while it computes for `submitter`, check that the
    submitter gets an error in time, and start the worker again. Returns the
    moment of that start."""
    limit, reason = LOST
    sandbox = submitter.sandbox
    answer = sandbox.dir / f"killed-{secrets.token_hex(4)}.log"
    before = cpu_seconds(worker.daemon.pid)
    with answer.open("wb") as out:
        running = sandbox.spawn(
            [submitter.entangle, "compute", "dispatch", plugin, "--input", "spin:20000",
             "--timeout-ms", KILLED_TASK_MS, "--max-attempts", 1,
             "--integrity", "trusted-executor", "--allow", worker.peer],
            env=submitter.env, cwd=submitter.home, stdin=subprocess.DEVNULL, stdout=out, stderr=out,
        )

    def computing():
        expect(running.poll() is None, f"the task ended early:\n{answer.read_text()}")
        return cpu_seconds(worker.daemon.pid) > before + 1

    wait_until("the task runs on the worker", computing, 60)
    worker.crash_daemon()
    killed = time.monotonic()
    wait_until("an answer for the submitter", lambda: running.poll() is not None, limit * 2)
    sandbox.forget(running)
    text = answer.read_text(errors="replace")
    expect(running.returncode and "ENTANGLE-E0402" in text, f"no clear failure:\n{text}")
    report.measured("the submitter learns of the lost worker", time.monotonic() - killed, limit,
                    reason)
    started = time.monotonic()
    worker.start_daemon()
    return started


def remove(command):
    """Run a command that removes something. Nothing to remove is no error."""
    try:
        command()
    except CommandFailed as error:
        if not re.search(ABSENT, error.stderr):
            raise


class Docker:
    """Containers and networks that are removed when the sandbox is left."""

    def __init__(self, sandbox):
        self.sandbox = sandbox
        self.run_id = f"{PREFIX}-{secrets.token_hex(4)}"

    def __call__(self, *args, timeout=60):
        return self.sandbox.run(["docker", *args], timeout=timeout)[0].decode()

    def remove_later(self, *args):
        self.sandbox.on_cleanup(lambda: remove(lambda: self(*args)))

    def image(self, name):
        """Pull an image unless it is there. An image that this run pulled is
        removed at its end."""
        try:
            self("image", "inspect", name)
        except CommandFailed:
            self.remove_later("image", "rm", name)
            self("pull", "--quiet", name, timeout=600)
        return name

    def network(self, *options):
        self.remove_later("network", "rm", self.run_id)
        self("network", "create", *options, self.run_id)
        return self.run_id

    def container(self, role, *args):
        """Create and start a container."""
        name = f"{self.run_id}-{role}"
        self.remove_later("rm", "--force", "--volumes", name)
        self("create", "--pull=never", "--name", name, *args)
        self("start", name)
        return name

    def exec(self, name, *args, timeout=60):
        return self("exec", name, *args, timeout=timeout)

    def namespace(self, name):
        """The command prefix that enters the network of a container."""
        pid = int(self("inspect", "--format", "{{.State.Pid}}", name))
        expect(pid > 0, f"{name} does not run")
        return ["nsenter", f"--net=/proc/{pid}/ns/net"]


class Networks:
    """Network namespaces and links, removed when the sandbox is left."""

    def __init__(self, sandbox):
        self.sandbox = sandbox
        self.run_id = f"{PREFIX}-{secrets.token_hex(3)}"

    def ip(self, *args, namespace=None):
        where = ["-n", namespace] if namespace else []
        return self.sandbox.run(["ip", *where, *args])[0].decode()

    def namespace(self, role):
        """An empty network with its loopback interface up."""
        name = f"{self.run_id}-{role}"
        self.sandbox.on_cleanup(lambda: remove(lambda: self.ip("netns", "del", name)))
        self.ip("netns", "add", name)
        self.ip("link", "set", "lo", "up", namespace=name)
        return name

    def bridge(self, namespace, interface="br0", address=None):
        self.ip("link", "add", interface, "type", "bridge", namespace=namespace)
        if address:
            self.ip("address", "add", address, "dev", interface, namespace=namespace)
        self.ip("link", "set", interface, "up", namespace=namespace)

    def plug(self, namespace, interface, switch, port, address, bridge="br0"):
        """Connect `interface` in `namespace` to the bridge in `switch`."""
        self.ip("link", "add", interface, "netns", namespace, "type", "veth",
                "peer", "name", port, "netns", switch)
        self.ip("link", "set", port, "master", bridge, "up", namespace=switch)
        self.ip("address", "add", address, "dev", interface, namespace=namespace)
        self.ip("link", "set", interface, "up", namespace=namespace)

    def run(self, namespace, *argv):
        """Run a tool of the machine inside a namespace."""
        return self.sandbox.run([*self.enter(namespace), *argv])[0].decode()

    @staticmethod
    def enter(namespace):
        return ["ip", "netns", "exec", namespace]


def need(*tools, root=False):
    """Stop with a message if the machine lacks something the script needs."""
    missing = [tool for tool in tools if not shutil.which(tool)]
    if missing:
        raise SystemExit(f"this script needs: {', '.join(missing)}")
    if platform.system() != "Linux":
        raise SystemExit("this script needs Linux")
    if root and os.geteuid():
        raise SystemExit("this script needs root: it creates network namespaces and links")


def arguments(description, bin_dir=True):
    parser = argparse.ArgumentParser(
        description=description, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    if bin_dir:
        parser.add_argument("--bin-dir", type=Path, default=cargo_target_dir() / "debug",
                            help="directory with entangle and entangled (default: %(default)s)")
    parser.add_argument("--json", type=Path, metavar="FILE", help="also write the report here")
    parser.add_argument("--keep", action="store_true",
                        help="keep the temporary directory with the homes and logs")
    return parser


def execute(script, options, scenario):
    """Run `scenario(sandbox, report)`, show and write the report, and exit with
    0 if every check passed, 1 if not, 128 + the number of a stop signal."""
    if options.json:
        # Before the minutes of work whose result goes there.
        try:
            options.json.open("a").close()
        except OSError as error:
            raise SystemExit(f"cannot write the report {options.json}: {error.strerror}") from None
    report = AcceptanceReport(Path(script).stem)
    status = 0
    try:
        with Sandbox(prefix=f"{PREFIX}-", keep=options.keep) as sandbox:
            report.run("scenario", lambda: scenario(sandbox, report))
            if not report.ok():
                for log in sorted(sandbox.dir.glob("*/entangled.log")):
                    lines = log.read_text(errors="replace").splitlines()[-LOG_LINES:]
                    print(f"--- end of {log}:", *(line[:LOG_WIDTH] for line in lines), sep="\n",
                          file=sys.stderr, flush=True)
    except Interrupted as stop:
        status = 128 + stop.signum
    # The line of the scenario itself is only of interest if it failed outside a check.
    if any(row[:2] == ("scenario", "PASS") for row in report.rows) and len(report.rows) > 1:
        report.rows.pop()
    report.show()
    if options.json:
        options.json.write_text(json.dumps(report.document(), indent=2) + "\n")
    sys.exit(status or (0 if report.ok() else 1))
