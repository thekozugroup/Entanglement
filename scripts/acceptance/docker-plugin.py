#!/usr/bin/env python3
"""The Docker plugin against a real Docker daemon.

Installs plugins/docker as its README describes, and uses every operation of
the plugin through `entangled` and the OS sandbox. Then it checks that the
plugin refuses what docker.toml does not allow, and looks at the created
containers with the `docker` program. Needs Linux, a Docker daemon on a Unix
socket (DOCKER_HOST or /var/run/docker.sock) that this user may use, and cargo
unless --plugin-binary is given.
"""

import json
import os
from pathlib import Path

from lib import (
    Docker, Node, REPO, arguments, binaries, clean_env, execute, expect, need,
    plugin_project, refused, wait_until,
)

IMAGE = "busybox:1.36.1"
OWNER_LABEL = "dev.entanglement.plugin"
USER = "1000:1000"
# Compiling the plugin and its dependencies on a busy machine.
BUILD_SECONDS = 1200


def socket_path():
    host = os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock")
    if not host.startswith("unix://"):
        raise SystemExit(f"the plugin speaks to a Unix socket, and DOCKER_HOST is {host}")
    return Path(host.removeprefix("unix://"))


def socket_directory():
    """The real directory of the socket: /var/run is a link to /run, and the
    plugin refuses a mount for the link before it looks for sockets."""
    return socket_path().parent.resolve()


class Plugin:
    """The installed plugin and its configuration."""

    def __init__(self, node, publisher):
        self.node = node
        self.owner = f"{publisher}/docker"
        self.config = node.state / "data/plugins" / self.owner / "docker.toml"

    def configure(self, text=""):
        self.config.write_text(f'socket = "{socket_path()}"\n{text}')

    def __call__(self, op, **fields):
        request = json.dumps({"op": op, **fields})
        return json.loads(self.node.cli(
            "plugins", "invoke", "docker", "--input", request, "--timeout-ms", 90000, "--raw",
            timeout=120,
        ))

    def refuses(self, code, *fragments, op, **fields):
        refused(lambda: self(op, **fields), f"ENTANGLE-{code}", *fragments)


def scenario(sandbox, report, bins, plugin_binary):
    docker = Docker(sandbox)
    node = Node(sandbox, "operator", bins, clean_env())
    work = sandbox.dir / "work"
    link = sandbox.dir / "link"
    state = {}

    def install():
        docker.image(IMAGE)
        node.cli("init", "--headless", "--single-node")
        node.start_daemon()
        project, options = plugin_project(REPO / "plugins/docker", plugin_binary,
                                          sandbox.dir / "catalog")
        text = node.cli("plugins", "install", "docker", "--catalog", project.parent, *options,
                        timeout=BUILD_SECONDS).decode()
        listed = node.cli("plugins", "list").decode()
        publisher = next((word.split("/")[0] for word in listed.split() if "/docker@" in word), None)
        expect(publisher, f"not loaded:\n{text}\n{listed}")
        plugin = state["plugin"] = Plugin(node, publisher)
        expect(plugin.config.parent.is_dir(), f"no directory {plugin.config.parent}")

        def remove_containers():
            left = docker("ps", "--all", "--quiet", "--filter", f"label={OWNER_LABEL}={plugin.owner}")
            for container in left.split():
                docker("rm", "--force", "--volumes", container)
        sandbox.on_cleanup(remove_containers)
        work.mkdir()
        work.chmod(0o777)
        link.symlink_to(work)
        return publisher

    if not report.run("install, sign, trust and load the plugin", install):
        return
    plugin = state["plugin"]

    def allowed(extra="", mounts=""):
        plugin.configure(f'images = ["{IMAGE}"]\nuser = "{USER}"\n{extra}\n{mounts}')

    def mount(name, source, read_only=False):
        return (f'[[mounts]]\nname = "{name}"\nsource = "{source}"\ntarget = "/{name}"\n'
                f'read_only = {str(read_only).lower()}\n')

    def inspect(container):
        return json.loads(docker("inspect", container))[0]

    def exited(container):
        def ended():
            answer = plugin("logs", container=container)
            return answer if answer["state"] == "exited" else None
        return wait_until(f"the end of {container}", ended, 60)

    def run(*command, **fields):
        return plugin("run", image=IMAGE, command=list(command), **fields)["container"]

    def without_images():
        plugin.configure()
        expect(set(plugin("help")["operations"]) == {"list", "logs", "run", "start", "stop", "remove"},
               "another set of operations")
        expect("containers" in plugin("list"), "no list")
        plugin.refuses("E0252", op="run", image=IMAGE)

    def operations():
        allowed(mounts=mount("work", work))
        name = run("sh", "-c", 'echo "$A"; id -u; echo made > /work/file; exit 3',
                   env={"A": "from env"}, mounts=["work"])
        answer = exited(name)
        expect(answer["logs"].split("\n")[:2] == ["from env", "1000"], f"{answer}")
        expect(answer["exit_code"] == 3, f"{answer}")
        expect((work / "file").read_text() == "made\n", "the mount was not written")
        listed = plugin("list", all=True)["containers"]
        expect([c["own"] for c in listed if c["name"] == name] == [True], f"{listed}")
        expect(plugin("start", container=name)["started"], "not started again")
        exited(name)
        lines = plugin("logs", container=name, tail=1, timestamps=True)["logs"].splitlines()
        expect(len(lines) == 1 and lines[0].startswith("20"), f"{lines}")
        expect(plugin("remove", container=name)["removed"], "not removed")

        name = run("sleep", "600")
        expect(plugin("stop", container=name, grace_secs=1)["stopped"], "not stopped")
        expect(plugin("logs", container=name)["state"] == "exited", "still running")
        plugin("start", container=name)
        plugin.refuses("E0256", op="remove", container=name)
        plugin("remove", container=name, force=True)
        listed = plugin("list")["containers"]
        expect(name not in [c["name"] for c in listed], f"{listed}")

    def confined():
        allowed("memory_mb = 64\ncpus = 0.5\npids = 32", mount("work", work, read_only=True))
        name = run("sh", "-c", "ls /sys/class/net; touch /work/x || echo read-only", mounts=["work"])
        logs = exited(name)["logs"]
        expect("lo\n" in logs and "eth0" not in logs, f"network: {logs}")
        expect("read-only" in logs and not (work / "x").exists(), f"mount: {logs}")
        host = inspect(name)["HostConfig"]
        wanted = {
            "Privileged": False, "NetworkMode": "none", "PidMode": "", "UsernsMode": "",
            "Memory": 64 << 20, "MemorySwap": 64 << 20, "NanoCpus": 500_000_000, "PidsLimit": 32,
            "SecurityOpt": ["no-new-privileges"], "PortBindings": {},
        }
        # Docker writes an empty value in more than one way.
        wrong = {k: host.get(k) for k, v in wanted.items() if (host.get(k) or None) != (v or None)}
        expect(not wrong, f"differs from the promise: {wrong}")
        expect(not host.get("CapAdd") and not host.get("Devices"), f"{host}")
        dropped = {cap.removeprefix("CAP_") for cap in host["CapDrop"]}
        expect({"MKNOD", "NET_RAW", "SETFCAP"} <= dropped, f"{dropped}")
        plugin("remove", container=name)

    def bridge():
        allowed('network = "bridge"')
        name = run("ls", "/sys/class/net")
        expect("eth0" in exited(name)["logs"], "no network interface")
        # The setting applies to an older container when it is started again.
        allowed()
        plugin.refuses("E0259", op="start", container=name)
        plugin("remove", container=name)

    def images():
        allowed()
        plugin.refuses("E0252", op="run", image="busybox:latest")
        plugin.refuses("E0252", op="run", image=f"docker.io/library/{IMAGE}")
        name = run("true")
        exited(name)
        plugin.configure('images = ["busybox:another"]')
        plugin.refuses("E0252", op="start", container=name)
        plugin.refuses("E0256", op="run", image="busybox:another")
        plugin("remove", container=name)

    def requests():
        allowed()
        for field in ("privileged", "network", "devices", "volumes", "ports", "cap_add"):
            plugin.refuses("E0251", op="run", image=IMAGE, **{field: True})
        plugin.refuses("E0251", op="exec", container="x")
        plugin.refuses("E0251", op="logs", container="x", tail=2001)
        plugin.refuses("E0251", op="stop", container="x", grace_secs=61)

    def foreign():
        """Containers of others, also with copied labels or a new name."""
        allowed()
        other = docker.container("other", IMAGE, "sleep", "600")
        own = run("sleep", "600")
        # Every label of a container of the plugin, under another name.
        labels = inspect(own)["Config"]["Labels"].items()
        copied = docker.container(
            "copied", *(arg for key, value in labels for arg in ("--label", f"{key}={value}")),
            IMAGE, "sleep", "600",
        )
        renamed = f"{docker.run_id}-renamed"
        docker("rename", own, renamed)
        for name in (other, copied, renamed):
            for op in ("start", "stop", "remove"):
                plugin.refuses("E0253", op=op, container=name)
            expect(inspect(name)["State"]["Running"], f"{name} was changed")
        plugin.refuses("E0259", op="logs", container=other)
        allowed('logs = "all"')
        plugin("logs", container=other)

    def mounts():
        allowed(mounts=mount("link", link) + mount("socket", socket_directory(), read_only=True)
                + mount("state", plugin.config.parent, read_only=True)
                + mount("missing", sandbox.dir / "missing", read_only=True))
        for name, reason in (("link", "symbolic link"), ("socket", "control socket"),
                             ("state", "configuration directory"), ("missing", "cannot check"),
                             ("unknown", "no [[mounts]] entry"), ("/etc", "no [[mounts]] entry")):
            plugin.refuses("E0254", reason, op="run", image=IMAGE, mounts=[name])

    def limit():
        for name in owned():
            docker("rm", "--force", name)
        allowed("max_containers = 1")
        name = run("true")
        plugin.refuses("E0258", op="run", image=IMAGE)
        exited(name)
        plugin("remove", container=name)
        plugin("remove", container=run("sleep", "600"), force=True)

    def owned():
        return docker("ps", "--all", "--quiet", "--filter",
                      f"label={OWNER_LABEL}={plugin.owner}").split()

    def bad_configuration():
        for text in ("images = [", 'pictures = []', 'images = ["busybox"]', 'user = "root"',
                     mount("work", work)):
            plugin.configure(text)
            for op in ("list", "help"):
                plugin.refuses("E0250", op=op)
        plugin.config.write_text(f'socket = "{sandbox.dir}/no.sock"\n')
        plugin.refuses("E0255", op="list")

    def nothing_left():
        expect(not owned(), f"containers are left: {owned()}")
        node.stop_daemon()

    for name, check in (
        ("without an image list: help and list, no run", without_images),
        ("run, logs, start, stop, remove, list", operations),
        ("what a container may do", confined),
        ("network = \"bridge\"", bridge),
        ("only listed images run", images),
        ("requests for more are malformed", requests),
        ("containers of others", foreign),
        ("unsafe and unknown mounts", mounts),
        ("max_containers", limit),
        ("a docker.toml with a mistake refuses everything", bad_configuration),
        ("no container is left", nothing_left),
    ):
        report.run(name, check)


if __name__ == "__main__":
    parser = arguments(__doc__)
    parser.add_argument("--plugin-binary", type=Path, metavar="FILE",
                        help="sign this built plugin instead of compiling plugins/docker")
    options = parser.parse_args()
    need("docker")
    if not options.plugin_binary:
        need("cargo")
    programs = binaries(options.bin_dir)
    execute(__file__, options,
            lambda sandbox, report: scenario(sandbox, report, programs, options.plugin_binary))
