#!/usr/bin/env python3
"""Two nodes on a real tailnet: pair, compute, and recover from faults.

Starts a Headscale server and two tailscaled containers with real TUN devices
on a private Docker network, and one `entangled` in the network of each. Needs
Linux, root, a Docker daemon on this machine, /dev/net/tun, nsenter and openssl.

It measures how long it takes after each fault until a task succeeds again, and
fails above the limits stated below.
"""

import json
import time

from lib import (
    CommandFailed, Docker, NamespaceNode, Recovery, arguments, binaries, clean_env, dispatch,
    execute, expect, install_plugins, kill_during_task, need, pair_over_network, refused,
    set_peer_ids, stream, wait_until,
)

HEADSCALE = "headscale/headscale:0.27.1"
TAILSCALE = "tailscale/tailscale:v1.92.5"
OUTAGE_SECONDS = 20

# The limits. A busy machine and one connection attempt that began too early
# (15 s) are part of each.
SLACK = 45
# docs/operations.md §10: a round of probes starts when a node comes online, and
# is repeated after 10 s while a node does not answer.
ROUND = (10 + SLACK, "the peer answers the next round of probes (10 s)")
# The states of the tailnet are polled every 5 s and must hold for two polls;
# the state `active` has 30 s of grace.
LOGIN = (30 + 10 + SLACK, "30 s until a new tailnet state counts, and a round of probes (10 s)")
LOST = (45, "the task's own 25 s and 10 s for the request, if the connection does not break")

HEADSCALE_CONFIG = """\
server_url: https://hs.test
listen_addr: 0.0.0.0:443
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: local
    region_name: Private test relay
    stun_listen_addr: 0.0.0.0:3478
    private_key_path: /var/lib/headscale/derp.key
    automatically_add_embedded_derp_region: true
  urls: []
  paths: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
tls_cert_path: /etc/headscale/tls.crt
tls_key_path: /etc/headscale/tls.key
policy:
  mode: database
dns:
  magic_dns: false
  override_local_dns: false
  nameservers:
    global: []
log:
  level: warn
logtail:
  enabled: false
disable_check_updates: true
unix_socket: /var/run/headscale/headscale.sock
"""


class Tailnet:
    """The coordination server and what is needed to join a node."""

    def __init__(self, docker):
        self.docker = docker
        self.config = docker.sandbox.dir / "headscale"
        self.config.mkdir()
        (self.config / "config.yaml").write_text(HEADSCALE_CONFIG)
        docker.sandbox.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", self.config / "tls.key", "-out", self.config / "tls.crt",
            "-subj", "/CN=hs.test", "-addext", "subjectAltName=DNS:hs.test",
        ])
        for image in (HEADSCALE, TAILSCALE):
            docker.image(image)
        self.network = docker.network("--internal")
        self.server = docker.container(
            "headscale", "--network", self.network, "--network-alias", "hs.test",
            "--volume", f"{self.config}:/etc/headscale:ro", HEADSCALE, "serve",
        )
        user = wait_until("the Headscale server", self._create_user, 60)
        self.user = str(user["id"])

    def headscale(self, *args):
        return json.loads(
            self.docker.exec(self.server, "headscale", *args, "--output", "json")
        )

    def _create_user(self):
        return self.headscale("users", "create", "acceptance")

    def key(self):
        return self.headscale("preauthkeys", "create", "--user", self.user)["key"]


class Device(NamespaceNode):
    """A node of the tailnet: tailscaled in a container, the daemon beside it.

    A second container holds the network, so that it outlives a restart of
    tailscaled, as the network of a real machine does.
    """

    def __init__(self, tailnet, name, bins, env):
        docker = tailnet.docker
        self.tailnet = tailnet
        self.docker = docker
        self.holder = docker.container(
            f"{name}-net", "--network", tailnet.network, "--hostname", name, "--cap-drop", "ALL",
            "--entrypoint", "sleep", TAILSCALE, "infinity",
        )
        super().__init__(docker.sandbox, name, bins, env, docker.namespace(self.holder))
        self.socket_dir = docker.sandbox.dir / f"{name}-tailscale"
        self.socket_dir.mkdir()
        self.tailscaled = docker.container(
            f"{name}-tailscaled", "--network", f"container:{self.holder}",
            "--device", "/dev/net/tun", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
            "--volume", f"{self.socket_dir}:/var/run/tailscale",
            "--volume", f"{tailnet.config}/tls.crt:/tls.crt:ro",
            "--env", "SSL_CERT_FILE=/tls.crt", "--env", "NO_PROXY=hs.test",
            "--entrypoint", "tailscaled",
            TAILSCALE, "--state=/var/lib/tailscale/tailscaled.state", "--no-logs-no-support",
        )
        # The daemon finds `tailscale` on its PATH, as on a real machine.
        docker("cp", f"{self.tailscaled}:/usr/local/bin/tailscale", self.wrappers / "tailscale.bin")
        command = self.wrappers / "tailscale"
        command.write_text(
            f"#!/bin/sh\nexec '{self.wrappers}/tailscale.bin' "
            f"--socket='{self.socket_dir}/tailscaled.sock' \"$@\"\n"
        )
        command.chmod(0o755)
        self.address = None

    def tailscale(self, *args, timeout=60):
        return self.docker.exec(self.tailscaled, "tailscale", *args, timeout=timeout)

    def tailnet_state(self):
        return json.loads(self.tailscale("status", "--json"))

    def join(self):
        # `Stopped` is its state after a logout that did not reach the server.
        wait_until(f"tailscaled of {self.name}",
                   lambda: self.tailnet_state()["BackendState"] in ("NeedsLogin", "Stopped"), 60)
        self.tailscale(
            "up", "--login-server=https://hs.test", f"--auth-key={self.tailnet.key()}",
            "--accept-dns=false", "--timeout=60s", timeout=90,
        )
        self.address = self.tailnet_state()["TailscaleIPs"][0]

    def reaches(self, other):
        """Does the tailnet carry a ping?"""
        self.tailscale("ping", "--c=1", "--timeout=2s", "--until-direct=false", other.address)
        return True


def scenario(sandbox, report, bins):
    env = clean_env()
    docker = Docker(sandbox)
    nodes = {}
    plugins = []

    def join():
        tailnet = Tailnet(docker)
        for name in ("alice", "bob"):
            nodes[name] = Device(tailnet, name, bins, env)
            nodes[name].join()
        alice, bob = nodes.values()
        interface = alice.execute("ip", "-brief", "address", "show", "tailscale0")
        expect(alice.address in interface, f"no TUN device with {alice.address}: {interface}")
        ping = wait_until(
            "a direct WireGuard path",
            lambda: [line for line in alice.tailscale(
                "ping", "--c=5", "--until-direct=true", bob.address).splitlines()
                if " via " in line and "DERP" not in line],
            60,
        )
        return ping[-1]

    if not report.run("join the tailnet", join):
        return
    # bob does the work.
    alice, bob = nodes["alice"], nodes["bob"]

    def pair_up():
        def tailnet(shown):
            found = [address for address in shown if f"@{bob.address}:" in address]
            expect(found, f"the tailnet address is not shown: {shown}")
            return found[0]

        pair_over_network(bob, alice, address=tailnet)

    def pair():
        for node in (alice, bob):
            node.init("--transport", "tailscale")
        pair_up()

    def start():
        for node in (alice, bob):
            node.start_daemon()
        set_peer_ids(alice, bob)
        plugins.extend(install_plugins(alice, bob))

    def task(text="ping", **options):
        return dispatch(alice, plugins[0], bob, text, **options)

    recovery = Recovery(report, task)

    def mesh_status(node):
        text = node.cli("mesh", "status").decode()
        expect("[tailscale]" in text and "trusted_peer_count:  1" in text, text)
        return True

    def status():
        for node in (alice, bob):
            wait_until(f"mesh.tailscale of {node.name}", lambda: mesh_status(node), 30)

    def answers(node, other):
        paths = node.json("diag", "mesh", "--probe")["peers"][0]["paths"]
        answered = [p for p in paths if p["transport"] == "tailscale" and p.get("rtt_ms")]
        expect(answered and answered[0]["address"].startswith(other.address), f"{paths}")
        return True

    def probe():
        for node, other in ((alice, bob), (bob, alice)):
            wait_until(f"{other.name} in the report of {node.name}",
                       lambda: answers(node, other), ROUND[0])

    def doctor():
        for node in (alice, bob):
            text = node.cli("doctor").decode()
            rows = [line for line in text.splitlines() if " tailscale " in line]
            expect(rows and rows[0].startswith("[ok]"), text)

    def streamed():
        used = stream(alice, plugins[1], bob)
        expect(used == "tailscale", f"the stream used {used}")

    paired = "pair over the tailnet"
    started = "start the daemons, load the plugins"
    report.run(paired, pair)
    report.run(started, start, [paired])
    begin = time.monotonic()
    report.run("entangle mesh status", status, [started])
    report.run("remote task", lambda: recovery.after("start of both daemons", begin, *ROUND),
               ["entangle mesh status"])
    works = ["remote task"]
    report.run("entangle diag mesh --probe", probe, works)
    report.run("entangle doctor", doctor, works)
    report.run("remote stream over mesh.tailscale", streamed, works)

    def restart(node):
        begin = node.restart_daemon()
        return recovery.after(f"restart of the {roles[node.name]}'s daemon", begin, *ROUND)

    def kill():
        begin = kill_during_task(report, alice, plugins[0], bob, *LOST)
        return recovery.after("SIGKILL of the worker during a task", begin, *ROUND)

    def restart_tailscaled(node):
        docker("restart", "--time", "5", node.tailscaled)
        return recovery.after(f"restart of the {roles[node.name]}'s tailscaled", time.monotonic(),
                              *LOGIN)

    def outage():
        end = time.monotonic() + OUTAGE_SECONDS
        bob.execute("ip", "link", "set", "eth0", "down")
        refused(lambda: task(timeout_ms=2000))
        time.sleep(max(0, end - time.monotonic()))
        bob.execute("ip", "link", "set", "eth0", "up")
        begin = time.monotonic()
        # Tells a slow tailnet from a slow daemon.
        wait_until("the tailnet itself", lambda: alice.reaches(bob), 60)
        report.fact("the tailnet answers again after the outage",
                    f"{time.monotonic() - begin:.1f} s")
        return recovery.after(f"{OUTAGE_SECONDS} s without network", begin, *ROUND)

    def logged_out():
        # The connection to the server may be one that the outage before broke.
        # Then `logout` fails, but the device can have forgotten its key.
        try:
            bob.tailscale("logout")
        except CommandFailed as error:
            if "no nodekey to log out" not in error.stderr:
                raise
        return True

    def login():
        before = bob.address
        wait_until("logout", logged_out, 60)
        refused(lambda: task(timeout_ms=2000))
        bob.join()
        expect(bob.address == before, f"the address changed from {before} to {bob.address}")
        return recovery.after("logout and login of the worker", time.monotonic(), *LOGIN)

    roles = {"alice": "submitter", "bob": "worker"}
    report.run("restart of the worker", lambda: restart(bob), works)
    report.run("restart of the submitter", lambda: restart(alice), works)
    report.run("SIGKILL of the worker during a task", kill, works)
    for node in (bob, alice):
        report.run(f"restart of tailscaled of the {roles[node.name]}",
                   lambda: restart_tailscaled(node), works)
    report.run("network outage", outage, works)
    report.run("logout and login", login, works)

    def remove():
        bob.cli("peers", "remove", alice.peer)
        # The refusal, or what alice says when a discovery round came before:
        # the round is refused too, and bob is not a candidate any more.
        for action, reasons in (
            (task, ("we are not in its allowlist", "allowlist did not include local peer")),
            (streamed, ("we are not in its allowlist", "not a tailnet discovery candidate")),
        ):
            text = refused(action)
            expect(any(reason in text for reason in reasons), f"refused for another reason:\n{text}")

    def again():
        pair_up()
        return recovery.after("pairing again", time.monotonic(), *ROUND)

    report.run("a removed peer is refused", remove, works)
    report.run("pairing again after the removal", again, ["a removed peer is refused"])


if __name__ == "__main__":
    parser = arguments(__doc__)
    options = parser.parse_args()
    need("docker", "nsenter", "openssl", root=True)
    programs = binaries(options.bin_dir)
    execute(__file__, options, lambda sandbox, report: scenario(sandbox, report, programs))
