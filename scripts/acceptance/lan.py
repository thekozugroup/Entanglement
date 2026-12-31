#!/usr/bin/env python3
"""Nodes on a real LAN and behind NAT, without Docker.

Builds the networks from network namespaces, bridges and iptables, and runs one
`entangled` in each device's network. The LAN part finds the devices with mDNS,
pairs them with the code, runs tasks and streams, and measures the recovery from
faults. The NAT part records which devices can reach which without a relay.
Needs Linux, root, iproute2 and iptables. No packet leaves the machine.
"""

import time

from lib import (
    CheckFailed, NamespaceNode, Networks, Recovery, STRESS, arguments, binaries, clean_env,
    dispatch, execute, expect, install_plugins, kill_during_task, need, package,
    pair_over_network, public_key, refused, set_peer_ids, stream, wait_until,
)
from smoke_harness import pair as pair_with_files

OUTAGE_SECONDS = 20
PORT = 41641

# A busy machine and one connection attempt that began too early (15 s) are
# part of each limit.
SLACK = 45
KEPT = (SLACK, "the address stays known; one connection attempt may fail first (15 s)")
# docs/operations.md §20: the endpoint follows the peer store within seconds,
# interfaces are checked every 5 s.
FOUND = (15 + SLACK, "the peer must be announced again: up to 15 s for endpoint, interface, mDNS")
LOST = (45, "20 s of silence from the worker, 10 s for a new connection")


def make_nodes(sandbox, networks, bins, names):
    env = clean_env()
    return [
        NamespaceNode(sandbox, name, bins, env, networks.enter(networks.namespace(name)))
        for name in names
    ]


def namespace_of(node):
    return node.enter[-1]


def lan(sandbox, report, bins):
    networks = Networks(sandbox)
    switch = networks.namespace("switch")
    networks.bridge(switch)
    alice, bob, carol = make_nodes(sandbox, networks, bins, ("alice", "bob", "carol"))
    for number, node in enumerate((alice, bob, carol), 1):
        networks.plug(namespace_of(node), "eth0", switch, node.name, f"192.168.7.{number}/24")
        node.init()
    plugins = []
    network = ["local"]

    def cable(node, state):
        networks.ip("link", "set", node.name, state, namespace=switch)

    def task(**options):
        return dispatch(alice, plugins[0], bob, **options)

    def streamed():
        used = stream(alice, plugins[1], bob)
        expect(used in network, f"the stream used {used}")

    recovery = Recovery(report, task)

    def start():
        for node in (alice, bob, carol):
            node.start_daemon()
        set_peer_ids(alice, bob, carol)
        plugins.extend(install_plugins(alice, bob))

    def pair():
        # The daemons run already: a new peer is used without a restart.
        pair_over_network(bob, alice)
        return recovery.after("pairing", time.monotonic(), *FOUND)

    report.run("start the daemons, load the plugins", start)
    report.run("pair with the code over mDNS; remote task", pair,
               ["start the daemons, load the plugins"])
    works = ["pair with the code over mDNS; remote task"]

    def answers(node):
        text = node.cli("mesh", "status").decode()
        expect("[local]" in text and "trusted_peer_count:  1" in text, text)
        paths = node.json("diag", "mesh", "--probe")["peers"][0]["paths"]
        expect(any(p["transport"] == "mdns" and p.get("rtt_ms") for p in paths), f"{paths}")
        return True

    def status():
        for node in (alice, bob):
            wait_until(f"an answer to {node.name}", lambda: answers(node), FOUND[0])
            text = node.cli("doctor").decode()
            expect(" 0 fail" in text, text)

    report.run("entangle mesh status, diag mesh --probe, doctor", status, works)
    report.run("remote stream", streamed, works)

    def stranger():
        # carol trusts bob, but bob never paired with carol.
        key = public_key(bob, alice)
        carol.cli("mesh", "trust", bob.peer, "--public-key-hex", key, "--display-name", "bob")
        path = alice.json("diag", "mesh")["peers"][0]["paths"][0]
        refused(lambda: carol.cli("compute", "stream", plugins[1], "--input", "x\n",
                                  "--peer", f"{key}@{path['address']}"),
                "it does not trust this node")

    report.run("a device that is not paired is refused", stranger, works)

    def unplug():
        end = time.monotonic() + OUTAGE_SECONDS
        cable(bob, "down")
        refused(lambda: task(timeout_ms=2000))
        time.sleep(max(0, end - time.monotonic()))
        cable(bob, "up")
        return recovery.after(f"{OUTAGE_SECONDS} s without the cable", time.monotonic(), *FOUND)

    def restart(node, role):
        return recovery.after(f"restart of the {role}'s daemon", node.restart_daemon(), *FOUND)

    def kill():
        begin = kill_during_task(report, alice, plugins[0], bob, *LOST)
        return recovery.after("SIGKILL of the worker during a task", begin, *FOUND)

    def readdress():
        for verb, address in (("delete", "192.168.7.2/24"), ("add", "192.168.7.77/24")):
            networks.ip("address", verb, address, "dev", "eth0", namespace=namespace_of(bob))
        return recovery.after("a new IP address of the worker", time.monotonic(), *FOUND)

    report.run("cable unplugged and plugged in", unplug, works)
    report.run("restart of the worker", lambda: restart(bob, "worker"), works)
    report.run("restart of the submitter", lambda: restart(alice, "submitter"), works)
    report.run("SIGKILL of the worker during a task", kill, works)
    report.run("the worker gets another IP address", readdress, works)

    def address_book():
        """The same over mesh.iroh alone, with a configured address."""
        use_iroh(bob)
        use_iroh(alice, f"{public_key(bob, alice)}@192.168.7.77:{PORT}")
        network[:] = ["iroh"]
        line = recovery.after("change to mesh.iroh", start_all(bob, alice), *KEPT)
        streamed()
        return line

    report.run("task and stream over mesh.iroh with a configured address", address_book, works)

    def remove():
        bob.cli("peers", "remove", alice.peer)
        refused(task, "it does not trust this node")
        refused(streamed, "it does not trust this node")

    report.run("a removed peer is refused", remove,
               ["task and stream over mesh.iroh with a configured address"])
    for node in (alice, bob, carol):
        report.run(f"the daemon of {node.name} stops cleanly", node.stop_daemon, works)


def use_iroh(node, *peers):
    """Reach peers only at their configured addresses, without a relay."""
    for key, value in (("mesh.transports", "iroh"), ("scheduler.relay", "false"),
                       ("scheduler.bind", f"0.0.0.0:{PORT}"),
                       ("scheduler.peers", ",".join(peers) or "[]")):
        node.cli("config", "set", key, value)


def start_all(*nodes):
    """Start or restart the daemons. Returns the moment of the last start."""
    for node in nodes:
        if node.daemon and node.daemon.poll() is None:
            node.stop_daemon()
        moment = time.monotonic()
        node.start_daemon()
    return moment


def nat(sandbox, report, bins):
    """Devices that know each other's addresses, without a relay: `server` has a
    public address; `home`, `office` and `cabin` are each behind a router that
    masquerades. The router of `cabin` forwards the port of the daemon."""
    networks = Networks(sandbox)
    internet = networks.namespace("internet")
    networks.bridge(internet)
    server, home, office, cabin = nodes = make_nodes(
        sandbox, networks, bins, ("server", "home", "office", "cabin")
    )
    public = {node: f"203.0.113.{number}" for number, node in enumerate(nodes, 1)}
    networks.plug(namespace_of(server), "eth0", internet, "server", f"{public[server]}/24")
    for node in (home, office, cabin):
        router = networks.namespace(f"{node.name}-router")
        networks.plug(router, "wan", internet, node.name, f"{public[node]}/24")
        networks.ip("link", "add", "eth0", "netns", namespace_of(node), "type", "veth",
                    "peer", "name", "lan", "netns", router)
        for namespace, interface, address in ((namespace_of(node), "eth0", "192.168.1.10/24"),
                                              (router, "lan", "192.168.1.1/24")):
            networks.ip("address", "add", address, "dev", interface, namespace=namespace)
            networks.ip("link", "set", interface, "up", namespace=namespace)
        networks.ip("route", "add", "default", "via", "192.168.1.1", namespace=namespace_of(node))
        networks.run(router, "sysctl", "-qw", "net.ipv4.ip_forward=1")
        rules = [
            ("-t", "nat", "-A", "POSTROUTING", "-o", "wan", "-j", "MASQUERADE"),
            # A home router lets nothing in but answers.
            ("-P", "FORWARD", "DROP"),
            ("-A", "FORWARD", "-i", "lan", "-j", "ACCEPT"),
            ("-A", "FORWARD", "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT"),
        ]
        if node is cabin:
            port = ("-i", "wan", "-p", "udp", "--dport", PORT)
            rules += [
                ("-t", "nat", "-A", "PREROUTING", *port, "-j", "DNAT",
                 "--to-destination", f"192.168.1.10:{PORT}"),
                ("-A", "FORWARD", *port, "-j", "ACCEPT"),
            ]
        for rule in rules:
            networks.run(router, "iptables", *rule)
    plugins = []

    def pair():
        for node in nodes:
            node.init()
        for node in (home, office, cabin):
            pair_over_network(
                server, node, bind=f"0.0.0.0:{PORT}",
                address=lambda shown: f"{shown[0].split('@')[0]}@{public[server]}:{PORT}",
            )
        # The code cannot be entered over the network here.
        pair_with_files(home, office)
        pair_with_files(home, cabin)

    def start():
        start_all(*nodes)
        set_peer_ids(*nodes)
        # A daemon measures the round trip to the addresses that it knows. That
        # alone opens its router, so office does not know the server.
        for node, others in ((server, (home, office)), (home, (server, office, cabin)),
                             (office, (home,)), (cabin, ())):
            use_iroh(node, *(f"{public_key(o, node)}@{public[o]}:{PORT}" for o in others))
        start_all(*nodes)
        directory, plugin = package(server, "stress", STRESS)
        plugins.append(plugin)
        for node in nodes:
            if node is not server:
                node.cli("keyring", "add", server.key, "--name", server.name)
            node.cli("plugins", "load", directory)

    def reaches(submitter, worker):
        wait_until(f"a task from {submitter.name} on {worker.name}",
                   lambda: dispatch(submitter, plugins[0], worker), SLACK)

    def does_not_reach(submitter, worker):
        # Longer than the 15 s that one connection attempt takes.
        refused(lambda: dispatch(submitter, plugins[0], worker, timeout_ms=15000),
                "ENTANGLE-E0431", "timed out")

    def neither_way():
        does_not_reach(home, office)
        does_not_reach(office, home)

    def call_back():
        """A router lets packets in from an address that the device has sent to."""
        try:
            reaches(server, home)
            answer = "works while the router remembers the connection"
        except CheckFailed:
            answer = "does not work"
        report.fact("public address to a device behind NAT that knows the address", answer)

    ready = ["start four daemons with configured addresses"]
    report.run("pair over the network and by hand", pair)
    report.run(ready[0], start, ["pair over the network and by hand"])
    report.run("public address to a device behind NAT: does not work",
               lambda: does_not_reach(server, office), ready)
    report.run("behind NAT to a public address: works", lambda: reaches(home, server), ready)
    report.run("the connection back", call_back, ready)
    report.run("between two devices behind NAT: does not work", neither_way, ready)
    report.run("to a device behind NAT with a forwarded port: works",
               lambda: reaches(home, cabin), ready)


if __name__ == "__main__":
    parser = arguments(__doc__)
    parser.add_argument("--part", choices=("lan", "nat"), help="run only this part")
    options = parser.parse_args()
    need("ip", "iptables", "sysctl", root=True)
    programs = binaries(options.bin_dir)

    def scenario(sandbox, report):
        for part in (lan, nat):
            if options.part in (None, part.__name__):
                part(sandbox, report, programs)

    execute(__file__, options, scenario)
