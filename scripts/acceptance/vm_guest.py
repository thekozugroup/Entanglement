#!/usr/bin/env python3
"""The part of vm.py that runs as root inside the virtual machine.

It is not started by hand. vm.py puts it on the disk with the programs; the unit
`acceptance.service` of the image starts it. Each result is one JSON object on a
line of a virtio port.
"""

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time

DISK = Path("/srv/programs")
PORT = Path("/dev/virtio-ports/results")
USER = "tester"
SERVICE_HOME = "/var/lib/entangle"
AS_SERVICE = ["sudo", "-u", "entangle", "env", f"HOME={SERVICE_HOME}"]
CGROUP = Path("/sys/fs/cgroup")
UNIT_GROUP = CGROUP / "system.slice/entangled.service"
USERNS = "kernel.apparmor_restrict_unprivileged_userns"

# Test programs by crate, in the order of the job `cgroup` in ci.yml.
SANDBOX_TESTS = ("entangle_sandbox", "agent_sandbox", "bwrap_lookup", "cgroup_descriptors",
                 "cgroup_supervisor", "egress", "enforcement", "limits")
CGROUP_TESTS = {
    "entangle-sandbox": SANDBOX_TESTS,
    "entangle-runtime": ("native_limits",),
    "entangle-bin": ("control_groups",),
    "entangle-cli": ("agent_limits",),
}
NO_LANDLOCK_TESTS = {
    "entangle-sandbox": SANDBOX_TESTS,
    "entangle-runtime": ("native_e2e", "native_limits"),
    "entangle-cli": ("agent_limits",),
}
DELEGATE = ("Delegate=pids memory", "DelegateSubgroup=tests")
REQUIRE = {"ENTANGLE_REQUIRE_CGROUP_TESTS": "1", "ENTANGLE_REQUIRE_NETNS_TESTS": "1"}


class Failed(Exception):
    pass


def expect(condition, message):
    if not condition:
        raise Failed(message)


def parse_tests(text):
    """The results in the output of a test program that ran with
    `--show-output`: names that passed, names that failed, and the lines with
    which a test says that it skips something, each with the name of the test."""
    passed = re.findall(r"^test (\S+)(?: - should panic)? \.\.\. ok$", text, re.MULTILINE)
    # A test program that is killed prints no list of failures.
    failed = re.findall(r"^test (\S+)(?: - should panic)? \.\.\. FAILED$", text, re.MULTILINE)
    skipped = []
    test = None
    for line in text.splitlines():
        header = re.fullmatch(r"---- (\S+) stdout ----", line)
        if header:
            test = header[1]
        elif re.search(r"\bskip(ping|ped)\b", line) and not line.startswith("test "):
            skipped.append((test, line.strip()))
    return passed, failed, skipped


def finished(text):
    return re.search(r"^test result: ", text, re.MULTILINE) is not None


def documented_commands(markdown, heading):
    """The commands of the first `bash` block below `heading`."""
    section = markdown.split(f"\n{heading}\n", 1)[1]
    block = section.split("```bash\n", 1)[1].split("\n```", 1)[0]
    return [line for line in block.splitlines() if line.strip() and not line.startswith("#")]


def documented_profile(markdown):
    """The AppArmor profile in docs/operations.md §12."""
    found = re.search(r"^```\n(abi <abi/.*?^\}\n)```$", markdown, re.MULTILINE | re.DOTALL)
    return found[1]


class Guest:
    def __init__(self, out, root, only=()):
        self.out = out
        self.root = root
        self.only = only
        self.log = []

    def send(self, **record):
        self.out.write(json.dumps(record) + "\n")
        self.out.flush()

    def note(self, name, value):
        self.send(note=name, value=value)

    def check(self, name, action):
        """Run one check. The commands it ran and what they printed go with the
        result."""
        self.log = []
        started = time.monotonic()
        try:
            status, detail = "PASS", action() or ""
        except Exception as error:  # every failure is a line of the report
            status, detail = "FAIL", f"{type(error).__name__}: {error}"
        self.send(check=name, status=status, detail=detail, log="\n".join(self.log),
                  seconds=round(time.monotonic() - started, 1))
        return status == "PASS"

    def run(self, argv, timeout=300, cwd=None, ok=True):
        """Run a command to its end. Returns (exit status, stdout and stderr)."""
        argv = [str(arg) for arg in argv]
        self.log.append(f"$ {shlex.join(argv)}")
        try:
            done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=timeout, cwd=cwd or self.root)
            status, text = done.returncode, done.stdout.decode(errors="replace")
        except subprocess.TimeoutExpired as error:
            text = (error.stdout or b"").decode(errors="replace")
            status = f"none, stopped after {timeout} s"
        self.log.append(f"{text.rstrip()}\n[exit status {status}]")
        if ok:
            expect(status == 0, f"{shlex.join(argv)}: exit status {status}: {text.strip()[-300:]}")
        return status, text

    # Test programs

    def in_unit(self, argv, properties=(), env=None, cwd=None, timeout=1800):
        """Run a program as the ordinary user in a transient service, as the job
        `cgroup` does."""
        env = {"PATH": f"{DISK}/bin:/usr/bin:/bin", "HOME": f"/home/{USER}",
               # Cargo sets it for the tests of the CLI.
               "CARGO_BIN_EXE_entangle": str(self.root / "target/debug/entangle"),
               **(env or {})}
        unit = f"acceptance-{time.monotonic_ns()}.service"
        command = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect", f"--unit={unit}",
                   f"--uid={USER}", f"--working-directory={cwd or self.root}"]
        for one in properties:
            command += ["-p", one]
        for name, value in env.items():
            command += ["-E", f"{name}={value}"]
        try:
            return self.run([*command, *argv], timeout=timeout, ok=False)
        finally:
            subprocess.run(["systemctl", "stop", unit], stderr=subprocess.DEVNULL, check=False)

    def test_program(self, crate, name, properties, env):
        """Run one test program. A test that fails is run three more times
        alone: this machine is emulated, and short time limits can pass."""
        def run(*options):
            _, text = self.in_unit([DISK / "tests" / name, "--show-output", *options],
                                   properties, env, self.root / "crates" / crate)
            return text

        text = run()
        passed, failed, skipped = parse_tests(text)
        expect(finished(text), "the test program did not come to its end")
        broken = []
        for test in failed:
            if len(failed) > 5:  # not a matter of time
                broken.append(test)
                continue
            again = sum(parse_tests(run("--exact", test))[0] == [test] for _ in range(3))
            if again < 3:
                broken.append(f"{test} (alone {again} of 3)")
        detail = f"{len(passed)} passed"
        if failed:
            detail += f", failed: {', '.join(broken)}" if broken else ""
            late = [t for t in failed if not any(b.startswith(f"{t} ") for b in broken)]
            detail += f", passed only alone: {', '.join(late)}" if late else ""
        for test, line in skipped:
            self.note(f"{name}: {test}", line)
        if skipped:
            detail += f", {len(skipped)} skipped something"
        expect(not broken, detail)
        return detail

    def test_programs(self, label, programs, properties, env):
        for crate, names in programs.items():
            for name in names:
                if self.only and name not in self.only:
                    continue
                self.check(f"{label}: {crate} {name}",
                           lambda c=crate, n=name: self.test_program(c, n, properties, env))

    def nothing_left(self):
        left = [str(p) for p in CGROUP.rglob("entangle*") if p.is_dir() and p != UNIT_GROUP]
        expect(not left, f"groups left behind: {left}")

    # The unit

    def groups(self):
        return sorted(p for p in UNIT_GROUP.glob("entangle.*") if p.is_dir())

    def wait(self, what, probe, seconds=120):
        end = time.monotonic() + seconds
        while True:
            value = probe()
            if value:
                return value
            expect(time.monotonic() < end, f"{what}: not within {seconds} s")
            time.sleep(0.1)

    def service(self, *args, ok=True, timeout=300):
        """The CLI, as docs/install.md runs it against the unit."""
        return self.run([*AS_SERVICE, "entangle", *args], timeout=timeout, ok=ok, cwd="/")

    def main_pid(self):
        text = self.run(["systemctl", "show", "-P", "MainPID", "entangled"])[1]
        return int(text)

    def journal(self):
        return self.run(["journalctl", "-u", "entangled", "--no-pager", "-o", "cat"])[1]

    def warnings(self):
        """What the last start of the daemon said about native plugins."""
        lines = self.journal().split("entangled starting")[-1].splitlines()
        found = []
        for line in lines:
            if '"level":"WARN"' in line or "limits of native" in line:
                found.append(json.loads(line)["fields"])
        return " | ".join(f"{f.get('message')} {f.get('sandbox', '')}".strip() for f in found)

    def answers(self):
        self.wait("the daemon answers",
                  lambda: self.service("plugins", "list", ok=False)[0] == 0)

    def install(self):
        commands = documented_commands((self.root / "docs/install.md").read_text(),
                                       "## 4. systemd (bare-metal Linux)")
        for command in commands:
            self.run(["bash", "-c", command])
        self.answers()
        return f"{len(commands)} commands"

    def package(self, name, program):
        """Sign `program` as a native plugin of the user of the unit."""
        directory = Path(SERVICE_HOME) / name
        self.run(["chown", "-R", "entangle:entangle", directory])
        self.service("plugins", "build", str(directory), "--bin", str(DISK / "bin" / program),
                     "--key", f"{SERVICE_HOME}/.entangle/publishers/acceptance.key")
        return str(directory / "dist")

    def example(self):
        """The example of a native plugin. Only the manifest: with a Cargo.toml
        beside it `plugins build` wants cargo."""
        self.service("keys", "gen", "--label", "acceptance", "--trust")
        directory = Path(SERVICE_HOME) / "native-echo"
        directory.mkdir()
        shutil.copy(self.root / "examples/native-echo/entangle.toml", directory)
        return self.package("native-echo", "native-echo")

    def packages(self):
        self.service("plugins", "load", self.example())
        self.service("plugins", "load", self.testchild(
            "probe", "\n[limits]\nmemory-mb = 256\nmax-processes = 20\ncpu-time-secs = 20\n"))

    def networked(self):
        return self.testchild("networked", '"net.wan" = { hosts = ["example.com:443"] }\n')

    def testchild(self, name, tables):
        """The helper program of the sandbox tests as a plugin."""
        directory = Path(SERVICE_HOME) / name
        directory.mkdir()
        (directory / "entangle.toml").write_text(
            f'[plugin]\nid = "PUBLISHER_PLACEHOLDER/{name}@0.1.0"\nversion = "0.1.0"\n'
            f'tier = 5\nruntime = "native"\ndescription = "acceptance test"\n\n[capabilities]\n{tables}')
        return self.package(name, "testchild")

    def call(self, plugin, request, ok=True, timeout_ms=120000):
        status, text = self.service("plugins", "invoke", plugin, "--input", request,
                                    "--timeout-ms", str(timeout_ms), "--raw", ok=False)
        expect((status == 0) == ok, f"{plugin} {request}: exit status {status}: {text.strip()}")
        return text

    def during(self, request, look, plugin="probe", timeout_ms=300000):
        """Start a call and use `look` on its control group while it runs."""
        argv = [*AS_SERVICE, "entangle", "plugins", "invoke", plugin, "--input", request,
                "--timeout-ms", str(timeout_ms)]
        self.log.append(f"$ {shlex.join(argv)} &")
        proc = subprocess.Popen(argv, cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
        try:
            group = self.wait("the call has a control group", lambda: next(
                (g for g in self.groups() if self.members(g)), None))
            result = look(group)
            try:
                text = proc.communicate(timeout=120)[0].decode(errors="replace")
            except subprocess.TimeoutExpired:
                raise Failed("the call did not end") from None
            self.log.append(f"{text.rstrip()}\n[exit status {proc.returncode}]")
            return result, proc.returncode, text
        finally:
            proc.kill()
            proc.wait()

    @staticmethod
    def members(group):
        try:
            return (group / "cgroup.procs").read_text().split()
        except OSError:
            return []

    def no_group_left(self):
        self.wait("the groups of the calls are removed", lambda: not self.groups(), 30)

    def limits_of_a_call(self):
        def look(group):
            return {name: (group / name).read_text().strip()
                    for name in ("pids.max", "memory.max", "memory.swap.max", "memory.oom.group")
                    if (group / name).exists()}
        limits, status, text = self.during("sleep:3000", look)
        expect(status == 0 and "slept" in text, text)
        expect(limits["pids.max"] == "20", str(limits))
        expect(limits["memory.max"] == str(256 << 20), str(limits))
        expect(limits.get("memory.swap.max", "0") == "0", str(limits))
        self.no_group_left()
        return ", ".join(f"{name} {value}" for name, value in limits.items())

    def refused_at(self, request, code):
        text = self.call("probe", request, ok=False)
        expect(code in text, text)
        self.no_group_left()
        return next(line for line in text.splitlines() if code in line)[:200]

    def number_of_threads(self):
        text = self.call("probe", "threads:60")
        expect(text.strip() == "19", f"the plugin could start {text.strip()} threads, not 19")
        self.no_group_left()

    def end_of_a_call(self):
        """What the plugin left running ends with the call."""
        before = set(self.pids("probe"))
        text = self.call("probe", "linger")
        expect(text.strip() == "lingering", text)
        self.no_group_left()
        expect(set(self.pids("probe")) <= before, "a process of the plugin is left")

    @staticmethod
    def pids(name):
        found = []
        for entry in Path("/proc").iterdir():
            if entry.name.isdigit():
                try:
                    if name in os.readlink(entry / "exe"):
                        found.append(entry.name)
                except OSError:
                    pass
        return found

    def restart_with_plugins(self):
        old = self.main_pid()
        self.run(["systemctl", "restart", "entangled"])
        self.answers()
        expect(self.main_pid() != old, "the daemon was not restarted")
        self.wait("the plugins are back",
                  lambda: "native-echo" in self.service("plugins", "list", ok=False)[1])
        self.wait("native-echo answers", lambda: "again" in self.service(
            "plugins", "invoke", "native-echo", "--input", "again", "--raw", ok=False)[1])
        self.no_group_left()

    def stop_during(self, action):
        """`action` on the unit while a call runs: no process and no group stays."""
        started = []

        def look(group):
            members = self.members(group)
            started.append(time.monotonic())
            self.run(action)
            started.append(time.monotonic())
            alive = [pid for pid in members if Path(f"/proc/{pid}").exists()]
            expect(not alive, f"processes of the call still run: {alive}")
            return group
        group, status, text = self.during("sleep:300000", look)
        expect(status != 0, f"the call succeeded: {text}")
        expect(not group.exists(), f"{group} is left")
        return f"{started[1] - started[0]:.1f} s; the caller sees: {text.strip().splitlines()[0]}"

    def stopped(self):
        detail = self.stop_during(["systemctl", "stop", "entangled"])
        text = self.run(["systemctl", "show", "-P", "Result", "entangled"])[1].strip()
        expect(text == "success", f"Result={text}")
        expect(not UNIT_GROUP.exists(), f"{UNIT_GROUP} is left")
        self.run(["systemctl", "start", "entangled"])
        self.answers()
        return detail

    def status_commands(self):
        text = self.run(["systemctl", "status", "--no-pager", "entangled"])[1]
        expect("active (running)" in text, text)
        self.service("mesh", "status")
        status, text = self.service("doctor", ok=False)
        expect(status == 0, text)

    def limits_line(self):
        line = next((line for line in self.journal().splitlines()
                     if "limits of native plugins:" in line), None)
        expect(line, "the daemon did not log its limits")
        expect("no cgroup" not in line and "no pids" not in line and "no memory" not in line, line)
        return re.sub(r"\x1b\[[0-9;]*m", "", line).split("limits of native plugins:")[1].strip()

    def unit_part(self):
        if not self.check("B: the steps of docs/install.md section 4", self.install):
            return
        self.check("B: status, doctor and mesh status of the unit", self.status_commands)
        if not self.check("B: native plugins are built and loaded", self.packages):
            return
        self.check("B: the daemon logs which limits hold", self.limits_line)
        self.check("B: the example native-echo answers",
                   lambda: expect("hello" in self.call("native-echo", "hello"), "no echo"))
        self.check("B: a call has a group with its limits", self.limits_of_a_call)
        self.check("B: no more threads than the limit", self.number_of_threads)
        self.check("B: memory of all processes together", lambda: self.refused_at(
            "memory:2:140", "ENTANGLE-E0991"))
        self.check("B: CPU time of all processes together",
                   lambda: self.refused_at("spin:3", "ENTANGLE-E0968"))
        self.check("B: nothing of a call is left", self.end_of_a_call)
        self.check("B: restart with plugins loaded", self.restart_with_plugins)
        self.check("B: restart while a call runs",
                   lambda: self.stop_during(["systemctl", "restart", "entangled"]))
        self.answers()
        self.check("B: stop while a call runs", self.stopped)
        self.check("B: an agent session in a unit of the user", self.session_of_a_user)

    # The parts

    def facts(self):
        self.run(["sysctl", "-w", f"{USERNS}=0"])
        text = self.run([self.root / "target/debug/entangle", "print-platform"])[1]
        self.note("kernel", os.uname().release)
        self.note("security modules", Path("/sys/kernel/security/lsm").read_text().strip())
        self.note("platform", " | ".join(line.strip() for line in text.splitlines()))

    def tests_part(self):
        self.test_programs("A", CGROUP_TESTS, DELEGATE, REQUIRE)
        self.check("A: no control group is left", self.nothing_left)

        def without():
            _, text = self.in_unit([DISK / "tests/native_limits", "--show-output"], (), REQUIRE,
                                   self.root / "crates/entangle-runtime")
            passed, failed, _ = parse_tests(text)
            expect(finished(text), "the test program did not come to its end")
            required = "ENTANGLE_REQUIRE_CGROUP_TESTS=1, but "
            expect("a_call_runs_in_a_group_or_not_at_all" in failed and required in text,
                   f"passed: {passed}")
            return next(line for line in text.splitlines() if required in line)[:200]
        self.check("A: without delegation the tests fail and do not skip", without)

    def ubuntu_part(self):
        """What a host says with the default of Ubuntu, and with the profile
        that docs/operations.md gives."""
        self.install()
        self.packages()
        self.run(["sysctl", "-w", f"{USERNS}=1"])
        self.run(["systemctl", "restart", "entangled"])
        self.answers()

        def say(where):
            _, text = self.service("doctor", ok=False)
            for line in text.splitlines():
                if re.search(r"sandbox|network|userns|namespace", line):
                    self.note(f"doctor {where}", line.strip())
            return text
        self.check("C: native-echo answers with the default of Ubuntu",
                   lambda: expect("hello" in self.call("native-echo", "hello"), "no echo"))
        self.check("C: a call has a group with its limits", self.limits_of_a_call)
        self.check("C: doctor with the default of Ubuntu", lambda: say("restricted") and "")
        net = self.networked()

        def refused():
            status, text = self.service("plugins", "load", net, ok=False)
            expect(status != 0 and "ENTANGLE-E0672" in text, text)
            return next(line for line in text.splitlines() if "ENTANGLE-E0672" in line)[:200]
        self.check("C: a plugin with a network grant is refused", refused)
        self.check("C: an agent with the default of Ubuntu", lambda: self.agent("restricted"))
        self.note("journal restricted", self.warnings())

        def profile():
            text = documented_profile((self.root / "docs/operations.md").read_text())
            for name in ("entangled", "entangle"):
                Path(f"/etc/apparmor.d/{name}").write_text(
                    text.replace("entangled", name) if name == "entangle" else text)
                self.run(["apparmor_parser", "-r", f"/etc/apparmor.d/{name}"])
            self.run(["systemctl", "restart", "entangled"])
            self.answers()
            pid = self.main_pid()
            label = Path(f"/proc/{pid}/attr/current").read_text().strip()
            expect(label.startswith("entangled"), f"the daemon runs as {label}")
            return label
        self.check("C: the profile of docs/operations.md section 12", profile)
        self.check("C: doctor with the profile", lambda: say("with profile") and "")
        self.check("C: native-echo answers with the profile",
                   lambda: expect("hello" in self.call("native-echo", "hello"), "no echo"))
        self.check("C: a plugin with a network grant loads with the profile",
                   lambda: self.service("plugins", "load", net) and "")
        self.check("C: an agent with the profile", lambda: self.agent("with profile"))
        self.note("journal with the profile", self.warnings())

    def agent_command(self, script):
        """A project of the ordinary user, and the command that starts a session
        there with a shell script as the agent."""
        project = Path(f"/home/{USER}/project-{time.monotonic_ns()}")
        project.mkdir()
        (project / ".git").mkdir()
        (project / "mcp.json").write_text("{}")
        agent = project / "agent.sh"
        agent.write_text(f"#!/bin/sh\n{script}\n")
        agent.chmod(0o755)
        self.run(["chown", "-R", USER, project])
        return project, ["/usr/local/bin/entangle", "agent", "run", "claude-code",
                         "--config", project / "mcp.json", "--bin", agent]

    def session_of_a_user(self):
        """The command of docs/agents.md, "Limits of a session", without a
        terminal: the user's own systemd gives the control group."""
        # Two processes, each below the limit.
        half = "head -c 80000000 /dev/zero | tail -c 80000000 | wc -c"
        project, argv = self.agent_command(
            f"setsid sleep 4242 &\necho agent-runs\n({half}) &\none=$!\n({half}) &\n"
            "wait $one $!\nexit 0")
        uid = os.stat(f"/home/{USER}").st_uid
        self.run(["systemctl", "start", f"user@{uid}.service"])
        _, text = self.run(
            ["sudo", "-u", USER, "env", f"HOME=/home/{USER}", f"XDG_RUNTIME_DIR=/run/user/{uid}",
             "systemd-run", "--user", "--pipe", "--wait", "--quiet", "--same-dir",
             "-p", "Delegate=pids memory", "-p", "DelegateSubgroup=cli",
             *argv, "--sandbox-cgroup", "--sandbox-max-cpu-secs", "36000",
             "--sandbox-max-memory-mb", "100", "--sandbox-max-processes", "50"], cwd=project)
        expect("agent-runs" in text, text)
        expect("no control group" not in text, text)
        self.note("agent in a unit of the user", " | ".join(
            line for line in text.splitlines() if line.startswith(("sandbox", "warning", "limits"))))
        killed = next((line for line in text.splitlines() if "at its memory limit" in line), None)
        expect(killed, "the session does not say that its memory limit was reached")
        left = subprocess.run(["pgrep", "-f", "sleep 4242"], stdout=subprocess.PIPE, check=False)
        expect(left.returncode == 1, "a process of the session still runs")
        return killed[:200]

    def agent(self, where):
        """`entangle agent run` where the host has these settings."""
        project, argv = self.agent_command("echo agent-runs\nls /sys/class/net")
        status, text = self.in_unit(argv, cwd=project)
        for line in text.splitlines():
            if line.startswith(("sandbox", "warning")):
                self.note(f"agent {where}", line[:600])
        expect(status == 0 and "agent-runs" in text, text)
        strict, text = self.in_unit([*argv, "--require-sandbox"], cwd=project)
        return "with --require-sandbox: " + ("starts" if strict == 0 else next(
            (line for line in text.splitlines() if "ENTANGLE-E" in line), text)[:200])

    def no_landlock_part(self):
        modules = Path("/sys/kernel/security/lsm").read_text()
        self.check("D: the kernel runs without Landlock",
                   lambda: expect("landlock" not in modules, modules))
        self.test_programs("D", NO_LANDLOCK_TESTS, DELEGATE, {"ENTANGLE_REQUIRE_CGROUP_TESTS": "1"})

        def without():
            """packaging/entangled.service: native plugins do not run there."""
            self.install()
            for line in self.service("doctor", ok=False)[1].splitlines():
                if "sandbox" in line:
                    self.note("doctor of the unit", line.strip())
            where = "load"
            status, text = self.service("plugins", "load", self.example(), ok=False)
            if status == 0:
                where = "call"
                status, text = self.service("plugins", "invoke", "native-echo", "--input",
                                            "hello", ok=False)
            expect(status != 0 and "ENTANGLE-E07" in text, text)
            return f"{where}: " + next(
                line for line in text.splitlines() if "ENTANGLE-E07" in line)[:300]
        self.check("D: native plugins do not run in the unit", without)


PARTS = {"tests": Guest.tests_part, "unit": Guest.unit_part, "ubuntu": Guest.ubuntu_part,
         "no-landlock": Guest.no_landlock_part}


def main():
    options = json.loads((DISK / "options.json").read_text())
    line = Path("/proc/cmdline").read_text()
    parts = re.search(r"\bacceptance\.parts=(\S+)", line)[1]
    only = re.search(r"\bacceptance\.only=(\S+)", line)
    root = Path(options["root"])
    root.mkdir(parents=True, exist_ok=True)
    if root.parts[1] == "home":
        # As Ubuntu makes a home directory: closed to the user of the unit.
        home = Path(*root.parts[:3])
        shutil.chown(home, USER, USER)
        home.chmod(0o750)
    subprocess.run(["mount", "--bind", str(DISK / "tree"), str(root)], check=True)
    with PORT.open("w") as out:
        guest = Guest(out, root, only[1].split(",") if only else ())
        guest.check("the machine starts", guest.facts)
        for part in parts.split(","):
            try:
                PARTS[part](guest)
            except Exception as error:
                guest.send(check=f"part {part}", status="FAIL", seconds=0, detail=str(error),
                           log="\n".join(guest.log))
        guest.send(end=True)


if __name__ == "__main__":
    sys.exit(main())
