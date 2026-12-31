"""python3 -m unittest discover -s scripts/tests"""

import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ACCEPTANCE = Path(__file__).resolve().parents[1] / "acceptance"
sys.path.insert(0, str(ACCEPTANCE))

import lib  # noqa: E402

# A scenario that creates containers and waits. `docker` is the fake below.
CHILD = """
import argparse, sys, time
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import lib
def scenario(sandbox, report):
    docker = lib.Docker(sandbox)
    docker.image("img:1")
    docker.network("--internal")
    docker.container("one", "img:1")
    print("ready", flush=True)
    time.sleep(60)
lib.execute("child.py", argparse.Namespace(json=None, keep=False), scenario)
"""
# Writes its arguments to a file. `image inspect` fails as for a missing image.
FAKE_DOCKER = """#!/bin/sh
echo "$*" >> "$FAKE_DOCKER_LOG"
[ "$1 $2" != "image inspect" ]
"""


def script(name):
    """Import an acceptance script, whose name is not a module name."""
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ACCEPTANCE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def silent_report():
    return lib.AcceptanceReport("test", progress=io.StringIO())


class Clock:
    """Time that passes only while someone waits."""

    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def pause(self, seconds):
        self.now += seconds


class WaitUntil(unittest.TestCase):
    def wait(self, probe, seconds):
        clock = Clock()
        try:
            return lib.wait_until("it", probe, seconds, 1, clock, clock.pause), clock.now
        except lib.CheckFailed as error:
            return str(error), clock.now

    def test_returns_the_first_true_value(self):
        answers = iter([None, 0, "ready", "too late"])
        self.assertEqual(self.wait(lambda: next(answers), 10), ("ready", 2.0))

    def test_ends_at_the_limit_with_the_last_reason(self):
        def probe():
            raise lib.CheckFailed("no route")
        text, waited = self.wait(probe, 2.5)
        self.assertEqual(waited, 2.5)
        self.assertIn("it: not within 2.5 s", text)
        self.assertIn("no route", text)

    def test_tries_once_without_time_and_passes_other_errors_on(self):
        self.assertEqual(self.wait(lambda: "at once", 0), ("at once", 0))
        with self.assertRaises(ZeroDivisionError):
            self.wait(lambda: 1 / 0, 10)


class Reports(unittest.TestCase):
    def test_a_time_above_its_limit_fails_the_check_and_is_kept(self):
        report = silent_report()
        self.assertTrue(report.run("fast", lambda: report.measured("a", 1, 2, "why")))
        self.assertFalse(report.run("slow", lambda: report.measured("b", 3, 2, "because")))
        document = json.loads(json.dumps(report.document()))
        self.assertFalse(document["ok"])
        self.assertEqual([c["status"] for c in document["checks"]], ["PASS", "FAIL"])
        self.assertEqual([t["seconds"] for t in document["times"]], [1, 3])
        self.assertIn("because", report.times_table())

    def test_recovery_counts_failed_attempts(self):
        report = silent_report()
        attempts = iter([lib.CheckFailed("refused"), None])

        def attempt():
            error = next(attempts)
            if error:
                raise error
        line = lib.Recovery(report, attempt).after("restart", lib.time.monotonic(), 30, "why")
        self.assertIn("2 attempts", line)

    def test_execute_writes_the_report_and_exits_with_the_result(self):
        def passes(_sandbox, report):
            report.run("one", lambda: None)

        def breaks(_sandbox, _report):
            raise lib.CheckFailed("no network")
        with tempfile.TemporaryDirectory() as directory:
            for scenario, code, checks in ((passes, 0, ["one"]), (breaks, 1, ["scenario"])):
                path = Path(directory) / "report.json"
                options = argparse.Namespace(json=path, keep=False)
                with (self.assertRaises(SystemExit) as ended,
                      contextlib.redirect_stdout(io.StringIO()),
                      contextlib.redirect_stderr(io.StringIO())):
                    lib.execute("x/some.py", options, scenario)
                document = json.loads(path.read_text())
                self.assertEqual(ended.exception.code, code)
                self.assertEqual(document["script"], "some")
                self.assertEqual([c["name"] for c in document["checks"]], checks)

    def test_a_report_that_cannot_be_written_stops_the_run_at_its_start(self):
        with tempfile.TemporaryDirectory() as directory:
            for path in (Path(directory) / "missing/report.json", Path(directory)):
                options = argparse.Namespace(json=path, keep=False)
                scenario = mock.Mock()
                with (self.subTest(path), self.assertRaises(SystemExit) as ended,
                      contextlib.redirect_stdout(io.StringIO()),
                      contextlib.redirect_stderr(io.StringIO())):
                    lib.execute("x/some.py", options, scenario)
                self.assertIn(str(path), str(ended.exception))
                scenario.assert_not_called()


class Refusals(unittest.TestCase):
    @staticmethod
    def fails():
        raise lib.CommandFailed(["entangle"], "exit status 1", b"", b"ENTANGLE-E0320: no trust")

    def test_the_message_must_have_every_fragment(self):
        lib.refused(self.fails, "E0320", "trust")
        with self.assertRaisesRegex(lib.CheckFailed, "E0999"):
            lib.refused(self.fails, "E0320", "E0999")

    def test_success_is_a_failed_check(self):
        with self.assertRaisesRegex(lib.CheckFailed, "not refused"):
            lib.refused(lambda: "done", "E0320")


class Limits(unittest.TestCase):
    """The limits notice the loss of the behaviour that they give as reason."""

    def test_a_lost_worker_is_noticed_by_the_rule_of_the_task(self):
        limit, _ = lib.LOST
        self.assertGreater(limit, lib.LOST_AFTER)
        # A fixed 20 s of silence, of which up to 5 s passed before the kill.
        self.assertLess(limit, 15)

    def test_the_tailnet_is_found_before_the_regular_round(self):
        self.assertLess(script("tailnet").ROUND[0], 60 - 10)


class PluginProjects(unittest.TestCase):
    def test_a_built_plugin_needs_no_cargo_project(self):
        source = lib.REPO / "examples/hash-it"
        with tempfile.TemporaryDirectory() as directory:
            built = Path(directory) / "plugin.wasm"
            project, options = lib.plugin_project(source, built, Path(directory) / "scratch")
            self.assertEqual(options, ["--wasm", built.resolve()])
            self.assertEqual(project.name, "hash-it")
            self.assertEqual(os.listdir(project), ["entangle.toml"])
        self.assertEqual(lib.plugin_project(source, None, Path("unused")), (source, []))


@unittest.skipUnless(sys.platform == "linux", "the scripts need Linux")
class Processes(unittest.TestCase):
    def test_programs_run_behind_the_prefix_with_their_arguments(self):
        with tempfile.TemporaryDirectory() as directory, lib.Sandbox() as sandbox:
            program = Path(directory) / "entangle"
            program.write_text("#!/bin/sh\nprintf '%s|' \"$PLACE\" \"$@\"\n")
            program.chmod(0o755)
            node = lib.NamespaceNode(sandbox, "a", [program, program], lib.clean_env(),
                                     ["env", "PLACE=in here"])
            self.assertEqual(node.cli("two words", "$HOME"), b"in here|two words|$HOME|")

    def test_an_image_that_was_there_stays(self):
        with lib.Sandbox() as sandbox, mock.patch.object(lib.Docker, "__call__") as call:
            lib.Docker(sandbox).image("img:1")
        call.assert_called_once_with("image", "inspect", "img:1")

    def test_what_could_not_be_removed_is_named(self):
        answers = {
            "network": "Error response from daemon: network x not found",
            "image": "Error response from daemon: conflict: unable to remove img:1, in use",
            "netns": "Cannot remove namespace file \"/run/netns/x\": No such file or directory",
            "rm": "Error response from daemon: No such container: x",
            "timeout": "",
        }

        def fails(_sandbox, argv, **_):
            what = next(word for word in answers if word in argv)
            raise lib.CommandFailed(argv, "exit status 1", b"", answers[what].encode())
        said = io.StringIO()
        with (contextlib.redirect_stderr(said), mock.patch.object(lib.Sandbox, "run", fails),
              lib.Sandbox() as sandbox):
            docker = lib.Docker(sandbox)
            for command in (("rm", "x"), ("network", "rm", "x"), ("image", "rm", "img:1"),
                            ("timeout",)):
                docker.remove_later(*command)
            with self.assertRaises(lib.CommandFailed):
                lib.Networks(sandbox).namespace("a")
        said = said.getvalue()
        self.assertEqual(said.count("clean-up failed"), 2, said)
        self.assertIn("docker image rm img:1", said)
        self.assertIn("docker timeout", said)

    def test_a_stop_signal_removes_what_the_run_created(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            with tempfile.TemporaryDirectory() as directory:
                log = Path(directory) / "log"
                fake = Path(directory) / "docker"
                fake.write_text(FAKE_DOCKER)
                fake.chmod(0o755)
                child = subprocess.Popen(
                    [sys.executable, "-c", CHILD, str(ACCEPTANCE)], stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, text=True,
                    env={**os.environ, "FAKE_DOCKER_LOG": str(log),
                         "PATH": f"{directory}{os.pathsep}{os.environ['PATH']}"},
                )
                self.assertEqual(child.stdout.readline(), "ready\n")
                child.send_signal(signum)
                child.communicate(timeout=60)
                self.assertEqual(child.returncode, 128 + signum)
                calls = log.read_text().splitlines()
            network = calls[2].split()[-1]
            self.assertTrue(network.startswith(lib.PREFIX))
            # The last thing created is removed first.
            self.assertEqual(calls[-3:], [
                f"rm --force --volumes {network}-one", f"network rm {network}", "image rm img:1",
            ])


class Archives(unittest.TestCase):
    """What release-archive.py checks before it unpacks anything."""

    @classmethod
    def setUpClass(cls):
        cls.script = script("release-archive")

    def test_the_version_comes_from_the_name(self):
        target = "x86_64-unknown-linux-gnu"
        self.assertEqual(
            self.script.version_of(Path(f"entanglement-v1.2.3-rc.1-{target}.tar.gz"), target),
            "v1.2.3-rc.1",
        )
        for name in (f"entanglement-1.2.3-{target}.tar.gz", f"entanglement-v1.2-{target}.tar.gz",
                     "entanglement-v1.2.3-aarch64-apple-darwin.tar.gz", "other.tar.gz"):
            with self.subTest(name), self.assertRaises(self.script.layout.ReleaseError):
                self.script.version_of(Path(name), target)

    def test_the_checksum_file_must_match_name_and_content(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "a.tar.gz"
            archive.write_bytes(b"content")
            digest = hashlib.sha256(b"content").hexdigest()
            sidecar = Path(directory) / "a.tar.gz.sha256"

            def check():
                self.script.check_sidecar(archive, ".sha256", self.script.package.sha256)
            sidecar.write_text(f"{digest}  a.tar.gz\n")
            check()
            for text in (f"{digest}  b.tar.gz\n", f"{'0' * 64}  a.tar.gz\n", ""):
                sidecar.write_text(text)
                with self.subTest(text), self.assertRaises(lib.CheckFailed):
                    check()

    def test_nothing_of_an_archive_with_another_checksum_is_unpacked(self):
        target = self.script.smoke.host_target()
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / f"entanglement-v0.1.0-{target}.tar.gz"
            archive.write_bytes(b"content")
            sidecar = archive.with_name(archive.name + ".sha256")
            options = argparse.Namespace(archive=archive, build_from=None, plugin_binary=None)
            for text in (f"{'0' * 64}  {archive.name}\n", None):
                sidecar.write_text(text) if text else sidecar.unlink()
                report = silent_report()
                with (self.subTest(text), lib.Sandbox() as sandbox,
                      mock.patch.object(self.script.smoke, "unpack") as unpack):
                    self.script.scenario(sandbox, report, options)
                    unpack.assert_not_called()
                self.assertEqual([row[:2] for row in report.rows], [("checksums", "FAIL")])


class DockerSocket(unittest.TestCase):
    def test_the_directory_of_the_socket_is_the_real_one(self):
        with tempfile.TemporaryDirectory() as directory:
            real = Path(directory).resolve() / "run"
            real.mkdir()
            link = Path(directory) / "var-run"
            link.symlink_to(real)
            with mock.patch.dict(os.environ, DOCKER_HOST=f"unix://{link}/docker.sock"):
                module = script("docker-plugin")
                self.assertEqual(module.socket_path(), link / "docker.sock")
                self.assertEqual(module.socket_directory(), real)


class Scripts(unittest.TestCase):
    def test_lan_looks_for_the_relay_beside_the_programs(self):
        with tempfile.TemporaryDirectory() as directory:
            def error(*args, **environ):
                done = subprocess.run(
                    [sys.executable, "-B", ACCEPTANCE / "lan.py", "--part", "relay", *args],
                    capture_output=True, text=True, timeout=60, env={**os.environ, **environ},
                )
                self.assertEqual(done.returncode, 2, done.stderr)
                return done.stderr
            root = Path(directory).resolve()
            self.assertIn(f"{root}/examples/relay is missing", error("--bin-dir", root))
            self.assertIn(f"{root}/debug/examples/relay is missing",
                          error(CARGO_TARGET_DIR=str(root)))
            text = error("--bin-dir", root, "--relay", root / "other")
            self.assertIn(f"{root}/other is missing", text)
            self.assertIn("--relay", text)

    def test_every_script_explains_itself(self):
        not_started_by_hand = {"lib.py", "vm_guest.py"}
        for path in sorted(ACCEPTANCE.glob("*.py")):
            if path.name in not_started_by_hand:
                continue
            with self.subTest(path.name):
                self.assertTrue(os.access(path, os.X_OK), "not executable")
                done = subprocess.run([sys.executable, "-B", path, "--help"], capture_output=True,
                                      text=True, timeout=60)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn("--json", done.stdout)


if __name__ == "__main__":
    unittest.main()
