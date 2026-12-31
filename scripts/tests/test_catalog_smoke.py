"""python3 -m unittest discover -s scripts/tests

The checks of catalog-smoke.py against stand-ins, without a daemon or a build."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

import smoke_docker  # noqa: E402
import smoke_harness  # noqa: E402

spec = importlib.util.spec_from_file_location("catalog_smoke", SCRIPTS / "catalog-smoke.py")
catalog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(catalog)


def quiet():
    return smoke_harness.Report(progress=io.StringIO())


def rows(report):
    return {name: status for name, status, _, _ in report.rows}


def smoke(testcase, report):
    """A CatalogSmoke over a temporary directory; nothing is started."""
    box = smoke_harness.Sandbox()
    box.__enter__()
    testcase.addCleanup(box.close)
    options = SimpleNamespace(catalog=box.dir, target_dir=box.dir / "target")
    bins = (Path("entangle"), Path("entangled"))
    return catalog.CatalogSmoke(box, report, options, bins)


class Metrics(unittest.TestCase):
    def test_a_metric_that_accepts_everything_fails(self):
        # A metric that always answers "equal": every dispatch is accepted.
        accepted = {"pair_agreement": [1, 1], "replicas": [{}, {}]}
        for metric in catalog.METRICS:
            report = quiet()
            run = smoke(self, report)
            run.semantic = lambda *_: accepted
            for name in catalog.WORKLOADS:
                report.run(f"{name}: load", lambda: None)
            report.run(f"{metric}: build and sign", lambda: None)
            run.metric_checks(metric)
            if metric == "metric-bleu-4":
                # It can refuse nothing, and the line must not claim more.
                self.assertEqual(rows(report)[f"{metric}: accepts equal outputs"], "PASS")
                self.assertFalse(any("decides" in name for name in rows(report)))
            else:
                self.assertEqual(rows(report)[f"{metric}: rejects outputs it cannot read"], "FAIL")

    def test_the_embedding_metric_is_given_bytes_that_are_not_text(self):
        payload = catalog.REFUSED["metric-embedding-cosine"]
        self.assertEqual(payload[0], "image-resize")  # its output is a PNG


class Listed(unittest.TestCase):
    def test_plugins_that_were_not_loaded_are_not_expected(self):
        report = quiet()
        run = smoke(self, report)
        run.kinds = {"built": "plugin", "unbuilt": "plugin", "unloaded": "plugin"}
        run.kinds["docker"] = "plugin"
        run.ids = {"built": "p/built@1", "unloaded": "p/unloaded@1"}
        run.daemon.cli = lambda *_: json.dumps({"plugins": ["p/built@1"]})
        report.run("built: load", lambda: None)
        report.run("unloaded: load", lambda: smoke_harness.expect(False, "no"))
        self.assertEqual(run.listed(), "1 plugins")


class Profiles(unittest.TestCase):
    def test_only_the_docker_profile_has_cap_5(self):
        run = smoke(self, quiet())
        for node in (run.daemon, run.client, run.docker):
            node.state.mkdir()
            node.cli = lambda *_, **__: b""
        run.setup_docker()
        self.assertIn("max_tier_allowed = 5", (run.docker.state / "config.toml").read_text())
        with mock.patch.object(catalog, "pair"), mock.patch.object(
            catalog.tomllib,
            "loads",
            return_value={"peer": [{"peer_id": [1], "public_key_hex": "ab"}]},
        ):
            (run.client.state / "peers.toml").write_text("")
            run.setup()
        for node in (run.daemon, run.client):
            self.assertIn("max_tier_allowed = 2", (node.state / "config.toml").read_text())

    def test_the_cap_2_daemon_is_not_given_the_docker_plugin(self):
        report = quiet()
        run = smoke(self, report)
        built, loaded = [], []
        run.kinds = {"compress": "plugin", "docker": "plugin"}
        run.setup = run.list_catalog = run.workloads = lambda: None
        run.stream = run.metric_checks = lambda *_: None
        run.daemon.start_daemon = run.daemon.stop_daemon = lambda: None
        run.listed = lambda: None
        run.build = lambda node, name: built.append((node.name, name))
        run.load = lambda node, name: loaded.append((node.name, name))
        run.docker_checks = lambda: run.build(run.docker, "docker")
        run.run()
        self.assertEqual(built, [("daemon", "compress"), ("docker", "docker")])
        self.assertEqual(loaded, [("daemon", "compress")])
        # Its lines all come from `docker_checks`, not from the cap 2 loops.
        self.assertEqual([name for name in rows(report) if name.startswith("docker:")], [])

    def test_docker_list_is_named_as_not_covered_without_landlock(self):
        report = quiet()
        run = smoke(self, report)
        run.docker.cli = lambda *_: b"macos (sandbox: macOS Seatbelt (sandbox-exec) available)"
        report.run("a", lambda: None)
        report.run("docker list", run.docker_list)
        self.assertEqual(rows(report)["docker list"], "NONE")
        self.assertIn("Landlock", report.table())
        self.assertTrue(report.ok())


class Builds(unittest.TestCase):
    def test_every_plugin_has_its_own_cargo_target_directory(self):
        run = smoke(self, quiet())
        seen = []

        def cli(*args, env=None, **_):
            name = args[2]
            seen.append(env["CARGO_TARGET_DIR"])
            package = run.package(run.daemon, name)
            package.mkdir(parents=True)
            (package / "entangle.toml").write_text(f'[plugin]\nid = "p/{name}@1"\ntier = 1\n')

        run.daemon.cli = cli
        run.build(run.daemon, "compress")
        run.build(run.daemon, "json-query")
        self.assertEqual(seen, [str(run.target_dir / name) for name in ("compress", "json-query")])


class StandIn(unittest.TestCase):
    def get(self, path, target):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(30)
            client.connect(str(path))
            client.sendall(f"GET {target} HTTP/1.1\r\nHost: docker\r\n".encode())
            client.sendall(b"Connection: close\r\n\r\n")
            answer = b""
            while chunk := client.recv(4096):
                answer += chunk
        head, body = answer.split(b"\r\n\r\n", 1)
        return head.decode(), body

    def test_answers_the_ping_and_the_list(self):
        with smoke_harness.Sandbox() as box:
            engine = smoke_docker.StandInEngine(box, box.dir / "engine.sock")
            head, _ = self.get(engine.socket, "/_ping")
            self.assertIn("Api-Version: 1.47", head)
            head, body = self.get(engine.socket, "/v1.47/containers/json?all=true")
            self.assertEqual(json.loads(body)[0]["Names"], ["/web"])
            self.assertIn("404", self.get(engine.socket, "/v1.47/info")[0])
            self.assertEqual(len(engine.requests), 3)


class Arguments(unittest.TestCase):
    def options(self, environ):
        """The defaults that `main` passes on."""
        seen = {}

        def binaries(bin_dir):
            seen["bin_dir"] = bin_dir
            raise SystemExit("stop here")

        with mock.patch.dict(os.environ, environ), mock.patch.object(catalog, "binaries", binaries):
            with self.assertRaises(SystemExit):
                catalog.main([])
        return seen

    def test_executables_are_looked_for_where_cargo_writes(self):
        seen = self.options({"CARGO_TARGET_DIR": "/elsewhere"})
        self.assertEqual(seen["bin_dir"], Path("/elsewhere/debug"))

    def test_the_message_names_bin_dir(self):
        with tempfile.TemporaryDirectory() as empty, self.assertRaises(SystemExit) as stop:
            smoke_harness.binaries(empty)
        self.assertIn("--bin-dir", str(stop.exception))

    def test_main_names_the_executables_it_uses(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ("entangle", "entangled"):
                path = Path(directory) / name
                path.write_text(f"#!/bin/sh\necho '{name} 9.9.9'\n")
                path.chmod(0o755)
            out = io.StringIO()
            with mock.patch.object(catalog.CatalogSmoke, "run"), contextlib.redirect_stdout(out):
                catalog.main(["--bin-dir", directory])
            for name in ("entangle", "entangled"):
                self.assertIn(f"{Path(directory).resolve() / name}: {name} 9.9.9", out.getvalue())


class Failures(unittest.TestCase):
    def test_a_failed_check_shows_what_it_added_to_the_daemon_log(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "entangled.log"
            log.write_text("older line\n")
            progress = io.StringIO()
            report = smoke_harness.Report(progress=progress)
            report.logs.append(log)

            def add(line, fail):
                with log.open("a") as file:
                    file.write(line + "\n")
                smoke_harness.expect(not fail, "boom")

            report.run("passes", lambda: add("line of a passed check", False))
            self.assertNotIn("line of a passed check", progress.getvalue())
            report.run("fails", lambda: add("line of the failed check", True))
            self.assertIn("line of the failed check", progress.getvalue())
            self.assertNotIn("older line", progress.getvalue())
            self.assertNotIn("line of a passed check", progress.getvalue())

    def test_a_socket_path_over_the_limit_is_refused_before_anything_runs(self):
        with smoke_harness.Sandbox(prefix="x" * 100) as box:
            with self.assertRaises(SystemExit) as stop:
                smoke_harness.Node(box, "daemon", ("entangle", "entangled"), {})
        self.assertIn("TMPDIR", str(stop.exception))


class Workflow(unittest.TestCase):
    def test_ci_tests_every_plugin_and_runs_the_script(self):
        ci = (SCRIPTS.parent / ".github" / "workflows" / "ci.yml").read_text()
        self.assertIn("for manifest in plugins/*/Cargo.toml; do", ci)
        self.assertIn("python3 scripts/catalog-smoke.py", ci)
        self.assertIn("--pattern 'test_*smoke.py'", ci)
        for manifest in (SCRIPTS.parent / "plugins").glob("*/Cargo.toml"):
            # The build cache; the loop needs no list.
            self.assertIn(f"plugins/{manifest.parent.name}\n", ci)


if __name__ == "__main__":
    unittest.main()
