"""The functions of scripts/acceptance/vm.py and vm_guest.py that need no
machine."""

import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts/acceptance"))

import lib  # noqa: E402
import vm  # noqa: E402
import vm_guest  # noqa: E402

OUTPUT = """\
running 4 tests
test limits::one ... ok
test two ... ok
test three ... FAILED
test four - should panic ... ok

successes:

---- two stdout ----
skipping: no group can be made

successes:
    two

failures:

---- three stdout ----
thread 'three' panicked at tests/x.rs:1:1

test result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out
"""


class Outputs(unittest.TestCase):
    def test_results_of_a_test_program(self):
        passed, failed, skipped = vm_guest.parse_tests(OUTPUT)
        self.assertEqual(passed, ["limits::one", "two", "four"])
        self.assertEqual(failed, ["three"])
        self.assertEqual(skipped, [("two", "skipping: no group can be made")])
        self.assertTrue(vm_guest.finished(OUTPUT))
        self.assertFalse(vm_guest.finished(OUTPUT.split("failures:")[0]))

    def test_only_complete_records_are_read(self):
        self.assertEqual(vm.records('{"end": true}\n{"che'), [{"end": True}])
        self.assertEqual(vm.records(""), [])


class Documents(unittest.TestCase):
    """The guest runs what the documents say, so it has to find it."""

    def test_the_steps_for_systemd(self):
        text = (REPO / "docs/install.md").read_text()
        steps = vm_guest.documented_commands(text, "## 4. systemd (bare-metal Linux)")
        self.assertTrue(steps[0].startswith("sudo useradd"), steps)
        self.assertEqual(steps[-1], "sudo systemctl enable --now entangled")

    def test_the_apparmor_profile(self):
        text = vm_guest.documented_profile((REPO / "docs/operations.md").read_text())
        self.assertIn("profile entangled /usr/local/bin/entangled ", text)
        self.assertTrue(text.endswith("}\n"), text)

    def test_the_tests_are_those_of_the_cgroup_job(self):
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        job = ci.split("\n  cgroup:\n")[1].split("\n  trust-footprint:")[0]
        for crate, names in vm_guest.CGROUP_TESTS.items():
            for name in () if crate == "entangle-sandbox" else names:
                self.assertIn(f"-p {crate} --test {name}", job)
        for one in vm_guest.DELEGATE:
            key, value = one.split("=")
            self.assertIn(f"-p {key}=", job)
            self.assertIn(value, job)
        for name in vm_guest.REQUIRE:
            self.assertIn(f"-E {name}=1", job)
        tests = {path.stem for path in (REPO / "crates/entangle-sandbox/tests").glob("*.rs")}
        # Everything but the tests for macOS, and the unit tests of the crate.
        self.assertEqual(tests - {"seatbelt_smoke"},
                         set(vm_guest.SANDBOX_TESTS) - {"entangle_sandbox"})


class Choices(unittest.TestCase):
    def test_the_kernel(self):
        names = ["vmlinuz-6.8.0-31-generic", "vmlinuz-6.8.0-163-generic",
                 "vmlinuz-6.17.0-9-generic"]
        self.assertEqual(vm.kernel(names, "6.8"), names[1])
        self.assertEqual(vm.kernel(names, "newest"), names[2])
        with self.assertRaises(lib.CheckFailed):
            vm.kernel(names, "5.15")

    def test_the_newest_test_program_is_taken(self):
        with tempfile.TemporaryDirectory() as tmp:
            deps = Path(tmp)
            for number, name in enumerate(["native_limits-0a", "native_limits-0b",
                                           "native_limits-0b.d", "other-0c"]):
                (deps / name).touch(mode=0o755)
                os.utime(deps / name, (number, number))
            (deps / "egress-0d").touch(mode=0o644)
            found, missing = vm.test_programs(deps)
        self.assertEqual(found, {"native_limits": deps / "native_limits-0b"})
        self.assertIn("egress", missing)
        self.assertNotIn("native_limits", missing)

    def test_the_command_of_the_machine(self):
        command = vm.qemu("/k", ["/a", "/b"], "/r", "lsm=x", "unit", 2, 2048)
        append = command[command.index("-append") + 1]
        self.assertIn("acceptance.parts=unit lsm=x", append)
        # A run never changes the cached image.
        disks = [arg for arg in command if arg.startswith("file=")]
        self.assertEqual(len(disks), 2)
        self.assertTrue(all(disk.endswith("snapshot=on") for disk in disks))
        self.assertIn("-nic none", " ".join(command))

    def test_every_part_exists_in_the_guest(self):
        for _, _, part in vm.PARTS.values():
            self.assertIn(part, vm_guest.PARTS)
        self.assertNotIn("landlock", vm.NO_LANDLOCK)

    def test_missing_programs_end_with_status_2(self):
        def run(*args):
            text = io.StringIO()
            with (contextlib.redirect_stderr(text), mock.patch.object(sys, "argv", ["vm.py", *args]),
                  self.assertRaises(SystemExit) as end):
                vm.main()
            return end.exception.code, text.getvalue()

        with mock.patch.object(vm.platform, "system", return_value="Linux"), \
                mock.patch.object(vm.platform, "machine", return_value="x86_64"), \
                mock.patch.object(vm.os, "geteuid", return_value=0):
            self.assertEqual(vm.missing_tools(lambda _: None), list(vm.NEEDS))
            with mock.patch.object(vm, "missing_tools", return_value=["mmdebstrap"]):
                code, text = run()
                self.assertEqual(code, 2)
                self.assertIn("needs: mmdebstrap", text)
            with (mock.patch.object(vm, "missing_tools", return_value=[]),
                  tempfile.TemporaryDirectory() as tmp):
                code, text = run("--bin-dir", tmp)
                self.assertEqual(code, 2)
                self.assertIn("docs/testing.md", text)


if __name__ == "__main__":
    unittest.main()
