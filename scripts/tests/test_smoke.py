"""python3 -m unittest discover -s scripts/tests"""

import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import unittest

sys.dont_write_bytecode = True
SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

import smoke_formats  # noqa: E402
import smoke_harness  # noqa: E402

# Starts a process that starts another, reports both and the directory, waits.
CHILD = """
import sys, time
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import smoke_harness as h
inner = "import subprocess,time; p=subprocess.Popen(['sleep','60']); print(p.pid, flush=True); time.sleep(60)"
try:
    with h.Sandbox() as box:
        proc = box.spawn([sys.executable, "-c", inner], stdout=-1, text=True)
        print(box.dir, proc.pid, proc.stdout.readline().strip(), flush=True)
        time.sleep(60)
except h.Interrupted as stop:
    sys.exit(128 + stop.signum)
"""


def running(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except FileNotFoundError:
        return False


class Harness(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "reads /proc")
    def test_stop_signals_remove_processes_and_directory(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            child = subprocess.Popen(
                [sys.executable, "-c", CHILD, str(SCRIPTS)], stdout=subprocess.PIPE, text=True
            )
            directory, first, second = child.stdout.readline().split()
            child.send_signal(signum)
            self.assertEqual(child.wait(timeout=30), 128 + signum)
            child.stdout.close()
            self.assertFalse(os.path.exists(directory))
            deadline = time.monotonic() + 10
            while (running(first) or running(second)) and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertFalse(running(first) or running(second))

    def test_report_fails_and_skips_dependents(self):
        report = smoke_harness.Report(progress=open(os.devnull, "w"))
        self.addCleanup(report.progress.close)
        self.assertFalse(report.ok())
        report.run("a", lambda: smoke_harness.expect(False, "boom"))
        report.run("b", lambda: None, needs=["a"])
        self.assertEqual([row[1] for row in report.rows], ["FAIL", "SKIP"])
        self.assertFalse(report.ok())
        self.assertIn("boom", report.table())

    def test_caller_settings_are_not_passed_on(self):
        env = smoke_harness.clean_env({"HOME": "/h", "ENTANGLE_ALLOW_LOCAL": "1"})
        self.assertNotIn("ENTANGLE_ALLOW_LOCAL", env)
        self.assertEqual(env["CARGO_HOME"], "/h/.cargo")


class Formats(unittest.TestCase):
    def test_png_round_trip_and_bad_crc(self):
        data = smoke_formats.png_encode(3, 2, lambda x, y: (x, y, 7, 255))
        width, height, pixel = smoke_formats.png_decode(data)
        self.assertEqual((width, height, pixel(2, 1)), (3, 2, (2, 1, 7, 255)))
        with self.assertRaises(ValueError):
            smoke_formats.png_decode(data.replace(b"IEND\xae", b"IEND\x00"))

    def test_qr_reader_refuses_a_blank_matrix(self):
        with self.assertRaises(ValueError):
            smoke_formats.qr_decode(["0" * 21] * 21)


if __name__ == "__main__":
    unittest.main()
