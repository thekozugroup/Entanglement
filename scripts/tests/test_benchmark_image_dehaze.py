"""python3 -m unittest discover -s scripts/tests"""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "benchmark-image-dehaze.py"

# Stands for `entangle`. It writes down its arguments, takes 0.4 s divided by the
# number of machines and prints what the real command prints with --json.
FAKE = """#!{python}
import json, sys, time
from pathlib import Path
home = Path(__file__).parent
if sys.argv[1:] == ["mesh", "status", "--json"]:
    print(json.dumps({{"local_peer_id": "me"}}))
    sys.exit()
calls = home / "calls"
runs = len(calls.read_text().splitlines()) if calls.exists() else 0
with calls.open("a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
machines = [a.removeprefix("--allow=") for a in sys.argv if a.startswith("--allow=")]
time.sleep(0.4 / len(machines))
mode = (home / "mode").read_text()
if mode == "fails":
    print(json.dumps({{"status": "failed", "input": "a.png", "error": "lost"}}))
    sys.exit(1)
workers = dict.fromkeys(machines[:1] if mode == "idle" else machines, 6)
result = f"hash-{{runs}}" if mode == "differs" else "hash"
print(json.dumps({{"status": "processed", "source": "/a.png", "output_blake3": result,
                  "workers": workers}}))
print(json.dumps({{"status": "summary", "summary": {{}}}}))
"""


class Benchmark(unittest.TestCase):
    def benchmark(self, mode, *peers):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        home = Path(temporary.name)
        (home / "mode").write_text(mode)
        fake = home / "entangle"
        fake.write_text(FAKE.format(python=sys.executable))
        fake.chmod(0o755)
        command = [sys.executable, SCRIPT, "--entangle", fake, "--work-dir", home, "--rounds", "2"]
        command += [f"--peer={peer}" for peer in peers]
        done = subprocess.run([*command, "photos"], capture_output=True, text=True, timeout=60)
        calls = home / "calls"
        lines = calls.read_text().splitlines() if calls.exists() else []
        self.assertEqual(list(home.glob("entangle-benchmark-*")), [], "results are removed")
        return done, [json.loads(line) for line in lines]

    def test_compares_one_machine_with_all(self):
        done, calls = self.benchmark("works", "p1", "p2")
        self.assertEqual(done.returncode, 0, done.stderr)
        result = json.loads(done.stdout)
        self.assertEqual((result["photos"], result["machines"]), (1, 3))
        self.assertEqual(len(result["seconds_one_machine"]), 2)
        self.assertEqual(result["tiles_per_machine"], [{"me": 6, "p1": 6, "p2": 6}] * 2)
        self.assertGreater(result["speedup"], 1)
        machines = [sum(a.startswith("--allow=") for a in call) for call in calls]
        self.assertEqual(machines, [3, 1, 3, 3, 1], "a run that is not counted, then in turns")
        self.assertTrue(all(call[:2] == ["image", "dehaze"] for call in calls))
        self.assertEqual(calls[0][-2:], ["--", "photos"])

    def test_gives_no_number_for_a_wrong_run(self):
        for mode, peer, reason in (
            ("fails", "p1", "ended with 1"),
            ("idle", "p1", "no tile was processed on p1"),
            ("differs", "p1", "different results"),
            ("works", "me", "names a machine twice"),
        ):
            with self.subTest(mode=mode, peer=peer):
                done, _ = self.benchmark(mode, peer)
                self.assertEqual((done.returncode, done.stdout), (1, ""))
                self.assertIn(reason, done.stderr)


if __name__ == "__main__":
    unittest.main()
