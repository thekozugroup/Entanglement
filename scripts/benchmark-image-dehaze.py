#!/usr/bin/env python3
"""Measure how much faster `entangle image dehaze` is with more machines.

    python3 scripts/benchmark-image-dehaze.py --peer PEER_ID --peer PEER_ID photos/

Processes the same photos on this machine alone and on this machine together
with the given peers, in turns, and compares the wall-clock time of the whole
command. The daemons must run already, be paired and have the image-dehaze
plugin loaded (docs/operations.md section 32). Peer ids: `entangle mesh peers`.

The first run is on all machines and is not counted. The results of all runs
must be identical, and every machine must have processed tiles in each run on
all machines; otherwise there is no result. Photos are read as the command reads
them, so camera RAW files are developed on this machine, which more machines do
not make faster. Results are written to a temporary directory and removed.

The numbers hold for these photos, machines and network only. Peers on the same
computer share its processor, so they do not show the speedup of a real mesh.

Exit status: 0 measured, 1 a run failed or its results are wrong.
"""

import argparse
import json
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time


class Failed(Exception):
    """A run that must not be counted."""


def output_of(command):
    done = subprocess.run(command, stdout=subprocess.PIPE, check=False)
    if done.returncode != 0:
        # The command names each photo that failed there; its stderr was shown.
        sys.stderr.buffer.write(done.stdout)
        raise Failed(f"{command[0]} {command[1]} {command[2]} ended with {done.returncode}")
    return done.stdout


def run(args, machines):
    """Process all photos on `machines`: seconds, hash per result, tiles per machine."""
    with tempfile.TemporaryDirectory(prefix="entangle-benchmark-", dir=args.work_dir) as work:
        command = [args.entangle, "image", "dehaze", "--json", "--recursive", "--output-dir", work]
        command += ["--tile-edge", str(args.tile_edge)] if args.tile_edge else []
        command += ["--jobs", str(args.jobs)] if args.jobs else []
        command += [f"--allow={machine}" for machine in machines]
        command += ["--", *map(str, args.photos)]
        start = time.perf_counter()
        out = output_of(command)
        seconds = time.perf_counter() - start
    hashes, tiles = {}, dict.fromkeys(machines, 0)
    for row in map(json.loads, out.splitlines()):
        if row["status"] == "processed":
            # The output path differs from run to run, the source does not.
            hashes[row["source"]] = row["output_blake3"]
            for machine, count in row["workers"].items():
                tiles[machine] = tiles.get(machine, 0) + count
    if not hashes:
        raise Failed("no photo was processed")
    idle = [machine for machine, count in tiles.items() if count == 0]
    if idle:
        raise Failed(f"no tile was processed on {', '.join(idle)}: use more photos or smaller tiles")
    return seconds, hashes, tiles


def measure(args):
    status = json.loads(output_of([args.entangle, "mesh", "status", "--json"]))
    alone = [status["local_peer_id"]]
    everyone = alone + args.peer
    if len(set(everyone)) != len(everyone):
        raise Failed("--peer names a machine twice, or this machine")
    _, expected, _ = run(args, everyone)
    seconds, tiles = {"one": [], "all": []}, []
    for round_number in range(args.rounds):
        order = [("one", alone), ("all", everyone)]
        # Each goes first equally often, so a slow drift does not favour one.
        for name, machines in order if round_number % 2 == 0 else reversed(order):
            took, hashes, per_machine = run(args, machines)
            if hashes != expected:
                raise Failed("the runs have different results")
            seconds[name].append(round(took, 3))
            if name == "all":
                tiles.append(per_machine)
            print(f"{name}: {took:.1f} s", file=sys.stderr, flush=True)
    one, all_machines = statistics.median(seconds["one"]), statistics.median(seconds["all"])
    return {
        "photos": len(expected),
        "machines": len(everyone),
        "seconds_one_machine": seconds["one"],
        "seconds_all_machines": seconds["all"],
        "tiles_per_machine": tiles,
        "median_seconds_one_machine": one,
        "median_seconds_all_machines": all_machines,
        "speedup": round(one / all_machines, 3),
    }


def count(text):
    number = int(text)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("photos", nargs="+", type=Path, help="photos or directories")
    parser.add_argument(
        "--peer", action="append", required=True, type=str.lower, help="peer id of another machine"
    )
    parser.add_argument("--rounds", type=count, default=4, help="timed runs of each kind")
    parser.add_argument("--entangle", default="entangle", help="the program to measure")
    parser.add_argument("--work-dir", type=Path, help="where results go (default: TMPDIR)")
    parser.add_argument("--tile-edge", type=count, help="passed on to the command")
    parser.add_argument("--jobs", type=count, help="passed on to the command")
    try:
        print(json.dumps(measure(parser.parse_args()), indent=2))
    except (Failed, OSError) as error:
        print(f"no result: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
