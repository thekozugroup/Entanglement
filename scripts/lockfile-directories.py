#!/usr/bin/env python3
"""Print the directory of every tracked Cargo.lock as a JSON list.

The plugins, examples and test fixtures are workspaces of their own, each with
a lockfile. .github/workflows/advisories.yml checks each of them.
"""

import json
from pathlib import PurePosixPath
import subprocess
import sys

listing = subprocess.run(["git", "ls-files", "-z", "--", "Cargo.lock", "**/Cargo.lock"],
                         stdout=subprocess.PIPE, check=True).stdout.decode()
directories = sorted(str(PurePosixPath(path).parent) for path in listing.split("\0") if path)
if not directories:
    sys.exit("no Cargo.lock is tracked here")
print(json.dumps(directories))
