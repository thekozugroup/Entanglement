"""A PATH for the script tests that holds only the listed tools.

The installer and the release verifier behave differently when cosign, b3sum or
entangle is installed. A test must decide that itself, so the real PATH of the
machine is never used.
"""

import os
from pathlib import Path
import shlex
import shutil


def write_executable(path, body):
    path.write_text(body)
    path.chmod(0o755)


def tool_directory(directory, required, optional=()):
    """Create `directory` with one wrapper per tool, and return it."""
    directory.mkdir()
    for name in (*required, *optional):
        real = shutil.which(name, path=os.defpath + os.pathsep + os.environ.get("PATH", ""))
        if real is None:
            if name in required:
                raise RuntimeError(f"the tests need {name} on PATH")
            continue
        # A wrapper rather than a symlink: macOS shasum locates its helpers
        # through its own path.
        write_executable(directory / name, f'#!/bin/sh\nexec {shlex.quote(str(Path(real)))} "$@"\n')
    return directory
