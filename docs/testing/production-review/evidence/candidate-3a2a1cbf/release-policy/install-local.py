"""Run the POSIX installer on a real native archive using local release transport."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("receipt", type=Path)
    args = p.parse_args()
    root = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
    identify = lambda: subprocess.check_output(["python3", "scripts/production_score.py", "--source-id"], cwd=root, text=True).strip()
    source = identify()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    if source != "sha256:9e704446d6f00db52111aca851cf86ffe71d1082f42cf4f7c7427fb150020b05":
        p.error("requires the qualified 3a2a1cbf tree")
    archive = args.archive.resolve(strict=True)
    start = datetime.now(timezone.utc).isoformat()
    if archive.name != "entanglement-v0.1.0-x86_64-unknown-linux-gnu.tar.gz":
        p.error("requires the x86-64 Linux archive")
    sidecar = Path(str(archive) + ".sha256").resolve(strict=True)
    expected = sha(archive)
    if sidecar.read_text().split() != [expected, archive.name]:
        p.error("archive and sidecar disagree")
    with tempfile.TemporaryDirectory(prefix="entangle-gnu-install-") as tmp:
        scratch = Path(tmp)
        stub = scratch / "fetch"
        stub.mkdir()
        fetch = stub / "curl"
        fetch.write_text("""#!/bin/sh
set -eu
test "$#" = 7 && test "$1" = -fsSL && test "$2" = --proto && test "$3" = '=https'
test "$4" = --tlsv1.2 && test "$5" = -o
url="https://github.com/thekozugroup/Entanglement/releases/download/v0.1.0/${INSTALL_LOCAL_ARCHIVE##*/}"
case "$7" in
    "$url") cp "$INSTALL_LOCAL_ARCHIVE" "$6" ;;
    "$url.sha256") cp "$INSTALL_LOCAL_ARCHIVE.sha256" "$6" ;;
    *) exit 2 ;;
esac
printf '%s\\n' "$7" >> "$INSTALL_LOCAL_REQUESTS"
""")
        fetch.chmod(0o755)
        requests = scratch / "requests"
        env = dict(os.environ, HOME=str(scratch), PATH=f"{stub}:{os.defpath}",
                   INSTALL_LOCAL_ARCHIVE=str(archive), INSTALL_LOCAL_REQUESTS=str(requests))
        prefix = scratch / "installed"
        argv = ["/bin/sh", "scripts/install.sh", "--version", "v0.1.0", "--prefix", str(prefix)]
        if os.getuid() == 0:
            argv.append("--allow-root")
        runs = []
        for kind in ("install", "same-version repeat"):
            proc = subprocess.run(argv, cwd=root, env=env, capture_output=True, text=True, timeout=120)
            if proc.returncode:
                raise RuntimeError(proc.stderr)
            if kind == "same-version repeat" and "already installed" not in proc.stderr:
                raise RuntimeError(proc.stderr)
            runs.append(dict(operation=kind, exit_code=proc.returncode, total_requests=len(requests.read_text().splitlines())))
        if [r["total_requests"] for r in runs] != [2, 2]:
            raise ValueError("unexpected requests on installation or repeat")
        pairs = {}
        for name in ("entangle", "entangled"):
            path = prefix / "bin" / name
            version = subprocess.check_output([path, "--version"], cwd=root, env=env, text=True).strip()
            if version != name + " 0.1.0":
                raise ValueError("unexpected installed version " + version)
            pairs[name] = dict(sha256=sha(path), version=version)
        if source != identify():
            raise RuntimeError("changed source")
        result = dict(source_commit=commit, source_before=source, source_after=source, started_utc=start,
                      finished_utc=datetime.now(timezone.utc).isoformat(), exit_code=0, archive_sha256=expected,
                      policy="Native x86-64 local installer. Only the HTTPS fetch was replaced with the exact archive and sidecar fixture. It did not fetch a production release.",
                      installer_sha256=sha(root/"scripts/install.sh"), runs=runs, installed=pairs)
    with args.receipt.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
