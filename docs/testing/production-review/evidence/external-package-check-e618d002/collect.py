#!/usr/bin/env python3
"""Build and sign the frozen hello-world guest on the current machine (Python 3.9+)."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys
import tempfile

# Importing the companion verifier must leave the review checkout clean.
sys.dont_write_bytecode = True

COMMIT = "e618d002f4c9b2cea6ee64d98bd475f14dc23e32"
SOURCE_ID = "sha256:7f3b694d9292a7d47e4ee5f1e3c34356b225ea7019540a8dc0230cc53d4a8317"
RUST = "1.91.1"
SOURCE_URL = "https://github.com/thekozugroup/Entanglement.git"
ARCHIVE = "hello-world.tar.zst"


def now():
    return datetime.now(timezone.utc).isoformat()


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def environment():
    # In particular, omit tracing, wrapper, compiler flag, and profile overrides.
    keys = ("PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME", "CARGO_NET_OFFLINE",
            "CARGO_BUILD_JOBS", "SSL_CERT_FILE", "SSL_CERT_DIR", "CARGO_HTTP_CAINFO",
            "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy")
    env = {k: os.environ[k] for k in keys if k in os.environ}
    env.update(LC_ALL="C", TZ="UTC", CARGO_INCREMENTAL="0", CARGO_TERM_COLOR="never",
               GIT_TERMINAL_PROMPT="0", RUSTUP_TOOLCHAIN=RUST)
    return env


def platform_record():
    system = platform.system()
    machine = platform.machine()
    translated = None
    os_id, version = system.lower(), platform.release()
    if system == "Darwin":
        os_id, version = "macos", platform.mac_ver()[0]
        try:
            probe = subprocess.run(["/usr/sbin/sysctl", "-in", "sysctl.proc_translated"],
                                   capture_output=True, text=True, timeout=3)
            if probe.returncode == 0 and probe.stdout.strip() in ("0", "1"):
                translated = probe.stdout.strip() == "1"
        except (OSError, subprocess.TimeoutExpired):
            pass
    elif system == "Linux":
        for filename in ("/etc/os-release", "/usr/lib/os-release"):
            path = Path(filename)
            if path.is_file():
                values = {}
                for line in path.read_text().splitlines():
                    key, _, value = line.partition("=")
                    if key in ("ID", "VERSION_ID"):
                        tokens = shlex.split(value)
                        values[key] = tokens[0] if tokens else ""
                os_id, version = values.get("ID", "linux"), values.get("VERSION_ID", "")
                break
    requested = bool(machine and machine.lower() != "unknown") and ((os_id == "macos" and version.split(".")[0] == "14") or
                 (os_id == "ubuntu" and version in ("22.04", "24.04")))
    return {"system": system, "machine": machine, "os_id": os_id,
            "os_version": version, "kernel_release": platform.release(),
            "classification": "requested_userspace" if requested else "control",
            "host_authority": "unverified", "rosetta_translated": translated}


def run(argv, cwd, env, receipt, log, cargo_messages=False):
    args = [str(a) for a in argv]
    row = {"argv": args, "cwd": str(cwd), "started_utc": now(), "exit_code": None}
    receipt["commands"].append(row)
    print("\n$ " + shlex.join(args), file=log, flush=True)
    result = subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=log)
    row.update(exit_code=result.returncode, finished_utc=now())
    text = result.stdout.decode("utf-8", errors="replace")
    if not cargo_messages:
        print(text.rstrip(), file=log, flush=True)
    if result.returncode:
        if cargo_messages:
            print(text, file=log, flush=True)
        raise RuntimeError(f"{Path(args[0]).name} exited {result.returncode}. See build.log.")
    return text.strip()


def write_fixture_key(path):
    # Public test vector only. PKCS#8 Ed25519 encodes the 32-byte seed in an OCTET STRING.
    der = bytes.fromhex("302e020100300506032b657004220420") + bytes([41]) * 32
    pem = b"-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(der) + b"\n-----END PRIVATE KEY-----\n"
    with path.open("xb") as stream:
        stream.write(pem)


def collect(repo, output, cache, openssl_arg, receipt, log, scratch):
    import verify

    receipt["verifier_sha256"] = sha256(Path(verify.__file__))

    env = environment()
    env["TMPDIR"] = str(scratch)
    source = scratch / "source"
    project = source / "examples/hello-world"

    def command(*args, cwd=scratch, **kwargs):
        return run(args, cwd, env, receipt, log, **kwargs)

    openssl = shutil.which(openssl_arg)
    require(openssl, "OpenSSL 3 executable unavailable. Supply --openssl PATH.")
    openssl = Path(openssl).resolve()
    openssl_version = command(openssl, "version")
    receipt["toolchain"]["openssl"] = {"path": str(openssl), "version": openssl_version,
                                        "sha256": sha256(openssl)}
    require(openssl_version.startswith("OpenSSL 3."), "Supply an OpenSSL 3 executable with --openssl.")
    command("git", "clone", "--local", "--no-hardlinks", "--no-checkout", "--", repo, source)
    command("git", "checkout", "--quiet", "--detach", COMMIT, cwd=source)
    require(command("git", "rev-parse", "HEAD", cwd=source) == COMMIT, "Wrong Git commit.")
    require(not command("git", "status", "--porcelain", cwd=source), "Source clone is dirty.")
    stamp = [sys.executable, "-B", "scripts/production_score.py", "--source-id"]
    source_id = command(*stamp, cwd=source)
    require(source_id == SOURCE_ID, "Frozen source identity mismatch.")
    receipt["source"].update(source_id=source_id, git_tree=command("git", "rev-parse", "HEAD^{tree}", cwd=source),
                             source_url=SOURCE_URL, guest="examples/hello-world",
                             lock_sha256=sha256(source / "Cargo.lock"),
                             guest_lock_sha256=sha256(project / "Cargo.lock"),
                             guest_toolchain_sha256=sha256(project / "rust-toolchain.toml"))
    sysroot = Path(command("rustc", "--print", "sysroot", cwd=project)).resolve(strict=True)
    env["PATH"] = str(sysroot / "bin") + os.pathsep + env.get("PATH", os.defpath)
    for tool in ("rustc", "cargo"):
        binary = (sysroot / "bin" / tool).resolve(strict=True)
        info = command(binary, "-vV", cwd=project)
        receipt["toolchain"][tool] = {"path": str(binary), "sha256": sha256(binary), "version": info}
        require(info.splitlines()[0].split()[1] == RUST, f"{tool} must be version {RUST}.")
    cargo = receipt["toolchain"]["cargo"]["path"]
    env["CARGO"] = cargo
    libdir = Path(command("rustc", "--print", "target-libdir", "--target", "wasm32-wasip2", cwd=project))
    require(any(libdir.glob("libcore-*.rlib")), "Install wasm32-wasip2 for Rust 1.91.1 before collecting.")
    receipt["toolchain"]["wasm32_wasip2_libdir"] = str(libdir)
    native_target = cache or (scratch / "native-target")
    receipt["native_build"].update(target_dir=str(native_target),
                                   target_existed_before=native_target.exists(),
                                   profile="release", cache_requested=cache is not None)
    manifest = source / "crates/cargo-entangle/Cargo.toml"
    messages = command(cargo, "build", "--release", "--locked", "-p", "cargo-entangle",
                       "--target-dir", native_target, "--message-format=json-render-diagnostics",
                       cwd=source, cargo_messages=True)
    artifacts = []
    for line in messages.splitlines():
        event = json.loads(line)
        if event.get("reason") == "compiler-artifact" and event.get("executable"):
            if Path(event["manifest_path"]).resolve() == manifest and event["target"]["name"] == "cargo-entangle":
                artifacts.append(event)
    require(len(artifacts) == 1, "Cargo did not identify exactly one source-bound cargo-entangle executable.")
    artifact = artifacts[0]
    operator = Path(artifact["executable"]).resolve(strict=True)
    require(operator.is_relative_to(native_target), "Cargo emitted its executable outside the specified target.")
    require(not artifact["fresh"], "Cargo reported the project packager itself fresh. Retry with a new native target.")
    env["PATH"] = str(operator.parent) + os.pathsep + env["PATH"]
    receipt["native_build"].update(packager_path=str(operator), packager_sha256=sha256(operator),
                                   cargo_reported_fresh=artifact["fresh"], manifest_path=str(manifest),
                                   packager_version=command(operator, "entangle", "--version"))
    fixture = scratch / "public-fixture.pem"
    write_fixture_key(fixture)
    archive = output / ARCHIVE
    command(operator, "entangle", "package", project, "--source-url", SOURCE_URL, "--key", fixture, "--out", archive)
    command(operator, "entangle", "sign", archive, "--key", fixture)
    for filename in (ARCHIVE, ARCHIVE + ".sig"):
        path = output / filename
        receipt["artifacts"][filename] = {"sha256": sha256(path), "bytes": path.stat().st_size}
    receipt["checks"]["package"] = verify.check_package(output, str(openssl))
    after = command(*stamp, cwd=source)
    receipt["source"]["source_after"] = after
    require(after == SOURCE_ID, "Source changed during collection.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path, help="Existing local Git checkout containing the frozen commit.")
    parser.add_argument("--output", required=True, type=Path, help="New directory outside the review checkout.")
    parser.add_argument("--native-target", type=Path, help="Optional reusable Cargo target for native dependencies only.")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3 executable or absolute path.")
    args = parser.parse_args()
    repo = args.repo.expanduser().resolve()
    # Keep the final path component unresolved so even a dangling symlink counts as existing.
    given = args.output.expanduser().absolute()
    output = given.parent.resolve() / given.name
    cache = args.native_target.expanduser().resolve() if args.native_target else None
    if os.path.lexists(output):
        parser.error("output already exists; choose a new directory")
    probe = subprocess.run(["git", "-C", str(repo), "rev-parse", "--show-toplevel"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=environment())
    checkout = Path(probe.stdout.strip()).resolve() if probe.returncode == 0 else repo
    if output.is_relative_to(checkout):
        parser.error("choose an output directory outside the source checkout")
    if cache and (cache.is_relative_to(output) or output.is_relative_to(cache)):
        parser.error("use separate native-cache and output directories")
    if cache and cache.is_relative_to(checkout):
        relative = cache.relative_to(checkout)
        if cache == checkout or subprocess.run(["git", "-C", str(checkout), "check-ignore", "-q",
                                                "--", str(relative) + "/"], env=environment()).returncode != 0:
            parser.error("a cache inside the checkout must be a Git-ignored target directory")
    os.umask(0o077)
    output.mkdir(parents=True, exist_ok=False)
    receipt = {"schema_version": 1, "status": "failed", "started_utc": now(), "source": {"commit": COMMIT},
               "platform": platform_record(), "native_build": {}, "toolchain": {}, "artifacts": {},
               "checks": {}, "commands": [], "collector_sha256": sha256(Path(__file__))}
    with (output / "build.log").open("x", encoding="utf-8") as log:
        try:
            with tempfile.TemporaryDirectory(prefix="entangle-package-collector-") as temp:
                collect(checkout, output, cache, args.openssl, receipt, log, Path(temp).resolve())
            receipt["status"] = "passed"
        except (Exception, KeyboardInterrupt) as error:
            receipt["error"] = f"{type(error).__name__}: {error}"
            print(receipt["error"], file=log)
            print(receipt["error"], file=sys.stderr)
    receipt.update(finished_utc=now(), build_log_sha256=sha256(output / "build.log"))
    with (output / "receipt.json").open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
        stream.write("\n")
    print(f"{receipt['status']}: {output / 'receipt.json'}")
    return 0 if receipt["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
