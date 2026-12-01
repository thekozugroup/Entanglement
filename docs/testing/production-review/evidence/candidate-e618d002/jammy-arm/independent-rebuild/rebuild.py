"""Run a second clean build at the same compiler paths, then compare each deliverable."""
import datetime
import filecmp
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

EVIDENCE = Path(__file__).resolve().parent
PRIMARY_EVIDENCE = EVIDENCE.parent
PLAN = json.loads((EVIDENCE / "plan.json").read_bytes())
PRIMARY_ARCHIVE_RECEIPT = json.loads((PRIMARY_EVIDENCE / "arm-archive.json").read_bytes())
PRIMARY_BUILD = json.loads((PRIMARY_EVIDENCE / "arm-build.json").read_bytes())
INPUT = Path("/tmp/entangle-jammy-arm64-floor/inputs/58e8db17-arm")
SAVED = INPUT.with_name("e618d002-arm-initial-sealed")
PRIMARY_ARCHIVE = Path(PRIMARY_ARCHIVE_RECEIPT["archive_path"])
SECOND_DIR = PRIMARY_ARCHIVE.parent.with_name(PRIMARY_ARCHIVE.parent.name + "-independent")
B3SUM = "/tmp/entanglement-release-check.zM5PAQ/usr/bin/b3sum"
DOCKER = ["docker", "exec", PLAN["container"]]


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(command):
    return subprocess.check_output(command, text=True, timeout=120).strip()


def b3(path):
    return run([B3SUM, "--no-names", path])


def check_source(path):
    assert run(["git", "-C", path, "rev-parse", "HEAD"]) == PLAN["source_commit"]
    observed = subprocess.check_output(
        [sys.executable, "-B", "scripts/production_score.py", "--source-id"],
        cwd=path, text=True, timeout=60,
    ).strip()
    assert observed == PLAN["source_id"]
    assert sha(path / "Cargo.lock") == PLAN["lock_sha256"]


def verify_primary():
    assert sha(PRIMARY_ARCHIVE) == PRIMARY_ARCHIVE_RECEIPT["sha256"]
    assert b3(PRIMARY_ARCHIVE) == PRIMARY_ARCHIVE_RECEIPT["blake3"]
    for ext, key in ((".sha256", "sha256"), (".b3", "blake3")):
        sidecar = PRIMARY_ARCHIVE.with_name(PRIMARY_ARCHIVE.name + ext)
        assert sidecar.read_text() == f"{PRIMARY_ARCHIVE_RECEIPT[key]}  {PRIMARY_ARCHIVE.name}\n"
    assert sha(PRIMARY_EVIDENCE / "arm-build.json") == PRIMARY_ARCHIVE_RECEIPT["build_receipt_sha256"]
    assert (PRIMARY_EVIDENCE / "repack-idempotence.json").is_file()
    assert (PRIMARY_EVIDENCE / "independent-signature-verification.json").is_file()


def create_fresh_inputs():
    assert not SAVED.exists() and not SECOND_DIR.exists()
    check_source(INPUT / "source")
    assert sha(INPUT / "cross-build.sh") == PLAN["cross_build_script_sha256"]
    assert sha(INPUT / "build.py") == PLAN["build_driver_sha256"]
    assert sha(INPUT / "proof/seed-hashes.json") == PLAN["target_std_receipt_sha256"]
    manifest_path = INPUT / "proof/offline-seed-manifest.json"
    assert sha(manifest_path) == PLAN["registry_manifest_sha256"]
    manifest = json.loads(manifest_path.read_bytes())
    registry = INPUT.parent / "followup-registry"
    assert manifest["packages"] == PLAN["crates_verified"]
    for name, digest in manifest["registry_files_sha256"].items():
        path = registry / name
        assert not path.is_symlink() and sha(path) == digest, name
    assert shutil.disk_usage(INPUT).free >= 2 * 1024**3 + 250 * 1024**2

    INPUT.rename(SAVED)
    assert not INPUT.exists()
    run([*DOCKER, "rm", "-rf", PLAN["build_root"]])
    unstaged = [PLAN["container_source"], PLAN["build_root"], PLAN["cargo_home"], PLAN["cargo_target"]]
    for path in unstaged:
        run([*DOCKER, "test", "!", "-e", path])
    (INPUT / "proof").mkdir(mode=0o755, parents=True)
    INPUT.chmod(0o755)
    run(["git", "clone", "--no-local", "--no-checkout", "--quiet", SAVED / "source", INPUT / "source"])
    run(["git", "-C", INPUT / "source", "checkout", "--detach", "--quiet", PLAN["source_commit"]])
    run(["chmod", "-R", "a+rX", INPUT / "source"])
    check_source(INPUT / "source")
    assert sha(EVIDENCE / "cold-build.py") == PLAN["cold_build_driver_sha256"]
    assert sha(EVIDENCE / "cold-cross-build.sh") == PLAN["cold_cross_build_script_sha256"]
    shutil.copy2(EVIDENCE / "cold-build.py", INPUT / "build.py")
    shutil.copy2(EVIDENCE / "cold-cross-build.sh", INPUT / "cross-build.sh")
    shutil.copy2(SAVED / "package-arm.py", INPUT / "package-arm.py")
    for script in (SAVED / "cross-build.sh", INPUT / "cross-build.sh"):
        assert PLAN["cargo_command"] in script.read_text().splitlines()
    (INPUT / "cross-build.sh").chmod(0o644)
    for name in ("seed-hashes.json", "toolchain-smoke.json", "offline-seed-manifest.json"):
        shutil.copy2(SAVED / "proof" / name, INPUT / "proof" / name)
    source_inputs = json.loads((SAVED / "proof/source-inputs.json").read_bytes())
    for key in tuple(source_inputs):
        if key.startswith("cache_") or key.startswith("workspace_packages_"):
            del source_inputs[key]
    source_inputs["fresh_target"] = True
    (INPUT / "proof/source-inputs.json").write_text(json.dumps(source_inputs, indent=2) + "\n")
    return unstaged


def run_visible(filename, log):
    with (EVIDENCE / log).open("x") as output:
        subprocess.run(
            [sys.executable, "-B", "-u", str(INPUT / filename)], cwd=INPUT,
            stdout=output, stderr=subprocess.STDOUT, check=True,
        )


def compare_files(left, right):
    return {"byte_equal": filecmp.cmp(left, right, shallow=False),
            "primary_sha256": sha(left), "secondary_sha256": sha(right),
            "primary_blake3": b3(left), "secondary_blake3": b3(right)}


def compare_archive(second):
    result = {"archive": compare_files(PRIMARY_ARCHIVE, second)}
    for ext in (".sha256", ".b3"):
        result[ext] = compare_files(
            PRIMARY_ARCHIVE.with_name(PRIMARY_ARCHIVE.name + ext),
            second.with_name(second.name + ext),
        )
    archive_root = second.name.removesuffix(".tar.gz")
    with tarfile.open(PRIMARY_ARCHIVE, "r:gz") as left, tarfile.open(second, "r:gz") as right:
        for binary in ("entangle", "entangled"):
            with left.extractfile(f"{archive_root}/{binary}") as a, right.extractfile(f"{archive_root}/{binary}") as b:
                primary = a.read()
                secondary = b.read()
            result[binary] = {
                "byte_equal": primary == secondary, "primary_sha256": hashlib.sha256(primary).hexdigest(),
                "secondary_sha256": hashlib.sha256(secondary).hexdigest(),
                "primary_blake3": subprocess.check_output([B3SUM, "--no-names"], input=primary).decode().strip(),
                "secondary_blake3": subprocess.check_output([B3SUM, "--no-names"], input=secondary).decode().strip(),
            }
    return result


def main():
    record = dict(source_commit=PLAN["source_commit"], source_id=PLAN["source_id"],
                  started_utc=utc(), primary_archive=str(PRIMARY_ARCHIVE),
                  primary_archive_receipt_sha256=sha(PRIMARY_EVIDENCE / "arm-archive.json"),
                  primary_build_receipt_sha256=sha(PRIMARY_EVIDENCE / "arm-build.json"),
                  secondary_archive_directory=str(SECOND_DIR), script_sha256=sha(Path(__file__)))
    try:
        record["phase"] = "verify primary and prepare fresh inputs"
        verify_primary()
        record["proved_absent_before_recreation"] = create_fresh_inputs()
        record["phase"] = "independent clean cargo build"
        run_visible("build.py", "build-driver.log")
        build_receipt = INPUT / "proof/arm-build.json"
        built = json.loads(build_receipt.read_bytes())
        assert built["command"] == PRIMARY_BUILD["command"]
        assert PRIMARY_BUILD["build_script_sha256"] == PLAN["cross_build_script_sha256"]
        assert built["build_script_sha256"] == PLAN["cold_cross_build_script_sha256"]
        assert built["source_after"] == PLAN["source_id"] and built["fresh_target"]
        record["secondary_build_receipt_sha256"] = sha(build_receipt)
        record["phase"] = "independent package and ABI gate"
        assert shutil.disk_usage(INPUT).free >= 2 * 1024**3 + 100 * 1024**2
        packager = INPUT / "package-arm.py"
        text = packager.read_text()
        expected = 'C[:12]+"-ubuntu22-aarch64"'
        assert text.count(expected) == 1
        packager.write_text(text.replace(expected, 'C[:12]+"-ubuntu22-aarch64-independent"'))
        shutil.copy2(packager, EVIDENCE / "package-arm-independent.py")
        run_visible("package-arm.py", "package-driver.log")
        second_receipt = INPUT / "proof/arm-archive.json"
        second_data = json.loads(second_receipt.read_bytes())
        assert second_data["official_verification_exit_code"] == 0
        assert second_data["source_date_epoch"] == PRIMARY_ARCHIVE_RECEIPT["source_date_epoch"]
        assert second_data["source_after"] == PLAN["source_id"]
        record["secondary_archive_receipt_sha256"] = sha(second_receipt)
        record["phase"] = "independent binary, archive and sidecar comparison"
        record["comparisons"] = compare_archive(Path(second_data["archive_path"]))
        record["all_equal"] = all(row["byte_equal"] for row in record["comparisons"].values())
        verify_primary()
        if not record["all_equal"]:
            raise AssertionError("independently compiled archives have mismatched deliverables")
        record["phase"] = "passed"
    except Exception as error:
        record["error"] = repr(error)
        print(record["error"], file=sys.stderr, flush=True)
        return 1
    finally:
        if SAVED.exists() and (INPUT / "proof").is_dir():
            for path in (INPUT / "proof").iterdir():
                if path.is_file():
                    shutil.copy2(path, EVIDENCE / path.name)
        record["finished_utc"] = utc()
        with (EVIDENCE / "result.json").open("x") as output:
            json.dump(record, output, indent=2)
            output.write("\n")
    print("Two independently compiled ARM releases match in both ELF files, archive and sidecars.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
