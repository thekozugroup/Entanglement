"""Compare a hello-world rebuild with the signed e618d002 Ubuntu fixture."""

import argparse
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import tempfile


ARCHIVE = "hello-world.tar.zst"
ARCHIVE_SHA256 = "37c4451c254ed267f5e492c7b966d1b975ce135eb5eaafcd503ef7324e276610"
SIGNATURE_SHA256 = "9619e150bc84ddf6f88cdb7430571c8a02c54f032ef3b871ef9aeca971d011ef"
PUBLIC_KEY = "fa4834147f6e690c3693eff61336046403cd8ae2a14f31b3c407358569239565"


def fixture_bytes(path, size, expected_digest):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"Expected a regular file at {path}")
    with path.open("rb") as stream:
        data = stream.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != expected_digest:
        raise ValueError(f"{path.name} differs from the frozen Ubuntu package result")
    return data


def check_package(directory, openssl="openssl"):
    archive = fixture_bytes(directory / ARCHIVE, 20_909, ARCHIVE_SHA256)
    signature = fixture_bytes(directory / (ARCHIVE + ".sig"), 64, SIGNATURE_SHA256)
    digest = hashlib.sha256(archive).digest()
    with tempfile.TemporaryDirectory() as temp:
        scratch = Path(temp)
        # Ed25519 SubjectPublicKeyInfo in DER, as specified in RFC 8410.
        key_path = scratch / "fixture-public.der"
        key_path.write_bytes(bytes.fromhex("302a300506032b6570032100" + PUBLIC_KEY))
        digest_path = scratch / "archive.sha256"
        digest_path.write_bytes(digest)
        signature_path = scratch / "archive.sig"
        signature_path.write_bytes(signature)
        subprocess.run(
            [openssl, "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
             "-inkey", str(key_path), "-rawin", "-in", str(digest_path),
             "-sigfile", str(signature_path)],
            check=True, stdout=subprocess.DEVNULL,
        )
    return {
        "archive_bytes": len(archive),
        "archive_sha256": digest.hex(),
        "signature_sha256": hashlib.sha256(signature).hexdigest(),
        "fixture_public_key": PUBLIC_KEY,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory containing the archive and .sig")
    parser.add_argument("--openssl", default="openssl", help="path to an OpenSSL 3 executable")
    args = parser.parse_args()
    try:
        checks = check_package(args.directory, args.openssl)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Verification failed: {error}\n")
    print(json.dumps(checks, indent=2))


if __name__ == "__main__":
    main()
