"""Verify the archived public WASI signatures without using Entanglement binaries."""
import hashlib
import json
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

DOMAIN = "entangle-signing 2026 artifact+manifest bundle v2"
# DER SubjectPublicKeyInfo for a raw 32-byte Ed25519 public key (RFC 8410).
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


def blake3(b3sum, data, *options):
    return subprocess.check_output([b3sum, "--raw", *options], input=data)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def verify_role(directory, role, node, wasm_blake3, b3sum):
    manifest = (directory / f"{role}-signed-entangle.toml").read_bytes()
    signature_file = (directory / f"{role}-signed-plugin.wasm.sig").read_bytes()
    signature = tomllib.loads(signature_file.decode())
    assert signature["version"] == 2 and signature["algorithm"] == "ed25519"
    assert node["signature_evidence"][f"{role}-signed-entangle.toml"] == sha256(manifest)
    assert node["signature_evidence"][f"{role}-signed-plugin.wasm.sig"] == sha256(signature_file)
    public_key = bytes.fromhex(node["public"])
    fingerprint = blake3(b3sum, public_key)[:16].hex()
    assert signature["publisher_fingerprint"] == node["peer"] == fingerprint
    assert tomllib.loads(manifest.decode())["plugin"]["id"] == node["plugin"]
    manifest_blake3 = blake3(b3sum, manifest)
    assert bytes.fromhex(signature["artifact_blake3"]) == wasm_blake3
    assert bytes.fromhex(signature["manifest_blake3"]) == manifest_blake3
    digest = blake3(b3sum, wasm_blake3 + manifest_blake3, "--derive-key", DOMAIN)
    with tempfile.TemporaryDirectory(prefix="entangle-verify-public-signature-") as temp:
        work = Path(temp)
        key = work / "ed25519.der"
        key.write_bytes(ED25519_SPKI + public_key)
        message = work / "digest"
        message.write_bytes(digest)
        detached = work / "signature"
        detached.write_bytes(bytes.fromhex(signature["signature"]))
        verified = subprocess.check_output([
            "openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", key,
            "-rawin", "-in", message, "-sigfile", detached,
        ], text=True).strip()
    return {"plugin": node["plugin"], "publisher_fingerprint": fingerprint,
            "digest_blake3": digest.hex(), "openssl": verified}


def main():
    receipt, wasm, b3sum = map(Path, sys.argv[1:])
    workload = json.loads(receipt.read_bytes())
    artifacts = wasm.read_bytes()
    assert sha256(artifacts) == workload["wasm_sha256"]
    role_data = {
        role: verify_role(receipt.parent, role, node, blake3(b3sum, artifacts), b3sum)
        for role, node in workload["nodes"].items()
    }
    print(json.dumps({
        "signed_workload_sha256": sha256(receipt.read_bytes()),
        "wasm_sha256": sha256(artifacts),
        "openssl_version": subprocess.check_output(["openssl", "version"], text=True).strip(),
        "b3sum_version": subprocess.check_output([b3sum, "--version"], text=True).strip(),
        "roles": role_data,
    }, indent=2))


if __name__ == "__main__":
    main()
