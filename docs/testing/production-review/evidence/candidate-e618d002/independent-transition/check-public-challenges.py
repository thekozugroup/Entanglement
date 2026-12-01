"""Verify both recorded source receipts and replay the public Ed25519 challenges."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inspect(base, receipt_commit, generated_public_key, run_crypto):
    receipt = json.loads((base / "receipt.json").read_bytes())
    if receipt["source_commit"] != receipt_commit or receipt["exit_code"] != 0:
        raise ValueError("Signing receipt refers to another run")
    names = {"run.py", "transition.rs", "public", "sig", "challenge", "challenge.sig", "new-public.pem", "new-signature"}
    digests = receipt["evidence_sha256"]
    if set(digests) != names:
        raise ValueError("Signing evidence list differs")
    for name in names:
        path = generated_public_key if name == "new-public.pem" else base / name
        if sha(path) != digests[name]:
            raise ValueError(f"Signing evidence differs for {receipt_commit} {name}")
    info = {"source_commit": receipt_commit, "receipt_sha256": sha(base / "receipt.json"), "bound_items": len(digests)}
    if run_crypto:
        with tempfile.TemporaryDirectory() as tmp:
            challenge = base / "challenge"
            raw = challenge.read_bytes()
            altered = Path(tmp) / "challenge-altered"
            altered.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            checks = []
            for key, signature in [(base / "public", base / "challenge.sig"), (generated_public_key, base / "new-signature")]:
                der = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", str(key), "-outform", "DER"])
                if len(der) != 44 or der[:12] != bytes.fromhex("302a300506032b6570032100"):
                    raise ValueError("Expected an Ed25519 public key")
                command = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(key), "-rawin", "-sigfile", str(signature), "-in"]
                exits = [subprocess.run(command + [path], capture_output=True).returncode for path in (challenge, altered)]
                if exits != [0, 1]:
                    raise ValueError(f"Unexpected OpenSSL challenge result {exits}")
                checks.append(dict(public_key_sha256=sha(key), signature_sha256=sha(signature), original_exit=exits[0], altered_exit=exits[1]))
            info["signature_checks"] = checks
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--digests-only", action="store_true", help="check stored bytes without invoking OpenSSL")
    args = parser.parse_args()
    current = Path(__file__).resolve().parent
    previous = current.parents[1] / "candidate-58e8db17" / "independent-transition"
    cases = [(previous, "58e8db1786fc24ddf44a1b5573f2df00f7d3956b", current / "previous-new-public.pub"),
             (current, "e618d002f4c9b2cea6ee64d98bd475f14dc23e32", current / "new-public.pem")]
    records = [inspect(base, commit, key, not args.digests_only) for base, commit, key in cases]
    print(json.dumps(records, indent=2))


if __name__ == "__main__":
    main()
