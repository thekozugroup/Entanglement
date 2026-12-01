"""Run the documented relay-only smoke test against the independent upstream server."""
import argparse
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("relay", type=Path)
    args = parser.parse_args()
    binary = args.relay.resolve(strict=True)
    version = subprocess.check_output([binary, "--version"], text=True).strip()
    assert "1.5.0" in version
    with binary.open("rb") as stream:
        print(version, hashlib.file_digest(stream, "sha256").hexdigest(), flush=True)
    with tempfile.TemporaryDirectory(prefix="ent-relay-") as temp:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        config = Path(temp) / "relay.toml"
        config.write_text(
            f'http_bind_addr = "127.0.0.1:{port}"\nenable_relay = true\n'
            'enable_quic_addr_discovery = false\nenable_metrics = false\n'
        )
        with subprocess.Popen([binary, "--config-path", config]) as relay:
            try:
                deadline = time.monotonic() + 15
                while True:
                    assert relay.poll() is None, "relay exited during startup"
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.05)
                subprocess.run(
                    ["cargo", "test", "--offline", "--locked", "-p", "entangle-mesh-iroh",
                     "--lib", "--", "--ignored", "--exact",
                     "transport::relay_test::authenticated_request_crosses_local_relay", "--nocapture"],
                    env={**os.environ, "ENTANGLE_TEST_RELAY_PORT": str(port)}, check=True,
                )
            finally:
                if relay.poll() is None:
                    relay.terminate()


if __name__ == "__main__":
    main()
