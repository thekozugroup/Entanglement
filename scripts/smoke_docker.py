"""A stand-in Docker Engine on a Unix socket, for the smoke scripts: the ping
and the container list, which is what the docker plugin's `list` asks for."""

import http.server
import json
import socketserver
import threading

API_VERSION = "1.47"
CONTAINER = {
    "Id": "5" * 64,
    "Names": ["/web"],
    "Image": "nginx:1.27",
    "State": "running",
    "Status": "Up 2 hours",
    "Created": 1700000000,
    "Labels": {},
}


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.requests.append(self.path)
        status = 200
        if self.path == "/_ping":
            body = b"OK"
        elif self.path.split("?")[0] == f"/v{API_VERSION}/containers/json":
            body = json.dumps([CONTAINER]).encode()
        else:
            status, body = 404, b'{"message":"the stand-in does not have this"}'
        self.send_response(status)
        self.send_header("Api-Version", API_VERSION)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # the default needs a client address
        pass


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class StandInEngine:
    """Listens at `socket` until `sandbox` is left."""

    def __init__(self, sandbox, socket):
        self.socket = socket
        server = _Server(str(socket), _Handler)
        server.requests = self.requests = []
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()

        def stop():
            server.shutdown()
            server.server_close()

        sandbox.on_cleanup(stop)
