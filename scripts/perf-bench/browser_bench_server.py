#!/usr/bin/env python3
"""One local page, one result. Also used in-process by run-bench.py."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
from urllib.parse import urlsplit

PAGE = Path(__file__).with_name("web") / "bench.html"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if urlsplit(self.path).path != "/bench.html":
            return self.send_error(404)
        data = PAGE.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path != "/result":
            return self.send_error(404)
        try:
            n = int(self.headers["Content-Length"])
            if (
                not 0 < n <= 65536
                or self.headers.get_content_type() != "application/json"
            ):
                raise ValueError
            row = json.loads(self.rfile.read(n))
            if not isinstance(row, dict) or row.get("status") not in ("pass", "skip"):
                raise ValueError
            if self.server.run_id and row.get("run_id") != self.server.run_id:
                raise ValueError
        except (ValueError, TypeError):
            return self.send_error(400)
        self.send_response(204)
        self.end_headers()
        self.wfile.flush()
        self.server.result = row
        self.server.done.set()


class Server(ThreadingHTTPServer):
    def __init__(self, port=0, run_id=None):
        super().__init__(("127.0.0.1", port), Handler)
        self.run_id = run_id
        self.done = threading.Event()
        self.url = f"http://127.0.0.1:{self.server_port}/bench.html"

    def __enter__(self):
        threading.Thread(target=self.serve_forever, args=(0.05,), daemon=True).start()
        return self

    def __exit__(self, *args):
        self.shutdown()
        self.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--timeout", type=float, default=45)
    parser.add_argument("--run-id")
    args = parser.parse_args()
    with Server(args.port, args.run_id) as server:
        print(server.url, flush=True)
        if not server.done.wait(args.timeout):
            raise SystemExit("Browser result timeout")
        print(json.dumps(server.result))
