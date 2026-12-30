"""Unit tests: no internet. End-to-end runs are in tests/lab (python3 tests/lab/run_lab.py)."""
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
collect_ignore_glob = ["lab/*"]


class Progress:
    """Stands in for the progress display and keeps what was said."""
    def __init__(self):
        self.said = []

    def __getattr__(self, name):
        return lambda *a, **k: self.said.append((name, *a))


@pytest.fixture
def progress():
    return Progress()


@pytest.fixture
def ds(tmp_path, monkeypatch):
    from core.datastore import DataStore
    monkeypatch.setattr(DataStore, "_instance", None)
    return DataStore(str(tmp_path / "t.db"))


@pytest.fixture
def site():
    """site(answer) starts a server on localhost; answer(handler) -> (status, headers, body). Returns its base address;
    .seen holds the requests as (method, path, headers)."""
    servers = []

    def start(answer):
        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def one(self):
                n = int(self.headers.get("Content-Length") or 0)
                self.body = self.rfile.read(n).decode() if n else ""
                srv.seen.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}))
                st, hd, out = answer(self)
                raw = out if isinstance(out, bytes) else out.encode()
                self.send_response(st)
                for k, v in hd.items():
                    self.send_header(k, v)
                if "Content-Length" not in hd:
                    self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                if "Content-Length" in hd:
                    self.close_connection = True
            do_GET = do_POST = do_OPTIONS = do_HEAD = one

        class S(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, *a):
                pass
        srv = S(("127.0.0.1", 0), H)
        srv.seen = []
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)

        class Base(str):
            pass
        b = Base(f"http://localhost:{srv.server_port}")
        b.seen = srv.seen
        return b
    yield start
    for s in servers:
        s.shutdown()


@pytest.fixture
def nosleep(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda s: None)


@pytest.fixture(params=["urllib", "requests", "curl_cffi"])
def client(request, monkeypatch):
    """The same test with each of the three HTTP clients; requests and curl_cffi are optional packages."""
    from core import http_client
    if request.param != "urllib":
        pytest.importorskip(request.param)
    monkeypatch.setattr(http_client, "impersonation_active", lambda: request.param == "curl_cffi")
    if request.param == "urllib":
        monkeypatch.setattr(http_client, "_HAS_REQUESTS", False)
    return request.param
