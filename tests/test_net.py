import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from quiet_inbox import net


class _Redirector(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "http://127.0.0.1:9/elsewhere")
        self.end_headers()

    def log_message(self, *a):
        pass


class _Ok(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"direct")

    def log_message(self, *a):
        pass


def test_opener_ignores_proxy_environment(monkeypatch):
    # A dead proxy in the environment must not be used: the request goes direct.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    opener = net.build_opener()
    assert not any(getattr(h, "proxies", None) for h in opener.handlers)
    server = HTTPServer(("127.0.0.1", 0), _Ok)
    t = threading.Thread(target=server.handle_request, daemon=True)
    t.start()
    try:
        assert net.build_opener().open("http://127.0.0.1:%d/" % server.server_port, timeout=5).read() == b"direct"
    finally:
        t.join(5)
        server.server_close()


def test_opener_uses_redirect_blocker():
    opener = net.build_opener()
    redirectors = [h for h in opener.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
    assert redirectors and all(isinstance(h, net.NoRedirectHandler) for h in redirectors)


def test_redirects_are_refused():
    server = HTTPServer(("127.0.0.1", 0), _Redirector)
    t = threading.Thread(target=server.handle_request, daemon=True)
    t.start()
    try:
        with pytest.raises(net.RedirectBlockedError):
            net.request("GET", "http://127.0.0.1:%d/" % server.server_port, timeout=5)
    finally:
        t.join(5)
        server.server_close()


def test_rejects_non_http_schemes():
    with pytest.raises(ValueError):
        net.request("GET", "file:///etc/passwd")
