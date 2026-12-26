import http.client
import threading
import urllib.parse

import pytest

from quiet_inbox.server import Keys, ServerOptions, cookie_name, make_server
from quiet_inbox.store import Store

TOKEN = "t" * 40


class FakeActions:
    def __init__(self):
        self.calls = []

    def archive(self, mid):
        self.calls.append(("archive", mid))

    def mark_read(self, mid):
        self.calls.append(("mark-read", mid))

    def unsubscribe(self, mid):
        self.calls.append(("unsubscribe", mid))


@pytest.fixture
def srv(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    store.save_message({"id": "m1", "subject": "Hi", "from_addr": "alice@example.org", "category": "personal",
                        "body_html": "<p>hello</p>", "received_at": 1})
    actions = FakeActions()
    server = make_server(ServerOptions("127.0.0.1", 0, TOKEN), store, actions)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    server.keys.test_port = server.server_address[1]
    yield server, actions, server.keys
    server.shutdown()
    server.server_close()
    store.close()


def req(server, method, path, body=None, headers=None, host=None):
    port = server.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": host or "127.0.0.1:%d" % port}
    if body is not None:
        body = urllib.parse.urlencode(body)
        h["Content-Type"] = "application/x-www-form-urlencoded"
    h.update(headers or {})
    conn.request(method, path, body=body, headers=h)
    r = conn.getresponse()
    data = r.read().decode()
    conn.close()
    return r, data


def sid_for(keys):
    if not hasattr(keys, "test_sid"):
        keys.test_sid = keys.new_session()
    return keys.test_sid


def cookie(keys, server=None):
    port = keys.test_port
    return {"Cookie": "%s=%s" % (cookie_name(port), sid_for(keys))}


def tok(keys, action, mid):
    return keys.csrf(sid_for(keys), action, mid)


def test_refuses_non_loopback_bind(tmp_path):
    with pytest.raises(ValueError):
        make_server(ServerOptions("0.0.0.0", 0, TOKEN), Store(tmp_path / "x.db"), FakeActions())


def test_requires_long_token(tmp_path):
    with pytest.raises(ValueError):
        make_server(ServerOptions("127.0.0.1", 0, "short"), Store(tmp_path / "x.db"), FakeActions())


def test_pages_need_auth_and_proxy_identity_headers_are_ignored(srv):
    server, _, keys = srv
    r, _ = req(server, "GET", "/m/m1")
    assert r.status == 401
    r, _ = req(server, "GET", "/m/m1", headers={"X-Forwarded-User": "alice@example.org",
                                                "X-Remote-User": "alice", "Remote-User": "alice"})
    assert r.status == 401
    r, body = req(server, "GET", "/m/m1", headers=cookie(keys))
    assert r.status == 200 and "hello" in body
    assert "script-src 'self'" in r.getheader("Content-Security-Policy")
    assert r.getheader("X-Frame-Options") == "DENY" and r.getheader("Referrer-Policy") == "no-referrer"


def test_wrong_cookie_rejected(srv):
    server, _, _ = srv
    r, _ = req(server, "GET", "/", headers={"Cookie": cookie_name(server.server_address[1]) + "=forged"})
    assert r.status == 401


def test_host_header_must_be_loopback(srv):
    server, _, keys = srv
    r, _ = req(server, "GET", "/", headers=cookie(keys), host="attacker.example.com")
    assert r.status == 400


def test_login_sets_strict_cookie(srv):
    server, _, keys = srv
    r, _ = req(server, "POST", "/login", body={"token": "wrong"})
    assert r.status == 403
    r, _ = req(server, "POST", "/login", body={"token": TOKEN})
    assert r.status == 303
    c = r.getheader("Set-Cookie")
    assert cookie_name(server.server_address[1]) + "=" in c and "HttpOnly" in c and "SameSite=Strict" in c
    assert "Max-Age=%d" % keys.ttl in c
    sid = c.split("=", 1)[1].split(";", 1)[0]
    assert keys.check_session(sid) and len(sid) >= 40


@pytest.mark.parametrize("action", ["archive", "mark-read", "unsubscribe"])
def test_get_never_changes_state(srv, action):
    server, actions, keys = srv
    r, _ = req(server, "GET", "/action/%s?id=m1&csrf=%s" % (action, tok(keys, action, "m1")), headers=cookie(keys))
    assert r.status == 405 and actions.calls == []


def test_post_action_requires_auth_and_csrf(srv):
    server, actions, keys = srv
    r, _ = req(server, "POST", "/action/archive", body={"id": "m1", "csrf": tok(keys, "archive", "m1")})
    assert r.status == 401
    r, _ = req(server, "POST", "/action/archive", body={"id": "m1", "csrf": "bad"}, headers=cookie(keys))
    assert r.status == 403
    r, _ = req(server, "POST", "/action/archive", body={"id": "m1", "csrf": tok(keys, "mark-read", "m1")},
               headers=cookie(keys))
    assert r.status == 403
    assert actions.calls == []
    r, _ = req(server, "POST", "/action/archive", body={"id": "m1", "csrf": tok(keys, "archive", "m1")},
               headers=cookie(keys))
    assert r.status == 303 and actions.calls == [("archive", "m1")]


def test_cross_origin_post_refused(srv):
    server, actions, keys = srv
    h = dict(cookie(keys))
    h["Origin"] = "https://evil.example.com"
    r, _ = req(server, "POST", "/action/archive", body={"id": "m1", "csrf": tok(keys, "archive", "m1")}, headers=h)
    assert r.status == 403 and actions.calls == []
    h = dict(cookie(keys))
    h["Sec-Fetch-Site"] = "cross-site"
    r, _ = req(server, "POST", "/action/archive", body={"id": "m1", "csrf": tok(keys, "archive", "m1")}, headers=h)
    assert r.status == 403 and actions.calls == []


def test_other_methods_refused(srv):
    server, _, keys = srv
    r, _ = req(server, "DELETE", "/m/m1", headers=cookie(keys))
    assert r.status == 405


def test_path_ids_validated(srv):
    server, _, keys = srv
    r, _ = req(server, "GET", "/m/..%2f..%2fetc", headers=cookie(keys))
    assert r.status == 404


def assert_secure(response):
    assert response.headers.get_all("X-Content-Type-Options") == ["nosniff"]
    assert response.headers.get_all("Cache-Control") == ["no-store"]
    assert response.headers.get_content_charset() == "utf-8"
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["Server"].strip() == "quiet-inbox"


def test_headers_and_method_authorization(srv):
    server, actions, keys = srv
    for method in ("PUT", "DELETE", "PATCH", "MKCOL", "OPTIONS", "CUSTOM"):
        for host, headers, status in (("example.com", cookie(keys), 400), (None, {}, 401),
                                      (None, cookie(keys), 405)):
            r, data = req(server, method, "/private-marker", headers=headers, host=host)
            assert r.status == status
            assert_secure(r)
            assert "private-marker" not in data and method not in data
    for method, path, status in [
        ("GET", "/login", 200), ("GET", "/", 200), ("HEAD", "/m/m1", 200),
        ("GET", "/static/viewer.js", 200), ("GET", "/missing", 404),
        ("GET", "http://[/x", 400), ("POST", "http://[/x", 400),
        ("POST", "/login", 303), ("POST", "/action/archive", 403),
    ]:
        r, data = req(server, method, path, {"token": TOKEN, "id": "m1"} if method == "POST" else None, cookie(keys))
        assert r.status == status
        assert_secure(r)
        if method == "HEAD":
            assert not data
    assert req(server, "GET", "/action/archive")[0].status == 401
    assert not actions.calls


def test_parser_error_does_not_echo_input(srv):
    import socket

    server, _, _ = srv
    with socket.create_connection(server.server_address, timeout=3) as sock:
        sock.sendall(b"GET /private-marker HTTP/invalid\r\n\r\n")
        response = http.client.HTTPResponse(sock)
        response.begin()
        assert response.status == 400
        assert_secure(response)
        assert response.read() == b"request rejected"


def test_short_or_stalled_post_never_executes_a_complete_action(srv):
    import socket

    server, actions, keys = srv
    server.RequestHandlerClass.timeout = 0.2
    form = urllib.parse.urlencode({"csrf": tok(keys, "archive", "m1"), "id": "m1"})
    raw = ("POST /action/archive HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nCookie: %s\r\n"
           "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s"
           % (keys.test_port, cookie(keys)["Cookie"], len(form) + 1, form))
    for status in (400, 408):
        with socket.create_connection(server.server_address, timeout=3) as sock:
            sock.sendall(raw.encode())
            if status == 400:
                sock.shutdown(socket.SHUT_WR)
            response = http.client.HTTPResponse(sock)
            response.begin()
            assert response.status == status
            assert_secure(response)
            assert response.headers["Connection"] == "close"
            response.read()
            assert sock.recv(1) == b""
    assert not actions.calls


def test_separate_read_and_write_timeouts(srv):
    server, _, _ = srv
    handler = server.RequestHandlerClass
    assert handler.timeout == 10
    seen = []
    for name in ("handle_one_request", "parse_request", "_form", "send_response"):
        original = getattr(handler, name)

        def observe(self, *args, method=original, stage=name):
            seen.append((stage, self.connection.gettimeout()))
            return method(self, *args)

        setattr(handler, name, observe)
    assert req(server, "POST", "/login", {"token": TOKEN})[0].status == 303
    assert seen == [("handle_one_request", 10), ("parse_request", 10), ("_form", 10), ("send_response", 30)]


def test_unauthenticated_post_skips_form_and_routing(srv, monkeypatch):
    server, actions, _ = srv
    monkeypatch.setattr(server.RequestHandlerClass, "_form", lambda self: pytest.fail("read unauthenticated form"))
    for path in ("/action/archive", "/unknown"):
        assert req(server, "POST", path)[0].status == 401
    assert not actions.calls


def test_digest_archive_refreshes_without_rewriting(srv, tmp_path):
    from quiet_inbox.digest import render_digest

    server, _, keys = srv
    headers = cookie(keys)
    folder = tmp_path / "digests"
    assert "No saved digests" in req(server, "GET", "/digests", headers=headers)[1]
    folder.mkdir()
    first = folder / "digest-2024-02-29-2200.html"
    original = render_digest([], title="Saved edition")
    assert "<script" not in original and "data-theme" not in original
    first.write_text(original)
    stamp = first.stat().st_mtime_ns
    path = "/digest/" + first.name
    for route in ("/digests", path):
        assert req(server, "GET", route)[0].status == 401
        assert req(server, "HEAD", route)[0].status == 401
        assert req(server, "GET", route, headers=headers, host="bad.example.com")[0].status == 400
        response, page = req(server, "GET", route, headers=headers)
        assert response.status == 200
        assert response.headers.get_all("Cache-Control") == ["no-store"]
        assert response.headers.get_all("X-Content-Type-Options") == ["nosniff"]
        assert len(response.headers.get_all("Content-Security-Policy")) == 1
        csp = response.getheader("Content-Security-Policy")
        assert "script-src 'self';" in csp and "img-src 'none'" in csp and "frame-ancestors 'none'" in csp
        assert page.count("<script") == 1 and '<script src="/static/viewer.js"></script>' in page
        assert "data-theme" in page and 'id="theme-toggle"' in page
        assert "February 2024" in page and "Previous digest" not in page and "Next digest" not in page
        assert req(server, "HEAD", route, headers=headers)[1] == ""
    second = folder / "2024-03-02-0900.html"
    second.write_text('<h1>Second</h1><script>alert(1)</script><img src="x" onerror="bad()">')
    third = folder / "digest-2024-03-02-1800.html"
    third.write_text("<p>Last</p>")
    page = req(server, "GET", path, headers=headers)[1]
    assert "Saved edition" in page and "Next digest" in page and second.name in page
    assert "Previous digest" not in page and "/digests?month=2024-03" in page
    page = req(server, "GET", "/digest/" + second.name, headers=headers)[1]
    assert first.name in page and third.name in page and "Previous digest" in page and "Next digest" in page
    assert "Second" in page and "alert(1)" not in page and "onerror" not in page
    page = req(server, "GET", "/digest/" + third.name, headers=headers)[1]
    assert "Previous digest" in page and "Next digest" not in page
    page = req(server, "GET", "/digests?month=2024-03", headers=headers)[1]
    assert "March 2024" in page and "/digests?month=2024-02" in page and "Mon" in page
    assert first.read_text() == original and first.stat().st_mtime_ns == stamp


def test_digest_paths_fail_closed(srv, tmp_path):
    server, _, keys = srv
    folder = tmp_path / "digests"
    folder.mkdir()
    outside = tmp_path / "2025-01-01.html"
    outside.write_text("outside content")
    (folder / outside.name).symlink_to(outside)
    (folder / "2024-02-30.html").write_text("bad date")
    (folder / "other.html").write_text("unrelated")
    (folder / "2025-01-03.html").mkdir()
    for suffix in ("", "../2025-01-01.html", "%2e%2e%2f2025-01-01.html", "2025-01-01.html",
                   "other.html", "2024-02-30.html", "2025-01-03.html", "2025-01-04.html",
                   "2025-01-01.html%00", "2025-01-01/extra.html", "2025-01-01..html"):
        response, page = req(server, "GET", "/digest/" + suffix, headers=cookie(keys))
        assert response.status == 404 and "outside content" not in page
    assert "No saved digests" in req(server, "GET", "/digests", headers=cookie(keys))[1]
    folder.rename(tmp_path / "old")
    folder.symlink_to(tmp_path, target_is_directory=True)
    assert req(server, "GET", "/digest/" + outside.name, headers=cookie(keys))[0].status == 404


def test_calendar_crosses_years_and_rejects_linked_parent(tmp_path):
    from quiet_inbox.digest_calendar import digest_page

    directory = tmp_path / "data" / "digests"
    directory.mkdir(parents=True)
    for name in ("2024-12-31.html", "2025-01-01.html"):
        (directory / name).write_text("<p>Saved</p>")
    page = digest_page(directory, "2025-01-01.html")
    assert "January 2025" in page and "/digests?month=2024-12" in page
    assert 'rel="prev" href="/digest/2024-12-31.html"' in page
    assert digest_page(directory, None, "month=2025-13") is None
    linked = tmp_path / "linked"
    linked.symlink_to(directory.parent, target_is_directory=True)
    assert digest_page(linked / "digests", "2025-01-01.html") is None


def test_saved_digest_rejects_excess_characters(tmp_path, monkeypatch):
    from quiet_inbox import digest_calendar

    monkeypatch.setattr(digest_calendar, "MAX_INPUT_CHARS", 8)
    path = tmp_path / "2025-01-01.html"
    path.write_text("abcdefgh", encoding="utf-8")
    assert "abcdefgh" in digest_calendar.digest_page(tmp_path, path.name)
    path.write_text("abcdefghi", encoding="utf-8")
    assert digest_calendar.digest_page(tmp_path, path.name) is None
