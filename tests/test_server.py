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


_SIDS = {}


def sid_for(keys):
    if id(keys) not in _SIDS:
        _SIDS[id(keys)] = keys.new_session()
    return _SIDS[id(keys)]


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
