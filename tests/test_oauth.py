import json
import urllib.parse

import pytest

from quiet_inbox import oauth
from quiet_inbox.files import file_mode, read_json


def test_auth_url_uses_pkce_and_state():
    client = oauth.ClientConfig("cid.example", "not-a-real-secret")
    verifier, challenge = oauth.pkce_pair()
    url = oauth.build_auth_url(client, "http://127.0.0.1:5000/callback", [oauth.SCOPE_MODIFY], "st", challenge)
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    assert url.startswith(oauth.AUTH_URL)
    assert q["code_challenge_method"] == ["S256"] and q["state"] == ["st"]
    assert q["redirect_uri"] == ["http://127.0.0.1:5000/callback"]
    assert 43 <= len(verifier) <= 128


def test_client_repr_hides_secret():
    assert "not-a-real-secret" not in repr(oauth.ClientConfig("cid", "not-a-real-secret"))


def test_load_client_config(tmp_path):
    p = tmp_path / "credentials.json"
    p.write_text(json.dumps({"installed": {"client_id": "cid", "client_secret": "s"}}))
    assert oauth.load_client_config(p).client_id == "cid"
    p.write_text("{}")
    with pytest.raises(oauth.OAuthError):
        oauth.load_client_config(p)


def test_token_refresh_and_private_file(tmp_path):
    token_path = tmp_path / "secrets" / "token.json"
    oauth.save_token(token_path, {"access_token": "old", "refresh_token": "r1", "expires_at": 0})
    assert file_mode(token_path) == 0o600
    seen = []

    def transport(url, body):
        seen.append((url, urllib.parse.parse_qs(body.decode())))
        return {"access_token": "new", "expires_in": 3600}

    tm = oauth.TokenManager(oauth.ClientConfig("cid", "s"), token_path, transport=transport, clock=lambda: 1000.0)
    assert tm.access_token() == "new"
    assert seen[0][0] == oauth.TOKEN_URL and seen[0][1]["grant_type"] == ["refresh_token"]
    stored = read_json(token_path)
    assert stored["refresh_token"] == "r1" and stored["access_token"] == "new"
    assert file_mode(token_path) == 0o600
    assert tm.access_token() == "new" and len(seen) == 1


def test_missing_token_is_clear_error(tmp_path):
    tm = oauth.TokenManager(oauth.ClientConfig("cid", "s"), tmp_path / "none.json")
    with pytest.raises(oauth.OAuthError):
        tm.access_token()


def test_no_temp_files_left_behind(tmp_path):
    oauth.save_token(tmp_path / "token.json", {"a": 1})
    assert [p.name for p in tmp_path.iterdir()] == ["token.json"]
