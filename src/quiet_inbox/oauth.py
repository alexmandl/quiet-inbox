"""OAuth 2.0 for installed apps (loopback redirect + PKCE) for the Gmail API."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.parse
import webbrowser
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Callable, Dict, Optional, Sequence

from . import net
from .files import read_json, tighten_permissions, write_private_json

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPE_MODIFY = "https://www.googleapis.com/auth/gmail.modify"
SCOPE_SEND = "https://www.googleapis.com/auth/gmail.send"

# (url, form body) -> parsed JSON. Used by tests to avoid the network.
TokenTransport = Callable[[str, bytes], Dict]


class OAuthError(Exception):
    pass


@dataclass(frozen=True)
class ClientConfig:
    client_id: str
    client_secret: str

    def __repr__(self) -> str:  # never print the secret
        return "ClientConfig(client_id=..., client_secret=***)"


def load_client_config(path) -> ClientConfig:
    try:
        tighten_permissions(path)
        data = read_json(path)
    except FileNotFoundError:
        raise OAuthError("client credentials file not found; see the Quickstart") from None
    except ValueError:
        raise OAuthError("client credentials file is not valid JSON") from None
    if not isinstance(data, dict):
        raise OAuthError("client credentials file has an unexpected format")
    section = data.get("installed") or data.get("web") or data
    if not isinstance(section, dict):
        raise OAuthError("client credentials file has an unexpected format")
    client_id = section.get("client_id")
    client_secret = section.get("client_secret")
    if not client_id or not client_secret:
        raise OAuthError("client credentials file is missing client_id or client_secret")
    return ClientConfig(client_id, client_secret)


def pkce_pair():
    verifier = secrets.token_urlsafe(64)[:96]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_auth_url(client: ClientConfig, redirect_uri: str, scopes: Sequence[str], state: str, challenge: str) -> str:
    params = {
        "client_id": client.client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(scopes),
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return AUTH_URL + "?" + urllib.parse.urlencode(params)


def post_token(form: Dict[str, str], transport: Optional[TokenTransport] = None) -> Dict:
    body = urllib.parse.urlencode(form).encode("ascii")
    if transport is not None:
        return transport(TOKEN_URL, body)
    try:
        resp = net.request(
            "POST",
            TOKEN_URL,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            data=body,
        )
    except net.HttpError as exc:
        raise OAuthError("token endpoint returned HTTP %d" % exc.status) from None
    return json.loads(resp.body.decode("utf-8"))


def exchange_code(client, code, redirect_uri, verifier, transport=None, clock=time.time) -> Dict:
    data = post_token(
        {
            "client_id": client.client_id,
            "client_secret": client.client_secret,
            "code": code,
            "code_verifier": verifier,
            "grant_type": "authorization_code",
            "redirect_uri": redirect_uri,
        },
        transport,
    )
    if "access_token" not in data:
        raise OAuthError("token endpoint did not return an access token")
    return {
        "access_token": data["access_token"],
        "refresh_token": data.get("refresh_token", ""),
        "scope": data.get("scope", ""),
        "expires_at": clock() + int(data.get("expires_in", 3600)),
    }


def save_token(path, token: Dict) -> None:
    write_private_json(path, token)


def run_local_flow(
    client: ClientConfig,
    scopes: Sequence[str],
    token_path,
    *,
    open_browser: bool = True,
    timeout: float = 300,
    transport: Optional[TokenTransport] = None,
    printer: Callable[[str], None] = print,
) -> Dict:
    """Interactive authorization: the redirect lands on 127.0.0.1 only."""
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(32)
    result: Dict[str, str] = {}

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def do_GET(self):  # noqa: N802
            expected_host = "127.0.0.1:%d" % self.server.server_address[1]
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1 or hosts[0] != expected_host:
                self.send_response(400)
                self.end_headers()
                return
            parsed = urllib.parse.urlsplit(self.path)
            params = urllib.parse.parse_qs(parsed.query)
            got_state = params.get("state", [""])[0]
            if parsed.path != "/callback" or not hmac.compare_digest(
                got_state.encode("utf-8"), state.encode("utf-8")
            ):
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b"Invalid request")
                return
            if "error" in params:
                result["error"] = params["error"][0][:100]
            else:
                result["code"] = params.get("code", [""])[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b"quiet-inbox received the authorization. You can close this tab.")

        def log_message(self, *args):  # keep codes out of logs
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.timeout = 1
    redirect_uri = "http://127.0.0.1:%d/callback" % server.server_port
    url = build_auth_url(client, redirect_uri, scopes, state, challenge)
    printer("Open this URL in your browser to authorize quiet-inbox:\n" + url)
    if open_browser:
        webbrowser.open(url)
    deadline = time.monotonic() + timeout
    try:
        while not result and time.monotonic() < deadline:
            server.handle_request()
    finally:
        server.server_close()
    if not result.get("code"):
        raise OAuthError("authorization was not completed: %s" % result.get("error", "timeout"))
    token = exchange_code(client, result["code"], redirect_uri, verifier, transport)
    save_token(token_path, token)
    return token


class TokenManager:
    """Returns a valid access token, refreshing it with the refresh token."""

    def __init__(self, client: ClientConfig, token_path, transport: Optional[TokenTransport] = None, clock=time.time):
        self._client = client
        self._path = Path(token_path)
        self._transport = transport
        self._clock = clock
        self._cache: Optional[Dict] = None
        self._lock = threading.Lock()

    def access_token(self) -> str:
        with self._lock:
            return self._access_token()

    def _access_token(self) -> str:
        token = self._cache
        if token is None:
            if not self._path.exists():
                raise OAuthError("no token found; run: quiet-inbox auth")
            tighten_permissions(self._path)
            try:
                token = read_json(self._path)
            except ValueError:
                raise OAuthError("token file is corrupted; run: quiet-inbox auth") from None
            if not isinstance(token, dict):
                raise OAuthError("token file has an unexpected format; run: quiet-inbox auth")
        try:
            expires_at = float(token.get("expires_at", 0))
        except (TypeError, ValueError):
            expires_at = 0.0  # corrupted value: refresh instead of crashing
        if token.get("access_token") and expires_at - 60 > self._clock():
            self._cache = token
            return token["access_token"]
        refresh = token.get("refresh_token")
        if not refresh:
            raise OAuthError("no refresh token; run: quiet-inbox auth")
        data = post_token(
            {
                "client_id": self._client.client_id,
                "client_secret": self._client.client_secret,
                "refresh_token": refresh,
                "grant_type": "refresh_token",
            },
            self._transport,
        )
        if "access_token" not in data:
            raise OAuthError("refresh failed")
        token = dict(token)
        token["access_token"] = data["access_token"]
        token["expires_at"] = self._clock() + int(data.get("expires_in", 3600))
        if data.get("refresh_token"):
            token["refresh_token"] = data["refresh_token"]
        save_token(self._path, token)
        self._cache = token
        return token["access_token"]
