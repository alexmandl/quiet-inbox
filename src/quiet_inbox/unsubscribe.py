"""RFC 8058 one click unsubscribe with SSRF protection.

The target URL must be https, must resolve only to public IP addresses, and
the connection is pinned to the checked address so DNS rebinding cannot
redirect it to the local network. Redirects are never followed and no proxy
is used.
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import time
import urllib.parse
from typing import Callable, List, Optional, Tuple

from .message import Message

MAX_URL_LEN = 2048
BLOCKED_NETWORKS = (
    ipaddress.ip_network("64:ff9b::/96"),    # NAT64 can reach IPv4 private ranges
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2002::/16"),       # 6to4 embeds an IPv4 address
    ipaddress.ip_network("100.64.0.0/10"),   # carrier grade NAT
    ipaddress.ip_network("::ffff:0:0:0/96"), # IPv4 translated (RFC 2765)
    ipaddress.ip_network("fec0::/10"),       # deprecated site local
    ipaddress.ip_network("::/96"),           # IPv4 compatible, deprecated
    ipaddress.ip_network("100::/64"),        # discard only
    ipaddress.ip_network("2001::/32"),       # Teredo embeds an IPv4 address
)
MAX_CANDIDATES = 4
DEFAULT_TIMEOUT = 10.0
_ANGLE = re.compile(r"<([^<>]+)>")

Resolver = Callable[..., list]


class UnsubscribeError(Exception):
    pass


def parse_list_unsubscribe(value: str) -> Tuple[List[str], List[str]]:
    https, mailto = [], []
    for item in _ANGLE.findall(value or ""):
        item = item.strip()
        low = item.lower()
        if low.startswith("https://"):
            https.append(item)
        elif low.startswith("mailto:"):
            mailto.append(item)
    return https, mailto


def one_click_target(msg: Message) -> Optional[str]:
    """Return the https URL when the sender advertises RFC 8058 one click."""
    post = msg.header("list-unsubscribe-post")
    if "list-unsubscribe=one-click" not in post.lower().replace(" ", ""):
        return None
    https, _ = parse_list_unsubscribe(msg.header("list-unsubscribe"))
    return https[0] if https else None


def is_public_ip(value: str) -> bool:
    if "%" in value:
        return False  # scoped (zone) addresses are link local by definition
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if any(ip.version == net.version and ip in net for net in BLOCKED_NETWORKS):
        return False
    return ip.is_global and not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    )


def validate_url(url: str) -> urllib.parse.SplitResult:
    if not url or len(url) > MAX_URL_LEN or any(ord(c) < 33 or ord(c) >= 127 for c in url):
        raise UnsubscribeError("invalid URL (only printable ASCII is allowed)")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        raise UnsubscribeError("invalid URL") from None
    if parts.scheme != "https":
        raise UnsubscribeError("only https unsubscribe links are allowed")
    if parts.username or parts.password:
        raise UnsubscribeError("credentials in URL are not allowed")
    if not parts.hostname:
        raise UnsubscribeError("missing host")
    if port not in (None, 443):
        raise UnsubscribeError("only port 443 is allowed")
    return parts


def resolve_public(host: str, resolver: Resolver = socket.getaddrinfo) -> List[str]:
    """All addresses for host, IPv4 first. Fails if any address is not public."""
    try:
        infos = resolver(host, 443, 0, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, ValueError) as exc:  # includes invalid IDNA labels
        raise UnsubscribeError("DNS lookup failed") from exc
    addresses = sorted({str(info[4][0]) for info in infos}, key=lambda a: (":" in a, a))
    if not addresses:
        raise UnsubscribeError("host did not resolve")
    for addr in addresses:
        if not is_public_ip(addr):
            raise UnsubscribeError("host resolves to a private or reserved address")
    return addresses


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to a fixed IP, still verifying the certificate for host."""

    def __init__(self, host: str, ip: str, timeout: float, context: Optional[ssl.SSLContext] = None):
        super().__init__(host, 443, timeout=timeout, context=context or ssl.create_default_context())
        self._pinned_ip = ip

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def one_click_unsubscribe(
    url: str,
    *,
    resolver: Resolver = socket.getaddrinfo,
    connection_factory: Optional[Callable[[str, str, float], http.client.HTTPConnection]] = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> int:
    parts = validate_url(url)
    addresses = resolve_public(parts.hostname, resolver)
    factory = connection_factory or (lambda host, addr, t: PinnedHTTPSConnection(host, addr, t))
    path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
    status = None
    last_error: Optional[Exception] = None
    deadline = time.monotonic() + timeout  # total budget, not per address
    for ip in addresses[:MAX_CANDIDATES]:  # every candidate was already checked as public
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        conn = factory(parts.hostname, ip, remaining)
        try:
            conn.request(
                "POST",
                path,
                body="List-Unsubscribe=One-Click",
                headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "quiet-inbox"},
            )
            resp = conn.getresponse()
            status = resp.status  # the body is never read, so a slow server cannot stall us
            break
        except (OSError, ValueError, http.client.HTTPException) as exc:  # refused, unreachable, TLS, bad reply
            last_error = exc
        finally:
            conn.close()
    if status is None:
        raise UnsubscribeError("could not reach unsubscribe endpoint: %s" % type(last_error).__name__
                               if last_error else "could not reach unsubscribe endpoint in time")
    if 300 <= status < 400:
        raise UnsubscribeError("unsubscribe endpoint answered with a redirect, which is not followed")
    if status < 200 or status >= 400:
        raise UnsubscribeError("unsubscribe endpoint answered HTTP %d" % status)
    return status
