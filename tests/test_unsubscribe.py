import socket

import pytest

from quiet_inbox.unsubscribe import (UnsubscribeError, is_public_ip, one_click_target, one_click_unsubscribe,
                                     parse_list_unsubscribe, resolve_public, validate_url)

from factories import make_msg


def resolver_for(*ips):
    def resolve(host, port, family=0, type_=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]
    return resolve


class FakeResponse:
    def __init__(self, status):
        self.status = status

    def read(self, n=-1):
        return b""


class FakeConn:
    instances = []

    def __init__(self, host, ip, timeout, status=200):
        self.host, self.ip, self.timeout, self.status = host, ip, timeout, status
        self.requests = []
        FakeConn.instances.append(self)

    def request(self, method, path, body=None, headers=None):
        self.requests.append((method, path, body, headers))

    def getresponse(self):
        return FakeResponse(self.status)

    def close(self):
        pass


def test_parse_header_and_one_click_detection():
    header = "<mailto:leave@example.com?subject=unsub>, <https://example.com/u?id=1>"
    https, mailto = parse_list_unsubscribe(header)
    assert https == ["https://example.com/u?id=1"] and len(mailto) == 1
    msg = make_msg(extra_headers={"List-Unsubscribe": header, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"})
    assert one_click_target(msg) == "https://example.com/u?id=1"
    assert one_click_target(make_msg(extra_headers={"List-Unsubscribe": header})) is None


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0",
                                "100.64.0.1", "224.0.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1",
                                "192.0.2.1", "not-an-ip"])
def test_private_and_reserved_ips_blocked(ip):
    assert not is_public_ip(ip)


def test_public_ip_allowed():
    assert is_public_ip("93.184.216.34") and is_public_ip("2606:2800:220:1:248:1893:25c8:1946")


@pytest.mark.parametrize("url", ["http://example.com/u", "https://user:pw@example.com/u", "https://example.com:8443/u",
                                 "javascript:alert(1)", "https:///nohost", "https://exa mple.com/u", ""])
def test_url_validation(url):
    with pytest.raises(UnsubscribeError):
        validate_url(url)


def test_dns_rebinding_to_private_address_blocked():
    with pytest.raises(UnsubscribeError):
        resolve_public("example.com", resolver_for("93.184.216.34", "10.0.0.7"))


def test_successful_one_click_is_pinned_post():
    FakeConn.instances.clear()
    status = one_click_unsubscribe("https://example.com/u?id=1", resolver=resolver_for("93.184.216.34"),
                                   connection_factory=FakeConn)
    conn = FakeConn.instances[-1]
    assert status == 200 and conn.ip == "93.184.216.34" and conn.host == "example.com"
    method, path, body, headers = conn.requests[0]
    assert method == "POST" and path == "/u?id=1" and body == "List-Unsubscribe=One-Click"
    assert conn.timeout <= 10


def test_redirect_is_not_followed():
    factory = lambda h, ip, t: FakeConn(h, ip, t, status=302)
    with pytest.raises(UnsubscribeError):
        one_click_unsubscribe("https://example.com/u", resolver=resolver_for("93.184.216.34"), connection_factory=factory)


def test_private_target_never_connects():
    FakeConn.instances.clear()
    with pytest.raises(UnsubscribeError):
        one_click_unsubscribe("https://internal.example.com/u", resolver=resolver_for("192.168.0.10"),
                              connection_factory=FakeConn)
    assert FakeConn.instances == []
