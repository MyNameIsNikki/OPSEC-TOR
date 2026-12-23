import hashlib

import pytest

from opsec_tor.core import hibp, torrc


class _Resp:
    def __init__(self, status=200, text=""):
        self.status_code = status
        self.text = text


class _Session:
    def __init__(self, resp):
        self.resp = resp
        self.calls = []

    def get(self, url, **kw):
        self.calls.append((url, kw))
        if isinstance(self.resp, Exception):
            raise self.resp
        return self.resp


def test_digest_splits_sha1():
    prefix, suffix = hibp.digest_password("password")
    full = hashlib.sha1(b"password").hexdigest().upper()
    assert prefix == full[:5] and suffix == full[5:]
    assert len(prefix) == 5 and len(suffix) == 35


def test_check_password_matches_locally_without_sending_suffix():
    prefix, suffix = hibp.digest_password("hunter2")
    body = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:3\r\n" + f"{suffix}:42\r\n"
    sess = _Session(_Resp(text=body))
    res = hibp.check_password("hunter2", session=sess)
    assert res == {"prefix": prefix, "count": 42, "pwned": True}
    url, kw = sess.calls[0]
    assert url.endswith(prefix)
    assert kw["headers"]["Add-Padding"] == "true"
    assert suffix not in url


def test_check_password_absent_is_zero():
    sess = _Session(_Resp(text="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:9\r\n"))
    res = hibp.check_password("never-seen-password-xyz", session=sess)
    assert res["pwned"] is False and res["count"] == 0


def test_http_error_raises():
    sess = _Session(_Resp(status=503))
    with pytest.raises(hibp.HibpError):
        hibp.check_password("x", session=sess)


def test_parse_ignores_garbage():
    assert hibp.parse_range_body("nonsense\n:5\nABC:notanint\n", "abc") == 0


def test_exposure_labels():
    assert "Not found" in hibp.exposure_label(0)
    assert "Burn" in hibp.exposure_label(500) or "compromised" in hibp.exposure_label(500)
    assert "Massively" in hibp.exposure_label(50000)


def test_torrc_defaults():
    out = torrc.build_torrc()
    assert "SocksPort 127.0.0.1:9050" in out
    assert "ControlPort 127.0.0.1:9051" in out
    assert "CookieAuthentication 1" in out
    assert "IsolateDestAddr 1" in out
    assert out.count("ExcludeNodes") >= 1


def test_torrc_bridges_and_validation():
    opts = torrc.TorrcOptions(use_bridges=True, bridges=["obfs4 1.2.3.4:443 ABCD cert=xyz iat-mode=0"], socks_port=9150)
    out = torrc.build_torrc(opts)
    assert "SocksPort 127.0.0.1:9150" in out
    assert "Bridge obfs4 1.2.3.4:443" in out
    with pytest.raises(torrc.TorrcError):
        torrc.build_torrc(torrc.TorrcOptions(socks_port=80))
    with pytest.raises(torrc.TorrcError):
        torrc.build_torrc(torrc.TorrcOptions(socks_port=9050, control_port=9050))


def test_proxychains():
    out = torrc.build_proxychains("strict", 9050)
    assert "strict_chain" in out and "proxy_dns" in out and "socks5 127.0.0.1 9050" in out
    with pytest.raises(torrc.TorrcError):
        torrc.build_proxychains("bogus")


@pytest.mark.parametrize("platform", torrc.FIREWALL_PLATFORMS)
def test_firewall_platforms(platform):
    out = torrc.build_firewall_rules(platform)
    assert len(out) > 80


def test_firewall_rejects_unknown():
    with pytest.raises(torrc.TorrcError):
        torrc.build_firewall_rules("iptables99")


def test_format_eta():
    assert torrc.format_eta(42) == "42s"
    assert torrc.format_eta(125) == "2m 05s"
    assert torrc.format_eta(7320) == "2h 02m"
    assert torrc.format_eta(float("nan")) == "unknown"
