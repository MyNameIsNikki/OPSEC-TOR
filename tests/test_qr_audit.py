from pathlib import Path

import pytest

from opsec_tor.core import audit, qr


def test_split_and_reassemble_roundtrip():
    text = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n" + ("A" * 5000) + "\n-----END PGP PUBLIC KEY BLOCK-----\n"
    frames = qr.split_payload(text, "m")
    assert len(frames) > 1
    assert all(f.startswith("OPSEC1|") for f in frames)
    assert qr.reassemble(frames) == text
    assert qr.reassemble(list(reversed(frames))) == text


def test_reassemble_missing_frame():
    frames = qr.split_payload("x" * 600, "m", chunk_size=200)
    with pytest.raises(qr.QrError, match="missing frames"):
        qr.reassemble(frames[:-1])


def test_reassemble_rejects_garbage():
    with pytest.raises(qr.QrError):
        qr.reassemble(["hello world"])


def test_render_png_and_sheet(tmp_path):
    text = "OPSEC paper backup " * 200
    frames = qr.split_payload(text, "m")
    paths = qr.render_sheet(text, tmp_path, prefix="key", error="m", label="TEST LABEL")
    assert len(paths) == len(frames)
    assert all(p.exists() and p.suffix == ".png" for p in paths)
    from PIL import Image

    img = Image.open(paths[0])
    assert img.width > 200 and img.height > 200
    single = qr.render_png("hello", tmp_path / "single")
    assert single.name == "single.png" and single.exists()


def test_empty_payload_raises():
    with pytest.raises(qr.QrError):
        qr.split_payload("")


PREFS = """
user_pref("javascript.enabled", false);
user_pref("webgl.disabled", true);
user_pref("media.peerconnection.enabled", false);
user_pref("network.proxy.socks_remote_dns", true);
user_pref("network.dns.disablePrefetch", true);
user_pref("browser.privatebrowsing.autostart", true);
user_pref("extensions.enabledAddons", "uBlock0@raymondhill.net:1.50;noscript@noscript.net:11.4");
user_pref("browser.startup.homepage", "about:blank");
user_pref("security.sandbox.content.level", 6);
"""


def test_parse_prefs_types():
    prefs = audit.parse_prefs(PREFS)
    assert prefs["javascript.enabled"] is False
    assert prefs["security.sandbox.content.level"] == 6
    assert prefs["browser.startup.homepage"] == "about:blank"


def test_audit_prefs_good_profile():
    findings = audit.audit_prefs(audit.parse_prefs(PREFS))
    by = {f.check: f for f in findings}
    assert by["javascript.enabled"].severity == "ok"
    assert by["media.peerconnection.enabled"].severity == "ok"
    assert by["network.proxy.socks_remote_dns"].severity == "ok"
    assert "uBlock0" in by["extensions.enabledAddons"].detail
    assert audit.score_findings(findings) >= 90


def test_audit_prefs_leaky_profile():
    prefs = {
        "javascript.enabled": True,
        "webgl.disabled": False,
        "media.peerconnection.enabled": True,
        "network.proxy.socks_remote_dns": False,
        "browser.privatebrowsing.autostart": False,
        "browser.startup.homepage": "https://example.com",
        "browser.download.useDownloadDir": True,
        "security.sandbox.content.level": 0,
    }
    findings = audit.audit_prefs(prefs)
    by = {f.check: f for f in findings}
    assert by["media.peerconnection.enabled"].severity == "fail"
    assert by["network.proxy.socks_remote_dns"].severity == "fail"
    assert by["javascript.enabled"].severity == "fail"
    assert by["webgl.disabled"].severity == "warn"
    assert by["browser.startup.homepage"].severity == "warn"
    assert by["browser.download.useDownloadDir"].severity == "warn"
    assert audit.score_findings(findings) < 60


def test_find_profiles_and_audit_profile(tmp_path):
    profile = tmp_path / "Tor Browser" / "Browser" / "TorBrowser" / "Data" / "Browser" / "profile.default"
    profile.mkdir(parents=True)
    (profile / "prefs.js").write_text(PREFS, encoding="utf-8")
    found = audit.find_profiles(tmp_path, max_depth=8)
    assert profile in found
    info = audit.audit_profile(profile)
    assert info["profile"] == str(profile)
    assert info["prefs_count"] == len(audit.parse_prefs(PREFS))
    assert info["score"] >= 80
    assert audit.find_profiles(profile / "prefs.js") == [profile / "prefs.js"]


def test_run_audit_no_profile(tmp_path):
    result = audit.run_audit(profile=None, browser_root=tmp_path)
    assert result["profile"] is None
    assert result["errors"]
    assert result["system"]


def test_run_audit_with_profile(tmp_path):
    (tmp_path / "prefs.js").write_text(PREFS, encoding="utf-8")
    result = audit.run_audit(profile=tmp_path)
    assert result["score"] is not None
    assert result["findings"]
    assert len(result["system"]) >= 3
    assert result["errors"] == []
